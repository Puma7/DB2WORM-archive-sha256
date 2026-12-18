mod cli;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use chrono::{DateTime, Duration, Utc};
use db2worm_core::{DEFAULT_KEY_EXPIRY_WARNING_DAYS, NetworkProfile};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use cli::{
    TAILSCALE_CLI_TIMEOUT_SECS, find_tailscale_binary, parse_debug_prefs_unattended, run_preflight,
};

#[derive(Debug, Error)]
pub enum TailscaleError {
    #[error("Tailscale binary not found")]
    BinaryNotFound,

    #[error("Tailscale CLI timed out after {0}s")]
    Timeout(u64),

    #[error("Tailscale CLI failed with status {code:?}: {stderr}")]
    CommandFailed { code: Option<i32>, stderr: String },

    #[error("Failed to parse Tailscale JSON output: {0}")]
    InvalidJson(#[from] serde_json::Error),

    #[error("Process execution error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct TailscaleConfig {
    pub profile: NetworkProfile,
    pub binary_path: Option<PathBuf>,
    pub key_expiry_warning_days: i64,
    pub require_unattended_on_windows: bool,
}

impl Default for TailscaleConfig {
    fn default() -> Self {
        Self {
            profile: NetworkProfile::TailscaleStrict,
            binary_path: find_tailscale_binary(),
            key_expiry_warning_days: DEFAULT_KEY_EXPIRY_WARNING_DAYS,
            require_unattended_on_windows: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub profile: NetworkProfile,
    pub target_ip: IpAddr,
    pub passed: bool,
    pub backend_state: Option<String>,
    pub self_dns_name: Option<String>,
    pub self_key_expiry: Option<DateTime<Utc>>,
    pub target_peer_hostname: Option<String>,
    pub target_peer_online: Option<bool>,
    pub target_peer_key_expiry: Option<DateTime<Utc>>,
    pub unattended_mode: Option<bool>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawTailscaleStatus {
    backend_state: Option<String>,
    #[serde(rename = "Self")]
    self_node: Option<RawNode>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    peer: HashMap<String, RawNode>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawNode {
    host_name: Option<String>,
    #[serde(rename = "DNSName")]
    dns_name: Option<String>,
    #[serde(
        rename = "TailscaleIPs",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    tailscale_ips: Vec<String>,
    online: Option<bool>,
    key_expiry: Option<String>,
}

/// Returns true if `ip` lies inside Tailscale's CGNAT IPv4 range (`100.64.0.0/10`) or ULA IPv6 range (`fd7a:115c:a1e0::/48`).
#[must_use]
pub fn is_tailscale_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_tailnet_v4(v4),
        IpAddr::V6(v6) => is_tailnet_v6(v6),
    }
}

fn is_tailnet_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}

fn is_tailnet_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0
}

/// Pure, deterministic evaluator for unit tests and live runs alike.
pub fn evaluate_status_json(
    config: &TailscaleConfig,
    target_ip: IpAddr,
    status_json: &str,
    unattended_mode: Option<bool>,
    now_utc: DateTime<Utc>,
    is_windows_host: bool,
) -> Result<PreflightReport, TailscaleError> {
    let raw: RawTailscaleStatus = serde_json::from_str(status_json)?;
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    if !is_tailscale_ip(target_ip) {
        errors.push(format!(
            "Target IP {target_ip} is outside the Tailscale address range (100.64.0.0/10 or fd7a:115c:a1e0::/48)."
        ));
    }

    let backend_state = raw.backend_state.clone();
    if backend_state.as_deref() != Some("Running") {
        errors.push(format!(
            "Tailscale backend is not in 'Running' state (current: {}).",
            backend_state.as_deref().unwrap_or("unknown")
        ));
    }

    let self_dns_name = raw.self_node.as_ref().and_then(|n| n.dns_name.clone());
    match raw.self_node.as_ref() {
        None => errors.push("Tailscale status JSON is missing the local 'Self' node.".to_string()),
        Some(self_node) if self_node.online != Some(true) => {
            errors.push("Local Tailscale node ('Self') is offline.".to_string());
        }
        Some(_) => {}
    }
    let self_expiry_res =
        parse_expiry(raw.self_node.as_ref().and_then(|n| n.key_expiry.as_deref()));
    let self_key_expiry = match self_expiry_res {
        ExpiryParse::Valid(dt) => {
            check_key_expiry(
                "Local server",
                Some(dt),
                now_utc,
                config.key_expiry_warning_days,
                &mut warnings,
                &mut errors,
            );
            Some(dt)
        }
        ExpiryParse::NeverExpires => None,
        ExpiryParse::Unparseable(raw_val) => {
            errors.push(format!(
                "Local server: unparseable Tailscale KeyExpiry timestamp '{raw_val}' (failing closed)."
            ));
            None
        }
    };

    let target_str = target_ip.to_string();
    // Compare parsed `IpAddr` values so IPv6 casing & zero-compression variants match accurately (#53).
    let matched_peer = raw.peer.values().find(|peer| {
        peer.tailscale_ips
            .iter()
            .any(|ip| ip.trim().parse::<IpAddr>().ok() == Some(target_ip))
    });

    let (target_peer_hostname, target_peer_online, target_peer_key_expiry) = if let Some(peer) =
        matched_peer
    {
        let name = peer
            .host_name
            .clone()
            .or_else(|| peer.dns_name.clone())
            .unwrap_or_else(|| target_str.clone());
        if peer.online != Some(true) {
            errors.push(format!(
                "Tailscale target peer '{name}' ({target_ip}) is offline."
            ));
        }
        let expiry = match parse_expiry(peer.key_expiry.as_deref()) {
            ExpiryParse::Valid(dt) => {
                check_key_expiry(
                    &format!("Target NAS '{name}'"),
                    Some(dt),
                    now_utc,
                    config.key_expiry_warning_days,
                    &mut warnings,
                    &mut errors,
                );
                Some(dt)
            }
            ExpiryParse::NeverExpires => None,
            ExpiryParse::Unparseable(raw_val) => {
                errors.push(format!(
                        "Target NAS '{name}': unparseable Tailscale KeyExpiry timestamp '{raw_val}' (failing closed)."
                    ));
                None
            }
        };
        (Some(name), peer.online, expiry)
    } else {
        errors.push(format!(
            "No Tailscale peer with target IP {target_ip} found in the active tailnet."
        ));
        (None, None, None)
    };

    if is_windows_host && config.require_unattended_on_windows {
        match unattended_mode {
            Some(true) => {}
            Some(false) => {
                warnings.push(
                    "Windows Tailscale Unattended Mode is DISABLED. Backup tunnel will drop after reboot without an RDP session (`tailscale up --unattended`)."
                        .to_string(),
                );
            }
            None => {
                warnings.push(
                    "Could not read Tailscale Unattended Mode automatically — please verify manually."
                        .to_string(),
                );
            }
        }
    }

    Ok(PreflightReport {
        profile: config.profile,
        target_ip,
        passed: errors.is_empty(),
        backend_state,
        self_dns_name,
        self_key_expiry,
        target_peer_hostname,
        target_peer_online,
        target_peer_key_expiry,
        unattended_mode,
        warnings,
        errors,
    })
}

enum ExpiryParse {
    Valid(DateTime<Utc>),
    NeverExpires,
    Unparseable(String),
}

fn parse_expiry(raw: Option<&str>) -> ExpiryParse {
    let Some(text) = raw.map(str::trim) else {
        return ExpiryParse::NeverExpires;
    };
    if text.is_empty() || text.starts_with("0001-01-01") {
        // Tailscale uses Go zero-time when Key Expiry is disabled.
        return ExpiryParse::NeverExpires;
    }
    match DateTime::parse_from_rfc3339(text) {
        Ok(dt) => ExpiryParse::Valid(dt.with_timezone(&Utc)),
        Err(_) => ExpiryParse::Unparseable(text.to_string()),
    }
}

fn check_key_expiry(
    label: &str,
    expiry: Option<DateTime<Utc>>,
    now_utc: DateTime<Utc>,
    warning_days: i64,
    warnings: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    let Some(exp) = expiry else {
        return;
    };
    if exp <= now_utc {
        errors.push(format!(
            "{label}: Tailscale node key expired on {}!",
            exp.to_rfc3339()
        ));
    } else if let Some(warn_delta) = Duration::try_days(warning_days.clamp(0, 36_500))
        && let Some(warn_cutoff) = now_utc.checked_add_signed(warn_delta)
        && exp <= warn_cutoff
    {
        let days_left = (exp - now_utc).num_days();
        warnings.push(format!(
            "{label}: Tailscale node key expires in {days_left} days ({}) — disable Key Expiry!",
            exp.format("%Y-%m-%d")
        ));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::str::FromStr;

    use super::*;

    const SAMPLE_STATUS_OK: &str = r#"{
        "BackendState": "Running",
        "Self": {
            "HostName": "sql-server",
            "DNSName": "sql-server.tailnet.ts.net.",
            "TailscaleIPs": ["100.64.0.20"],
            "Online": true,
            "KeyExpiry": "0001-01-01T00:00:00Z"
        },
        "Peer": {
            "nodekey:abc": {
                "HostName": "backup-nas",
                "DNSName": "backup-nas.tailnet.ts.net.",
                "TailscaleIPs": ["100.64.0.10"],
                "Online": true,
                "KeyExpiry": "0001-01-01T00:00:00Z"
            }
        }
    }"#;

    #[test]
    fn tailscale_ip_classification() {
        assert!(is_tailscale_ip(IpAddr::from_str("100.64.0.0").unwrap()));
        assert!(is_tailscale_ip(IpAddr::from_str("100.64.0.10").unwrap()));
        assert!(is_tailscale_ip(
            IpAddr::from_str("100.127.255.255").unwrap()
        ));
        assert!(!is_tailscale_ip(
            IpAddr::from_str("100.63.255.255").unwrap()
        ));
        assert!(!is_tailscale_ip(IpAddr::from_str("100.128.0.0").unwrap()));
        assert!(!is_tailscale_ip(IpAddr::from_str("99.64.0.1").unwrap()));
        assert!(!is_tailscale_ip(IpAddr::from_str("192.168.1.50").unwrap()));
        assert!(is_tailscale_ip(
            IpAddr::from_str("fd7a:115c:a1e0::1").unwrap()
        ));
        assert!(!is_tailscale_ip(
            IpAddr::from_str("fd7a:115c:a1e1::1").unwrap()
        ));
        assert!(!is_tailscale_ip(IpAddr::from_str("::1").unwrap()));
    }

    #[test]
    fn preflight_passes_for_healthy_tailnet_and_checks_unattended_variants() {
        let cfg = TailscaleConfig::default();
        let target = IpAddr::from_str("100.64.0.10").unwrap();
        let now = Utc::now();

        let ok =
            evaluate_status_json(&cfg, target, SAMPLE_STATUS_OK, Some(true), now, true).unwrap();
        assert!(ok.passed);
        assert!(ok.warnings.is_empty());
        assert_eq!(ok.target_peer_hostname.as_deref(), Some("backup-nas"));
        assert_eq!(ok.target_peer_online, Some(true));
        assert_eq!(
            ok.self_dns_name.as_deref(),
            Some("sql-server.tailnet.ts.net.")
        );

        let no_unattended =
            evaluate_status_json(&cfg, target, SAMPLE_STATUS_OK, Some(false), now, true).unwrap();
        assert!(no_unattended.passed);
        assert_eq!(no_unattended.warnings.len(), 1);
        assert!(no_unattended.warnings[0].contains("Unattended Mode"));

        let unknown_unattended =
            evaluate_status_json(&cfg, target, SAMPLE_STATUS_OK, None, now, true).unwrap();
        assert!(unknown_unattended.passed);
        assert_eq!(unknown_unattended.warnings.len(), 1);
        assert!(unknown_unattended.warnings[0].contains("manually"));

        // Linux host does not emit Windows Unattended Mode warning.
        let linux_ok =
            evaluate_status_json(&cfg, target, SAMPLE_STATUS_OK, Some(false), now, false).unwrap();
        assert!(linux_ok.passed);
        assert!(linux_ok.warnings.is_empty());
    }

    #[test]
    fn preflight_blocks_stopped_backend_offline_peer_and_invalid_json() {
        let cfg = TailscaleConfig::default();
        let target = IpAddr::from_str("100.64.0.10").unwrap();
        let now = Utc::now();

        let stopped = SAMPLE_STATUS_OK.replace("Running", "Stopped");
        let rep = evaluate_status_json(&cfg, target, &stopped, Some(true), now, false).unwrap();
        assert!(!rep.passed);
        assert!(rep.errors.iter().any(|e| e.contains("Stopped")));

        let offline = SAMPLE_STATUS_OK.replace(
            r#""HostName": "backup-nas",
                "DNSName": "backup-nas.tailnet.ts.net.",
                "TailscaleIPs": ["100.64.0.10"],
                "Online": true"#,
            r#""HostName": "backup-nas",
                "DNSName": "backup-nas.tailnet.ts.net.",
                "TailscaleIPs": ["100.64.0.10"],
                "Online": false"#,
        );
        let rep_off = evaluate_status_json(&cfg, target, &offline, Some(true), now, false).unwrap();
        assert!(!rep_off.passed);
        assert!(rep_off.errors.iter().any(|e| e.contains("offline")));

        // Offline or missing local `Self` node must fail closed (#120)
        let self_offline = SAMPLE_STATUS_OK.replace(
            r#""TailscaleIPs": ["100.64.0.20"],
            "Online": true"#,
            r#""TailscaleIPs": ["100.64.0.20"],
            "Online": false"#,
        );
        let rep_self_off =
            evaluate_status_json(&cfg, target, &self_offline, Some(true), now, false).unwrap();
        assert!(!rep_self_off.passed);
        assert!(rep_self_off.errors.iter().any(|e| e.contains("Self")));

        let no_self = r#"{"BackendState":"Running","Peer":{}}"#;
        let rep_no_self =
            evaluate_status_json(&cfg, target, no_self, Some(true), now, false).unwrap();
        assert!(!rep_no_self.passed);
        assert!(
            rep_no_self
                .errors
                .iter()
                .any(|e| e.contains("missing the local 'Self'"))
        );

        let lan_ip = IpAddr::from_str("192.168.178.20").unwrap();
        let rep_lan =
            evaluate_status_json(&cfg, lan_ip, SAMPLE_STATUS_OK, Some(true), now, true).unwrap();
        assert!(!rep_lan.passed);
        assert!(rep_lan.errors.len() >= 2);

        assert!(matches!(
            evaluate_status_json(&cfg, target, "{invalid-json", None, now, false),
            Err(TailscaleError::InvalidJson(_))
        ));
    }

    #[test]
    fn preflight_handles_far_future_expiring_and_expired_keys() {
        let cfg = TailscaleConfig::default();
        let target = IpAddr::from_str("100.64.0.10").unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-16T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let far_future = SAMPLE_STATUS_OK.replace(
            r#""KeyExpiry": "0001-01-01T00:00:00Z""#,
            r#""KeyExpiry": "2027-06-01T12:00:00Z""#,
        );
        let far_rep =
            evaluate_status_json(&cfg, target, &far_future, Some(true), now, false).unwrap();
        assert!(far_rep.passed);
        assert!(far_rep.warnings.is_empty());

        let expiring_json = SAMPLE_STATUS_OK.replace(
            r#""KeyExpiry": "0001-01-01T00:00:00Z""#,
            r#""KeyExpiry": "2026-12-25T12:00:00Z""#,
        );
        let warn_rep =
            evaluate_status_json(&cfg, target, &expiring_json, Some(true), now, false).unwrap();
        assert!(warn_rep.passed);
        assert_eq!(warn_rep.warnings.len(), 2);

        let expired_json = SAMPLE_STATUS_OK.replace(
            r#""KeyExpiry": "0001-01-01T00:00:00Z""#,
            r#""KeyExpiry": "2026-12-01T12:00:00Z""#,
        );
        let fail_rep =
            evaluate_status_json(&cfg, target, &expired_json, Some(true), now, false).unwrap();
        assert!(!fail_rep.passed);
        assert_eq!(fail_rep.errors.len(), 2);

        // Regression tests for #53: Go `null` maps/arrays, IPv6 normalization, fail-closed unparseable KeyExpiry, ForceDaemon!
        let go_null_json = r#"{
            "BackendState": "Running",
            "Self": { "HostName": "sql", "TailscaleIPs": null, "Online": true },
            "Peer": null
        }"#;
        let null_rep =
            evaluate_status_json(&cfg, target, go_null_json, Some(true), now, false).unwrap();
        assert!(!null_rep.passed);
        assert!(
            null_rep
                .errors
                .iter()
                .any(|e| e.contains("No Tailscale peer"))
        );

        let ipv6_json = r#"{
            "BackendState": "Running",
            "Self": { "HostName": "sql", "TailscaleIPs": ["fd7a:115c:a1e0::2"], "Online": true, "KeyExpiry": "0001-01-01T00:00:00Z" },
            "Peer": {
                "nk:1": {
                    "HostName": "nas-v6",
                    "TailscaleIPs": ["FD7A:115C:A1E0:0000:0000:0000:0000:0001"],
                    "Online": true,
                    "KeyExpiry": "0001-01-01T00:00:00Z"
                }
            }
        }"#;
        let v6_target = IpAddr::from_str("fd7a:115c:a1e0::1").unwrap();
        let v6_rep =
            evaluate_status_json(&cfg, v6_target, ipv6_json, Some(true), now, false).unwrap();
        assert!(v6_rep.passed, "unexpected IPv6 errors: {:?}", v6_rep.errors);
        assert_eq!(v6_rep.target_peer_hostname.as_deref(), Some("nas-v6"));

        let bad_expiry_json = SAMPLE_STATUS_OK.replace(
            r#""KeyExpiry": "0001-01-01T00:00:00Z""#,
            r#""KeyExpiry": "not-a-timestamp""#,
        );
        let bad_exp_rep =
            evaluate_status_json(&cfg, target, &bad_expiry_json, Some(true), now, false).unwrap();
        assert!(!bad_exp_rep.passed);
        assert_eq!(bad_exp_rep.errors.len(), 2);
        assert!(bad_exp_rep.errors[0].contains("unparseable"));

        // `ForceDaemon` parsing with Go `omitempty` semantics (#53)
        assert!(parse_debug_prefs_unattended(r#"{"ForceDaemon": true}"#).unwrap());
        assert!(!parse_debug_prefs_unattended(r#"{"ForceDaemon": false}"#).unwrap());
        assert!(!parse_debug_prefs_unattended(r#"{}"#).unwrap());
    }

    #[tokio::test]
    async fn offline_lan_profile_passes_without_tailscale_cli() {
        let cfg = TailscaleConfig {
            profile: NetworkProfile::OfflineLan,
            binary_path: None,
            ..Default::default()
        };
        let rep = run_preflight(&cfg, IpAddr::from_str("192.168.10.50").unwrap())
            .await
            .unwrap();
        assert!(rep.passed);
        assert_eq!(rep.profile, NetworkProfile::OfflineLan);
        assert_eq!(rep.warnings.len(), 1);
    }
}
