use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::Stdio;

use chrono::{DateTime, Duration, Utc};
use db2worm_core::{DEFAULT_KEY_EXPIRY_WARNING_DAYS, NetworkProfile};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::process::Command;

#[derive(Debug, Error)]
pub enum TailscaleError {
    #[error("Tailscale binary not found")]
    BinaryNotFound,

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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawTailscaleStatus {
    backend_state: Option<String>,
    #[serde(rename = "Self")]
    self_node: Option<RawNode>,
    #[serde(default)]
    peer: HashMap<String, RawNode>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawNode {
    host_name: Option<String>,
    #[serde(rename = "DNSName")]
    dns_name: Option<String>,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
    online: Option<bool>,
    key_expiry: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawDebugPrefs {
    run_unattended: Option<bool>,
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

#[must_use]
pub fn find_tailscale_binary() -> Option<PathBuf> {
    let candidates: &[&str] = if cfg!(windows) {
        &[r"C:\Program Files\Tailscale\tailscale.exe"]
    } else {
        &["/usr/bin/tailscale", "/usr/local/bin/tailscale"]
    };

    for candidate in candidates {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        let name = if cfg!(windows) {
            "tailscale.exe"
        } else {
            "tailscale"
        };
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Runs the full Tailscale pre-flight gate against a target IP address.
pub async fn run_preflight(
    config: &TailscaleConfig,
    target_ip: IpAddr,
) -> Result<PreflightReport, TailscaleError> {
    if config.profile == NetworkProfile::OfflineLan {
        return Ok(PreflightReport {
            profile: config.profile,
            target_ip,
            passed: true,
            backend_state: None,
            self_dns_name: None,
            self_key_expiry: None,
            target_peer_hostname: None,
            target_peer_online: None,
            target_peer_key_expiry: None,
            unattended_mode: None,
            warnings: vec![
                "Offline-LAN profile active: Tailscale check skipped (enforce SMB3 transport encryption)."
                    .to_string(),
            ],
            errors: Vec::new(),
        });
    }

    let binary = config
        .binary_path
        .clone()
        .or_else(find_tailscale_binary)
        .ok_or(TailscaleError::BinaryNotFound)?;

    let status_out = Command::new(&binary)
        .args(["status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await?;

    if !status_out.status.success() {
        return Err(TailscaleError::CommandFailed {
            code: status_out.status.code(),
            stderr: String::from_utf8_lossy(&status_out.stderr)
                .trim()
                .to_string(),
        });
    }

    let status_json = String::from_utf8_lossy(&status_out.stdout);

    let unattended_mode = query_windows_unattended(&binary).await;

    evaluate_status_json(
        config,
        target_ip,
        &status_json,
        unattended_mode,
        Utc::now(),
        cfg!(windows),
    )
}

async fn query_windows_unattended(binary: &PathBuf) -> Option<bool> {
    if !cfg!(windows) {
        return None;
    }
    let output = Command::new(binary)
        .args(["debug", "prefs"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let parsed: RawDebugPrefs = serde_json::from_slice(&output.stdout).ok()?;
    parsed.run_unattended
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
    let self_key_expiry = raw
        .self_node
        .as_ref()
        .and_then(|n| parse_expiry(n.key_expiry.as_deref()));
    check_key_expiry(
        "Local server",
        self_key_expiry,
        now_utc,
        config.key_expiry_warning_days,
        &mut warnings,
        &mut errors,
    );

    let target_str = target_ip.to_string();
    let matched_peer = raw
        .peer
        .values()
        .find(|peer| peer.tailscale_ips.iter().any(|ip| ip == &target_str));

    let (target_peer_hostname, target_peer_online, target_peer_key_expiry) =
        if let Some(peer) = matched_peer {
            let expiry = parse_expiry(peer.key_expiry.as_deref());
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
            check_key_expiry(
                &format!("Target NAS '{name}'"),
                expiry,
                now_utc,
                config.key_expiry_warning_days,
                &mut warnings,
                &mut errors,
            );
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

fn parse_expiry(raw: Option<&str>) -> Option<DateTime<Utc>> {
    let text = raw?.trim();
    if text.is_empty() || text.starts_with("0001-01-01") {
        // Tailscale uses Go zero-time when Key Expiry is disabled.
        return None;
    }
    DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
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
    } else if exp <= now_utc + Duration::days(warning_days) {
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
