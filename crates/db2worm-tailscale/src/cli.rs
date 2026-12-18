use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use chrono::Utc;
use db2worm_core::NetworkProfile;
use serde::Deserialize;
use tokio::process::Command;

use crate::{PreflightReport, TailscaleConfig, TailscaleError, evaluate_status_json};

/// Maximum time to wait for a `tailscale` CLI subprocess before killing it (#53).
pub const TAILSCALE_CLI_TIMEOUT_SECS: u64 = 15;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawDebugPrefs {
    /// Tailscale Go `ipn.Prefs` uses `"ForceDaemon"` with `omitempty` (omitted when `false`, #53).
    #[serde(default)]
    force_daemon: bool,
}

/// Parses `tailscale debug prefs` JSON and returns whether Windows Unattended Mode (`ForceDaemon`) is enabled (#53).
pub fn parse_debug_prefs_unattended(json: &str) -> Result<bool, TailscaleError> {
    let parsed: RawDebugPrefs = serde_json::from_str(json)?;
    Ok(parsed.force_daemon)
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
        for dir in std::env::split_paths(&path_var).filter(|d| d.is_absolute()) {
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

    let status_out = tokio::time::timeout(
        Duration::from_secs(TAILSCALE_CLI_TIMEOUT_SECS),
        Command::new(&binary)
            .args(["status", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| TailscaleError::Timeout(TAILSCALE_CLI_TIMEOUT_SECS))??;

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
    let output = tokio::time::timeout(
        Duration::from_secs(TAILSCALE_CLI_TIMEOUT_SECS),
        Command::new(binary)
            .args(["debug", "prefs"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_debug_prefs_unattended(&text).ok()
}
