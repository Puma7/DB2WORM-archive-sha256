use db2worm_archiver::{
    MIN_SAFE_SEVEN_ZIP_VERSION, SevenZipArchiver, SevenZipConfig, is_known_vulnerable_version,
};
use db2worm_core::{
    BackupKind, DiskGuardConfig, GIB, Locale, OperationId, SecretString, check_available_space,
    required_staging_bytes,
};
use serde::Serialize;

use crate::config::DaemonConfig;
use crate::pipeline::{check_network_gate, open_configured_storage};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub operation_id: OperationId,
    pub passed: bool,
    pub checks: Vec<DoctorCheck>,
}

/// Runs a non-destructive pre-flight audit of all DB2WORM security & reliability barriers
/// without ever printing or logging secret values.
pub async fn run_doctor(cfg: &DaemonConfig, locale: Locale) -> DoctorReport {
    let op_id = OperationId::new();
    let mut checks = Vec::new();

    // 1. Config & database targets
    match cfg.validate() {
        Ok(()) if cfg.databases.iter().any(|d| d.enabled) => checks.push(DoctorCheck {
            name: "config".to_string(),
            status: CheckStatus::Ok,
            detail: format!(
                "Valid ({:?} mode, {} enabled database(s))",
                cfg.mode,
                cfg.databases.iter().filter(|d| d.enabled).count()
            ),
        }),
        Ok(()) => checks.push(DoctorCheck {
            name: "config".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "Valid ({:?} mode), but 0 enabled databases configured under [[databases]]",
                cfg.mode
            ),
        }),
        Err(err) => checks.push(DoctorCheck {
            name: "config".to_string(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }),
    }

    // 2. Hash-verified official 7-Zip binary + CVE version check (#73)
    match SevenZipConfig::discover().and_then(SevenZipArchiver::new) {
        Ok(archiver) => match archiver.verify_binary() {
            Ok(sha) => {
                let bin = archiver.config().binary_path.clone();
                let ver = archiver.detect_version().await.ok().flatten();
                if let Some((maj, min)) = ver
                    && is_known_vulnerable_version((maj, min))
                {
                    checks.push(DoctorCheck {
                        name: "seven_zip".to_string(),
                        status: CheckStatus::Warn,
                        detail: format!(
                            "{} v{maj}.{min:02} (sha256={}) is older than {}.{:02} (affected by 7-Zip CVEs; upgrade recommended)",
                            bin.display(),
                            &sha[..16],
                            MIN_SAFE_SEVEN_ZIP_VERSION.0,
                            MIN_SAFE_SEVEN_ZIP_VERSION.1,
                        ),
                    });
                } else {
                    let ver_label = ver.map_or_else(
                        || "version unknown".to_string(),
                        |(maj, min)| format!("v{maj}.{min:02}"),
                    );
                    checks.push(DoctorCheck {
                        name: "seven_zip".to_string(),
                        status: CheckStatus::Ok,
                        detail: format!("{} ({ver_label}, sha256={})", bin.display(), &sha[..16]),
                    });
                }
            }
            Err(err) => checks.push(DoctorCheck {
                name: "seven_zip".to_string(),
                status: CheckStatus::Fail,
                detail: err.to_string(),
            }),
        },
        Err(err) => checks.push(DoctorCheck {
            name: "seven_zip".to_string(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }),
    }

    // 3. Network Pre-Flight Gate (TailscaleStrict or OfflineLan) — surfaces warnings (#70)
    let network_gate_ok = match check_network_gate(cfg).await {
        Ok(report) if report.warnings.is_empty() => {
            checks.push(DoctorCheck {
                name: "network_gate".to_string(),
                status: CheckStatus::Ok,
                detail: format!("Passed ({:?})", cfg.network_profile),
            });
            true
        }
        Ok(report) => {
            checks.push(DoctorCheck {
                name: "network_gate".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "Passed with warnings ({:?}): {}",
                    cfg.network_profile,
                    report.warnings.join("; ")
                ),
            });
            true
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "network_gate".to_string(),
                status: CheckStatus::Fail,
                detail: err.to_string(),
            });
            false
        }
    };

    // 4. Local staging DiskGuard
    let disk_cfg = DiskGuardConfig::default();
    let min_req = required_staging_bytes(0, BackupKind::Log, &disk_cfg);
    match check_available_space(&cfg.data_dir, min_req) {
        Ok(res) => checks.push(DoctorCheck {
            name: "disk_guard".to_string(),
            status: CheckStatus::Ok,
            detail: format!(
                "Mount {} has {} GiB free (min LOG floor {} GiB)",
                res.mount_point.display(),
                res.available_bytes / GIB,
                res.required_bytes / GIB
            ),
        }),
        Err(err) => checks.push(DoctorCheck {
            name: "disk_guard".to_string(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }),
    }

    // 5. Storage target & honest WORM profile assessment (skipped when network gate failed, #70!)
    let smb_pw = std::env::var("DB2WORM_SMB_PASSWORD")
        .ok()
        .map(SecretString::new);
    let assessment = cfg.storage.vendor_profile.assess(locale);
    if !network_gate_ok {
        checks.push(DoctorCheck {
            name: "storage".to_string(),
            status: CheckStatus::Fail,
            detail: "Skipped storage connection because network_gate failed (#70)".to_string(),
        });
    } else {
        match open_configured_storage(cfg, smb_pw.as_ref()).await {
            Ok(_) => checks.push(DoctorCheck {
                name: "storage".to_string(),
                status: CheckStatus::Ok,
                detail: format!(
                    "Reachable (profile={:?}, max_worm={:?}): {}",
                    cfg.storage.vendor_profile,
                    assessment.max_achievable_level,
                    assessment.guidance
                ),
            }),
            Err(err) => checks.push(DoctorCheck {
                name: "storage".to_string(),
                status: CheckStatus::Fail,
                detail: err.to_string(),
            }),
        }
    }

    // 6. Secret presence check (NEVER prints secret values!)
    // Missing DB2WORM_7Z_PASSWORD while encrypt_archives = true is a hard Fail (#58).
    let mut missing_required_secrets = Vec::new();
    let mut missing_other_secrets = Vec::new();
    if cfg.encrypt_archives
        && std::env::var("DB2WORM_7Z_PASSWORD")
            .ok()
            .is_none_or(|v| v.trim().is_empty())
    {
        missing_required_secrets.push("DB2WORM_7Z_PASSWORD".to_string());
    }
    if cfg.storage.local_path.is_none() {
        if cfg
            .storage
            .s3_endpoint
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            let ak_env = cfg
                .storage
                .s3_access_key_env
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("DB2WORM_S3_ACCESS_KEY");
            let sk_env = cfg
                .storage
                .s3_secret_key_env
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("DB2WORM_S3_SECRET_KEY");
            if std::env::var(ak_env)
                .ok()
                .is_none_or(|v| v.trim().is_empty())
            {
                missing_other_secrets.push(ak_env.to_string());
            }
            if std::env::var(sk_env)
                .ok()
                .is_none_or(|v| v.trim().is_empty())
            {
                missing_other_secrets.push(sk_env.to_string());
            }
        } else if cfg.storage.smb_unc.is_some()
            && std::env::var("DB2WORM_SMB_PASSWORD")
                .ok()
                .is_none_or(|v| v.trim().is_empty())
        {
            missing_other_secrets.push("DB2WORM_SMB_PASSWORD".to_string());
        }
    }
    for db in cfg.databases.iter().filter(|d| d.enabled) {
        if let Some(env_name) = &db.password_env
            && !env_name.trim().is_empty()
            && std::env::var(env_name)
                .ok()
                .is_none_or(|v| v.trim().is_empty())
        {
            missing_other_secrets.push(env_name.clone());
        }
    }
    if !missing_required_secrets.is_empty() {
        let mut all = missing_required_secrets;
        all.extend(missing_other_secrets);
        checks.push(DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Fail,
            detail: format!(
                "Missing or blank required secret env var(s): {}",
                all.join(", ")
            ),
        });
    } else if missing_other_secrets.is_empty() {
        checks.push(DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Ok,
            detail: "All required secret environment variables are present (values redacted)"
                .to_string(),
        });
    } else {
        checks.push(DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "Missing secret env var(s): {}",
                missing_other_secrets.join(", ")
            ),
        });
    }

    let passed = checks.iter().all(|c| c.status != CheckStatus::Fail);
    DoctorReport {
        operation_id: op_id,
        passed,
        checks,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use db2worm_core::NetworkProfile;
    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn doctor_reports_all_barriers_without_leaking_secrets() {
        let dir = tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            encrypt_archives: false,
            ..Default::default()
        };
        cfg.storage.local_path = Some(dir.path().join("nas"));
        cfg.storage.smb_unc = None;

        let report = run_doctor(&cfg, Locale::En).await;
        assert_eq!(report.checks.len(), 6);
        assert!(report.checks.iter().any(|c| c.name == "network_gate"
            && matches!(c.status, CheckStatus::Ok | CheckStatus::Warn)
            && c.detail.contains("OfflineLan")));
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "storage" && c.status == CheckStatus::Ok)
        );
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "secrets" && c.status == CheckStatus::Ok)
        );

        // When encrypt_archives = true and DB2WORM_7Z_PASSWORD is missing, doctor MUST Fail (#58)!
        if std::env::var("DB2WORM_7Z_PASSWORD")
            .ok()
            .is_none_or(|v| v.trim().is_empty())
        {
            let mut enc_cfg = cfg;
            enc_cfg.encrypt_archives = true;
            let enc_report = run_doctor(&enc_cfg, Locale::En).await;
            assert!(!enc_report.passed);
            assert!(
                enc_report
                    .checks
                    .iter()
                    .any(|c| c.name == "secrets" && c.status == CheckStatus::Fail)
            );
        }
    }
}
