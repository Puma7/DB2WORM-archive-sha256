use std::time::Duration;

use chrono::Utc;
use db2worm_archiver::{
    MIN_SAFE_SEVEN_ZIP_VERSION, SevenZipArchiver, SevenZipConfig, is_known_vulnerable_version,
};
use db2worm_core::{
    BackupKind, DatabaseEngine, DiskGuardConfig, GIB, Locale, OperationId, SecretString,
    check_available_space, required_staging_bytes,
};
use db2worm_db_mssql::{MsSqlClient, evaluate_database_readiness};
use db2worm_db_postgres::{DEFAULT_POSTGRES_PORT, PgConfig, check_pg_tool_version};
use db2worm_storage::{join_rel, normalize_rel_path};
use serde::Serialize;

use crate::config::{DaemonConfig, DatabaseTargetConfig, OperatingMode};
use crate::pipeline::{check_network_gate, open_configured_storage};
use crate::producers::MsSqlBackupProducer;
use crate::scheduler::{ScheduledAction, next_due_action_after};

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

/// Runs a comprehensive pre-flight audit of all DB2WORM security & reliability barriers
/// (config, next scheduled runs, 7-Zip CVE check, network gate, staging DiskGuard, storage read/write probe,
/// required secrets, and live per-database reachability/privileges) without ever printing secret values (#64, #68, #70).
pub async fn run_doctor(cfg: &DaemonConfig, locale: Locale) -> DoctorReport {
    let op_id = OperationId::new();
    let now = Utc::now();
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

    // 1b. Schedule preview showing next planned run per tier (#68)
    let full_action = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    let fmt_next = |act: ScheduledAction| -> String {
        next_due_action_after(&cfg.schedule, cfg.mode, act, now).map_or_else(
            || "none".to_string(),
            |t| t.format("%Y-%m-%d %H:%M UTC").to_string(),
        )
    };
    let next_full = fmt_next(full_action);
    let next_diff = fmt_next(ScheduledAction::Diff);
    let next_log = fmt_next(ScheduledAction::Log);
    let next_rt = fmt_next(ScheduledAction::RestoreTest);
    checks.push(DoctorCheck {
        name: "schedule".to_string(),
        status: if next_full == "none"
            || (cfg.mode == OperatingMode::Production && next_log == "none")
        {
            CheckStatus::Fail
        } else {
            CheckStatus::Ok
        },
        detail: format!(
            "Next runs — FULL: {next_full}, DIFF: {next_diff}, LOG: {next_log}, RestoreTest: {next_rt}"
        ),
    });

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

    // 4. Local staging DiskGuard + writability check (#64)
    let disk_cfg = DiskGuardConfig::default();
    let min_req = required_staging_bytes(0, BackupKind::Log, &disk_cfg);
    match check_available_space(&cfg.data_dir, min_req) {
        Ok(res) => {
            let staging_probe_dir = cfg.data_dir.join("staging");
            let write_err = std::fs::create_dir_all(&staging_probe_dir)
                .err()
                .or_else(|| {
                    let probe_file = staging_probe_dir.join(format!(".doctor_{op_id}.tmp"));
                    let r = std::fs::write(&probe_file, b"ok").err();
                    let _ = std::fs::remove_file(&probe_file);
                    r
                });
            if let Some(err) = write_err {
                checks.push(DoctorCheck {
                    name: "disk_guard".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!(
                        "Staging directory '{}' is not writable: {err}",
                        staging_probe_dir.display()
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "disk_guard".to_string(),
                    status: CheckStatus::Ok,
                    detail: format!(
                        "Mount {} writable with {} GiB free (min LOG floor {} GiB)",
                        res.mount_point.display(),
                        res.available_bytes / GIB,
                        res.required_bytes / GIB
                    ),
                });
            }
        }
        Err(err) => checks.push(DoctorCheck {
            name: "disk_guard".to_string(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }),
    }

    // 5. Storage target: write + read-back small probe object under `_worm_probes` (#64, #70)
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
            Ok(backend) => {
                let probe_res: Result<(), String> = async {
                    let clean_base =
                        normalize_rel_path(&cfg.storage.subdir).map_err(|e| e.to_string())?;
                    let probe_dir = join_rel(&clean_base, "_worm_probes");
                    backend
                        .ensure_dir(&probe_dir)
                        .await
                        .map_err(|e| e.to_string())?;
                    let probe_rel = join_rel(&probe_dir, &format!("doctor_{op_id}.txt"));
                    let payload = b"db2worm-doctor-probe";
                    backend
                        .write_bytes(&probe_rel, payload)
                        .await
                        .map_err(|e| e.to_string())?;
                    let got = backend
                        .read_bytes(&probe_rel)
                        .await
                        .map_err(|e| e.to_string())?;
                    if got != payload {
                        return Err("storage read-back mismatch on probe object".to_string());
                    }
                    let _ = backend.delete_file(&probe_rel).await;
                    Ok(())
                }
                .await;
                match probe_res {
                    Ok(()) => checks.push(DoctorCheck {
                        name: "storage".to_string(),
                        status: CheckStatus::Ok,
                        detail: format!(
                            "Read/write verified (profile={:?}, max_worm={:?}): {}",
                            cfg.storage.vendor_profile,
                            assessment.max_achievable_level,
                            assessment.guidance
                        ),
                    }),
                    Err(err) => checks.push(DoctorCheck {
                        name: "storage".to_string(),
                        status: CheckStatus::Fail,
                        detail: format!("Storage read/write probe failed: {err}"),
                    }),
                }
            }
            Err(err) => checks.push(DoctorCheck {
                name: "storage".to_string(),
                status: CheckStatus::Fail,
                detail: err.to_string(),
            }),
        }
    }

    // 6. Secret presence check — ALL missing required secrets MUST report Fail, never Warn (#58, #64)!
    let mut missing_required_secrets = Vec::new();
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
                missing_required_secrets.push(ak_env.to_string());
            }
            if std::env::var(sk_env)
                .ok()
                .is_none_or(|v| v.trim().is_empty())
            {
                missing_required_secrets.push(sk_env.to_string());
            }
        } else if cfg.storage.smb_unc.is_some()
            && std::env::var("DB2WORM_SMB_PASSWORD")
                .ok()
                .is_none_or(|v| v.trim().is_empty())
        {
            missing_required_secrets.push("DB2WORM_SMB_PASSWORD".to_string());
        }
    }
    for db in cfg.databases.iter().filter(|d| d.enabled) {
        if !db.windows_auth
            && let Some(env_name) = &db.password_env
            && !env_name.trim().is_empty()
            && std::env::var(env_name)
                .ok()
                .is_none_or(|v| v.trim().is_empty())
        {
            missing_required_secrets.push(env_name.clone());
        }
    }
    if !missing_required_secrets.is_empty() {
        checks.push(DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Fail,
            detail: format!(
                "Missing or blank required secret env var(s): {}",
                missing_required_secrets.join(", ")
            ),
        });
    } else {
        checks.push(DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Ok,
            detail: "All required secret environment variables are present (values redacted)"
                .to_string(),
        });
    }

    // 7. Live per-database reachability, recovery model & permissions checks (#64)
    for db in cfg.databases.iter().filter(|d| d.enabled) {
        checks.push(check_database_target(db, cfg.mode).await);
    }

    let passed = checks.iter().all(|c| c.status != CheckStatus::Fail);
    DoctorReport {
        operation_id: op_id,
        passed,
        checks,
    }
}

async fn check_database_target(db: &DatabaseTargetConfig, mode: OperatingMode) -> DoctorCheck {
    let check_name = format!("db:{}", db.name);
    match db.engine {
        DatabaseEngine::MsSql => {
            let producer = MsSqlBackupProducer::new(db.clone());
            let mut ms_cfg = match producer.build_client_config() {
                Ok(c) => c,
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: err.to_string(),
                    };
                }
            };
            ms_cfg.connect_timeout_secs = 5;
            ms_cfg.metadata_timeout_secs = 10;

            let mut client = match MsSqlClient::connect(&ms_cfg).await {
                Ok(c) => c,
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("MS SQL connection/login failed: {err}"),
                    };
                }
            };
            let dbs = match client.discover_databases().await {
                Ok(d) => d,
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("MS SQL database discovery failed: {err}"),
                    };
                }
            };
            let Some(info) = dbs.iter().find(|d| d.name.eq_ignore_ascii_case(&db.name)) else {
                return DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!(
                        "Database '{}' not found on SQL Server '{}'",
                        db.name, db.host
                    ),
                };
            };
            let planned_kind = if mode == OperatingMode::Production {
                BackupKind::Log
            } else {
                BackupKind::Full
            };
            if let Err(issue) = evaluate_database_readiness(info, planned_kind) {
                return DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!("Readiness check failed: {issue}"),
                };
            }
            match client.check_backup_privileges(&db.name).await {
                Ok(true) => {}
                Ok(false) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!(
                            "SQL login lacks BACKUP DATABASE permission on '{}'",
                            db.name
                        ),
                    };
                }
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("Failed to check backup privileges: {err}"),
                    };
                }
            }
            let svc_note = client
                .inspect_server_services()
                .await
                .ok()
                .and_then(|svcs| {
                    svcs.into_iter()
                        .find(|s| s.service_name.to_ascii_uppercase().contains("SQL"))
                        .map(|s| format!(", account_class={}", s.account_class()))
                })
                .unwrap_or_default();
            DoctorCheck {
                name: check_name,
                status: CheckStatus::Ok,
                detail: format!(
                    "MS SQL online (recovery={}, size={} MiB{svc_note})",
                    info.recovery_model,
                    info.data_size_bytes / (1024 * 1024)
                ),
            }
        }
        DatabaseEngine::PostgreSql => {
            let port = db.port.unwrap_or(DEFAULT_POSTGRES_PORT);
            let pg_cfg = PgConfig::new(
                db.host.clone(),
                port,
                db.username
                    .clone()
                    .unwrap_or_else(|| "postgres".to_string()),
                None,
            );
            let ver = match check_pg_tool_version(&pg_cfg, "pg_dump").await {
                Ok(v) => v,
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("PostgreSQL client tool `pg_dump` unavailable: {err}"),
                    };
                }
            };
            let addr = format!("{}:{port}", db.host.trim());
            match tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::TcpStream::connect(&addr),
            )
            .await
            {
                Ok(Ok(_)) => DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Ok,
                    detail: format!("PostgreSQL reachable at {addr} ({ver})"),
                },
                Ok(Err(err)) => DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!("Cannot reach PostgreSQL at {addr}: {err}"),
                },
                Err(_) => DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!("Timed out connecting to PostgreSQL at {addr} after 5s"),
                },
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use db2worm_core::NetworkProfile;
    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn doctor_reports_all_barriers_fails_on_unreachable_db_and_missing_secrets() {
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
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "schedule" && c.status == CheckStatus::Ok)
        );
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

        // Regression test for #64: unreachable SQL Server + missing password env var MUST fail doctor!
        let mut bad_db_cfg = cfg.clone();
        bad_db_cfg.databases.push(DatabaseTargetConfig {
            name: "UnreachableDB".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1),
            instance_name: None,
            username: Some("sa".to_string()),
            password_env: Some("DB2WORM_MISSING_DOCTOR_TEST_PW".to_string()),
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            sql_compress: false,
            enabled: true,
        });
        let bad_rep = run_doctor(&bad_db_cfg, Locale::En).await;
        assert!(!bad_rep.passed);
        assert!(
            bad_rep
                .checks
                .iter()
                .any(|c| c.name == "secrets" && c.status == CheckStatus::Fail)
        );
        assert!(
            bad_rep
                .checks
                .iter()
                .any(|c| c.name == "db:UnreachableDB" && c.status == CheckStatus::Fail)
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
