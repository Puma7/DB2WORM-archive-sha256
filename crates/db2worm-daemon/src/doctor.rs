use std::collections::HashMap;
use std::time::Duration;

use chrono::Utc;
use db2worm_archiver::{
    MIN_SAFE_SEVEN_ZIP_VERSION, SevenZipArchiver, SevenZipConfig, is_known_vulnerable_version,
};
use db2worm_core::{
    BackupKind, DatabaseEngine, DiskGuardConfig, GIB, Locale, OperationId, check_available_space,
    required_staging_bytes,
};
use db2worm_db_mssql::{MsSqlAuth, MsSqlClient, MsSqlConfig, evaluate_database_readiness};
use db2worm_db_postgres::{
    DEFAULT_POSTGRES_PORT, PgConfig, PgError, check_pg_tool_version, discover_postgres_databases,
};
use db2worm_storage::{join_rel, normalize_rel_path};
use serde::Serialize;

use crate::config::{DaemonConfig, DatabaseTargetConfig, OperatingMode};
use crate::jobs::{DatabaseSelectionMode, DbmsConnectionConfig, next_job_action_after};
use crate::pipeline::{check_network_gate, open_configured_storage};
use crate::producers::MsSqlBackupProducer;
use crate::scheduler::{ScheduledAction, next_due_action_after};
use crate::secrets::{SecretVault, vault_file_path};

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

    // 0. Load SecretVault once up front so corruption is surfaced explicitly as Fail (#125)
    let vault_snapshot = match SecretVault::load(&cfg.data_dir) {
        Ok(v) => {
            if vault_file_path(&cfg.data_dir).exists() {
                checks.push(DoctorCheck {
                    name: "secret_vault".to_string(),
                    status: CheckStatus::Ok,
                    detail: format!(
                        "Encrypted Secret Vault verified ({} stored key(s))",
                        v.keys().len()
                    ),
                });
            }
            v
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "secret_vault".to_string(),
                status: CheckStatus::Fail,
                detail: format!("Encrypted Secret Vault is corrupt or unreadable: {err}"),
            });
            SecretVault::default()
        }
    };

    // 1. Config, legacy databases, multi-server jobs & standby restore tasks (#102, #125)
    let enabled_legacy_dbs = cfg.databases.iter().filter(|d| d.enabled).count();
    let enabled_jobs = cfg.jobs.iter().filter(|j| j.enabled).count();
    let enabled_restore_tasks = cfg.restore_tasks.iter().filter(|t| t.enabled).count();
    match cfg.validate() {
        Ok(()) if enabled_legacy_dbs > 0 || enabled_jobs > 0 || enabled_restore_tasks > 0 => {
            checks.push(DoctorCheck {
                name: "config".to_string(),
                status: CheckStatus::Ok,
                detail: format!(
                    "Valid ({:?} mode, {} enabled database(s), {} enabled job(s), {} restore task(s), {} connection(s))",
                    cfg.mode,
                    enabled_legacy_dbs,
                    enabled_jobs,
                    enabled_restore_tasks,
                    cfg.connections.iter().filter(|c| c.enabled).count()
                ),
            });
        }
        Ok(()) => checks.push(DoctorCheck {
            name: "config".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "Valid ({:?} mode), but 0 enabled databases under [[databases]], 0 enabled jobs under [[jobs]], and 0 enabled [[restore_tasks]]",
                cfg.mode
            ),
        }),
        Err(err) => checks.push(DoctorCheck {
            name: "config".to_string(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }),
    }

    // 1b. Schedule preview showing next planned run per tier (#68, #102)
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

    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        let fmt_job_next = |act: ScheduledAction| -> String {
            next_job_action_after(&job.schedule, cfg.mode, act, now).map_or_else(
                || "none".to_string(),
                |t| t.format("%Y-%m-%d %H:%M UTC").to_string(),
            )
        };
        let jf = fmt_job_next(full_action);
        let jd = fmt_job_next(ScheduledAction::Diff);
        let jl = fmt_job_next(ScheduledAction::Log);
        let conn_enabled = cfg
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&job.connection_id))
            .is_some_and(|c| c.enabled);
        let status = if !conn_enabled
            || jf == "none"
            || (cfg.mode == OperatingMode::Production && job.schedule.log_enabled && jl == "none")
        {
            CheckStatus::Fail
        } else {
            CheckStatus::Ok
        };
        let conn_note = if conn_enabled {
            String::new()
        } else {
            format!(" [connection '{}' missing or disabled]", job.connection_id)
        };
        checks.push(DoctorCheck {
            name: format!("job:{}", job.id),
            status,
            detail: format!("Next runs — FULL: {jf}, DIFF: {jd}, LOG: {jl}{conn_note}"),
        });
    }

    // 2. Hash-verified official 7-Zip binary + CVE version check offloaded from Tokio runtime (#73, #102)
    match SevenZipConfig::discover().and_then(SevenZipArchiver::new) {
        Ok(archiver) => {
            let bin = archiver.config().binary_path.clone();
            let verify_archiver = archiver.clone();
            let verify_res =
                tokio::task::spawn_blocking(move || verify_archiver.verify_binary()).await;
            match verify_res {
                Ok(Ok(sha)) => {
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
                            detail: format!(
                                "{} ({ver_label}, sha256={})",
                                bin.display(),
                                &sha[..16]
                            ),
                        });
                    }
                }
                Ok(Err(err)) => checks.push(DoctorCheck {
                    name: "seven_zip".to_string(),
                    status: CheckStatus::Fail,
                    detail: err.to_string(),
                }),
                Err(err) => checks.push(DoctorCheck {
                    name: "seven_zip".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("7-Zip verification task failed: {err}"),
                }),
            }
        }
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
                let free_gb = res.available_bytes / GIB;
                if cfg.server.health_check_enabled && free_gb < cfg.server.min_free_disk_gb {
                    checks.push(DoctorCheck {
                        name: "disk_guard".to_string(),
                        status: CheckStatus::Warn,
                        detail: format!(
                            "Mount {} writable with {} GiB free, below configured server.min_free_disk_gb ({} GiB)",
                            res.mount_point.display(),
                            free_gb,
                            cfg.server.min_free_disk_gb
                        ),
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "disk_guard".to_string(),
                        status: CheckStatus::Ok,
                        detail: format!(
                            "Mount {} writable with {} GiB free (min LOG floor {} GiB)",
                            res.mount_point.display(),
                            free_gb,
                            res.required_bytes / GIB
                        ),
                    });
                }
            }
        }
        Err(err) => checks.push(DoctorCheck {
            name: "disk_guard".to_string(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }),
    }

    // 4b. Check custom per-job `options.temp_staging_dir` writability & DiskGuard (#125)
    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        if let Some(ref custom_dir) = job.options.temp_staging_dir
            && !custom_dir.as_os_str().is_empty()
        {
            let write_err = std::fs::create_dir_all(custom_dir).err().or_else(|| {
                let probe_file = custom_dir.join(format!(".doctor_{op_id}.tmp"));
                let r = std::fs::write(&probe_file, b"ok").err();
                let _ = std::fs::remove_file(&probe_file);
                r
            });
            if let Some(err) = write_err {
                checks.push(DoctorCheck {
                    name: format!("job_staging:{}", job.id),
                    status: CheckStatus::Fail,
                    detail: format!(
                        "Custom temp_staging_dir '{}' is not writable: {err}",
                        custom_dir.display()
                    ),
                });
            } else {
                match check_available_space(custom_dir, min_req) {
                    Ok(res) => checks.push(DoctorCheck {
                        name: format!("job_staging:{}", job.id),
                        status: CheckStatus::Ok,
                        detail: format!(
                            "Custom staging '{}' writable ({} GiB free)",
                            custom_dir.display(),
                            res.available_bytes / GIB
                        ),
                    }),
                    Err(err) => checks.push(DoctorCheck {
                        name: format!("job_staging:{}", job.id),
                        status: CheckStatus::Fail,
                        detail: format!(
                            "Custom staging '{}' DiskGuard failed: {err}",
                            custom_dir.display()
                        ),
                    }),
                }
            }
        }
    }

    // 5. Storage target: write + read-back small probe object under `_worm_probes` (#64, #70)
    let smb_pw = vault_snapshot.resolve("DB2WORM_SMB_PASSWORD");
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
                    // Use `.part` suffix so S3 Object Lock Compliance buckets skip lock headers and allow clean deletion (#102).
                    let probe_rel = join_rel(&probe_dir, &format!("doctor_{op_id}.txt.part"));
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
                let _ = backend.close().await;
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

    // 6. Secret presence check — ALL missing required secrets MUST report Fail, never Warn (#58, #64, #102, #125)!
    let mut missing_required_secrets = Vec::new();
    let check_env_missing = |env_name: &str, missing: &mut Vec<String>| {
        let trimmed = env_name.trim();
        if !trimmed.is_empty() && !vault_snapshot.source_for(trimmed).is_configured() {
            missing.push(trimmed.to_string());
        }
    };
    if cfg.encrypt_archives && (enabled_legacy_dbs > 0 || enabled_jobs == 0) {
        check_env_missing("DB2WORM_7Z_PASSWORD", &mut missing_required_secrets);
    }
    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        if job.compression.encrypt {
            let env_name = if job.compression.password_env.trim().is_empty() {
                "DB2WORM_7Z_PASSWORD"
            } else {
                job.compression.password_env.trim()
            };
            check_env_missing(env_name, &mut missing_required_secrets);
        }
    }
    for task in cfg.restore_tasks.iter().filter(|t| t.enabled) {
        let linked_job = task
            .source_job_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|jid| cfg.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(jid)));
        if let Some(job) = linked_job {
            if job.compression.encrypt {
                let env_name = if job.compression.password_env.trim().is_empty() {
                    "DB2WORM_7Z_PASSWORD"
                } else {
                    job.compression.password_env.trim()
                };
                check_env_missing(env_name, &mut missing_required_secrets);
            }
        } else if cfg.encrypt_archives {
            check_env_missing("DB2WORM_7Z_PASSWORD", &mut missing_required_secrets);
        }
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
            check_env_missing(ak_env, &mut missing_required_secrets);
            check_env_missing(sk_env, &mut missing_required_secrets);
        } else if cfg.storage.smb_unc.is_some() {
            check_env_missing("DB2WORM_SMB_PASSWORD", &mut missing_required_secrets);
        }
    }
    if let Some(ref smtp) = cfg.notify.smtp
        && !smtp.username.trim().is_empty()
        && smtp.password.is_none()
    {
        check_env_missing("DB2WORM_SMTP_PASSWORD", &mut missing_required_secrets);
    }
    for db in cfg.databases.iter().filter(|d| d.enabled) {
        if !db.windows_auth {
            let env_name = db
                .password_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("DB2WORM_DB_PASSWORD");
            check_env_missing(env_name, &mut missing_required_secrets);
        }
    }
    for conn in cfg.connections.iter().filter(|c| c.enabled) {
        if !conn.windows_auth {
            let env_name = conn
                .password_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("DB2WORM_DB_PASSWORD");
            check_env_missing(env_name, &mut missing_required_secrets);
        }
    }
    missing_required_secrets.sort();
    missing_required_secrets.dedup();
    if !missing_required_secrets.is_empty() {
        checks.push(DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Fail,
            detail: format!(
                "Missing or blank required secret(s) (env or Secret Vault): {}",
                missing_required_secrets.join(", ")
            ),
        });
    } else {
        checks.push(DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Ok,
            detail: "All required secrets are configured via env or encrypted Secret Vault (values redacted)"
                .to_string(),
        });
    }

    // 7. Live per-database, multi-server connection, job DBs & standby restore-task checks (#64, #102, #125)
    for db in cfg.databases.iter().filter(|d| d.enabled) {
        checks.push(check_database_target(db, cfg.mode, &cfg.data_dir, &vault_snapshot).await);
    }
    let mut conn_status: HashMap<String, CheckStatus> = HashMap::new();
    for conn in cfg.connections.iter().filter(|c| c.enabled) {
        let chk = check_connection_target(conn, &vault_snapshot).await;
        conn_status.insert(conn.id.trim().to_ascii_lowercase(), chk.status.clone());
        checks.push(chk);
    }
    // Check explicitly selected databases for enabled `[[jobs]]` when their connection is online (#125).
    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        let cid = job.connection_id.trim().to_ascii_lowercase();
        let Some(conn) = cfg
            .connections
            .iter()
            .find(|c| c.id.trim().to_ascii_lowercase() == cid && c.enabled)
        else {
            continue;
        };
        if conn_status.get(&cid) != Some(&CheckStatus::Ok) {
            continue;
        }
        if job.selection_mode == DatabaseSelectionMode::Selected {
            for db_name in &job.selected_databases {
                let target = conn.to_database_target(db_name, &job.options);
                let mut db_chk =
                    check_database_target(&target, cfg.mode, &cfg.data_dir, &vault_snapshot).await;
                db_chk.name = format!("job_db:{}:{}", job.id, db_name);
                checks.push(db_chk);
            }
        }
    }
    for task in cfg.restore_tasks.iter().filter(|t| t.enabled) {
        let cid = task.target_connection_id.trim().to_ascii_lowercase();
        let target_conn = cfg
            .connections
            .iter()
            .find(|c| c.id.trim().to_ascii_lowercase() == cid && c.enabled);
        let mut issues = Vec::new();
        if target_conn.is_none() {
            issues.push(format!(
                "target connection '{}' missing or disabled",
                task.target_connection_id
            ));
        } else if conn_status.get(&cid) == Some(&CheckStatus::Fail) {
            issues.push(format!(
                "target connection '{}' failed live connectivity check (see conn:{})",
                task.target_connection_id, task.target_connection_id
            ));
        }
        if !task.source_worm_subdir.trim().is_empty()
            && let Err(err) = normalize_rel_path(&task.source_worm_subdir)
        {
            issues.push(format!(
                "invalid source_worm_subdir '{}': {err}",
                task.source_worm_subdir
            ));
        }
        if let Some(ref reloc) = task.relocate_data_dir
            && reloc.to_string_lossy().trim().is_empty()
        {
            issues.push("relocate_data_dir is set to a blank string".to_string());
        }
        if !issues.is_empty() {
            checks.push(DoctorCheck {
                name: format!("restore_task:{}", task.id),
                status: CheckStatus::Fail,
                detail: issues.join("; "),
            });
        } else {
            let checkdb_note = if task.verify_checkdb {
                task.checkdb_hour_utc.map_or_else(
                    || "verify_checkdb=on (after FULL)".to_string(),
                    |h| format!("verify_checkdb=on ({h:02}:00 UTC)"),
                )
            } else {
                "verify_checkdb=off".to_string()
            };
            checks.push(DoctorCheck {
                name: format!("restore_task:{}", task.id),
                status: CheckStatus::Ok,
                detail: format!(
                    "Target connection '{}' online (source='{}', mode={:?}, {checkdb_note})",
                    task.target_connection_id, task.source_database, task.restore_mode
                ),
            });
        }
    }

    let passed = checks.iter().all(|c| c.status != CheckStatus::Fail);
    DoctorReport {
        operation_id: op_id,
        passed,
        checks,
    }
}

async fn check_database_target(
    db: &DatabaseTargetConfig,
    mode: OperatingMode,
    data_dir: &std::path::Path,
    vault: &SecretVault,
) -> DoctorCheck {
    let check_name = format!("db:{}", db.name);
    match db.engine {
        DatabaseEngine::MsSql => {
            let mut opts = crate::producers::ProducerExecutionOptions::from_legacy_target(db);
            opts.secrets_data_dir = Some(data_dir.to_path_buf());
            let producer = MsSqlBackupProducer::with_options(db.clone(), opts);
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
            let password = match db
                .password_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(env_name) => match vault.resolve(env_name) {
                    Some(secret) => Some(secret),
                    None => {
                        return DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "Missing PostgreSQL password '{env_name}' (env or Secret Vault)"
                            ),
                        };
                    }
                },
                None => vault.resolve("DB2WORM_DB_PASSWORD"),
            };
            let mut pg_cfg = PgConfig::new(
                db.host.clone(),
                port,
                db.username
                    .clone()
                    .unwrap_or_else(|| "postgres".to_string()),
                password,
            );
            pg_cfg.command_timeout_secs = 10;
            pg_cfg.ca_cert_path = db.ca_cert_path.clone();
            if pg_cfg.ca_cert_path.is_some() {
                pg_cfg.ssl_mode = "verify-ca".to_string();
            }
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
            // Verify real authentication + database presence via `psql` when available (#102).
            match discover_postgres_databases(&pg_cfg).await {
                Ok(dbs) => {
                    if let Some(found) = dbs.iter().find(|d| d.name.eq_ignore_ascii_case(&db.name))
                    {
                        DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Ok,
                            detail: format!(
                                "PostgreSQL authenticated & database '{}' online ({} MiB, {ver})",
                                found.name,
                                found.size_bytes / (1024 * 1024)
                            ),
                        }
                    } else {
                        DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "PostgreSQL authenticated, but database '{}' was not found ({ver})",
                                db.name
                            ),
                        }
                    }
                }
                Err(PgError::ToolNotFound(_)) => {
                    let addr = format!("{}:{port}", db.host.trim());
                    match tokio::time::timeout(
                        Duration::from_secs(5),
                        tokio::net::TcpStream::connect(&addr),
                    )
                    .await
                    {
                        Ok(Ok(_)) => DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Warn,
                            detail: format!(
                                "PostgreSQL TCP reachable at {addr} ({ver}), but `psql` is not installed to verify credentials"
                            ),
                        },
                        Ok(Err(err)) => DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Fail,
                            detail: format!("Cannot reach PostgreSQL at {addr}: {err}"),
                        },
                        Err(_) => DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "Timed out connecting to PostgreSQL at {addr} after 5s"
                            ),
                        },
                    }
                }
                Err(err) => DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!("PostgreSQL authentication/discovery failed: {err}"),
                },
            }
        }
    }
}

async fn check_connection_target(conn: &DbmsConnectionConfig, vault: &SecretVault) -> DoctorCheck {
    let check_name = format!("conn:{}", conn.id);
    match conn.engine {
        DatabaseEngine::MsSql => {
            let auth = if conn.windows_auth {
                MsSqlAuth::WindowsIntegrated
            } else {
                let user = conn.username.as_deref().unwrap_or("").trim().to_string();
                if user.is_empty() {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: "SQL Login selected but username is empty".to_string(),
                    };
                }
                let pw = match conn
                    .password_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(env_name) => match vault.resolve(env_name) {
                        Some(secret) => secret,
                        None => {
                            return DoctorCheck {
                                name: check_name,
                                status: CheckStatus::Fail,
                                detail: format!(
                                    "Missing MS SQL password '{env_name}' (env or Secret Vault)"
                                ),
                            };
                        }
                    },
                    None => match vault.resolve("DB2WORM_DB_PASSWORD") {
                        Some(secret) => secret,
                        None => {
                            return DoctorCheck {
                                name: check_name,
                                status: CheckStatus::Fail,
                                detail: "Missing password_env (and DB2WORM_DB_PASSWORD is unset)"
                                    .to_string(),
                            };
                        }
                    },
                };
                MsSqlAuth::SqlLogin {
                    username: user,
                    password: pw,
                }
            };
            let mut ms_cfg = MsSqlConfig {
                host: conn.host.clone(),
                port: conn.port,
                instance_name: conn.instance_name.clone(),
                auth,
                encrypt_connection: conn.encrypt_connection,
                trust_server_certificate: conn.trust_server_certificate,
                ca_cert_path: conn.ca_cert_path.clone(),
                hostname_in_certificate: None,
                connect_timeout_secs: 5,
                metadata_timeout_secs: 10,
                backup_timeout_secs: 30,
            };
            if ms_cfg.port.is_none() && ms_cfg.instance_name.is_none() {
                ms_cfg.port = Some(db2worm_db_mssql::DEFAULT_MSSQL_PORT);
            }
            match MsSqlClient::connect(&ms_cfg).await {
                Ok(mut client) => match client.discover_databases().await {
                    Ok(dbs) => DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Ok,
                        detail: format!(
                            "MS SQL connection '{}' online ({} user database(s))",
                            conn.name,
                            dbs.len()
                        ),
                    },
                    Err(err) => DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("MS SQL discovery failed: {err}"),
                    },
                },
                Err(err) => DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!("MS SQL connection/login failed: {err}"),
                },
            }
        }
        DatabaseEngine::PostgreSql => {
            let port = conn.port.unwrap_or(DEFAULT_POSTGRES_PORT);
            let password = match conn
                .password_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(env_name) => match vault.resolve(env_name) {
                    Some(secret) => Some(secret),
                    None => {
                        return DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "Missing PostgreSQL password '{env_name}' (env or Secret Vault)"
                            ),
                        };
                    }
                },
                None => vault.resolve("DB2WORM_DB_PASSWORD"),
            };
            let mut pg_cfg = PgConfig::new(
                conn.host.clone(),
                port,
                conn.username
                    .clone()
                    .unwrap_or_else(|| "postgres".to_string()),
                password,
            );
            pg_cfg.command_timeout_secs = 10;
            pg_cfg.ca_cert_path = conn.ca_cert_path.clone();
            if !conn.encrypt_connection {
                pg_cfg.ssl_mode = "disable".to_string();
            } else if pg_cfg.ca_cert_path.is_some() {
                pg_cfg.ssl_mode = "verify-ca".to_string();
            }
            match discover_postgres_databases(&pg_cfg).await {
                Ok(dbs) => DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Ok,
                    detail: format!(
                        "PostgreSQL connection '{}' online ({} user database(s))",
                        conn.name,
                        dbs.len()
                    ),
                },
                Err(err) => DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!("PostgreSQL connection/discovery failed: {err}"),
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

        // Regression test for #102: doctor audits multi-server connections, jobs, restore_tasks & SMTP secrets!
        let mut ms_cfg = DaemonConfig {
            data_dir: dir.path().join("data_ms"),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            encrypt_archives: false,
            ..Default::default()
        };
        ms_cfg.storage.local_path = Some(dir.path().join("nas_ms"));
        ms_cfg.storage.smb_unc = None;
        ms_cfg.connections.push(DbmsConnectionConfig {
            id: "sql-primary".to_string(),
            name: "Primary SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1),
            instance_name: None,
            windows_auth: false,
            username: Some("sa".to_string()),
            password_env: Some("DB2WORM_MISSING_CONN_PW".to_string()),
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        ms_cfg.jobs.push(crate::jobs::BackupJobConfig {
            id: "erp-daily".to_string(),
            name: "ERP Daily".to_string(),
            enabled: true,
            connection_id: "sql-primary".to_string(),
            ..Default::default()
        });
        ms_cfg.jobs[0].compression.encrypt = true;
        ms_cfg.jobs[0].compression.password_env = "DB2WORM_MISSING_JOB_PW".to_string();
        ms_cfg
            .restore_tasks
            .push(crate::jobs::RestoreMirrorTaskConfig {
                id: "standby-1".to_string(),
                name: "Standby Mirror".to_string(),
                enabled: true,
                target_connection_id: "sql-primary".to_string(),
                ..Default::default()
            });
        ms_cfg.notify.smtp = Some(db2worm_notify::SmtpConfig {
            host: "smtp.example.test".to_string(),
            port: 587,
            username: "alerts@example.test".to_string(),
            password: None,
            from: "alerts@example.test".to_string(),
            to: vec!["ops@example.test".to_string()],
            tls_mode: db2worm_notify::SmtpTlsMode::Auto,
        });
        let ms_rep = run_doctor(&ms_cfg, Locale::En).await;
        assert!(!ms_rep.passed);
        assert!(ms_rep.checks.iter().any(|c| c.name == "config"
            && c.status == CheckStatus::Ok
            && c.detail.contains("1 enabled job")));
        assert!(ms_rep.checks.iter().any(|c| c.name == "job:erp-daily"));
        assert!(
            ms_rep
                .checks
                .iter()
                .any(|c| c.name == "conn:sql-primary" && c.status == CheckStatus::Fail)
        );
        // Because conn:sql-primary failed live connectivity, restore_task:standby-1 MUST also Fail (#125)!
        assert!(
            ms_rep
                .checks
                .iter()
                .any(|c| c.name == "restore_task:standby-1" && c.status == CheckStatus::Fail)
        );
        let secrets_chk = ms_rep.checks.iter().find(|c| c.name == "secrets").unwrap();
        assert_eq!(secrets_chk.status, CheckStatus::Fail);
        assert!(secrets_chk.detail.contains("DB2WORM_MISSING_CONN_PW"));
        assert!(secrets_chk.detail.contains("DB2WORM_MISSING_JOB_PW"));
        assert!(secrets_chk.detail.contains("DB2WORM_SMTP_PASSWORD"));

        // Corrupt Secret Vault MUST fail doctor explicitly instead of being silently ignored (#125).
        std::fs::create_dir_all(&ms_cfg.data_dir).unwrap();
        std::fs::write(vault_file_path(&ms_cfg.data_dir), "{corrupt-vault").unwrap();
        let corrupt_rep = run_doctor(&ms_cfg, Locale::En).await;
        assert!(
            corrupt_rep
                .checks
                .iter()
                .any(|c| c.name == "secret_vault" && c.status == CheckStatus::Fail)
        );
    }
}
