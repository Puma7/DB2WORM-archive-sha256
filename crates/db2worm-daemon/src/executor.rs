use std::path::PathBuf;
use std::sync::Mutex;

use chrono::Utc;
use db2worm_archiver::{ArchiveFormatKind, SevenZipArchiver, SevenZipConfig};
use db2worm_catalog::CatalogStore;
use db2worm_core::{
    AuditEvent, BackupKind, DatabaseEngine, DiskGuardConfig, OperationId, WormProtectionLevel,
};
use db2worm_notify::{
    AlertDecision, AlertState, NotificationMessage, Notifier, ProblemKey,
    plan_scoped_alert_transition,
};
use serde::Serialize;
use tracing::{error, info, warn};

use crate::config::DaemonConfig;
use crate::jobs::{
    ArchiveFormat, BrokenChainBehavior, CompressionPriority, DbmsConnectionConfig,
    SqlServerCompressionMode,
};
use crate::pipeline::{
    LiveRestoreVerifier, PipelineError, PipelineExecutionOptions, check_network_gate,
    execute_automated_restore_test_with_timelines, execute_backup_pipeline_with_options,
    open_configured_storage, replay_pending_uploads_for_source,
};
use crate::producers::{
    LiveDbRestoreVerifier, LiveStandbyExecutor, ProducerExecutionOptions,
    build_producer_with_options, build_source_id, cleanup_mssql_msdb_history_with_data_dir,
};
use crate::scheduler::{ScheduledAction, validate_action_for_mode};
use crate::standby::{
    StandbyPromoteSummary, StandbyTaskRunSummary, execute_standby_task_with_executor_opt,
    promote_standby_task_with_executor,
};

/// Per-job execution overrides threaded end-to-end from `BackupJobConfig` (#88, #89).
#[derive(Debug, Clone)]
pub struct JobExecutionOptions {
    pub operation_id: Option<OperationId>,
    pub alert_scope_prefix: Option<String>,
    pub archive_format: ArchiveFormat,
    pub compression_level: u8,
    pub compression_priority: CompressionPriority,
    pub extra_7z_switches: Vec<String>,
    pub filename_template: Option<String>,
    pub job_id_slug: Option<String>,
    pub host_label: Option<String>,
    pub archive_password_env: String,
    pub staging_root_override: Option<PathBuf>,
    pub local_backup_copy_dir: Option<PathBuf>,
    pub subfolder_per_database: bool,
    pub encrypt_connection: bool,
    pub mssql_checksum: bool,
    pub mssql_verify_after_backup: bool,
    pub mssql_sql_compression: Option<SqlServerCompressionMode>,
    pub force_copy_only: bool,
    pub ignore_offline_databases: bool,
    pub broken_chain_behavior: BrokenChainBehavior,
    pub before_backup_sql: Option<String>,
    pub after_backup_sql: Option<String>,
    pub notify_on_failure: bool,
}

impl Default for JobExecutionOptions {
    fn default() -> Self {
        Self {
            operation_id: None,
            alert_scope_prefix: None,
            archive_format: ArchiveFormat::SevenZip,
            compression_level: 3,
            compression_priority: CompressionPriority::BelowNormal,
            extra_7z_switches: Vec::new(),
            filename_template: None,
            job_id_slug: None,
            host_label: None,
            archive_password_env: "DB2WORM_7Z_PASSWORD".to_string(),
            staging_root_override: None,
            local_backup_copy_dir: None,
            subfolder_per_database: true,
            encrypt_connection: true,
            mssql_checksum: true,
            mssql_verify_after_backup: true,
            mssql_sql_compression: None,
            force_copy_only: false,
            ignore_offline_databases: false,
            broken_chain_behavior: BrokenChainBehavior::GenerateWarning,
            before_backup_sql: None,
            after_backup_sql: None,
            notify_on_failure: true,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionRunSummary {
    pub operation_id: OperationId,
    pub action: ScheduledAction,
    pub succeeded_dbs: Vec<String>,
    pub failed_dbs: Vec<(String, String)>,
    pub preflight_warnings: Vec<String>,
    pub alert_decision: String,
    pub dead_man_pinged: bool,
}

fn pipeline_error_code(err: &PipelineError) -> &'static str {
    match err {
        PipelineError::PreflightBlocked(_) | PipelineError::Tailscale(_) => "E_NETWORK_GATE",
        PipelineError::InsufficientStagingDisk { .. } => "E_STAGING_DISK",
        PipelineError::InvalidStorageConfig(_) => "E_STORAGE_CONFIG",
        PipelineError::MissingArchivePassword => "E_MISSING_7Z_PASSWORD",
        PipelineError::UnencryptedArchiveRejected => "E_UNENCRYPTED_ARCHIVE",
        PipelineError::Producer(_) => "E_PRODUCER",
        PipelineError::DatabaseSkippedOffline(_) => "I_SKIPPED_OFFLINE",
        PipelineError::RemoteVerificationFailed(_) => "E_REMOTE_VERIFY",
        PipelineError::Archiver(_) => "E_ARCHIVER",
        PipelineError::Storage(_) => "E_STORAGE_IO",
        PipelineError::Catalog(_) => "E_CATALOG",
        PipelineError::Restore(_) => "E_RESTORE",
        PipelineError::Core(_) => "E_CORE",
        PipelineError::Io(_) => "E_IO",
    }
}

/// Persisted WORM probe state per target so protection badges reflect actual observed probes (#29).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WormProbeState {
    pub target_id: String,
    pub observed_level: WormProtectionLevel,
    pub probed_at_utc: chrono::DateTime<Utc>,
}

fn load_worm_probe_map(
    path: &std::path::Path,
) -> std::collections::BTreeMap<String, WormProbeState> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return std::collections::BTreeMap::new();
    };
    if let Ok(map) =
        serde_json::from_str::<std::collections::BTreeMap<String, WormProbeState>>(&raw)
    {
        return map;
    }
    if let Ok(single) = serde_json::from_str::<WormProbeState>(&raw) {
        let mut map = std::collections::BTreeMap::new();
        map.insert(single.target_id.clone(), single);
        return map;
    }
    std::collections::BTreeMap::new()
}

pub fn load_observed_worm_level(
    data_dir: &std::path::Path,
    target_id: &str,
) -> WormProtectionLevel {
    let path = data_dir.join("worm_probe_state.json");
    load_worm_probe_map(&path)
        .get(target_id)
        .map_or(WormProtectionLevel::Standard, |s| s.observed_level)
}

pub fn save_observed_worm_level(
    data_dir: &std::path::Path,
    target_id: &str,
    level: WormProtectionLevel,
) {
    let _ = std::fs::create_dir_all(data_dir);
    let path = data_dir.join("worm_probe_state.json");
    let mut map = load_worm_probe_map(&path);
    map.insert(
        target_id.to_string(),
        WormProbeState {
            target_id: target_id.to_string(),
            observed_level: level,
            probed_at_utc: Utc::now(),
        },
    );
    if let Ok(json) = serde_json::to_string_pretty(&map) {
        let tmp = data_dir.join(format!(".worm_probe_state.{}.tmp", OperationId::new()));
        let write_ok = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        if write_ok.is_ok() {
            let _ = db2worm_core::atomic_replace_file(&tmp, &path);
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

/// Estimates staging size for `database_name` from the latest active FULL backup directly in SQLite
/// (immune to the 32-row general history cap when frequent LOGs run, #31, #98).
fn estimate_db_size_from_catalog(
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    source_id: Option<&str>,
) -> u64 {
    let Ok(cat) = catalog.lock() else {
        return 0;
    };
    if let Ok(Some(full_size)) = cat.latest_full_original_size(database_name, source_id) {
        return full_size;
    }
    if source_id.is_some()
        && let Ok(Some(full_size)) = cat.latest_full_original_size(database_name, None)
    {
        return full_size;
    }
    let Ok(rows) = cat.list_backups(Some(database_name), 32) else {
        return 0;
    };
    rows.iter()
        .map(|r| r.manifest.original_size_bytes)
        .max()
        .unwrap_or(0)
}

/// Executes a scheduled or operator-triggered action across all enabled databases.
/// Enforces `OperatingMode` invariants (#25), Tailscale gate before storage (#70), alerts on 0 enabled DBs (#63),
/// replays pending interrupted LOG uploads (#20), estimates live staging size (#31), and commits alert state
/// only after delivery succeeds (#34).
pub async fn execute_scheduled_action(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    action: ScheduledAction,
) -> ActionRunSummary {
    execute_scheduled_action_with_options(cfg, catalog, action, false).await
}

/// Internal entrypoint allowing the guided 3-step cutover coordinator (#7) to run regular FULL & first LOG
/// while `cfg.mode` is still `OperatingMode::Test` before flipping to `Production`.
pub async fn execute_scheduled_action_with_options(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    action: ScheduledAction,
    allow_cutover_override: bool,
) -> ActionRunSummary {
    execute_scheduled_action_with_job_options(
        cfg,
        catalog,
        action,
        allow_cutover_override,
        &JobExecutionOptions::default(),
    )
    .await
}

/// Full execution entrypoint honoring all `JobExecutionOptions` (format, switches, custom password env,
/// staging override, secondary local folder, SQL hooks, per-job alert scoping, and parent `OperationId`, #88, #89).
pub async fn execute_scheduled_action_with_job_options(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    action: ScheduledAction,
    allow_cutover_override: bool,
    job_opts: &JobExecutionOptions,
) -> ActionRunSummary {
    let op_id = job_opts.operation_id.unwrap_or_default();
    let mut succeeded_dbs = Vec::new();
    let mut failed_dbs: Vec<(String, String)> = Vec::new();
    let mut problem_keys: Vec<ProblemKey> = Vec::new();
    let mut preflight_warnings: Vec<String> = Vec::new();
    let action_scope = match job_opts.alert_scope_prefix.as_deref() {
        Some(prefix) if !prefix.trim().is_empty() => format!("{prefix}:{action:?}"),
        _ => format!("{action:?}"),
    };

    // Enforce Test-mode isolation in the shared execution layer BEFORE touching storage or DB (#25)!
    if !allow_cutover_override && let Err(reason) = validate_action_for_mode(cfg.mode, action) {
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "executor.mode_guard",
                "E_MODE_BLOCKED",
                reason,
            ));
        }
        return finalize_with_notify_opts(
            cfg,
            op_id,
            action,
            &action_scope,
            succeeded_dbs,
            vec![("mode".to_string(), reason.to_string())],
            vec![ProblemKey::new("mode", &action_scope, "E_MODE_BLOCKED")],
            preflight_warnings,
            job_opts.notify_on_failure,
        )
        .await;
    }

    let enabled_dbs: Vec<_> = cfg
        .databases
        .iter()
        .filter(|d| d.enabled)
        .cloned()
        .collect();
    if enabled_dbs.is_empty() {
        // Zero enabled databases MUST go through the normal alert path, never silent `healthy_noop` (#63)!
        let msg =
            "No enabled databases configured under `[[databases]]` in db2worm.toml.".to_string();
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "executor.config",
                "E_NO_DATABASES",
                msg.clone(),
            ));
        }
        return finalize_with_notify_opts(
            cfg,
            op_id,
            action,
            &action_scope,
            succeeded_dbs,
            vec![("*".to_string(), msg)],
            vec![ProblemKey::new("*", &action_scope, "E_NO_DATABASES")],
            preflight_warnings,
            job_opts.notify_on_failure,
        )
        .await;
    }

    // If this action applies to zero configured databases (e.g. LOG/DIFF on PostgreSQL-only),
    // skip cleanly without touching alert state or pinging the heartbeat (#17)!
    let applicable_dbs: Vec<_> = enabled_dbs
        .iter()
        .filter(|db| {
            !(db.engine == DatabaseEngine::PostgreSql
                && matches!(action, ScheduledAction::Diff | ScheduledAction::Log))
        })
        .cloned()
        .collect();
    if applicable_dbs.is_empty() {
        return ActionRunSummary {
            operation_id: op_id,
            action,
            succeeded_dbs,
            failed_dbs,
            preflight_warnings,
            alert_decision: "skipped_inapplicable".to_string(),
            dead_man_pinged: false,
        };
    }

    let smb_pw = crate::secrets::resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD");
    let pw_env_name = if job_opts.archive_password_env.trim().is_empty() {
        "DB2WORM_7Z_PASSWORD"
    } else {
        job_opts.archive_password_env.trim()
    };
    let archive_pw = if cfg.encrypt_archives {
        if job_opts.archive_format == ArchiveFormat::None {
            let msg = "encrypt_archives = true cannot be combined with archive_format = none — aborting to prevent plaintext WORM upload (#89)".to_string();
            if let Ok(cat) = catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "executor.preflight",
                    "E_UNENCRYPTED_ARCHIVE",
                    msg.clone(),
                ));
            }
            return finalize_with_notify_opts(
                cfg,
                op_id,
                action,
                &action_scope,
                succeeded_dbs,
                vec![("encryption".to_string(), msg)],
                vec![ProblemKey::new(
                    "encryption",
                    &action_scope,
                    "E_UNENCRYPTED_ARCHIVE",
                )],
                preflight_warnings,
                job_opts.notify_on_failure,
            )
            .await;
        }
        match crate::secrets::resolve_secret(&cfg.data_dir, pw_env_name) {
            Some(secret) => Some(secret),
            None => {
                let msg = format!(
                    "encrypt_archives = true, but {pw_env_name} is unset or blank (set env var or save in Settings -> Secret Vault) — aborting to prevent plaintext WORM upload"
                );
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "executor.preflight",
                        "E_MISSING_7Z_PASSWORD",
                        msg.clone(),
                    ));
                }
                return finalize_with_notify_opts(
                    cfg,
                    op_id,
                    action,
                    &action_scope,
                    succeeded_dbs,
                    vec![("encryption".to_string(), msg)],
                    vec![ProblemKey::new(
                        "encryption",
                        &action_scope,
                        "E_MISSING_7Z_PASSWORD",
                    )],
                    preflight_warnings,
                    job_opts.notify_on_failure,
                )
                .await;
            }
        }
    } else {
        None
    };

    // Network pre-flight gate MUST run BEFORE opening storage connections (#70)!
    match check_network_gate(cfg).await {
        Ok(report) => {
            preflight_warnings = report.warnings;
            if !preflight_warnings.is_empty()
                && let Ok(cat) = catalog.lock()
            {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "network_gate.warning",
                    preflight_warnings.join("; "),
                ));
            }
            // Alert proactively if a Tailscale node key is expiring soon (#70), and CLEAR the
            // `tailscale.preflight` alert scope when healthy so DMS is never stuck forever (#118)!
            let expiry_warnings: Vec<String> = preflight_warnings
                .iter()
                .filter(|w| w.contains("expires in"))
                .cloned()
                .collect();
            if !expiry_warnings.is_empty() {
                dispatch_preflight_warning_alert(cfg, op_id, &expiry_warnings).await;
            } else {
                clear_preflight_warning_alert(cfg, op_id).await;
            }
        }
        Err(err) => {
            let msg = format!("Network pre-flight gate blocked backup: {err}");
            if let Ok(cat) = catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "executor.network_gate",
                    "E_NETWORK_GATE",
                    msg.clone(),
                ));
            }
            return finalize_with_notify_opts(
                cfg,
                op_id,
                action,
                &action_scope,
                succeeded_dbs,
                vec![("network_gate".to_string(), msg)],
                vec![ProblemKey::new(
                    "network_gate",
                    &action_scope,
                    "E_NETWORK_GATE",
                )],
                preflight_warnings,
                job_opts.notify_on_failure,
            )
            .await;
        }
    }

    let archiver: Option<SevenZipArchiver> = if job_opts.archive_format == ArchiveFormat::None
        && action != ScheduledAction::RestoreTest
    {
        None
    } else {
        let sz_res = SevenZipConfig::discover().and_then(|mut sz| {
            sz.format = match job_opts.archive_format {
                ArchiveFormat::Zip => ArchiveFormatKind::Zip,
                ArchiveFormat::SevenZip | ArchiveFormat::None => ArchiveFormatKind::SevenZip,
            };
            sz.compression_level = job_opts.compression_level.min(9);
            sz.low_priority = matches!(
                job_opts.compression_priority,
                CompressionPriority::Low | CompressionPriority::BelowNormal
            );
            sz.extra_switches = job_opts.extra_7z_switches.clone();
            SevenZipArchiver::new(sz)
        });
        match sz_res {
            Ok(a) => Some(a),
            Err(_) if action == ScheduledAction::RestoreTest => {
                // Allow raw unarchived (`ArchiveFormat::None`) restore tests even if 7-Zip isn't installed;
                // encrypted/compressed `.7z`/`.zip` timelines will report `E_ARCHIVER` cleanly (#115).
                None
            }
            Err(err) => {
                let msg = format!("7-Zip unavailable: {err}");
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "executor.preflight",
                        "E_7ZIP",
                        msg.clone(),
                    ));
                }
                return finalize_with_notify_opts(
                    cfg,
                    op_id,
                    action,
                    &action_scope,
                    succeeded_dbs,
                    vec![("7-zip".to_string(), msg)],
                    vec![ProblemKey::new("7-zip", &action_scope, "E_7ZIP")],
                    preflight_warnings,
                    job_opts.notify_on_failure,
                )
                .await;
            }
        }
    };

    let backend = match open_configured_storage(cfg, smb_pw.as_ref()).await {
        Ok(b) => b,
        Err(err) => {
            let msg = format!("Storage connection failed: {err}");
            if let Ok(cat) = catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "executor.storage",
                    "E_STORAGE",
                    msg.clone(),
                ));
            }
            return finalize_with_notify_opts(
                cfg,
                op_id,
                action,
                &action_scope,
                succeeded_dbs,
                vec![("storage".to_string(), msg)],
                vec![ProblemKey::new("storage", &action_scope, "E_STORAGE")],
                preflight_warnings,
                job_opts.notify_on_failure,
            )
            .await;
        }
    };

    let disk_guard = DiskGuardConfig::default();
    let mut msdb_cleaned_instances: std::collections::HashSet<(
        String,
        Option<u16>,
        Option<String>,
    )> = std::collections::HashSet::new();
    let mut skipped_offline_count = 0usize;

    // Single WORM scan per RestoreTest batch instead of O(N) full scans (#126).
    let pre_scanned_timelines = if action == ScheduledAction::RestoreTest {
        match db2worm_restore::reconstruct_all_timelines(backend.as_ref(), &cfg.storage.subdir)
            .await
        {
            Ok(timelines) => Some(timelines),
            Err(err) => {
                let _ = backend.close().await;
                let msg = format!("Failed scanning WORM storage for restore test: {err}");
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "restore_test.scan",
                        "E_RESTORE",
                        msg.clone(),
                    ));
                }
                return finalize_with_notify_opts(
                    cfg,
                    op_id,
                    action,
                    &action_scope,
                    succeeded_dbs,
                    vec![("storage".to_string(), msg)],
                    vec![ProblemKey::new("storage", &action_scope, "E_RESTORE")],
                    preflight_warnings,
                    job_opts.notify_on_failure,
                )
                .await;
            }
        }
    } else {
        None
    };

    for db in &applicable_dbs {
        let source_id = build_source_id(db, &db.name);
        match action {
            ScheduledAction::RestoreTest => {
                let live_verifier = resolve_live_restore_verifier(
                    cfg,
                    db,
                    job_opts.encrypt_connection,
                    job_opts.job_id_slug.as_deref(),
                );
                match execute_automated_restore_test_with_timelines(
                    cfg,
                    backend.as_ref(),
                    archiver.as_ref(),
                    catalog,
                    &db.name,
                    Some(source_id.as_str()),
                    archive_pw.as_ref(),
                    live_verifier
                        .as_ref()
                        .map(|v| v as &dyn LiveRestoreVerifier),
                    pre_scanned_timelines.as_deref(),
                )
                .await
                {
                    Ok(rec) if rec.passed => {
                        info!(operation_id = %op_id, db = %db.name, secs = rec.duration_secs, "Automated restore test passed");
                        succeeded_dbs.push(db.name.clone());
                    }
                    Ok(rec) => {
                        failed_dbs.push((db.name.clone(), rec.summary));
                        problem_keys.push(ProblemKey::new(
                            &db.name,
                            &action_scope,
                            "E_RESTORE_UNVERIFIED",
                        ));
                    }
                    Err(err) => {
                        error!(operation_id = %op_id, db = %db.name, error = %err, "Automated restore test failed");
                        if let Ok(cat) = catalog.lock() {
                            let _ = cat.record_audit_event(&AuditEvent::failure(
                                op_id,
                                "restore_test.failed",
                                "E_RESTORE_TEST",
                                format!("{}: {err}", db.name),
                            ));
                        }
                        let code = pipeline_error_code(&err);
                        failed_dbs.push((db.name.clone(), err.to_string()));
                        problem_keys.push(ProblemKey::new(&db.name, &action_scope, code));
                    }
                }
            }
            ScheduledAction::FullCopyOnly
            | ScheduledAction::FullRegular
            | ScheduledAction::Diff
            | ScheduledAction::Log => {
                let (kind, copy_only) = match action {
                    ScheduledAction::FullCopyOnly => (BackupKind::Full, true),
                    ScheduledAction::FullRegular => (BackupKind::Full, job_opts.force_copy_only),
                    ScheduledAction::Diff => (BackupKind::Diff, false),
                    ScheduledAction::Log => (BackupKind::Log, job_opts.force_copy_only),
                    ScheduledAction::RestoreTest => unreachable!(),
                };

                let observed_worm = load_observed_worm_level(&cfg.data_dir, &cfg.storage.target_id);
                let estimated_bytes =
                    estimate_db_size_from_catalog(catalog, &db.name, Some(source_id.as_str()));
                // Replay any pending interrupted uploads for this DB/source — including `ArchiveFormat::None` (#20, #103, #115).
                if let Err(err) = replay_pending_uploads_for_source(
                    cfg,
                    archiver.as_ref(),
                    backend.as_ref(),
                    catalog,
                    Some(&db.name),
                    Some(source_id.as_str()),
                    archive_pw.as_ref(),
                    observed_worm,
                )
                .await
                {
                    let code = pipeline_error_code(&err);
                    error!(operation_id = %op_id, db = %db.name, error = %err, "Failed to replay pending upload segment");
                    failed_dbs.push((db.name.clone(), err.to_string()));
                    problem_keys.push(ProblemKey::new(&db.name, &action_scope, code));
                    continue;
                }

                let prod_opts = ProducerExecutionOptions {
                    encrypt_connection: job_opts.encrypt_connection,
                    checksum: job_opts.mssql_checksum,
                    verify_after_backup: job_opts.mssql_verify_after_backup,
                    sql_compression: job_opts
                        .mssql_sql_compression
                        .unwrap_or(if db.sql_compress {
                            SqlServerCompressionMode::Compress
                        } else {
                            SqlServerCompressionMode::DoNotCompress
                        }),
                    ignore_offline_databases: job_opts.ignore_offline_databases,
                    broken_chain_behavior: job_opts.broken_chain_behavior,
                    before_backup_sql: job_opts.before_backup_sql.clone(),
                    after_backup_sql: job_opts.after_backup_sql.clone(),
                    secrets_data_dir: Some(cfg.data_dir.clone()),
                    estimated_db_bytes: estimated_bytes,
                    disk_guard,
                };
                let producer = build_producer_with_options(db, prod_opts);
                let pipe_opts = PipelineExecutionOptions {
                    operation_id: Some(op_id),
                    staging_root_override: job_opts.staging_root_override.clone(),
                    archive_format: job_opts.archive_format,
                    filename_template: job_opts.filename_template.clone(),
                    job_id_slug: job_opts.job_id_slug.clone(),
                    host_label: job_opts
                        .host_label
                        .clone()
                        .or_else(|| Some(db.host.clone())),
                    subfolder_per_database: job_opts.subfolder_per_database,
                    local_backup_copy_dir: job_opts.local_backup_copy_dir.clone(),
                    preflight_already_verified: true,
                };
                let result = execute_backup_pipeline_with_options(
                    cfg,
                    producer.as_ref(),
                    archiver.as_ref(),
                    backend.as_ref(),
                    catalog,
                    &db.name,
                    kind,
                    copy_only,
                    estimated_bytes,
                    archive_pw.as_ref(),
                    observed_worm,
                    &disk_guard,
                    &pipe_opts,
                )
                .await;

                match result {
                    Err(PipelineError::DatabaseSkippedOffline(detail)) => {
                        skipped_offline_count += 1;
                        info!(operation_id = %op_id, db = %db.name, detail = %detail, "Skipped offline database");
                        if let Ok(cat) = catalog.lock() {
                            let _ = cat.record_audit_event(&AuditEvent::success(
                                op_id,
                                "backup.skipped_offline",
                                detail,
                            ));
                        }
                    }
                    Ok(outcome) => {
                        info!(
                            operation_id = %op_id,
                            db = %db.name,
                            archive = %outcome.remote_archive_path,
                            "Scheduled backup succeeded"
                        );
                        // Instance-wide msdb cleanup is decoupled from NAS retention and requires explicit opt-in (#36).
                        if matches!(action, ScheduledAction::FullRegular)
                            && db.engine == DatabaseEngine::MsSql
                            && let Some(msdb_days) = db.msdb_cleanup_retention_days
                            && msdb_days > 0
                        {
                            let instance_key = (
                                db.host.to_ascii_lowercase(),
                                db.port,
                                db.instance_name.as_deref().map(str::to_ascii_lowercase),
                            );
                            if msdb_cleaned_instances.insert(instance_key) {
                                match cleanup_mssql_msdb_history_with_data_dir(
                                    db,
                                    msdb_days,
                                    Some(&cfg.data_dir),
                                )
                                .await
                                {
                                    Ok(slices) if slices > 0 => info!(
                                        operation_id = %op_id,
                                        db = %db.name,
                                        msdb_days,
                                        slices,
                                        "Completed explicit weekly-slice msdb history cleanup"
                                    ),
                                    Ok(_) => {}
                                    Err(err) => warn!(
                                        operation_id = %op_id,
                                        db = %db.name,
                                        error = %err,
                                        "Best-effort msdb history cleanup skipped"
                                    ),
                                }
                            }
                        }
                        succeeded_dbs.push(db.name.clone());
                    }
                    Err(err) => {
                        error!(operation_id = %op_id, db = %db.name, error = %err, "Scheduled backup failed");
                        let code = pipeline_error_code(&err);
                        if let Ok(cat) = catalog.lock() {
                            let _ = cat.record_audit_event(&AuditEvent::failure(
                                op_id,
                                "backup.failed",
                                code,
                                format!("{}: {err}", db.name),
                            ));
                        }
                        failed_dbs.push((db.name.clone(), err.to_string()));
                        problem_keys.push(ProblemKey::new(&db.name, &action_scope, code));
                    }
                }
            }
        }
    }

    let _ = backend.close().await;

    // If every applicable database was skipped offline, do NOT emit a false ALL CLEAR recovery or ping DMS (#118)!
    if succeeded_dbs.is_empty() && failed_dbs.is_empty() && skipped_offline_count > 0 {
        return ActionRunSummary {
            operation_id: op_id,
            action,
            succeeded_dbs,
            failed_dbs,
            preflight_warnings,
            alert_decision: "skipped_offline".to_string(),
            dead_man_pinged: false,
        };
    }

    finalize_with_notify_opts(
        cfg,
        op_id,
        action,
        &action_scope,
        succeeded_dbs,
        failed_dbs,
        problem_keys,
        preflight_warnings,
        job_opts.notify_on_failure,
    )
    .await
}

fn hydrated_notify_config(cfg: &DaemonConfig) -> db2worm_notify::NotifyConfig {
    let mut notify_cfg = cfg.notify.clone();
    if let Some(ref mut smtp) = notify_cfg.smtp
        && smtp.password.is_none()
    {
        smtp.password = crate::secrets::resolve_secret(&cfg.data_dir, "DB2WORM_SMTP_PASSWORD");
    }
    notify_cfg
}

async fn dispatch_preflight_warning_alert(
    cfg: &DaemonConfig,
    op_id: OperationId,
    warnings: &[String],
) {
    let state_path = cfg.data_dir.join("daemon_alert_state.json");
    let cur = AlertState::load(&state_path).unwrap_or_default();
    let keys = vec![ProblemKey::new("tailscale", "preflight", "W_KEY_EXPIRING")];
    let (decision, next_state) = plan_scoped_alert_transition(
        &cur,
        "tailscale.preflight",
        &keys,
        cfg.notify.reminder_hours,
        Utc::now(),
    );
    if matches!(
        decision,
        AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. }
    ) && let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg))
    {
        let disp = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: "WARNING".to_string(),
                title: "DB2WORM Tailscale key expiry warning".to_string(),
                body: warnings.join("\n"),
            })
            .await;
        if !notifier.has_alert_channels() || disp.all_succeeded() {
            let _ = next_state.save(&state_path);
        }
    }
}

/// Clears any previously active `tailscale.preflight` key-expiry incident once preflight is healthy (#118).
async fn clear_preflight_warning_alert(cfg: &DaemonConfig, op_id: OperationId) {
    let state_path = cfg.data_dir.join("daemon_alert_state.json");
    let cur = AlertState::load(&state_path).unwrap_or_default();
    if !cur.scoped.contains_key("tailscale.preflight") {
        return;
    }
    let (decision, next_state) = plan_scoped_alert_transition(
        &cur,
        "tailscale.preflight",
        &[],
        cfg.notify.reminder_hours,
        Utc::now(),
    );
    let mut state_committed = true;
    if matches!(decision, AlertDecision::SendRecovery)
        && let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg))
    {
        let disp = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: "RECOVERY".to_string(),
                title: "ALL CLEAR: DB2WORM Tailscale key expiry resolved".to_string(),
                body: "Tailscale pre-flight no longer reports an expiring node key.".to_string(),
            })
            .await;
        if notifier.has_alert_channels() && !disp.all_succeeded() {
            state_committed = false;
        }
    }
    if state_committed {
        let _ = next_state.save(&state_path);
    }
}

#[allow(clippy::too_many_arguments)]
async fn finalize_with_notify(
    cfg: &DaemonConfig,
    op_id: OperationId,
    action: ScheduledAction,
    action_scope: &str,
    succeeded_dbs: Vec<String>,
    failed_dbs: Vec<(String, String)>,
    problem_keys: Vec<ProblemKey>,
    preflight_warnings: Vec<String>,
) -> ActionRunSummary {
    finalize_with_notify_opts(
        cfg,
        op_id,
        action,
        action_scope,
        succeeded_dbs,
        failed_dbs,
        problem_keys,
        preflight_warnings,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finalize_with_notify_opts(
    cfg: &DaemonConfig,
    op_id: OperationId,
    action: ScheduledAction,
    action_scope: &str,
    succeeded_dbs: Vec<String>,
    failed_dbs: Vec<(String, String)>,
    problem_keys: Vec<ProblemKey>,
    preflight_warnings: Vec<String>,
    notify_on_failure: bool,
) -> ActionRunSummary {
    let problems: Vec<String> = failed_dbs
        .iter()
        .map(|(db, err)| format!("[{db}] {err}"))
        .collect();

    let state_path = cfg.data_dir.join("daemon_alert_state.json");
    let current_state = AlertState::load(&state_path).unwrap_or_default();
    // Scope incidents per action using structured `ProblemKey`s (#17, #69) and commit ONLY after delivery (#34)!
    let (decision, next_state) = plan_scoped_alert_transition(
        &current_state,
        action_scope,
        &problem_keys,
        cfg.notify.reminder_hours,
        Utc::now(),
    );

    let decision_label = match &decision {
        AlertDecision::SendNewAlert { .. } => "send_new_alert",
        AlertDecision::SendReminder { .. } => "send_reminder",
        AlertDecision::SuppressDuplicate => "suppress_duplicate",
        AlertDecision::SendRecovery => "send_recovery",
        AlertDecision::HealthyNoOp => "healthy_noop",
    }
    .to_string();

    let mut dead_man_pinged = false;
    let mut state_committed = true;

    if let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg)) {
        if problems.is_empty() {
            // Only ping Dead-Man's-Switch when at least one DB succeeded AND no other scope has an unresolved incident (#17)!
            if !succeeded_dbs.is_empty() && next_state.scoped.is_empty() {
                match notifier.ping_dead_man_switch(op_id).await {
                    Ok(pinged) => dead_man_pinged = pinged,
                    Err(err) => {
                        warn!(operation_id = %op_id, error = %err, "Dead-man's-switch ping failed")
                    }
                }
            }
            if matches!(decision, AlertDecision::SendRecovery) {
                let disp = notifier
                    .dispatch_report(&NotificationMessage {
                        operation_id: op_id,
                        severity: "RECOVERY".to_string(),
                        title: format!("ALL CLEAR: DB2WORM {action:?} succeeded"),
                        body: format!(
                            "All {} database(s) succeeded: {}",
                            succeeded_dbs.len(),
                            succeeded_dbs.join(", ")
                        ),
                    })
                    .await;
                if notifier.has_alert_channels() && !disp.all_succeeded() {
                    warn!(operation_id = %op_id, errors = ?disp.errors, "Recovery delivery failed; deferring AlertState commit (#34)");
                    state_committed = false;
                }
            }
        } else if notify_on_failure
            && matches!(
                decision,
                AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. }
            )
        {
            let disp = notifier
                .dispatch_report(&NotificationMessage {
                    operation_id: op_id,
                    severity: "CRITICAL".to_string(),
                    title: format!("DB2WORM {action:?} failed ({} error(s))", problems.len()),
                    body: problems.join("\n"),
                })
                .await;
            if notifier.has_alert_channels() && !disp.all_succeeded() {
                warn!(operation_id = %op_id, errors = ?disp.errors, "Alert delivery failed; deferring AlertState commit so next run retries (#34)");
                state_committed = false;
            }
        }
    }

    if state_committed {
        let _ = next_state.save(&state_path);
    }

    ActionRunSummary {
        operation_id: op_id,
        action,
        succeeded_dbs,
        failed_dbs,
        preflight_warnings,
        alert_decision: decision_label,
        dead_man_pinged,
    }
}

/// Executes a named `BackupJobConfig` end-to-end: resolves its DBMS connection, optional dynamic
/// `AllNonSystem` database discovery, custom Before/After OS/SQL scripts, job-specific options
/// (staging dir, encryption, archive format, switches, COPY_ONLY, SQL compression, notifications),
/// and optional success alerts (#88, #89).
pub async fn execute_named_backup_job(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    job_id: &str,
    action: ScheduledAction,
) -> ActionRunSummary {
    execute_named_backup_job_with_op_id(cfg, catalog, job_id, action, OperationId::new()).await
}

/// Same as `execute_named_backup_job`, using an explicit coordinator-issued `OperationId` (#88).
pub async fn execute_named_backup_job_with_op_id(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    job_id: &str,
    action: ScheduledAction,
    op_id: OperationId,
) -> ActionRunSummary {
    execute_named_backup_job_with_options(cfg, catalog, job_id, action, op_id, false).await
}

/// Full named-job entrypoint supporting Guided Cutover (`allow_cutover_override = true` for `[[jobs]]`, #126)
/// and consistent `effective_action` alert scoping across early-exit & post-script recovery paths (#118).
pub async fn execute_named_backup_job_with_options(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    job_id: &str,
    action: ScheduledAction,
    op_id: OperationId,
    allow_cutover_override: bool,
) -> ActionRunSummary {
    let scope_prefix = format!("job:{}", job_id.trim().to_ascii_lowercase());
    let fallback_scope = format!("{scope_prefix}:{action:?}");

    let Some(job) = cfg
        .jobs
        .iter()
        .find(|j| j.id.eq_ignore_ascii_case(job_id.trim()))
        .cloned()
    else {
        let msg = format!("Backup job '{job_id}' not found in configuration.");
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "job.run",
                "E_JOB_NOT_FOUND",
                msg.clone(),
            ));
        }
        return finalize_with_notify(
            cfg,
            op_id,
            action,
            &fallback_scope,
            Vec::new(),
            vec![(job_id.to_string(), msg)],
            vec![ProblemKey::new(job_id, &fallback_scope, "E_JOB_NOT_FOUND")],
            Vec::new(),
        )
        .await;
    };

    // Compute `effective_action` BEFORE any early-exit alert scope so `copy_only` jobs never leave
    // stale `FullRegular` incidents stuck alongside `FullCopyOnly` (#118)!
    let effective_action = if job.options.copy_only
        && action == ScheduledAction::FullRegular
        && !allow_cutover_override
    {
        ScheduledAction::FullCopyOnly
    } else {
        action
    };
    let action_scope = format!("{scope_prefix}:{effective_action:?}");

    let notify_on_failure = job.notifications.notify_on_failure;
    let Some(conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&job.connection_id))
        .cloned()
    else {
        let msg = format!(
            "Backup job '{}' references missing DBMS connection '{}'.",
            job.name, job.connection_id
        );
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "job.run",
                "E_CONN_NOT_FOUND",
                msg.clone(),
            ));
        }
        return finalize_with_notify_opts(
            cfg,
            op_id,
            effective_action,
            &action_scope,
            Vec::new(),
            vec![(job.name.clone(), msg)],
            vec![ProblemKey::new(&job.id, &action_scope, "E_CONN_NOT_FOUND")],
            Vec::new(),
            notify_on_failure,
        )
        .await;
    };

    // Optional opted-in Before-Backup OS script
    if job.scripts.enabled
        && let Some(pre_script) = job
            .scripts
            .before_backup_script
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        && let Err(err) =
            crate::standby::run_custom_os_script(pre_script, job.scripts.timeout_secs).await
    {
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "job.pre_script",
                "E_PRE_SCRIPT",
                err.clone(),
            ));
        }
        return finalize_with_notify_opts(
            cfg,
            op_id,
            effective_action,
            &action_scope,
            Vec::new(),
            vec![(job.name.clone(), err)],
            vec![ProblemKey::new(&job.id, &action_scope, "E_PRE_SCRIPT")],
            Vec::new(),
            notify_on_failure,
        )
        .await;
    }

    // Resolve target database list (`AllNonSystem` dynamic discovery OR explicit `Selected` checklist).
    // Propagate discovery errors explicitly instead of silently falling back to stale lists (#89).
    let db_names = if job.selection_mode == crate::jobs::DatabaseSelectionMode::AllNonSystem {
        let probe_target = conn.to_database_target("master", &job.options);
        let prod_opts = ProducerExecutionOptions {
            encrypt_connection: conn.encrypt_connection,
            secrets_data_dir: Some(cfg.data_dir.clone()),
            ..ProducerExecutionOptions::from_legacy_target(&probe_target)
        };
        let discovered: Result<Vec<String>, String> = match conn.engine {
            DatabaseEngine::MsSql => {
                async {
                    let ms_cfg = crate::producers::MsSqlBackupProducer::with_options(
                        probe_target,
                        prod_opts,
                    )
                    .build_client_config()
                    .map_err(|e| e.to_string())?;
                    let mut client = db2worm_db_mssql::MsSqlClient::connect(&ms_cfg)
                        .await
                        .map_err(|e| format!("MS SQL connect failed during discovery: {e}"))?;
                    let found = client
                        .discover_databases()
                        .await
                        .map_err(|e| format!("MS SQL database discovery failed: {e}"))?;
                    Ok(found
                        .into_iter()
                        .filter(|d| {
                            let lower = d.name.to_ascii_lowercase();
                            let sys =
                                matches!(lower.as_str(), "master" | "model" | "msdb" | "tempdb");
                            let online_ok = !job.options.ignore_offline_databases
                                || d.state.eq_ignore_ascii_case("ONLINE");
                            !sys && online_ok
                        })
                        .map(|d| d.name)
                        .collect())
                }
                .await
            }
            DatabaseEngine::PostgreSql => {
                async {
                    let pg_cfg = crate::producers::PostgresBackupProducer::with_options(
                        probe_target,
                        prod_opts,
                    )
                    .build_pg_config()
                    .map_err(|e| e.to_string())?;
                    let found = db2worm_db_postgres::discover_postgres_databases(&pg_cfg)
                        .await
                        .map_err(|e| format!("PostgreSQL database discovery failed: {e}"))?;
                    Ok(found
                        .into_iter()
                        .filter(|d| !d.name.eq_ignore_ascii_case("postgres"))
                        .map(|d| d.name)
                        .collect())
                }
                .await
            }
        };
        match discovered {
            Ok(list) => list,
            Err(err) => {
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "job.discover",
                        "E_DISCOVER",
                        err.clone(),
                    ));
                }
                return finalize_with_notify_opts(
                    cfg,
                    op_id,
                    effective_action,
                    &action_scope,
                    Vec::new(),
                    vec![(job.name.clone(), err)],
                    vec![ProblemKey::new(&job.id, &action_scope, "E_DISCOVER")],
                    Vec::new(),
                    notify_on_failure,
                )
                .await;
            }
        }
    } else {
        job.selected_databases.clone()
    };

    let mut effective_cfg = cfg.clone();
    effective_cfg.encrypt_archives = job.compression.encrypt;
    if let Some(ref dms) = job.notifications.dead_man_switch_url
        && !dms.trim().is_empty()
    {
        effective_cfg.notify.dead_man_switch_url = Some(dms.clone());
    }
    effective_cfg.databases = db_names
        .iter()
        .map(|name| conn.to_database_target(name, &job.options))
        .collect();

    let job_opts = JobExecutionOptions {
        operation_id: Some(op_id),
        alert_scope_prefix: Some(scope_prefix),
        archive_format: job.compression.format,
        compression_level: job.compression.level,
        compression_priority: job.compression.priority,
        extra_7z_switches: job.compression.custom_7z_switches.clone(),
        filename_template: Some(job.compression.filename_template.clone()),
        job_id_slug: Some(job.id.clone()),
        host_label: Some(conn.host.clone()),
        archive_password_env: job.compression.password_env.clone(),
        staging_root_override: job.options.temp_staging_dir.clone(),
        local_backup_copy_dir: job.options.local_backup_copy_dir.clone(),
        subfolder_per_database: job.options.subfolder_per_database,
        encrypt_connection: conn.encrypt_connection,
        mssql_checksum: job.options.checksum,
        mssql_verify_after_backup: job.options.verify_after_backup,
        mssql_sql_compression: Some(job.options.sql_compression),
        force_copy_only: job.options.copy_only && !allow_cutover_override,
        ignore_offline_databases: job.options.ignore_offline_databases,
        broken_chain_behavior: job.options.broken_chain_behavior,
        before_backup_sql: if job.scripts.enabled {
            job.scripts.before_backup_sql.clone()
        } else {
            None
        },
        after_backup_sql: if job.scripts.enabled {
            job.scripts.after_backup_sql.clone()
        } else {
            None
        },
        notify_on_failure,
    };

    let mut summary = execute_scheduled_action_with_job_options(
        &effective_cfg,
        catalog,
        effective_action,
        allow_cutover_override,
        &job_opts,
    )
    .await;

    // Optional opted-in After-Backup OS script (runs ONLY when at least one DB succeeded, #89).
    // Clear any previously stuck `post_script` alert scope on recovery so DMS isn't blocked forever (#118)!
    let post_scope = format!("job:{}:post_script", job.id.to_ascii_lowercase());
    if !summary.succeeded_dbs.is_empty() {
        let post_script_opt = if job.scripts.enabled {
            job.scripts
                .after_backup_script
                .as_deref()
                .filter(|s| !s.trim().is_empty())
        } else {
            None
        };
        if let Some(post_script) = post_script_opt {
            if let Err(err) =
                crate::standby::run_custom_os_script(post_script, job.scripts.timeout_secs).await
            {
                warn!(job = %job.name, error = %err, "Post-backup script failed");
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        summary.operation_id,
                        "job.post_script",
                        "E_POST_SCRIPT",
                        err.clone(),
                    ));
                }
                summary
                    .failed_dbs
                    .push((format!("{} (post-script)", job.name), err));
                let post_summary = finalize_with_notify_opts(
                    &effective_cfg,
                    summary.operation_id,
                    effective_action,
                    &post_scope,
                    summary.succeeded_dbs.clone(),
                    summary.failed_dbs.clone(),
                    vec![ProblemKey::new(&job.id, &post_scope, "E_POST_SCRIPT")],
                    summary.preflight_warnings.clone(),
                    notify_on_failure,
                )
                .await;
                summary.alert_decision = post_summary.alert_decision;
                summary.dead_man_pinged = false;
            } else {
                // Post-backup script succeeded: clear any prior `post_script` incident & allow DMS ping (#118).
                let state_path = effective_cfg.data_dir.join("daemon_alert_state.json");
                let had_post_inc = AlertState::load(&state_path)
                    .ok()
                    .is_some_and(|st| st.scoped.contains_key(&post_scope));
                if had_post_inc {
                    let cleared = finalize_with_notify_opts(
                        &effective_cfg,
                        summary.operation_id,
                        effective_action,
                        &post_scope,
                        summary.succeeded_dbs.clone(),
                        Vec::new(),
                        Vec::new(),
                        summary.preflight_warnings.clone(),
                        notify_on_failure,
                    )
                    .await;
                    if cleared.dead_man_pinged {
                        summary.dead_man_pinged = true;
                    }
                }
            }
        } else {
            let state_path = effective_cfg.data_dir.join("daemon_alert_state.json");
            let had_post_inc = AlertState::load(&state_path)
                .ok()
                .is_some_and(|st| st.scoped.contains_key(&post_scope));
            if had_post_inc {
                let cleared = finalize_with_notify_opts(
                    &effective_cfg,
                    summary.operation_id,
                    effective_action,
                    &post_scope,
                    summary.succeeded_dbs.clone(),
                    Vec::new(),
                    Vec::new(),
                    summary.preflight_warnings.clone(),
                    notify_on_failure,
                )
                .await;
                if cleared.dead_man_pinged {
                    summary.dead_man_pinged = true;
                }
            }
        }
    }

    // Optional success confirmation notification (when explicitly opted in per job, #89)
    if summary.failed_dbs.is_empty()
        && !summary.succeeded_dbs.is_empty()
        && (job.notifications.notify_on_success || job.notifications.send_email_confirmation)
    {
        let mut notify_cfg = hydrated_notify_config(&effective_cfg);
        if !job.notifications.notify_on_success && job.notifications.send_email_confirmation {
            // Email-only confirmation requested without webhook noise
            notify_cfg.webhook_urls.clear();
        }
        if let Ok(notifier) = Notifier::new(notify_cfg) {
            let _ = notifier
                .dispatch_report(&NotificationMessage {
                    operation_id: summary.operation_id,
                    severity: "INFO".to_string(),
                    title: format!(
                        "DB2WORM job '{}' ({effective_action:?}) succeeded",
                        job.name
                    ),
                    body: format!(
                        "Backed up {} database(s): {}",
                        summary.succeeded_dbs.len(),
                        summary.succeeded_dbs.join(", ")
                    ),
                })
                .await;
        }
    }

    summary
}

/// Resolves a live database verifier for automated restore tests (`RestoreTest`):
/// 1) Dedicated enabled Warm-Standby target matching this DB, engine, and optional `job_id` (offloads production server),
/// 2) Exact matching enabled DBMS connection (same engine + host + port + instance — NEVER an unrelated server, #114!),
/// 3) The database target itself preserving `encrypt_connection` (isolated side-by-side `<db>_RestoreTest` + guaranteed `DROP DATABASE`).
fn resolve_live_restore_verifier(
    cfg: &DaemonConfig,
    db: &crate::config::DatabaseTargetConfig,
    encrypt_connection: bool,
    job_id_slug: Option<&str>,
) -> Option<LiveDbRestoreVerifier> {
    // 1) Prefer an explicitly configured standby/mirror task target matching this DB, job, and engine.
    for task in cfg.restore_tasks.iter().filter(|t| t.enabled) {
        let matches_job = match (
            task.source_job_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            job_id_slug.map(str::trim).filter(|s| !s.is_empty()),
        ) {
            (Some(tj), Some(jj)) => tj.eq_ignore_ascii_case(jj),
            (Some(_), None) => false,
            (None, _) => true,
        };
        let matches_db = task.source_database.trim() == "*"
            || task.source_database.trim().is_empty()
            || task.source_database.eq_ignore_ascii_case(&db.name);
        if matches_job
            && matches_db
            && let Some(conn) = cfg.connections.iter().find(|c| {
                c.enabled
                    && c.engine == db.engine
                    && c.id.eq_ignore_ascii_case(&task.target_connection_id)
            })
        {
            return Some(LiveDbRestoreVerifier::new(
                conn.clone(),
                cfg.data_dir.clone(),
                task.relocate_data_dir.clone(),
            ));
        }
    }
    // 2) Fallback ONLY to an enabled connection targeting the EXACT same host/port/instance (never an unrelated server, #114!).
    if let Some(conn) = cfg.connections.iter().find(|c| {
        c.enabled
            && c.engine == db.engine
            && c.host.trim().eq_ignore_ascii_case(db.host.trim())
            && c.port == db.port
            && c.instance_name
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .eq_ignore_ascii_case(db.instance_name.as_deref().map(str::trim).unwrap_or(""))
    }) {
        return Some(LiveDbRestoreVerifier::new(
            conn.clone(),
            cfg.data_dir.clone(),
            None,
        ));
    }
    // 3) Fallback to isolated side-by-side restore test on the configured database host itself.
    let synthetic = DbmsConnectionConfig {
        id: format!("target-{}", db.name),
        name: db.name.clone(),
        engine: db.engine,
        host: db.host.clone(),
        port: db.port,
        instance_name: db.instance_name.clone(),
        windows_auth: db.windows_auth,
        username: db.username.clone(),
        password_env: db.password_env.clone(),
        encrypt_connection,
        trust_server_certificate: db.trust_server_certificate,
        ca_cert_path: db.ca_cert_path.clone(),
        sql_server_staging_dir: db.sql_server_staging_dir.clone(),
        enabled: db.enabled,
    };
    Some(LiveDbRestoreVerifier::new(
        synthetic,
        cfg.data_dir.clone(),
        None,
    ))
}

async fn finalize_standby_alerts(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    mut summary: StandbyTaskRunSummary,
) -> StandbyTaskRunSummary {
    let scope = format!("standby:{}", summary.task_id.trim().to_ascii_lowercase());
    let problem_keys: Vec<ProblemKey> = summary
        .failed_dbs
        .iter()
        .map(|(db, err)| {
            let code = if err.contains("CHECKDB") || err.contains("CORRUPTION") {
                "E_CHECKDB_CORRUPTION"
            } else if err.contains("Broken MS SQL") || err.contains("LSN") {
                "E_STANDBY_CHAIN"
            } else {
                "E_STANDBY_SYNC"
            };
            ProblemKey::new(db, &scope, code)
        })
        .collect();

    let state_path = cfg.data_dir.join("daemon_alert_state.json");
    let current_state = AlertState::load(&state_path).unwrap_or_default();
    let (decision, next_state) = plan_scoped_alert_transition(
        &current_state,
        &scope,
        &problem_keys,
        cfg.notify.reminder_hours,
        Utc::now(),
    );
    summary.alert_decision = match &decision {
        AlertDecision::SendNewAlert { .. } => "send_new_alert",
        AlertDecision::SendReminder { .. } => "send_reminder",
        AlertDecision::SuppressDuplicate => "suppress_duplicate",
        AlertDecision::SendRecovery => "send_recovery",
        AlertDecision::HealthyNoOp => "healthy_noop",
    }
    .to_string();

    if let Ok(cat) = catalog.lock() {
        let ev = if summary.failed_dbs.is_empty() {
            AuditEvent::success(
                summary.operation_id,
                "standby.sync.complete",
                format!(
                    "Task '{}' synced {} DB(s): {}",
                    summary.task_name,
                    summary.succeeded_dbs.len(),
                    summary.succeeded_dbs.join(", ")
                ),
            )
        } else {
            let detail = summary
                .failed_dbs
                .iter()
                .map(|(db, e)| format!("[{db}] {e}"))
                .collect::<Vec<_>>()
                .join("; ");
            AuditEvent::failure(
                summary.operation_id,
                "standby.sync.failed",
                "E_STANDBY_SYNC",
                format!("Task '{}': {detail}", summary.task_name),
            )
        };
        let _ = cat.record_audit_event(&ev);
    }

    let mut state_committed = true;
    if let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg)) {
        if summary.failed_dbs.is_empty() {
            if matches!(decision, AlertDecision::SendRecovery) {
                let disp = notifier
                    .dispatch_report(&NotificationMessage {
                        operation_id: summary.operation_id,
                        severity: "RECOVERY".to_string(),
                        title: format!(
                            "ALL CLEAR: DB2WORM Standby '{}' healthy",
                            summary.task_name
                        ),
                        body: format!(
                            "All {} standby database(s) synced and verified cleanly: {}",
                            summary.succeeded_dbs.len(),
                            summary.succeeded_dbs.join(", ")
                        ),
                    })
                    .await;
                if notifier.has_alert_channels() && !disp.all_succeeded() {
                    state_committed = false;
                }
            }
        } else if matches!(
            decision,
            AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. }
        ) {
            let body = summary
                .failed_dbs
                .iter()
                .map(|(db, err)| format!("[{db}] {err}"))
                .collect::<Vec<_>>()
                .join("\n");
            let disp = notifier
                .dispatch_report(&NotificationMessage {
                    operation_id: summary.operation_id,
                    severity: "CRITICAL".to_string(),
                    title: format!(
                        "DB2WORM Standby / CHECKDB FAILED: '{}' ({} error(s))",
                        summary.task_name,
                        summary.failed_dbs.len()
                    ),
                    body,
                })
                .await;
            if notifier.has_alert_channels() && !disp.all_succeeded() {
                warn!(
                    operation_id = %summary.operation_id,
                    errors = ?disp.errors,
                    "Standby alert delivery failed; deferring AlertState commit so next run retries"
                );
                state_committed = false;
            }
        }
    }

    if state_committed {
        let _ = next_state.save(&state_path);
    }
    summary
}

/// Executes a configured Warm-Standby Mirror & isolated `DBCC CHECKDB` task end-to-end
/// directly from WORM storage (zero SQLite dependency on Server B) and dispatches deduplicated
/// CRITICAL / ALL CLEAR alerts on sync or corruption failures.
pub async fn execute_standby_mirror_task(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    task_id: &str,
    force_verify: bool,
    op_id: OperationId,
) -> StandbyTaskRunSummary {
    let make_err = |name: String, db: String, msg: String| StandbyTaskRunSummary {
        operation_id: op_id,
        task_id: task_id.to_string(),
        task_name: name,
        results: Vec::new(),
        succeeded_dbs: Vec::new(),
        failed_dbs: vec![(db, msg)],
        alert_decision: "none".to_string(),
    };

    let Some(task) = cfg
        .restore_tasks
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(task_id.trim()))
        .cloned()
    else {
        let msg = format!("Standby restore task '{task_id}' not found in configuration.");
        return finalize_standby_alerts(
            cfg,
            catalog,
            make_err(task_id.to_string(), task_id.to_string(), msg),
        )
        .await;
    };

    let Some(target_conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id))
        .cloned()
    else {
        let msg = format!(
            "Target DBMS connection '{}' for standby task '{}' not found.",
            task.target_connection_id, task.name
        );
        return finalize_standby_alerts(
            cfg,
            catalog,
            make_err(task.name.clone(), task.target_connection_id.clone(), msg),
        )
        .await;
    };

    if let Err(err) = check_network_gate(cfg).await {
        return finalize_standby_alerts(
            cfg,
            catalog,
            make_err(
                task.name.clone(),
                "network_gate".to_string(),
                format!("Network pre-flight gate blocked standby sync: {err}"),
            ),
        )
        .await;
    }

    // Discover 7-Zip lazily so `ArchiveFormat::None` raw native timelines sync even without 7-Zip (#115).
    let archiver = SevenZipConfig::discover()
        .and_then(SevenZipArchiver::new)
        .ok();

    let smb_pw = crate::secrets::resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD");
    let pw_env_key = task
        .source_job_id
        .as_deref()
        .and_then(|jid| {
            cfg.jobs
                .iter()
                .find(|j| j.id.eq_ignore_ascii_case(jid))
                .map(|j| j.compression.password_env.as_str())
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("DB2WORM_7Z_PASSWORD");
    let archive_pw = crate::secrets::resolve_secret(&cfg.data_dir, pw_env_key)
        .or_else(|| crate::secrets::resolve_secret(&cfg.data_dir, "DB2WORM_7Z_PASSWORD"));

    let backend = match open_configured_storage(cfg, smb_pw.as_ref()).await {
        Ok(b) => b,
        Err(err) => {
            return finalize_standby_alerts(
                cfg,
                catalog,
                make_err(
                    task.name.clone(),
                    "storage".to_string(),
                    format!("WORM storage connection failed for standby sync: {err}"),
                ),
            )
            .await;
        }
    };

    let executor = LiveStandbyExecutor::new(target_conn.clone(), cfg.data_dir.clone());
    let summary = execute_standby_task_with_executor_opt(
        &task,
        &target_conn,
        backend.as_ref(),
        archiver.as_ref(),
        catalog,
        &cfg.data_dir,
        archive_pw.as_ref(),
        &executor,
        force_verify,
        op_id,
    )
    .await;
    let _ = backend.close().await;

    finalize_standby_alerts(cfg, catalog, summary).await
}

/// Executes Emergency Disaster-Recovery Failover (`RESTORE DATABASE [db] WITH RECOVERY`)
/// for a configured MS SQL warm-standby task, writes an audit event, and notifies operators.
pub async fn promote_standby_mirror_task(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    task_id: &str,
    target_db_override: Option<&str>,
    op_id: OperationId,
) -> StandbyPromoteSummary {
    let Some(task) = cfg
        .restore_tasks
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(task_id.trim()))
        .cloned()
    else {
        return StandbyPromoteSummary {
            operation_id: op_id,
            task_id: task_id.to_string(),
            promoted_dbs: Vec::new(),
            failed_dbs: vec![(
                task_id.to_string(),
                format!("Standby task '{task_id}' not found."),
            )],
        };
    };
    let Some(target_conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id))
        .cloned()
    else {
        return StandbyPromoteSummary {
            operation_id: op_id,
            task_id: task.id.clone(),
            promoted_dbs: Vec::new(),
            failed_dbs: vec![(
                task.target_connection_id.clone(),
                format!(
                    "Target DBMS connection '{}' not found.",
                    task.target_connection_id
                ),
            )],
        };
    };

    let executor = LiveStandbyExecutor::new(target_conn.clone(), cfg.data_dir.clone());
    let summary = promote_standby_task_with_executor(
        &task,
        &target_conn,
        &cfg.data_dir,
        target_db_override,
        &executor,
        op_id,
    )
    .await;

    if let Ok(cat) = catalog.lock() {
        let ev = if summary.failed_dbs.is_empty() {
            AuditEvent::success(
                op_id,
                "standby.promote.complete",
                format!(
                    "Promoted warm-standby DB(s) ONLINE on '{}': {}",
                    target_conn.name,
                    summary.promoted_dbs.join(", ")
                ),
            )
        } else {
            let detail = summary
                .failed_dbs
                .iter()
                .map(|(db, e)| format!("[{db}] {e}"))
                .collect::<Vec<_>>()
                .join("; ");
            AuditEvent::failure(op_id, "standby.promote.failed", "E_STANDBY_PROMOTE", detail)
        };
        let _ = cat.record_audit_event(&ev);
    }

    if let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg)) {
        let (severity, title, body) = if summary.failed_dbs.is_empty() {
            (
                "WARNING",
                format!(
                    "DB2WORM FAILOVER PROMOTED ONLINE: '{}' ({})",
                    task.name, target_conn.name
                ),
                format!(
                    "Warm-standby database(s) promoted to read-write ONLINE via WITH RECOVERY: {}",
                    summary.promoted_dbs.join(", ")
                ),
            )
        } else {
            (
                "CRITICAL",
                format!("DB2WORM FAILOVER PROMOTE FAILED: '{}'", task.name),
                summary
                    .failed_dbs
                    .iter()
                    .map(|(db, e)| format!("[{db}] {e}"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        };
        let _ = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: severity.to_string(),
                title,
                body,
            })
            .await;
    }

    summary
}
