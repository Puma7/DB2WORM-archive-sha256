use std::sync::Mutex;

use chrono::Utc;
use db2worm_archiver::{SevenZipArchiver, SevenZipConfig};
use db2worm_catalog::CatalogStore;
use db2worm_core::{
    AuditEvent, BackupKind, DatabaseEngine, DiskGuardConfig, OperationId, SecretString,
    WormProtectionLevel,
};
use db2worm_notify::{
    AlertDecision, AlertState, NotificationMessage, Notifier, ProblemKey,
    plan_scoped_alert_transition,
};
use serde::Serialize;
use tracing::{error, info, warn};

use crate::config::DaemonConfig;
use crate::pipeline::{
    PipelineError, check_network_gate, execute_automated_restore_test, execute_backup_pipeline,
    open_configured_storage, replay_pending_uploads,
};
use crate::producers::{build_producer, cleanup_mssql_msdb_history};
use crate::scheduler::{ScheduledAction, validate_action_for_mode};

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

pub fn load_observed_worm_level(
    data_dir: &std::path::Path,
    target_id: &str,
) -> WormProtectionLevel {
    let path = data_dir.join("worm_probe_state.json");
    if let Ok(raw) = std::fs::read_to_string(&path)
        && let Ok(state) = serde_json::from_str::<WormProbeState>(&raw)
        && state.target_id == target_id
    {
        return state.observed_level;
    }
    WormProtectionLevel::Standard
}

pub fn save_observed_worm_level(
    data_dir: &std::path::Path,
    target_id: &str,
    level: WormProtectionLevel,
) {
    let _ = std::fs::create_dir_all(data_dir);
    let state = WormProbeState {
        target_id: target_id.to_string(),
        observed_level: level,
        probed_at_utc: Utc::now(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&state) {
        let _ = std::fs::write(data_dir.join("worm_probe_state.json"), json);
    }
}

/// Estimates staging size for `database_name` from recent catalog history instead of passing `0` (#31).
fn estimate_db_size_from_catalog(catalog: &Mutex<CatalogStore>, database_name: &str) -> u64 {
    let Ok(cat) = catalog.lock() else {
        return 0;
    };
    let Ok(rows) = cat.list_backups(Some(database_name), 32) else {
        return 0;
    };
    rows.iter()
        .filter(|r| r.manifest.backup_kind == BackupKind::Full)
        .map(|r| r.manifest.original_size_bytes)
        .max()
        .or_else(|| rows.iter().map(|r| r.manifest.original_size_bytes).max())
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
    let op_id = OperationId::new();
    let mut succeeded_dbs = Vec::new();
    let mut failed_dbs: Vec<(String, String)> = Vec::new();
    let mut problem_keys: Vec<ProblemKey> = Vec::new();
    let mut preflight_warnings: Vec<String> = Vec::new();
    let action_scope = format!("{action:?}");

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
        return finalize_with_notify(
            cfg,
            op_id,
            action,
            &action_scope,
            succeeded_dbs,
            vec![("mode".to_string(), reason.to_string())],
            vec![ProblemKey::new("mode", &action_scope, "E_MODE_BLOCKED")],
            preflight_warnings,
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
        return finalize_with_notify(
            cfg,
            op_id,
            action,
            &action_scope,
            succeeded_dbs,
            vec![("*".to_string(), msg)],
            vec![ProblemKey::new("*", &action_scope, "E_NO_DATABASES")],
            preflight_warnings,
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

    let smb_pw = std::env::var("DB2WORM_SMB_PASSWORD")
        .ok()
        .map(SecretString::new);
    let archive_pw = if cfg.encrypt_archives {
        match std::env::var("DB2WORM_7Z_PASSWORD") {
            Ok(raw) if !raw.trim().is_empty() => Some(SecretString::new(raw)),
            _ => {
                let msg = "encrypt_archives = true, but DB2WORM_7Z_PASSWORD is unset or blank — aborting to prevent plaintext WORM upload".to_string();
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "executor.preflight",
                        "E_MISSING_7Z_PASSWORD",
                        msg.clone(),
                    ));
                }
                return finalize_with_notify(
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
            if !preflight_warnings.is_empty() {
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::success(
                        op_id,
                        "network_gate.warning",
                        preflight_warnings.join("; "),
                    ));
                }
                // Alert proactively if a Tailscale node key is expiring soon (#70).
                let expiry_warnings: Vec<String> = preflight_warnings
                    .iter()
                    .filter(|w| w.contains("expires in"))
                    .cloned()
                    .collect();
                if !expiry_warnings.is_empty() {
                    dispatch_preflight_warning_alert(cfg, op_id, &expiry_warnings).await;
                }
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
            return finalize_with_notify(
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
            )
            .await;
        }
    }

    let archiver = match SevenZipConfig::discover().and_then(SevenZipArchiver::new) {
        Ok(a) => a,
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
            return finalize_with_notify(
                cfg,
                op_id,
                action,
                &action_scope,
                succeeded_dbs,
                vec![("7-zip".to_string(), msg)],
                vec![ProblemKey::new("7-zip", &action_scope, "E_7ZIP")],
                preflight_warnings,
            )
            .await;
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
            return finalize_with_notify(
                cfg,
                op_id,
                action,
                &action_scope,
                succeeded_dbs,
                vec![("storage".to_string(), msg)],
                vec![ProblemKey::new("storage", &action_scope, "E_STORAGE")],
                preflight_warnings,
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

    for db in &applicable_dbs {
        match action {
            ScheduledAction::RestoreTest => {
                match execute_automated_restore_test(
                    cfg,
                    backend.as_ref(),
                    &archiver,
                    catalog,
                    &db.name,
                    archive_pw.as_ref(),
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
                    ScheduledAction::FullRegular => (BackupKind::Full, false),
                    ScheduledAction::Diff => (BackupKind::Diff, false),
                    ScheduledAction::Log => (BackupKind::Log, false),
                    ScheduledAction::RestoreTest => unreachable!(),
                };

                let observed_worm = load_observed_worm_level(&cfg.data_dir, &cfg.storage.target_id);
                let estimated_bytes = estimate_db_size_from_catalog(catalog, &db.name);
                // Replay any pending interrupted uploads for this DB before taking a new backup (#20).
                if let Err(err) = replay_pending_uploads(
                    cfg,
                    &archiver,
                    backend.as_ref(),
                    catalog,
                    Some(&db.name),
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

                let producer = build_producer(db);
                let result = execute_backup_pipeline(
                    cfg,
                    producer.as_ref(),
                    &archiver,
                    backend.as_ref(),
                    catalog,
                    &db.name,
                    kind,
                    copy_only,
                    estimated_bytes,
                    archive_pw.as_ref(),
                    observed_worm,
                    &disk_guard,
                )
                .await;

                match result {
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
                                match cleanup_mssql_msdb_history(db, msdb_days).await {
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

    finalize_with_notify(
        cfg,
        op_id,
        action,
        &action_scope,
        succeeded_dbs,
        failed_dbs,
        problem_keys,
        preflight_warnings,
    )
    .await
}

fn hydrated_notify_config(cfg: &DaemonConfig) -> db2worm_notify::NotifyConfig {
    let mut notify_cfg = cfg.notify.clone();
    if let Some(ref mut smtp) = notify_cfg.smtp
        && smtp.password.is_none()
    {
        smtp.password = std::env::var("DB2WORM_SMTP_PASSWORD")
            .ok()
            .filter(|p| !p.is_empty())
            .map(SecretString::new);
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
        } else if matches!(
            decision,
            AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. }
        ) {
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
/// (staging dir, encryption, COPY_ONLY, SQL compression, notifications), and optional success alerts.
pub async fn execute_named_backup_job(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    job_id: &str,
    action: ScheduledAction,
) -> ActionRunSummary {
    let op_id = OperationId::new();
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
        return ActionRunSummary {
            operation_id: op_id,
            action,
            succeeded_dbs: Vec::new(),
            failed_dbs: vec![(job_id.to_string(), msg)],
            preflight_warnings: Vec::new(),
            alert_decision: "job_not_found".to_string(),
            dead_man_pinged: false,
        };
    };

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
        return ActionRunSummary {
            operation_id: op_id,
            action,
            succeeded_dbs: Vec::new(),
            failed_dbs: vec![(job.name, msg)],
            preflight_warnings: Vec::new(),
            alert_decision: "connection_not_found".to_string(),
            dead_man_pinged: false,
        };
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
        return ActionRunSummary {
            operation_id: op_id,
            action,
            succeeded_dbs: Vec::new(),
            failed_dbs: vec![(job.name, err)],
            preflight_warnings: Vec::new(),
            alert_decision: "pre_script_failed".to_string(),
            dead_man_pinged: false,
        };
    }

    // Resolve target database list (`AllNonSystem` dynamic discovery OR explicit `Selected` checklist)
    let mut db_names = job.selected_databases.clone();
    if job.selection_mode == crate::jobs::DatabaseSelectionMode::AllNonSystem {
        let probe_target = conn.to_database_target("master", &job.options);
        match conn.engine {
            DatabaseEngine::MsSql => {
                if let Ok(ms_cfg) =
                    crate::producers::MsSqlBackupProducer::new(probe_target).build_client_config()
                    && let Ok(mut client) = db2worm_db_mssql::MsSqlClient::connect(&ms_cfg).await
                    && let Ok(found) = client.discover_databases().await
                {
                    db_names = found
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
                        .collect();
                }
            }
            DatabaseEngine::PostgreSql => {
                if let Ok(pg_cfg) =
                    crate::producers::PostgresBackupProducer::new(probe_target).build_pg_config()
                    && let Ok(found) =
                        db2worm_db_postgres::discover_postgres_databases(&pg_cfg).await
                {
                    db_names = found
                        .into_iter()
                        .filter(|d| !d.name.eq_ignore_ascii_case("postgres"))
                        .map(|d| d.name)
                        .collect();
                }
            }
        }
    }

    let mut effective_cfg = cfg.clone();
    effective_cfg.encrypt_archives =
        job.compression.encrypt && job.compression.format != crate::jobs::ArchiveFormat::None;
    if let Some(ref dms) = job.notifications.dead_man_switch_url
        && !dms.trim().is_empty()
    {
        effective_cfg.notify.dead_man_switch_url = Some(dms.clone());
    }
    effective_cfg.databases = db_names
        .iter()
        .map(|name| conn.to_database_target(name, &job.options))
        .collect();

    let effective_action = if job.options.copy_only && action == ScheduledAction::FullRegular {
        ScheduledAction::FullCopyOnly
    } else {
        action
    };

    let summary =
        execute_scheduled_action_with_options(&effective_cfg, catalog, effective_action, false)
            .await;

    // Optional opted-in After-Backup OS script
    if job.scripts.enabled
        && let Some(post_script) = job
            .scripts
            .after_backup_script
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        && let Err(err) =
            crate::standby::run_custom_os_script(post_script, job.scripts.timeout_secs).await
    {
        warn!(job = %job.name, error = %err, "Post-backup script failed");
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                summary.operation_id,
                "job.post_script",
                "E_POST_SCRIPT",
                err,
            ));
        }
    }

    // Optional success confirmation notification (when explicitly opted in per job)
    if summary.failed_dbs.is_empty()
        && !summary.succeeded_dbs.is_empty()
        && job.notifications.notify_on_success
        && let Ok(notifier) = Notifier::new(hydrated_notify_config(&effective_cfg))
    {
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

    summary
}
