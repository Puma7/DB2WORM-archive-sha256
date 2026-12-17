use std::sync::Mutex;

use chrono::Utc;
use db2worm_archiver::{SevenZipArchiver, SevenZipConfig};
use db2worm_catalog::CatalogStore;
use db2worm_core::{
    AuditEvent, BackupKind, DatabaseEngine, DiskGuardConfig, OperationId, SecretString,
    WormProtectionLevel,
};
use db2worm_notify::{
    AlertDecision, AlertState, NotificationMessage, Notifier, evaluate_alert_state,
};
use serde::Serialize;
use tracing::{error, info, warn};

use crate::config::DaemonConfig;
use crate::pipeline::{
    execute_automated_restore_test, execute_backup_pipeline, open_configured_storage,
};
use crate::producers::{build_producer, cleanup_mssql_msdb_history};
use crate::scheduler::ScheduledAction;

#[derive(Debug, Clone, Serialize)]
pub struct ActionRunSummary {
    pub operation_id: OperationId,
    pub action: ScheduledAction,
    pub succeeded_dbs: Vec<String>,
    pub failed_dbs: Vec<(String, String)>,
    pub alert_decision: String,
    pub dead_man_pinged: bool,
}

/// Executes a scheduled or operator-triggered action across all enabled databases,
/// updates the SQLite catalog, evaluates alert deduplication, and dispatches
/// SMTP/Webhook notifications + Dead-Man's-Switch heartbeat pings.
pub async fn execute_scheduled_action(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    action: ScheduledAction,
) -> ActionRunSummary {
    let op_id = OperationId::new();
    let mut succeeded_dbs = Vec::new();
    let mut failed_dbs: Vec<(String, String)> = Vec::new();

    let enabled_dbs: Vec<_> = cfg
        .databases
        .iter()
        .filter(|d| d.enabled)
        .cloned()
        .collect();
    if enabled_dbs.is_empty() {
        return ActionRunSummary {
            operation_id: op_id,
            action,
            succeeded_dbs,
            failed_dbs: vec![(
                "*".to_string(),
                "No enabled databases configured under `[[databases]]` in db2worm.toml."
                    .to_string(),
            )],
            alert_decision: "healthy_noop".to_string(),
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
                    succeeded_dbs,
                    vec![("encryption".to_string(), msg)],
                )
                .await;
            }
        }
    } else {
        None
    };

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
                succeeded_dbs,
                vec![("7-zip".to_string(), msg)],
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
                succeeded_dbs,
                vec![("storage".to_string(), msg)],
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

    for db in &enabled_dbs {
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
                        failed_dbs.push((db.name.clone(), err.to_string()));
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
                // PostgreSQL physical WAL PITR uses archive_command; scheduled logical backups run FULL only.
                if db.engine == DatabaseEngine::PostgreSql && kind != BackupKind::Full {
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
                    0,
                    archive_pw.as_ref(),
                    WormProtectionLevel::Configured,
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
                        if let Ok(cat) = catalog.lock() {
                            let _ = cat.record_audit_event(&AuditEvent::failure(
                                op_id,
                                "backup.failed",
                                "E_BACKUP",
                                format!("{}: {err}", db.name),
                            ));
                        }
                        failed_dbs.push((db.name.clone(), err.to_string()));
                    }
                }
            }
        }
    }

    finalize_with_notify(cfg, op_id, action, succeeded_dbs, failed_dbs).await
}

async fn finalize_with_notify(
    cfg: &DaemonConfig,
    op_id: OperationId,
    action: ScheduledAction,
    succeeded_dbs: Vec<String>,
    failed_dbs: Vec<(String, String)>,
) -> ActionRunSummary {
    let problems: Vec<String> = failed_dbs
        .iter()
        .map(|(db, err)| format!("[{db}] {err}"))
        .collect();

    let state_path = cfg.data_dir.join("daemon_alert_state.json");
    let mut alert_state = AlertState::load(&state_path).unwrap_or_default();
    let decision = evaluate_alert_state(
        &mut alert_state,
        &problems,
        cfg.notify.reminder_hours,
        Utc::now(),
    );
    let _ = alert_state.save(&state_path);

    let decision_label = match &decision {
        AlertDecision::SendNewAlert { .. } => "send_new_alert",
        AlertDecision::SendReminder { .. } => "send_reminder",
        AlertDecision::SuppressDuplicate => "suppress_duplicate",
        AlertDecision::SendRecovery => "send_recovery",
        AlertDecision::HealthyNoOp => "healthy_noop",
    }
    .to_string();

    let mut dead_man_pinged = false;
    let mut notify_cfg = cfg.notify.clone();
    if let Some(ref mut smtp) = notify_cfg.smtp
        && smtp.password.is_none()
    {
        smtp.password = std::env::var("DB2WORM_SMTP_PASSWORD")
            .ok()
            .filter(|p| !p.is_empty())
            .map(SecretString::new);
    }
    if let Ok(notifier) = Notifier::new(notify_cfg) {
        if problems.is_empty() {
            match notifier.ping_dead_man_switch(op_id).await {
                Ok(pinged) => dead_man_pinged = pinged,
                Err(err) => {
                    warn!(operation_id = %op_id, error = %err, "Dead-man's-switch ping failed")
                }
            }
            if matches!(decision, AlertDecision::SendRecovery) {
                let _ = notifier
                    .dispatch(&NotificationMessage {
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
            }
        } else if matches!(
            decision,
            AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. }
        ) {
            let _ = notifier
                .dispatch(&NotificationMessage {
                    operation_id: op_id,
                    severity: "CRITICAL".to_string(),
                    title: format!("DB2WORM {action:?} failed ({} error(s))", problems.len()),
                    body: problems.join("\n"),
                })
                .await;
        }
    }

    ActionRunSummary {
        operation_id: op_id,
        action,
        succeeded_dbs,
        failed_dbs,
        alert_decision: decision_label,
        dead_man_pinged,
    }
}
