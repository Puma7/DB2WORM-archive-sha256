pub mod config;
pub mod doctor;
pub mod executor;
pub mod pipeline;
pub mod producers;
pub mod scheduler;
pub mod service;
pub mod web;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{Timelike, Utc};
use db2worm_catalog::CatalogStore;
use db2worm_core::{AuditEvent, OperationId};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::info;

pub use config::{
    ConfigError, DaemonConfig, DatabaseTargetConfig, OperatingMode, ScheduleConfig,
    StorageTargetConfig, Theme,
};
pub use doctor::{CheckStatus, DoctorCheck, DoctorReport, run_doctor};
pub use executor::{ActionRunSummary, execute_scheduled_action};
pub use pipeline::{
    BackupJobOutcome, BackupProducer, PipelineError, ProducedBackup, check_network_gate,
    execute_automated_restore_test, execute_backup_pipeline, open_configured_storage,
};
pub use producers::{MsSqlBackupProducer, PostgresBackupProducer, build_producer};
pub use scheduler::{
    CutoverError, CutoverPhase, CutoverPreconditions, CutoverStateMachine,
    MIN_FOREIGN_QUIET_MINUTES, ScheduledAction, due_actions_at,
};
pub use service::{WINDOWS_SERVICE_NAME, render_systemd_unit, render_windows_service_commands};
pub use web::{AppState, build_router};

/// Runs the background scheduler loop and the embedded local Web UI until `shutdown_rx` signals `true`.
pub async fn run_daemon_server(
    cfg_path: PathBuf,
    op_id: OperationId,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = if cfg_path.is_file() {
        DaemonConfig::load(&cfg_path)?
    } else {
        let default_cfg = DaemonConfig::default();
        default_cfg.save(&cfg_path)?;
        default_cfg
    };

    let db_path = cfg.data_dir.join("catalog.db");
    let store = CatalogStore::open(&db_path)?;
    let _ = store.record_audit_event(&AuditEvent::success(
        op_id,
        "daemon.start",
        format!(
            "Started db2wormd on {} (mode={:?})",
            cfg.bind_addr, cfg.mode
        ),
    ));

    let bind_addr = cfg.bind_addr.clone();
    let state = Arc::new(AppState {
        config: Mutex::new(cfg),
        catalog: Mutex::new(store),
        config_path: cfg_path,
    });

    // Background minute-tick scheduler (deterministic UTC, DST-immune)
    let sched_state = Arc::clone(&state);
    let mut sched_shutdown = shutdown_rx.clone();
    let sched_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        let mut last_tick_key: Option<(i32, u32, u32, u32)> = None;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let now = Utc::now();
                    let key = (
                        now.format("%Y").to_string().parse().unwrap_or(0),
                        now.format("%j").to_string().parse().unwrap_or(0),
                        now.hour(),
                        now.minute(),
                    );
                    if last_tick_key == Some(key) {
                        continue;
                    }
                    last_tick_key = Some(key);
                    let cfg_snap = sched_state
                        .config
                        .lock()
                        .map(|c| c.clone())
                        .unwrap_or_default();
                    let actions = due_actions_at(&cfg_snap.schedule, cfg_snap.mode, now);
                    for action in actions {
                        info!(?action, "Dispatching scheduled backup action");
                        let summary =
                            execute_scheduled_action(&cfg_snap, &sched_state.catalog, action).await;
                        info!(
                            operation_id = %summary.operation_id,
                            ?action,
                            succeeded = summary.succeeded_dbs.len(),
                            failed = summary.failed_dbs.len(),
                            alert = %summary.alert_decision,
                            "Scheduled action finished"
                        );
                    }
                }
                _ = sched_shutdown.changed() => {
                    if *sched_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let router = build_router(state);
    let listener = TcpListener::bind(&bind_addr).await?;
    info!(operation_id = %op_id, addr = %bind_addr, "DB2WORM local Web UI listening");
    println!("DB2WORM Web UI listening at http://{bind_addr}");

    let server_res = axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
            info!("Shutdown signal received, stopping db2wormd cleanly");
        })
        .await;

    sched_handle.abort();
    let _ = sched_handle.await;
    server_res?;
    Ok(())
}
