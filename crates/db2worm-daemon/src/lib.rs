pub mod config;
pub mod doctor;
pub mod executor;
pub mod jobs;
pub mod pipeline;
pub mod producers;
pub mod scheduler;
pub mod service;
pub mod standby;
pub mod web;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use db2worm_catalog::CatalogStore;
use db2worm_core::{AuditEvent, OperationId};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};

pub use config::{
    ConfigError, DaemonConfig, DatabaseTargetConfig, OperatingMode, ScheduleConfig,
    StorageTargetConfig, Theme, is_loopback_bind,
};
pub use doctor::{CheckStatus, DoctorCheck, DoctorReport, run_doctor};
pub use executor::{
    ActionRunSummary, execute_named_backup_job, execute_scheduled_action,
    execute_scheduled_action_with_options, load_observed_worm_level, save_observed_worm_level,
};
pub use jobs::{
    ArchiveFormat, BackupJobConfig, BrokenChainBehavior, CompressionOptions, CompressionPriority,
    CustomScriptsConfig, DatabaseSelectionMode, DbmsConnectionConfig, JobNotificationConfig,
    JobOptionsConfig, JobScheduleConfig, RestoreMirrorMode, RestoreMirrorTaskConfig,
    ServerIdentityConfig, SqlServerCompressionMode, due_job_actions_at, due_job_actions_in_range,
    next_job_action_after, parse_and_validate_7z_switches, render_backup_filename, slugify_id,
    validate_db_password_env_name, validate_multi_server_config,
};
pub use pipeline::{
    BackupJobOutcome, BackupProducer, MAX_TEST_UPLOAD_BYTES, PendingUploadRecord, PipelineError,
    ProducedBackup, StorageTestUploadReport, check_network_gate, cleanup_expired_worm_probes,
    cleanup_stale_restore_test_dirs, execute_automated_restore_test, execute_backup_pipeline,
    list_pending_uploads, open_configured_storage, replay_pending_uploads, upload_worm_test_file,
    upload_worm_test_file_to_backend,
};
pub use producers::{MsSqlBackupProducer, PostgresBackupProducer, build_producer};
pub use scheduler::{
    CutoverError, CutoverPhase, CutoverPreconditions, CutoverStateMachine,
    MIN_FOREIGN_QUIET_MINUTES, ScheduledAction, due_actions_at, due_actions_in_range,
    next_due_action_after, validate_action_for_mode,
};
pub use service::{
    WINDOWS_SERVICE_NAME, append_service_log, classify_service_error_win32, render_systemd_unit,
    render_windows_service_commands, service_log_path_for_config,
};
pub use standby::{
    HostHealthSnapshot, SCRIPTS_DIR_ENV, StandbyRestorePlan, build_standby_restore_plan,
    collect_host_health_snapshot, configured_scripts_dir, is_sensitive_env_key,
    resolve_script_invocation, run_custom_os_script, run_custom_os_script_in_dir,
    validate_script_path_in_root,
};
pub use web::{AppState, build_router, csv_escape_field};

#[derive(Debug, Clone, Serialize)]
pub struct BackgroundJobStatus {
    pub operation_id: OperationId,
    pub action: ScheduledAction,
    pub state: String,
    pub started_at_utc: DateTime<Utc>,
    pub finished_at_utc: Option<DateTime<Utc>>,
    pub summary: Option<ActionRunSummary>,
}

/// Daemon-owned background job coordinator (#13, #60, #61, #62):
/// - Owns manual & scheduled backup jobs so closing a browser tab never aborts an active run.
/// - Serializes execution per job lock so overlapping manual & scheduled actions never collide.
/// - Exposes last scheduler tick timestamp and running job count to `/health`.
/// - Drains in-flight jobs cleanly on `SIGINT`/`SIGTERM` shutdown.
pub struct JobCoordinator {
    execution_lock: Arc<tokio::sync::Mutex<()>>,
    jobs: Mutex<HashMap<OperationId, BackgroundJobStatus>>,
    last_tick_utc: Mutex<Option<DateTime<Utc>>>,
    running_count: AtomicUsize,
}

impl Default for JobCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl JobCoordinator {
    #[must_use]
    pub fn new() -> Self {
        Self {
            execution_lock: Arc::new(tokio::sync::Mutex::new(())),
            jobs: Mutex::new(HashMap::new()),
            last_tick_utc: Mutex::new(None),
            running_count: AtomicUsize::new(0),
        }
    }

    pub fn record_tick(&self, now: DateTime<Utc>) {
        let mut g = self.last_tick_utc.lock().unwrap_or_else(|p| p.into_inner());
        *g = Some(now);
    }

    #[must_use]
    pub fn last_tick_utc(&self) -> Option<DateTime<Utc>> {
        *self.last_tick_utc.lock().unwrap_or_else(|p| p.into_inner())
    }

    #[must_use]
    pub fn running_jobs_count(&self) -> usize {
        self.running_count.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn job_status(&self, id: OperationId) -> Option<BackgroundJobStatus> {
        self.jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&id)
            .cloned()
    }

    #[must_use]
    pub fn job_status_by_str(&self, id: &str) -> Option<BackgroundJobStatus> {
        let trimmed = id.trim();
        self.jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .find(|job| job.operation_id.to_string() == trimmed)
            .cloned()
    }

    /// Spawns a daemon-owned background job that survives HTTP client disconnects (#61).
    pub fn spawn_action(&self, state: Arc<AppState>, action: ScheduledAction) -> OperationId {
        let op_id = OperationId::new();
        {
            let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
            g.insert(
                op_id,
                BackgroundJobStatus {
                    operation_id: op_id,
                    action,
                    state: "running".to_string(),
                    started_at_utc: Utc::now(),
                    finished_at_utc: None,
                    summary: None,
                },
            );
        }
        self.running_count.fetch_add(1, Ordering::SeqCst);
        let exec_lock = Arc::clone(&self.execution_lock);
        tokio::spawn(async move {
            let _guard = exec_lock.lock().await;
            let cfg_snap = state.config_snapshot();
            let summary = execute_scheduled_action(&cfg_snap, &state.catalog, action).await;
            let final_state = if summary.failed_dbs.is_empty() {
                "completed"
            } else {
                "failed"
            };
            {
                let mut g = state
                    .coordinator
                    .jobs
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if let Some(entry) = g.get_mut(&op_id) {
                    entry.state = final_state.to_string();
                    entry.finished_at_utc = Some(Utc::now());
                    entry.summary = Some(summary);
                }
            }
            state
                .coordinator
                .running_count
                .fetch_sub(1, Ordering::SeqCst);
        });
        op_id
    }

    /// Waits up to `max_wait` for active background jobs to finish during graceful shutdown (#62).
    pub async fn drain(&self, max_wait: Duration) {
        let deadline = tokio::time::Instant::now() + max_wait;
        while self.running_jobs_count() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Runs the background scheduler loop and the embedded local Web UI until `shutdown_rx` signals `true`.
/// Fails closed if `cfg_path` does not exist (#63) or if binding non-loopback without `DB2WORM_ADMIN_TOKEN` (#47).
pub async fn run_daemon_server(
    cfg_path: PathBuf,
    op_id: OperationId,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
    run_daemon_server_with_ready(cfg_path, op_id, shutdown_rx, None).await
}

/// Same as `run_daemon_server`, invoking `on_ready` only AFTER config validation, SQLite catalog
/// open, and `TcpListener::bind` succeed (used by the Windows SCM `StartPending -> Running` transition).
pub async fn run_daemon_server_with_ready(
    cfg_path: PathBuf,
    op_id: OperationId,
    mut shutdown_rx: watch::Receiver<bool>,
    on_ready: Option<Box<dyn FnOnce() + Send>>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !cfg_path.is_file() {
        return Err(format!(
            "Configuration file '{}' not found. Run `db2wormd init-config --output {}` first (#63).",
            cfg_path.display(),
            cfg_path.display()
        )
        .into());
    }
    let mut cfg = DaemonConfig::load(&cfg_path)?;
    // Anchor relative data_dir against the config directory so Windows Services never write into System32.
    if cfg.data_dir.is_relative()
        && let Some(parent) = config::non_empty_parent(&cfg_path)
    {
        cfg.data_dir = parent.join(&cfg.data_dir);
    }

    // Require an explicit admin token before exposing the Web UI on any non-loopback address (#47).
    let admin_token = std::env::var("DB2WORM_ADMIN_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if !is_loopback_bind(&cfg.bind_addr) && admin_token.is_none() {
        return Err(format!(
            "Refusing to bind Web UI on non-loopback address '{}' without DB2WORM_ADMIN_TOKEN set (#47).",
            cfg.bind_addr
        )
        .into());
    }

    // Clean up any leftover restore-test extraction directories from prior interrupted runs (#65).
    cleanup_stale_restore_test_dirs(&cfg.data_dir);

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
    let state = Arc::new(AppState::new_with_token(cfg, store, cfg_path, admin_token));

    // Background minute-tick scheduler (deterministic UTC, coalesced catch-up via due_actions_in_range, #13, #60)
    let sched_state = Arc::clone(&state);
    let mut sched_shutdown = shutdown_rx.clone();
    let sched_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        let mut last_evaluated: Option<DateTime<Utc>> = None;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let now = Utc::now();
                    sched_state.coordinator.record_tick(now);
                    let cfg_snap = sched_state.config_snapshot();
                    let actions = match last_evaluated {
                        Some(prev) => due_actions_in_range(&cfg_snap.schedule, cfg_snap.mode, prev, now),
                        None => due_actions_at(&cfg_snap.schedule, cfg_snap.mode, now),
                    };
                    last_evaluated = Some(now);
                    for action in actions {
                        info!(?action, "Dispatching scheduled backup action via JobCoordinator");
                        let _ = sched_state
                            .coordinator
                            .spawn_action(Arc::clone(&sched_state), action);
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

    let router = build_router(Arc::clone(&state));
    let listener = TcpListener::bind(&bind_addr).await.map_err(|err| {
        format!(
            "Failed to bind Web UI on '{bind_addr}' (is another db2wormd instance already running on this port?): {err}"
        )
    })?;
    if let Some(ready_cb) = on_ready {
        ready_cb();
    }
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

    // Drain any in-flight backup/restore jobs cleanly before exiting (#62).
    if state.coordinator.running_jobs_count() > 0 {
        warn!(
            running = state.coordinator.running_jobs_count(),
            "Waiting for in-flight backup jobs to finish before exit"
        );
        state.coordinator.drain(Duration::from_secs(30)).await;
    }
    if let Ok(cat) = state.catalog.lock() {
        let _ = cat.record_audit_event(&AuditEvent::success(
            op_id,
            "daemon.stop",
            "Stopped db2wormd cleanly",
        ));
    }
    server_res?;
    Ok(())
}
