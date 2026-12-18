pub mod config;
pub mod doctor;
pub mod executor;
pub mod jobs;
pub mod pipeline;
pub mod producers;
pub mod scheduler;
pub mod secrets;
pub mod service;
pub mod standby;
pub mod updater;
pub mod web;

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
    ConfigError, DEFAULT_UPDATE_REPO, DaemonConfig, DatabaseTargetConfig, OperatingMode,
    ScheduleConfig, StorageTargetConfig, Theme, UpdateChannel, UpdateConfig, is_loopback_bind,
};
pub use doctor::{CheckStatus, DoctorCheck, DoctorReport, run_doctor};
pub use executor::{
    ActionRunSummary, JobExecutionOptions, execute_named_backup_job,
    execute_named_backup_job_with_op_id, execute_named_backup_job_with_options,
    execute_scheduled_action, execute_scheduled_action_with_job_options,
    execute_scheduled_action_with_options, execute_standby_mirror_task, load_observed_worm_level,
    promote_standby_mirror_task, save_observed_worm_level,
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
    PipelineExecutionOptions, ProducedBackup, StorageTestUploadReport, check_network_gate,
    cleanup_expired_worm_probes, cleanup_stale_restore_test_dirs, execute_automated_restore_test,
    execute_automated_restore_test_with_timelines, execute_backup_pipeline,
    execute_backup_pipeline_with_options, list_pending_uploads, open_configured_storage,
    replay_pending_uploads, upload_worm_test_file, upload_worm_test_file_to_backend,
};
pub use producers::{
    MsSqlBackupProducer, PostgresBackupProducer, ProducerExecutionOptions, build_producer,
    build_producer_with_options,
};
pub use scheduler::{
    CutoverError, CutoverPhase, CutoverPreconditions, CutoverStateMachine,
    MIN_FOREIGN_QUIET_MINUTES, ScheduledAction, due_actions_at, due_actions_in_range,
    next_due_action_after, validate_action_for_mode,
};
pub use secrets::{
    SecretSource, SecretVault, VAULT_FILE_NAME, VAULT_KEY_FILE_NAME, VaultError, delete_secret,
    list_vault_keys, resolve_secret, save_secret, secret_source, validate_secret_key,
};
pub use service::{
    MAX_SERVICE_LOG_BYTES, ServiceLogMakeWriter, WINDOWS_SERVICE_NAME, append_service_log,
    classify_service_error_win32, render_systemd_unit, render_windows_service_commands,
    rotate_service_log_if_needed, service_log_path_for_config,
};
pub use standby::{
    HostHealthSnapshot, SCRIPTS_DIR_ENV, STANDBY_STATE_FILE, StandbyDbRunResult, StandbyDbState,
    StandbyPromoteSummary, StandbyRestorePlan, StandbyStateStore, StandbySyncDecision,
    StandbyTargetExecutor, StandbyTaskRunSummary, build_safe_verification_db_name,
    build_standby_restore_plan, build_standby_undo_path, collect_host_health_snapshot,
    configured_scripts_dir, execute_standby_task_with_executor,
    execute_standby_task_with_executor_opt, is_sensitive_env_key, plan_incremental_standby_sync,
    promote_standby_task_with_executor, resolve_script_invocation, run_custom_os_script,
    run_custom_os_script_in_dir, should_run_checkdb, standby_task_is_due,
    validate_script_path_in_root,
};
pub use updater::{
    GitHubAsset, GitHubRelease, MAX_UPDATE_ASSET_BYTES, SelectedRelease, SemVer, TargetPlatform,
    UpdateApplyResult, UpdateCheckResult, UpdateError, apply_verified_update, check_for_updates,
    detect_platform_install_mode, parse_semver, select_latest_release, validate_download_url,
    validate_github_repo, verify_sha256sums_entry,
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

const MAX_RETAINED_COORDINATOR_JOBS: usize = 256;

struct RunningCountGuard {
    counter: Arc<AtomicUsize>,
    jobs: Arc<Mutex<HashMap<String, BackgroundJobStatus>>>,
    queued_keys: Arc<Mutex<HashMap<String, OperationId>>>,
    active_standby_tasks: Arc<Mutex<HashSet<String>>>,
    op_id: OperationId,
    dedup_key: String,
    standby_task_key: Option<String>,
    completed: bool,
}

impl RunningCountGuard {
    fn mark_completed(&mut self) {
        self.completed = true;
    }
}

impl Drop for RunningCountGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
        {
            let mut q = self.queued_keys.lock().unwrap_or_else(|p| p.into_inner());
            if q.get(&self.dedup_key).copied() == Some(self.op_id) {
                q.remove(&self.dedup_key);
            }
        }
        if let Some(ref sb_key) = self.standby_task_key {
            self.active_standby_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(sb_key);
        }
        if !self.completed {
            let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = g.get_mut(&self.op_id.to_string())
                && entry.finished_at_utc.is_none()
            {
                entry.state = "panicked".to_string();
                entry.finished_at_utc = Some(Utc::now());
            }
        }
    }
}

/// Daemon-owned background job coordinator (#13, #60, #61, #62, #88, #104, #124):
/// - Owns manual & scheduled backup jobs (legacy & named `[[jobs]]`), standby syncs, and operator
///   tasks so closing a browser tab never aborts an active run.
/// - Serializes execution per job lock and atomically coalesces duplicate queued `(scope, action)` dispatches.
/// - Caps retained job statuses (256) with O(1) lookup, panic-safe RAII `running_count`/key release,
///   and non-wedging eviction of finished entries.
/// - Exposes last scheduler tick timestamp and running job count to `/health`.
/// - Drains in-flight jobs cleanly on `SIGINT`/`SIGTERM` shutdown.
pub struct JobCoordinator {
    execution_lock: Arc<tokio::sync::Mutex<()>>,
    jobs: Arc<Mutex<HashMap<String, BackgroundJobStatus>>>,
    job_order: Mutex<VecDeque<String>>,
    queued_keys: Arc<Mutex<HashMap<String, OperationId>>>,
    active_standby_tasks: Arc<Mutex<HashSet<String>>>,
    last_standby_dispatched: Arc<Mutex<HashMap<String, DateTime<Utc>>>>,
    last_tick_utc: Mutex<Option<DateTime<Utc>>>,
    running_count: Arc<AtomicUsize>,
    shutting_down: Arc<AtomicBool>,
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
            jobs: Arc::new(Mutex::new(HashMap::new())),
            job_order: Mutex::new(VecDeque::new()),
            queued_keys: Arc::new(Mutex::new(HashMap::new())),
            active_standby_tasks: Arc::new(Mutex::new(HashSet::new())),
            last_standby_dispatched: Arc::new(Mutex::new(HashMap::new())),
            last_tick_utc: Mutex::new(None),
            running_count: Arc::new(AtomicUsize::new(0)),
            shutting_down: Arc::new(AtomicBool::new(false)),
        }
    }

    #[must_use]
    pub fn execution_lock(&self) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.execution_lock)
    }

    pub fn mark_shutting_down(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
    }

    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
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
    pub fn is_standby_task_active(&self, task_id: &str) -> bool {
        let key = task_id.trim().to_ascii_lowercase();
        self.active_standby_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(&key)
    }

    pub fn record_standby_dispatch(&self, task_id: &str, now: DateTime<Utc>) {
        let key = task_id.trim().to_ascii_lowercase();
        self.last_standby_dispatched
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key, now);
    }

    #[must_use]
    pub fn last_standby_dispatched(&self, task_id: &str) -> Option<DateTime<Utc>> {
        let key = task_id.trim().to_ascii_lowercase();
        self.last_standby_dispatched
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
            .copied()
    }

    #[must_use]
    pub fn job_status(&self, id: OperationId) -> Option<BackgroundJobStatus> {
        self.job_status_by_str(&id.to_string())
    }

    #[must_use]
    pub fn job_status_by_str(&self, id: &str) -> Option<BackgroundJobStatus> {
        self.jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id.trim())
            .cloned()
    }

    fn reserve_dedup_key(&self, dedup_key: &str) -> Result<OperationId, OperationId> {
        let mut q = self.queued_keys.lock().unwrap_or_else(|p| p.into_inner());
        match q.entry(dedup_key.to_string()) {
            Entry::Occupied(occ) => Err(*occ.get()),
            Entry::Vacant(vac) => {
                let op_id = OperationId::new();
                vac.insert(op_id);
                Ok(op_id)
            }
        }
    }

    fn make_run_guard(
        &self,
        op_id: OperationId,
        dedup_key: String,
        standby_task_key: Option<String>,
    ) -> RunningCountGuard {
        self.running_count.fetch_add(1, Ordering::SeqCst);
        if let Some(ref sb_key) = standby_task_key {
            self.active_standby_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(sb_key.clone());
        }
        RunningCountGuard {
            counter: Arc::clone(&self.running_count),
            jobs: Arc::clone(&self.jobs),
            queued_keys: Arc::clone(&self.queued_keys),
            active_standby_tasks: Arc::clone(&self.active_standby_tasks),
            op_id,
            dedup_key,
            standby_task_key,
            completed: false,
        }
    }

    fn record_job_entry(&self, op_id: OperationId, status: BackgroundJobStatus) {
        let key = op_id.to_string();
        let mut jobs = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        let mut order = self.job_order.lock().unwrap_or_else(|p| p.into_inner());
        jobs.insert(key.clone(), status);
        order.push_back(key);
        while order.len() > MAX_RETAINED_COORDINATOR_JOBS {
            let Some(evict_idx) = order.iter().position(|entry_key| {
                jobs.get(entry_key)
                    .is_none_or(|entry| entry.finished_at_utc.is_some())
            }) else {
                break;
            };
            if let Some(evicted) = order.remove(evict_idx) {
                jobs.remove(&evicted);
            }
        }
    }

    fn mark_running(&self, op_id: OperationId, dedup_key: &str) {
        {
            let mut q = self.queued_keys.lock().unwrap_or_else(|p| p.into_inner());
            if q.get(dedup_key).copied() == Some(op_id) {
                q.remove(dedup_key);
            }
        }
        if let Some(entry) = self
            .jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&op_id.to_string())
        {
            entry.state = "running".to_string();
        }
    }

    fn finish_job_entry(&self, op_id: OperationId, summary: ActionRunSummary) {
        let final_state = if summary.failed_dbs.is_empty() {
            "completed"
        } else {
            "failed"
        };
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&op_id.to_string()) {
            entry.state = final_state.to_string();
            entry.finished_at_utc = Some(Utc::now());
            entry.summary = Some(summary);
        }
    }

    /// Spawns a daemon-owned legacy scheduled action that survives HTTP client disconnects (#61, #88).
    pub fn spawn_action(&self, state: Arc<AppState>, action: ScheduledAction) -> OperationId {
        self.spawn_action_with_options(state, action, false)
    }

    /// Spawns a daemon-owned legacy scheduled action with optional Guided Cutover override (#124, #126).
    pub fn spawn_action_with_options(
        &self,
        state: Arc<AppState>,
        action: ScheduledAction,
        allow_cutover_override: bool,
    ) -> OperationId {
        let dedup_key = format!("legacy:{action:?}:{allow_cutover_override}");
        let op_id = match self.reserve_dedup_key(&dedup_key) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        self.record_job_entry(
            op_id,
            BackgroundJobStatus {
                operation_id: op_id,
                action,
                state: "queued".to_string(),
                started_at_utc: Utc::now(),
                finished_at_utc: None,
                summary: None,
            },
        );
        let mut run_guard = self.make_run_guard(op_id, dedup_key.clone(), None);
        let exec_lock = Arc::clone(&self.execution_lock);
        tokio::spawn(async move {
            let _guard = exec_lock.lock().await;
            state.coordinator.mark_running(op_id, &dedup_key);
            let cfg_snap = state.config_snapshot();
            let opts = JobExecutionOptions {
                operation_id: Some(op_id),
                ..JobExecutionOptions::default()
            };
            let summary = execute_scheduled_action_with_job_options(
                &cfg_snap,
                &state.catalog,
                action,
                allow_cutover_override,
                &opts,
            )
            .await;
            let trigger_standby = !summary.succeeded_dbs.is_empty()
                && !matches!(action, ScheduledAction::RestoreTest);
            state.coordinator.finish_job_entry(op_id, summary);
            run_guard.mark_completed();
            drop(_guard);
            drop(run_guard);
            if trigger_standby && !state.coordinator.is_shutting_down() {
                let fresh_cfg = state.config_snapshot();
                for rt in fresh_cfg.restore_tasks.iter().filter(|t| {
                    t.enabled
                        && t.run_after_backup
                        && t.source_job_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .is_none()
                }) {
                    info!(task_id = %rt.id, "Triggering post-backup warm-standby sync");
                    let _ = state.coordinator.spawn_standby_task(
                        Arc::clone(&state),
                        rt.id.clone(),
                        false,
                    );
                }
            }
        });
        op_id
    }

    /// Spawns a daemon-owned named `[[jobs]]` execution serialized on `execution_lock`, tracked in
    /// `/jobs/{id}` & `/health`, and drained cleanly on shutdown (#88).
    pub fn spawn_named_job(
        &self,
        state: Arc<AppState>,
        job_id: String,
        action: ScheduledAction,
    ) -> OperationId {
        self.spawn_named_job_with_options(state, job_id, action, false)
    }

    /// Spawns a daemon-owned named `[[jobs]]` execution with optional Guided Cutover override (#124, #126).
    pub fn spawn_named_job_with_options(
        &self,
        state: Arc<AppState>,
        job_id: String,
        action: ScheduledAction,
        allow_cutover_override: bool,
    ) -> OperationId {
        let dedup_key = format!(
            "job:{}:{action:?}:{allow_cutover_override}",
            job_id.trim().to_ascii_lowercase()
        );
        let op_id = match self.reserve_dedup_key(&dedup_key) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        self.record_job_entry(
            op_id,
            BackgroundJobStatus {
                operation_id: op_id,
                action,
                state: "queued".to_string(),
                started_at_utc: Utc::now(),
                finished_at_utc: None,
                summary: None,
            },
        );
        let mut run_guard = self.make_run_guard(op_id, dedup_key.clone(), None);
        let exec_lock = Arc::clone(&self.execution_lock);
        tokio::spawn(async move {
            let _guard = exec_lock.lock().await;
            state.coordinator.mark_running(op_id, &dedup_key);
            let cfg_snap = state.config_snapshot();
            let summary = execute_named_backup_job_with_options(
                &cfg_snap,
                &state.catalog,
                &job_id,
                action,
                op_id,
                allow_cutover_override,
            )
            .await;
            let trigger_standby = !summary.succeeded_dbs.is_empty()
                && !matches!(action, ScheduledAction::RestoreTest);
            state.coordinator.finish_job_entry(op_id, summary);
            run_guard.mark_completed();
            drop(_guard);
            drop(run_guard);
            if trigger_standby && !state.coordinator.is_shutting_down() {
                let fresh_cfg = state.config_snapshot();
                for rt in fresh_cfg.restore_tasks.iter().filter(|t| {
                    t.enabled
                        && t.run_after_backup
                        && t.source_job_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .is_none_or(|jid| jid.eq_ignore_ascii_case(&job_id))
                }) {
                    info!(
                        job_id = %job_id,
                        task_id = %rt.id,
                        "Triggering post-backup warm-standby sync & CHECKDB"
                    );
                    let _ = state.coordinator.spawn_standby_task(
                        Arc::clone(&state),
                        rt.id.clone(),
                        false,
                    );
                }
            }
        });
        op_id
    }

    /// Spawns a daemon-owned Warm-Standby incremental sync & isolated `DBCC CHECKDB` task
    /// serialized on `execution_lock`, tracked in `/jobs/{id}` & `/health`, and drained on shutdown.
    pub fn spawn_standby_task(
        &self,
        state: Arc<AppState>,
        task_id: String,
        force_verify: bool,
    ) -> OperationId {
        let task_norm = task_id.trim().to_ascii_lowercase();
        let dedup_key = format!("standby:{task_norm}:{force_verify}");
        let op_id = match self.reserve_dedup_key(&dedup_key) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        self.record_standby_dispatch(&task_id, Utc::now());
        self.record_job_entry(
            op_id,
            BackgroundJobStatus {
                operation_id: op_id,
                action: ScheduledAction::RestoreTest,
                state: "queued".to_string(),
                started_at_utc: Utc::now(),
                finished_at_utc: None,
                summary: None,
            },
        );
        let mut run_guard = self.make_run_guard(op_id, dedup_key.clone(), Some(task_norm));
        let exec_lock = Arc::clone(&self.execution_lock);
        tokio::spawn(async move {
            let _guard = exec_lock.lock().await;
            state.coordinator.mark_running(op_id, &dedup_key);
            let cfg_snap = state.config_snapshot();
            let sb_summary = execute_standby_mirror_task(
                &cfg_snap,
                &state.catalog,
                &task_id,
                force_verify,
                op_id,
            )
            .await;
            let action_summary = ActionRunSummary {
                operation_id: sb_summary.operation_id,
                action: ScheduledAction::RestoreTest,
                succeeded_dbs: sb_summary.succeeded_dbs,
                failed_dbs: sb_summary.failed_dbs,
                preflight_warnings: Vec::new(),
                alert_decision: sb_summary.alert_decision,
                dead_man_pinged: false,
            };
            state.coordinator.finish_job_entry(op_id, action_summary);
            run_guard.mark_completed();
        });
        op_id
    }

    /// Spawns a custom daemon-owned operation (e.g., emergency failover promote, WORM catalog
    /// reconstruction, or Guided Cutover) serialized on `execution_lock`, tracked in `/jobs/{id}`
    /// & `/health`, and drained cleanly on shutdown (#124, #126).
    pub fn spawn_serialized_task<F, Fut>(
        &self,
        state: Arc<AppState>,
        action: ScheduledAction,
        dedup_key: String,
        task_fn: F,
    ) -> OperationId
    where
        F: FnOnce(Arc<AppState>, OperationId) -> Fut + Send + 'static,
        Fut: Future<Output = ActionRunSummary> + Send + 'static,
    {
        let op_id = match self.reserve_dedup_key(&dedup_key) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        self.record_job_entry(
            op_id,
            BackgroundJobStatus {
                operation_id: op_id,
                action,
                state: "queued".to_string(),
                started_at_utc: Utc::now(),
                finished_at_utc: None,
                summary: None,
            },
        );
        let mut run_guard = self.make_run_guard(op_id, dedup_key.clone(), None);
        let exec_lock = Arc::clone(&self.execution_lock);
        tokio::spawn(async move {
            let _guard = exec_lock.lock().await;
            state.coordinator.mark_running(op_id, &dedup_key);
            let summary = task_fn(Arc::clone(&state), op_id).await;
            state.coordinator.finish_job_entry(op_id, summary);
            run_guard.mark_completed();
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

/// Anchors a relative `cfg.data_dir` against the parent directory of `cfg_path` so CLI subcommands
/// (`run-once`, `doctor`, `test-storage`) and Windows Services never read/write relative to `System32`
/// or an arbitrary process working directory (#102).
pub fn anchor_relative_data_dir(cfg: &mut DaemonConfig, cfg_path: &std::path::Path) {
    if cfg.data_dir.is_relative()
        && let Some(parent) = config::non_empty_parent(cfg_path)
    {
        cfg.data_dir = parent.join(&cfg.data_dir);
    }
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
    anchor_relative_data_dir(&mut cfg, &cfg_path);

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

    let cleanup_data_dir = cfg.data_dir.clone();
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

    // Bind Web UI listener BEFORE spawning any scheduler or cleanup tasks so port collisions
    // fail cleanly with zero side effects (#124).
    let router = build_router(Arc::clone(&state));
    let listener = TcpListener::bind(&bind_addr).await.map_err(|err| {
        format!(
            "Failed to bind Web UI on '{bind_addr}' (is another db2wormd instance already running on this port?): {err}"
        )
    })?;
    if let Some(ready_cb) = on_ready {
        ready_cb();
    }

    // Run stale restore-test/standby_work cleanup & old catalog pruning off the startup path,
    // serialized under `execution_lock` so cleanup NEVER races with an active job (#102, #104, #124).
    let prune_state = Arc::clone(&state);
    tokio::spawn(async move {
        let _exec_guard = prune_state.coordinator.execution_lock().lock_owned().await;
        let prune_state_blocking = Arc::clone(&prune_state);
        let _ = tokio::task::spawn_blocking(move || {
            cleanup_stale_restore_test_dirs(&cleanup_data_dir);
            let _ = std::fs::remove_dir_all(cleanup_data_dir.join("standby_work"));
            if let Ok(cat) = prune_state_blocking.catalog.lock() {
                let _ = cat.prune_old_records(90, 90, Utc::now());
            }
        })
        .await;
    });

    // Background minute-tick scheduler (deterministic UTC, coalesced catch-up for `[[jobs]]`,
    // legacy `schedule`, and autonomous Warm-Standby tasks, #13, #60, #88, #124).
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
                    if let Some(prev) = last_evaluated
                        && now < prev
                    {
                        let backwards = prev.signed_duration_since(now);
                        if backwards <= chrono::Duration::hours(6) {
                            warn!(
                                backwards_secs = backwards.num_seconds(),
                                "Detected backward wall-clock jump; holding scheduler watermark monotonic to prevent duplicate dispatches (#124)"
                            );
                            continue;
                        }
                        warn!(
                            backwards_secs = backwards.num_seconds(),
                            "Detected large backward clock reset (>6h); resetting scheduler watermark"
                        );
                        last_evaluated = Some(now);
                        continue;
                    }
                    let cfg_snap = sched_state.config_snapshot();

                    // Evaluate every enabled named backup job (`[[jobs]]`, #88).
                    for job in cfg_snap.jobs.iter().filter(|j| j.enabled) {
                        let job_actions = match last_evaluated {
                            Some(prev) => due_job_actions_in_range(&job.schedule, cfg_snap.mode, prev, now),
                            None => due_job_actions_at(&job.schedule, cfg_snap.mode, now),
                        };
                        for action in job_actions {
                            info!(job_id = %job.id, job_name = %job.name, ?action, "Dispatching scheduled named backup job via JobCoordinator");
                            let _ = sched_state.coordinator.spawn_named_job(
                                Arc::clone(&sched_state),
                                job.id.clone(),
                                action,
                            );
                        }
                    }

                    // Evaluate legacy top-level `schedule` only when legacy `[[databases]]` exist OR
                    // neither `[[jobs]]` nor `[[restore_tasks]]` exist (dedicated standby Server B
                    // must NOT spam E_NO_DATABASES, #88, #124).
                    let run_legacy = !cfg_snap.databases.is_empty()
                        || (cfg_snap.jobs.is_empty() && cfg_snap.restore_tasks.is_empty());
                    if run_legacy {
                        let actions = match last_evaluated {
                            Some(prev) => due_actions_in_range(&cfg_snap.schedule, cfg_snap.mode, prev, now),
                            None => due_actions_at(&cfg_snap.schedule, cfg_snap.mode, now),
                        };
                        for action in actions {
                            info!(?action, "Dispatching scheduled legacy backup action via JobCoordinator");
                            let _ = sched_state
                                .coordinator
                                .spawn_action(Arc::clone(&sched_state), action);
                        }
                    }

                    // Evaluate autonomous Warm-Standby polling & nightly DBCC CHECKDB tasks (`[[restore_tasks]]`).
                    if !cfg_snap.restore_tasks.is_empty() {
                        let sb_state = StandbyStateStore::load(&cfg_snap.data_dir);
                        for rt in cfg_snap.restore_tasks.iter().filter(|t| t.enabled) {
                            if sched_state.coordinator.is_standby_task_active(&rt.id) {
                                continue;
                            }
                            let prev_disp = sched_state.coordinator.last_standby_dispatched(&rt.id);
                            if standby_task_is_due(rt, &sb_state, prev_disp, now) {
                                info!(task_id = %rt.id, task_name = %rt.name, "Dispatching scheduled warm-standby sync / CHECKDB via JobCoordinator");
                                let _ = sched_state.coordinator.spawn_standby_task(
                                    Arc::clone(&sched_state),
                                    rt.id.clone(),
                                    false,
                                );
                            }
                        }
                    }
                    last_evaluated = Some(now);
                }
                _ = sched_shutdown.changed() => {
                    if *sched_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    info!(operation_id = %op_id, addr = %bind_addr, "DB2WORM local Web UI listening");
    println!("DB2WORM Web UI listening at http://{bind_addr}");

    let mut http_shutdown_rx = shutdown_rx.clone();
    let http_coord = Arc::clone(&state);
    let server_fut = std::future::IntoFuture::into_future(
        axum::serve(listener, router).with_graceful_shutdown(async move {
            while !*http_shutdown_rx.borrow() {
                if http_shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
            http_coord.coordinator.mark_shutting_down();
            info!("Shutdown signal received, stopping db2wormd cleanly");
        }),
    );
    tokio::pin!(server_fut);
    let server_res = tokio::select! {
        res = &mut server_fut => Some(res),
        _ = async {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
            state.coordinator.mark_shutting_down();
            tokio::time::sleep(Duration::from_secs(5)).await;
        } => {
            warn!("Timed out waiting for idle HTTP connections to close; continuing daemon shutdown");
            None
        }
    };
    state.coordinator.mark_shutting_down();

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
    if let Some(res) = server_res {
        res?;
    }
    Ok(())
}
