use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use async_trait::async_trait;
use chrono::Utc;
use db2worm_archiver::SevenZipArchiver;
use db2worm_catalog::{
    CatalogStore, LIFECYCLE_ACTIVE, LIFECYCLE_DELETED, LIFECYCLE_PENDING_DELETE, RestoreTestRecord,
    RetentionPolicy, plan_retention,
};
use db2worm_core::{
    AuditEvent, BackupId, BackupKind, BackupManifest, DatabaseEngine, DiskGuardConfig,
    MANIFEST_SCHEMA_VERSION, MsSqlLsnMetadata, NetworkProfile, OperationId, PgGlobalsStatus,
    SecretString, WormProtectionLevel, check_available_space, required_staging_bytes,
    sanitize_identifier,
};
use db2worm_restore::{
    MsSqlRestoreScriptOptions, build_mssql_plan_from_manifests,
    generate_mssql_restore_script_with_options, generate_postgres_restore_script,
    reconstruct_all_timelines, select_latest_postgres_manifest, stage_and_decrypt_chain,
    stage_and_decrypt_postgres_dump,
};
use db2worm_storage::{
    DEFAULT_S3_MULTIPART_PART_BYTES, LocalStorageBackend, S3Config, S3ObjectLockBackend,
    S3ObjectLockMode, Smb3Config, Smb3StorageBackend, StorageBackend, StorageError,
    extract_host_from_endpoint, upload_backup_atomic,
};
use db2worm_tailscale::{PreflightReport, TailscaleConfig, run_preflight};
use thiserror::Error;
use tracing::{info, warn};

use crate::config::DaemonConfig;

#[derive(Debug, Error)]
pub enum PipelineError {
    #[error("Network pre-flight gate blocked backup: {0}")]
    PreflightBlocked(String),

    #[error(
        "Staging disk guard blocked backup on '{mount}': available {available} B < required {required} B"
    )]
    InsufficientStagingDisk {
        mount: String,
        available: u64,
        required: u64,
    },

    #[error("Storage target configuration incomplete: {0}")]
    InvalidStorageConfig(String),

    #[error(
        "Archive encryption is enabled (encrypt_archives = true) but DB2WORM_7Z_PASSWORD is missing or blank"
    )]
    MissingArchivePassword,

    #[error("Refusing to upload unencrypted archive while encrypt_archives = true")]
    UnencryptedArchiveRejected,

    #[error("Backup producer failed: {0}")]
    Producer(String),

    #[error("Remote verification failed before local cleanup for '{0}'")]
    RemoteVerificationFailed(String),

    #[error("Tailscale error: {0}")]
    Tailscale(#[from] db2worm_tailscale::TailscaleError),

    #[error("Archiver error: {0}")]
    Archiver(#[from] db2worm_archiver::ArchiverError),

    #[error("Storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("Catalog error: {0}")]
    Catalog(#[from] db2worm_catalog::CatalogError),

    #[error("Restore error: {0}")]
    Restore(#[from] db2worm_restore::RestoreError),

    #[error("Core error: {0}")]
    Core(#[from] db2worm_core::CoreError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Output produced by a database engine adapter (MS SQL or PostgreSQL) into local staging.
#[derive(Debug, Clone)]
pub struct ProducedBackup {
    pub engine: DatabaseEngine,
    pub database_name: String,
    pub backup_kind: BackupKind,
    pub is_copy_only: bool,
    pub local_file_path: PathBuf,
    pub sidecar_files: Vec<PathBuf>,
    pub original_file_name: String,
    pub original_size_bytes: u64,
    pub mssql_lsn: Option<MsSqlLsnMetadata>,
    pub source_id: Option<String>,
    pub pg_globals_status: Option<PgGlobalsStatus>,
}

/// Optional live database verifier for automated restore tests (#4).
/// Only when a live verifier executes an isolated restore + consistency check (`DBCC CHECKDB` / `pg_restore`)
/// may a `RestoreTestRecord` report `passed = true` and `checkdb_passed = true`.
#[async_trait]
pub trait LiveRestoreVerifier: Send + Sync {
    async fn verify_mssql_restore(
        &self,
        target_db: &str,
        steps: &[(BackupKind, String)],
        script_sql: &str,
    ) -> Result<String, PipelineError>;

    async fn verify_postgres_restore(
        &self,
        target_db: &str,
        dump_path: &str,
        globals_path: Option<&str>,
    ) -> Result<String, PipelineError>;
}

/// Cleans up leftover restore-test extraction directories under `<data_dir>/restore_tests` on daemon startup (#65).
pub fn cleanup_stale_restore_test_dirs(data_dir: &Path) -> usize {
    let root = data_dir.join("restore_tests");
    let Ok(rd) = std::fs::read_dir(&root) else {
        return 0;
    };
    let mut removed = 0;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() && std::fs::remove_dir_all(&p).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Pluggable backup producer (MS SQL, PostgreSQL, or deterministic test double).
#[async_trait]
pub trait BackupProducer: Send + Sync {
    async fn produce_backup(
        &self,
        database_name: &str,
        backup_kind: BackupKind,
        copy_only: bool,
        staging_dir: &Path,
    ) -> Result<ProducedBackup, PipelineError>;
}

#[derive(Debug, Clone)]
pub struct BackupJobOutcome {
    pub operation_id: OperationId,
    pub manifest: BackupManifest,
    pub remote_archive_path: String,
    pub remote_manifest_path: String,
    pub staging_cleaned: bool,
    pub retention_deleted: usize,
    pub retention_aborted_no_fresh_full: bool,
}

/// Single-source-of-truth storage factory for daemon jobs and Web UI actions.
/// Priority: `local_path` -> `s3_endpoint` (S3 Object Lock) -> `smb_unc` (Pure-Rust SMB3).
pub async fn open_configured_storage(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
) -> Result<Box<dyn StorageBackend>, PipelineError> {
    if let Some(local) = &cfg.storage.local_path {
        return Ok(Box::new(LocalStorageBackend::new(local)?));
    }
    if let Some(endpoint) = cfg
        .storage
        .s3_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let bucket = cfg
            .storage
            .s3_bucket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                PipelineError::InvalidStorageConfig(
                    "`storage.s3_bucket` is required for S3 Object Lock targets.".to_string(),
                )
            })?;
        let region = cfg
            .storage
            .s3_region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("us-east-1");
        let ak_env = cfg
            .storage
            .s3_access_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DB2WORM_S3_ACCESS_KEY");
        let sk_env = cfg
            .storage
            .s3_secret_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DB2WORM_S3_SECRET_KEY");
        let access_key = std::env::var(ak_env).map_err(|_| {
            PipelineError::InvalidStorageConfig(format!(
                "S3 access key env var '{ak_env}' is missing."
            ))
        })?;
        let secret_key = std::env::var(sk_env).map_err(|_| {
            PipelineError::InvalidStorageConfig(format!(
                "S3 secret key env var '{sk_env}' is missing."
            ))
        })?;
        let lock_mode = cfg
            .storage
            .s3_object_lock_mode
            .or(if cfg.storage.worm_lock_days > 0 {
                Some(S3ObjectLockMode::Compliance)
            } else {
                None
            });
        let s3 = S3ObjectLockBackend::new(S3Config {
            endpoint: endpoint.to_string(),
            region: region.to_string(),
            bucket: bucket.to_string(),
            prefix: String::new(),
            access_key_id: access_key,
            secret_access_key: SecretString::new(secret_key),
            object_lock_mode: lock_mode,
            retention_days: cfg.storage.worm_lock_days,
            allow_insecure_http: false,
            multipart_part_size_bytes: DEFAULT_S3_MULTIPART_PART_BYTES,
        })?;
        return Ok(Box::new(s3));
    }
    let unc = cfg.storage.smb_unc.as_deref().ok_or_else(|| {
        PipelineError::InvalidStorageConfig(
            "Configure `storage.local_path`, `storage.s3_endpoint`, or `storage.smb_unc`."
                .to_string(),
        )
    })?;
    let user = cfg.storage.smb_username.as_deref().ok_or_else(|| {
        PipelineError::InvalidStorageConfig(
            "`storage.smb_username` is required for SMB targets.".to_string(),
        )
    })?;
    let pass = smb_password.ok_or_else(|| {
        PipelineError::InvalidStorageConfig(
            "SMB password missing (set `DB2WORM_SMB_PASSWORD`).".to_string(),
        )
    })?;
    let smb_cfg = Smb3Config::new(unc, user, pass.clone());
    Ok(Box::new(Smb3StorageBackend::connect(&smb_cfg).await?))
}

/// Extracts the configured remote storage host (from `s3_endpoint` or `smb_unc`) when `local_path` is unset (#70).
#[must_use]
pub fn extract_remote_storage_host(cfg: &DaemonConfig) -> Option<String> {
    if cfg.storage.local_path.is_some() {
        return None;
    }
    if let Some(ep) = cfg
        .storage
        .s3_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Ok(authority) = extract_host_from_endpoint(ep)
    {
        let host = if let Some(rest) = authority.strip_prefix('[') {
            rest.split(']').next().unwrap_or(rest)
        } else {
            authority.split(':').next().unwrap_or(&authority)
        };
        if !host.is_empty() {
            return Some(host.to_string());
        }
    }
    if let Some(unc) = cfg
        .storage
        .smb_unc
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let stripped = unc.trim_start_matches(['\\', '/']);
        let host = stripped.split(['\\', '/']).next().unwrap_or("").trim();
        if !host.is_empty() {
            return Some(host.trim_matches(['[', ']']).to_string());
        }
    }
    None
}

/// Checks network pre-flight (TailscaleStrict or OfflineLan) BEFORE opening any storage connection,
/// verifies `tailscale_target_ip` matches the remote storage host when both are IPs, and returns the
/// full `PreflightReport` so callers surface key-expiry & unattended-mode warnings (#70).
pub async fn check_network_gate(cfg: &DaemonConfig) -> Result<PreflightReport, PipelineError> {
    let storage_host = extract_remote_storage_host(cfg);
    let storage_ip = storage_host
        .as_deref()
        .and_then(|h| h.parse::<IpAddr>().ok());

    let target_ip: IpAddr = match cfg
        .tailscale_target_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let ip: IpAddr = raw.parse().map_err(|e| {
                PipelineError::PreflightBlocked(format!("invalid tailscale_target_ip '{raw}': {e}"))
            })?;
            if cfg.network_profile == NetworkProfile::TailscaleStrict
                && let Some(s_ip) = storage_ip
                && s_ip != ip
            {
                return Err(PipelineError::PreflightBlocked(format!(
                    "tailscale_target_ip ({ip}) does not match configured remote storage host IP ({s_ip})"
                )));
            }
            ip
        }
        None if cfg.network_profile == NetworkProfile::OfflineLan => {
            storage_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        }
        None => match storage_ip {
            Some(derived) => derived,
            None => {
                return Err(PipelineError::PreflightBlocked(
                    "tailscale_target_ip is required when network_profile = tailscale_strict"
                        .to_string(),
                ));
            }
        },
    };

    let ts_cfg = TailscaleConfig {
        profile: cfg.network_profile,
        ..Default::default()
    };
    let report = run_preflight(&ts_cfg, target_ip).await?;
    for w in &report.warnings {
        warn!(target_ip = %target_ip, warning = %w, "Tailscale pre-flight warning");
    }
    if !report.passed {
        return Err(PipelineError::PreflightBlocked(report.errors.join("; ")));
    }
    Ok(report)
}

/// Runs the complete end-to-end DB2WORM backup pipeline:
/// Network Gate -> Dynamic DiskGuard -> DB Backup -> Hash-Verified 7-Zip AES-256 (-mhe=on) ->
/// Atomic WORM Upload -> Dual-Check Staging Cleanup -> SQLite Catalog -> Chain/WORM-Aware Retention.
#[allow(clippy::too_many_arguments)]
pub async fn execute_backup_pipeline(
    cfg: &DaemonConfig,
    producer: &dyn BackupProducer,
    archiver: &SevenZipArchiver,
    backend: &dyn StorageBackend,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    backup_kind: BackupKind,
    copy_only: bool,
    estimated_db_bytes: u64,
    archive_password: Option<&SecretString>,
    observed_worm_level: WormProtectionLevel,
    disk_guard: &DiskGuardConfig,
) -> Result<BackupJobOutcome, PipelineError> {
    let op_id = OperationId::new();

    // 1. Network Pre-Flight Gate (TailscaleStrict or OfflineLan)
    check_network_gate(cfg).await?;

    // 1b. Fail-closed encryption gate BEFORE touching database or staging disk (#58)
    if cfg.encrypt_archives && archive_password.is_none_or(|p| p.expose().trim().is_empty()) {
        return Err(PipelineError::MissingArchivePassword);
    }

    // 2. Dynamic DiskGuard check on local staging directory
    let staging_dir = cfg.data_dir.join("staging").join(op_id.to_string());
    std::fs::create_dir_all(&staging_dir)?;
    let required = required_staging_bytes(estimated_db_bytes, backup_kind, disk_guard);
    let disk = match check_available_space(&staging_dir, required) {
        Ok(d) => d,
        Err(db2worm_core::CoreError::InsufficientDiskSpace {
            mount,
            available_bytes,
            required_bytes,
        }) => {
            let _ = std::fs::remove_dir_all(&staging_dir);
            return Err(PipelineError::InsufficientStagingDisk {
                mount,
                available: available_bytes,
                required: required_bytes,
            });
        }
        Err(err) => {
            let _ = std::fs::remove_dir_all(&staging_dir);
            return Err(PipelineError::Core(err));
        }
    };

    // 3. Native Database Backup
    let produced = producer
        .produce_backup(database_name, backup_kind, copy_only, &staging_dir)
        .await?;

    // 4. Hash-verified 7-Zip AES-256 (-mhe=on) compression & self-test
    let backup_id = BackupId::new();
    let now = Utc::now();
    let archive_file_name = format!(
        "{}_{}_{}_{}.7z",
        sanitize_identifier(&produced.database_name),
        produced.backup_kind.as_str(),
        now.format("%Y%m%dT%H%M%SZ"),
        backup_id
    );
    let local_archive_path = staging_dir.join(&archive_file_name);
    let packed = archiver
        .compress_files(
            &produced.local_file_path,
            &produced.sidecar_files,
            &local_archive_path,
            archive_password,
        )
        .await?;

    // Second defense-in-depth barrier: never upload plaintext when encryption is required (#58)
    if cfg.encrypt_archives && !packed.encrypted {
        return Err(PipelineError::UnencryptedArchiveRejected);
    }

    let honest_worm = cfg.storage.vendor_profile.clamp_level(observed_worm_level);
    let manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        backup_id,
        engine: produced.engine,
        database_name: produced.database_name.clone(),
        backup_kind: produced.backup_kind,
        is_copy_only: produced.is_copy_only,
        created_at_utc: now,
        created_at_epoch: now.timestamp(),
        archive_file_name,
        archive_size_bytes: packed.archive_size_bytes,
        archive_sha256: packed.archive_sha256,
        original_file_name: produced.original_file_name,
        original_size_bytes: produced.original_size_bytes,
        encrypted: packed.encrypted,
        header_encrypted: packed.header_encrypted,
        compression_level: packed.compression_level,
        server_free_bytes: disk.available_bytes,
        worm_level_at_upload: honest_worm,
        mssql_lsn: produced.mssql_lsn,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        source_id: produced.source_id,
        pg_globals_status: produced.pg_globals_status,
    };

    // 5. Atomic WORM-safe upload (.part -> remote size verify -> rename -> .manifest.json)
    let uploaded =
        upload_backup_atomic(backend, &cfg.storage.subdir, &local_archive_path, &manifest).await?;

    // 6. Dual-Check local staging cleanup (confirm remote archive & manifest size before delete!)
    let remote_archive_size = backend.file_size(&uploaded.archive_rel_path).await?;
    let remote_manifest_size = backend.file_size(&uploaded.manifest_rel_path).await?;
    if remote_archive_size != Some(manifest.archive_size_bytes)
        || remote_manifest_size.unwrap_or(0) == 0
    {
        return Err(PipelineError::RemoteVerificationFailed(
            uploaded.archive_rel_path,
        ));
    }
    let staging_cleaned = std::fs::remove_dir_all(&staging_dir).is_ok();

    // 7. Record backup & audit event in reconstructible SQLite catalog (never hold Mutex across `.await`)
    let (existing, all_manifests, pending_rows) = {
        let cat = catalog
            .lock()
            .map_err(|_| PipelineError::Producer("Catalog mutex poisoned".to_string()))?;
        cat.record_backup(
            &cfg.storage.target_id,
            &uploaded.archive_rel_path,
            &manifest,
        )?;
        cat.record_audit_event(&AuditEvent::success(
            op_id,
            "backup.complete",
            format!(
                "{} {} uploaded ({} B, worm={:?})",
                manifest.database_name,
                manifest.backup_kind.as_str(),
                manifest.archive_size_bytes,
                honest_worm
            ),
        ))?;
        // Read ALL active/pending_delete rows for this DB+target without a 10k row cap (#30)!
        let rows =
            cat.list_backups_for_retention(&manifest.database_name, &cfg.storage.target_id)?;
        let pending = cat.list_pending_deletes(&manifest.database_name, &cfg.storage.target_id)?;
        let manifests: Vec<BackupManifest> = rows.iter().map(|r| r.manifest.clone()).collect();
        (rows, manifests, pending)
    };

    // 8. Dependency- & WORM-aware retention sweep with lifecycle reconciliation (#8, #30, #67)
    let policy = RetentionPolicy {
        retention_days: cfg.storage.retention_days,
        worm_lock_days: cfg.storage.worm_lock_days,
        require_fresh_full_hours: 48,
    };
    let ret_plan = plan_retention(&all_manifests, &policy, Utc::now());
    if ret_plan.aborted_no_fresh_full {
        warn!(
            operation_id = %op_id,
            db = %manifest.database_name,
            "Retention cleanup skipped for regular backups: no fresh regular FULL within 48h (#67)"
        );
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "retention.skipped",
                format!(
                    "{}: retention deferred for regular chain (no fresh regular FULL within 48h)",
                    manifest.database_name
                ),
            ));
        }
    }

    // Reconcile any previously partial `pending_delete` rows + newly eligible `ret_plan.deletable` rows.
    let mut to_purge: Vec<db2worm_catalog::CatalogBackupRow> = pending_rows;
    for candidate in &ret_plan.deletable {
        if let Some(row) = existing
            .iter()
            .find(|r| r.manifest.backup_id == candidate.backup_id)
            && !to_purge
                .iter()
                .any(|p| p.manifest.backup_id == row.manifest.backup_id)
        {
            to_purge.push(row.clone());
        }
    }

    let mut retention_deleted = 0usize;
    for row in &to_purge {
        if let Ok(cat) = catalog.lock() {
            let _ = cat.mark_backup_lifecycle(
                row.manifest.backup_id,
                &row.target_id,
                LIFECYCLE_PENDING_DELETE,
            );
        }
        let archive_gone = match backend.delete_all_versions(&row.rel_path).await {
            Ok(_) | Err(StorageError::NotFound(_)) => true,
            Err(StorageError::AccessDenied { .. }) => {
                // Active WORM compliance lock on NAS — expected, restore to active until lock expires.
                warn!(path = %row.rel_path, "Skipping WORM-locked file during retention");
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.mark_backup_lifecycle(
                        row.manifest.backup_id,
                        &row.target_id,
                        LIFECYCLE_ACTIVE,
                    );
                }
                false
            }
            Err(err) => {
                warn!(path = %row.rel_path, error = %err, "Retention archive delete deferred");
                false
            }
        };

        if archive_gone {
            let manifest_rel = format!("{}{}", row.rel_path, db2worm_core::MANIFEST_FILE_SUFFIX);
            let manifest_gone = match backend.delete_all_versions(&manifest_rel).await {
                Ok(_) | Err(StorageError::NotFound(_)) => true,
                Err(StorageError::AccessDenied { .. }) => {
                    warn!(path = %manifest_rel, "Manifest still WORM-locked during retention; keeping pending_delete");
                    false
                }
                Err(err) => {
                    warn!(path = %manifest_rel, error = %err, "Retention manifest delete deferred; keeping pending_delete");
                    false
                }
            };
            if manifest_gone {
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.mark_backup_lifecycle(
                        row.manifest.backup_id,
                        &row.target_id,
                        LIFECYCLE_DELETED,
                    );
                }
                retention_deleted += 1;
            }
        }
    }

    info!(
        operation_id = %op_id,
        db = %manifest.database_name,
        kind = manifest.backup_kind.as_str(),
        archive = %uploaded.archive_rel_path,
        retention_deleted,
        "DB2WORM backup pipeline completed"
    );

    Ok(BackupJobOutcome {
        operation_id: op_id,
        manifest,
        remote_archive_path: uploaded.archive_rel_path,
        remote_manifest_path: uploaded.manifest_rel_path,
        staging_cleaned,
        retention_deleted,
        retention_aborted_no_fresh_full: ret_plan.aborted_no_fresh_full,
    })
}

struct DirCleanupGuard(PathBuf);

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Automated Restore-Test runner without a live DB verifier (performs archive/chain verification only
/// and honestly reports `checkdb_passed = false, passed = false` so no false recovery proof is recorded, #4).
pub async fn execute_automated_restore_test(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    archiver: &SevenZipArchiver,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    archive_password: Option<&SecretString>,
) -> Result<RestoreTestRecord, PipelineError> {
    execute_automated_restore_test_with_verifier(
        cfg,
        backend,
        archiver,
        catalog,
        database_name,
        archive_password,
        None,
    )
    .await
}

/// Automated Restore-Test runner with optional `LiveRestoreVerifier` (#4, #65):
/// - Extracts under `<data_dir>/restore_tests/<op_id>` (never system `/tmp`, with DiskGuard pre-check & auto-cleanup).
/// - Persists failed AND unverified runs into `CatalogStore` so an older passing test never masks a newer failure.
/// - Sets `checkdb_passed = true` and `passed = true` ONLY when a live verifier actually executes an isolated restore & check!
pub async fn execute_automated_restore_test_with_verifier(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    archiver: &SevenZipArchiver,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    archive_password: Option<&SecretString>,
    verifier: Option<&dyn LiveRestoreVerifier>,
) -> Result<RestoreTestRecord, PipelineError> {
    let op_id = OperationId::new();
    let started = Instant::now();
    let work_dir = cfg.data_dir.join("restore_tests").join(op_id.to_string());
    let _cleanup_guard = DirCleanupGuard(work_dir.clone());

    let run_res: Result<RestoreTestRecord, PipelineError> = async {
        check_network_gate(cfg).await?;
        let timelines = reconstruct_all_timelines(backend, &cfg.storage.subdir).await?;
        let timeline = timelines
            .into_iter()
            .find(|t| t.database_name.eq_ignore_ascii_case(database_name))
            .ok_or_else(|| {
                PipelineError::Restore(db2worm_restore::RestoreError::NoManifestsFound(
                    database_name.to_string(),
                ))
            })?;

        std::fs::create_dir_all(&work_dir)?;
        let is_pg = timeline.engine == DatabaseEngine::PostgreSql;

        if is_pg {
            let manifest = select_latest_postgres_manifest(&timeline.manifests, None)?;
            let (dump_path, globals_path) = stage_and_decrypt_postgres_dump(
                backend,
                &cfg.storage.subdir,
                manifest,
                archiver,
                archive_password,
                &work_dir,
            )
            .await?;
            let test_db = format!("{}_RestoreTest", manifest.database_name);
            let _script = generate_postgres_restore_script(
                &test_db,
                false,
                &dump_path,
                globals_path.as_deref(),
            )?;
            // Validate PostgreSQL Custom-format magic header (`PGDMP`) before claiming archive is valid (#4).
            let raw_head = std::fs::read(&dump_path)?;
            if !raw_head.starts_with(b"PGDMP") {
                return Err(PipelineError::Producer(format!(
                    "Extracted PostgreSQL payload '{}' lacks valid PGDMP custom-format header",
                    dump_path
                )));
            }
            let files_restored = if globals_path.is_some() { 2 } else { 1 };
            let (passed, checkdb_passed, summary) = if let Some(live) = verifier {
                let live_detail = live
                    .verify_postgres_restore(&test_db, &dump_path, globals_path.as_deref())
                    .await?;
                let duration_secs = started.elapsed().as_secs();
                (
                    true,
                    true,
                    format!(
                        "Live PostgreSQL restore verified{} for '{}' in {}s: {live_detail}",
                        if globals_path.is_some() {
                            " (+ globals.sql)"
                        } else {
                            ""
                        },
                        test_db,
                        duration_secs
                    ),
                )
            } else {
                let duration_secs = started.elapsed().as_secs();
                (
                    false,
                    false,
                    format!(
                        "Archive verified & decrypted ({files_restored} file(s){}) in {}s; live PostgreSQL restore NOT executed (no restore verifier configured)",
                        if globals_path.is_some() {
                            ", globals.sql"
                        } else {
                            ""
                        },
                        duration_secs
                    ),
                )
            };
            let duration_secs = started.elapsed().as_secs();
            Ok(RestoreTestRecord {
                operation_id: op_id,
                database_name: manifest.database_name.clone(),
                tested_at_utc: Utc::now(),
                target_point_in_time_utc: manifest.created_at_utc,
                duration_secs,
                files_restored,
                checkdb_passed,
                passed,
                summary,
            })
        } else {
            let plan = build_mssql_plan_from_manifests(&timeline.manifests, None)?;
            let extracted = stage_and_decrypt_chain(
                backend,
                &cfg.storage.subdir,
                &timeline.manifests,
                &plan,
                archiver,
                archive_password,
                &work_dir,
            )
            .await?;

            let test_db = format!("{}_RestoreTest", plan.database_name);
            let first_full = plan.steps.first();
            let sql = generate_mssql_restore_script_with_options(
                &test_db,
                &extracted,
                &MsSqlRestoreScriptOptions {
                    allow_overwrite: false,
                    stop_at_utc: None,
                    server_utc_offset_minutes: first_full
                        .and_then(|s| s.server_utc_offset_minutes),
                    logical_files: first_full
                        .map(|s| s.logical_files.as_slice())
                        .unwrap_or(&[]),
                    relocate_data_dir: None,
                },
            )?;
            let (passed, checkdb_passed, summary) = if let Some(live) = verifier {
                let live_detail = live
                    .verify_mssql_restore(&test_db, &extracted, &sql)
                    .await?;
                let duration_secs = started.elapsed().as_secs();
                (
                    true,
                    true,
                    format!(
                        "Live MS SQL restore & DBCC CHECKDB passed ({} archive(s)) for '{}' in {}s: {live_detail}",
                        extracted.len(),
                        test_db,
                        duration_secs
                    ),
                )
            } else {
                let duration_secs = started.elapsed().as_secs();
                (
                    false,
                    false,
                    format!(
                        "Archive verified & decrypted ({} archive(s)) in {}s; live MS SQL restore & DBCC CHECKDB NOT executed (no restore verifier configured)",
                        extracted.len(),
                        duration_secs
                    ),
                )
            };
            let duration_secs = started.elapsed().as_secs();
            Ok(RestoreTestRecord {
                operation_id: op_id,
                database_name: plan.database_name.clone(),
                tested_at_utc: Utc::now(),
                target_point_in_time_utc: plan.covered_until_utc,
                duration_secs,
                files_restored: extracted.len(),
                checkdb_passed,
                passed,
                summary,
            })
        }
    }
    .await;

    match run_res {
        Ok(rec) => {
            let cat = catalog
                .lock()
                .map_err(|_| PipelineError::Producer("Catalog mutex poisoned".to_string()))?;
            cat.record_restore_test(&rec)?;
            if rec.passed {
                cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "restore_test.complete",
                    rec.summary.clone(),
                ))?;
            } else {
                cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "restore_test.unverified",
                    "E_RESTORE_UNVERIFIED",
                    rec.summary.clone(),
                ))?;
            }
            Ok(rec)
        }
        Err(err) => {
            // Always persist failed restore test attempts so older passing records cannot mask failures (#4)!
            if let Ok(cat) = catalog.lock() {
                let failed_rec = RestoreTestRecord {
                    operation_id: op_id,
                    database_name: database_name.to_string(),
                    tested_at_utc: Utc::now(),
                    target_point_in_time_utc: Utc::now(),
                    duration_secs: started.elapsed().as_secs(),
                    files_restored: 0,
                    checkdb_passed: false,
                    passed: false,
                    summary: format!("Restore test failed: {err}"),
                };
                let _ = cat.record_restore_test(&failed_rec);
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "restore_test.failed",
                    "E_RESTORE_TEST",
                    failed_rec.summary,
                ));
            }
            Err(err)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use db2worm_archiver::SevenZipConfig;
    use tempfile::tempdir;

    use super::*;

    struct MockProducer {
        payload: Vec<u8>,
    }

    #[async_trait]
    impl BackupProducer for MockProducer {
        async fn produce_backup(
            &self,
            database_name: &str,
            backup_kind: BackupKind,
            copy_only: bool,
            staging_dir: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            let ext = if backup_kind == BackupKind::Log {
                "trn"
            } else {
                "bak"
            };
            let file_name = format!("{database_name}_{}.{ext}", backup_kind.as_str());
            let path = staging_dir.join(&file_name);
            std::fs::write(&path, &self.payload)?;
            Ok(ProducedBackup {
                engine: DatabaseEngine::MsSql,
                database_name: database_name.to_string(),
                backup_kind,
                is_copy_only: copy_only,
                local_file_path: path,
                sidecar_files: Vec::new(),
                original_file_name: file_name,
                original_size_bytes: self.payload.len() as u64,
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: "100".to_string(),
                    last_lsn: "150".to_string(),
                    checkpoint_lsn: "100".to_string(),
                    database_backup_lsn: "100".to_string(),
                    backup_set_guid: "guid-pipe-1".to_string(),
                    differential_base_guid: None,
                    recovery_fork_id: "fork-pipe-1".to_string(),
                    is_damaged: false,
                    ..Default::default()
                }),
                source_id: None,
                pg_globals_status: None,
            })
        }
    }

    #[tokio::test]
    async fn full_backup_pipeline_and_automated_restore_test_succeed_offline() {
        let Ok(sz_cfg) = SevenZipConfig::discover() else {
            if std::env::var_os("CI").is_some() {
                panic!("7-Zip binary must be installed in CI");
            }
            eprintln!("Skipping pipeline 7z test: 7z not found");
            return;
        };
        let archiver = SevenZipArchiver::new(sz_cfg).unwrap();
        let dir = tempdir().unwrap();
        let nas_dir = dir.path().join("nas");

        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            ..Default::default()
        };
        cfg.storage.local_path = Some(nas_dir.clone());
        cfg.storage.smb_unc = None;

        let backend = LocalStorageBackend::new_simulated_worm(&nas_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
        let producer = MockProducer {
            payload: b"PIPE-TEST-MSSQL-BACKUP".repeat(256),
        };
        let password = SecretString::new("Pipeline-Test-Passphrase!".to_string());
        let guard = DiskGuardConfig {
            full_reserve_bytes: 0,
            diff_reserve_bytes: 0,
            log_reserve_bytes: 0,
            staging_multiplier_percent: 100,
        };

        let outcome = execute_backup_pipeline(
            &cfg,
            &producer,
            &archiver,
            &backend,
            &catalog,
            "OrdersDB",
            BackupKind::Full,
            false,
            4096,
            Some(&password),
            WormProtectionLevel::Verified,
            &guard,
        )
        .await
        .unwrap();

        assert!(outcome.staging_cleaned);
        assert_eq!(outcome.manifest.database_name, "OrdersDB");
        assert_eq!(
            outcome.manifest.worm_level_at_upload,
            WormProtectionLevel::Verified
        );

        // 1) Offline archive-only restore test (no live DB verifier) MUST NOT falsely report CHECKDB passed (#4)!
        let unverified_rec = execute_automated_restore_test(
            &cfg,
            &backend,
            &archiver,
            &catalog,
            "OrdersDB",
            Some(&password),
        )
        .await
        .unwrap();
        assert!(!unverified_rec.passed);
        assert!(!unverified_rec.checkdb_passed);
        assert_eq!(unverified_rec.files_restored, 1);

        // 2) Live verifier executing real isolated restore + CHECKDB records `passed = true, checkdb_passed = true` (#4)!
        struct MockLiveVerifier {
            fail_with: Option<&'static str>,
        }
        #[async_trait]
        impl LiveRestoreVerifier for MockLiveVerifier {
            async fn verify_mssql_restore(
                &self,
                _target_db: &str,
                steps: &[(BackupKind, String)],
                script_sql: &str,
            ) -> Result<String, PipelineError> {
                if let Some(msg) = self.fail_with {
                    return Err(PipelineError::Producer(msg.to_string()));
                }
                assert!(!steps.is_empty());
                assert!(script_sql.contains("DBCC CHECKDB"));
                Ok("DBCC CHECKDB found 0 allocation errors and 0 consistency errors".to_string())
            }
            async fn verify_postgres_restore(
                &self,
                _target_db: &str,
                dump_path: &str,
                _globals_path: Option<&str>,
            ) -> Result<String, PipelineError> {
                if let Some(msg) = self.fail_with {
                    return Err(PipelineError::Producer(msg.to_string()));
                }
                assert!(std::path::Path::new(dump_path).is_file());
                Ok("pg_restore into isolated test DB succeeded".to_string())
            }
        }

        let live_ok = MockLiveVerifier { fail_with: None };
        let rec = execute_automated_restore_test_with_verifier(
            &cfg,
            &backend,
            &archiver,
            &catalog,
            "OrdersDB",
            Some(&password),
            Some(&live_ok),
        )
        .await
        .unwrap();
        assert!(rec.passed);
        assert!(rec.checkdb_passed);
        assert_eq!(rec.files_restored, 1);

        // 3) Failing live verifier MUST persist a failed RestoreTestRecord so prior pass cannot mask it (#4)!
        let live_fail = MockLiveVerifier {
            fail_with: Some("DBCC CHECKDB found consistency error 8939"),
        };
        assert!(
            execute_automated_restore_test_with_verifier(
                &cfg,
                &backend,
                &archiver,
                &catalog,
                "OrdersDB",
                Some(&password),
                Some(&live_fail),
            )
            .await
            .is_err()
        );
        let recorded = catalog.lock().unwrap().list_restore_tests(5).unwrap();
        assert_eq!(recorded.len(), 3);
        assert!(!recorded[0].passed);
        assert!(!recorded[0].checkdb_passed);

        // Restore-test extraction dirs under `<data_dir>/restore_tests` must be cleaned up automatically (#65)!
        assert_eq!(cleanup_stale_restore_test_dirs(&cfg.data_dir), 0);

        // PostgreSQL backup pipeline (with globals.sql sidecar) + live restore test!
        struct MockPgProducer;
        #[async_trait]
        impl BackupProducer for MockPgProducer {
            async fn produce_backup(
                &self,
                database_name: &str,
                _backup_kind: BackupKind,
                copy_only: bool,
                staging_dir: &Path,
            ) -> Result<ProducedBackup, PipelineError> {
                let dump_name = format!("{database_name}_FULL.dump");
                let dump_path = staging_dir.join(&dump_name);
                let globals_path = staging_dir.join(format!("{database_name}_globals.sql"));
                std::fs::write(&dump_path, b"PGDMP_TEST_STREAM".repeat(128))?;
                std::fs::write(&globals_path, b"CREATE ROLE app_user;\n")?;
                Ok(ProducedBackup {
                    engine: DatabaseEngine::PostgreSql,
                    database_name: database_name.to_string(),
                    backup_kind: BackupKind::Full,
                    is_copy_only: copy_only,
                    local_file_path: dump_path,
                    sidecar_files: vec![globals_path],
                    original_file_name: dump_name,
                    original_size_bytes: 2176,
                    mssql_lsn: None,
                    source_id: None,
                    pg_globals_status: Some(PgGlobalsStatus::Included),
                })
            }
        }

        let pg_outcome = execute_backup_pipeline(
            &cfg,
            &MockPgProducer,
            &archiver,
            &backend,
            &catalog,
            "shopdb",
            BackupKind::Full,
            false,
            2048,
            Some(&password),
            WormProtectionLevel::Configured,
            &guard,
        )
        .await
        .unwrap();
        assert!(pg_outcome.staging_cleaned);
        assert_eq!(pg_outcome.manifest.engine, DatabaseEngine::PostgreSql);
        assert_eq!(
            pg_outcome.manifest.pg_globals_status,
            Some(PgGlobalsStatus::Included)
        );

        let pg_rec = execute_automated_restore_test_with_verifier(
            &cfg,
            &backend,
            &archiver,
            &catalog,
            "shopdb",
            Some(&password),
            Some(&live_ok),
        )
        .await
        .unwrap();
        assert!(pg_rec.passed);
        assert!(pg_rec.checkdb_passed);
        assert_eq!(pg_rec.files_restored, 2);
        assert!(pg_rec.summary.contains("globals.sql"));
    }

    #[tokio::test]
    async fn pipeline_blocks_on_insufficient_disk_and_invalid_storage_config() {
        let dir = tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            ..Default::default()
        };
        cfg.storage.local_path = None;
        cfg.storage.smb_unc = None;
        assert!(matches!(
            open_configured_storage(&cfg, None).await,
            Err(PipelineError::InvalidStorageConfig(_))
        ));

        // SMB missing username / missing password branches
        cfg.storage.smb_unc = Some(r"\\100.64.0.10\sqlbackup".to_string());
        cfg.storage.smb_username = None;
        assert!(matches!(
            open_configured_storage(&cfg, None).await,
            Err(PipelineError::InvalidStorageConfig(_))
        ));
        cfg.storage.smb_username = Some("sqlbackup".to_string());
        assert!(matches!(
            open_configured_storage(&cfg, None).await,
            Err(PipelineError::InvalidStorageConfig(_))
        ));

        // S3 Object Lock missing bucket / missing credentials branches
        let mut s3_cfg = cfg.clone();
        s3_cfg.storage.smb_unc = None;
        s3_cfg.storage.s3_endpoint = Some("https://s3.eu-central-1.amazonaws.com".to_string());
        s3_cfg.storage.s3_bucket = None;
        assert!(matches!(
            open_configured_storage(&s3_cfg, None).await,
            Err(PipelineError::InvalidStorageConfig(_))
        ));
        s3_cfg.storage.s3_bucket = Some("worm-bucket".to_string());
        s3_cfg.storage.s3_access_key_env = Some("DB2WORM_NONEXISTENT_S3_AK_TEST".to_string());
        assert!(matches!(
            open_configured_storage(&s3_cfg, None).await,
            Err(PipelineError::InvalidStorageConfig(_))
        ));

        // Network pre-flight gate error branches (#70: mismatched storage host IP rejected BEFORE storage connect!)
        let mut ts_cfg = cfg.clone();
        ts_cfg.network_profile = NetworkProfile::TailscaleStrict;
        ts_cfg.tailscale_target_ip = None;
        ts_cfg.storage.smb_unc = None;
        assert!(matches!(
            check_network_gate(&ts_cfg).await,
            Err(PipelineError::PreflightBlocked(_))
        ));
        ts_cfg.tailscale_target_ip = Some("not-an-ip".to_string());
        assert!(matches!(
            check_network_gate(&ts_cfg).await,
            Err(PipelineError::PreflightBlocked(_))
        ));
        // Mismatched `tailscale_target_ip` vs `smb_unc` host IP MUST fail closed (#70)!
        ts_cfg.tailscale_target_ip = Some("100.64.0.10".to_string());
        ts_cfg.storage.smb_unc = Some(r"\\192.168.1.50\sqlbackup".to_string());
        ts_cfg.storage.local_path = None;
        let mismatch_err = check_network_gate(&ts_cfg).await.unwrap_err();
        assert!(
            mismatch_err
                .to_string()
                .contains("does not match configured remote storage host IP")
        );
        // Same check for S3 endpoint host IP (#70)
        ts_cfg.storage.smb_unc = None;
        ts_cfg.storage.s3_endpoint = Some("https://192.168.1.50:9000".to_string());
        assert!(
            check_network_gate(&ts_cfg)
                .await
                .unwrap_err()
                .to_string()
                .contains("does not match configured remote storage host IP")
        );

        // Automated restore test on unknown DB returns RestoreError::NoManifestsFound
        let Ok(sz_cfg) = SevenZipConfig::discover() else {
            if std::env::var_os("CI").is_some() {
                panic!("7-Zip binary must be installed in CI");
            }
            return;
        };
        let archiver = SevenZipArchiver::new(sz_cfg).unwrap();
        let backend = LocalStorageBackend::new(dir.path().join("nas")).unwrap();
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
        assert!(matches!(
            execute_automated_restore_test(&cfg, &backend, &archiver, &catalog, "UnknownDB", None)
                .await,
            Err(PipelineError::Restore(
                db2worm_restore::RestoreError::NoManifestsFound(_)
            ))
        ));
        let producer = MockProducer {
            payload: b"small".to_vec(),
        };
        // Fail-closed encryption gate: unset, empty, or whitespace password MUST fail BEFORE DB backup!
        let mut enc_cfg = cfg.clone();
        enc_cfg.encrypt_archives = true;
        let zero_guard = DiskGuardConfig {
            full_reserve_bytes: 0,
            diff_reserve_bytes: 0,
            log_reserve_bytes: 0,
            staging_multiplier_percent: 100,
        };
        let empty_pw = SecretString::new("");
        let ws_pw = SecretString::new("   \t ");
        for bad_pw in [None, Some(&empty_pw), Some(&ws_pw)] {
            let err = execute_backup_pipeline(
                &enc_cfg,
                &producer,
                &archiver,
                &backend,
                &catalog,
                "OrdersDB",
                BackupKind::Full,
                false,
                1024,
                bad_pw,
                WormProtectionLevel::Standard,
                &zero_guard,
            )
            .await
            .unwrap_err();
            assert!(matches!(err, PipelineError::MissingArchivePassword));
        }

        // Deliberately unencrypted config (`encrypt_archives = false`) succeeds with None password.
        let mut plain_cfg = cfg.clone();
        plain_cfg.encrypt_archives = false;
        let plain_outcome = execute_backup_pipeline(
            &plain_cfg,
            &producer,
            &archiver,
            &backend,
            &catalog,
            "PlainDB",
            BackupKind::Full,
            false,
            1024,
            None,
            WormProtectionLevel::Standard,
            &zero_guard,
        )
        .await
        .unwrap();
        assert!(!plain_outcome.manifest.encrypted);

        // Impossibly huge reserve MUST trip DiskGuard BEFORE touching DB!
        let mut guard_cfg = cfg.clone();
        guard_cfg.encrypt_archives = false;
        let impossible_guard = DiskGuardConfig {
            full_reserve_bytes: u64::MAX / 2,
            ..Default::default()
        };
        let err = execute_backup_pipeline(
            &guard_cfg,
            &producer,
            &archiver,
            &backend,
            &catalog,
            "OrdersDB",
            BackupKind::Full,
            false,
            1024,
            None,
            WormProtectionLevel::Standard,
            &impossible_guard,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PipelineError::InsufficientStagingDisk { .. }));

        // Regression test for #17: PostgreSQL-only deployment with failed RestoreTest MUST NOT send ALL CLEAR when Log runs!
        let mut pg_cfg = cfg.clone();
        pg_cfg.network_profile = NetworkProfile::OfflineLan;
        pg_cfg.encrypt_archives = false;
        pg_cfg.storage.local_path = Some(dir.path().join("pg_nas"));
        pg_cfg.storage.smb_unc = None;
        pg_cfg.databases = vec![crate::config::DatabaseTargetConfig {
            name: "shop_pg".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            username: Some("postgres".to_string()),
            password_env: None,
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            sql_compress: false,
            enabled: true,
        }];
        let pg_cat = Mutex::new(CatalogStore::open_in_memory().unwrap());
        let rt_res = crate::executor::execute_scheduled_action(
            &pg_cfg,
            &pg_cat,
            crate::scheduler::ScheduledAction::RestoreTest,
        )
        .await;
        assert!(!rt_res.failed_dbs.is_empty());
        assert_eq!(rt_res.alert_decision, "send_new_alert");

        let log_res = crate::executor::execute_scheduled_action(
            &pg_cfg,
            &pg_cat,
            crate::scheduler::ScheduledAction::Log,
        )
        .await;
        assert_eq!(log_res.alert_decision, "skipped_inapplicable");
        assert!(!log_res.dead_man_pinged);
        // Active RestoreTest incident MUST STILL be present on disk!
        let persisted =
            db2worm_notify::AlertState::load(&pg_cfg.data_dir.join("daemon_alert_state.json"))
                .unwrap();
        assert!(persisted.scoped.contains_key("RestoreTest"));
    }
}
