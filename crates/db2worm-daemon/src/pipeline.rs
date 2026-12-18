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
    sanitize_identifier, sha256_file,
};
use db2worm_restore::{
    MsSqlRestoreScriptOptions, ReconstructedDbTimeline, build_mssql_plan_from_manifests,
    generate_mssql_restore_script_with_options, generate_postgres_restore_script,
    reconstruct_all_timelines, select_latest_postgres_manifest,
    stage_and_decrypt_chain_with_options, stage_and_decrypt_postgres_dump_with_options,
};
use db2worm_storage::{
    DEFAULT_S3_MULTIPART_PART_BYTES, LocalStorageBackend, S3Config, S3ObjectLockBackend,
    S3ObjectLockMode, Smb3Config, Smb3StorageBackend, StorageBackend, StorageError, UploadOptions,
    extract_host_from_endpoint, join_rel, normalize_rel_path, upload_backup_atomic_with_options,
};
use db2worm_tailscale::{PreflightReport, TailscaleConfig, run_preflight};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};

use crate::config::DaemonConfig;
use crate::jobs::{ArchiveFormat, render_backup_filename};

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

    #[error("Database skipped because it is not ONLINE: {0}")]
    DatabaseSkippedOffline(String),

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
    /// Parent directory under which temporary restore-test extraction subdirectories are created.
    /// Defaults to `<data_dir>/restore_tests`; remote SQL Server connections using `sql_server_staging_dir`
    /// override this to `<data_dir>/staging` so SQL Server can access extracted backups (#114).
    fn staging_work_parent(&self, data_dir: &Path) -> PathBuf {
        data_dir.join("restore_tests")
    }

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

/// Cleans up leftover restore-test and standby extraction directories under `<data_dir>/restore_tests`
/// and `<data_dir>/staging/_restore_test_*` / `_standby_*` on daemon startup (#65, #114).
pub fn cleanup_stale_restore_test_dirs(data_dir: &Path) -> usize {
    let mut removed = 0;
    let root = data_dir.join("restore_tests");
    if let Ok(rd) = std::fs::read_dir(&root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && std::fs::remove_dir_all(&p).is_ok() {
                removed += 1;
            }
        }
    }
    let staging = data_dir.join("staging");
    if let Ok(rd) = std::fs::read_dir(&staging) {
        for entry in rd.flatten() {
            let p = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if p.is_dir()
                && (name_str.starts_with("_restore_test_") || name_str.starts_with("_standby_"))
                && std::fs::remove_dir_all(&p).is_ok()
            {
                removed += 1;
            }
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

    /// Optional post-backup SQL hook executed ONLY after the backup is safely published/journaled
    /// so a hook failure can NEVER trigger staging deletion of an already-truncated regular `.trn` (#114).
    async fn run_after_backup_hook(&self, _database_name: &str) -> Result<(), PipelineError> {
        Ok(())
    }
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
        let access_key = crate::secrets::resolve_secret(&cfg.data_dir, ak_env)
            .map(|s| s.expose().to_string())
            .ok_or_else(|| {
                PipelineError::InvalidStorageConfig(format!(
                    "S3 access key '{ak_env}' is missing (set env var or save in Settings -> Secret Vault)."
                ))
            })?;
        let secret_key = crate::secrets::resolve_secret(&cfg.data_dir, sk_env).ok_or_else(|| {
            PipelineError::InvalidStorageConfig(format!(
                "S3 secret key '{sk_env}' is missing (set env var or save in Settings -> Secret Vault)."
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
            secret_access_key: secret_key,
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
                    "tailscale_target_ip ({ip}) does not match configured remote storage host IP ({s_ip}). Update tailscale_target_ip in Settings to '{s_ip}', or switch network_profile to 'offline_lan' if not using Tailscale."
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
                    "tailscale_target_ip is required when network_profile = tailscale_strict (or switch network_profile to 'offline_lan' in Settings if not using Tailscale)"
                        .to_string(),
                ));
            }
        },
    };

    let ts_cfg = TailscaleConfig {
        profile: cfg.network_profile,
        ..Default::default()
    };
    let report = match run_preflight(&ts_cfg, target_ip).await {
        Ok(r) => r,
        Err(err) => {
            return Err(PipelineError::PreflightBlocked(format!(
                "{err}. Hint: switch Network Profile to 'Air-Gapped Offline LAN' in Settings if testing without Tailscale, or install/start Tailscale and set the matching Tailscale Target IP."
            )));
        }
    };
    for w in &report.warnings {
        warn!(target_ip = %target_ip, warning = %w, "Tailscale pre-flight warning");
    }
    if !report.passed {
        return Err(PipelineError::PreflightBlocked(format!(
            "{} (Hint: switch Network Profile to 'Air-Gapped Offline LAN' if not using Tailscale, or verify Tailscale Target IP in Settings.)",
            report.errors.join("; ")
        )));
    }
    Ok(report)
}

fn default_pending_archive_format() -> ArchiveFormat {
    ArchiveFormat::SevenZip
}

fn default_pending_subfolder_per_db() -> bool {
    true
}

/// Durable journal entry persisted after a native regular `LOG` backup succeeds so an interrupted
/// compression or upload can be retried before the next `LOG` is taken without losing transactions (#20, #115).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingUploadRecord {
    pub backup_id: BackupId,
    pub database_name: String,
    pub engine: DatabaseEngine,
    pub backup_kind: BackupKind,
    pub is_copy_only: bool,
    pub staging_dir: PathBuf,
    pub local_native_path: PathBuf,
    pub original_file_name: String,
    pub original_size_bytes: u64,
    #[serde(default)]
    pub sidecar_files: Vec<PathBuf>,
    pub mssql_lsn: Option<MsSqlLsnMetadata>,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub pg_globals_status: Option<PgGlobalsStatus>,
    #[serde(default = "default_pending_archive_format")]
    pub archive_format: ArchiveFormat,
    #[serde(default = "default_pending_subfolder_per_db")]
    pub subfolder_per_database: bool,
    #[serde(default)]
    pub local_archive_path: Option<PathBuf>,
    #[serde(default)]
    pub manifest: Option<BackupManifest>,
    pub server_free_bytes: u64,
    pub created_at_utc: chrono::DateTime<Utc>,
}

fn pending_uploads_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("pending_uploads")
}

fn pending_record_path(data_dir: &Path, backup_id: BackupId) -> PathBuf {
    pending_uploads_dir(data_dir).join(format!("{backup_id}.json"))
}

fn save_pending_record(data_dir: &Path, rec: &PendingUploadRecord) -> Result<(), PipelineError> {
    let dir = pending_uploads_dir(data_dir);
    std::fs::create_dir_all(&dir)?;
    let path = pending_record_path(data_dir, rec.backup_id);
    let tmp = dir.join(format!(".{}.tmp", OperationId::new()));
    let json = serde_json::to_string_pretty(rec)
        .map_err(|e| PipelineError::Producer(format!("pending journal serialize: {e}")))?;
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    db2worm_core::atomic_replace_file(&tmp, &path)?;
    Ok(())
}

/// Lists all persisted pending uploads (oldest first) for a specific database (or all DBs when `None`, #20).
pub fn list_pending_uploads(
    data_dir: &Path,
    database_name: Option<&str>,
) -> Vec<PendingUploadRecord> {
    list_pending_uploads_for_source(data_dir, database_name, None)
}

/// Lists persisted pending uploads filtered by database name and optional `source_id` (#20, #103).
pub fn list_pending_uploads_for_source(
    data_dir: &Path,
    database_name: Option<&str>,
    source_id: Option<&str>,
) -> Vec<PendingUploadRecord> {
    let dir = pending_uploads_dir(data_dir);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(rec) = serde_json::from_str::<PendingUploadRecord>(&raw)
            && database_name.is_none_or(|db| rec.database_name.eq_ignore_ascii_case(db))
            && source_id.is_none_or(|sid| {
                rec.source_id
                    .as_deref()
                    .is_none_or(|rs| rs.eq_ignore_ascii_case(sid))
            })
        {
            records.push(rec);
        }
    }
    records.sort_by_key(|r| r.created_at_utc);
    records
}

/// Replays any pending regular `LOG` uploads whose compression, upload, or manifest publication was
/// interrupted previously, ensuring zero LSN gaps before taking the next `LOG` (#20, #115).
pub async fn replay_pending_uploads(
    cfg: &DaemonConfig,
    archiver: Option<&SevenZipArchiver>,
    backend: &dyn StorageBackend,
    catalog: &Mutex<CatalogStore>,
    database_name: Option<&str>,
    archive_password: Option<&SecretString>,
    observed_worm_level: WormProtectionLevel,
) -> Result<usize, PipelineError> {
    replay_pending_uploads_for_source(
        cfg,
        archiver,
        backend,
        catalog,
        database_name,
        None,
        archive_password,
        observed_worm_level,
    )
    .await
}

/// Replays pending uploads scoped to an optional `source_id`, supporting `ArchiveFormat::SevenZip`,
/// `ArchiveFormat::Zip`, and `ArchiveFormat::None` raw native segments with encryption & atomic manifest publication (#20, #98, #103, #115).
#[allow(clippy::too_many_arguments)]
pub async fn replay_pending_uploads_for_source(
    cfg: &DaemonConfig,
    archiver: Option<&SevenZipArchiver>,
    backend: &dyn StorageBackend,
    catalog: &Mutex<CatalogStore>,
    database_name: Option<&str>,
    source_id: Option<&str>,
    archive_password: Option<&SecretString>,
    observed_worm_level: WormProtectionLevel,
) -> Result<usize, PipelineError> {
    let pending = list_pending_uploads_for_source(&cfg.data_dir, database_name, source_id);
    if pending.is_empty() {
        return Ok(0);
    }
    if cfg.encrypt_archives && archive_password.is_none_or(|p| p.expose().trim().is_empty()) {
        return Err(PipelineError::MissingArchivePassword);
    }

    let mut replayed = 0usize;
    let honest_worm = cfg.storage.vendor_profile.clamp_level(observed_worm_level);

    for mut rec in pending {
        let op_id = OperationId::new();
        if cfg.encrypt_archives && rec.archive_format == ArchiveFormat::None {
            return Err(PipelineError::UnencryptedArchiveRejected);
        }
        // 1) Ensure encrypted/compressed archive (or raw native file) + manifest exist locally (never reuse plaintext cache when encryption is on, #98).
        let cached_valid = match (&rec.local_archive_path, &rec.manifest) {
            (Some(arch), Some(m)) if arch.is_file() => {
                if cfg.encrypt_archives && !m.encrypted {
                    if !rec.local_native_path.is_file() {
                        return Err(PipelineError::UnencryptedArchiveRejected);
                    }
                    warn!(
                        operation_id = %op_id,
                        backup_id = %rec.backup_id,
                        "Cached pending archive is unencrypted while encrypt_archives = true; re-compressing encrypted (#98)"
                    );
                    if arch != &rec.local_native_path {
                        let _ = std::fs::remove_file(arch);
                    }
                    None
                } else {
                    Some((arch.clone(), m.clone()))
                }
            }
            _ => None,
        };
        let (local_archive_path, manifest) = match cached_valid {
            Some(pair) => pair,
            None => {
                if !rec.local_native_path.is_file() {
                    return Err(PipelineError::Producer(format!(
                        "Pending {} segment '{}' is missing its native file '{}' on disk — manual investigation required before continuing log chain",
                        rec.backup_kind.as_str(),
                        rec.backup_id,
                        rec.local_native_path.display()
                    )));
                }
                let base_stem = format!(
                    "{}_{}_{}_{}",
                    sanitize_identifier(&rec.database_name),
                    rec.backup_kind.as_str(),
                    rec.created_at_utc.format("%Y%m%dT%H%M%SZ"),
                    rec.backup_id
                );
                let (
                    archive_file_name,
                    arch_path,
                    packed_size,
                    packed_sha256,
                    packed_encrypted,
                    packed_header_encrypted,
                    packed_level,
                    pg_globals_status,
                ) = match rec.archive_format {
                    ArchiveFormat::None => {
                        if cfg.encrypt_archives {
                            return Err(PipelineError::UnencryptedArchiveRejected);
                        }
                        let native_ext = Path::new(&rec.original_file_name)
                            .extension()
                            .and_then(|e| e.to_str())
                            .unwrap_or("trn");
                        let fname = format!("{base_stem}.{native_ext}");
                        let hash_path = rec.local_native_path.clone();
                        let (sha, size) =
                            tokio::task::spawn_blocking(move || sha256_file(&hash_path))
                                .await
                                .map_err(|e| {
                                    PipelineError::Producer(format!("Hash task join failed: {e}"))
                                })??;
                        let pg_status = match &rec.pg_globals_status {
                            Some(
                                PgGlobalsStatus::Included
                                | PgGlobalsStatus::IncludedNoRolePasswords,
                            ) => Some(PgGlobalsStatus::Skipped),
                            other => other.clone(),
                        };
                        (
                            fname,
                            rec.local_native_path.clone(),
                            size,
                            sha,
                            false,
                            false,
                            0u8,
                            pg_status,
                        )
                    }
                    ArchiveFormat::SevenZip | ArchiveFormat::Zip => {
                        let arch = archiver.ok_or_else(|| {
                            PipelineError::Producer(
                                "7-Zip archiver is required to replay pending 7z/zip segment"
                                    .to_string(),
                            )
                        })?;
                        let ext = match rec.archive_format {
                            ArchiveFormat::Zip => "zip",
                            ArchiveFormat::SevenZip | ArchiveFormat::None => "7z",
                        };
                        let fname = format!("{base_stem}.{ext}");
                        let out_path = rec.staging_dir.join(&fname);
                        let _ = std::fs::remove_file(&out_path);
                        let packed = arch
                            .compress_files(
                                &rec.local_native_path,
                                &rec.sidecar_files,
                                &out_path,
                                archive_password,
                            )
                            .await?;
                        if cfg.encrypt_archives && !packed.encrypted {
                            return Err(PipelineError::UnencryptedArchiveRejected);
                        }
                        (
                            fname,
                            out_path,
                            packed.archive_size_bytes,
                            packed.archive_sha256,
                            packed.encrypted,
                            packed.header_encrypted,
                            packed.compression_level,
                            rec.pg_globals_status.clone(),
                        )
                    }
                };
                let manifest = BackupManifest {
                    schema_version: MANIFEST_SCHEMA_VERSION,
                    backup_id: rec.backup_id,
                    engine: rec.engine,
                    database_name: rec.database_name.clone(),
                    backup_kind: rec.backup_kind,
                    is_copy_only: rec.is_copy_only,
                    created_at_utc: rec.created_at_utc,
                    created_at_epoch: rec.created_at_utc.timestamp(),
                    archive_file_name,
                    archive_size_bytes: packed_size,
                    archive_sha256: packed_sha256,
                    original_file_name: rec.original_file_name.clone(),
                    original_size_bytes: rec.original_size_bytes,
                    encrypted: packed_encrypted,
                    header_encrypted: packed_header_encrypted,
                    compression_level: packed_level,
                    server_free_bytes: rec.server_free_bytes,
                    worm_level_at_upload: honest_worm,
                    mssql_lsn: rec.mssql_lsn.clone(),
                    tool_version: env!("CARGO_PKG_VERSION").to_string(),
                    source_id: rec.source_id.clone(),
                    pg_globals_status,
                };
                rec.local_archive_path = Some(arch_path.clone());
                rec.manifest = Some(manifest.clone());
                save_pending_record(&cfg.data_dir, &rec)?;
                (arch_path, manifest)
            }
        };

        // 2) Publish idempotently: if the final archive already landed before a prior manifest crash (#20),
        // verify remote SHA-256 and publish only the missing `.manifest.json`; otherwise run atomic upload!
        let clean_base = db2worm_storage::normalize_rel_path(&cfg.storage.subdir)?;
        let target_dir = if rec.subfolder_per_database {
            db2worm_storage::join_rel(
                &db2worm_storage::join_rel(
                    &clean_base,
                    &sanitize_identifier(&manifest.database_name),
                ),
                manifest.backup_kind.as_str(),
            )
        } else {
            db2worm_storage::join_rel(&clean_base, manifest.backup_kind.as_str())
        };
        let archive_rel = db2worm_storage::join_rel(&target_dir, &manifest.archive_file_name);
        let manifest_rel = db2worm_storage::join_rel(&target_dir, &manifest.manifest_file_name());

        if backend.file_size(&archive_rel).await? == Some(manifest.archive_size_bytes) {
            let (remote_sha, _) = backend.compute_remote_sha256(&archive_rel).await?;
            if !remote_sha.eq_ignore_ascii_case(&manifest.archive_sha256) {
                return Err(PipelineError::Storage(
                    StorageError::RemoteChecksumMismatch {
                        path: archive_rel,
                        expected: manifest.archive_sha256,
                        actual: remote_sha,
                    },
                ));
            }
            if backend.file_size(&manifest_rel).await?.unwrap_or(0) == 0 {
                let manifest_json = manifest.to_pretty_json()?;
                if backend.supports_atomic_direct_put() {
                    match backend
                        .write_bytes(&manifest_rel, manifest_json.as_bytes())
                        .await
                    {
                        Ok(()) | Err(StorageError::AlreadyExists(_)) => {}
                        Err(err) => return Err(PipelineError::Storage(err)),
                    }
                } else {
                    // Atomic `.part` -> `rename_no_replace` manifest publish on SMB/local shares (#98).
                    let manifest_part = format!("{manifest_rel}.part");
                    if let Err(err) = backend
                        .write_bytes(&manifest_part, manifest_json.as_bytes())
                        .await
                    {
                        let _ = backend.delete_file(&manifest_part).await;
                        return Err(PipelineError::Storage(err));
                    }
                    match backend
                        .rename_no_replace(&manifest_part, &manifest_rel)
                        .await
                    {
                        Ok(()) => {}
                        Err(StorageError::AlreadyExists(_)) => {
                            let _ = backend.delete_file(&manifest_part).await;
                        }
                        Err(err) => {
                            let _ = backend.delete_file(&manifest_part).await;
                            return Err(PipelineError::Storage(err));
                        }
                    }
                }
            }
        } else {
            let upload_opts = UploadOptions {
                subfolder_per_database: rec.subfolder_per_database,
                ..Default::default()
            };
            let _ = upload_backup_atomic_with_options(
                backend,
                &cfg.storage.subdir,
                &local_archive_path,
                &manifest,
                &upload_opts,
            )
            .await?;
        }

        // 3) Dual-check remote presence before deleting staging & pending journal record!
        if backend.file_size(&archive_rel).await? != Some(manifest.archive_size_bytes)
            || backend.file_size(&manifest_rel).await?.unwrap_or(0) == 0
        {
            return Err(PipelineError::RemoteVerificationFailed(archive_rel));
        }

        if let Ok(cat) = catalog.lock() {
            cat.record_backup(&cfg.storage.target_id, &archive_rel, &manifest)?;
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "backup.pending_replayed",
                format!(
                    "Replayed interrupted {} segment '{}' ({})",
                    manifest.backup_kind.as_str(),
                    manifest.database_name,
                    manifest.archive_file_name
                ),
            ));
        }

        let _ = std::fs::remove_dir_all(&rec.staging_dir);
        let _ = std::fs::remove_file(pending_record_path(&cfg.data_dir, rec.backup_id));
        info!(
            operation_id = %op_id,
            db = %manifest.database_name,
            backup_id = %manifest.backup_id,
            "Successfully replayed pending upload segment"
        );
        replayed += 1;
    }

    Ok(replayed)
}

/// Optional RAII guard that removes a staging directory on error ONLY while armed.
/// Armed during native backup (cleans failed partial `.bak`/`.trn`) and for re-takeable FULL/DIFF/COPY_ONLY;
/// disarmed immediately after a regular native `LOG` succeeds so the only copy of those transactions is never deleted (#20).
struct ConditionalStagingGuard {
    dir: PathBuf,
    armed: bool,
}

impl ConditionalStagingGuard {
    fn new(dir: PathBuf) -> Self {
        Self { dir, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ConditionalStagingGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// Per-job pipeline overrides threaded from `BackupJobConfig` (#89).
#[derive(Debug, Clone)]
pub struct PipelineExecutionOptions {
    pub operation_id: Option<OperationId>,
    pub staging_root_override: Option<PathBuf>,
    pub archive_format: ArchiveFormat,
    pub filename_template: Option<String>,
    pub job_id_slug: Option<String>,
    pub host_label: Option<String>,
    pub subfolder_per_database: bool,
    pub local_backup_copy_dir: Option<PathBuf>,
    /// Skip redundant per-DB `check_network_gate` / `replay_pending_uploads` when already verified by caller batch.
    pub preflight_already_verified: bool,
}

impl Default for PipelineExecutionOptions {
    fn default() -> Self {
        Self {
            operation_id: None,
            staging_root_override: None,
            archive_format: ArchiveFormat::SevenZip,
            filename_template: None,
            job_id_slug: None,
            host_label: None,
            subfolder_per_database: true,
            local_backup_copy_dir: None,
            preflight_already_verified: false,
        }
    }
}

/// Runs the complete end-to-end DB2WORM backup pipeline:
/// Network Gate -> Dynamic DiskGuard -> DB Backup -> Hash-Verified 7-Zip/ZIP (or Raw) ->
/// Atomic WORM Upload -> Optional Local Mirror Copy -> Dual-Check Staging Cleanup -> SQLite Catalog -> Retention.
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
    execute_backup_pipeline_with_options(
        cfg,
        producer,
        Some(archiver),
        backend,
        catalog,
        database_name,
        backup_kind,
        copy_only,
        estimated_db_bytes,
        archive_password,
        observed_worm_level,
        disk_guard,
        &PipelineExecutionOptions::default(),
    )
    .await
}

/// Full-featured pipeline entrypoint supporting per-job staging, archive format (`7z` / `zip` / `none`),
/// filename templates, secondary local backup copies, and batch preflight deduplication (#89).
#[allow(clippy::too_many_arguments)]
pub async fn execute_backup_pipeline_with_options(
    cfg: &DaemonConfig,
    producer: &dyn BackupProducer,
    archiver: Option<&SevenZipArchiver>,
    backend: &dyn StorageBackend,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    backup_kind: BackupKind,
    copy_only: bool,
    estimated_db_bytes: u64,
    archive_password: Option<&SecretString>,
    observed_worm_level: WormProtectionLevel,
    disk_guard: &DiskGuardConfig,
    opts: &PipelineExecutionOptions,
) -> Result<BackupJobOutcome, PipelineError> {
    let op_id = opts.operation_id.unwrap_or_default();

    // 1. Network Pre-Flight Gate (TailscaleStrict or OfflineLan)
    if !opts.preflight_already_verified {
        check_network_gate(cfg).await?;
    }

    // 1b. Fail-closed encryption gate BEFORE touching database or staging disk (#58, #89)
    if cfg.encrypt_archives {
        if opts.archive_format == ArchiveFormat::None {
            return Err(PipelineError::UnencryptedArchiveRejected);
        }
        if archive_password.is_none_or(|p| p.expose().trim().is_empty()) {
            return Err(PipelineError::MissingArchivePassword);
        }
    }

    // 1c. Before taking a new regular LOG, replay any previously interrupted LOG segment for this DB (#20, #115)!
    if !opts.preflight_already_verified && backup_kind == BackupKind::Log && !copy_only {
        replay_pending_uploads(
            cfg,
            archiver,
            backend,
            catalog,
            Some(database_name),
            archive_password,
            observed_worm_level,
        )
        .await?;
    }

    // 2. Dynamic DiskGuard check on an isolated per-DB staging directory (never shared across DBs in a batch, #89, #114)
    let backup_id = BackupId::new();
    let staging_base = opts
        .staging_root_override
        .clone()
        .unwrap_or_else(|| cfg.data_dir.join("staging"));
    let staging_dir = staging_base.join(format!(
        "{op_id}_{}_{backup_id}",
        sanitize_identifier(database_name)
    ));
    std::fs::create_dir_all(&staging_dir)?;
    let mut staging_guard = ConditionalStagingGuard::new(staging_dir.clone());
    let required = required_staging_bytes(estimated_db_bytes, backup_kind, disk_guard);
    let disk = match check_available_space(&staging_dir, required) {
        Ok(d) => d,
        Err(db2worm_core::CoreError::InsufficientDiskSpace {
            mount,
            available_bytes,
            required_bytes,
        }) => {
            return Err(PipelineError::InsufficientStagingDisk {
                mount,
                available: available_bytes,
                required: required_bytes,
            });
        }
        Err(err) => {
            return Err(PipelineError::Core(err));
        }
    };

    // 3. Native Database Backup (if this fails, `staging_guard` cleans up any partial `.bak`/`.trn`!)
    let produced = producer
        .produce_backup(database_name, backup_kind, copy_only, &staging_dir)
        .await?;

    let now = Utc::now();
    let is_irreplaceable_log = produced.backup_kind == BackupKind::Log && !produced.is_copy_only;
    let mut pending_rec = if is_irreplaceable_log {
        // CRITICAL (#20): SQL Server has already truncated/marked this LOG range reusable.
        // Disarm auto-cleanup and journal durably so compression/upload failure NEVER deletes the `.trn`!
        staging_guard.disarm();
        let rec = PendingUploadRecord {
            backup_id,
            database_name: produced.database_name.clone(),
            engine: produced.engine,
            backup_kind: produced.backup_kind,
            is_copy_only: produced.is_copy_only,
            staging_dir: staging_dir.clone(),
            local_native_path: produced.local_file_path.clone(),
            original_file_name: produced.original_file_name.clone(),
            original_size_bytes: produced.original_size_bytes,
            sidecar_files: produced.sidecar_files.clone(),
            mssql_lsn: produced.mssql_lsn.clone(),
            source_id: produced.source_id.clone(),
            pg_globals_status: produced.pg_globals_status.clone(),
            archive_format: opts.archive_format,
            subfolder_per_database: opts.subfolder_per_database,
            local_archive_path: None,
            manifest: None,
            server_free_bytes: disk.available_bytes,
            created_at_utc: now,
        };
        save_pending_record(&cfg.data_dir, &rec)?;
        Some(rec)
    } else {
        None
    };

    // 4. Hash-verified 7-Zip/ZIP compression (or raw unarchived native file when ArchiveFormat::None, #89)
    let base_stem = if let Some(ref tmpl) = opts.filename_template {
        let rendered = render_backup_filename(
            tmpl,
            &produced.database_name,
            produced.backup_kind,
            opts.host_label
                .as_deref()
                .unwrap_or(&cfg.server.server_name),
            opts.job_id_slug.as_deref().unwrap_or("job"),
            now,
        );
        format!("{rendered}_{backup_id}")
    } else {
        format!(
            "{}_{}_{}_{backup_id}",
            sanitize_identifier(&produced.database_name),
            produced.backup_kind.as_str(),
            now.format("%Y%m%dT%H%M%SZ"),
        )
    };
    let (
        archive_file_name,
        local_archive_path,
        packed_size,
        packed_sha256,
        packed_encrypted,
        packed_header_encrypted,
        packed_level,
    ) = match opts.archive_format {
        ArchiveFormat::None => {
            if cfg.encrypt_archives {
                return Err(PipelineError::UnencryptedArchiveRejected);
            }
            let native_ext = Path::new(&produced.original_file_name)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("bak");
            let fname = format!("{base_stem}.{native_ext}");
            let native_path = produced.local_file_path.clone();
            let hash_path = native_path.clone();
            let (sha, size) = tokio::task::spawn_blocking(move || sha256_file(&hash_path))
                .await
                .map_err(|e| PipelineError::Producer(format!("Hash task join failed: {e}")))??;
            (fname, native_path, size, sha, false, false, 0u8)
        }
        ArchiveFormat::SevenZip | ArchiveFormat::Zip => {
            let arch = archiver.ok_or_else(|| {
                PipelineError::Producer(
                    "7-Zip archiver is required for 7z/zip archive format".to_string(),
                )
            })?;
            let ext = match opts.archive_format {
                ArchiveFormat::Zip => "zip",
                ArchiveFormat::SevenZip | ArchiveFormat::None => "7z",
            };
            let fname = format!("{base_stem}.{ext}");
            let out_path = staging_dir.join(&fname);
            let packed = arch
                .compress_files(
                    &produced.local_file_path,
                    &produced.sidecar_files,
                    &out_path,
                    archive_password,
                )
                .await?;
            if cfg.encrypt_archives && !packed.encrypted {
                return Err(PipelineError::UnencryptedArchiveRejected);
            }
            (
                fname,
                packed.archive_path,
                packed.archive_size_bytes,
                packed.archive_sha256,
                packed.encrypted,
                packed.header_encrypted,
                packed.compression_level,
            )
        }
    };

    // Honest PostgreSQL globals status for `ArchiveFormat::None`: raw uploads only upload the `.dump`
    // file (without bundling `globals.sql`), so never claim `Included` when sidecar wasn't uploaded (#115).
    let effective_pg_globals = match opts.archive_format {
        ArchiveFormat::None if produced.engine == DatabaseEngine::PostgreSql => {
            match produced.pg_globals_status {
                Some(PgGlobalsStatus::Included | PgGlobalsStatus::IncludedNoRolePasswords) => {
                    Some(PgGlobalsStatus::Skipped)
                }
                other => other,
            }
        }
        _ => produced.pg_globals_status,
    };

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
        archive_size_bytes: packed_size,
        archive_sha256: packed_sha256,
        original_file_name: produced.original_file_name,
        original_size_bytes: produced.original_size_bytes,
        encrypted: packed_encrypted,
        header_encrypted: packed_header_encrypted,
        compression_level: packed_level,
        server_free_bytes: disk.available_bytes,
        worm_level_at_upload: honest_worm,
        mssql_lsn: produced.mssql_lsn,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        source_id: produced.source_id,
        pg_globals_status: effective_pg_globals,
    };

    if let Some(ref mut rec) = pending_rec {
        rec.local_archive_path = Some(local_archive_path.clone());
        rec.manifest = Some(manifest.clone());
        save_pending_record(&cfg.data_dir, rec)?;
    }

    // 5. Atomic WORM-safe upload (.part -> remote size verify -> rename -> .manifest.json)
    let upload_opts = UploadOptions {
        subfolder_per_database: opts.subfolder_per_database,
        ..Default::default()
    };
    let uploaded = upload_backup_atomic_with_options(
        backend,
        &cfg.storage.subdir,
        &local_archive_path,
        &manifest,
        &upload_opts,
    )
    .await?;

    // 5b. Optional secondary local backup folder copy: atomic `.part` -> rename on a blocking thread,
    // strictly best-effort so a full/unmounted USB drive NEVER aborts post-WORM cataloging/cleanup (#89, #115).
    if let Some(ref local_copy_root) = opts.local_backup_copy_dir {
        let dest_dir = if opts.subfolder_per_database {
            local_copy_root
                .join(sanitize_identifier(&manifest.database_name))
                .join(manifest.backup_kind.as_str())
        } else {
            local_copy_root.join(manifest.backup_kind.as_str())
        };
        let src_arch = local_archive_path.clone();
        let dest_arch = dest_dir.join(&manifest.archive_file_name);
        let dest_manifest = dest_dir.join(manifest.manifest_file_name());
        let manifest_json = manifest.to_pretty_json()?;
        let copy_op_id = op_id;
        let copy_res = tokio::task::spawn_blocking(move || -> std::io::Result<PathBuf> {
            use std::io::Write;
            std::fs::create_dir_all(&dest_dir)?;
            let arch_part = dest_dir.join(format!(
                ".{}.{copy_op_id}.part",
                dest_arch
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("archive")
            ));
            if let Err(err) = std::fs::copy(&src_arch, &arch_part) {
                let _ = std::fs::remove_file(&arch_part);
                return Err(err);
            }
            if let Err(err) = db2worm_core::atomic_replace_file(&arch_part, &dest_arch) {
                let _ = std::fs::remove_file(&arch_part);
                return Err(err);
            }
            let mf_part = dest_dir.join(format!(
                ".{}.{copy_op_id}.part",
                dest_manifest
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("manifest.json")
            ));
            {
                let mut f = std::fs::File::create(&mf_part)?;
                f.write_all(manifest_json.as_bytes())?;
                f.sync_all()?;
            }
            if let Err(err) = db2worm_core::atomic_replace_file(&mf_part, &dest_manifest) {
                let _ = std::fs::remove_file(&mf_part);
                return Err(err);
            }
            Ok(dest_arch)
        })
        .await;
        match copy_res {
            Ok(Ok(dest_archive)) => {
                info!(
                    operation_id = %op_id,
                    dest = %dest_archive.display(),
                    "Copied verified backup & manifest atomically to secondary local backup folder (#89, #115)"
                );
            }
            Ok(Err(err)) => {
                warn!(
                    operation_id = %op_id,
                    error = %err,
                    "Best-effort secondary local backup copy failed (primary WORM backup is intact)"
                );
            }
            Err(err) => {
                warn!(
                    operation_id = %op_id,
                    error = %err,
                    "Best-effort secondary local backup copy task join failed"
                );
            }
        }
    }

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
    staging_guard.disarm();
    let staging_cleaned = std::fs::remove_dir_all(&staging_dir).is_ok();
    if pending_rec.is_some() {
        let _ = std::fs::remove_file(pending_record_path(&cfg.data_dir, backup_id));
    }

    // 6b. Per-artifact immutability verification (e.g., S3 Object Lock HEAD check, #29)
    let verified_worm = match backend
        .verify_artifact_protection(&uploaded.archive_rel_path)
        .await
    {
        Ok(Some(level)) => cfg.storage.vendor_profile.clamp_level(level),
        Ok(None) | Err(_) => honest_worm,
    };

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
        if verified_worm != honest_worm {
            let _ =
                cat.update_worm_level(manifest.backup_id, &cfg.storage.target_id, verified_worm);
        }
        cat.record_audit_event(&AuditEvent::success(
            op_id,
            "backup.complete",
            format!(
                "{} {} uploaded ({} B, worm={:?})",
                manifest.database_name,
                manifest.backup_kind.as_str(),
                manifest.archive_size_bytes,
                verified_worm
            ),
        ))?;
        // Read ALL active/pending_delete rows for this DB+target and scope strictly by `(engine, source_id)` (#30, #121)!
        let matches_source = |m: &BackupManifest| -> bool {
            if m.engine != manifest.engine {
                return false;
            }
            match (
                m.source_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                manifest
                    .source_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            ) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                (None, None) => true,
                _ => false,
            }
        };
        let rows: Vec<_> = cat
            .list_backups_for_retention(&manifest.database_name, &cfg.storage.target_id)?
            .into_iter()
            .filter(|r| matches_source(&r.manifest))
            .collect();
        let pending: Vec<_> = cat
            .list_pending_deletes(&manifest.database_name, &cfg.storage.target_id)?
            .into_iter()
            .filter(|r| matches_source(&r.manifest))
            .collect();
        let manifests: Vec<BackupManifest> = rows.iter().map(|r| r.manifest.clone()).collect();
        (rows, manifests, pending)
    };

    // 7b. Run optional post-backup SQL hook ONLY after WORM upload, cleanup, and cataloging succeeded
    // so a hook error can NEVER delete an already-truncated regular `.trn` (#114)!
    producer
        .run_after_backup_hook(&manifest.database_name)
        .await?;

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

    // Reconcile previously partial `pending_delete` rows + newly eligible `ret_plan.deletable` rows.
    // When `aborted_no_fresh_full` is set, only finish removing manifests whose archive is ALREADY gone;
    // restore any still-present archive back to `LIFECYCLE_ACTIVE` so no intact anchor is deleted (#98).
    let mut to_purge: Vec<db2worm_catalog::CatalogBackupRow> = Vec::new();
    for row in pending_rows {
        if ret_plan.aborted_no_fresh_full {
            match backend.file_size(&row.rel_path).await {
                Ok(None) => to_purge.push(row),
                Ok(Some(_)) => {
                    warn!(
                        path = %row.rel_path,
                        "Retention aborted (no fresh FULL); restoring still-present pending_delete row to active (#98)"
                    );
                    if let Ok(cat) = catalog.lock() {
                        let _ = cat.mark_backup_lifecycle(
                            row.manifest.backup_id,
                            &row.target_id,
                            LIFECYCLE_ACTIVE,
                        );
                    }
                }
                Err(err) => {
                    warn!(path = %row.rel_path, error = %err, "Unable to inspect pending_delete row while retention aborted");
                }
            }
        } else {
            to_purge.push(row);
        }
    }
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
                // Any non-NotFound delete failure means the archive may still exist on storage:
                // restore `LIFECYCLE_ACTIVE` so catalogs/restores and fresh-full guards remain honest (#98).
                warn!(path = %row.rel_path, error = %err, "Retention archive delete failed; restoring lifecycle to active (#98)");
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.mark_backup_lifecycle(
                        row.manifest.backup_id,
                        &row.target_id,
                        LIFECYCLE_ACTIVE,
                    );
                }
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

    // Best-effort cleanup of expired probe/test files in `<subdir>/_worm_probes/` once past WORM & retention windows.
    let _ = cleanup_expired_worm_probes(backend, cfg, Utc::now()).await;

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

/// Maximum size (16 MiB) allowed for unencrypted `--file` test uploads into `_worm_probes/`.
pub const MAX_TEST_UPLOAD_BYTES: u64 = 16 * 1024 * 1024;

/// Result of a database-free WORM/storage connectivity test upload into `<subdir>/_worm_probes/`.
#[derive(Debug, Clone, Serialize)]
pub struct StorageTestUploadReport {
    pub operation_id: OperationId,
    pub remote_rel_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub verified_remote_sha256: bool,
    pub preflight_warnings: Vec<String>,
}

/// Uploads a small test file (either generated or user-supplied via `--file`) atomically into
/// `<subdir>/_worm_probes/` without needing any database server, then streams it back to verify SHA-256.
/// `_worm_probes` is ignored by `db2worm-watch` and `db2worm-restore` so production chains stay clean.
pub async fn upload_worm_test_file(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
    custom_file: Option<&Path>,
    note: Option<&str>,
) -> Result<StorageTestUploadReport, PipelineError> {
    let preflight = check_network_gate(cfg).await?;
    let backend = open_configured_storage(cfg, smb_password).await?;
    let res = upload_worm_test_file_to_backend(
        cfg,
        backend.as_ref(),
        custom_file,
        note,
        preflight.warnings,
    )
    .await;
    let _ = backend.close().await;
    res
}

/// Inner testable upload routine operating on any `StorageBackend`.
/// Cleans up `.part` files on write failure, size mismatch, AND rename failure, and surfaces an
/// explicit WORM Auto-Lock diagnostic when atomic rename returns `AccessDenied`.
pub async fn upload_worm_test_file_to_backend(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    custom_file: Option<&Path>,
    note: Option<&str>,
    preflight_warnings: Vec<String>,
) -> Result<StorageTestUploadReport, PipelineError> {
    let op_id = OperationId::new();
    let tmp = tempfile::tempdir()?;
    let now = Utc::now();
    let ts = now.format("%Y%m%dT%H%M%SZ");

    let (local_path, file_name): (PathBuf, String) = if let Some(src) = custom_file {
        if !src.is_file() {
            return Err(PipelineError::Producer(format!(
                "Test file '{}' does not exist or is not a regular file",
                src.display()
            )));
        }
        let meta = std::fs::metadata(src)?;
        if meta.len() > MAX_TEST_UPLOAD_BYTES {
            return Err(PipelineError::Producer(format!(
                "Test file '{}' ({} bytes) exceeds the {} MiB safety limit for unencrypted _worm_probes uploads",
                src.display(),
                meta.len(),
                MAX_TEST_UPLOAD_BYTES / (1024 * 1024)
            )));
        }
        let stem = src
            .file_stem()
            .and_then(|s| s.to_str())
            .map(sanitize_identifier)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "file".to_string());
        let ext = src
            .extension()
            .and_then(|e| e.to_str())
            .map(sanitize_identifier)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "bin".to_string());
        (
            src.to_path_buf(),
            format!("db2worm_test_{ts}_{op_id}_{stem}.{ext}"),
        )
    } else {
        let clean_note: String = note
            .unwrap_or("DB2WORM storage & WORM connectivity test")
            .trim()
            .chars()
            .take(512)
            .collect();
        let display_note = if clean_note.is_empty() {
            "DB2WORM storage & WORM connectivity test"
        } else {
            &clean_note
        };
        let fname = format!("db2worm_test_{ts}_{op_id}.txt");
        let p = tmp.path().join(&fname);
        let body = format!(
            "DB2WORM WORM & Storage Test File\n\
             timestamp_utc={}\n\
             operation_id={}\n\
             target_id={}\n\
             vendor_profile={:?}\n\
             note={}\n",
            now.to_rfc3339(),
            op_id,
            cfg.storage.target_id,
            cfg.storage.vendor_profile,
            display_note,
        );
        std::fs::write(&p, body.as_bytes())?;
        (p, fname)
    };

    let (local_sha, local_len) = db2worm_core::sha256_file(&local_path)?;
    let root = normalize_rel_path(&cfg.storage.subdir)?;
    let probe_dir = join_rel(&root, "_worm_probes");
    backend.ensure_dir(&probe_dir).await?;
    let final_rel = join_rel(&probe_dir, &file_name);

    if backend.supports_atomic_direct_put() {
        backend
            .write_file_from_local(&local_path, &final_rel)
            .await?;
    } else {
        let part_rel = format!("{final_rel}.part");
        if let Err(err) = backend.write_file_from_local(&local_path, &part_rel).await {
            let _ = backend.delete_file(&part_rel).await;
            return Err(PipelineError::Storage(err));
        }
        let remote_part_len = match backend.file_size(&part_rel).await {
            Ok(sz) => sz,
            Err(err) => {
                let _ = backend.delete_file(&part_rel).await;
                return Err(PipelineError::Storage(err));
            }
        };
        if remote_part_len != Some(local_len) {
            let _ = backend.delete_file(&part_rel).await;
            return Err(PipelineError::RemoteVerificationFailed(format!(
                "Remote .part size mismatch for '{part_rel}': expected {local_len} B, got {remote_part_len:?}"
            )));
        }
        if let Err(err) = backend.rename_no_replace(&part_rel, &final_rel).await {
            let _ = backend.delete_file(&part_rel).await;
            if matches!(err, StorageError::AccessDenied { .. }) {
                return Err(PipelineError::RemoteVerificationFailed(format!(
                    "Atomic rename of '{part_rel}' to '{final_rel}' was denied by storage ({err}). Check that your NAS WORM Auto-Lock grace period is >= 10 minutes (Synology WriteOnce / UniFi ENAS) and the SMB account has write+rename permissions."
                )));
            }
            return Err(PipelineError::Storage(err));
        }
    }

    let (remote_sha, remote_len) = backend.compute_remote_sha256(&final_rel).await?;
    if remote_sha != local_sha || remote_len != local_len {
        return Err(PipelineError::RemoteVerificationFailed(format!(
            "Remote SHA-256 verification failed for '{final_rel}' (expected {local_sha}/{local_len} B, got {remote_sha}/{remote_len} B)"
        )));
    }

    info!(
        operation_id = %op_id,
        remote = %final_rel,
        size_bytes = local_len,
        sha256 = %local_sha,
        "WORM storage test file uploaded and SHA-256 verified"
    );

    Ok(StorageTestUploadReport {
        operation_id: op_id,
        remote_rel_path: final_rel,
        size_bytes: local_len,
        sha256: local_sha,
        verified_remote_sha256: true,
        preflight_warnings,
    })
}

/// Best-effort pruning of expired test/probe files inside `<subdir>/_worm_probes/` once they are
/// older than `max(retention_days, worm_lock_days)` (never touches files still WORM-locked).
pub async fn cleanup_expired_worm_probes(
    backend: &dyn StorageBackend,
    cfg: &DaemonConfig,
    now_utc: chrono::DateTime<Utc>,
) -> usize {
    let Ok(root) = normalize_rel_path(&cfg.storage.subdir) else {
        return 0;
    };
    let probe_dir = join_rel(&root, "_worm_probes");
    let Ok(entries) = backend.list_dir(&probe_dir).await else {
        return 0;
    };
    let max_days = i64::from(
        cfg.storage
            .retention_days
            .max(cfg.storage.worm_lock_days)
            .max(1),
    );
    let cutoff = now_utc - chrono::Duration::days(max_days);
    let mut removed = 0usize;
    for entry in entries {
        if entry.is_dir {
            continue;
        }
        let Some(mtime) = entry.modified_at_utc else {
            continue;
        };
        if mtime >= cutoff {
            continue;
        }
        let rel = join_rel(&probe_dir, &entry.name);
        match backend.delete_all_versions(&rel).await {
            Ok(_) => removed += 1,
            Err(StorageError::AccessDenied { .. } | StorageError::NotFound(_)) => {}
            Err(err) => {
                warn!(path = %rel, error = %err, "Deferred expired _worm_probes cleanup");
            }
        }
    }
    removed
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
    execute_automated_restore_test_for_source(
        cfg,
        backend,
        archiver,
        catalog,
        database_name,
        None,
        archive_password,
        None,
    )
    .await
}

/// Automated Restore-Test runner with optional `LiveRestoreVerifier` (#4, #65).
pub async fn execute_automated_restore_test_with_verifier(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    archiver: &SevenZipArchiver,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    archive_password: Option<&SecretString>,
    verifier: Option<&dyn LiveRestoreVerifier>,
) -> Result<RestoreTestRecord, PipelineError> {
    execute_automated_restore_test_for_source(
        cfg,
        backend,
        archiver,
        catalog,
        database_name,
        None,
        archive_password,
        verifier,
    )
    .await
}

/// Automated Restore-Test runner with optional `source_id` disambiguation and `LiveRestoreVerifier` (#4, #65, #95, #103).
#[allow(clippy::too_many_arguments)]
pub async fn execute_automated_restore_test_for_source(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    archiver: &SevenZipArchiver,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    source_id: Option<&str>,
    archive_password: Option<&SecretString>,
    verifier: Option<&dyn LiveRestoreVerifier>,
) -> Result<RestoreTestRecord, PipelineError> {
    execute_automated_restore_test_with_timelines(
        cfg,
        backend,
        Some(archiver),
        catalog,
        database_name,
        source_id,
        archive_password,
        verifier,
        None,
    )
    .await
}

/// Automated Restore-Test runner supporting optional pre-scanned timelines (single NAS scan per batch, #126),
/// optional 7-Zip (`ArchiveFormat::None` raw `.bak`/`.trn`/`.dump`, #115), bounded verification DB names (#114),
/// and strict `source_id` scoping (#114).
#[allow(clippy::too_many_arguments)]
pub async fn execute_automated_restore_test_with_timelines(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    source_id: Option<&str>,
    archive_password: Option<&SecretString>,
    verifier: Option<&dyn LiveRestoreVerifier>,
    pre_scanned_timelines: Option<&[ReconstructedDbTimeline]>,
) -> Result<RestoreTestRecord, PipelineError> {
    let op_id = OperationId::new();
    let started = Instant::now();
    let work_parent = verifier
        .map(|v| v.staging_work_parent(&cfg.data_dir))
        .unwrap_or_else(|| cfg.data_dir.join("restore_tests"));
    let work_dir = work_parent.join(format!("_restore_test_{op_id}"));
    let _cleanup_guard = DirCleanupGuard(work_dir.clone());

    let run_res: Result<RestoreTestRecord, PipelineError> = async {
        check_network_gate(cfg).await?;
        let owned_timelines: Vec<ReconstructedDbTimeline>;
        let timelines: &[ReconstructedDbTimeline] = match pre_scanned_timelines {
            Some(pre) => pre,
            None => {
                owned_timelines = reconstruct_all_timelines(backend, &cfg.storage.subdir).await?;
                &owned_timelines
            }
        };
        let clean_source = source_id.map(str::trim).filter(|s| !s.is_empty());
        let timeline = timelines
            .iter()
            .find(|t| {
                t.database_name.eq_ignore_ascii_case(database_name)
                    && match clean_source {
                        Some(sid) => t
                            .source_id
                            .as_deref()
                            .is_some_and(|ts| ts.eq_ignore_ascii_case(sid)),
                        None => true,
                    }
            })
            // Legacy fallback ONLY when source_id is explicitly present on config AND timeline has NO source_id (pre-v1 manifests);
            // NEVER cross-match a different server's explicit `source_id`!
            .or_else(|| {
                clean_source.and_then(|_| {
                    timelines.iter().find(|t| {
                        t.database_name.eq_ignore_ascii_case(database_name)
                            && t.source_id.as_deref().is_none_or(|s| s.trim().is_empty())
                    })
                })
            })
            .cloned()
            .ok_or_else(|| {
                PipelineError::Restore(db2worm_restore::RestoreError::NoManifestsFound(
                    database_name.to_string(),
                ))
            })?;

        std::fs::create_dir_all(&work_dir)?;
        let is_pg = timeline.engine == DatabaseEngine::PostgreSql;

        if is_pg {
            let manifest = select_latest_postgres_manifest(&timeline.manifests, None)?;
            let (dump_path, globals_path) = stage_and_decrypt_postgres_dump_with_options(
                backend,
                &cfg.storage.subdir,
                manifest,
                Some(&timeline.manifest_dirs),
                archiver,
                archive_password,
                &work_dir,
            )
            .await?;
            let test_db = crate::standby::build_safe_verification_db_name(
                &manifest.database_name,
                DatabaseEngine::PostgreSql,
                "_RestoreTest",
            );
            let _script = generate_postgres_restore_script(
                &test_db,
                false,
                &dump_path,
                globals_path.as_deref(),
            )?;
            // Validate PostgreSQL Custom-format 5-byte magic header (`PGDMP`) without reading full dump into RAM (#4, #95).
            let mut magic = [0u8; 5];
            {
                use std::io::Read;
                let mut f = std::fs::File::open(&dump_path)?;
                f.read_exact(&mut magic).map_err(|err| {
                    PipelineError::Producer(format!(
                        "Extracted PostgreSQL payload '{}' is too short or unreadable for PGDMP header check: {err}",
                        dump_path
                    ))
                })?;
            }
            if &magic != b"PGDMP" {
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
            let extracted = stage_and_decrypt_chain_with_options(
                backend,
                &cfg.storage.subdir,
                &timeline.manifests,
                Some(&timeline.manifest_dirs),
                &plan,
                archiver,
                archive_password,
                &work_dir,
            )
            .await?;

            let test_db = crate::standby::build_safe_verification_db_name(
                &plan.database_name,
                DatabaseEngine::MsSql,
                "_RestoreTest",
            );
            let first_full = plan.steps.first();
            let sql = generate_mssql_restore_script_with_options(
                &test_db,
                &extracted,
                &MsSqlRestoreScriptOptions {
                    allow_overwrite: false,
                    stop_at_utc: None,
                    server_utc_offset_minutes: plan
                        .steps
                        .last()
                        .and_then(|s| s.server_utc_offset_minutes)
                        .or_else(|| first_full.and_then(|s| s.server_utc_offset_minutes)),
                    logical_files: first_full
                        .map(|s| s.logical_files.as_slice())
                        .unwrap_or(&[]),
                    relocate_data_dir: None,
                    use_checksum: plan
                        .steps
                        .iter()
                        .all(|s| s.has_backup_checksums.unwrap_or(true)),
                    ..Default::default()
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
        // Regression test for #25: Test mode MUST reject manual/scheduled LOG before touching DBs!
        let test_log_blocked = crate::executor::execute_scheduled_action(
            &pg_cfg,
            &pg_cat,
            crate::scheduler::ScheduledAction::Log,
        )
        .await;
        assert!(!test_log_blocked.failed_dbs.is_empty());
        assert!(test_log_blocked.failed_dbs[0].1.contains("Test mode"));

        // Switch to Production mode to verify #17: PostgreSQL-only RestoreTest incident is NOT cleared when Log runs!
        pg_cfg.mode = crate::config::OperatingMode::Production;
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

    #[tokio::test]
    async fn test_upload_cleans_part_on_write_and_rename_errors_enforces_limit_and_prunes_old_probes()
     {
        use db2worm_storage::RemoteEntry;

        struct FaultyTestBackend {
            inner: LocalStorageBackend,
            fail_write_after_partial: bool,
            deny_rename: bool,
        }

        #[async_trait]
        impl StorageBackend for FaultyTestBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(rel_dir).await
            }
            async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                if self.fail_write_after_partial {
                    let _ = self.inner.write_bytes(rel_dest, b"partial-bytes").await;
                    return Err(StorageError::Smb("simulated write drop".to_string()));
                }
                self.inner.write_file_from_local(local_path, rel_dest).await
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
                self.inner.write_bytes(rel_dest, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(rel_path).await
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(rel_path).await
            }
            async fn rename_no_replace(
                &self,
                from_rel: &str,
                to_rel: &str,
            ) -> Result<(), StorageError> {
                if self.deny_rename {
                    return Err(StorageError::AccessDenied {
                        path: from_rel.to_string(),
                        detail: "WORM auto-lock triggered prematurely".to_string(),
                    });
                }
                self.inner.rename_no_replace(from_rel, to_rel).await
            }
            async fn overwrite_existing(
                &self,
                rel_path: &str,
                data: &[u8],
            ) -> Result<(), StorageError> {
                self.inner.overwrite_existing(rel_path, data).await
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                self.inner.delete_file(rel_path).await
            }
        }

        let dir = tempdir().unwrap();
        let mut cfg = DaemonConfig {
            network_profile: NetworkProfile::OfflineLan,
            ..Default::default()
        };
        cfg.storage.local_path = Some(dir.path().join("nas"));
        cfg.storage.smb_unc = None;
        cfg.storage.retention_days = 1;
        cfg.storage.worm_lock_days = 1;

        // 1. Write failure after partial upload MUST delete `.part` leftover!
        let nas1 = dir.path().join("nas1");
        let write_fail_backend = FaultyTestBackend {
            inner: LocalStorageBackend::new(&nas1).unwrap(),
            fail_write_after_partial: true,
            deny_rename: false,
        };
        let err = upload_worm_test_file_to_backend(
            &cfg,
            &write_fail_backend,
            None,
            Some("write-fail"),
            Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PipelineError::Storage(_)));
        assert!(
            write_fail_backend
                .list_dir("DB2WORM/_worm_probes")
                .await
                .unwrap()
                .is_empty(),
            "failed write MUST clean up .part file"
        );

        // 2. Rename AccessDenied MUST delete `.part` AND return clear Auto-Lock guidance!
        let nas2 = dir.path().join("nas2");
        let rename_deny_backend = FaultyTestBackend {
            inner: LocalStorageBackend::new(&nas2).unwrap(),
            fail_write_after_partial: false,
            deny_rename: true,
        };
        let err2 = upload_worm_test_file_to_backend(
            &cfg,
            &rename_deny_backend,
            None,
            Some("rename-deny"),
            Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(
            err2.to_string().contains("Auto-Lock"),
            "expected Auto-Lock diagnostic, got: {err2}"
        );
        assert!(
            rename_deny_backend
                .list_dir("DB2WORM/_worm_probes")
                .await
                .unwrap()
                .is_empty(),
            "failed rename MUST clean up .part file"
        );

        // 3. Oversized custom file (> MAX_TEST_UPLOAD_BYTES) MUST be rejected before upload!
        let huge = dir.path().join("too_big.bin");
        let f = std::fs::File::create(&huge).unwrap();
        f.set_len(MAX_TEST_UPLOAD_BYTES + 1).unwrap();
        drop(f);
        let nas3 = dir.path().join("nas3");
        let ok_backend = LocalStorageBackend::new(&nas3).unwrap();
        let size_err =
            upload_worm_test_file_to_backend(&cfg, &ok_backend, Some(&huge), None, Vec::new())
                .await
                .unwrap_err();
        assert!(size_err.to_string().contains("safety limit"));

        // 4. Successful upload + expired probe pruning
        let report =
            upload_worm_test_file_to_backend(&cfg, &ok_backend, None, Some("ok"), Vec::new())
                .await
                .unwrap();
        assert!(report.verified_remote_sha256);
        assert_eq!(
            cleanup_expired_worm_probes(&ok_backend, &cfg, Utc::now()).await,
            0
        );
        let future = Utc::now() + chrono::Duration::days(10);
        assert_eq!(
            cleanup_expired_worm_probes(&ok_backend, &cfg, future).await,
            1
        );
    }

    #[tokio::test]
    async fn multi_db_pending_log_isolation_raw_replay_flat_layout_and_after_hook_safety() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct FailOnceUploadBackend {
            inner: LocalStorageBackend,
            fail_next_write: AtomicBool,
        }
        #[async_trait]
        impl StorageBackend for FailOnceUploadBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(rel_dir).await
            }
            async fn list_dir(
                &self,
                rel_dir: &str,
            ) -> Result<Vec<db2worm_storage::RemoteEntry>, StorageError> {
                self.inner.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                if self.fail_next_write.swap(false, Ordering::SeqCst) {
                    return Err(StorageError::Smb(
                        "transient NAS drop during LOG".to_string(),
                    ));
                }
                self.inner.write_file_from_local(local_path, rel_dest).await
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
                self.inner.write_bytes(rel_dest, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(rel_path).await
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(rel_path).await
            }
            async fn rename_no_replace(
                &self,
                from_rel: &str,
                to_rel: &str,
            ) -> Result<(), StorageError> {
                self.inner.rename_no_replace(from_rel, to_rel).await
            }
            async fn overwrite_existing(
                &self,
                rel_path: &str,
                data: &[u8],
            ) -> Result<(), StorageError> {
                self.inner.overwrite_existing(rel_path, data).await
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                self.inner.delete_file(rel_path).await
            }
        }

        struct AfterHookFailProducer;
        #[async_trait]
        impl BackupProducer for AfterHookFailProducer {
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
                let payload = b"RAW-MSSQL-PAYLOAD".repeat(16);
                std::fs::write(&path, &payload)?;
                Ok(ProducedBackup {
                    engine: DatabaseEngine::MsSql,
                    database_name: database_name.to_string(),
                    backup_kind,
                    is_copy_only: copy_only,
                    local_file_path: path,
                    sidecar_files: Vec::new(),
                    original_file_name: file_name,
                    original_size_bytes: payload.len() as u64,
                    mssql_lsn: Some(MsSqlLsnMetadata {
                        first_lsn: "200".to_string(),
                        last_lsn: "250".to_string(),
                        checkpoint_lsn: "210".to_string(),
                        database_backup_lsn: "100".to_string(),
                        backup_set_guid: "guid-log-raw-1".to_string(),
                        differential_base_guid: None,
                        recovery_fork_id: "fork-raw-1".to_string(),
                        is_damaged: false,
                        ..Default::default()
                    }),
                    source_id: Some(format!("mssql:srv1:1433:-:{database_name}")),
                    pg_globals_status: None,
                })
            }
            async fn run_after_backup_hook(
                &self,
                _database_name: &str,
            ) -> Result<(), PipelineError> {
                Err(PipelineError::Producer(
                    "simulated after_backup_sql error".to_string(),
                ))
            }
        }

        let dir = tempdir().unwrap();
        let nas_dir = dir.path().join("nas");
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            encrypt_archives: false,
            ..Default::default()
        };
        cfg.storage.local_path = Some(nas_dir.clone());
        cfg.storage.smb_unc = None;

        let backend = FailOnceUploadBackend {
            inner: LocalStorageBackend::new(&nas_dir).unwrap(),
            fail_next_write: AtomicBool::new(true),
        };
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
        let producer = MockProducer {
            payload: b"RAW-LOG-SEG".repeat(32),
        };
        let guard = DiskGuardConfig {
            full_reserve_bytes: 0,
            diff_reserve_bytes: 0,
            log_reserve_bytes: 0,
            staging_multiplier_percent: 100,
        };
        let shared_op_id = OperationId::new();
        let raw_flat_opts = PipelineExecutionOptions {
            operation_id: Some(shared_op_id),
            archive_format: ArchiveFormat::None,
            subfolder_per_database: false,
            preflight_already_verified: true,
            ..Default::default()
        };

        // 1) DB #1 regular LOG upload fails -> `.trn` & PendingUploadRecord MUST survive (#114, #115)!
        assert!(
            execute_backup_pipeline_with_options(
                &cfg,
                &producer,
                None,
                &backend,
                &catalog,
                "db_one",
                BackupKind::Log,
                false,
                1024,
                None,
                WormProtectionLevel::Configured,
                &guard,
                &raw_flat_opts,
            )
            .await
            .is_err()
        );
        let pending = list_pending_uploads(&cfg.data_dir, Some("db_one"));
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].archive_format, ArchiveFormat::None);
        assert!(!pending[0].subfolder_per_database);
        assert!(pending[0].local_native_path.is_file());

        // 2) DB #2 runs in the SAME batch with the SAME `op_id` -> MUST NOT delete DB #1's staging dir (#114)!
        let db2_out = execute_backup_pipeline_with_options(
            &cfg,
            &producer,
            None,
            &backend,
            &catalog,
            "db_two",
            BackupKind::Full,
            false,
            1024,
            None,
            WormProtectionLevel::Configured,
            &guard,
            &raw_flat_opts,
        )
        .await
        .unwrap();
        assert!(
            db2_out.remote_archive_path.starts_with("DB2WORM/FULL/"),
            "flat layout expected DB2WORM/FULL/..., got {}",
            db2_out.remote_archive_path
        );
        assert!(
            pending[0].local_native_path.is_file(),
            "DB #2 cleanup MUST NEVER delete DB #1's pending .trn (#114)!"
        );

        // 3) Replay DB #1's pending `ArchiveFormat::None` LOG with `archiver = None` -> succeeds (#115)!
        let replayed = replay_pending_uploads(
            &cfg,
            None,
            &backend,
            &catalog,
            Some("db_one"),
            None,
            WormProtectionLevel::Configured,
        )
        .await
        .unwrap();
        assert_eq!(replayed, 1);
        assert!(list_pending_uploads(&cfg.data_dir, Some("db_one")).is_empty());

        // 4) Automated restore test on flat `ArchiveFormat::None` backup works with `archiver = None` (#115)!
        let rt = execute_automated_restore_test_with_timelines(
            &cfg, &backend, None, &catalog, "db_two", None, None, None, None,
        )
        .await
        .unwrap();
        assert_eq!(rt.files_restored, 1);

        // 5) Failing `after_backup_sql` hook runs AFTER WORM upload & cataloging (never deletes .trn, #114)!
        let hook_err = execute_backup_pipeline_with_options(
            &cfg,
            &AfterHookFailProducer,
            None,
            &backend,
            &catalog,
            "db_hook",
            BackupKind::Log,
            false,
            1024,
            None,
            WormProtectionLevel::Configured,
            &guard,
            &raw_flat_opts,
        )
        .await
        .unwrap_err();
        assert!(hook_err.to_string().contains("after_backup_sql"));
        // Backup was ALREADY safely published to WORM & recorded in catalog before hook ran!
        assert!(
            !catalog
                .lock()
                .unwrap()
                .list_backups(Some("db_hook"), 5)
                .unwrap()
                .is_empty()
        );
    }
}
