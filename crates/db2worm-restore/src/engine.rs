use std::path::Path;

use chrono::{DateTime, Utc};
use db2worm_archiver::SevenZipArchiver;
use db2worm_core::{
    BackupKind, BackupManifest, DatabaseEngine, SecretString, sanitize_identifier,
    verify_file_sha256,
};
use db2worm_db_mssql::{
    BackupHeaderInfo, RestorePlan, quote_ident, quote_literal, resolve_restore_chain,
};
use db2worm_storage::{StorageBackend, join_rel, normalize_rel_path, reconstruct_manifests_in_dir};
use thiserror::Error;
use tracing::info;

#[derive(Debug, Error)]
pub enum RestoreError {
    #[error(
        "Target restore database name '{0}' must end with '_RestoreTest' unless --allow-overwrite is passed"
    )]
    UnsafeTargetName(String),

    #[error("Invalid target database name '{0}'")]
    InvalidTargetName(String),

    #[error("No manifests found for database '{0}'")]
    NoManifestsFound(String),

    #[error("Archive SHA-256 verification failed for '{0}'")]
    ChecksumMismatch(String),

    #[error("MS SQL chain error: {0}")]
    MsSql(#[from] db2worm_db_mssql::MsSqlError),

    #[error("Storage error: {0}")]
    Storage(#[from] db2worm_storage::StorageError),

    #[error("Archiver error: {0}")]
    Archiver(#[from] db2worm_archiver::ArchiverError),

    #[error("Core error: {0}")]
    Core(#[from] db2worm_core::CoreError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct ReconstructedDbTimeline {
    pub database_name: String,
    pub manifests: Vec<BackupManifest>,
    pub recoverable_until_utc: Option<DateTime<Utc>>,
}

/// Scans a NAS backup root without SQLite and rebuilds all database manifests & timelines.
pub async fn reconstruct_all_timelines(
    backend: &dyn StorageBackend,
    base_subdir: &str,
) -> Result<Vec<ReconstructedDbTimeline>, RestoreError> {
    let root = normalize_rel_path(base_subdir)?;
    let entries = backend.list_dir(&root).await?;
    let mut timelines = Vec::new();

    for entry in entries {
        if !entry.is_dir || entry.name.starts_with('_') {
            continue;
        }
        let db_dir = join_rel(&root, &entry.name);
        let mut manifests = Vec::new();
        for tier in ["FULL", "DIFF", "LOG"] {
            let tier_dir = join_rel(&db_dir, tier);
            manifests.extend(reconstruct_manifests_in_dir(backend, &tier_dir).await?);
        }
        if manifests.is_empty() {
            continue;
        }
        manifests.sort_by_key(|m| m.created_at_utc);
        let db_name = manifests[0].database_name.clone();
        let recoverable_until_utc = manifests.iter().map(|m| m.created_at_utc).max();
        timelines.push(ReconstructedDbTimeline {
            database_name: db_name,
            manifests,
            recoverable_until_utc,
        });
    }

    timelines.sort_by(|a, b| a.database_name.cmp(&b.database_name));
    Ok(timelines)
}

/// Builds a complete SQL Server restore plan directly from NAS manifests.
pub fn build_mssql_plan_from_manifests(
    manifests: &[BackupManifest],
    target_utc: Option<DateTime<Utc>>,
) -> Result<RestorePlan, RestoreError> {
    let mut headers = Vec::new();
    for m in manifests {
        if let Some(lsn) = &m.mssql_lsn {
            headers.push(BackupHeaderInfo {
                file_path: m.archive_file_name.clone(),
                database_name: m.database_name.clone(),
                backup_kind: m.backup_kind,
                is_copy_only: m.is_copy_only,
                is_damaged: lsn.is_damaged,
                first_lsn: lsn.first_lsn.parse::<u128>().unwrap_or(0),
                last_lsn: lsn.last_lsn.parse::<u128>().unwrap_or(0),
                checkpoint_lsn: lsn.checkpoint_lsn.parse::<u128>().unwrap_or(0),
                database_backup_lsn: lsn.database_backup_lsn.parse::<u128>().unwrap_or(0),
                backup_set_guid: lsn.backup_set_guid.clone(),
                differential_base_guid: lsn.differential_base_guid.clone(),
                recovery_fork_id: lsn.recovery_fork_id.clone(),
                backup_start_utc: m.created_at_utc,
                backup_finish_utc: m.created_at_utc,
            });
        }
    }
    Ok(resolve_restore_chain(&headers, target_utc)?)
}

/// Downloads required `.7z` archives from storage, verifies every SHA-256 hash,
/// and extracts the untouched native `.bak`/`.trn` files into `extract_dir`.
pub async fn stage_and_decrypt_chain(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    manifests: &[BackupManifest],
    plan: &RestorePlan,
    archiver: &SevenZipArchiver,
    password: Option<&SecretString>,
    extract_dir: &Path,
) -> Result<Vec<(BackupKind, String)>, RestoreError> {
    std::fs::create_dir_all(extract_dir)?;
    let archive_tmp = extract_dir.join("_archives");
    std::fs::create_dir_all(&archive_tmp)?;
    let root = normalize_rel_path(base_subdir)?;
    let db_dir = join_rel(&root, &sanitize_identifier(&plan.database_name));

    let mut extracted_files = Vec::new();

    for step in &plan.steps {
        let manifest = manifests
            .iter()
            .find(|m| m.archive_file_name == step.file_path)
            .ok_or_else(|| RestoreError::NoManifestsFound(step.file_path.clone()))?;

        let rel = join_rel(
            &join_rel(&db_dir, manifest.backup_kind.as_str()),
            &manifest.archive_file_name,
        );
        let bytes = backend.read_bytes(&rel).await?;
        let local_archive = archive_tmp.join(&manifest.archive_file_name);
        std::fs::write(&local_archive, &bytes)?;

        if !verify_file_sha256(&local_archive, &manifest.archive_sha256)? {
            return Err(RestoreError::ChecksumMismatch(
                manifest.archive_file_name.clone(),
            ));
        }

        archiver
            .extract_archive(&local_archive, extract_dir, password)
            .await?;
        let native_path = extract_dir
            .join(&manifest.original_file_name)
            .to_string_lossy()
            .into_owned();
        info!(file = %native_path, kind = manifest.backup_kind.as_str(), "Verified and extracted archive");
        extracted_files.push((manifest.backup_kind, native_path));
    }

    Ok(extracted_files)
}

/// Generates a clean, ready-to-run T-SQL Point-in-Time restore & verification script (`CHECKSUM`, `NORECOVERY`, `STOPAT`, `DBCC CHECKDB`).
pub fn generate_mssql_restore_script(
    target_db_name: &str,
    allow_overwrite: bool,
    steps: &[(BackupKind, String)],
    stop_at_utc: Option<DateTime<Utc>>,
) -> Result<String, RestoreError> {
    if !allow_overwrite && !target_db_name.ends_with("_RestoreTest") {
        return Err(RestoreError::UnsafeTargetName(target_db_name.to_string()));
    }

    let q_target = quote_ident(target_db_name)?;
    let mut sql = String::new();
    sql.push_str("-- Generated by DB2WORM portable disaster-recovery tool\n");
    sql.push_str("SET NOCOUNT ON;\n");
    sql.push_str("SET XACT_ABORT ON;\n\n");

    for (kind, path) in steps {
        let q_path = quote_literal(path)?;
        match kind {
            BackupKind::Full | BackupKind::Diff => {
                sql.push_str(&format!(
                    "RESTORE DATABASE {q_target} FROM DISK = {q_path} WITH NORECOVERY, CHECKSUM, STATS = 10;\n"
                ));
            }
            BackupKind::Log => {
                if let Some(ts) = stop_at_utc {
                    let iso = ts.format("%Y-%m-%dT%H:%M:%S");
                    sql.push_str(&format!(
                        "RESTORE LOG {q_target} FROM DISK = {q_path} WITH NORECOVERY, CHECKSUM, STOPAT = '{iso}';\n"
                    ));
                } else {
                    sql.push_str(&format!(
                        "RESTORE LOG {q_target} FROM DISK = {q_path} WITH NORECOVERY, CHECKSUM;\n"
                    ));
                }
            }
        }
    }

    sql.push_str(&format!("\nRESTORE DATABASE {q_target} WITH RECOVERY;\n"));
    sql.push_str(&format!(
        "DBCC CHECKDB ({}) WITH NO_INFOMSGS, ALL_ERRORMSGS;\n",
        quote_literal(target_db_name)?
    ));

    Ok(sql)
}

/// Selects the latest PostgreSQL FULL backup manifest on or before `target_utc` (if specified).
pub fn select_latest_postgres_manifest(
    manifests: &[BackupManifest],
    target_utc: Option<DateTime<Utc>>,
) -> Result<&BackupManifest, RestoreError> {
    manifests
        .iter()
        .filter(|m| {
            m.engine == DatabaseEngine::PostgreSql
                && m.backup_kind == BackupKind::Full
                && target_utc.is_none_or(|t| m.created_at_utc <= t)
        })
        .max_by_key(|m| m.created_at_utc)
        .ok_or_else(|| RestoreError::NoManifestsFound("postgresql".to_string()))
}

/// Downloads a PostgreSQL `.7z` backup from storage, verifies its SHA-256 digest, extracts it,
/// and returns `(dump_file_path, optional_globals_sql_path)`.
pub async fn stage_and_decrypt_postgres_dump(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    manifest: &BackupManifest,
    archiver: &SevenZipArchiver,
    password: Option<&SecretString>,
    extract_dir: &Path,
) -> Result<(String, Option<String>), RestoreError> {
    std::fs::create_dir_all(extract_dir)?;
    let archive_tmp = extract_dir.join("_archives");
    std::fs::create_dir_all(&archive_tmp)?;
    let root = normalize_rel_path(base_subdir)?;
    let safe_db = sanitize_identifier(&manifest.database_name);
    let rel = join_rel(
        &join_rel(&join_rel(&root, &safe_db), manifest.backup_kind.as_str()),
        &manifest.archive_file_name,
    );

    let bytes = backend.read_bytes(&rel).await?;
    let local_archive = archive_tmp.join(&manifest.archive_file_name);
    std::fs::write(&local_archive, &bytes)?;

    if !verify_file_sha256(&local_archive, &manifest.archive_sha256)? {
        return Err(RestoreError::ChecksumMismatch(
            manifest.archive_file_name.clone(),
        ));
    }

    archiver
        .extract_archive(&local_archive, extract_dir, password)
        .await?;

    let dump_path = extract_dir
        .join(&manifest.original_file_name)
        .to_string_lossy()
        .into_owned();
    let globals_candidate = extract_dir.join(format!("{safe_db}_globals.sql"));
    let globals_path = globals_candidate
        .is_file()
        .then(|| globals_candidate.to_string_lossy().into_owned());

    info!(file = %dump_path, has_globals = globals_path.is_some(), "Verified and extracted PostgreSQL archive");
    Ok((dump_path, globals_path))
}

/// Generates a safe, POSIX-quoted PostgreSQL restore script (`createdb` + optional `globals.sql` + `pg_restore`).
pub fn generate_postgres_restore_script(
    target_db_name: &str,
    allow_overwrite: bool,
    dump_path: &str,
    globals_path: Option<&str>,
) -> Result<String, RestoreError> {
    if target_db_name.is_empty()
        || !target_db_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(RestoreError::InvalidTargetName(target_db_name.to_string()));
    }
    if !allow_overwrite && !target_db_name.ends_with("_RestoreTest") {
        return Err(RestoreError::UnsafeTargetName(target_db_name.to_string()));
    }

    let q_db = shell_quote(target_db_name);
    let q_dump = shell_quote(dump_path);
    let mut script = String::new();
    script.push_str("#!/usr/bin/env bash\n");
    script.push_str("# Generated by DB2WORM portable disaster-recovery tool (PostgreSQL)\n");
    script.push_str("set -euo pipefail\n\n");
    script.push_str(&format!("pg_restore --list {q_dump} >/dev/null\n"));
    if let Some(globals) = globals_path {
        let q_globals = shell_quote(globals);
        script.push_str(&format!(
            "# Restore cluster roles & tablespaces (optional on existing cluster):\n# psql -v ON_ERROR_STOP=1 -f {q_globals}\n"
        ));
    }
    script.push_str(&format!("createdb {q_db} || true\n"));
    script.push_str(&format!(
        "pg_restore --clean --if-exists --no-owner --dbname {q_db} {q_dump}\n"
    ));
    Ok(script)
}

fn shell_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\"'\"'"))
}
