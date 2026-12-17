use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use chrono::{DateTime, FixedOffset, Utc};
use db2worm_archiver::SevenZipArchiver;
use db2worm_core::{
    BackupId, BackupKind, BackupManifest, DatabaseEngine, MANIFEST_FILE_SUFFIX, MsSqlLogicalFile,
    PgGlobalsStatus, SecretString, check_available_space, is_internal_storage_dir,
    sanitize_identifier, verify_file_sha256,
};
use db2worm_db_mssql::{
    BackupHeaderInfo, BestReachablePlan, RestorePlan, build_relocate_dest_path, quote_ident,
    quote_literal, resolve_best_reachable_chain, resolve_restore_chain,
};
use db2worm_storage::{StorageBackend, join_rel, normalize_rel_path};
use thiserror::Error;
use tracing::{info, warn};

/// Maximum allowed `.manifest.json` size (4 MiB) to guard against OOM on corrupt/rogue files (#105).
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum RestoreError {
    #[error(
        "Target restore database name '{0}' must end with '_RestoreTest' unless --allow-overwrite is passed"
    )]
    UnsafeTargetName(String),

    #[error("Invalid target database name or unsafe path '{0}'")]
    InvalidTargetName(String),

    #[error("No manifests found for database '{0}'")]
    NoManifestsFound(String),

    #[error("Archive SHA-256 verification failed for '{0}'")]
    ChecksumMismatch(String),

    #[error("Extracted native file '{file}' size mismatch: expected {expected} B, got {actual} B")]
    ExtractedSizeMismatch {
        file: String,
        expected: u64,
        actual: u64,
    },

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestDiagnostic {
    pub rel_path: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct ReconstructedDbTimeline {
    pub database_name: String,
    pub engine: DatabaseEngine,
    pub source_id: Option<String>,
    pub manifests: Vec<BackupManifest>,
    /// Exact remote directory (relative to storage root) where each manifest & archive was found,
    /// supporting flat `<root>/FULL|DIFF|LOG` (`subfolder_per_database = false`) and custom folders (#115).
    pub manifest_dirs: HashMap<BackupId, String>,
    /// Latest manifest upload timestamp (distinct from actual recoverable point, #9).
    pub latest_uploaded_utc: Option<DateTime<Utc>>,
    /// Latest actually recoverable timestamp validated via chain/base anchor (`None` for LOG-only, #9, #66).
    pub recoverable_until_utc: Option<DateTime<Utc>>,
    /// Non-`None` when an LSN gap limits recovery before the newest uploaded backup (#66).
    pub chain_limitation: Option<String>,
    /// PostgreSQL cluster globals status from the newest dump manifest (#72).
    pub latest_pg_globals_status: Option<PgGlobalsStatus>,
}

/// Returns `true` when `manifest` represents an unarchived, unencrypted raw native backup file
/// (`ArchiveFormat::None` -> `.bak`/`.trn`/`.dump`, #115).
#[must_use]
pub fn is_raw_unarchived_manifest(manifest: &BackupManifest) -> bool {
    if manifest.encrypted || manifest.header_encrypted || manifest.compression_level != 0 {
        return false;
    }
    let ext = Path::new(&manifest.archive_file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    matches!(ext.as_deref(), Some("bak" | "trn" | "dump"))
}

#[derive(Debug, Clone)]
pub struct ReconstructionReport {
    pub timelines: Vec<ReconstructedDbTimeline>,
    pub diagnostics: Vec<ManifestDiagnostic>,
}

/// Final SQL Server recovery state for generated restore scripts (#96).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum MsSqlRecoveryClause {
    #[default]
    Recovery,
    NoRecovery,
    Standby {
        undo_file_path: String,
    },
}

#[derive(Debug, Clone)]
pub struct MsSqlRestoreScriptOptions<'a> {
    pub allow_overwrite: bool,
    pub stop_at_utc: Option<DateTime<Utc>>,
    /// Source SQL Server local timezone offset in minutes from UTC (`DATEPART(TZOFFSET, SYSDATETIMEOFFSET())`, #41).
    pub server_utc_offset_minutes: Option<i32>,
    /// Logical files captured via `RESTORE FILELISTONLY` for emitting `WITH MOVE` clauses (#41).
    pub logical_files: &'a [MsSqlLogicalFile],
    /// Target directory on SQL Server host for relocated `.mdf`/`.ldf` files (defaults to `C:\SQLRestore`).
    pub relocate_data_dir: Option<&'a str>,
    /// Final recovery state (`RECOVERY`, `NORECOVERY`, or `STANDBY = N'...'`, #96).
    pub recovery_clause: MsSqlRecoveryClause,
    /// Emit `CHECKSUM` on `RESTORE` statements (`true` by default; set `false` for backups taken
    /// with `checksum = false` to avoid SQL Server Msg 3187, #122).
    pub use_checksum: bool,
    /// When `true` (used for dedicated standby preview scripts where `overwrite_existing = false`
    /// means "restore only if target DB does not exist yet"), allow non-`_RestoreTest` names without
    /// emitting `WITH REPLACE` (#113).
    pub skip_restore_test_suffix_guard: bool,
}

impl Default for MsSqlRestoreScriptOptions<'_> {
    fn default() -> Self {
        Self {
            allow_overwrite: false,
            stop_at_utc: None,
            server_utc_offset_minutes: None,
            logical_files: &[],
            relocate_data_dir: None,
            recovery_clause: MsSqlRecoveryClause::Recovery,
            use_checksum: true,
            skip_restore_test_suffix_guard: false,
        }
    }
}

/// Scans a NAS backup root without SQLite and rebuilds all database timelines fault-tolerantly,
/// supporting BOTH `<root>/<db>/FULL|DIFF|LOG` AND flat `<root>/FULL|DIFF|LOG` layouts (#115),
/// returning per-manifest diagnostics alongside healthy timelines (#9, #11, #14, #15, #66, #72).
pub async fn reconstruct_all_timelines_with_diagnostics(
    backend: &dyn StorageBackend,
    base_subdir: &str,
) -> Result<ReconstructionReport, RestoreError> {
    let root = normalize_rel_path(base_subdir)?;
    let entries = backend.list_dir(&root).await?;
    let mut diagnostics = Vec::new();
    // Group strictly by `(engine, source_id || database_name)` so normalized folder collisions
    // such as `Sales.EU` and `Sales EU` never collapse into one timeline (#14)!
    type GroupedTimelineBucket = (Vec<BackupManifest>, HashMap<BackupId, String>);
    let mut grouped: BTreeMap<(String, String), GroupedTimelineBucket> = BTreeMap::new();

    // Collect candidate tier directories: both flat `<root>/FULL|DIFF|LOG` and `<root>/<db>/FULL|DIFF|LOG` (#115).
    let mut tier_dirs: Vec<String> = Vec::new();
    for entry in entries {
        if !entry.is_dir || is_internal_storage_dir(&entry.name) {
            continue;
        }
        if matches!(entry.name.as_str(), "FULL" | "DIFF" | "LOG") {
            tier_dirs.push(join_rel(&root, &entry.name));
        } else {
            let db_dir = join_rel(&root, &entry.name);
            for tier in ["FULL", "DIFF", "LOG"] {
                tier_dirs.push(join_rel(&db_dir, tier));
            }
        }
    }

    for tier_dir in tier_dirs {
        let tier_entries = match backend.list_dir(&tier_dir).await {
            Ok(e) => e,
            Err(err) => {
                diagnostics.push(ManifestDiagnostic {
                    rel_path: tier_dir,
                    reason: err.to_string(),
                });
                continue;
            }
        };
        for file in tier_entries {
            if file.is_dir || !file.name.ends_with(MANIFEST_FILE_SUFFIX) {
                continue;
            }
            let rel = join_rel(&tier_dir, &file.name);
            if file.size_bytes > MAX_MANIFEST_BYTES as u64 {
                warn!(path = %rel, bytes = file.size_bytes, "Skipping oversized backup manifest during reconstruction (#105)");
                diagnostics.push(ManifestDiagnostic {
                    rel_path: rel,
                    reason: format!(
                        "manifest exceeds {} MiB safety limit ({} B)",
                        MAX_MANIFEST_BYTES / (1024 * 1024),
                        file.size_bytes
                    ),
                });
                continue;
            }
            match backend.read_bytes_capped(&rel, MAX_MANIFEST_BYTES).await {
                Ok(raw) => match String::from_utf8(raw) {
                    Ok(text) => match BackupManifest::from_json(&text) {
                        Ok(parsed) => {
                            let engine_key = format!("{:?}", parsed.engine);
                            let identity = parsed
                                .source_id
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .unwrap_or_else(|| parsed.database_name.clone());
                            let entry = grouped.entry((engine_key, identity)).or_default();
                            entry.1.insert(parsed.backup_id, tier_dir.clone());
                            entry.0.push(parsed);
                        }
                        Err(err) => {
                            warn!(path = %rel, error = %err, "Skipping malformed backup manifest during reconstruction");
                            diagnostics.push(ManifestDiagnostic {
                                rel_path: rel,
                                reason: err.to_string(),
                            });
                        }
                    },
                    Err(err) => {
                        warn!(path = %rel, error = %err, "Skipping non-UTF-8 backup manifest during reconstruction");
                        diagnostics.push(ManifestDiagnostic {
                            rel_path: rel,
                            reason: format!("non-UTF-8 manifest content: {err}"),
                        });
                    }
                },
                Err(err) => {
                    warn!(path = %rel, error = %err, "Failed reading backup manifest during reconstruction");
                    diagnostics.push(ManifestDiagnostic {
                        rel_path: rel,
                        reason: err.to_string(),
                    });
                }
            }
        }
    }

    let mut timelines = Vec::new();
    for (_, (mut manifests, manifest_dirs)) in grouped {
        if manifests.is_empty() {
            continue;
        }
        manifests.sort_by_key(|m| m.created_at_utc);
        let db_name = manifests[0].database_name.clone();
        let engine = manifests[0].engine;
        let source_id = manifests.iter().find_map(|m| m.source_id.clone());
        let latest_uploaded_utc = manifests.iter().map(|m| m.created_at_utc).max();

        // Compute honest recoverable point using chain/anchor rules (never raw max timestamp, #9)!
        let (recoverable_until_utc, chain_limitation, latest_pg_globals_status) = match engine {
            DatabaseEngine::MsSql => {
                match build_mssql_best_reachable_from_manifests(&manifests, None) {
                    Ok(best) => (Some(best.plan.covered_until_utc), best.limitation, None),
                    Err(_) => (
                        None,
                        Some("No intact FULL backup anchor found".to_string()),
                        None,
                    ),
                }
            }
            DatabaseEngine::PostgreSql => match select_latest_postgres_manifest(&manifests, None) {
                Ok(m) => (Some(m.created_at_utc), None, m.pg_globals_status.clone()),
                Err(_) => (
                    None,
                    Some("No PostgreSQL FULL dump found".to_string()),
                    None,
                ),
            },
        };

        timelines.push(ReconstructedDbTimeline {
            database_name: db_name,
            engine,
            source_id,
            manifests,
            manifest_dirs,
            latest_uploaded_utc,
            recoverable_until_utc,
            chain_limitation,
            latest_pg_globals_status,
        });
    }

    timelines.sort_by(|a, b| {
        a.database_name
            .cmp(&b.database_name)
            .then_with(|| a.source_id.cmp(&b.source_id))
    });

    Ok(ReconstructionReport {
        timelines,
        diagnostics,
    })
}

/// Fault-tolerant convenience wrapper returning all valid reconstructed database timelines (#15).
pub async fn reconstruct_all_timelines(
    backend: &dyn StorageBackend,
    base_subdir: &str,
) -> Result<Vec<ReconstructedDbTimeline>, RestoreError> {
    Ok(
        reconstruct_all_timelines_with_diagnostics(backend, base_subdir)
            .await?
            .timelines,
    )
}

/// Decodes SQL Server LSN headers strictly with fallible parsing (never silently converts `"bad"` to `0`, #12)
/// and uses native `backup_start_utc`/`backup_finish_utc` boundaries when present (#22).
pub fn manifests_to_mssql_headers(
    manifests: &[BackupManifest],
) -> Result<Vec<BackupHeaderInfo>, RestoreError> {
    let mut headers = Vec::new();
    for m in manifests {
        if m.engine != DatabaseEngine::MsSql {
            continue;
        }
        let Some(lsn) = &m.mssql_lsn else {
            continue;
        };
        let (Ok(first_lsn), Ok(last_lsn), Ok(checkpoint_lsn), Ok(database_backup_lsn)) = (
            lsn.first_lsn.parse::<u128>(),
            lsn.last_lsn.parse::<u128>(),
            lsn.checkpoint_lsn.parse::<u128>(),
            lsn.database_backup_lsn.parse::<u128>(),
        ) else {
            warn!(
                archive = %m.archive_file_name,
                "Skipping manifest with malformed non-numeric MS SQL LSN metadata"
            );
            continue;
        };
        headers.push(BackupHeaderInfo {
            file_path: m.archive_file_name.clone(),
            database_name: m.database_name.clone(),
            backup_kind: m.backup_kind,
            is_copy_only: m.is_copy_only,
            is_damaged: lsn.is_damaged,
            first_lsn,
            last_lsn,
            checkpoint_lsn,
            database_backup_lsn,
            backup_set_guid: lsn.backup_set_guid.clone(),
            differential_base_guid: lsn.differential_base_guid.clone(),
            recovery_fork_id: lsn.recovery_fork_id.clone(),
            backup_start_utc: lsn.backup_start_utc.unwrap_or(m.created_at_utc),
            backup_finish_utc: lsn.backup_finish_utc.unwrap_or(m.created_at_utc),
            server_utc_offset_minutes: lsn.server_utc_offset_minutes,
            logical_files: lsn.logical_files.clone(),
            has_backup_checksums: lsn.has_backup_checksums,
        });
    }
    Ok(headers)
}

/// Builds a strict SQL Server restore plan directly from NAS manifests.
pub fn build_mssql_plan_from_manifests(
    manifests: &[BackupManifest],
    target_utc: Option<DateTime<Utc>>,
) -> Result<RestorePlan, RestoreError> {
    let headers = manifests_to_mssql_headers(manifests)?;
    Ok(resolve_restore_chain(&headers, target_utc)?)
}

/// Builds the best reachable SQL Server restore plan (even if a later LSN gap exists, #66).
pub fn build_mssql_best_reachable_from_manifests(
    manifests: &[BackupManifest],
    target_utc: Option<DateTime<Utc>>,
) -> Result<BestReachablePlan, RestoreError> {
    let headers = manifests_to_mssql_headers(manifests)?;
    Ok(resolve_best_reachable_chain(&headers, target_utc)?)
}

/// Estimates required free disk bytes for extracting `selected` archives when each archive is
/// deleted immediately after extraction: `sum(original_size_bytes) + max(archive_size_bytes)` (#65).
#[must_use]
pub fn estimate_required_extract_bytes(selected: &[&BackupManifest]) -> u64 {
    let total_extracted: u64 = selected.iter().fold(0u64, |acc, m| {
        acc.saturating_add(m.original_size_bytes.max(m.archive_size_bytes))
    });
    let max_archive = selected
        .iter()
        .map(|m| m.archive_size_bytes)
        .max()
        .unwrap_or(0);
    total_extracted.saturating_add(max_archive)
}

/// Downloads required `.7z`/`.zip`/raw archives via bounded streaming, verifies SHA-256, checks disk space up front (#65),
/// extracts each step into its own isolated per-backup directory (`step_000_<id>` — never clobbering
/// identical inner `<db>_LOG.trn` filenames, #6), bypasses 7-Zip for `ArchiveFormat::None` raw native files (#115),
/// verifies extracted file size (#54), and deletes each temporary archive immediately after extraction (#54, #65).
pub async fn stage_and_decrypt_chain(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    manifests: &[BackupManifest],
    plan: &RestorePlan,
    archiver: &SevenZipArchiver,
    password: Option<&SecretString>,
    extract_dir: &Path,
) -> Result<Vec<(BackupKind, String)>, RestoreError> {
    stage_and_decrypt_chain_with_options(
        backend,
        base_subdir,
        manifests,
        None,
        plan,
        Some(archiver),
        password,
        extract_dir,
    )
    .await
}

/// Extended variant supporting optional 7-Zip (for `ArchiveFormat::None` raw `.bak`/`.trn` chains)
/// and discovered `manifest_dirs` (for flat `<root>/FULL|DIFF|LOG` layouts, #115).
#[allow(clippy::too_many_arguments)]
pub async fn stage_and_decrypt_chain_with_options(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    manifests: &[BackupManifest],
    manifest_dirs: Option<&HashMap<BackupId, String>>,
    plan: &RestorePlan,
    archiver: Option<&SevenZipArchiver>,
    password: Option<&SecretString>,
    extract_dir: &Path,
) -> Result<Vec<(BackupKind, String)>, RestoreError> {
    if plan.steps.is_empty() {
        return Err(RestoreError::NoManifestsFound(plan.database_name.clone()));
    }

    let mut ordered_manifests = Vec::with_capacity(plan.steps.len());
    for step in &plan.steps {
        let manifest = manifests
            .iter()
            .find(|m| m.archive_file_name == step.file_path)
            .ok_or_else(|| RestoreError::NoManifestsFound(step.file_path.clone()))?;
        ordered_manifests.push(manifest);
    }

    // Check disk space BEFORE downloading the first archive (#65).
    std::fs::create_dir_all(extract_dir)?;
    restrict_dir_permissions(extract_dir);
    let required_bytes = estimate_required_extract_bytes(&ordered_manifests);
    check_available_space(extract_dir, required_bytes)?;

    let archive_tmp = extract_dir.join("_archives");
    std::fs::create_dir_all(&archive_tmp)?;
    restrict_dir_permissions(&archive_tmp);

    let root = normalize_rel_path(base_subdir)?;
    let db_dir = join_rel(&root, &sanitize_identifier(&plan.database_name));
    let mut extracted_files = Vec::with_capacity(ordered_manifests.len());

    for (idx, manifest) in ordered_manifests.iter().enumerate() {
        let tier_dir = manifest_dirs
            .and_then(|map| map.get(&manifest.backup_id))
            .cloned()
            .unwrap_or_else(|| join_rel(&db_dir, manifest.backup_kind.as_str()));
        let rel = join_rel(&tier_dir, &manifest.archive_file_name);
        let local_archive = archive_tmp.join(&manifest.archive_file_name);
        backend.read_file_to_local(&rel, &local_archive).await?;

        if !verify_file_sha256(&local_archive, &manifest.archive_sha256)? {
            let _ = std::fs::remove_file(&local_archive);
            return Err(RestoreError::ChecksumMismatch(
                manifest.archive_file_name.clone(),
            ));
        }

        // Dedicated directory per backup ID so sequential `<db>_LOG.trn` files never overwrite each other (#6)!
        let step_dir = extract_dir.join(format!("step_{idx:03}_{}", manifest.backup_id));
        std::fs::create_dir_all(&step_dir)?;
        restrict_dir_permissions(&step_dir);

        let native_file = step_dir.join(&manifest.original_file_name);
        if is_raw_unarchived_manifest(manifest) {
            // Raw unarchived native backup (`ArchiveFormat::None`): move verified file directly (#115).
            std::fs::rename(&local_archive, &native_file)?;
        } else {
            let arch = archiver.ok_or_else(|| {
                let _ = std::fs::remove_file(&local_archive);
                RestoreError::Archiver(db2worm_archiver::ArchiverError::BinaryNotFound)
            })?;
            let extract_res = arch
                .extract_archive(&local_archive, &step_dir, password)
                .await;
            // Always delete temporary downloaded archive immediately to bound disk usage (#54, #65).
            let _ = std::fs::remove_file(&local_archive);
            extract_res?;
        }

        let actual_size = std::fs::metadata(&native_file)?.len();
        if manifest.original_size_bytes > 0 && actual_size != manifest.original_size_bytes {
            return Err(RestoreError::ExtractedSizeMismatch {
                file: native_file.display().to_string(),
                expected: manifest.original_size_bytes,
                actual: actual_size,
            });
        }

        let native_path = native_file.to_string_lossy().into_owned();
        info!(file = %native_path, kind = manifest.backup_kind.as_str(), "Verified and staged backup step");
        extracted_files.push((manifest.backup_kind, native_path));
    }

    let _ = std::fs::remove_dir(&archive_tmp);
    Ok(extracted_files)
}

/// Generates a clean, ready-to-run T-SQL Point-in-Time restore & verification script (`CHECKSUM`, `NORECOVERY`, `STOPAT`, `DBCC CHECKDB`).
pub fn generate_mssql_restore_script(
    target_db_name: &str,
    allow_overwrite: bool,
    steps: &[(BackupKind, String)],
    stop_at_utc: Option<DateTime<Utc>>,
) -> Result<String, RestoreError> {
    generate_mssql_restore_script_with_options(
        target_db_name,
        steps,
        &MsSqlRestoreScriptOptions {
            allow_overwrite,
            stop_at_utc,
            ..Default::default()
        },
    )
}

/// Generates a production-grade T-SQL restore script with `WITH MOVE` relocation, optional `REPLACE`,
/// SQL Server local-timezone `STOPAT` conversion, and `sqlcmd`-safe quoting (#21, #41, #48).
pub fn generate_mssql_restore_script_with_options(
    target_db_name: &str,
    steps: &[(BackupKind, String)],
    opts: &MsSqlRestoreScriptOptions<'_>,
) -> Result<String, RestoreError> {
    if steps.is_empty() {
        return Err(RestoreError::NoManifestsFound(target_db_name.to_string()));
    }
    if !opts.allow_overwrite
        && !opts.skip_restore_test_suffix_guard
        && !target_db_name.ends_with("_RestoreTest")
    {
        return Err(RestoreError::UnsafeTargetName(target_db_name.to_string()));
    }

    let q_target = quote_ident(target_db_name)?;
    let mut sql = String::new();
    sql.push_str("-- Generated by DB2WORM portable disaster-recovery tool\n");
    sql.push_str("USE [master];\n");
    sql.push_str("SET NOCOUNT ON;\n");
    sql.push_str("SET XACT_ABORT ON;\n\n");

    let relocate_root = opts
        .relocate_data_dir
        .unwrap_or(r"C:\SQLRestore")
        .trim_end_matches(['\\', '/']);

    // Convert UTC target into source SQL Server's local timezone for `STOPAT` (#41).
    let stop_at_local_str: Option<String> = opts.stop_at_utc.map(|utc_ts| {
        let offset_mins = opts.server_utc_offset_minutes.unwrap_or(0);
        let local_iso = FixedOffset::east_opt(offset_mins.saturating_mul(60))
            .map(|off| {
                utc_ts
                    .with_timezone(&off)
                    .format("%Y-%m-%dT%H:%M:%S")
                    .to_string()
            })
            .unwrap_or_else(|| utc_ts.format("%Y-%m-%dT%H:%M:%S").to_string());
        sql.push_str(&format!(
            "-- Target PITR: {} UTC -> SQL Server local STOPAT '{}' (offset {:+} min)\n",
            utc_ts.to_rfc3339(),
            local_iso,
            offset_mins
        ));
        local_iso
    });

    if opts.logical_files.is_empty() && !opts.allow_overwrite {
        sql.push_str("-- NOTE: Legacy manifest lacks RESTORE FILELISTONLY metadata; run `RESTORE FILELISTONLY` and add WITH MOVE if restoring side-by-side.\n");
    }

    let checksum_clause = if opts.use_checksum { ", CHECKSUM" } else { "" };
    for (idx, (kind, path)) in steps.iter().enumerate() {
        let q_path = quote_literal(path)?;
        match kind {
            BackupKind::Full => {
                let mut clauses = vec!["NORECOVERY".to_string()];
                if opts.use_checksum {
                    clauses.push("CHECKSUM".to_string());
                }
                clauses.push("STATS = 10".to_string());
                if opts.allow_overwrite {
                    clauses.push("REPLACE".to_string());
                }
                if idx == 0 {
                    let mut saw_primary_data = false;
                    for (fidx, lf) in opts.logical_files.iter().enumerate() {
                        let dest_phys = build_relocate_dest_path(
                            target_db_name,
                            fidx,
                            lf,
                            relocate_root,
                            relocate_root,
                            &mut saw_primary_data,
                        );
                        clauses.push(format!(
                            "MOVE {} TO {}",
                            quote_literal(&lf.logical_name)?,
                            quote_literal(&dest_phys)?
                        ));
                    }
                }
                sql.push_str(&format!(
                    "RESTORE DATABASE {q_target} FROM DISK = {q_path} WITH {};\n",
                    clauses.join(", ")
                ));
            }
            BackupKind::Diff => {
                sql.push_str(&format!(
                    "RESTORE DATABASE {q_target} FROM DISK = {q_path} WITH NORECOVERY{checksum_clause}, STATS = 10;\n"
                ));
            }
            BackupKind::Log => {
                if let Some(ref iso) = stop_at_local_str {
                    sql.push_str(&format!(
                        "RESTORE LOG {q_target} FROM DISK = {q_path} WITH NORECOVERY{checksum_clause}, STOPAT = '{iso}';\n"
                    ));
                } else {
                    sql.push_str(&format!(
                        "RESTORE LOG {q_target} FROM DISK = {q_path} WITH NORECOVERY{checksum_clause};\n"
                    ));
                }
            }
        }
    }

    match &opts.recovery_clause {
        MsSqlRecoveryClause::Recovery => {
            sql.push_str(&format!("\nRESTORE DATABASE {q_target} WITH RECOVERY;\n"));
            sql.push_str(&format!(
                "DBCC CHECKDB ({}) WITH NO_INFOMSGS, ALL_ERRORMSGS;\n",
                quote_literal(target_db_name)?
            ));
        }
        MsSqlRecoveryClause::NoRecovery => {
            // Do NOT emit a redundant `WITH NORECOVERY` or `DBCC CHECKDB` (Msg 927 on RESTORING DBs, #96).
            sql.push_str(
                "\n-- Database intentionally left in RESTORING (NORECOVERY) state for continuous DIFF/LOG log shipping (#96).\n",
            );
        }
        MsSqlRecoveryClause::Standby { undo_file_path } => {
            let q_undo = quote_literal(undo_file_path)?;
            sql.push_str(&format!(
                "\nRESTORE DATABASE {q_target} WITH STANDBY = {q_undo};\n"
            ));
            sql.push_str(&format!(
                "DBCC CHECKDB ({}) WITH NO_INFOMSGS, ALL_ERRORMSGS;\n",
                quote_literal(target_db_name)?
            ));
        }
    }

    Ok(sql)
}

/// Selects the latest PostgreSQL FULL backup snapshot manifest on or before `target_utc` (if specified).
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

/// Downloads a PostgreSQL `.7z`/`.zip`/raw dump via streaming, checks disk space up front (#65), verifies SHA-256,
/// extracts into a clean per-backup directory (or stages directly for `ArchiveFormat::None`, #115), removes the
/// temporary archive, and returns `(dump_file_path, optional_globals_sql_path)`.
pub async fn stage_and_decrypt_postgres_dump(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    manifest: &BackupManifest,
    archiver: &SevenZipArchiver,
    password: Option<&SecretString>,
    extract_dir: &Path,
) -> Result<(String, Option<String>), RestoreError> {
    stage_and_decrypt_postgres_dump_with_options(
        backend,
        base_subdir,
        manifest,
        None,
        Some(archiver),
        password,
        extract_dir,
    )
    .await
}

/// Extended PostgreSQL staging helper supporting optional 7-Zip (`ArchiveFormat::None` raw `.dump`)
/// and discovered `manifest_dirs` (flat `<root>/FULL` layout, #115).
#[allow(clippy::too_many_arguments)]
pub async fn stage_and_decrypt_postgres_dump_with_options(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    manifest: &BackupManifest,
    manifest_dirs: Option<&HashMap<BackupId, String>>,
    archiver: Option<&SevenZipArchiver>,
    password: Option<&SecretString>,
    extract_dir: &Path,
) -> Result<(String, Option<String>), RestoreError> {
    std::fs::create_dir_all(extract_dir)?;
    restrict_dir_permissions(extract_dir);
    let required_bytes = estimate_required_extract_bytes(&[manifest]);
    check_available_space(extract_dir, required_bytes)?;

    let archive_tmp = extract_dir.join("_archives");
    std::fs::create_dir_all(&archive_tmp)?;
    restrict_dir_permissions(&archive_tmp);

    let root = normalize_rel_path(base_subdir)?;
    let safe_db = sanitize_identifier(&manifest.database_name);
    let tier_dir = manifest_dirs
        .and_then(|map| map.get(&manifest.backup_id))
        .cloned()
        .unwrap_or_else(|| join_rel(&join_rel(&root, &safe_db), manifest.backup_kind.as_str()));
    let rel = join_rel(&tier_dir, &manifest.archive_file_name);

    let local_archive = archive_tmp.join(&manifest.archive_file_name);
    backend.read_file_to_local(&rel, &local_archive).await?;

    if !verify_file_sha256(&local_archive, &manifest.archive_sha256)? {
        let _ = std::fs::remove_file(&local_archive);
        return Err(RestoreError::ChecksumMismatch(
            manifest.archive_file_name.clone(),
        ));
    }

    // Isolated per-backup extraction dir prevents picking up a stale `globals.sql` from an earlier run (#54).
    let step_dir = extract_dir.join(format!("pg_{}", manifest.backup_id));
    std::fs::create_dir_all(&step_dir)?;
    restrict_dir_permissions(&step_dir);

    let dump_file = step_dir.join(&manifest.original_file_name);
    if is_raw_unarchived_manifest(manifest) {
        std::fs::rename(&local_archive, &dump_file)?;
        let _ = std::fs::remove_dir(&archive_tmp);
    } else {
        let arch = archiver.ok_or_else(|| {
            let _ = std::fs::remove_file(&local_archive);
            RestoreError::Archiver(db2worm_archiver::ArchiverError::BinaryNotFound)
        })?;
        let extract_res = arch
            .extract_archive(&local_archive, &step_dir, password)
            .await;
        let _ = std::fs::remove_file(&local_archive);
        let _ = std::fs::remove_dir(&archive_tmp);
        extract_res?;
    }

    let actual_size = std::fs::metadata(&dump_file)?.len();
    if manifest.original_size_bytes > 0 && actual_size != manifest.original_size_bytes {
        return Err(RestoreError::ExtractedSizeMismatch {
            file: dump_file.display().to_string(),
            expected: manifest.original_size_bytes,
            actual: actual_size,
        });
    }

    let dump_path = dump_file.to_string_lossy().into_owned();
    let globals_candidate = step_dir.join(format!("{safe_db}_globals.sql"));
    let globals_path = globals_candidate
        .is_file()
        .then(|| globals_candidate.to_string_lossy().into_owned());

    info!(file = %dump_path, has_globals = globals_path.is_some(), "Verified and staged PostgreSQL backup");
    Ok((dump_path, globals_path))
}

/// Validates a PostgreSQL restore target DB name (rejects leading `-`, control chars, unsafe chars, #48).
fn validate_pg_target_db(
    target_db_name: &str,
    allow_overwrite: bool,
    skip_restore_test_suffix_guard: bool,
) -> Result<(), RestoreError> {
    if target_db_name.is_empty()
        || target_db_name.starts_with('-')
        || !target_db_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(RestoreError::InvalidTargetName(target_db_name.to_string()));
    }
    if !allow_overwrite
        && !skip_restore_test_suffix_guard
        && !target_db_name.ends_with("_RestoreTest")
    {
        return Err(RestoreError::UnsafeTargetName(target_db_name.to_string()));
    }
    Ok(())
}

/// Generates a safe, POSIX-quoted PostgreSQL restore script (`pg_restore --file /dev/null` data-block
/// verification, fail-fast `createdb` without `|| true`, `--exit-on-error`, and `--` terminators, #38, #48, #54).
pub fn generate_postgres_restore_script(
    target_db_name: &str,
    allow_overwrite: bool,
    dump_path: &str,
    globals_path: Option<&str>,
) -> Result<String, RestoreError> {
    generate_postgres_restore_script_with_options(
        target_db_name,
        allow_overwrite,
        false,
        dump_path,
        globals_path,
    )
}

/// Extended PostgreSQL restore script generator allowing non-`_RestoreTest` standby target previews
/// without emitting `dropdb` when `allow_overwrite = false` (#113).
pub fn generate_postgres_restore_script_with_options(
    target_db_name: &str,
    allow_overwrite: bool,
    skip_restore_test_suffix_guard: bool,
    dump_path: &str,
    globals_path: Option<&str>,
) -> Result<String, RestoreError> {
    validate_pg_target_db(
        target_db_name,
        allow_overwrite,
        skip_restore_test_suffix_guard,
    )?;
    let q_db = shell_quote_safe(target_db_name)?;
    let q_dump = shell_quote_safe(dump_path)?;

    let mut script = String::new();
    script.push_str("#!/usr/bin/env bash\n");
    script.push_str(
        "# Generated by DB2WORM portable disaster-recovery tool (PostgreSQL logical snapshot)\n",
    );
    script.push_str("set -euo pipefail\n\n");
    script.push_str(&format!("pg_restore --file /dev/null -- {q_dump}\n"));
    if let Some(globals) = globals_path {
        let q_globals = shell_quote_safe(globals)?;
        script.push_str(&format!(
            "# Restore cluster roles & tablespaces (optional on existing cluster):\n# psql -v ON_ERROR_STOP=1 --file {q_globals}\n"
        ));
    }
    if allow_overwrite {
        script.push_str(
            "# Note: on PostgreSQL 13+, add --force if active client sessions block dropdb.\n",
        );
        script.push_str(&format!("dropdb --if-exists -- {q_db}\n"));
    }
    // Fail fast if target DB already exists or `createdb` fails (never `|| true`, #38).
    script.push_str(&format!("createdb -- {q_db}\n"));
    script.push_str(&format!(
        "pg_restore --exit-on-error --no-owner --no-privileges --dbname {q_db} -- {q_dump}\n"
    ));
    Ok(script)
}

/// Generates a Windows PowerShell (`.ps1`) PostgreSQL restore script matching the POSIX script's safety guarantees (#38).
pub fn generate_postgres_restore_powershell_script(
    target_db_name: &str,
    allow_overwrite: bool,
    dump_path: &str,
    globals_path: Option<&str>,
) -> Result<String, RestoreError> {
    validate_pg_target_db(target_db_name, allow_overwrite, false)?;
    let q_db = ps_quote_safe(target_db_name)?;
    let q_dump = ps_quote_safe(dump_path)?;

    let mut script = String::new();
    script.push_str(
        "# Generated by DB2WORM portable disaster-recovery tool (PostgreSQL logical snapshot)\n",
    );
    script.push_str("$ErrorActionPreference = 'Stop'\n\n");
    script.push_str(&format!(
        "pg_restore.exe --file NUL -- {q_dump}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
    ));
    if let Some(globals) = globals_path {
        let q_globals = ps_quote_safe(globals)?;
        script.push_str(&format!(
            "# Optional cluster roles & tablespaces:\n# psql.exe -v ON_ERROR_STOP=1 --file {q_globals}\n"
        ));
    }
    if allow_overwrite {
        script.push_str(
            "# Note: on PostgreSQL 13+, add --force if active client sessions block dropdb.exe.\n",
        );
        script.push_str(&format!(
            "dropdb.exe --if-exists -- {q_db}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
        ));
    }
    script.push_str(&format!(
        "createdb.exe -- {q_db}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
    ));
    script.push_str(&format!(
        "pg_restore.exe --exit-on-error --no-owner --no-privileges --dbname {q_db} -- {q_dump}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
    ));
    Ok(script)
}

fn shell_quote_safe(raw: &str) -> Result<String, RestoreError> {
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err(RestoreError::InvalidTargetName(raw.to_string()));
    }
    Ok(format!("'{}'", raw.replace('\'', "'\"'\"'")))
}

fn ps_quote_safe(raw: &str) -> Result<String, RestoreError> {
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err(RestoreError::InvalidTargetName(raw.to_string()));
    }
    Ok(format!("'{}'", raw.replace('\'', "''")))
}

fn restrict_dir_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}
