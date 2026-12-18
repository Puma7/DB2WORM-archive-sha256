use std::path::Path;

use chrono::{DateTime, Utc};
use db2worm_core::{
    AuditEvent, AuditOutcome, BackupId, BackupKind, BackupManifest, DatabaseEngine,
    MANIFEST_FILE_SUFFIX, OperationId, WormProtectionLevel, is_internal_storage_dir,
};
use db2worm_db_mssql::{BackupHeaderInfo, resolve_best_reachable_chain};
use db2worm_storage::{StorageBackend, join_rel, normalize_rel_path};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::error::CatalogError;

const CURRENT_SCHEMA_VERSION: i64 = 3;
/// Maximum allowed `.manifest.json` size (4 MiB) to prevent OOM on corrupt/rogue files (#105).
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// Lifecycle state of a cataloged backup archive (#30).
pub const LIFECYCLE_ACTIVE: &str = "active";
pub const LIFECYCLE_PENDING_DELETE: &str = "pending_delete";
pub const LIFECYCLE_DELETED: &str = "deleted";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogBackupRow {
    pub target_id: String,
    pub rel_path: String,
    pub manifest: BackupManifest,
    pub verified_worm_level: WormProtectionLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseSummary {
    pub database_name: String,
    pub engine: DatabaseEngine,
    /// Optional `source_id` distinguishing same-name databases across multiple servers (#103).
    pub source_id: Option<String>,
    pub latest_full_utc: Option<DateTime<Utc>>,
    pub latest_diff_utc: Option<DateTime<Utc>>,
    pub latest_log_utc: Option<DateTime<Utc>>,
    /// Latest manifest upload timestamp (distinct from actual recoverable point, #9).
    pub latest_uploaded_utc: Option<DateTime<Utc>>,
    /// Latest actually recoverable point backed by a valid FULL/chain anchor (`None` for LOG-only, #9).
    pub recoverable_until_utc: Option<DateTime<Utc>>,
    pub backup_count: usize,
    pub total_archive_bytes: u64,
    pub worm_level: WormProtectionLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreTestRecord {
    pub operation_id: OperationId,
    pub database_name: String,
    pub tested_at_utc: DateTime<Utc>,
    pub target_point_in_time_utc: DateTime<Utc>,
    pub duration_secs: u64,
    pub files_restored: usize,
    pub checkdb_passed: bool,
    pub passed: bool,
    pub summary: String,
}

/// Reconstructible SQLite (WAL) working catalog.
/// Never a Single Point of Failure: `reconstruct_from_storage` rebuilds all backup records from NAS manifests.
pub struct CatalogStore {
    conn: Connection,
}

impl CatalogStore {
    pub fn open(path: &Path) -> Result<Self, CatalogError> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|source| {
                CatalogError::Core(db2worm_core::CoreError::Io {
                    path: parent.display().to_string(),
                    source,
                })
            })?;
        }
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.configure_and_migrate()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, CatalogError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.configure_and_migrate()?;
        Ok(store)
    }

    fn configure_and_migrate(&self) -> Result<(), CatalogError> {
        // Set busy_timeout FIRST so concurrent WAL/migration acquisition waits cleanly instead of SQLITE_BUSY (#57).
        self.conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Switching a brand-new database into WAL mode can return immediate SQLITE_BUSY under concurrent opens
        // even with busy_timeout configured, so retry transient busy/locked errors with brief backoff.
        retry_on_sqlite_busy(|| {
            self.conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA foreign_keys = ON;",
            )
        })?;

        retry_on_sqlite_busy(|| self.conn.execute_batch("BEGIN IMMEDIATE;"))?;
        let migrate_res: Result<(), CatalogError> = (|| {
            self.conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS schema_migrations (
                     version INTEGER PRIMARY KEY,
                     applied_at_utc TEXT NOT NULL
                 );",
            )?;

            let current: i64 = self.conn.query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )?;

            if current < 1 {
                self.conn.execute_batch(
                    "CREATE TABLE IF NOT EXISTS backups (
                         backup_id TEXT NOT NULL,
                         target_id TEXT NOT NULL,
                         database_name TEXT NOT NULL,
                         engine TEXT NOT NULL,
                         backup_kind TEXT NOT NULL,
                         is_copy_only INTEGER NOT NULL,
                         created_at_epoch INTEGER NOT NULL,
                         archive_size_bytes INTEGER NOT NULL,
                         archive_sha256 TEXT NOT NULL,
                         rel_path TEXT NOT NULL,
                         verified_worm_level TEXT NOT NULL,
                         manifest_json TEXT NOT NULL,
                         PRIMARY KEY (backup_id, target_id)
                     );
                     CREATE INDEX IF NOT EXISTS idx_backups_db_time
                         ON backups (database_name, created_at_epoch DESC);

                     CREATE TABLE IF NOT EXISTS restore_tests (
                         operation_id TEXT PRIMARY KEY,
                         database_name TEXT NOT NULL,
                         tested_at_utc TEXT NOT NULL,
                         target_point_in_time_utc TEXT NOT NULL,
                         duration_secs INTEGER NOT NULL,
                         files_restored INTEGER NOT NULL,
                         checkdb_passed INTEGER NOT NULL,
                         passed INTEGER NOT NULL,
                         summary TEXT NOT NULL
                     );

                     CREATE TABLE IF NOT EXISTS audit_events (
                         id INTEGER PRIMARY KEY AUTOINCREMENT,
                         timestamp_utc TEXT NOT NULL,
                         operation_id TEXT NOT NULL,
                         action TEXT NOT NULL,
                         outcome TEXT NOT NULL,
                         error_code TEXT,
                         detail TEXT NOT NULL
                     );
                     CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_events (id DESC);",
                )?;
                self.conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                    params![1i64, Utc::now().to_rfc3339()],
                )?;
            }
            if current < 2 {
                self.conn.execute_batch(
                    "ALTER TABLE backups ADD COLUMN lifecycle_state TEXT NOT NULL DEFAULT 'active';
                     CREATE INDEX IF NOT EXISTS idx_backups_active_db_time
                         ON backups (database_name, lifecycle_state, created_at_epoch DESC);",
                )?;
                self.conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                    params![2i64, Utc::now().to_rfc3339()],
                )?;
            }
            if current < 3 {
                // Schema v3 (#104): cover active-only totals/list queries & restore-test recency,
                // and drop redundant `idx_audit_time` (duplicates `id INTEGER PRIMARY KEY`).
                self.conn.execute_batch(
                    "CREATE INDEX IF NOT EXISTS idx_backups_lifecycle_time
                         ON backups (lifecycle_state, created_at_epoch DESC);
                     CREATE INDEX IF NOT EXISTS idx_restore_tests_time
                         ON restore_tests (tested_at_utc DESC);
                     DROP INDEX IF EXISTS idx_audit_time;",
                )?;
                self.conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                    params![CURRENT_SCHEMA_VERSION, Utc::now().to_rfc3339()],
                )?;
            }
            Ok(())
        })();

        match migrate_res {
            Ok(()) => {
                if let Err(err) = retry_on_sqlite_busy(|| self.conn.execute_batch("COMMIT;")) {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                    return Err(err.into());
                }
                Ok(())
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    pub fn schema_version(&self) -> Result<i64, CatalogError> {
        Ok(self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )?)
    }

    pub fn record_backup(
        &self,
        target_id: &str,
        rel_path: &str,
        manifest: &BackupManifest,
    ) -> Result<(), CatalogError> {
        manifest.validate()?;
        let manifest_json = manifest.to_pretty_json()?;
        let engine_json = serde_json::to_string(&manifest.engine)?;
        let worm_json = serde_json::to_string(&manifest.worm_level_at_upload)?;

        self.conn.execute(
            "INSERT INTO backups (
                 backup_id, target_id, database_name, engine, backup_kind, is_copy_only,
                 created_at_epoch, archive_size_bytes, archive_sha256, rel_path,
                 verified_worm_level, manifest_json, lifecycle_state
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'active')
             ON CONFLICT(backup_id, target_id) DO UPDATE SET
                 rel_path = excluded.rel_path,
                 manifest_json = excluded.manifest_json,
                 lifecycle_state = 'active'",
            params![
                manifest.backup_id.to_string(),
                target_id,
                manifest.database_name,
                engine_json,
                manifest.backup_kind.as_str(),
                i32::from(manifest.is_copy_only),
                manifest.created_at_epoch,
                manifest.archive_size_bytes.cast_signed(),
                manifest.archive_sha256,
                rel_path,
                worm_json,
                manifest_json,
            ],
        )?;
        Ok(())
    }

    /// Inserts or updates a batch of backup manifests inside a single SQLite `BEGIN IMMEDIATE`
    /// transaction, turning N WAL fsyncs during NAS reconstruction into 1 (#104).
    pub fn record_backups_batch(
        &self,
        items: &[(&str, &str, &BackupManifest)],
    ) -> Result<usize, CatalogError> {
        if items.is_empty() {
            return Ok(0);
        }
        retry_on_sqlite_busy(|| self.conn.execute_batch("BEGIN IMMEDIATE;"))?;
        let batch_res: Result<usize, CatalogError> = (|| {
            let mut stmt = self.conn.prepare(
                "INSERT INTO backups (
                     backup_id, target_id, database_name, engine, backup_kind, is_copy_only,
                     created_at_epoch, archive_size_bytes, archive_sha256, rel_path,
                     verified_worm_level, manifest_json, lifecycle_state
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'active')
                 ON CONFLICT(backup_id, target_id) DO UPDATE SET
                     rel_path = excluded.rel_path,
                     manifest_json = excluded.manifest_json,
                     lifecycle_state = 'active'",
            )?;
            for (target_id, rel_path, manifest) in items {
                manifest.validate()?;
                let manifest_json = manifest.to_pretty_json()?;
                let engine_json = serde_json::to_string(&manifest.engine)?;
                let worm_json = serde_json::to_string(&manifest.worm_level_at_upload)?;
                stmt.execute(params![
                    manifest.backup_id.to_string(),
                    *target_id,
                    manifest.database_name,
                    engine_json,
                    manifest.backup_kind.as_str(),
                    i32::from(manifest.is_copy_only),
                    manifest.created_at_epoch,
                    manifest.archive_size_bytes.cast_signed(),
                    manifest.archive_sha256,
                    *rel_path,
                    worm_json,
                    manifest_json,
                ])?;
            }
            Ok(items.len())
        })();

        match batch_res {
            Ok(count) => {
                if let Err(err) = retry_on_sqlite_busy(|| self.conn.execute_batch("COMMIT;")) {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                    return Err(err.into());
                }
                Ok(count)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    /// Queries lightweight `(created_at_epoch, archive_size_bytes)` tuples for active backups since
    /// `since_epoch` via `idx_backups_lifecycle_time`, avoiding JSON deserialization and row caps (#104).
    pub fn list_forecast_samples_since(
        &self,
        since_epoch: i64,
    ) -> Result<Vec<(i64, u64)>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT created_at_epoch, archive_size_bytes
             FROM backups
             WHERE lifecycle_state = 'active'
               AND created_at_epoch >= ?1
             ORDER BY created_at_epoch DESC",
        )?;
        let rows = stmt.query_map(params![since_epoch], |row| {
            let epoch: i64 = row.get(0)?;
            let bytes: i64 = row.get(1)?;
            Ok((epoch, bytes.max(0).cast_unsigned()))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Prunes old `audit_events` and already-`'deleted'` backup rows to keep `catalog.db` bounded (#104).
    pub fn prune_old_records(
        &self,
        audit_keep_days: i64,
        deleted_keep_days: i64,
        now_utc: DateTime<Utc>,
    ) -> Result<(usize, usize), CatalogError> {
        const MAX_KEEP_DAYS: i64 = 365_000;
        let audit_cutoff = (now_utc
            - chrono::Duration::days(audit_keep_days.clamp(1, MAX_KEEP_DAYS)))
        .to_rfc3339();
        let deleted_cutoff_epoch = (now_utc
            - chrono::Duration::days(deleted_keep_days.clamp(1, MAX_KEEP_DAYS)))
        .timestamp();
        let audit_pruned = self.conn.execute(
            "DELETE FROM audit_events WHERE timestamp_utc < ?1",
            params![audit_cutoff],
        )?;
        let deleted_pruned = self.conn.execute(
            "DELETE FROM backups WHERE lifecycle_state = 'deleted' AND created_at_epoch < ?1",
            params![deleted_cutoff_epoch],
        )?;
        Ok((audit_pruned, deleted_pruned))
    }

    /// Updates a catalog row's lifecycle (`active` -> `pending_delete` -> `deleted`) so pruned
    /// archives disappear immediately from restore selection and active storage totals (#30).
    pub fn mark_backup_lifecycle(
        &self,
        backup_id: BackupId,
        target_id: &str,
        lifecycle_state: &str,
    ) -> Result<usize, CatalogError> {
        let updated = self.conn.execute(
            "UPDATE backups SET lifecycle_state = ?1 WHERE backup_id = ?2 AND target_id = ?3",
            params![lifecycle_state, backup_id.to_string(), target_id],
        )?;
        Ok(updated)
    }

    /// Lists ONLY `active` backups for a target database without a hard 10k row cap so high-frequency
    /// LOG histories never hide older expired backups, and already-pruned `pending_delete` rows can
    /// NEVER satisfy restore-chain or fresh-FULL safety anchors (#30, #121).
    pub fn list_backups_for_retention(
        &self,
        database_name: &str,
        target_id: &str,
    ) -> Result<Vec<CatalogBackupRow>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT target_id, rel_path, verified_worm_level, manifest_json
             FROM backups
             WHERE database_name = ?1
               AND target_id = ?2
               AND lifecycle_state = 'active'
             ORDER BY created_at_epoch ASC",
        )?;
        let rows = stmt.query_map(params![database_name, target_id], parse_backup_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Lists `pending_delete` rows whose archive or manifest cleanup was partially interrupted (#30).
    pub fn list_pending_deletes(
        &self,
        database_name: &str,
        target_id: &str,
    ) -> Result<Vec<CatalogBackupRow>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT target_id, rel_path, verified_worm_level, manifest_json
             FROM backups
             WHERE database_name = ?1
               AND target_id = ?2
               AND lifecycle_state = 'pending_delete'
             ORDER BY created_at_epoch ASC",
        )?;
        let rows = stmt.query_map(params![database_name, target_id], parse_backup_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Exact SQL aggregate of total active backup count and archive bytes without row-limit truncation (#30).
    pub fn active_storage_totals(&self) -> Result<(usize, u64), CatalogError> {
        let (cnt, bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(archive_size_bytes), 0)
             FROM backups
             WHERE lifecycle_state = 'active'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok((
            usize::try_from(cnt.max(0)).unwrap_or(0),
            bytes.max(0).cast_unsigned(),
        ))
    }

    pub fn update_worm_level(
        &self,
        backup_id: BackupId,
        target_id: &str,
        level: WormProtectionLevel,
    ) -> Result<usize, CatalogError> {
        let worm_json = serde_json::to_string(&level)?;
        let updated = self.conn.execute(
            "UPDATE backups SET verified_worm_level = ?1 WHERE backup_id = ?2 AND target_id = ?3",
            params![worm_json, backup_id.to_string(), target_id],
        )?;
        Ok(updated)
    }

    pub fn list_backups(
        &self,
        database_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CatalogBackupRow>, CatalogError> {
        let mut out = Vec::new();
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);

        if let Some(db) = database_filter {
            let mut stmt = self.conn.prepare(
                "SELECT target_id, rel_path, verified_worm_level, manifest_json
                 FROM backups
                 WHERE database_name = ?1 AND lifecycle_state = 'active'
                 ORDER BY created_at_epoch DESC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![db, lim], parse_backup_row)?;
            for item in rows {
                out.push(item?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT target_id, rel_path, verified_worm_level, manifest_json
                 FROM backups
                 WHERE lifecycle_state = 'active'
                 ORDER BY created_at_epoch DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![lim], parse_backup_row)?;
            for item in rows {
                out.push(item?);
            }
        }
        Ok(out)
    }

    /// Lists all active backups for a database without any arbitrary row limit (for restore selection, #30).
    pub fn list_all_active_for_database(
        &self,
        database_name: &str,
    ) -> Result<Vec<CatalogBackupRow>, CatalogError> {
        self.list_backups(Some(database_name), usize::MAX)
    }

    /// Returns the `original_size_bytes` of the most recent active FULL backup for `database_name`
    /// using `idx_backups_active_db_time` first (with case-insensitive fallback) without a 32-row cap
    /// across servers and without cross-pollinating distinct `source_id`s (#98, #121).
    pub fn latest_full_original_size(
        &self,
        database_name: &str,
        source_id: Option<&str>,
    ) -> Result<Option<u64>, CatalogError> {
        // Fast indexed query on exact `database_name` first; fall back to case-insensitive scan only
        // if no matching active FULL exists under the exact casing.
        for sql in [
            "SELECT manifest_json FROM backups
             WHERE database_name = ?1
               AND lifecycle_state = 'active'
               AND backup_kind = 'FULL'
             ORDER BY created_at_epoch DESC",
            "SELECT manifest_json FROM backups
             WHERE LOWER(database_name) = LOWER(?1)
               AND lifecycle_state = 'active'
               AND backup_kind = 'FULL'
             ORDER BY created_at_epoch DESC",
        ] {
            let mut stmt = self.conn.prepare(sql)?;
            let rows = stmt.query_map(params![database_name], |r| r.get::<_, String>(0))?;
            let mut legacy_untagged: Option<u64> = None;
            let mut saw_any = false;
            for json_res in rows {
                let json = json_res?;
                let Ok(m) = serde_json::from_str::<BackupManifest>(&json) else {
                    continue;
                };
                saw_any = true;
                if let Some(wanted) = source_id {
                    match m
                        .source_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(src) if src.eq_ignore_ascii_case(wanted) => {
                            return Ok(Some(m.original_size_bytes));
                        }
                        None if legacy_untagged.is_none() => {
                            legacy_untagged = Some(m.original_size_bytes);
                        }
                        _ => {}
                    }
                } else {
                    return Ok(Some(m.original_size_bytes));
                }
            }
            if legacy_untagged.is_some() {
                return Ok(legacy_untagged);
            }
            if saw_any && source_id.is_none() {
                return Ok(None);
            }
        }
        Ok(None)
    }

    /// Computes per-database dashboard summaries ("Recoverable up to HH:MM", WORM level, totals).
    /// Groups strictly by `(engine, source_id || database_name)` so multi-server same-name DBs never collide (#103),
    /// reads all active backups without truncation (#30), and computes honest chain/anchor recovery (#9).
    pub fn database_summaries(&self) -> Result<Vec<DatabaseSummary>, CatalogError> {
        let rows = self.list_backups(None, usize::MAX)?;
        type SummaryBucket = (DatabaseSummary, Vec<(BackupManifest, WormProtectionLevel)>);
        let mut grouped: std::collections::BTreeMap<(String, String), SummaryBucket> =
            std::collections::BTreeMap::new();

        for row in rows {
            let m = &row.manifest;
            let engine_key = format!("{:?}", m.engine);
            let identity_key = m
                .source_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&m.database_name)
                .to_ascii_lowercase();
            let (entry, items) = grouped
                .entry((engine_key, identity_key))
                .or_insert_with(|| {
                    (
                        DatabaseSummary {
                            database_name: m.database_name.clone(),
                            engine: m.engine,
                            source_id: m.source_id.clone(),
                            latest_full_utc: None,
                            latest_diff_utc: None,
                            latest_log_utc: None,
                            latest_uploaded_utc: None,
                            recoverable_until_utc: None,
                            backup_count: 0,
                            total_archive_bytes: 0,
                            worm_level: row.verified_worm_level,
                        },
                        Vec::new(),
                    )
                });

            entry.backup_count += 1;
            entry.total_archive_bytes = entry
                .total_archive_bytes
                .saturating_add(m.archive_size_bytes);

            match m.backup_kind {
                BackupKind::Full => {
                    update_max_time(&mut entry.latest_full_utc, m.created_at_utc);
                }
                BackupKind::Diff => {
                    update_max_time(&mut entry.latest_diff_utc, m.created_at_utc);
                }
                BackupKind::Log => {
                    update_max_time(&mut entry.latest_log_utc, m.created_at_utc);
                }
            }
            update_max_time(&mut entry.latest_uploaded_utc, m.created_at_utc);
            entry.worm_level = weakest_worm_level(entry.worm_level, row.verified_worm_level);
            items.push((row.manifest, row.verified_worm_level));
        }

        let mut summaries = Vec::with_capacity(grouped.len());
        for (_, (mut summary, items)) in grouped {
            let (rec_until, chain_worm) = compute_honest_recoverable_until(&summary, &items);
            summary.recoverable_until_utc = rec_until;
            if let Some(level) = chain_worm {
                summary.worm_level = level;
            }
            summaries.push(summary);
        }
        Ok(summaries)
    }

    pub fn record_restore_test(&self, rec: &RestoreTestRecord) -> Result<(), CatalogError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO restore_tests (
                 operation_id, database_name, tested_at_utc, target_point_in_time_utc,
                 duration_secs, files_restored, checkdb_passed, passed, summary
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                rec.operation_id.to_string(),
                rec.database_name,
                rec.tested_at_utc.to_rfc3339(),
                rec.target_point_in_time_utc.to_rfc3339(),
                rec.duration_secs.cast_signed(),
                i64::try_from(rec.files_restored).unwrap_or(0),
                i32::from(rec.checkdb_passed),
                i32::from(rec.passed),
                rec.summary,
            ],
        )?;
        Ok(())
    }

    pub fn list_restore_tests(&self, limit: usize) -> Result<Vec<RestoreTestRecord>, CatalogError> {
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT operation_id, database_name, tested_at_utc, target_point_in_time_utc,
                    duration_secs, files_restored, checkdb_passed, passed, summary
             FROM restore_tests
             ORDER BY tested_at_utc DESC
             LIMIT ?1",
        )?;
        let mut out = Vec::new();
        let rows = stmt.query_map(params![lim], |row| {
            let op_str: String = row.get(0)?;
            let tested_str: String = row.get(2)?;
            let target_str: String = row.get(3)?;
            let op_id: OperationId =
                serde_json::from_str(&format!("\"{op_str}\"")).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
            let tested_at_utc = DateTime::parse_from_rfc3339(&tested_str)
                .map(|d| d.with_timezone(&Utc))
                .map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
            let target_point_in_time_utc = DateTime::parse_from_rfc3339(&target_str)
                .map(|d| d.with_timezone(&Utc))
                .map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        3,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
            let dur: i64 = row.get(4)?;
            let files: i64 = row.get(5)?;
            let checkdb: i32 = row.get(6)?;
            let passed: i32 = row.get(7)?;
            Ok(RestoreTestRecord {
                operation_id: op_id,
                database_name: row.get(1)?,
                tested_at_utc,
                target_point_in_time_utc,
                duration_secs: dur.max(0).cast_unsigned(),
                files_restored: usize::try_from(files.max(0)).unwrap_or(0),
                checkdb_passed: checkdb != 0,
                passed: passed != 0,
                summary: row.get(8)?,
            })
        })?;
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn record_audit_event(&self, ev: &AuditEvent) -> Result<(), CatalogError> {
        let outcome_json = serde_json::to_string(&ev.outcome)?;
        self.conn.execute(
            "INSERT INTO audit_events (timestamp_utc, operation_id, action, outcome, error_code, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                ev.timestamp_utc.to_rfc3339(),
                ev.operation_id.to_string(),
                ev.action,
                outcome_json,
                ev.error_code,
                ev.detail,
            ],
        )?;
        Ok(())
    }

    pub fn list_audit_events(
        &self,
        search_query: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditEvent>, CatalogError> {
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let pattern = search_query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(|q| {
                let escaped = q
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_");
                format!("%{escaped}%")
            });

        let mut out = Vec::new();
        if let Some(like) = pattern {
            let mut stmt = self.conn.prepare(
                "SELECT timestamp_utc, operation_id, action, outcome, error_code, detail
                 FROM audit_events
                 WHERE action LIKE ?1 ESCAPE '\\'
                    OR detail LIKE ?1 ESCAPE '\\'
                    OR operation_id LIKE ?1 ESCAPE '\\'
                    OR COALESCE(error_code, '') LIKE ?1 ESCAPE '\\'
                 ORDER BY id DESC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![like, lim], parse_audit_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT timestamp_utc, operation_id, action, outcome, error_code, detail
                 FROM audit_events
                 ORDER BY id DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![lim], parse_audit_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    /// Rebuilds the SQLite catalog completely from `.manifest.json` files stored on a NAS target.
    pub async fn reconstruct_from_storage(
        &self,
        target_id: &str,
        backend: &dyn StorageBackend,
        base_subdir: &str,
    ) -> Result<usize, CatalogError> {
        let root = normalize_rel_path(base_subdir)?;
        let db_dirs = backend.list_dir(&root).await?;
        let mut collected: Vec<(String, BackupManifest)> = Vec::new();

        for db_entry in db_dirs {
            if !db_entry.is_dir || is_internal_storage_dir(&db_entry.name) {
                continue;
            }
            let db_rel = join_rel(&root, &db_entry.name);
            for kind_dir in ["FULL", "DIFF", "LOG"] {
                let tier_rel = join_rel(&db_rel, kind_dir);
                let entries = match backend.list_dir(&tier_rel).await {
                    Ok(e) => e,
                    Err(err) => {
                        warn!(path = %tier_rel, error = %err, "Skipping unreadable tier directory during catalog reconstruction");
                        continue;
                    }
                };
                // Index non-empty sibling files first so orphaned `.manifest.json` files whose
                // archives were already deleted (`pending_delete` / pruned) are never resurrected (#121).
                let existing_archives: std::collections::HashSet<&str> = entries
                    .iter()
                    .filter(|e| !e.is_dir && e.size_bytes > 0)
                    .map(|e| e.name.as_str())
                    .collect();
                for file in &entries {
                    if file.is_dir || !file.name.ends_with(MANIFEST_FILE_SUFFIX) {
                        continue;
                    }
                    if file.size_bytes > MAX_MANIFEST_BYTES as u64 {
                        warn!(path = %file.name, bytes = file.size_bytes, "Skipping oversized manifest during catalog reconstruction (#105)");
                        continue;
                    }
                    let manifest_rel = join_rel(&tier_rel, &file.name);
                    let raw = match backend
                        .read_bytes_capped(&manifest_rel, MAX_MANIFEST_BYTES)
                        .await
                    {
                        Ok(b) if b.len() <= MAX_MANIFEST_BYTES => b,
                        Ok(b) => {
                            warn!(path = %manifest_rel, bytes = b.len(), "Skipping oversized manifest payload during catalog reconstruction (#105)");
                            continue;
                        }
                        Err(err) => {
                            warn!(path = %manifest_rel, error = %err, "Skipping unreadable manifest during catalog reconstruction");
                            continue;
                        }
                    };
                    let text = match String::from_utf8(raw) {
                        Ok(t) => t,
                        Err(err) => {
                            warn!(path = %manifest_rel, error = %err, "Skipping non-UTF-8 manifest during catalog reconstruction");
                            continue;
                        }
                    };
                    let manifest = match BackupManifest::from_json(&text) {
                        Ok(m) => m,
                        Err(err) => {
                            warn!(path = %manifest_rel, error = %err, "Skipping malformed manifest during catalog reconstruction");
                            continue;
                        }
                    };
                    if !existing_archives.contains(manifest.archive_file_name.as_str()) {
                        warn!(
                            path = %manifest_rel,
                            archive = %manifest.archive_file_name,
                            "Skipping orphaned manifest with missing or empty archive during catalog reconstruction (#121)"
                        );
                        continue;
                    }
                    let archive_rel = join_rel(&tier_rel, &manifest.archive_file_name);
                    collected.push((archive_rel, manifest));
                }
            }
        }

        let batch: Vec<(&str, &str, &BackupManifest)> = collected
            .iter()
            .map(|(rel, m)| (target_id, rel.as_str(), m))
            .collect();
        let imported = self.record_backups_batch(&batch)?;

        info!(
            target_id,
            imported, "Reconstructed catalog from NAS manifests"
        );
        Ok(imported)
    }
}

fn parse_backup_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CatalogBackupRow> {
    let target_id: String = row.get(0)?;
    let rel_path: String = row.get(1)?;
    let worm_str: String = row.get(2)?;
    let manifest_str: String = row.get(3)?;

    let verified_worm_level: WormProtectionLevel =
        serde_json::from_str(&worm_str).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
        })?;
    let manifest = BackupManifest::from_json(&manifest_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(CatalogBackupRow {
        target_id,
        rel_path,
        manifest,
        verified_worm_level,
    })
}

fn parse_audit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEvent> {
    let ts_str: String = row.get(0)?;
    let op_str: String = row.get(1)?;
    let outcome_str: String = row.get(3)?;
    let timestamp_utc = DateTime::parse_from_rfc3339(&ts_str)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        })?;
    let operation_id: OperationId =
        serde_json::from_str(&format!("\"{op_str}\"")).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
        })?;
    let outcome: AuditOutcome = serde_json::from_str(&outcome_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(AuditEvent {
        timestamp_utc,
        operation_id,
        action: row.get(2)?,
        outcome,
        error_code: row.get(4)?,
        detail: row.get(5)?,
    })
}

fn update_max_time(slot: &mut Option<DateTime<Utc>>, candidate: DateTime<Utc>) {
    match slot {
        Some(existing) if *existing >= candidate => {}
        _ => *slot = Some(candidate),
    }
}

/// Computes an honest `(recoverable_until_utc, chain_weakest_worm)` using real chain/FULL-anchor rules (#9, #29):
/// - MS SQL with LSN metadata: resolves the best reachable intact FULL[+DIFF+LOG] chain and reports the
///   weakest WORM protection level among the members of that active recovery chain.
/// - MS SQL without LSN metadata (legacy): requires at least one FULL backup anchor.
/// - PostgreSQL: latest FULL dump snapshot timestamp and its WORM level.
fn compute_honest_recoverable_until(
    summary: &DatabaseSummary,
    items: &[(BackupManifest, WormProtectionLevel)],
) -> (Option<DateTime<Utc>>, Option<WormProtectionLevel>) {
    match summary.engine {
        DatabaseEngine::PostgreSql => {
            let latest = items
                .iter()
                .filter(|(m, _)| m.backup_kind == BackupKind::Full)
                .max_by_key(|(m, _)| m.created_at_utc);
            match latest {
                Some((m, worm)) => (Some(m.created_at_utc), Some(*worm)),
                None => (None, None),
            }
        }
        DatabaseEngine::MsSql => {
            let mut headers = Vec::new();
            let mut has_any_lsn = false;
            let mut worm_by_archive: std::collections::HashMap<&str, WormProtectionLevel> =
                std::collections::HashMap::new();
            for (m, worm) in items {
                worm_by_archive
                    .entry(m.archive_file_name.as_str())
                    .and_modify(|existing| *existing = weakest_worm_level(*existing, *worm))
                    .or_insert(*worm);
                if let Some(lsn) = &m.mssql_lsn {
                    has_any_lsn = true;
                    if let (Ok(first), Ok(last), Ok(cp), Ok(db_lsn)) = (
                        lsn.first_lsn.parse::<u128>(),
                        lsn.last_lsn.parse::<u128>(),
                        lsn.checkpoint_lsn.parse::<u128>(),
                        lsn.database_backup_lsn.parse::<u128>(),
                    ) {
                        headers.push(BackupHeaderInfo {
                            file_path: m.archive_file_name.clone(),
                            database_name: m.database_name.clone(),
                            backup_kind: m.backup_kind,
                            is_copy_only: m.is_copy_only,
                            is_damaged: lsn.is_damaged,
                            first_lsn: first,
                            last_lsn: last,
                            checkpoint_lsn: cp,
                            database_backup_lsn: db_lsn,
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
                }
            }
            if has_any_lsn {
                match resolve_best_reachable_chain(&headers, None) {
                    Ok(best) => {
                        let chain_worm = best
                            .plan
                            .steps
                            .iter()
                            .filter_map(|s| worm_by_archive.get(s.file_path.as_str()).copied())
                            .reduce(weakest_worm_level);
                        (Some(best.plan.covered_until_utc), chain_worm)
                    }
                    Err(_) => (None, None),
                }
            } else {
                // Without LSN headers, never claim a LOG-only database is recoverable!
                let rec = summary.latest_full_utc.map(|full_ts| {
                    summary
                        .latest_uploaded_utc
                        .map_or(full_ts, |up| up.max(full_ts))
                });
                (rec, None)
            }
        }
    }
}

fn weakest_worm_level(a: WormProtectionLevel, b: WormProtectionLevel) -> WormProtectionLevel {
    fn rank(level: WormProtectionLevel) -> u8 {
        match level {
            WormProtectionLevel::Standard => 0,
            WormProtectionLevel::SnapshotProtected => 1,
            WormProtectionLevel::Configured => 2,
            WormProtectionLevel::Verified => 3,
        }
    }
    // Report the most conservative (lowest) protection level across backups for honest UX (#29).
    if rank(a) <= rank(b) { a } else { b }
}

fn retry_on_sqlite_busy<T>(mut op: impl FnMut() -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    const MAX_ATTEMPTS: u32 = 25;
    let mut attempt = 0;
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if attempt + 1 < MAX_ATTEMPTS
                    && matches!(
                        e.code,
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                    ) =>
            {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(10 * u64::from(attempt)));
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod store_tests {
    use super::*;

    #[test]
    fn retry_on_sqlite_busy_recovers_transient_busy_and_propagates_fatal() {
        let mut calls = 0;
        let ok = retry_on_sqlite_busy(|| {
            calls += 1;
            if calls < 3 {
                Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                    None,
                ))
            } else {
                Ok(42)
            }
        })
        .unwrap();
        assert_eq!(ok, 42);
        assert_eq!(calls, 3);

        let err = retry_on_sqlite_busy::<()>(|| Err(rusqlite::Error::QueryReturnedNoRows));
        assert!(matches!(err, Err(rusqlite::Error::QueryReturnedNoRows)));
    }
}
