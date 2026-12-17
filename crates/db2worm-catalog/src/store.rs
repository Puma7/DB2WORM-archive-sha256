use std::path::Path;

use chrono::{DateTime, Utc};
use db2worm_core::{
    AuditEvent, AuditOutcome, BackupId, BackupKind, BackupManifest, DatabaseEngine, OperationId,
    WormProtectionLevel,
};
use db2worm_storage::{StorageBackend, join_rel, normalize_rel_path, reconstruct_manifests_in_dir};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::error::CatalogError;

const CURRENT_SCHEMA_VERSION: i64 = 1;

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
    pub latest_full_utc: Option<DateTime<Utc>>,
    pub latest_diff_utc: Option<DateTime<Utc>>,
    pub latest_log_utc: Option<DateTime<Utc>>,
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

            if current < CURRENT_SCHEMA_VERSION {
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
                    params![CURRENT_SCHEMA_VERSION, Utc::now().to_rfc3339()],
                )?;
            }
            Ok(())
        })();

        match migrate_res {
            Ok(()) => {
                self.conn.execute_batch("COMMIT;")?;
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
                 verified_worm_level, manifest_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(backup_id, target_id) DO UPDATE SET
                 rel_path = excluded.rel_path,
                 manifest_json = excluded.manifest_json",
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
                 WHERE database_name = ?1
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

    /// Computes per-database dashboard summaries ("Recoverable up to HH:MM", WORM level, totals).
    pub fn database_summaries(&self) -> Result<Vec<DatabaseSummary>, CatalogError> {
        let rows = self.list_backups(None, 50_000)?;
        let mut map: std::collections::BTreeMap<String, DatabaseSummary> =
            std::collections::BTreeMap::new();

        for row in rows {
            let m = &row.manifest;
            let entry = map
                .entry(m.database_name.clone())
                .or_insert_with(|| DatabaseSummary {
                    database_name: m.database_name.clone(),
                    engine: m.engine,
                    latest_full_utc: None,
                    latest_diff_utc: None,
                    latest_log_utc: None,
                    recoverable_until_utc: None,
                    backup_count: 0,
                    total_archive_bytes: 0,
                    worm_level: row.verified_worm_level,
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
            update_max_time(&mut entry.recoverable_until_utc, m.created_at_utc);
            entry.worm_level = strongest_worm_rank(entry.worm_level, row.verified_worm_level);
        }

        Ok(map.into_values().collect())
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
            .map(|q| format!("%{}%", q.trim()))
            .filter(|p| p != "%%");

        let mut out = Vec::new();
        if let Some(like) = pattern {
            let mut stmt = self.conn.prepare(
                "SELECT timestamp_utc, operation_id, action, outcome, error_code, detail
                 FROM audit_events
                 WHERE action LIKE ?1 OR detail LIKE ?1 OR operation_id LIKE ?1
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
        let mut imported = 0usize;

        for db_entry in db_dirs {
            if !db_entry.is_dir || db_entry.name.starts_with('_') {
                continue;
            }
            let db_rel = join_rel(&root, &db_entry.name);
            for kind_dir in ["FULL", "DIFF", "LOG"] {
                let tier_rel = join_rel(&db_rel, kind_dir);
                let manifests = reconstruct_manifests_in_dir(backend, &tier_rel).await?;
                for manifest in manifests {
                    let archive_rel = join_rel(&tier_rel, &manifest.archive_file_name);
                    self.record_backup(target_id, &archive_rel, &manifest)?;
                    imported += 1;
                }
            }
        }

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

fn strongest_worm_rank(a: WormProtectionLevel, b: WormProtectionLevel) -> WormProtectionLevel {
    fn rank(level: WormProtectionLevel) -> u8 {
        match level {
            WormProtectionLevel::Standard => 0,
            WormProtectionLevel::SnapshotProtected => 1,
            WormProtectionLevel::Configured => 2,
            WormProtectionLevel::Verified => 3,
        }
    }
    // Report the most conservative (lowest) protection level across backups for honest UX.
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
