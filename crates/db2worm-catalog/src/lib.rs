pub mod error;
pub mod forecast;
pub mod retention;
pub mod store;

pub use error::CatalogError;
pub use forecast::{FORECAST_WINDOW_DAYS, StorageForecast, compute_storage_forecast};
pub use retention::{DEFAULT_FRESH_FULL_MAX_HOURS, RetentionPlan, RetentionPolicy, plan_retention};
pub use store::{CatalogBackupRow, CatalogStore, DatabaseSummary, RestoreTestRecord};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::{Duration, Utc};
    use db2worm_core::{
        AuditEvent, BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB,
        MANIFEST_SCHEMA_VERSION, OperationId, WormProtectionLevel, sha256_file,
    };
    use db2worm_storage::{LocalStorageBackend, upload_backup_atomic};
    use tempfile::tempdir;

    use super::*;

    fn mk_manifest_at(
        db: &str,
        kind: BackupKind,
        created: chrono::DateTime<Utc>,
        size: u64,
        is_copy_only: bool,
    ) -> BackupManifest {
        let id = BackupId::new();
        let base = BackupManifest::build_base_name(db, kind, created, id);
        BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: id,
            engine: DatabaseEngine::MsSql,
            database_name: db.to_string(),
            backup_kind: kind,
            is_copy_only,
            created_at_utc: created,
            created_at_epoch: created.timestamp(),
            archive_file_name: format!("{base}.7z"),
            archive_size_bytes: size,
            archive_sha256: "a".repeat(64),
            original_file_name: format!("{db}.{}", kind.native_mssql_extension()),
            original_size_bytes: size * 2,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 200 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
        }
    }

    #[test]
    fn storage_forecast_calculates_days_remaining_and_extra_space() {
        let now = Utc::now();
        let manifests = vec![
            mk_manifest_at(
                "eazybusiness",
                BackupKind::Full,
                now - Duration::days(10),
                50 * GIB,
                false,
            ),
            mk_manifest_at(
                "eazybusiness",
                BackupKind::Full,
                now - Duration::days(5),
                50 * GIB,
                false,
            ),
            mk_manifest_at(
                "eazybusiness",
                BackupKind::Full,
                now - Duration::hours(1),
                50 * GIB,
                false,
            ),
        ];
        // 150 GiB over exactly 10 days = 15 GiB/day -> 200 GiB free = 13 days left;
        // 35 days needs 525 GiB -> 125 GiB extra above 400 GiB quota.
        let f = compute_storage_forecast(&manifests, 200 * GIB, 400 * GIB, 35, now);
        assert_eq!(f.usage_percent, 50);
        assert_eq!(f.free_bytes, 200 * GIB);
        assert_eq!(f.avg_daily_bytes, 15 * GIB);
        assert_eq!(f.estimated_days_remaining, Some(13));
        assert_eq!(f.projected_retention_bytes, 525 * GIB);
        assert_eq!(f.recommended_extra_bytes, 125 * GIB);

        let empty = compute_storage_forecast(&[], 0, 0, 35, now);
        assert_eq!(empty.usage_percent, 100);
        assert_eq!(empty.avg_daily_bytes, 0);
        assert_eq!(empty.estimated_days_remaining, None);

        // Over-quota clamps usage_percent to 100 and free_bytes to 0; old manifests outside window ignored
        let old_only = vec![mk_manifest_at(
            "eazybusiness",
            BackupKind::Full,
            now - Duration::days(FORECAST_WINDOW_DAYS + 5),
            50 * GIB,
            false,
        )];
        let over = compute_storage_forecast(&old_only, 500 * GIB, 400 * GIB, 35, now);
        assert_eq!(over.usage_percent, 100);
        assert_eq!(over.free_bytes, 0);
        assert_eq!(over.avg_daily_bytes, 0);
        assert_eq!(over.recommended_extra_bytes, 0);
    }

    #[test]
    fn retention_aborts_without_fresh_full_and_protects_chains_and_worm() {
        let now = Utc::now();
        let policy = RetentionPolicy {
            retention_days: 30,
            worm_lock_days: 35,
            require_fresh_full_hours: 48,
        };

        // Without fresh FULL -> abort completely!
        let only_old = vec![mk_manifest_at(
            "db1",
            BackupKind::Full,
            now - Duration::days(40),
            10 * GIB,
            false,
        )];
        let aborted = plan_retention(&only_old, &policy, now);
        assert!(aborted.aborted_no_fresh_full);
        assert!(aborted.deletable.is_empty());

        // With fresh FULL:
        // - Day 50 FULL + Day 49 LOG: expired & unlocked -> 2 deletable!
        // - Day 36 FULL + Day 36 DIFF: older than WORM (35d), BUT Day 29 LOG depends on them -> 2 protected_by_chain!
        // - Day 32 COPY_ONLY FULL: older than retention (30d), inside WORM (35d) -> 1 protected_by_worm!
        let manifests = vec![
            mk_manifest_at(
                "db1",
                BackupKind::Full,
                now - Duration::days(50),
                10 * GIB,
                false,
            ),
            mk_manifest_at("db1", BackupKind::Log, now - Duration::days(49), GIB, false),
            mk_manifest_at(
                "db1",
                BackupKind::Full,
                now - Duration::days(36),
                10 * GIB,
                false,
            ),
            mk_manifest_at(
                "db1",
                BackupKind::Diff,
                now - Duration::days(36) + Duration::hours(4),
                2 * GIB,
                false,
            ),
            mk_manifest_at(
                "db1",
                BackupKind::Full,
                now - Duration::days(32),
                10 * GIB,
                true,
            ),
            mk_manifest_at("db1", BackupKind::Log, now - Duration::days(29), GIB, false),
            mk_manifest_at(
                "db1",
                BackupKind::Full,
                now - Duration::hours(2),
                10 * GIB,
                false,
            ),
        ];
        // COPY_ONLY fresh FULL must NOT satisfy the fresh-FULL guard!
        let only_copy_only = vec![
            mk_manifest_at(
                "db1",
                BackupKind::Full,
                now - Duration::days(50),
                10 * GIB,
                false,
            ),
            mk_manifest_at(
                "db1",
                BackupKind::Full,
                now - Duration::hours(1),
                10 * GIB,
                true,
            ),
        ];
        assert!(plan_retention(&only_copy_only, &policy, now).aborted_no_fresh_full);

        let plan = plan_retention(&manifests, &policy, now);
        assert!(!plan.aborted_no_fresh_full);
        assert_eq!(plan.deletable.len(), 2);
        // Exact deletable items must be Day 50 FULL + Day 49 LOG (never Day 36 FULL/DIFF!)
        assert_eq!(plan.deletable[0].backup_id, manifests[0].backup_id);
        assert_eq!(plan.deletable[1].backup_id, manifests[1].backup_id);
        assert!(plan.deletable[0].created_at_utc < plan.deletable[1].created_at_utc);
        assert_eq!(plan.protected_by_worm, 1);
        assert_eq!(plan.protected_by_chain, 2);

        // Verify BOTH sides of `>= retention_cutoff || >= worm_cutoff` protect chain ancestors:
        // Case A: LOG expired retention (30d) but STILL inside WORM (35d) -> protects Day 40 FULL!
        let worm_only_chain = vec![
            mk_manifest_at(
                "dbA",
                BackupKind::Full,
                now - Duration::days(40),
                10 * GIB,
                false,
            ),
            mk_manifest_at("dbA", BackupKind::Log, now - Duration::days(32), GIB, false),
            mk_manifest_at(
                "dbA",
                BackupKind::Full,
                now - Duration::hours(2),
                10 * GIB,
                false,
            ),
        ];
        let plan_a = plan_retention(&worm_only_chain, &policy, now);
        assert!(plan_a.deletable.is_empty());
        assert_eq!(plan_a.protected_by_worm, 1);
        assert_eq!(plan_a.protected_by_chain, 1);

        // Case B: LOG past WORM (10d) but STILL inside retention (35d) -> protects Day 40 FULL!
        let policy_short_worm = RetentionPolicy {
            retention_days: 35,
            worm_lock_days: 10,
            require_fresh_full_hours: 48,
        };
        let ret_only_chain = vec![
            mk_manifest_at(
                "dbB",
                BackupKind::Full,
                now - Duration::days(40),
                10 * GIB,
                false,
            ),
            mk_manifest_at("dbB", BackupKind::Log, now - Duration::days(20), GIB, false),
            mk_manifest_at(
                "dbB",
                BackupKind::Full,
                now - Duration::hours(2),
                10 * GIB,
                false,
            ),
        ];
        let plan_b = plan_retention(&ret_only_chain, &policy_short_worm, now);
        assert!(plan_b.deletable.is_empty());
        assert_eq!(plan_b.protected_by_chain, 1);
    }

    #[tokio::test]
    async fn sqlite_catalog_roundtrips_and_reconstructs_after_total_server_loss() {
        let tmp = tempdir().unwrap();
        let nas_dir = tmp.path().join("nas");
        let staging_dir = tmp.path().join("staging");
        std::fs::create_dir_all(&staging_dir).unwrap();

        let local_archive = staging_dir.path_join_sample("full.7z");
        let (sha, len) = sha256_file(&local_archive).unwrap();
        let mut m_full = mk_manifest_at("eazybusiness", BackupKind::Full, Utc::now(), len, false);
        m_full.archive_sha256 = sha;

        let backend = LocalStorageBackend::new_simulated_worm(&nas_dir).unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &local_archive, &m_full)
            .await
            .unwrap();

        // Simulate brand-new disaster recovery server with an empty SQLite DB.
        // Also place a `_probe` directory on NAS to verify internal directories are ignored.
        std::fs::create_dir_all(nas_dir.join("DB2WORM").join("_probe")).unwrap();
        let db_path = tmp.path().join("catalog.db");
        let store = CatalogStore::open(&db_path).unwrap();
        assert_eq!(store.schema_version().unwrap(), 1);

        let imported = store
            .reconstruct_from_storage("synology-1", &backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(imported, 1);

        // Add DIFF + LOG with varying WORM levels to exercise conservative rank & filtered queries
        let mut m_diff = mk_manifest_at(
            "eazybusiness",
            BackupKind::Diff,
            Utc::now() + Duration::minutes(1),
            len,
            false,
        );
        m_diff.worm_level_at_upload = WormProtectionLevel::SnapshotProtected;
        let mut m_log = mk_manifest_at(
            "eazybusiness",
            BackupKind::Log,
            Utc::now() + Duration::minutes(2),
            len,
            false,
        );
        m_log.worm_level_at_upload = WormProtectionLevel::Standard;
        store
            .record_backup("synology-1", "DB2WORM/eazybusiness/DIFF/d.7z", &m_diff)
            .unwrap();
        store
            .record_backup("synology-1", "DB2WORM/eazybusiness/LOG/l.7z", &m_log)
            .unwrap();
        assert_eq!(
            store.list_backups(Some("eazybusiness"), 10).unwrap().len(),
            3
        );

        // Update WORM level to Verified (simulating db2worm-watch confirmation).
        assert_eq!(
            store
                .update_worm_level(
                    m_full.backup_id,
                    "synology-1",
                    WormProtectionLevel::Verified
                )
                .unwrap(),
            1
        );

        let summaries = store.database_summaries().unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].database_name, "eazybusiness");
        // Conservative rank reports lowest WORM level (Standard from m_log)
        assert_eq!(summaries[0].worm_level, WormProtectionLevel::Standard);
        assert!(summaries[0].latest_full_utc.is_some());
        assert!(summaries[0].latest_diff_utc.is_some());
        assert!(summaries[0].latest_log_utc.is_some());
        assert!(summaries[0].recoverable_until_utc.is_some());

        // Regression test for #9: LOG-only DB without any FULL MUST report recoverable_until_utc == None!
        let m_orphan_log = mk_manifest_at("orphan_db", BackupKind::Log, Utc::now(), len, false);
        store
            .record_backup("synology-1", "DB2WORM/orphan_db/LOG/o.7z", &m_orphan_log)
            .unwrap();
        let after_orphan = store.database_summaries().unwrap();
        let orphan_sum = after_orphan
            .iter()
            .find(|s| s.database_name == "orphan_db")
            .unwrap();
        assert!(orphan_sum.latest_uploaded_utc.is_some());
        assert!(orphan_sum.recoverable_until_utc.is_none());

        // Restore test + audit search (both filtered and unfiltered, Success and Failure)
        let op = OperationId::new();
        store
            .record_restore_test(&RestoreTestRecord {
                operation_id: op,
                database_name: "eazybusiness".to_string(),
                tested_at_utc: Utc::now(),
                target_point_in_time_utc: Utc::now(),
                duration_secs: 42,
                files_restored: 5,
                checkdb_passed: true,
                passed: true,
                summary: "CHECKDB OK, Top-20 row counts matched".to_string(),
            })
            .unwrap();
        assert_eq!(store.list_restore_tests(10).unwrap().len(), 1);

        store
            .record_audit_event(&AuditEvent::success(op, "backup.full", "Uploaded to NAS"))
            .unwrap();
        store
            .record_audit_event(&AuditEvent::failure(
                OperationId::new(),
                "backup.log",
                "E_TEST",
                "Simulated error",
            ))
            .unwrap();
        assert_eq!(store.list_audit_events(None, 10).unwrap().len(), 2);
        assert_eq!(
            store.list_audit_events(Some("Uploaded"), 10).unwrap().len(),
            1
        );
        assert!(
            store
                .list_audit_events(Some("NoMatch"), 10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn sqlite_catalog_handles_concurrent_open_and_migrations_without_busy_failure() {
        let tmp = tempdir().unwrap();
        let db_path = tmp.path().join("concurrent_catalog.db");
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..8 {
                let p = db_path.clone();
                handles.push(scope.spawn(move || {
                    let store = CatalogStore::open(&p).unwrap();
                    assert_eq!(store.schema_version().unwrap(), 1);
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
        });
    }

    trait TempHelper {
        fn path_join_sample(&self, name: &str) -> std::path::PathBuf;
    }

    impl TempHelper for std::path::PathBuf {
        fn path_join_sample(&self, name: &str) -> std::path::PathBuf {
            let p = self.join(name);
            std::fs::write(&p, b"sample-encrypted-7z-content").unwrap();
            p
        }
    }
}
