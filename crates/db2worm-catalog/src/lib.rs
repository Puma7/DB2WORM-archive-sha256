pub mod error;
pub mod forecast;
pub mod retention;
pub mod store;

pub use error::CatalogError;
pub use forecast::{
    FORECAST_WINDOW_DAYS, StorageForecast, compute_storage_forecast,
    compute_storage_forecast_from_samples,
};
pub use retention::{DEFAULT_FRESH_FULL_MAX_HOURS, RetentionPlan, RetentionPolicy, plan_retention};
pub use store::{
    CatalogBackupRow, CatalogStore, DatabaseSummary, LIFECYCLE_ACTIVE, LIFECYCLE_DELETED,
    LIFECYCLE_PENDING_DELETE, MAX_MANIFEST_BYTES, RestoreTestRecord,
};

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

        // Large-volume forecast (`used_bytes > u64::MAX / 100`) must compute exact percentage in u128 (#121)!
        let huge_quota = 4_000_000_000_000_000_000u64;
        let huge_used = 1_000_000_000_000_000_000u64; // 25% exactly; overflows u64 when * 100!
        let huge = compute_storage_forecast(&[], huge_used, huge_quota, 35, now);
        assert_eq!(huge.usage_percent, 25);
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

        // Regression test for #8: bridge LOG crossing retention cutoff MUST be protected + invariant check!
        let cutoff = now - Duration::days(35);
        let mk_lsn_manifest = |kind: BackupKind,
                               created: chrono::DateTime<Utc>,
                               first: &str,
                               last: &str,
                               guid: &str,
                               diff_base: Option<&str>,
                               fork: &str|
         -> BackupManifest {
            let mut m = mk_manifest_at("erp", kind, created, GIB, false);
            m.mssql_lsn = Some(db2worm_core::MsSqlLsnMetadata {
                first_lsn: first.to_string(),
                last_lsn: last.to_string(),
                checkpoint_lsn: first.to_string(),
                database_backup_lsn: "0".to_string(),
                backup_set_guid: guid.to_string(),
                differential_base_guid: diff_base.map(str::to_string),
                recovery_fork_id: fork.to_string(),
                is_damaged: false,
                backup_start_utc: Some(created),
                backup_finish_utc: Some(created),
                server_utc_offset_minutes: Some(0),
                logical_files: Vec::new(),
                has_backup_checksums: Some(true),
            });
            m
        };
        let to_hdr = |m: &BackupManifest| -> db2worm_db_mssql::BackupHeaderInfo {
            let l = m.mssql_lsn.as_ref().unwrap();
            db2worm_db_mssql::BackupHeaderInfo {
                file_path: m.archive_file_name.clone(),
                database_name: m.database_name.clone(),
                backup_kind: m.backup_kind,
                is_copy_only: m.is_copy_only,
                is_damaged: l.is_damaged,
                first_lsn: l.first_lsn.parse().unwrap(),
                last_lsn: l.last_lsn.parse().unwrap(),
                checkpoint_lsn: l.checkpoint_lsn.parse().unwrap(),
                database_backup_lsn: l.database_backup_lsn.parse().unwrap(),
                backup_set_guid: l.backup_set_guid.clone(),
                differential_base_guid: l.differential_base_guid.clone(),
                recovery_fork_id: l.recovery_fork_id.clone(),
                backup_start_utc: l.backup_start_utc.unwrap(),
                backup_finish_utc: l.backup_finish_utc.unwrap(),
                server_utc_offset_minutes: l.server_utc_offset_minutes,
                logical_files: Vec::new(),
                has_backup_checksums: l.has_backup_checksums,
            }
        };

        let m_old_del_full = mk_lsn_manifest(
            BackupKind::Full,
            cutoff - Duration::days(10),
            "0",
            "50",
            "g-old",
            None,
            "fork-1",
        );
        let m_old_del_log = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::days(9),
            "50",
            "80",
            "g-old-log",
            None,
            "fork-1",
        );
        let m_bridge_full = mk_lsn_manifest(
            BackupKind::Full,
            cutoff - Duration::minutes(90),
            "0",
            "100",
            "g-f1",
            None,
            "fork-1",
        );
        // Wrong-fork log in same time window must NOT be treated as bridge log (kills same_fork mutant!)
        let m_other_fork_log = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::minutes(10),
            "100",
            "150",
            "g-other-fork",
            None,
            "fork-OTHER",
        );
        let m_bridge_log_a = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::minutes(5),
            "100",
            "150",
            "g-la",
            None,
            "fork-1",
        );
        let m_in_win_log_b = mk_lsn_manifest(
            BackupKind::Log,
            cutoff + Duration::minutes(5),
            "150",
            "200",
            "g-lb",
            None,
            "fork-1",
        );
        let m_fresh_full = mk_lsn_manifest(
            BackupKind::Full,
            now - Duration::hours(1),
            "201",
            "300",
            "g-f2",
            None,
            "fork-1",
        );
        let bridge_set = vec![
            m_old_del_full.clone(),
            m_old_del_log.clone(),
            m_bridge_full.clone(),
            m_other_fork_log.clone(),
            m_bridge_log_a.clone(),
            m_in_win_log_b.clone(),
            m_fresh_full.clone(),
        ];
        let default_pol = RetentionPolicy::default();
        let before_hdrs: Vec<_> = bridge_set.iter().map(to_hdr).collect();
        let before_plan = db2worm_db_mssql::resolve_restore_chain(
            &before_hdrs,
            Some(m_in_win_log_b.created_at_utc),
        )
        .unwrap();
        assert_eq!(before_plan.steps.len(), 3);

        let bridge_ret = plan_retention(&bridge_set, &default_pol, now);
        assert!(!bridge_ret.aborted_no_fresh_full);
        // Bridge FULL + Bridge LOG A MUST NOT be deletable; old chain + wrong-fork log ARE deletable!
        let del_ids: std::collections::HashSet<_> =
            bridge_ret.deletable.iter().map(|m| m.backup_id).collect();
        assert!(!del_ids.contains(&m_bridge_full.backup_id));
        assert!(!del_ids.contains(&m_bridge_log_a.backup_id));
        assert!(del_ids.contains(&m_old_del_full.backup_id));
        assert!(del_ids.contains(&m_old_del_log.backup_id));
        assert!(del_ids.contains(&m_other_fork_log.backup_id));
        assert_eq!(bridge_ret.protected_by_chain, 2);

        // Invariant (#8): every in-window point resolvable BEFORE pruning MUST stay resolvable AFTER pruning!
        let remaining_hdrs: Vec<_> = bridge_set
            .iter()
            .filter(|m| !del_ids.contains(&m.backup_id))
            .map(to_hdr)
            .collect();
        for target_ts in [m_in_win_log_b.created_at_utc, m_fresh_full.created_at_utc] {
            assert!(
                db2worm_db_mssql::resolve_restore_chain(&remaining_hdrs, Some(target_ts)).is_ok(),
                "in-window target {target_ts} must stay resolvable after pruning"
            );
        }

        // Actual DIFF base matching (`differential_base_guid`) + wrong-GUID DIFF ignored + missing-base fail-closed (#8):
        let f_real_base = mk_lsn_manifest(
            BackupKind::Full,
            cutoff - Duration::days(3),
            "10",
            "20",
            "g-base-A",
            None,
            "fork-1",
        );
        let f_other = mk_lsn_manifest(
            BackupKind::Full,
            cutoff - Duration::days(2),
            "20",
            "30",
            "g-base-B",
            None,
            "fork-1",
        );
        let d_in_window = mk_lsn_manifest(
            BackupKind::Diff,
            cutoff + Duration::hours(1),
            "30",
            "40",
            "g-diff-A",
            Some("g-base-A"),
            "fork-1",
        );
        let diff_plan = plan_retention(
            &[
                f_real_base.clone(),
                f_other.clone(),
                d_in_window,
                m_fresh_full.clone(),
            ],
            &default_pol,
            now,
        );
        let diff_del: std::collections::HashSet<_> =
            diff_plan.deletable.iter().map(|m| m.backup_id).collect();
        assert!(!diff_del.contains(&f_real_base.backup_id));
        assert!(diff_del.contains(&f_other.backup_id));

        // Fail-closed when base FULL for retained DIFF/LOG is missing (dependencies cannot be established, #8)
        // Expired COPY_ONLY FULL must remain deletable (kills `!older.is_copy_only &&` mutant on line 138)!
        let orphan_older = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::days(5),
            "1",
            "5",
            "g-orph-old",
            None,
            "fork-1",
        );
        let orphan_copy_only = mk_manifest_at(
            "erp",
            BackupKind::Full,
            cutoff - Duration::days(5),
            GIB,
            true,
        );
        let orphan_retained = mk_lsn_manifest(
            BackupKind::Diff,
            cutoff + Duration::hours(1),
            "50",
            "60",
            "g-orph-diff",
            Some("g-missing-full"),
            "fork-1",
        );
        let fail_closed = plan_retention(
            &[
                orphan_older.clone(),
                orphan_copy_only.clone(),
                orphan_retained,
                m_fresh_full.clone(),
            ],
            &default_pol,
            now,
        );
        assert!(
            !fail_closed
                .deletable
                .iter()
                .any(|m| m.backup_id == orphan_older.backup_id)
        );
        assert!(
            fail_closed
                .deletable
                .iter()
                .any(|m| m.backup_id == orphan_copy_only.backup_id)
        );

        // Regression test for #67 + line 95 mutant killers:
        // 1. Test-mode daily COPY_ONLY FULL series MUST prune old unlocked copies!
        let mut copy_only_series = Vec::new();
        for day in 0..120 {
            copy_only_series.push(mk_manifest_at(
                "testdb",
                BackupKind::Full,
                now - Duration::days(day),
                GIB,
                true,
            ));
        }
        let co_plan = plan_retention(&copy_only_series, &default_pol, now);
        assert!(!co_plan.aborted_no_fresh_full);
        assert_eq!(co_plan.deletable.len(), 84); // Days 36..=119 deleted; Days 0..=35 retained!

        // 2. Old-only COPY_ONLY FULLs without a fresh anchor MUST abort (kills `>=` -> `<` on line 95)!
        let stale_co_only = vec![
            mk_manifest_at(
                "stale_co",
                BackupKind::Full,
                now - Duration::days(50),
                GIB,
                true,
            ),
            mk_manifest_at(
                "stale_co",
                BackupKind::Full,
                now - Duration::days(10),
                GIB,
                true,
            ),
        ];
        let stale_co_plan = plan_retention(&stale_co_only, &default_pol, now);
        assert!(stale_co_plan.aborted_no_fresh_full);
        assert!(stale_co_plan.deletable.is_empty());

        // 3. Fresh COPY_ONLY LOG (not FULL) and fresh regular LOG MUST NOT satisfy fresh COPY_ONLY FULL guard!
        let co_fresh_log_only = vec![
            mk_manifest_at(
                "co_log",
                BackupKind::Full,
                now - Duration::days(50),
                GIB,
                true,
            ),
            mk_manifest_at(
                "co_log",
                BackupKind::Log,
                now - Duration::hours(1),
                GIB,
                true,
            ),
        ];
        assert!(plan_retention(&co_fresh_log_only, &default_pol, now).aborted_no_fresh_full);
        let reg_fresh_log_only = vec![
            mk_manifest_at(
                "reg_log",
                BackupKind::Full,
                now - Duration::days(50),
                GIB,
                true,
            ),
            mk_manifest_at(
                "reg_log",
                BackupKind::Log,
                now - Duration::hours(1),
                GIB,
                false,
            ),
        ];
        assert!(plan_retention(&reg_fresh_log_only, &default_pol, now).aborted_no_fresh_full);

        // 4. Retained COPY_ONLY LOG must NOT protect an unrelated expired regular FULL (kills line 121 `||` -> `&&`)!
        let retained_co_log_set = vec![
            mk_manifest_at(
                "co_ign",
                BackupKind::Full,
                cutoff - Duration::days(10),
                GIB,
                false,
            ),
            mk_manifest_at(
                "co_ign",
                BackupKind::Log,
                cutoff + Duration::hours(1),
                GIB,
                true,
            ),
            mk_manifest_at(
                "co_ign",
                BackupKind::Full,
                now - Duration::hours(1),
                GIB,
                false,
            ),
        ];
        let retained_co_plan = plan_retention(&retained_co_log_set, &default_pol, now);
        assert_eq!(retained_co_plan.deletable.len(), 1);
        assert_eq!(
            retained_co_plan.deletable[0].backup_id,
            retained_co_log_set[0].backup_id
        );

        // Mixed cutover: expired copy-only pruned while regular chain without fresh regular FULL stays aborted (#67)
        let mixed_cutover = vec![
            mk_manifest_at(
                "mix",
                BackupKind::Full,
                now - Duration::days(50),
                GIB,
                false,
            ),
            mk_manifest_at("mix", BackupKind::Full, now - Duration::days(50), GIB, true),
            mk_manifest_at("mix", BackupKind::Full, now - Duration::hours(1), GIB, true),
        ];
        let mix_plan = plan_retention(&mixed_cutover, &default_pol, now);
        assert!(mix_plan.aborted_no_fresh_full);
        assert_eq!(mix_plan.deletable.len(), 1);
        assert!(mix_plan.deletable[0].is_copy_only);

        // Anchor via DIFF protects FULL + DIFF + post-DIFF bridge/quiet LOGs + overlapping pre-timestamp LOG
        // while allowing pre-DIFF LOGs, equal-LSN pre-timestamp LOGs, and expired COPY_ONLY LOGs to prune
        // (kills parse_lsn None/Some(0)/Some(1), line 171 `||`->`&&`, line 187 `>`->`>=`, line 188 `&&`->`||`!)
        let f_diff_anchor = mk_lsn_manifest(
            BackupKind::Full,
            cutoff - Duration::hours(6),
            "100",
            "120",
            "g-fda",
            None,
            "fork-2",
        );
        let log_pre_diff = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::hours(5),
            "120",
            "140",
            "g-lpre",
            None,
            "fork-2",
        );
        // Pre-timestamp LOG whose last_lsn == anchor.last_lsn (160): NOT needed after DIFF -> deletable!
        let log_pre_eq_anchor = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::hours(4),
            "140",
            "160",
            "g-lpre-eq",
            None,
            "fork-2",
        );
        // Overlapping LOG whose timestamp < anchor.created_at_utc YET last_lsn (170) > anchor.last_lsn (160) -> MUST be protected!
        let log_overlap_before_ts = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::hours(3) - Duration::minutes(5),
            "155",
            "170",
            "g-loverlap",
            None,
            "fork-2",
        );
        let diff_anchor = mk_lsn_manifest(
            BackupKind::Diff,
            cutoff - Duration::hours(3),
            "140",
            "160",
            "g-da",
            Some("g-fda"),
            "fork-2",
        );
        let mut log_copy_only_bridge = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::hours(2) - Duration::minutes(10),
            "160",
            "180",
            "g-lco-bridge",
            None,
            "fork-2",
        );
        log_copy_only_bridge.is_copy_only = true;
        let log_quiet_post_diff = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::hours(2),
            "160",
            "160",
            "g-lquiet",
            None,
            "fork-2",
        );
        let log_post_diff_bridge = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::minutes(10),
            "160",
            "180",
            "g-lpost",
            None,
            "fork-2",
        );
        let log_after_cutoff = mk_lsn_manifest(
            BackupKind::Log,
            cutoff + Duration::minutes(10),
            "180",
            "200",
            "g-lin",
            None,
            "fork-2",
        );
        let fresh_f2 = mk_lsn_manifest(
            BackupKind::Full,
            now - Duration::hours(1),
            "200",
            "220",
            "g-f2-fresh",
            None,
            "fork-2",
        );
        let da_plan = plan_retention(
            &[
                f_diff_anchor.clone(),
                log_pre_diff.clone(),
                log_pre_eq_anchor.clone(),
                log_overlap_before_ts.clone(),
                diff_anchor.clone(),
                log_copy_only_bridge.clone(),
                log_quiet_post_diff.clone(),
                log_post_diff_bridge.clone(),
                log_after_cutoff,
                fresh_f2,
            ],
            &default_pol,
            now,
        );
        let da_del: std::collections::HashSet<_> =
            da_plan.deletable.iter().map(|m| m.backup_id).collect();
        assert!(da_del.contains(&log_pre_diff.backup_id));
        assert!(da_del.contains(&log_pre_eq_anchor.backup_id));
        assert!(da_del.contains(&log_copy_only_bridge.backup_id));
        assert!(!da_del.contains(&f_diff_anchor.backup_id));
        assert!(!da_del.contains(&diff_anchor.backup_id));
        assert!(!da_del.contains(&log_overlap_before_ts.backup_id));
        assert!(!da_del.contains(&log_quiet_post_diff.backup_id));
        assert!(!da_del.contains(&log_post_diff_bridge.backup_id));
        assert_eq!(da_plan.protected_by_chain, 5);

        // Regression test for #121: multi-engine grouping (same DB name on MS SQL & PG must stay isolated),
        // blank source_id normalized to database_name, case-variant DB names unified, and extreme
        // `require_fresh_full_hours` clamped without panicking!
        let mut pg_old = mk_manifest_at(
            "shared",
            BackupKind::Full,
            now - Duration::days(60),
            GIB,
            false,
        );
        pg_old.engine = DatabaseEngine::PostgreSql;
        pg_old.source_id = Some("   ".to_string());
        let mut mssql_fresh = mk_manifest_at(
            "SHARED",
            BackupKind::Full,
            now - Duration::hours(1),
            GIB,
            false,
        );
        mssql_fresh.engine = DatabaseEngine::MsSql;
        let mut mssql_old_lower = mk_manifest_at(
            "shared",
            BackupKind::Full,
            now - Duration::days(60),
            GIB,
            false,
        );
        mssql_old_lower.engine = DatabaseEngine::MsSql;
        mssql_old_lower.source_id = Some(String::new());
        let multi_engine_plan = plan_retention(
            &[pg_old.clone(), mssql_fresh.clone(), mssql_old_lower.clone()],
            &default_pol,
            now,
        );
        // MS SQL bucket has fresh FULL -> old lowercase `shared` is deletable; PG bucket lacks fresh FULL -> aborted & NOT deleted!
        assert!(multi_engine_plan.aborted_no_fresh_full);
        assert_eq!(multi_engine_plan.deletable.len(), 1);
        assert_eq!(
            multi_engine_plan.deletable[0].backup_id,
            mssql_old_lower.backup_id
        );

        // Extreme `require_fresh_full_hours` must not panic chrono::Duration!
        let huge_hours_pol = RetentionPolicy {
            require_fresh_full_hours: i64::MAX,
            ..default_pol
        };
        let _ = plan_retention(&[mssql_fresh], &huge_hours_pol, now);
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
        assert_eq!(store.schema_version().unwrap(), 3);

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

        // Also test audit search escaping `%` / `_` literals and matching `error_code` (#121)
        assert_eq!(
            store.list_audit_events(Some("E_TEST"), 10).unwrap().len(),
            1
        );
        assert!(
            store.list_audit_events(Some("%"), 10).unwrap().is_empty(),
            "literal '%' must be escaped in LIKE search"
        );
        assert!(
            store.list_audit_events(Some("___"), 10).unwrap().is_empty(),
            "literal '_' must be escaped in LIKE search"
        );

        // Regression test for #30 & #121: `pending_delete` rows MUST NOT be returned by
        // `list_backups_for_retention` (they must never satisfy restore-chain or fresh-FULL anchors!)
        let (cnt_before, bytes_before) = store.active_storage_totals().unwrap();
        assert_eq!(cnt_before, 4);
        assert!(bytes_before > 0);
        assert_eq!(
            store
                .mark_backup_lifecycle(m_log.backup_id, "synology-1", LIFECYCLE_PENDING_DELETE)
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .list_pending_deletes("eazybusiness", "synology-1")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .list_backups_for_retention("eazybusiness", "synology-1")
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            store
                .list_all_active_for_database("eazybusiness")
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            store
                .mark_backup_lifecycle(m_log.backup_id, "synology-1", LIFECYCLE_DELETED)
                .unwrap(),
            1
        );
        let (cnt_after, _) = store.active_storage_totals().unwrap();
        assert_eq!(cnt_after, 3);
        assert_eq!(
            store
                .list_backups_for_retention("eazybusiness", "synology-1")
                .unwrap()
                .len(),
            2
        );

        // Regression test for #121: `reconstruct_from_storage` MUST skip orphaned, oversized,
        // non-UTF-8, malformed JSON, nested-dir, and internal `_worm_probes` entries cleanly!
        let orphan_m = mk_manifest_at("orphan_rec", BackupKind::Full, Utc::now(), 1024, false);
        let orphan_dir = nas_dir.join("DB2WORM").join("orphan_rec").join("FULL");
        std::fs::create_dir_all(orphan_dir.join("nested_sub")).unwrap();
        std::fs::create_dir_all(nas_dir.join("DB2WORM").join("_worm_probes")).unwrap();
        std::fs::write(
            nas_dir
                .join("DB2WORM")
                .join("_worm_probes")
                .join("probe.txt"),
            b"probe",
        )
        .unwrap();
        std::fs::write(
            orphan_dir.join(orphan_m.manifest_file_name()),
            orphan_m.to_pretty_json().unwrap(),
        )
        .unwrap();
        std::fs::write(
            orphan_dir.join("bad_utf8.manifest.json"),
            [0xFF, 0xFE, 0xFD],
        )
        .unwrap();
        std::fs::write(orphan_dir.join("bad_json.manifest.json"), b"{corrupt").unwrap();
        std::fs::write(
            orphan_dir.join("oversized.manifest.json"),
            vec![b' '; MAX_MANIFEST_BYTES + 16],
        )
        .unwrap();
        let fresh_store = CatalogStore::open_in_memory().unwrap();
        let rec_count = fresh_store
            .reconstruct_from_storage("synology-1", &backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(
            rec_count, 1,
            "only manifests with an existing non-empty archive may be reconstructed"
        );

        // Cover PostgreSQL `database_summaries` (`Full` anchor & non-`Full` -> `None`)
        let mut pg_full = mk_manifest_at("pg_app", BackupKind::Full, Utc::now(), 2048, false);
        pg_full.engine = DatabaseEngine::PostgreSql;
        pg_full.mssql_lsn = None;
        fresh_store
            .record_backup("synology-1", "DB2WORM/pg_app/FULL/pg.7z", &pg_full)
            .unwrap();
        let mut pg_log_only = mk_manifest_at("pg_no_full", BackupKind::Log, Utc::now(), 512, false);
        pg_log_only.engine = DatabaseEngine::PostgreSql;
        pg_log_only.mssql_lsn = None;
        fresh_store
            .record_backup("synology-1", "DB2WORM/pg_no_full/LOG/pg.7z", &pg_log_only)
            .unwrap();
        let pg_sums = fresh_store.database_summaries().unwrap();
        assert!(
            pg_sums
                .iter()
                .any(|s| s.database_name == "pg_app" && s.recoverable_until_utc.is_some())
        );
        assert!(
            pg_sums
                .iter()
                .any(|s| s.database_name == "pg_no_full" && s.recoverable_until_utc.is_none())
        );

        // Cover CatalogStore::open parent-creation error & empty reconstruct subdir
        let blocker = nas_dir.join("not_a_dir");
        std::fs::write(&blocker, b"x").unwrap();
        assert!(CatalogStore::open(&blocker.join("catalog.db")).is_err());
        assert_eq!(
            fresh_store
                .reconstruct_from_storage("synology-1", &backend, "DB2WORM_MISSING_SUBDIR")
                .await
                .unwrap(),
            0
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
                    assert_eq!(store.schema_version().unwrap(), 3);
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
        });
    }

    #[test]
    fn latest_full_original_size_ignores_32_row_log_cap_and_summaries_isolate_sources() {
        let tmp = tempdir().unwrap();
        let store = CatalogStore::open(&tmp.path().join("multi.db")).unwrap();
        let now = Utc::now();

        let mut full_a = mk_manifest_at(
            "eazybusiness",
            BackupKind::Full,
            now - Duration::hours(12),
            10 * GIB,
            false,
        );
        full_a.original_size_bytes = 25 * GIB;
        full_a.source_id = Some("mssql:srv-a:1433:-:eazybusiness".to_string());
        store
            .record_backup("nas", "DB2WORM/a/FULL/full_a.7z", &full_a)
            .unwrap();

        let mut full_b = mk_manifest_at(
            "eazybusiness",
            BackupKind::Full,
            now - Duration::hours(10),
            4 * GIB,
            false,
        );
        full_b.original_size_bytes = 8 * GIB;
        full_b.source_id = Some("mssql:srv-b:1433:-:eazybusiness".to_string());
        store
            .record_backup("nas", "DB2WORM/b/FULL/full_b.7z", &full_b)
            .unwrap();

        // Insert 40 newer LOG rows so a general 32-row list_backups query would completely miss FULLs (#98)
        for i in 0..40 {
            let mut log = mk_manifest_at(
                "eazybusiness",
                BackupKind::Log,
                now - Duration::minutes(40 - i),
                10 * 1024 * 1024,
                false,
            );
            log.original_size_bytes = 20 * 1024 * 1024;
            log.source_id = Some("mssql:srv-a:1433:-:eazybusiness".to_string());
            store
                .record_backup("nas", &format!("DB2WORM/a/LOG/log_{i}.7z"), &log)
                .unwrap();
        }

        assert_eq!(
            store
                .latest_full_original_size("eazybusiness", Some("mssql:srv-a:1433:-:eazybusiness"))
                .unwrap(),
            Some(25 * GIB)
        );
        assert_eq!(
            store
                .latest_full_original_size("eazybusiness", Some("mssql:srv-b:1433:-:eazybusiness"))
                .unwrap(),
            Some(8 * GIB)
        );
        assert_eq!(
            store
                .latest_full_original_size("eazybusiness", None)
                .unwrap(),
            Some(8 * GIB)
        );
        // Unknown `source_id` must NOT borrow another distinct server's FULL size (#121)!
        assert_eq!(
            store
                .latest_full_original_size("eazybusiness", Some("mssql:srv-c:1433:-:eazybusiness"))
                .unwrap(),
            None
        );
        assert_eq!(
            store.latest_full_original_size("unknown", None).unwrap(),
            None
        );

        // database_summaries MUST keep srv-a and srv-b separate instead of collapsing them (#103)
        let summaries = store.database_summaries().unwrap();
        assert_eq!(summaries.len(), 2);
        assert!(
            summaries
                .iter()
                .any(|s| s.source_id.as_deref() == Some("mssql:srv-a:1433:-:eazybusiness"))
        );
        assert!(
            summaries
                .iter()
                .any(|s| s.source_id.as_deref() == Some("mssql:srv-b:1433:-:eazybusiness"))
        );

        // Lightweight SQL forecast samples, single-transaction batch insert & pruning (#104)
        let samples = store
            .list_forecast_samples_since((now - Duration::days(FORECAST_WINDOW_DAYS)).timestamp())
            .unwrap();
        assert_eq!(samples.len(), 42);
        let f_sql = compute_storage_forecast_from_samples(&samples, 15 * GIB, 100 * GIB, 35, now);
        assert!(f_sql.avg_daily_bytes > 0);
        assert_eq!(f_sql.usage_percent, 15);

        // Batch insert empty & non-empty + pruning old audit/deleted rows
        assert_eq!(store.record_backups_batch(&[]).unwrap(), 0);
        let old_m = mk_manifest_at(
            "legacy_db",
            BackupKind::Full,
            now - Duration::days(120),
            2 * GIB,
            false,
        );
        assert_eq!(
            store
                .record_backups_batch(&[("nas", "DB2WORM/legacy/FULL/old.7z", &old_m)])
                .unwrap(),
            1
        );
        store
            .mark_backup_lifecycle(old_m.backup_id, "nas", LIFECYCLE_DELETED)
            .unwrap();
        let mut old_ev = AuditEvent::success(OperationId::new(), "old.action", "stale");
        old_ev.timestamp_utc = now - Duration::days(120);
        store.record_audit_event(&old_ev).unwrap();
        let (pruned_audit, pruned_deleted) = store.prune_old_records(90, 90, now).unwrap();
        assert_eq!(pruned_audit, 1);
        assert_eq!(pruned_deleted, 1);

        // Cover retention fresh-FULL clamp boundary (`MAX_POLICY_DAYS * 24` kills `* -> +` and `* -> /` mutants;
        // MAX_POLICY_DAYS = 365_000, so 365_000 + 24 = 365_024 < 500_000 < 365_000 * 24 = 8_760_000)
        let ancient_full = mk_manifest_at(
            "long_ret",
            BackupKind::Full,
            now - Duration::hours(500_000),
            1024,
            false,
        );
        let very_old_full = mk_manifest_at(
            "long_ret",
            BackupKind::Full,
            now - Duration::hours(600_000),
            1024,
            false,
        );
        let long_policy = RetentionPolicy {
            retention_days: 22_000,
            worm_lock_days: 30,
            require_fresh_full_hours: 1_000_000,
        };
        let long_plan = plan_retention(&[very_old_full, ancient_full], &long_policy, now);
        assert!(
            !long_plan.aborted_no_fresh_full,
            "500,000h-old FULL must satisfy require_fresh_full_hours=1,000,000 (clamped at MAX_POLICY_DAYS*24)"
        );
        assert_eq!(long_plan.deletable.len(), 1);

        // Exercise remaining CatalogStore query & update paths (including case-insensitive fallback)
        assert_eq!(
            store
                .update_worm_level(old_m.backup_id, "nas", WormProtectionLevel::Verified)
                .unwrap(),
            0
        );
        assert!(
            store
                .latest_full_original_size("nonexistent_db", None)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .latest_full_original_size("EAZYBUSINESS", Some("mssql:srv-a:1433:-:eazybusiness"))
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .latest_full_original_size("EAZYBUSINESS", None)
                .unwrap()
                .is_some()
        );
        assert!(!store.list_backups(None, 10).unwrap().is_empty());
        assert!(
            store
                .list_backups(Some("nonexistent_db"), 10)
                .unwrap()
                .is_empty()
        );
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
