#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;

use chrono::{Duration, TimeZone, Utc};
use db2worm_archiver::{ArchiveResult, SevenZipArchiver, SevenZipConfig};
use db2worm_catalog::{CatalogStore, RetentionPolicy, plan_retention};
use db2worm_core::{
    BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, Locale, MANIFEST_SCHEMA_VERSION,
    MsSqlLsnMetadata, OperationId, SecretString, WormProtectionLevel, sha256_file,
};
use db2worm_daemon::{
    CutoverError, CutoverPhase, CutoverPreconditions, CutoverStateMachine, DaemonConfig,
    OperatingMode, run_daemon_server,
};
use db2worm_db_postgres::{PgBaseBackupInfo, PgError, PgWalSegmentInfo, resolve_pg_pitr_chain};
use db2worm_restore::{
    build_mssql_plan_from_manifests, generate_mssql_restore_script, reconstruct_all_timelines,
    stage_and_decrypt_chain,
};
use db2worm_storage::{
    LocalStorageBackend, NasVendorProfile, StorageError, UploadOptions, upload_backup_atomic,
    upload_backup_atomic_with_options,
};
use db2worm_watch::{WatchConfig, run_nas_audit};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::watch;

fn make_writable_for_cleanup(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

async fn pack_7z(
    archiver: &SevenZipArchiver,
    staging: &Path,
    raw_name: &str,
    payload: &[u8],
    password: &SecretString,
) -> ArchiveResult {
    let src = staging.join(raw_name);
    fs::write(&src, payload).unwrap();
    let archive_path = staging.join(format!("{raw_name}.7z"));
    archiver
        .compress_file(&src, &archive_path, Some(password))
        .await
        .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn build_mssql_manifest(
    db: &str,
    kind: BackupKind,
    created: chrono::DateTime<Utc>,
    archive_name: &str,
    archive_size: u64,
    archive_sha256: String,
    raw_name: &str,
    raw_size: u64,
    first_lsn: &str,
    last_lsn: &str,
    checkpoint_lsn: &str,
    db_backup_lsn: &str,
    guid: &str,
    diff_base_guid: Option<&str>,
) -> BackupManifest {
    BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        backup_id: BackupId::new(),
        engine: DatabaseEngine::MsSql,
        database_name: db.to_string(),
        backup_kind: kind,
        is_copy_only: false,
        created_at_utc: created,
        created_at_epoch: created.timestamp(),
        archive_file_name: archive_name.to_string(),
        archive_size_bytes: archive_size,
        archive_sha256,
        original_file_name: raw_name.to_string(),
        original_size_bytes: raw_size,
        encrypted: true,
        header_encrypted: true,
        compression_level: 3,
        server_free_bytes: 250 * GIB,
        worm_level_at_upload: WormProtectionLevel::Verified,
        mssql_lsn: Some(MsSqlLsnMetadata {
            first_lsn: first_lsn.to_string(),
            last_lsn: last_lsn.to_string(),
            checkpoint_lsn: checkpoint_lsn.to_string(),
            database_backup_lsn: db_backup_lsn.to_string(),
            backup_set_guid: guid.to_string(),
            differential_base_guid: diff_base_guid.map(str::to_string),
            recovery_fork_id: "fork-e2e-1".to_string(),
            is_damaged: false,
            backup_start_utc: Some(created),
            backup_finish_utc: Some(created),
            server_utc_offset_minutes: Some(0),
            logical_files: Vec::new(),
            has_backup_checksums: Some(true),
        }),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        source_id: None,
        pg_globals_status: None,
    }
}

/// End-to-end disaster-recovery drill:
/// 7-Zip AES-256 (-mhe=on) -> Atomic WORM upload (FULL + DIFF + 2 LOGs) ->
/// independent `db2worm-watch` audit -> total SQLite loss -> NAS catalog reconstruction ->
/// portable `db2worm-restore` SHA-256 verification + decryption + T-SQL STOPAT generation.
#[tokio::test]
async fn e2e_full_lifecycle_total_server_loss_and_portable_restore() {
    let Ok(sz_cfg) = SevenZipConfig::discover() else {
        if std::env::var_os("CI").is_some() {
            panic!("7-Zip binary must be installed in CI");
        }
        eprintln!("Skipping 7-Zip E2E lifecycle test: 7z binary not available");
        return;
    };
    let archiver = SevenZipArchiver::new(sz_cfg).unwrap();

    let nas_dir = tempdir().unwrap();
    let staging = tempdir().unwrap();
    let watch_state = tempdir().unwrap();
    let server_dir = tempdir().unwrap();
    let restore_out = tempdir().unwrap();

    let backend = LocalStorageBackend::new_simulated_worm(nas_dir.path()).unwrap();
    let password = SecretString::new("E2E-Chaos-Drill-Passphrase-2026!".to_string());
    let now = Utc::now();

    let full_bytes = b"MSSQL-FULL-BACKUP-PAYLOAD-0001".repeat(512);
    let diff_bytes = b"MSSQL-DIFF-BACKUP-PAYLOAD-0002".repeat(256);
    let log1_bytes = b"MSSQL-LOG1-BACKUP-PAYLOAD-0003".repeat(128);
    let log2_bytes = b"MSSQL-LOG2-BACKUP-PAYLOAD-0004".repeat(128);

    let r_full = pack_7z(
        &archiver,
        staging.path(),
        "shop_full.bak",
        &full_bytes,
        &password,
    )
    .await;
    let r_diff = pack_7z(
        &archiver,
        staging.path(),
        "shop_diff.bak",
        &diff_bytes,
        &password,
    )
    .await;
    let r_log1 = pack_7z(
        &archiver,
        staging.path(),
        "shop_log1.trn",
        &log1_bytes,
        &password,
    )
    .await;
    let r_log2 = pack_7z(
        &archiver,
        staging.path(),
        "shop_log2.trn",
        &log2_bytes,
        &password,
    )
    .await;

    let t_full = now - Duration::hours(4);
    let t_diff = now - Duration::hours(1);
    let t_log1 = now - Duration::minutes(20);
    let t_log2 = now - Duration::minutes(5);

    let m_full = build_mssql_manifest(
        "ShopDB",
        BackupKind::Full,
        t_full,
        "shop_full.bak.7z",
        r_full.archive_size_bytes,
        r_full.archive_sha256,
        "shop_full.bak",
        full_bytes.len() as u64,
        "1000",
        "1100",
        "1000",
        "1000",
        "guid-full-1",
        None,
    );
    let m_diff = build_mssql_manifest(
        "ShopDB",
        BackupKind::Diff,
        t_diff,
        "shop_diff.bak.7z",
        r_diff.archive_size_bytes,
        r_diff.archive_sha256,
        "shop_diff.bak",
        diff_bytes.len() as u64,
        "1300",
        "1400",
        "1300",
        "1000",
        "guid-diff-1",
        Some("guid-full-1"),
    );
    let m_log1 = build_mssql_manifest(
        "ShopDB",
        BackupKind::Log,
        t_log1,
        "shop_log1.trn.7z",
        r_log1.archive_size_bytes,
        r_log1.archive_sha256,
        "shop_log1.trn",
        log1_bytes.len() as u64,
        "1350",
        "1500",
        "1000",
        "1000",
        "guid-log-1",
        None,
    );
    let m_log2 = build_mssql_manifest(
        "ShopDB",
        BackupKind::Log,
        t_log2,
        "shop_log2.trn.7z",
        r_log2.archive_size_bytes,
        r_log2.archive_sha256,
        "shop_log2.trn",
        log2_bytes.len() as u64,
        "1500",
        "1700",
        "1000",
        "1000",
        "guid-log-2",
        None,
    );

    let o_full = upload_backup_atomic(&backend, "DB2WORM", &r_full.archive_path, &m_full)
        .await
        .unwrap();
    let o_diff = upload_backup_atomic(&backend, "DB2WORM", &r_diff.archive_path, &m_diff)
        .await
        .unwrap();
    let o_log1 = upload_backup_atomic(&backend, "DB2WORM", &r_log1.archive_path, &m_log1)
        .await
        .unwrap();
    let o_log2 = upload_backup_atomic(&backend, "DB2WORM", &r_log2.archive_path, &m_log2)
        .await
        .unwrap();

    // Simulate OS-level WORM read-only bits as Synology WriteOnce exposes over NFS/local mount
    let uploaded_archives: Vec<_> = [&o_full, &o_diff, &o_log1, &o_log2]
        .iter()
        .map(|o| {
            nas_dir.path().join(
                o.archive_rel_path
                    .replace('/', std::path::MAIN_SEPARATOR_STR),
            )
        })
        .collect();
    for p in &uploaded_archives {
        let mut perms = fs::metadata(p).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(p, perms).unwrap();
    }

    // 1. Independent NAS watcher verifies all 4 SHA-256 digests, WORM flags, and LSN chain
    let watch_cfg = WatchConfig {
        backup_root: nas_dir.path().join("DB2WORM"),
        state_dir: watch_state.path().to_path_buf(),
        required_databases: vec!["ShopDB".to_string()],
        check_logs: true,
        quota_bytes: 10 * GIB,
        ..Default::default()
    };
    let report = run_nas_audit(&watch_cfg, now).unwrap();
    assert!(
        report.healthy,
        "unexpected watcher problems: {:?}",
        report.problems
    );
    assert_eq!(report.manifests_total, 4);
    assert_eq!(report.manifests_verified_now, 4);
    assert_eq!(report.worm_readonly_archives, 4);

    // 2. Simulate total backup-server loss: create SQLite catalog, then DELETE it completely!
    let catalog_path = server_dir.path().join("catalog.db");
    {
        let cat = CatalogStore::open(&catalog_path).unwrap();
        cat.record_backup(
            "primary-nas",
            "DB2WORM/ShopDB/FULL/shop_full.bak.7z",
            &m_full,
        )
        .unwrap();
    }
    fs::remove_file(&catalog_path).unwrap();

    // Reconstruct from NAS alone on a brand-new server
    let rebuilt = CatalogStore::open(&catalog_path).unwrap();
    let count = rebuilt
        .reconstruct_from_storage("primary-nas", &backend, "DB2WORM")
        .await
        .unwrap();
    assert_eq!(count, 4);
    let summaries = rebuilt.database_summaries().unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].database_name, "ShopDB");
    assert_eq!(summaries[0].worm_level, WormProtectionLevel::Verified);

    // 3. Portable zero-SQLite disaster recovery via `db2worm-restore`
    let timelines = reconstruct_all_timelines(&backend, "DB2WORM")
        .await
        .unwrap();
    assert_eq!(timelines.len(), 1);
    assert_eq!(timelines[0].manifests.len(), 4);

    let plan = build_mssql_plan_from_manifests(&timelines[0].manifests, Some(t_log2)).unwrap();
    assert_eq!(plan.steps.len(), 4); // FULL -> DIFF -> LOG1 -> LOG2

    let decrypted = stage_and_decrypt_chain(
        &backend,
        "DB2WORM",
        &timelines[0].manifests,
        &plan,
        &archiver,
        Some(&password),
        restore_out.path(),
    )
    .await
    .unwrap();
    assert_eq!(decrypted.len(), 4);
    assert_eq!(fs::read(&decrypted[0].1).unwrap(), full_bytes);
    assert_eq!(fs::read(&decrypted[1].1).unwrap(), diff_bytes);
    assert_eq!(fs::read(&decrypted[2].1).unwrap(), log1_bytes);
    assert_eq!(fs::read(&decrypted[3].1).unwrap(), log2_bytes);

    let script =
        generate_mssql_restore_script("ShopDB_RestoreTest", false, &decrypted, Some(t_log2))
            .unwrap();
    assert!(script.contains("RESTORE DATABASE [ShopDB_RestoreTest]"));
    assert!(script.contains("STOPAT ="));
    assert!(script.contains("DBCC CHECKDB (N'ShopDB_RestoreTest')"));

    // Clear OS read-only bits so tempdir cleanup succeeds cleanly on all platforms
    for p in &uploaded_archives {
        make_writable_for_cleanup(p);
    }
}

/// Chaos test: single-byte bit-rot on NAS -> watcher catches SHA-256 mismatch ->
/// dedup suppresses repeat spam -> reminder fires after 24h -> missing LOG breaks LSN chain ->
/// fixing everything triggers automatic ALL CLEAR recovery!
#[test]
fn chaos_single_byte_bitrot_missing_log_dedup_and_all_clear_recovery() {
    let nas_dir = tempdir().unwrap();
    let state_dir = tempdir().unwrap();
    let root = nas_dir.path().join("DB2WORM");
    let full_dir = root.join("ERP").join("FULL");
    let log_dir = root.join("ERP").join("LOG");
    fs::create_dir_all(&full_dir).unwrap();
    fs::create_dir_all(&log_dir).unwrap();

    let t0 = Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap();

    let full_archive = full_dir.join("erp_full.7z");
    fs::write(&full_archive, b"FULL-BYTES-ORIGINAL").unwrap();
    let (full_sha, _) = sha256_file(&full_archive).unwrap();

    let log1_archive = log_dir.join("erp_log1.7z");
    fs::write(&log1_archive, b"LOG1-BYTES-ORIGINAL").unwrap();
    let (log1_sha, _) = sha256_file(&log1_archive).unwrap();

    let log2_archive = log_dir.join("erp_log2.7z");
    fs::write(&log2_archive, b"LOG2-BYTES-ORIGINAL").unwrap();
    let (log2_sha, _) = sha256_file(&log2_archive).unwrap();

    let m_full = build_mssql_manifest(
        "ERP",
        BackupKind::Full,
        t0 - Duration::hours(2),
        "erp_full.7z",
        19,
        full_sha,
        "erp.bak",
        19,
        "100",
        "120",
        "100",
        "100",
        "g-full",
        None,
    );
    let m_log1 = build_mssql_manifest(
        "ERP",
        BackupKind::Log,
        t0 - Duration::minutes(15),
        "erp_log1.7z",
        19,
        log1_sha,
        "erp_1.trn",
        19,
        "120",
        "140",
        "100",
        "100",
        "g-log1",
        None,
    );
    let m_log2 = build_mssql_manifest(
        "ERP",
        BackupKind::Log,
        t0 - Duration::minutes(5),
        "erp_log2.7z",
        19,
        log2_sha,
        "erp_2.trn",
        19,
        "140",
        "160",
        "100",
        "100",
        "g-log2",
        None,
    );

    let full_m_path = full_dir.join("erp_full.7z.manifest.json");
    let log1_m_path = log_dir.join("erp_log1.7z.manifest.json");
    let log2_m_path = log_dir.join("erp_log2.7z.manifest.json");
    fs::write(&full_m_path, serde_json::to_vec_pretty(&m_full).unwrap()).unwrap();
    fs::write(&log1_m_path, serde_json::to_vec_pretty(&m_log1).unwrap()).unwrap();
    fs::write(&log2_m_path, serde_json::to_vec_pretty(&m_log2).unwrap()).unwrap();

    let cfg = WatchConfig {
        backup_root: root,
        state_dir: state_dir.path().to_path_buf(),
        required_databases: vec!["ERP".to_string()],
        check_logs: true,
        max_full_age_hours: 72,
        max_log_age_minutes: 4000,
        reminder_hours: 24,
        ..Default::default()
    };

    // Baseline healthy
    let r0 = run_nas_audit(&cfg, t0).unwrap();
    assert!(r0.healthy);
    assert_eq!(r0.alert_decision, "healthy_noop");

    // Inject bit-rot into FULL archive
    fs::write(&full_archive, b"FULL-BYTES-CORRUPTED!").unwrap();
    let r1 = run_nas_audit(&cfg, t0 + Duration::minutes(1)).unwrap();
    assert!(!r1.healthy);
    assert!(
        r1.problems
            .iter()
            .any(|p| p.contains("SHA-256 checksum MISMATCH")),
        "expected SHA-256 mismatch, got: {:?}",
        r1.problems
    );
    assert_eq!(r1.alert_decision, "send_new_alert");

    // 10 minutes later: same problem -> suppressed (anti-spam!)
    let r2 = run_nas_audit(&cfg, t0 + Duration::minutes(11)).unwrap();
    assert!(!r2.healthy);
    assert_eq!(r2.alert_decision, "suppress_duplicate");

    // 25 hours later: reminder MUST fire!
    let r3 = run_nas_audit(&cfg, t0 + Duration::hours(25)).unwrap();
    assert!(!r3.healthy);
    assert_eq!(r3.alert_decision, "send_reminder");

    // Restore FULL archive, but remove middle LOG1 manifest to create an LSN gap!
    fs::write(&full_archive, b"FULL-BYTES-ORIGINAL").unwrap();
    let saved_log1_manifest = fs::read(&log1_m_path).unwrap();
    fs::remove_file(&log1_m_path).unwrap();

    let r4 = run_nas_audit(&cfg, t0 + Duration::hours(26)).unwrap();
    assert!(!r4.healthy);
    assert!(
        r4.problems.iter().any(|p| p.contains("LSN gap detected")),
        "expected LSN gap problem, got: {:?}",
        r4.problems
    );

    // Restore LOG1 manifest -> healthy again -> automatic ALL CLEAR recovery!
    fs::write(&log1_m_path, saved_log1_manifest).unwrap();
    let r5 = run_nas_audit(&cfg, t0 + Duration::hours(26) + Duration::minutes(5)).unwrap();
    assert!(
        r5.healthy,
        "expected clean recovery, got: {:?}",
        r5.problems
    );
    assert_eq!(r5.alert_decision, "send_recovery");
}

/// Chaos test: 3 WORM-locked `.part` files trip Circuit Breaker; retention engine protects
/// active chain ancestors and WORM-locked backups and aborts without a fresh FULL.
#[tokio::test]
async fn chaos_worm_circuit_breaker_and_retention_chain_protection() {
    let nas_dir = tempdir().unwrap();
    let staging = tempdir().unwrap();
    let backend = LocalStorageBackend::new_simulated_worm(nas_dir.path()).unwrap();

    // Seed 3 WORM-locked `.part` zombies -> Circuit Breaker MUST refuse 4th upload!
    // Use `backend.lock_path(...)` so WORM deletion refusal works identically on Windows and Linux.
    let target_dir = nas_dir.path().join("DB2WORM/App/FULL");
    fs::create_dir_all(&target_dir).unwrap();
    for i in 1..=3 {
        let zombie = target_dir.join(format!("zombie_{i}.7z.part"));
        fs::write(&zombie, b"locked-partial").unwrap();
        backend
            .lock_path(&format!("DB2WORM/App/FULL/zombie_{i}.7z.part"))
            .unwrap();
    }

    let payload = staging.path().join("fresh.7z");
    fs::write(&payload, b"fresh-archive").unwrap();
    let (sha, _) = sha256_file(&payload).unwrap();
    let now = Utc::now();
    let manifest = build_mssql_manifest(
        "App",
        BackupKind::Full,
        now,
        "fresh.7z",
        13,
        sha,
        "app.bak",
        13,
        "10",
        "20",
        "10",
        "10",
        "g-fresh",
        None,
    );

    let aged_opts = UploadOptions {
        part_stale_age: std::time::Duration::ZERO,
        max_stuck_part_bytes: 0,
        ..UploadOptions::default()
    };
    let err =
        upload_backup_atomic_with_options(&backend, "DB2WORM", &payload, &manifest, &aged_opts)
            .await
            .unwrap_err();
    assert!(matches!(
        err,
        StorageError::CircuitBreakerTripped { stuck_count: 3, .. }
    ));

    // LOG tier must NEVER be permanently bricked by old WORM-locked `.part` leftovers (#59)!
    let log_dir = nas_dir.path().join("DB2WORM").join("App").join("LOG");
    fs::create_dir_all(&log_dir).unwrap();
    for i in 1..=3 {
        let z = format!("DB2WORM/App/LOG/zombie_log_{i}.7z.part");
        fs::write(log_dir.join(format!("zombie_log_{i}.7z.part")), b"partial").unwrap();
        backend.lock_path(&z).unwrap();
    }
    let log_manifest = build_mssql_manifest(
        "App",
        BackupKind::Log,
        now,
        "fresh_log.7z",
        13,
        sha256_file(&payload).unwrap().0,
        "app.trn",
        13,
        "20",
        "30",
        "10",
        "10",
        "g-log",
        None,
    );
    let log_out =
        upload_backup_atomic_with_options(&backend, "DB2WORM", &payload, &log_manifest, &aged_opts)
            .await
            .unwrap();
    assert_eq!(log_out.stuck_part_files, 3);
    assert!(log_out.stuck_part_warning.is_some());

    // Clean up read-only zombie files for tempdir drop
    for i in 1..=3 {
        make_writable_for_cleanup(&target_dir.join(format!("zombie_{i}.7z.part")));
    }

    // Retention engine test: old FULL with recent dependent DIFF
    let old_full = build_mssql_manifest(
        "App",
        BackupKind::Full,
        now - Duration::days(60),
        "old_full.7z",
        100,
        "a".repeat(64),
        "old.bak",
        100,
        "1",
        "2",
        "1",
        "1",
        "g-old",
        None,
    );
    let young_diff = build_mssql_manifest(
        "App",
        BackupKind::Diff,
        now - Duration::days(2),
        "young_diff.7z",
        50,
        "b".repeat(64),
        "diff.bak",
        50,
        "3",
        "4",
        "3",
        "1",
        "g-diff",
        Some("g-old"),
    );
    let fresh_full = build_mssql_manifest(
        "App",
        BackupKind::Full,
        now - Duration::days(1),
        "fresh_full.7z",
        100,
        "c".repeat(64),
        "fresh.bak",
        100,
        "5",
        "6",
        "5",
        "5",
        "g-new",
        None,
    );
    let policy = RetentionPolicy {
        retention_days: 30,
        worm_lock_days: 14,
        require_fresh_full_hours: 48,
    };

    // Without fresh FULL -> retention aborts safely (deletes NOTHING!)
    let aborted = plan_retention(&[old_full.clone(), young_diff.clone()], &policy, now);
    assert!(aborted.aborted_no_fresh_full);
    assert!(aborted.deletable.is_empty());

    // With fresh FULL -> old_full is STILL kept because young_diff depends on it!
    let plan = plan_retention(&[old_full, young_diff, fresh_full], &policy, now);
    assert!(!plan.aborted_no_fresh_full);
    assert!(plan.deletable.is_empty());
    assert!(plan.protected_by_chain >= 1);
}

/// Chaos test: Cutover guardrails, PostgreSQL WAL wraparound/gaps, and honest NAS WORM clamping.
#[test]
fn chaos_cutover_guardrails_postgres_wraparound_and_nas_honesty() {
    // 1. Cutover safety state machine
    let mut sm = CutoverStateMachine::default();
    assert_eq!(sm.operating_mode(), OperatingMode::Test);
    assert_eq!(
        sm.begin(CutoverPreconditions {
            nas_restore_verified: true,
            foreign_tool_disabled_confirmed: false,
            minutes_since_last_foreign_backup: Some(30),
        }),
        Err(CutoverError::ForeignToolNotDisabled)
    );
    sm.begin(CutoverPreconditions {
        nas_restore_verified: true,
        foreign_tool_disabled_confirmed: true,
        minutes_since_last_foreign_backup: Some(30),
    })
    .unwrap();
    sm.on_regular_full_result(true).unwrap();
    assert_eq!(
        sm.on_first_log_result(false),
        Err(CutoverError::FirstLogFailed)
    );
    assert_eq!(sm.phase(), CutoverPhase::TestParallel);
    assert_eq!(sm.operating_mode(), OperatingMode::Test);

    // 2. PostgreSQL WAL 0xFF -> 0x00 wraparound & missing segment detection
    let t = |m: u32| Utc.with_ymd_and_hms(2026, 12, 16, 3, m, 0).unwrap();
    let base = PgBaseBackupInfo {
        backup_id: "b-e2e".to_string(),
        path: "pg_base.7z".to_string(),
        timeline_id: 1,
        start_wal: "0000000100000000000000FE".to_string(),
        stop_wal: "0000000100000000000000FF".to_string(),
        finished_at_utc: t(0),
        verified: true,
    };
    let wals = vec![
        PgWalSegmentInfo {
            file_name: "0000000100000000000000FE".to_string(),
            path: "wFE.7z".to_string(),
            archived_at_utc: t(1),
            last_commit_utc: Some(t(1)),
        },
        PgWalSegmentInfo {
            file_name: "0000000100000000000000FF".to_string(),
            path: "wFF.7z".to_string(),
            archived_at_utc: t(2),
            last_commit_utc: Some(t(2)),
        },
        PgWalSegmentInfo {
            file_name: "000000010000000100000000".to_string(),
            path: "w100.7z".to_string(),
            archived_at_utc: t(5),
            last_commit_utc: Some(t(5)),
        },
    ];
    let ok_plan = resolve_pg_pitr_chain(std::slice::from_ref(&base), &wals, Some(t(4))).unwrap();
    assert_eq!(ok_plan.wal_segments.len(), 3);
    assert!(matches!(
        resolve_pg_pitr_chain(std::slice::from_ref(&base), &wals, Some(t(10))),
        Err(PgError::TargetTimeNotCovered { .. })
    ));

    // Drop middle WAL 0xFF -> gap MUST be detected!
    let gap_wals = vec![wals[0].clone(), wals[2].clone()];
    let gap_err = resolve_pg_pitr_chain(std::slice::from_ref(&base), &gap_wals, None).unwrap_err();
    assert!(matches!(
        gap_err,
        PgError::WalGapDetected { timeline: 1, .. }
    ));

    // 3. Honest NAS WORM capability clamping (UNAS MUST NOT claim Verified WORM!)
    let unas = NasVendorProfile::UbiquitiUniFiUnas.assess(Locale::En);
    assert_eq!(
        unas.profile.clamp_level(WormProtectionLevel::Verified),
        WormProtectionLevel::SnapshotProtected
    );
    let enas = NasVendorProfile::UbiquitiUniFiEnas.assess(Locale::De);
    assert_eq!(
        enas.profile.clamp_level(WormProtectionLevel::Verified),
        WormProtectionLevel::Configured
    );
    let s3 = NasVendorProfile::S3ObjectLock.assess(Locale::En);
    assert_eq!(
        s3.profile.clamp_level(WormProtectionLevel::Verified),
        WormProtectionLevel::Verified
    );
    let syn = NasVendorProfile::SynologyWriteOnce.assess(Locale::En);
    assert_eq!(
        syn.profile.clamp_level(WormProtectionLevel::Verified),
        WormProtectionLevel::Verified
    );
}

/// Live daemon lifecycle test: starts `run_daemon_server`, queries `/health`,
/// triggers graceful shutdown via watch channel, and verifies `daemon.start` was audited.
#[tokio::test]
async fn daemon_live_server_graceful_shutdown_and_health_check() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("db2worm.toml");

    // Reserve an ephemeral free localhost port
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let cfg = DaemonConfig {
        bind_addr: addr.to_string(),
        data_dir: dir.path().join("data"),
        ..Default::default()
    };
    cfg.save(&cfg_path).unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let cfg_for_server = cfg_path.clone();
    let handle = tokio::spawn(async move {
        run_daemon_server(cfg_for_server, OperationId::new(), shutdown_rx)
            .await
            .map_err(|e| e.to_string())
    });

    // Wait briefly for Axum listener to come up (no keep-alive so shutdown finishes immediately)
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let health_url = format!("http://{addr}/health");
    let mut health_body = String::new();
    for _ in 0..60 {
        if let Ok(resp) = client
            .get(&health_url)
            .header(reqwest::header::CONNECTION, "close")
            .send()
            .await
            && resp.status().is_success()
        {
            health_body = resp.text().await.unwrap();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        health_body.contains(r#""status":"ok""#),
        "daemon did not respond on /health"
    );
    // Drop HTTP client so idle keep-alive socket closes before graceful shutdown
    drop(client);

    // Trigger clean shutdown
    shutdown_tx.send(true).unwrap();
    let exit = handle.await.unwrap();
    assert!(exit.is_ok(), "daemon exited with error: {exit:?}");

    // Verify SQLite audit log recorded both `daemon.start` and `daemon.stop` (#62)
    let cat = CatalogStore::open(&cfg.data_dir.join("catalog.db")).unwrap();
    let events = cat.list_audit_events(Some("daemon.start"), 10).unwrap();
    assert_eq!(events.len(), 1);
    let stops = cat.list_audit_events(Some("daemon.stop"), 10).unwrap();
    assert_eq!(stops.len(), 1);

    // Missing config file MUST fail closed instead of starting an empty silent daemon (#63)
    let missing_cfg = dir.path().join("does-not-exist.toml");
    let (_, missing_rx) = watch::channel(false);
    let err = run_daemon_server(missing_cfg.clone(), OperationId::new(), missing_rx)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not found"));
    assert!(
        !missing_cfg.exists(),
        "missing config path must never be auto-created by serve"
    );

    // Non-loopback bind without DB2WORM_ADMIN_TOKEN MUST fail closed (#47)
    let non_loopback_cfg_path = dir.path().join("public.toml");
    let pub_cfg = DaemonConfig {
        bind_addr: "0.0.0.0:8742".to_string(),
        ..Default::default()
    };
    pub_cfg.save(&non_loopback_cfg_path).unwrap();
    if std::env::var_os("DB2WORM_ADMIN_TOKEN").is_none() {
        let (_, pub_rx) = watch::channel(false);
        let pub_err = run_daemon_server(non_loopback_cfg_path, OperationId::new(), pub_rx)
            .await
            .unwrap_err();
        assert!(pub_err.to_string().contains("DB2WORM_ADMIN_TOKEN"));
    }
}

/// Regression drill for #20: failing an upload AFTER a native regular `BACKUP LOG` completes
/// MUST preserve the `.trn` in staging + durable pending journal, and the next run MUST
/// replay the pending segment idempotently before taking the next LOG so no LSN gap occurs!
#[tokio::test]
async fn chaos_interrupted_log_upload_persists_and_replays_without_lsn_gap() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use db2worm_core::{DiskGuardConfig, NetworkProfile};
    use db2worm_daemon::{
        BackupProducer, PipelineError, ProducedBackup, execute_backup_pipeline,
        list_pending_uploads,
    };
    use db2worm_storage::{RemoteEntry, StorageBackend};

    let Ok(sz_cfg) = SevenZipConfig::discover() else {
        if std::env::var_os("CI").is_some() {
            panic!("7-Zip binary must be installed in CI");
        }
        return;
    };
    let archiver = SevenZipArchiver::new(sz_cfg).unwrap();

    struct FlakyBackend {
        inner: LocalStorageBackend,
        fail_writes: AtomicBool,
    }

    #[async_trait::async_trait]
    impl StorageBackend for FlakyBackend {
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
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err(StorageError::Smb("simulated NAS disconnect".to_string()));
            }
            self.inner.write_file_from_local(local_path, rel_dest).await
        }
        async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err(StorageError::Smb("simulated NAS disconnect".to_string()));
            }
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

    struct SequentialLsnProducer {
        seq: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl BackupProducer for SequentialLsnProducer {
        async fn produce_backup(
            &self,
            database_name: &str,
            kind: BackupKind,
            copy_only: bool,
            staging_dir: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            let idx = self.seq.fetch_add(1, Ordering::SeqCst);
            let now = Utc::now();
            let (name, first, last, cp, db_lsn) = match (kind, idx) {
                (BackupKind::Full, _) => ("db_full.bak", "100", "120", "100", "100"),
                (BackupKind::Log, 1) => ("db_log1.trn", "120", "140", "100", "100"),
                _ => ("db_log2.trn", "140", "160", "100", "100"),
            };
            let p = staging_dir.join(name);
            let bytes = format!("PAYLOAD-{idx}-{first}-{last}").into_bytes();
            fs::write(&p, &bytes)?;
            Ok(ProducedBackup {
                engine: DatabaseEngine::MsSql,
                database_name: database_name.to_string(),
                backup_kind: kind,
                is_copy_only: copy_only,
                local_file_path: p,
                original_file_name: name.to_string(),
                original_size_bytes: bytes.len() as u64,
                sidecar_files: Vec::new(),
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: first.to_string(),
                    last_lsn: last.to_string(),
                    checkpoint_lsn: cp.to_string(),
                    database_backup_lsn: db_lsn.to_string(),
                    backup_set_guid: format!("guid-{idx}"),
                    differential_base_guid: None,
                    recovery_fork_id: "fork-1".to_string(),
                    is_damaged: false,
                    backup_start_utc: Some(now),
                    backup_finish_utc: Some(now),
                    server_utc_offset_minutes: Some(0),
                    logical_files: Vec::new(),
                    has_backup_checksums: Some(true),
                }),
                source_id: None,
                pg_globals_status: None,
            })
        }
    }

    let work = tempdir().unwrap();
    let nas_dir = work.path().join("nas");
    let data_dir = work.path().join("data");
    let backend = FlakyBackend {
        inner: LocalStorageBackend::new(&nas_dir).unwrap(),
        fail_writes: AtomicBool::new(false),
    };
    let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
    let producer = SequentialLsnProducer {
        seq: AtomicUsize::new(0),
    };
    let pw = SecretString::new("Replay-Test-Secret-2026!".to_string());
    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::OfflineLan,
        mode: OperatingMode::Production,
        recovery_key_confirmed: true,
        ..Default::default()
    };
    cfg.storage.local_path = Some(nas_dir.clone());
    cfg.storage.smb_unc = None;
    let dg = DiskGuardConfig {
        full_reserve_bytes: 1024,
        log_reserve_bytes: 1024,
        ..Default::default()
    };

    // 1. Baseline FULL succeeds
    execute_backup_pipeline(
        &cfg,
        &producer,
        &archiver,
        &backend,
        &catalog,
        "OrderDB",
        BackupKind::Full,
        false,
        1024,
        Some(&pw),
        WormProtectionLevel::Configured,
        &dg,
    )
    .await
    .unwrap();

    // 2. First regular LOG (LSN 120..140) succeeds natively, then upload FAILS!
    backend.fail_writes.store(true, Ordering::SeqCst);
    let err = execute_backup_pipeline(
        &cfg,
        &producer,
        &archiver,
        &backend,
        &catalog,
        "OrderDB",
        BackupKind::Log,
        false,
        1024,
        Some(&pw),
        WormProtectionLevel::Configured,
        &dg,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PipelineError::Storage(_)));

    // CRITICAL (#20): The `.trn` and pending record MUST still exist on disk!
    let pending = list_pending_uploads(&data_dir, Some("OrderDB"));
    assert_eq!(pending.len(), 1);
    assert!(pending[0].local_native_path.is_file());

    // 3. Connectivity returns -> next LOG run (LSN 140..160) MUST replay LOG1 first, then upload LOG2!
    backend.fail_writes.store(false, Ordering::SeqCst);
    execute_backup_pipeline(
        &cfg,
        &producer,
        &archiver,
        &backend,
        &catalog,
        "OrderDB",
        BackupKind::Log,
        false,
        1024,
        Some(&pw),
        WormProtectionLevel::Configured,
        &dg,
    )
    .await
    .unwrap();
    assert!(list_pending_uploads(&data_dir, Some("OrderDB")).is_empty());

    // 4. Reconstruct from NAS -> FULL (100..120) + LOG1 (120..140) + LOG2 (140..160) form an unbroken chain!
    let timelines = reconstruct_all_timelines(&backend, "DB2WORM")
        .await
        .unwrap();
    assert_eq!(timelines.len(), 1);
    assert_eq!(timelines[0].manifests.len(), 3);
    let plan = build_mssql_plan_from_manifests(&timelines[0].manifests, None).unwrap();
    assert_eq!(plan.steps.len(), 3);
}
