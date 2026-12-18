pub mod disk;
pub mod error;
pub mod hash;
pub mod i18n;
pub mod manifest;
pub mod observability;
pub mod types;

/// Maximum number of stuck WORM-locked `.part` files before the circuit breaker aborts uploads.
pub const MAX_STUCK_PART_FILES: usize = 3;

/// Tailscale key expiry threshold in days before emitting a proactive warning.
pub const DEFAULT_KEY_EXPIRY_WARNING_DAYS: i64 = 30;

pub use disk::{
    DiskCheckResult, DiskGuardConfig, GIB, atomic_replace_file, available_space_bytes,
    check_available_space, required_staging_bytes,
};
pub use error::CoreError;
pub use hash::{HASH_BUFFER_SIZE_BYTES, sha256_file, verify_file_sha256};
pub use i18n::{Locale, MessageKey, translate};
pub use manifest::{
    BackupManifest, INTERNAL_STORAGE_DIRS, MANIFEST_FILE_SUFFIX, MANIFEST_SCHEMA_VERSION,
    MsSqlLogicalFile, MsSqlLsnMetadata, PART_FILE_SUFFIX, PgGlobalsStatus, is_internal_storage_dir,
    sanitize_identifier, validate_single_filename,
};
pub use observability::{ActionableError, AuditEvent, AuditOutcome, OperationId};
pub use types::{
    BackupId, BackupKind, DatabaseEngine, NetworkProfile, SecretString, WormProtectionLevel,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::Utc;
    use tempfile::tempdir;

    use super::*;

    fn valid_manifest() -> BackupManifest {
        let now = Utc::now();
        let id = BackupId::default();
        let base = BackupManifest::build_base_name("eazybusiness", BackupKind::Full, now, id);
        BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: id,
            engine: DatabaseEngine::MsSql,
            database_name: "eazybusiness".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: format!("{base}.7z"),
            archive_size_bytes: 1024,
            archive_sha256: "a".repeat(64),
            original_file_name: "eazybusiness.bak".to_string(),
            original_size_bytes: 4096,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "00000000-0000-0000-0000-000000000001".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "00000000-0000-0000-0000-000000000002".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
            tool_version: "0.1.0-poc".to_string(),
            source_id: None,
            pg_globals_status: None,
        }
    }

    #[test]
    fn types_and_secret_string_behave_as_specified() {
        let secret = SecretString::new("super-secret-password");
        assert_eq!(format!("{secret:?}"), "SecretString([REDACTED])");
        assert_eq!(secret.expose(), "super-secret-password");
        assert!(!secret.is_empty());
        assert!(SecretString::new("").is_empty());

        assert_eq!(BackupKind::Full.as_str(), "FULL");
        assert_eq!(BackupKind::Diff.as_str(), "DIFF");
        assert_eq!(BackupKind::Log.as_str(), "LOG");
        assert_eq!(BackupKind::Full.native_mssql_extension(), "bak");
        assert_eq!(BackupKind::Diff.native_mssql_extension(), "bak");
        assert_eq!(BackupKind::Log.native_mssql_extension(), "trn");

        let id = BackupId::new();
        assert_eq!(id.to_string(), id.as_ulid().to_string());

        for level in [
            WormProtectionLevel::Verified,
            WormProtectionLevel::Configured,
            WormProtectionLevel::SnapshotProtected,
            WormProtectionLevel::Standard,
        ] {
            assert_eq!(level.to_string(), level.label(Locale::En));
            assert_ne!(level.label(Locale::En), level.label(Locale::De));
        }
    }

    #[test]
    fn manifest_roundtrip_and_exhaustive_validation() {
        let manifest = valid_manifest();
        let json = manifest.to_pretty_json().unwrap();
        let decoded = BackupManifest::from_json(&json).unwrap();
        assert_eq!(decoded, manifest);
        assert!(decoded.manifest_file_name().ends_with(".7z.manifest.json"));
        assert_eq!(
            BackupManifest::part_file_name("sample.7z"),
            "sample.7z.part"
        );

        // Wrong schema version
        let mut bad = manifest.clone();
        bad.schema_version = 99;
        assert!(matches!(bad.validate(), Err(CoreError::InvalidManifest(_))));

        // Empty database_name
        let mut bad = manifest.clone();
        bad.database_name = "   ".to_string();
        assert!(matches!(bad.validate(), Err(CoreError::InvalidManifest(_))));

        // Path traversal / separators / colons / control chars / reserved names on archive & original filenames
        for evil in [
            "",
            "   ",
            " lead.7z",
            "trail.7z ",
            ".",
            "..",
            "trailing.",
            "../evil.7z",
            "sub/evil.7z",
            r"sub\evil.7z",
            "C:evil.7z",
            "a.7z:ads",
            "bad\nname.7z",
            "bad\0name.7z",
            "CON",
            "nul.bak",
            "com1.7z",
            "LPT9.trn",
        ] {
            let mut bad_arch = manifest.clone();
            bad_arch.archive_file_name = evil.to_string();
            assert!(
                matches!(bad_arch.validate(), Err(CoreError::InvalidManifest(_))),
                "archive_file_name '{evil:?}' should be rejected"
            );

            let mut bad_orig = manifest.clone();
            bad_orig.original_file_name = evil.to_string();
            assert!(
                matches!(bad_orig.validate(), Err(CoreError::InvalidManifest(_))),
                "original_file_name '{evil:?}' should be rejected"
            );
        }
        assert!(validate_single_filename("orders_FULL.bak", "original_file_name").is_ok());

        // Zero size
        let mut bad = manifest.clone();
        bad.archive_size_bytes = 0;
        assert!(matches!(bad.validate(), Err(CoreError::InvalidManifest(_))));

        // Invalid SHA-256 length or non-hex char
        for bad_hash in ["a".repeat(63), "g".repeat(64)] {
            let mut bad = manifest.clone();
            bad.archive_sha256 = bad_hash;
            assert!(matches!(bad.validate(), Err(CoreError::InvalidManifest(_))));
        }

        // Damaged MS SQL header rejected
        let mut bad = manifest.clone();
        bad.mssql_lsn.as_mut().unwrap().is_damaged = true;
        assert!(matches!(bad.validate(), Err(CoreError::InvalidManifest(_))));

        // Malformed / non-numeric / overflowing LSNs & empty GUIDs rejected (#12)
        for mutate in [
            (|l: &mut MsSqlLsnMetadata| l.first_lsn = "bad".to_string())
                as fn(&mut MsSqlLsnMetadata),
            |l| l.last_lsn = "999999999999999999999999999999999999999999".to_string(),
            |l| l.checkpoint_lsn = "-1".to_string(),
            |l| l.database_backup_lsn = String::new(),
            |l| l.backup_set_guid = "   ".to_string(),
            |l| l.recovery_fork_id = String::new(),
        ] {
            let mut m = manifest.clone();
            mutate(m.mssql_lsn.as_mut().unwrap());
            assert!(matches!(m.validate(), Err(CoreError::InvalidManifest(_))));
        }

        // Legitimate equal FirstLSN == LastLSN quiet-night log stays valid (#12)
        let mut quiet = manifest.clone();
        quiet.mssql_lsn.as_mut().unwrap().last_lsn = "100".to_string();
        assert!(quiet.validate().is_ok());

        // Reserved internal storage dirs vs user underscore-prefixed DB dirs (#11)
        assert!(is_internal_storage_dir("_worm_probes"));
        assert!(is_internal_storage_dir("_PROBE"));
        assert!(!is_internal_storage_dir("_ERP"));
        assert!(!is_internal_storage_dir("_l"));

        // Identifier sanitization & deterministic base filename builder
        assert_eq!(
            sanitize_identifier("erp-db_01/with:bad*chars"),
            "erp-db_01_with_bad_chars"
        );
        assert_eq!(sanitize_identifier(""), "unnamed");
        // Windows reserved device names & internal storage dirs are prefixed cleanly (#120)
        assert_eq!(sanitize_identifier("CON"), "db_CON");
        assert_eq!(sanitize_identifier("aux"), "db_aux");
        assert_eq!(sanitize_identifier("_staging"), "db__staging");
        assert_eq!(sanitize_identifier(" probe"), "db__probe");
        assert!(validate_single_filename("CON .7z", "archive_file_name").is_err());
        assert!(validate_single_filename("bad*name.7z", "archive_file_name").is_err());
        assert!(validate_single_filename("bad<name>.7z", "archive_file_name").is_err());
        assert!(validate_single_filename("bad\"name.7z", "archive_file_name").is_err());
        assert!(validate_single_filename("bad|name.7z", "archive_file_name").is_err());
        assert!(validate_single_filename("bad?name.7z", "archive_file_name").is_err());

        let fixed_ts = chrono::DateTime::parse_from_rfc3339("2026-12-16T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let id = BackupId::new();
        assert_eq!(
            BackupManifest::build_base_name("erp-db", BackupKind::Full, fixed_ts, id),
            format!("erp-db_FULL_20261216T120000Z_{id}")
        );
    }

    #[test]
    fn sha256_streaming_empty_valid_and_missing_file() {
        assert_eq!(HASH_BUFFER_SIZE_BYTES, 262_144);
        let dir = tempdir().unwrap();

        let empty_path = dir.path().join("empty.bin");
        std::fs::write(&empty_path, b"").unwrap();
        let (empty_hash, empty_len) = sha256_file(&empty_path).unwrap();
        assert_eq!(empty_len, 0);
        assert_eq!(
            empty_hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let file_path = dir.path().join("sample.bin");
        std::fs::write(&file_path, b"db2worm-integrity-check").unwrap();
        let (digest, len) = sha256_file(&file_path).unwrap();
        assert_eq!(len, 23);
        assert_eq!(digest.len(), 64);
        assert!(verify_file_sha256(&file_path, &digest.to_uppercase()).unwrap());
        assert!(!verify_file_sha256(&file_path, &"0".repeat(64)).unwrap());

        let missing = dir.path().join("does-not-exist.bin");
        assert!(matches!(sha256_file(&missing), Err(CoreError::Io { .. })));
    }

    #[test]
    fn disk_guard_covers_all_tiers_and_nonexistent_child_paths() {
        let cfg = DiskGuardConfig::default();
        assert_eq!(
            required_staging_bytes(10 * GIB, BackupKind::Full, &cfg),
            35 * GIB
        );
        assert_eq!(
            required_staging_bytes(10 * GIB, BackupKind::Diff, &cfg),
            25 * GIB
        );
        assert_eq!(
            required_staging_bytes(10 * GIB, BackupKind::Log, &cfg),
            5 * GIB
        );
        // Saturation check (no overflow panic)
        assert!(required_staging_bytes(u64::MAX, BackupKind::Full, &cfg) > 0);

        assert_eq!(HASH_BUFFER_SIZE_BYTES, 262_144);
        let dir = tempdir().unwrap();
        let nested_uncreated = dir.path().join("not-yet-created").join("child");
        let res = check_available_space(&nested_uncreated, 1).unwrap();
        assert!(res.is_sufficient());
        assert!(available_space_bytes(&nested_uncreated).unwrap() > 0);

        let impossible = check_available_space(dir.path(), u64::MAX);
        assert!(matches!(
            impossible,
            Err(CoreError::InsufficientDiskSpace { .. })
        ));

        // Relative non-existent path resolves cleanly via cwd (#50)
        assert!(
            available_space_bytes(std::path::Path::new("nonexistent_rel_staging/child")).unwrap()
                > 0
        );

        // Windows verbatim UNC & drive prefixes normalized properly (#50)
        assert_eq!(
            disk::normalize_mount_string(r"\\?\UNC\nas.local\sqlbackup\sub"),
            r"\\nas.local\sqlbackup\sub"
        );
        assert_eq!(
            disk::normalize_mount_string(r"\\?\C:\SQLBackup"),
            r"C:\SQLBackup"
        );

        // Component-boundary mount prefix matching: `/var2/staging` must NOT match `/var` (#50)
        assert!(disk::path_is_on_mount(
            std::path::Path::new("/var/staging"),
            std::path::Path::new("/var")
        ));
        assert!(!disk::path_is_on_mount(
            std::path::Path::new("/var2/staging"),
            std::path::Path::new("/var")
        ));
        assert!(!disk::path_is_on_mount(
            std::path::Path::new("/var/staging"),
            std::path::Path::new("")
        ));

        // Atomic file replacement preserves live target & overwrites cleanly (#99)
        let target = dir.path().join("live.toml");
        std::fs::write(&target, b"v1").unwrap();
        let tmp = dir.path().join(".live.toml.tmp");
        std::fs::write(&tmp, b"v2").unwrap();
        atomic_replace_file(&tmp, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"v2");
        assert!(!tmp.exists());

        // Atomic file replacement error path cleans up temp file on failure
        let blocking_dir = dir.path().join("cannot_overwrite_dir");
        std::fs::create_dir_all(&blocking_dir).unwrap();
        let bad_tmp = dir.path().join(".bad.tmp");
        std::fs::write(&bad_tmp, b"fail").unwrap();
        assert!(atomic_replace_file(&bad_tmp, &blocking_dir).is_err());
        assert!(!bad_tmp.exists());

        // available_space_bytes & relative non-existent child path & sha256_file on directory
        assert!(available_space_bytes(dir.path()).unwrap() > 0);
        assert!(
            check_available_space(std::path::Path::new("nonexistent_rel_staging_probe_xyz"), 0)
                .is_ok()
        );
        assert!(sha256_file(dir.path()).is_err());
    }

    #[test]
    fn observability_operation_id_actionable_error_and_audit_event() {
        let op = OperationId::default();
        assert_eq!(op.to_string(), op.as_ulid().to_string());

        let err = ActionableError::new(
            op,
            "E_WORM_LOCK",
            "Upload halted by circuit breaker.",
            "Inspect NAS Auto-Lock timer and remove unlocked .part files.",
        );
        let rendered = err.to_string();
        assert!(rendered.contains("[E_WORM_LOCK]"));
        assert!(rendered.contains("Upload halted by circuit breaker."));
        assert!(rendered.contains("Next step:"));
        assert!(rendered.contains(&format!("operation_id={op}")));

        let ok_ev = AuditEvent::success(op, "backup.full", "Completed");
        assert_eq!(ok_ev.outcome, AuditOutcome::Success);
        assert!(ok_ev.error_code.is_none());

        let fail_ev = AuditEvent::failure(op, "backup.full", "E_DISK", "Insufficient disk");
        assert_eq!(fail_ev.outcome, AuditOutcome::Failure);
        assert_eq!(fail_ev.error_code.as_deref(), Some("E_DISK"));
    }

    #[test]
    fn i18n_locale_parsing_and_all_message_keys_have_en_and_de() {
        assert_eq!(Locale::default(), Locale::En);
        assert_eq!(Locale::parse_or_default("en"), Locale::En);
        assert_eq!(Locale::parse_or_default("en-US"), Locale::En);
        assert_eq!(Locale::parse_or_default("de"), Locale::De);
        assert_eq!(Locale::parse_or_default("de-DE"), Locale::De);
        assert_eq!(Locale::parse_or_default("de_AT"), Locale::De);
        assert_eq!(Locale::parse_or_default("fr-FR"), Locale::En);
        assert_eq!(Locale::parse_or_default(""), Locale::En);
        assert_eq!(Locale::En.code(), "en");
        assert_eq!(Locale::De.code(), "de");

        let all_keys = [
            MessageKey::WormLevelVerified,
            MessageKey::WormLevelConfigured,
            MessageKey::WormLevelSnapshotProtected,
            MessageKey::WormLevelStandard,
            MessageKey::SelfTestPassed,
            MessageKey::NextStepCheckLogs,
            MessageKey::NextStepCheckTailscale,
            MessageKey::NextStepCheckWormConfig,
            MessageKey::NextStepCheckMssqlAuth,
        ];
        for key in all_keys {
            let en = translate(Locale::En, key);
            let de = translate(Locale::De, key);
            assert!(!en.is_empty());
            assert!(!de.is_empty());
            assert_ne!(en, de);
        }
    }
}
