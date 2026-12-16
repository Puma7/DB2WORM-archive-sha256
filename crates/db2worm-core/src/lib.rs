pub mod disk;
pub mod error;
pub mod hash;
pub mod manifest;
pub mod types;

/// Maximum number of stuck WORM-locked `.part` files before the circuit breaker aborts uploads.
pub const MAX_STUCK_PART_FILES: usize = 3;

/// Tailscale key expiry threshold in days before emitting a proactive warning.
pub const DEFAULT_KEY_EXPIRY_WARNING_DAYS: i64 = 30;

pub use disk::{
    DiskCheckResult, DiskGuardConfig, GIB, available_space_bytes, check_available_space,
    required_staging_bytes,
};
pub use error::CoreError;
pub use hash::{HASH_BUFFER_SIZE_BYTES, sha256_file, verify_file_sha256};
pub use manifest::{
    BackupManifest, MANIFEST_FILE_SUFFIX, MANIFEST_SCHEMA_VERSION, MsSqlLsnMetadata,
    PART_FILE_SUFFIX, sanitize_identifier,
};
pub use types::{
    BackupId, BackupKind, DatabaseEngine, NetworkProfile, SecretString, WormProtectionLevel,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::Utc;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn secret_string_redacts_debug_output() {
        let secret = SecretString::new("super-secret-password");
        assert_eq!(format!("{secret:?}"), "SecretString([REDACTED])");
        assert_eq!(secret.expose(), "super-secret-password");
    }

    #[test]
    fn manifest_roundtrip_and_validation() {
        let now = Utc::now();
        let id = BackupId::new();
        let base = BackupManifest::build_base_name("eazybusiness", BackupKind::Full, now, id);
        let manifest = BackupManifest {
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
            mssql_lsn: None,
            tool_version: "0.1.0-poc".to_string(),
        };

        let json = manifest.to_pretty_json().unwrap();
        let decoded = BackupManifest::from_json(&json).unwrap();
        assert_eq!(decoded, manifest);
        assert!(decoded.manifest_file_name().ends_with(".7z.manifest.json"));
    }

    #[test]
    fn manifest_rejects_path_traversal_and_damaged_backups() {
        let now = Utc::now();
        let mut manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "eazybusiness".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "../evil.7z".to_string(),
            archive_size_bytes: 100,
            archive_sha256: "b".repeat(64),
            original_file_name: "a.bak".to_string(),
            original_size_bytes: 100,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: None,
            tool_version: "0.1.0-poc".to_string(),
        };
        assert!(manifest.validate().is_err());

        manifest.archive_file_name = "safe.7z".to_string();
        manifest.mssql_lsn = Some(MsSqlLsnMetadata {
            first_lsn: "100".to_string(),
            last_lsn: "200".to_string(),
            checkpoint_lsn: "150".to_string(),
            database_backup_lsn: "100".to_string(),
            backup_set_guid: "00000000-0000-0000-0000-000000000000".to_string(),
            differential_base_guid: None,
            recovery_fork_id: "00000000-0000-0000-0000-000000000000".to_string(),
            is_damaged: true,
        });
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn sha256_streaming_and_verify() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("sample.bin");
        std::fs::write(&file_path, b"db2worm-integrity-check").unwrap();

        let (digest, len) = sha256_file(&file_path).unwrap();
        assert_eq!(len, 23);
        assert_eq!(digest.len(), 64);
        assert!(verify_file_sha256(&file_path, &digest.to_uppercase()).unwrap());
        assert!(!verify_file_sha256(&file_path, &"0".repeat(64)).unwrap());
    }

    #[test]
    fn disk_guard_calculates_per_tier_and_checks_tempdir() {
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

        let dir = tempdir().unwrap();
        let res = check_available_space(dir.path(), 1).unwrap();
        assert!(res.is_sufficient());
        assert!(res.available_bytes >= 1);

        let impossible = check_available_space(dir.path(), u64::MAX);
        assert!(matches!(
            impossible,
            Err(CoreError::InsufficientDiskSpace { .. })
        ));
    }
}
