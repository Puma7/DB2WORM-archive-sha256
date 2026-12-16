pub mod backend;
pub mod error;
pub mod local;
pub mod protocol;
pub mod smb3;

pub use backend::{RemoteEntry, StorageBackend, join_rel, normalize_rel_path};
pub use error::StorageError;
pub use local::LocalStorageBackend;
pub use protocol::{
    UploadOutcome, WormProbeResult, reconstruct_manifests_in_dir, run_worm_probe,
    upload_backup_atomic,
};
pub use smb3::{Smb3Config, Smb3StorageBackend};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use chrono::Utc;
    use db2worm_core::{
        BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MANIFEST_SCHEMA_VERSION,
        WormProtectionLevel, sha256_file,
    };
    use tempfile::tempdir;

    use super::*;

    fn sample_manifest(file_path: &std::path::Path, archive_name: &str) -> BackupManifest {
        let (sha, len) = sha256_file(file_path).unwrap();
        let now = Utc::now();
        BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "eazybusiness".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: archive_name.to_string(),
            archive_size_bytes: len,
            archive_sha256: sha,
            original_file_name: "eazybusiness.bak".to_string(),
            original_size_bytes: len * 2,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 500 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "0.1.0-poc".to_string(),
        }
    }

    #[tokio::test]
    async fn atomic_upload_and_manifest_reconstruction_on_simulated_worm() {
        let nas_dir = tempdir().unwrap();
        let staging_dir = tempdir().unwrap();
        let local_archive = staging_dir.path().join("backup.7z");
        std::fs::write(&local_archive, b"encrypted-7z-bytes-here").unwrap();

        let backend = LocalStorageBackend::new_simulated_worm(nas_dir.path()).unwrap();
        let manifest = sample_manifest(&local_archive, "eazybusiness_FULL_01.7z");

        let outcome = upload_backup_atomic(&backend, "DB2Worm", &local_archive, &manifest)
            .await
            .unwrap();
        assert_eq!(outcome.stuck_part_files, 0);
        assert_eq!(
            backend.file_size(&outcome.archive_rel_path).await.unwrap(),
            Some(manifest.archive_size_bytes)
        );

        // Uploaded files must now be WORM-locked on our simulated WORM backend.
        assert!(matches!(
            backend.delete_file(&outcome.archive_rel_path).await,
            Err(StorageError::AccessDenied { .. })
        ));

        // Reconstruct catalog directly from NAS manifests without SQLite.
        let rebuilt = reconstruct_manifests_in_dir(&backend, "DB2Worm/eazybusiness/FULL")
            .await
            .unwrap();
        assert_eq!(rebuilt.len(), 1);
        assert_eq!(rebuilt[0], manifest);
    }

    #[tokio::test]
    async fn circuit_breaker_trips_on_three_locked_part_files() {
        let nas_dir = tempdir().unwrap();
        let staging_dir = tempdir().unwrap();
        let local_archive = staging_dir.path().join("backup.7z");
        std::fs::write(&local_archive, b"payload").unwrap();

        let backend = LocalStorageBackend::new(nas_dir.path()).unwrap();
        backend
            .ensure_dir("DB2Worm/eazybusiness/FULL")
            .await
            .unwrap();
        for i in 1..=3 {
            let stuck = format!("DB2Worm/eazybusiness/FULL/aborted_{i}.7z.part");
            backend.write_bytes(&stuck, b"half").await.unwrap();
            backend.lock_path(&stuck).unwrap();
        }

        let manifest = sample_manifest(&local_archive, "next_attempt.7z");
        let err = upload_backup_atomic(&backend, "DB2Worm", &local_archive, &manifest)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            StorageError::CircuitBreakerTripped { stuck_count: 3, .. }
        ));
    }

    #[tokio::test]
    async fn worm_probe_distinguishes_worm_from_mutable_storage() {
        let worm_dir = tempdir().unwrap();
        let worm_backend = LocalStorageBackend::new_simulated_worm(worm_dir.path()).unwrap();
        let worm_res = run_worm_probe(&worm_backend, "DB2Worm", Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(worm_res.detected_level, WormProtectionLevel::Configured);
        assert!(worm_res.overwrite_blocked);
        assert!(worm_res.delete_blocked);

        let mutable_dir = tempdir().unwrap();
        let mutable_backend = LocalStorageBackend::new(mutable_dir.path()).unwrap();
        let mutable_res = run_worm_probe(&mutable_backend, "DB2Worm", Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(mutable_res.detected_level, WormProtectionLevel::Standard);
        assert!(!mutable_res.overwrite_blocked);
        assert!(!mutable_res.delete_blocked);
    }
}
