pub mod backend;
pub mod error;
pub mod local;
pub mod profiles;
pub mod protocol;
pub mod s3;
pub mod smb3;

pub use backend::{RemoteEntry, StorageBackend, join_rel, normalize_rel_path};
pub use error::StorageError;
pub use local::LocalStorageBackend;
pub use profiles::{NasVendorProfile, ProfileAssessment};
pub use protocol::{
    UploadOutcome, WormProbeResult, reconstruct_manifests_in_dir, run_worm_probe,
    upload_backup_atomic,
};
pub use s3::{
    ObjectLockStatus, S3Config, S3ObjectLockBackend, S3ObjectLockMode, build_sigv4_headers,
    extract_host_from_endpoint, sha256_hex,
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

        // Error branches: AlreadyExists, NotFound on read/delete, rename locked/already exists
        assert!(matches!(
            backend
                .write_file_from_local(&local_archive, &outcome.archive_rel_path)
                .await,
            Err(StorageError::AlreadyExists(_))
        ));
        assert!(matches!(
            backend
                .write_bytes(&outcome.manifest_rel_path, b"dup")
                .await,
            Err(StorageError::AlreadyExists(_))
        ));
        assert!(matches!(
            backend.read_bytes("DB2Worm/missing.7z").await,
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            backend.delete_file("DB2Worm/missing.7z").await,
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            backend
                .rename_no_replace(&outcome.archive_rel_path, "DB2Worm/other.7z")
                .await,
            Err(StorageError::AccessDenied { .. })
        ));
        assert!(
            backend
                .list_dir("DB2Worm/does-not-exist")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            backend.file_size("DB2Worm/does-not-exist").await.unwrap(),
            None
        );
        assert_eq!(backend.file_size("DB2Worm").await.unwrap(), None);
    }

    #[test]
    fn normalize_rel_path_blocks_traversal_and_normalizes_separators() {
        assert_eq!(normalize_rel_path("").unwrap(), "");
        assert_eq!(normalize_rel_path("a\\b//./c").unwrap(), "a/b/c");
        assert!(matches!(
            normalize_rel_path("/etc/passwd"),
            Err(StorageError::InvalidPath(_))
        ));
        assert!(matches!(
            normalize_rel_path(r"C:\Windows\System32"),
            Err(StorageError::InvalidPath(_))
        ));
        assert!(matches!(
            normalize_rel_path("a/../secret"),
            Err(StorageError::InvalidPath(_))
        ));
        assert_eq!(join_rel("", "file.7z"), "file.7z");
        assert_eq!(join_rel("dir", "file.7z"), "dir/file.7z");
    }

    #[tokio::test]
    async fn circuit_breaker_boundary_allows_two_locked_and_cleans_unlocked_parts() {
        let nas_dir = tempdir().unwrap();
        let staging_dir = tempdir().unwrap();
        let local_archive = staging_dir.path().join("backup.7z");
        std::fs::write(&local_archive, b"payload-data").unwrap();

        let backend = LocalStorageBackend::new(nas_dir.path()).unwrap();
        backend
            .ensure_dir("DB2WORM/eazybusiness/FULL")
            .await
            .unwrap();

        for i in 1..=2 {
            let stuck = format!("DB2WORM/eazybusiness/FULL/locked_{i}.7z.part");
            backend.write_bytes(&stuck, b"half").await.unwrap();
            backend.lock_path(&stuck).unwrap();
        }
        backend
            .write_bytes("DB2WORM/eazybusiness/FULL/unlocked.7z.part", b"tmp")
            .await
            .unwrap();

        let manifest = sample_manifest(&local_archive, "ok_attempt.7z");
        let outcome = upload_backup_atomic(&backend, "DB2WORM", &local_archive, &manifest)
            .await
            .unwrap();
        assert_eq!(outcome.cleaned_part_files, 1);
        assert_eq!(outcome.stuck_part_files, 2);

        let dup = upload_backup_atomic(&backend, "DB2WORM", &local_archive, &manifest).await;
        assert!(matches!(dup, Err(StorageError::AlreadyExists(_))));
    }

    #[tokio::test]
    async fn circuit_breaker_trips_on_three_locked_part_files() {
        let nas_dir = tempdir().unwrap();
        let staging_dir = tempdir().unwrap();
        let local_archive = staging_dir.path().join("backup.7z");
        std::fs::write(&local_archive, b"payload").unwrap();

        let backend = LocalStorageBackend::new(nas_dir.path()).unwrap();
        backend
            .ensure_dir("DB2WORM/eazybusiness/FULL")
            .await
            .unwrap();
        for i in 1..=3 {
            let stuck = format!("DB2WORM/eazybusiness/FULL/aborted_{i}.7z.part");
            backend.write_bytes(&stuck, b"half").await.unwrap();
            backend.lock_path(&stuck).unwrap();
        }

        let manifest = sample_manifest(&local_archive, "next_attempt.7z");
        let err = upload_backup_atomic(&backend, "DB2WORM", &local_archive, &manifest)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            StorageError::CircuitBreakerTripped { stuck_count: 3, .. }
        ));
    }

    #[tokio::test]
    async fn remote_size_mismatch_aborts_and_cleans_partial_upload() {
        struct TruncatingBackend(LocalStorageBackend);

        #[async_trait::async_trait]
        impl StorageBackend for TruncatingBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.0.ensure_dir(rel_dir).await
            }
            async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.0.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                _local_path: &std::path::Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                self.0.write_bytes(rel_dest, b"short").await?;
                Ok(5)
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
                self.0.write_bytes(rel_dest, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.0.read_bytes(rel_path).await
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                self.0.file_size(rel_path).await
            }
            async fn rename_no_replace(
                &self,
                from_rel: &str,
                to_rel: &str,
            ) -> Result<(), StorageError> {
                self.0.rename_no_replace(from_rel, to_rel).await
            }
            async fn overwrite_existing(
                &self,
                rel_path: &str,
                data: &[u8],
            ) -> Result<(), StorageError> {
                self.0.overwrite_existing(rel_path, data).await
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                self.0.delete_file(rel_path).await
            }
        }

        let nas_dir = tempdir().unwrap();
        let staging_dir = tempdir().unwrap();
        let local_archive = staging_dir.path().join("backup.7z");
        std::fs::write(&local_archive, b"much-longer-archive-content").unwrap();

        let backend = TruncatingBackend(LocalStorageBackend::new(nas_dir.path()).unwrap());
        let manifest = sample_manifest(&local_archive, "truncated.7z");
        let err = upload_backup_atomic(&backend, "DB2WORM", &local_archive, &manifest)
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::RemoteSizeMismatch { .. }));
        assert!(
            backend
                .list_dir("DB2WORM/eazybusiness/FULL")
                .await
                .unwrap()
                .is_empty()
        );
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
        let t_start = std::time::Instant::now();
        let mutable_res = run_worm_probe(&mutable_backend, "DB2Worm", Duration::from_millis(40))
            .await
            .unwrap();
        assert!(t_start.elapsed() >= Duration::from_millis(30));
        assert_eq!(mutable_res.detected_level, WormProtectionLevel::Standard);
        assert!(!mutable_res.overwrite_blocked);
        assert!(!mutable_res.delete_blocked);

        // Partial protection (blocks overwrite ONLY, still allows delete) MUST be classified as Standard (not WORM!)
        struct OverwriteOnlyBlock(LocalStorageBackend);
        #[async_trait::async_trait]
        impl StorageBackend for OverwriteOnlyBlock {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.0.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.0.list_dir(d).await
            }
            async fn write_file_from_local(
                &self,
                l: &std::path::Path,
                r: &str,
            ) -> Result<u64, StorageError> {
                self.0.write_file_from_local(l, r).await
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.0.write_bytes(r, d).await
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.0.read_bytes(r).await
            }
            async fn file_size(&self, r: &str) -> Result<Option<u64>, StorageError> {
                self.0.file_size(r).await
            }
            async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
                self.0.rename_no_replace(f, t).await
            }
            async fn overwrite_existing(&self, r: &str, _d: &[u8]) -> Result<(), StorageError> {
                Err(StorageError::AccessDenied {
                    path: r.to_string(),
                    detail: "overwrite blocked".to_string(),
                })
            }
            async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
                self.0.delete_file(r).await
            }
        }
        let partial_dir = tempdir().unwrap();
        let partial = OverwriteOnlyBlock(LocalStorageBackend::new(partial_dir.path()).unwrap());
        let partial_res = run_worm_probe(&partial, "DB2Worm", Duration::ZERO)
            .await
            .unwrap();
        assert!(partial_res.overwrite_blocked);
        assert!(!partial_res.delete_blocked);
        assert_eq!(partial_res.detected_level, WormProtectionLevel::Standard);
    }

    #[test]
    fn nas_profiles_clamp_worm_levels_honestly_in_en_and_de() {
        use db2worm_core::Locale;

        assert_eq!(
            NasVendorProfile::SynologyWriteOnce.clamp_level(WormProtectionLevel::Verified),
            WormProtectionLevel::Verified
        );
        assert_eq!(
            NasVendorProfile::UbiquitiUniFiEnas.clamp_level(WormProtectionLevel::Verified),
            WormProtectionLevel::Configured
        );
        // Non-ENAS UniFi UNAS must NEVER claim file-level WORM!
        assert_eq!(
            NasVendorProfile::UbiquitiUniFiUnas.clamp_level(WormProtectionLevel::Verified),
            WormProtectionLevel::SnapshotProtected
        );
        assert_eq!(
            NasVendorProfile::GenericSmb.clamp_level(WormProtectionLevel::Configured),
            WormProtectionLevel::Standard
        );
        assert_eq!(
            NasVendorProfile::TrueNas.clamp_level(WormProtectionLevel::Verified),
            WormProtectionLevel::SnapshotProtected
        );
        assert_eq!(
            NasVendorProfile::S3ObjectLock.clamp_level(WormProtectionLevel::Verified),
            WormProtectionLevel::Verified
        );
        assert_eq!(
            NasVendorProfile::LocalUsbOffline.clamp_level(WormProtectionLevel::SnapshotProtected),
            WormProtectionLevel::Standard
        );
        // Lower detected level is never upgraded!
        assert_eq!(
            NasVendorProfile::SynologyWriteOnce.clamp_level(WormProtectionLevel::Standard),
            WormProtectionLevel::Standard
        );
        assert_eq!(
            NasVendorProfile::SynologyWriteOnce.clamp_level(WormProtectionLevel::SnapshotProtected),
            WormProtectionLevel::SnapshotProtected
        );

        let expected: &[(NasVendorProfile, WormProtectionLevel, bool, Option<u64>)] = &[
            (
                NasVendorProfile::SynologyWriteOnce,
                WormProtectionLevel::Verified,
                true,
                Some(600),
            ),
            (
                NasVendorProfile::UbiquitiUniFiEnas,
                WormProtectionLevel::Configured,
                true,
                Some(600),
            ),
            (
                NasVendorProfile::UbiquitiUniFiUnas,
                WormProtectionLevel::SnapshotProtected,
                false,
                None,
            ),
            (
                NasVendorProfile::TrueNas,
                WormProtectionLevel::SnapshotProtected,
                false,
                None,
            ),
            (
                NasVendorProfile::S3ObjectLock,
                WormProtectionLevel::Verified,
                true,
                None,
            ),
            (
                NasVendorProfile::GenericSmb,
                WormProtectionLevel::Standard,
                false,
                None,
            ),
            (
                NasVendorProfile::LocalUsbOffline,
                WormProtectionLevel::Standard,
                false,
                None,
            ),
        ];
        for &(profile, max_lvl, file_worm, autolock) in expected {
            let en = profile.assess(Locale::En);
            let de = profile.assess(Locale::De);
            assert_eq!(en.max_achievable_level, max_lvl);
            assert_eq!(de.max_achievable_level, max_lvl);
            assert_eq!(en.supports_file_level_worm, file_worm);
            assert_eq!(de.supports_file_level_worm, file_worm);
            assert_eq!(en.recommended_autolock_secs, autolock);
            assert_eq!(de.recommended_autolock_secs, autolock);
            assert!(!en.guidance.is_empty());
            assert_ne!(en.guidance, de.guidance);
        }
    }

    #[test]
    fn s3_sigv4_signer_and_endpoint_parser_work_deterministically() {
        use chrono::TimeZone;

        assert_eq!(
            extract_host_from_endpoint("https://s3.eu-central-1.amazonaws.com/").unwrap(),
            "s3.eu-central-1.amazonaws.com"
        );
        assert_eq!(
            extract_host_from_endpoint("http://100.64.0.10:8333").unwrap(),
            "100.64.0.10:8333"
        );
        assert!(extract_host_from_endpoint("no-scheme.example.com").is_err());

        let now = Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap();
        let extra = vec![
            (
                "x-amz-object-lock-mode".to_string(),
                S3ObjectLockMode::Compliance.as_header_value().to_string(),
            ),
            (
                "x-amz-object-lock-retain-until-date".to_string(),
                "2027-01-15T12:00:00Z".to_string(),
            ),
        ];
        let headers = build_sigv4_headers(
            "PUT",
            "/db2worm-bucket/backup.7z",
            "",
            "s3.example.internal",
            "eu-central-1",
            "AKIAEXAMPLE",
            "secret-key",
            &sha256_hex(b"payload"),
            &extra,
            now,
        )
        .unwrap();

        let auth = headers
            .get(reqwest::header::AUTHORIZATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261216/eu-central-1/s3/aws4_request"
        ));
        assert!(auth.contains("x-amz-object-lock-mode"));
        assert!(auth.contains("Signature="));
        assert_eq!(S3ObjectLockMode::Governance.as_header_value(), "GOVERNANCE");
    }
}
