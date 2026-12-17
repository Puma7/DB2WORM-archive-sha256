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
    DEFAULT_MAX_STUCK_PART_BYTES, DEFAULT_PART_STALE_AGE_SECS, UploadOptions, UploadOutcome,
    WormProbeResult, reconstruct_manifests_in_dir, run_worm_probe, upload_backup_atomic,
    upload_backup_atomic_with_options,
};
pub use s3::{
    DEFAULT_S3_MULTIPART_PART_BYTES, ListObjectsPage, ObjectLockStatus, ObjectVersionEntry,
    ParsedEndpoint, S3Config, S3ObjectLockBackend, S3ObjectLockMode, build_sigv4_headers,
    check_s3_xml_error, compute_effective_part_size, extract_host_from_endpoint,
    parse_list_object_versions_xml, parse_list_objects_v2_xml, parse_s3_endpoint,
    rfc3986_percent_encode, rfc3986_percent_encode_path, sha256_hex, sha256_hex_and_base64,
};
pub use smb3::{Smb3Config, Smb3StorageBackend, join_win_subpath, split_unc_share_and_subpath};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use chrono::Utc;
    use db2worm_core::{
        BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MANIFEST_SCHEMA_VERSION,
        SecretString, WormProtectionLevel, sha256_file,
    };
    use tempfile::tempdir;
    use tokio::sync::Barrier;

    use super::*;

    fn sample_manifest_kind(
        file_path: &std::path::Path,
        db: &str,
        kind: BackupKind,
        archive_name: &str,
    ) -> BackupManifest {
        let (sha, len) = sha256_file(file_path).unwrap();
        let now = Utc::now();
        BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: db.to_string(),
            backup_kind: kind,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: archive_name.to_string(),
            archive_size_bytes: len,
            archive_sha256: sha,
            original_file_name: format!("{db}.{}", kind.native_mssql_extension()),
            original_size_bytes: len * 2,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 500 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
        }
    }

    fn sample_manifest(file_path: &std::path::Path, archive_name: &str) -> BackupManifest {
        sample_manifest_kind(file_path, "eazybusiness", BackupKind::Full, archive_name)
    }

    #[tokio::test]
    async fn atomic_upload_streaming_download_and_manifest_reconstruction_on_simulated_worm() {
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
        assert_eq!(outcome.stuck_part_bytes, 0);
        assert!(outcome.stuck_part_warning.is_none());
        assert_eq!(
            backend.file_size(&outcome.archive_rel_path).await.unwrap(),
            Some(manifest.archive_size_bytes)
        );

        // Streaming download & streaming remote SHA-256 (#27, #37)
        let downloaded = staging_dir.path().join("nested").join("restored.7z");
        let dl_bytes = backend
            .read_file_to_local(&outcome.archive_rel_path, &downloaded)
            .await
            .unwrap();
        assert_eq!(dl_bytes, manifest.archive_size_bytes);
        let (dl_sha, _) = sha256_file(&downloaded).unwrap();
        assert_eq!(dl_sha, manifest.archive_sha256);

        let (remote_sha, remote_len) = backend
            .compute_remote_sha256(&outcome.archive_rel_path)
            .await
            .unwrap();
        assert_eq!(remote_sha, manifest.archive_sha256);
        assert_eq!(remote_len, manifest.archive_size_bytes);

        // Uploaded files must now be WORM-locked on our simulated WORM backend.
        assert!(matches!(
            backend.delete_file(&outcome.archive_rel_path).await,
            Err(StorageError::AccessDenied { .. })
        ));
        // Overwriting a missing file must return NotFound (never create, #50).
        assert!(matches!(
            backend
                .overwrite_existing("DB2Worm/missing.txt", b"x")
                .await,
            Err(StorageError::NotFound(_))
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

    #[tokio::test]
    async fn default_storage_backend_trait_methods_work_and_kill_mutants() {
        struct MinimalBackend(LocalStorageBackend);

        #[async_trait::async_trait]
        impl StorageBackend for MinimalBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.0.ensure_dir(rel_dir).await
            }
            async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.0.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &std::path::Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                self.0.write_file_from_local(local_path, rel_dest).await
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

        let dir = tempdir().unwrap();
        let backend = MinimalBackend(LocalStorageBackend::new(dir.path().join("nas")).unwrap());
        assert!(!backend.supports_atomic_direct_put());
        assert!(!backend.supports_server_side_sha256());
        backend.close().await.unwrap();

        backend
            .write_bytes("sub/sample.bin", b"hello-world")
            .await
            .unwrap();
        let local_out = dir.path().join("dl").join("nested").join("sample.bin");
        let n = backend
            .read_file_to_local("sub/sample.bin", &local_out)
            .await
            .unwrap();
        assert_eq!(n, 11);
        assert_eq!(std::fs::read(&local_out).unwrap(), b"hello-world");

        let (sha, len) = backend
            .compute_remote_sha256("sub/sample.bin")
            .await
            .unwrap();
        assert_eq!(len, 11);
        assert_eq!(sha, sha256_hex(b"hello-world"));

        // Default `read_bytes_capped` enforces cap BEFORE reading and returns bytes when <= cap (#120)
        assert_eq!(
            backend
                .read_bytes_capped("sub/sample.bin", 11)
                .await
                .unwrap(),
            b"hello-world"
        );
        assert!(matches!(
            backend.read_bytes_capped("sub/sample.bin", 10).await,
            Err(StorageError::RemoteManifestInvalid { .. })
        ));
        assert_eq!(
            backend
                .write_file_from_local_checked(&local_out, "sub/checked.bin", Some(&sha))
                .await
                .unwrap(),
            11
        );

        assert_eq!(
            backend.delete_all_versions("sub/sample.bin").await.unwrap(),
            1
        );
        assert_eq!(backend.file_size("sub/sample.bin").await.unwrap(), None);
        assert_eq!(
            backend
                .delete_all_versions("sub/checked.bin")
                .await
                .unwrap(),
            1
        );
    }

    #[test]
    fn normalize_rel_path_and_smb3_helpers_enforce_safety() {
        assert_eq!(normalize_rel_path("").unwrap(), "");
        assert_eq!(normalize_rel_path("a\\b//./c").unwrap(), "a/b/c");
        for bad in [
            "/etc/passwd",
            r"C:\Windows\System32",
            "a/../secret",
            "a/bad\nname.7z",
            "trailing.7z\n",
            "a/trailing.",
            "a/CON",
            "a/NUL.7z",
        ] {
            assert!(
                matches!(normalize_rel_path(bad), Err(StorageError::InvalidPath(_))),
                "path '{bad:?}' must be rejected"
            );
        }
        assert_eq!(join_rel("", "file.7z"), "file.7z");
        assert_eq!(join_rel("dir", "file.7z"), "dir/file.7z");

        // SMB3 default encryption & UNC subpath preservation (#50)
        let smb_cfg = Smb3Config::new(
            r"\\nas.local\sqlbackup\worm_sub",
            "backup",
            SecretString::new("pw"),
        );
        assert!(smb_cfg.require_encryption);
        assert!(smb_cfg.require_smb3);
        let (root, sub) = split_unc_share_and_subpath(r"\\nas.local\sqlbackup\worm_sub").unwrap();
        assert_eq!(root.path(), None);
        assert_eq!(sub, "worm_sub");
        assert_eq!(
            join_win_subpath(&sub, r"DB2WORM\db\FULL\a.7z"),
            r"worm_sub\DB2WORM\db\FULL\a.7z"
        );
        assert_eq!(join_win_subpath(&sub, ""), "worm_sub");
        assert_eq!(join_win_subpath("", r"DB2WORM\a.7z"), r"DB2WORM\a.7z");
    }

    #[tokio::test]
    async fn concurrent_uploaders_never_delete_each_others_in_flight_part_files() {
        // Barrier-based regression test for #16: Uploader A pauses after writing `.part` and before rename,
        // Uploader B runs in the same `Sales/FULL` directory, completes cleanly, then A resumes & finishes.
        struct PausingBackend {
            inner: LocalStorageBackend,
            target_part_name: String,
            entered_rename: Arc<Barrier>,
            allow_rename: Arc<Barrier>,
        }

        #[async_trait::async_trait]
        impl StorageBackend for PausingBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(rel_dir).await
            }
            async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &std::path::Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                self.inner.write_file_from_local(local_path, rel_dest).await
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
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
                if from_rel.ends_with(&self.target_part_name) {
                    tokio::time::timeout(Duration::from_secs(3), self.entered_rename.wait())
                        .await
                        .expect("entered_rename barrier timed out");
                    tokio::time::timeout(Duration::from_secs(3), self.allow_rename.wait())
                        .await
                        .expect("allow_rename barrier timed out");
                }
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

        let nas = tempdir().unwrap();
        let staging = tempdir().unwrap();
        let file_a = staging.path().join("a.7z");
        let file_b = staging.path().join("b.7z");
        std::fs::write(&file_a, b"uploader-a-payload").unwrap();
        std::fs::write(&file_b, b"uploader-b-payload").unwrap();

        let entered_rename = Arc::new(Barrier::new(2));
        let allow_rename = Arc::new(Barrier::new(2));
        let backend = Arc::new(PausingBackend {
            inner: LocalStorageBackend::new(nas.path()).unwrap(),
            target_part_name: "sales_a.7z.part".to_string(),
            entered_rename: Arc::clone(&entered_rename),
            allow_rename: Arc::clone(&allow_rename),
        });

        let manifest_a = sample_manifest_kind(&file_a, "Sales", BackupKind::Full, "sales_a.7z");
        let manifest_b = sample_manifest_kind(&file_b, "Sales", BackupKind::Full, "sales_b.7z");

        let b_a = Arc::clone(&backend);
        let m_a = manifest_a.clone();
        let p_a = file_a.clone();
        let task_a =
            tokio::spawn(
                async move { upload_backup_atomic(b_a.as_ref(), "DB2WORM", &p_a, &m_a).await },
            );

        // Wait until A has written `sales_a.7z.part` and is paused right before rename.
        tokio::time::timeout(Duration::from_secs(3), entered_rename.wait())
            .await
            .expect("uploader A never reached rename barrier");

        // Also test an unregistered fresh external `.part` file (< stale age) is untouched under default options!
        backend
            .write_bytes("DB2WORM/Sales/FULL/external_live.7z.part", b"in-flight")
            .await
            .unwrap();

        // Run uploader B with default stale grace: skips BOTH A's active `.part` AND external fresh `.part`.
        let out_b = upload_backup_atomic(backend.as_ref(), "DB2WORM", &file_b, &manifest_b)
            .await
            .unwrap();
        assert_eq!(out_b.cleaned_part_files, 0);
        assert_eq!(out_b.stuck_part_files, 0);

        // Even with `part_stale_age: Duration::ZERO`, Uploader C MUST STILL skip A's active `.part`
        // (kills mutants on `ActivePartGuard::register` / `is_active_part`), while cleaning `external_live.7z.part`!
        let file_c = staging.path().join("c.7z");
        std::fs::write(&file_c, b"uploader-c-payload").unwrap();
        let manifest_c = sample_manifest_kind(&file_c, "Sales", BackupKind::Full, "sales_c.7z");
        let zero_grace = UploadOptions {
            part_stale_age: Duration::ZERO,
            ..UploadOptions::default()
        };
        let out_c = upload_backup_atomic_with_options(
            backend.as_ref(),
            "DB2WORM",
            &file_c,
            &manifest_c,
            &zero_grace,
        )
        .await
        .unwrap();
        assert_eq!(out_c.cleaned_part_files, 1);
        assert_eq!(
            backend
                .file_size("DB2WORM/Sales/FULL/sales_a.7z.part")
                .await
                .unwrap(),
            Some(manifest_a.archive_size_bytes)
        );

        // Resume A and assert A, B, C all completed with intact archive+manifest pairs!
        tokio::time::timeout(Duration::from_secs(3), allow_rename.wait())
            .await
            .expect("allow_rename barrier timed out");
        let out_a = task_a.await.unwrap().unwrap();
        assert_eq!(
            backend.file_size(&out_a.archive_rel_path).await.unwrap(),
            Some(manifest_a.archive_size_bytes)
        );
        assert_eq!(
            backend.file_size(&out_b.archive_rel_path).await.unwrap(),
            Some(manifest_b.archive_size_bytes)
        );
        let rebuilt = reconstruct_manifests_in_dir(backend.as_ref(), "DB2WORM/Sales/FULL")
            .await
            .unwrap();
        assert_eq!(rebuilt.len(), 3);

        // Verify `ActivePartGuard::drop` unregistered `sales_a.7z.part`: a stale file with that name is now cleaned!
        backend
            .write_bytes("DB2WORM/Sales/FULL/sales_a.7z.part", b"stale-after-drop")
            .await
            .unwrap();
        let file_d = staging.path().join("d.7z");
        std::fs::write(&file_d, b"uploader-d-payload").unwrap();
        let manifest_d = sample_manifest_kind(&file_d, "Sales", BackupKind::Full, "sales_d.7z");
        let out_d = upload_backup_atomic_with_options(
            backend.as_ref(),
            "DB2WORM",
            &file_d,
            &manifest_d,
            &zero_grace,
        )
        .await
        .unwrap();
        assert_eq!(out_d.cleaned_part_files, 1);
    }

    #[tokio::test]
    async fn circuit_breaker_handles_count_capacity_override_and_never_blocks_logs() {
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

        let immediate_count_opts = UploadOptions {
            part_stale_age: Duration::ZERO,
            max_stuck_part_bytes: 0,
            ..UploadOptions::default()
        };

        // Boundary: 2 locked + 1 unlocked -> cleans unlocked, succeeds with warning
        let manifest = sample_manifest(&local_archive, "ok_attempt.7z");
        let outcome = upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &local_archive,
            &manifest,
            &immediate_count_opts,
        )
        .await
        .unwrap();
        assert_eq!(outcome.cleaned_part_files, 1);
        assert_eq!(outcome.stuck_part_files, 2);
        assert_eq!(outcome.stuck_part_bytes, 8);
        assert!(outcome.stuck_part_warning.is_some());

        // Duplicate archive name must fail with AlreadyExists and clean up its own `.part` (#50)
        let dup = upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &local_archive,
            &manifest,
            &immediate_count_opts,
        )
        .await;
        assert!(matches!(dup, Err(StorageError::AlreadyExists(_))));
        assert_eq!(
            backend
                .file_size("DB2WORM/eazybusiness/FULL/ok_attempt.7z.part")
                .await
                .unwrap(),
            None
        );

        // Add 3rd locked `.part` -> FULL trips when count + capacity exceeded
        let stuck3 = "DB2WORM/eazybusiness/FULL/locked_3.7z.part";
        backend.write_bytes(stuck3, b"half").await.unwrap();
        backend.lock_path(stuck3).unwrap();

        let m2 = sample_manifest(&local_archive, "blocked_full.7z");
        let err = upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &local_archive,
            &m2,
            &immediate_count_opts,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            StorageError::CircuitBreakerTripped {
                stuck_count: 3,
                stuck_bytes: 12,
                ..
            }
        ));

        // Exact capacity boundary: 12 B stuck with cap=12 B trips (`>=`), cap=13 B succeeds (#59)!
        let exact_cap_opts = UploadOptions {
            part_stale_age: Duration::ZERO,
            max_stuck_part_bytes: 12,
            ..UploadOptions::default()
        };
        assert!(matches!(
            upload_backup_atomic_with_options(
                &backend,
                "DB2WORM",
                &local_archive,
                &m2,
                &exact_cap_opts
            )
            .await,
            Err(StorageError::CircuitBreakerTripped {
                stuck_count: 3,
                stuck_bytes: 12,
                ..
            })
        ));
        let cap_opts = UploadOptions {
            part_stale_age: Duration::ZERO,
            max_stuck_part_bytes: 13,
            ..UploadOptions::default()
        };
        let cap_out =
            upload_backup_atomic_with_options(&backend, "DB2WORM", &local_archive, &m2, &cap_opts)
                .await
                .unwrap();
        assert_eq!(cap_out.stuck_part_files, 3);
        assert!(cap_out.stuck_part_warning.is_some());

        // Explicit operator override allows FULL even when capacity exceeded (#59)!
        let m3 = sample_manifest(&local_archive, "override_full.7z");
        let override_opts = UploadOptions {
            part_stale_age: Duration::ZERO,
            max_stuck_part_bytes: 1,
            override_stuck_part_breaker: true,
            ..UploadOptions::default()
        };
        let ov_out = upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &local_archive,
            &m3,
            &override_opts,
        )
        .await
        .unwrap();
        assert_eq!(ov_out.stuck_part_files, 3);

        // LOG tier with 3 locked `.part` files MUST still succeed and raise warning (#59)!
        backend
            .ensure_dir("DB2WORM/eazybusiness/LOG")
            .await
            .unwrap();
        for i in 1..=3 {
            let stuck_log = format!("DB2WORM/eazybusiness/LOG/aborted_{i}.7z.part");
            backend.write_bytes(&stuck_log, b"half").await.unwrap();
            backend.lock_path(&stuck_log).unwrap();
        }
        let log_manifest =
            sample_manifest_kind(&local_archive, "eazybusiness", BackupKind::Log, "log_1.7z");
        let log_out = upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &local_archive,
            &log_manifest,
            &immediate_count_opts,
        )
        .await
        .unwrap();
        assert_eq!(log_out.stuck_part_files, 3);
        assert!(log_out.stuck_part_warning.is_some());
    }

    #[tokio::test]
    async fn remote_verification_catches_same_length_bitflip_and_truncated_manifest() {
        // Regression test for #37: same-length 1-byte corruption AND truncated-but-nonempty manifest.
        struct CorruptingBackend {
            inner: LocalStorageBackend,
            corrupt_archive_byte: bool,
            truncate_manifest: bool,
        }

        #[async_trait::async_trait]
        impl StorageBackend for CorruptingBackend {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(d).await
            }
            async fn write_file_from_local(
                &self,
                l: &std::path::Path,
                r: &str,
            ) -> Result<u64, StorageError> {
                let mut bytes = std::fs::read(l)?;
                if self.corrupt_archive_byte && !bytes.is_empty() {
                    bytes[0] ^= 0xFF;
                }
                let len = bytes.len() as u64;
                self.inner.write_bytes(r, &bytes).await?;
                Ok(len)
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                if self.truncate_manifest && r.contains(".manifest.json") {
                    self.inner.write_bytes(r, b"{\"truncated\":").await
                } else {
                    self.inner.write_bytes(r, d).await
                }
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(r).await
            }
            async fn file_size(&self, r: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(r).await
            }
            async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
                self.inner.rename_no_replace(f, t).await
            }
            async fn overwrite_existing(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.inner.overwrite_existing(r, d).await
            }
            async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
                self.inner.delete_file(r).await
            }
        }

        let staging = tempdir().unwrap();
        let archive = staging.path().join("bitflip.7z");
        std::fs::write(&archive, b"exact-length-payload-bytes").unwrap();
        let manifest = sample_manifest(&archive, "bitflip.7z");

        let nas1 = tempdir().unwrap();
        let flip_backend = CorruptingBackend {
            inner: LocalStorageBackend::new(nas1.path()).unwrap(),
            corrupt_archive_byte: true,
            truncate_manifest: false,
        };
        let flip_err = upload_backup_atomic(&flip_backend, "DB2WORM", &archive, &manifest)
            .await
            .unwrap_err();
        assert!(matches!(
            flip_err,
            StorageError::RemoteChecksumMismatch { .. }
        ));

        // Disabling `verify_remote_content` skips post-upload verification (kills option mutant)
        let m_skip = sample_manifest(&archive, "bitflip_skip.7z");
        let skip_opts = UploadOptions {
            verify_remote_content: false,
            ..UploadOptions::default()
        };
        assert!(
            upload_backup_atomic_with_options(
                &flip_backend,
                "DB2WORM",
                &archive,
                &m_skip,
                &skip_opts
            )
            .await
            .is_ok()
        );

        let nas2 = tempdir().unwrap();
        let trunc_backend = CorruptingBackend {
            inner: LocalStorageBackend::new(nas2.path()).unwrap(),
            corrupt_archive_byte: false,
            truncate_manifest: true,
        };
        let trunc_err = upload_backup_atomic(&trunc_backend, "DB2WORM", &archive, &manifest)
            .await
            .unwrap_err();
        assert!(matches!(
            trunc_err,
            StorageError::RemoteManifestInvalid { .. }
        ));

        // Direct-put size mismatch & mismatched manifest backup_id / sha256 (kills protocol mutants)
        struct DirectPutEdgeBackend {
            inner: LocalStorageBackend,
            short_write: bool,
            manifest_override: Option<String>,
        }
        #[async_trait::async_trait]
        impl StorageBackend for DirectPutEdgeBackend {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(d).await
            }
            async fn write_file_from_local(
                &self,
                l: &std::path::Path,
                r: &str,
            ) -> Result<u64, StorageError> {
                if self.short_write {
                    self.inner.write_bytes(r, b"x").await?;
                    Ok(1)
                } else {
                    self.inner.write_file_from_local(l, r).await
                }
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                if let Some(ref ov) = self.manifest_override
                    && r.contains(".manifest.json")
                {
                    self.inner.write_bytes(r, ov.as_bytes()).await
                } else {
                    self.inner.write_bytes(r, d).await
                }
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(r).await
            }
            async fn file_size(&self, r: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(r).await
            }
            async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
                self.inner.rename_no_replace(f, t).await
            }
            async fn overwrite_existing(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.inner.overwrite_existing(r, d).await
            }
            async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
                self.inner.delete_file(r).await
            }
            fn supports_atomic_direct_put(&self) -> bool {
                true
            }
        }

        let nas3 = tempdir().unwrap();
        let short_direct = DirectPutEdgeBackend {
            inner: LocalStorageBackend::new(nas3.path()).unwrap(),
            short_write: true,
            manifest_override: None,
        };
        assert!(matches!(
            upload_backup_atomic(&short_direct, "DB2WORM", &archive, &manifest).await,
            Err(StorageError::RemoteSizeMismatch { .. })
        ));

        let mut wrong_id_manifest = manifest.clone();
        wrong_id_manifest.backup_id = BackupId::new();
        let nas4 = tempdir().unwrap();
        let wrong_id_backend = DirectPutEdgeBackend {
            inner: LocalStorageBackend::new(nas4.path()).unwrap(),
            short_write: false,
            manifest_override: Some(wrong_id_manifest.to_pretty_json().unwrap()),
        };
        assert!(matches!(
            upload_backup_atomic(&wrong_id_backend, "DB2WORM", &archive, &manifest).await,
            Err(StorageError::RemoteManifestInvalid { .. })
        ));

        let mut wrong_sha_manifest = manifest.clone();
        wrong_sha_manifest.archive_sha256 = "f".repeat(64);
        let nas5 = tempdir().unwrap();
        let wrong_sha_backend = DirectPutEdgeBackend {
            inner: LocalStorageBackend::new(nas5.path()).unwrap(),
            short_write: false,
            manifest_override: Some(wrong_sha_manifest.to_pretty_json().unwrap()),
        };
        assert!(matches!(
            upload_backup_atomic(&wrong_sha_backend, "DB2WORM", &archive, &manifest).await,
            Err(StorageError::RemoteManifestInvalid { .. })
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
        assert_eq!(
            backend
                .verify_artifact_protection("DB2WORM/eazybusiness/FULL/any.7z")
                .await
                .unwrap(),
            None
        );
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
    async fn worm_probe_distinguishes_worm_mutable_and_propagates_transport_errors() {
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

        // Partial protection (blocks overwrite ONLY, still allows delete) MUST be classified as Standard!
        struct ProbeMock {
            inner: LocalStorageBackend,
            fail_overwrite_with_transport: bool,
            fail_delete_with_transport: bool,
        }
        #[async_trait::async_trait]
        impl StorageBackend for ProbeMock {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(d).await
            }
            async fn write_file_from_local(
                &self,
                l: &std::path::Path,
                r: &str,
            ) -> Result<u64, StorageError> {
                self.inner.write_file_from_local(l, r).await
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.inner.write_bytes(r, d).await
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(r).await
            }
            async fn file_size(&self, r: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(r).await
            }
            async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
                self.inner.rename_no_replace(f, t).await
            }
            async fn overwrite_existing(&self, r: &str, _d: &[u8]) -> Result<(), StorageError> {
                if self.fail_overwrite_with_transport {
                    Err(StorageError::Smb("simulated disconnect".to_string()))
                } else {
                    Err(StorageError::AccessDenied {
                        path: r.to_string(),
                        detail: "overwrite blocked".to_string(),
                    })
                }
            }
            async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
                if self.fail_delete_with_transport {
                    Err(StorageError::Smb("simulated timeout".to_string()))
                } else {
                    self.inner.delete_file(r).await
                }
            }
        }

        let partial_dir = tempdir().unwrap();
        let partial = ProbeMock {
            inner: LocalStorageBackend::new(partial_dir.path()).unwrap(),
            fail_overwrite_with_transport: false,
            fail_delete_with_transport: false,
        };
        let partial_res = run_worm_probe(&partial, "DB2Worm", Duration::ZERO)
            .await
            .unwrap();
        assert!(partial_res.overwrite_blocked);
        assert!(!partial_res.delete_blocked);
        assert_eq!(partial_res.detected_level, WormProtectionLevel::Standard);

        // Transport errors must propagate instead of silently claiming `Standard` (#50)!
        let net_err_dir = tempdir().unwrap();
        let net_err1 = ProbeMock {
            inner: LocalStorageBackend::new(net_err_dir.path()).unwrap(),
            fail_overwrite_with_transport: true,
            fail_delete_with_transport: false,
        };
        assert!(matches!(
            run_worm_probe(&net_err1, "DB2Worm", Duration::ZERO).await,
            Err(StorageError::Smb(_))
        ));
        let net_err2 = ProbeMock {
            inner: LocalStorageBackend::new(net_err_dir.path()).unwrap(),
            fail_overwrite_with_transport: false,
            fail_delete_with_transport: true,
        };
        assert!(matches!(
            run_worm_probe(&net_err2, "DB2Worm", Duration::ZERO).await,
            Err(StorageError::Smb(_))
        ));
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
    fn s3_sigv4_endpoint_https_and_namespaced_xml_parser_work_deterministically() {
        use chrono::TimeZone;

        // HTTPS enforcement & base-path preservation without double-encoding (#43, #120)
        let parsed = parse_s3_endpoint("https://nas.local:9000/s3-gw/", false).unwrap();
        assert_eq!(parsed.origin, "https://nas.local:9000");
        assert_eq!(parsed.host_header, "nas.local:9000");
        assert_eq!(parsed.base_path, "/s3-gw");
        let parsed_enc = parse_s3_endpoint("https://nas.local:9000/my%20gw/", false).unwrap();
        assert_eq!(parsed_enc.base_path, "/my%20gw");
        assert!(parse_s3_endpoint("https://nas.local:9000/a/../b", false).is_ok()); // Url normalizes `..` before path()
        assert!(parse_s3_endpoint("http://nas.local:9000", false).is_err());
        assert!(parse_s3_endpoint("http://nas.local:9000", true).is_ok());
        assert!(parse_s3_endpoint("ftp://nas.local", true).is_err());
        assert!(parse_s3_endpoint("https://nas.local/?q=1", false).is_err());

        // Dynamic S3 multipart sizing scales past 10,000 * 8 MiB and rejects > 5 TiB (#120)
        assert_eq!(
            compute_effective_part_size(50 * GIB, DEFAULT_S3_MULTIPART_PART_BYTES).unwrap(),
            DEFAULT_S3_MULTIPART_PART_BYTES
        );
        assert!(
            compute_effective_part_size(200 * GIB, DEFAULT_S3_MULTIPART_PART_BYTES).unwrap()
                >= (200 * GIB).div_ceil(10_000) as usize
        );
        assert!(
            compute_effective_part_size(6 * 1024 * GIB, DEFAULT_S3_MULTIPART_PART_BYTES).is_err()
        );

        // HTTP 200 XML `<Error>` detection (#120)
        assert!(matches!(
            check_s3_xml_error(
                "S3 CopyObject",
                "a.7z",
                "<Error><Code>AccessDenied</Code><Message>WORM</Message></Error>"
            ),
            Err(StorageError::AccessDenied { .. })
        ));
        assert!(matches!(
            check_s3_xml_error(
                "S3 CopyObject",
                "a.7z",
                "<Error><Code>InternalError</Code><Message>retry</Message></Error>"
            ),
            Err(StorageError::Smb(_))
        ));
        assert!(
            check_s3_xml_error(
                "S3 CopyObject",
                "a.7z",
                "<CopyObjectResult><ETag>\"ok\"</ETag></CopyObjectResult>"
            )
            .is_ok()
        );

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
            // Duplicate key with different case must deduplicate cleanly (#43)
            (
                "X-Amz-Object-Lock-Mode".to_string(),
                "COMPLIANCE".to_string(),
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
        assert_eq!(auth.matches("x-amz-object-lock-mode").count(), 1);
        assert!(auth.contains("Signature="));
        assert_eq!(S3ObjectLockMode::Governance.as_header_value(), "GOVERNANCE");

        // RFC 3986 path segment percent encoding & quick-xml namespace/entity handling (#43)
        assert_eq!(
            rfc3986_percent_encode("DB2WORM/eazy business/FULL/"),
            "DB2WORM%2Feazy%20business%2FFULL%2F"
        );
        assert_eq!(
            rfc3986_percent_encode_path("DB2WORM/eazy business/a+b.7z"),
            "DB2WORM/eazy%20business/a%2Bb.7z"
        );
        // Namespaced XML, double-escaped `&amp;lt;` (must stay `&lt;`, NOT `<`), numeric `&#39;`, and out-of-prefix keys!
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<s3:ListBucketResult xmlns:s3="http://s3.amazonaws.com/doc/2006-03-01/">
  <s3:IsTruncated>true</s3:IsTruncated>
  <s3:NextContinuationToken>tok/2&amp;lt;&#39;next</s3:NextContinuationToken>
  <s3:CommonPrefixes><s3:Prefix>DB2WORM/eazybusiness/</s3:Prefix></s3:CommonPrefixes>
  <s3:CommonPrefixes><s3:Prefix>OTHER/ignored/</s3:Prefix></s3:CommonPrefixes>
  <s3:Contents attr="1"><s3:Key>DB2WORM/probe&amp;lt;.txt</s3:Key><s3:Size>42</s3:Size><s3:LastModified>2026-12-16T12:00:00Z</s3:LastModified></s3:Contents>
  <s3:Contents><s3:Key>OTHER/outside.txt</s3:Key><s3:Size>10</s3:Size></s3:Contents>
  <s3:Contents><s3:Key>DB2WORM/eazybusiness/FULL/a.7z</s3:Key><s3:Size>999</s3:Size></s3:Contents>
</s3:ListBucketResult>"#;
        let page = parse_list_objects_v2_xml(xml, "DB2WORM/").unwrap();
        assert_eq!(
            page.next_continuation_token.as_deref(),
            Some("tok/2&lt;'next")
        );
        assert_eq!(page.entries.len(), 2);
        assert!(page.entries[0].is_dir && page.entries[0].name == "eazybusiness");
        assert!(
            !page.entries[1].is_dir
                && page.entries[1].name == "probe&lt;.txt"
                && page.entries[1].size_bytes == 42
                && page.entries[1].modified_at_utc.is_some()
        );
        // Truncated ListObjectsV2 without NextContinuationToken or malformed XML must error (#120)
        assert!(
            parse_list_objects_v2_xml(
                "<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>",
                ""
            )
            .is_err()
        );
        assert!(parse_list_objects_v2_xml("<ListBucketResult><Broken>", "").is_err());

        let versions_xml = r#"<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
            <Version><Key>backups/a.7z</Key><VersionId>v1</VersionId></Version>
            <Version><Key>backups/a.7z</Key><VersionId>null</VersionId></Version>
            <DeleteMarker><Key>backups/a.7z</Key><VersionId>dm2</VersionId></DeleteMarker>
            <Version><Key>backups/other.7z</Key><VersionId>v9</VersionId></Version>
        </ListVersionsResult>"#;
        let versions = parse_list_object_versions_xml(versions_xml, "backups/a.7z").unwrap();
        assert_eq!(versions.len(), 2);
        assert!(!versions[0].is_delete_marker && versions[0].version_id == "v1");
        assert!(versions[1].is_delete_marker && versions[1].version_id == "dm2");
    }

    #[tokio::test]
    async fn s3_object_lock_multipart_checksum_versioning_and_governance_cap_against_mock_server() {
        use std::collections::{BTreeMap, BTreeSet};
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        #[derive(Clone)]
        struct MockVersion {
            version_id: String,
            data: Vec<u8>,
            lock_mode: Option<String>,
            retain_until: Option<String>,
        }

        struct MockMultipart {
            key: String,
            lock_mode: Option<String>,
            retain_until: Option<String>,
            parts: BTreeMap<usize, Vec<u8>>,
        }

        #[derive(Default)]
        struct MockS3State {
            versions: BTreeMap<String, Vec<MockVersion>>,
            multiparts: BTreeMap<String, MockMultipart>,
            aborted_uploads: Vec<String>,
            next_id: usize,
            fail_part_number: Option<usize>,
        }

        let state = Arc::new(Mutex::new(MockS3State::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_state = Arc::clone(&state);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&srv_state);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = head.lines();
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("/");
                    let mut content_len = 0usize;
                    let mut lock_mode: Option<String> = None;
                    let mut retain_until: Option<String> = None;
                    let mut checksum_sha256: Option<String> = None;
                    let mut if_none_match: Option<String> = None;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vv = v.trim().to_string();
                            match kl.as_str() {
                                "content-length" => content_len = vv.parse().unwrap_or(0),
                                "x-amz-object-lock-mode" => lock_mode = Some(vv),
                                "x-amz-object-lock-retain-until-date" => retain_until = Some(vv),
                                "x-amz-checksum-sha256" => checksum_sha256 = Some(vv),
                                "if-none-match" => if_none_match = Some(vv),
                                _ => {}
                            }
                        }
                    }
                    while buf.len() < header_end + content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = buf[header_end..header_end + content_len].to_vec();
                    let (path, query) = target.split_once('?').unwrap_or((target, ""));
                    // Support endpoint base path `/s3-gw/test-bucket/...` (#43)
                    let stripped_base = path.strip_prefix("/s3-gw").unwrap_or(path);
                    let key = stripped_base
                        .strip_prefix("/test-bucket/")
                        .unwrap_or("")
                        .to_string();

                    let query_param = |name: &str| -> Option<String> {
                        query.split('&').find_map(|p| {
                            let (k, v) = p.split_once('=').unwrap_or((p, ""));
                            (k == name).then(|| v.replace("%2F", "/"))
                        })
                    };

                    let resp: Vec<u8> = match method {
                        "POST" if query.contains("uploads") => {
                            let mut guard = st.lock().unwrap();
                            guard.next_id += 1;
                            let uid = format!("up-{}", guard.next_id);
                            guard.multiparts.insert(
                                uid.clone(),
                                MockMultipart {
                                    key,
                                    lock_mode,
                                    retain_until,
                                    parts: BTreeMap::new(),
                                },
                            );
                            let xml = format!(
                                "<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"
                            );
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                                xml.len()
                            )
                            .into_bytes()
                        }
                        "POST" if query_param("uploadId").is_some() => {
                            let uid = query_param("uploadId").unwrap();
                            let mut guard = st.lock().unwrap();
                            let mp = guard.multiparts.remove(&uid).unwrap();
                            let mut combined = Vec::new();
                            for part_bytes in mp.parts.values() {
                                combined.extend_from_slice(part_bytes);
                            }
                            guard.next_id += 1;
                            let vid = format!("v-{}", guard.next_id);
                            guard.versions.entry(mp.key).or_default().push(MockVersion {
                                version_id: vid.clone(),
                                data: combined,
                                lock_mode: mp.lock_mode,
                                retain_until: mp.retain_until,
                            });
                            let xml = "<CompleteMultipartUploadResult><ETag>\"mp\"</ETag></CompleteMultipartUploadResult>";
                            format!(
                                "HTTP/1.1 200 OK\r\nx-amz-version-id: {vid}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                                xml.len()
                            )
                            .into_bytes()
                        }
                        "PUT" if query_param("uploadId").is_some() => {
                            let uid = query_param("uploadId").unwrap();
                            let pnum: usize = query_param("partNumber").unwrap().parse().unwrap();
                            // Strictly assert valid `x-amz-checksum-sha256` on every part (#26)
                            let (_, expected_b64) = sha256_hex_and_base64(&body);
                            assert_eq!(checksum_sha256.as_deref(), Some(expected_b64.as_str()));
                            let mut guard = st.lock().unwrap();
                            if guard.fail_part_number == Some(pnum) {
                                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            } else {
                                guard
                                    .multiparts
                                    .get_mut(&uid)
                                    .unwrap()
                                    .parts
                                    .insert(pnum, body);
                                format!(
                                    "HTTP/1.1 200 OK\r\nETag: \"p{pnum}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                )
                                .into_bytes()
                            }
                        }
                        "PUT" => {
                            // Strictly assert AWS Object Lock checksum header on locked PUTs (#26)!
                            if lock_mode.is_some() {
                                let (_, expected_b64) = sha256_hex_and_base64(&body);
                                assert_eq!(checksum_sha256.as_deref(), Some(expected_b64.as_str()));
                            }
                            let mut guard = st.lock().unwrap();
                            if if_none_match.as_deref() == Some("*")
                                && guard.versions.get(&key).is_some_and(|v| !v.is_empty())
                            {
                                b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            } else {
                                guard.next_id += 1;
                                let vid = format!("v-{}", guard.next_id);
                                guard.versions.entry(key).or_default().push(MockVersion {
                                    version_id: vid.clone(),
                                    data: body,
                                    lock_mode,
                                    retain_until,
                                });
                                format!(
                                    "HTTP/1.1 200 OK\r\nx-amz-version-id: {vid}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                )
                                .into_bytes()
                            }
                        }
                        "HEAD" => {
                            let guard = st.lock().unwrap();
                            if let Some(obj) = guard.versions.get(&key).and_then(|v| v.last()) {
                                let mut extra = format!("x-amz-version-id: {}\r\n", obj.version_id);
                                if let Some(m) = &obj.lock_mode {
                                    extra.push_str(&format!("x-amz-object-lock-mode: {m}\r\n"));
                                }
                                if let Some(u) = &obj.retain_until {
                                    extra.push_str(&format!(
                                        "x-amz-object-lock-retain-until-date: {u}\r\n"
                                    ));
                                }
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
                                    obj.data.len()
                                )
                                .into_bytes()
                            } else {
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            }
                        }
                        "GET" if stripped_base == "/test-bucket" && query.contains("versions") => {
                            let prefix = query_param("prefix").unwrap_or_default();
                            let guard = st.lock().unwrap();
                            let mut xml = String::from("<ListVersionsResult>");
                            for (k, list) in &guard.versions {
                                if k.starts_with(&prefix) {
                                    for v in list {
                                        xml.push_str(&format!(
                                            "<Version><Key>{k}</Key><VersionId>{}</VersionId></Version>",
                                            v.version_id
                                        ));
                                    }
                                }
                            }
                            xml.push_str("</ListVersionsResult>");
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                                xml.len()
                            )
                            .into_bytes()
                        }
                        "GET" if stripped_base == "/test-bucket" => {
                            let prefix = query_param("prefix").unwrap_or_default();
                            let guard = st.lock().unwrap();
                            let mut dirs = BTreeSet::new();
                            let mut files = Vec::new();
                            for (k, list) in &guard.versions {
                                let obj = list.last().unwrap();
                                if let Some(rest) = k.strip_prefix(&prefix) {
                                    if let Some((dir, _)) = rest.split_once('/') {
                                        dirs.insert(format!("{prefix}{dir}/"));
                                    } else {
                                        files.push((k.clone(), obj.data.len()));
                                    }
                                }
                            }
                            let mut xml =
                                String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                            for d in dirs {
                                xml.push_str(&format!(
                                    "<CommonPrefixes><Prefix>{d}</Prefix></CommonPrefixes>"
                                ));
                            }
                            for (k, len) in files {
                                xml.push_str(&format!(
                                    "<Contents><Key>{k}</Key><Size>{len}</Size></Contents>"
                                ));
                            }
                            xml.push_str("</ListBucketResult>");
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                                xml.len()
                            )
                            .into_bytes()
                        }
                        "GET" => {
                            let guard = st.lock().unwrap();
                            if let Some(obj) = guard.versions.get(&key).and_then(|v| v.last()) {
                                let mut out = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    obj.data.len()
                                )
                                .into_bytes();
                                out.extend_from_slice(&obj.data);
                                out
                            } else {
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            }
                        }
                        "DELETE" if query_param("uploadId").is_some() => {
                            let uid = query_param("uploadId").unwrap();
                            let mut guard = st.lock().unwrap();
                            guard.multiparts.remove(&uid);
                            guard.aborted_uploads.push(uid);
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_vec()
                        }
                        _ => {
                            let target_vid = query_param("versionId").unwrap();
                            let mut guard = st.lock().unwrap();
                            let list = guard.versions.get_mut(&key).unwrap();
                            let pos = list
                                .iter()
                                .position(|v| v.version_id == target_vid)
                                .unwrap();
                            if list[pos].lock_mode.is_some() {
                                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            } else {
                                list.remove(pos);
                                if list.is_empty() {
                                    guard.versions.remove(&key);
                                }
                                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    .to_vec()
                            }
                        }
                    };
                    let _ = sock.write_all(&resp).await;
                });
            }
        });

        let staging = tempdir().unwrap();
        // Multi-part payload (> 1024 B part_size -> 3 parts!) verifying #26, #27, #28, #43!
        let archive = staging.path().join("s3_multipart.7z");
        let payload: Vec<u8> = (0..2600u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&archive, &payload).unwrap();
        let manifest = sample_manifest(&archive, "eazybusiness_FULL_s3.7z");

        // Endpoint includes base path `/s3-gw` (#43) and small part size (1024 B) to exercise real Multipart Upload (#27).
        let backend = S3ObjectLockBackend::new(S3Config {
            endpoint: format!("http://{addr}/s3-gw"),
            region: "eu-central-1".to_string(),
            bucket: "test-bucket".to_string(),
            prefix: "backups".to_string(),
            access_key_id: "AKIATEST".to_string(),
            secret_access_key: SecretString::new("super-secret"),
            object_lock_mode: Some(S3ObjectLockMode::Compliance),
            retention_days: 30,
            allow_insecure_http: true,
            multipart_part_size_bytes: 1024,
        })
        .unwrap();
        assert!(backend.supports_atomic_direct_put());

        let outcome = upload_backup_atomic(&backend, "DB2WORM", &archive, &manifest)
            .await
            .unwrap();
        assert_eq!(outcome.stuck_part_files, 0);

        // Zero `.part` versions should exist on S3 because Multipart Upload published directly (#28)!
        {
            let guard = state.lock().unwrap();
            assert!(!guard.versions.keys().any(|k| k.ends_with(".part")));
        }

        // Streaming download matches exact bytes (#27)
        let dl_file = staging.path().join("s3_downloaded.7z");
        let dl_len = backend
            .read_file_to_local(&outcome.archive_rel_path, &dl_file)
            .await
            .unwrap();
        assert_eq!(dl_len, payload.len() as u64);
        assert_eq!(std::fs::read(&dl_file).unwrap(), payload);

        // HEAD Object Lock verification MUST confirm WormProtectionLevel::Verified for COMPLIANCE!
        let lock_status = backend
            .verify_object_lock(&outcome.archive_rel_path)
            .await
            .unwrap();
        assert_eq!(lock_status.mode, Some(S3ObjectLockMode::Compliance));
        assert_eq!(lock_status.level, WormProtectionLevel::Verified);

        // Versioned DELETE on Compliance-locked object MUST pass versionId and receive 403 AccessDenied (#28)!
        assert!(matches!(
            backend.delete_file(&outcome.archive_rel_path).await,
            Err(StorageError::AccessDenied { .. })
        ));
        // Duplicate PUT with `If-None-Match: *` returns AlreadyExists; missing key returns NotFound
        assert!(matches!(
            backend
                .write_bytes(&outcome.manifest_rel_path, b"dup")
                .await,
            Err(StorageError::AlreadyExists(_))
        ));
        assert!(matches!(
            backend.read_bytes("DB2WORM/missing.7z").await,
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            backend.delete_file("DB2WORM/missing.7z").await,
            Err(StorageError::NotFound(_))
        ));

        // GOVERNANCE mode must cap at `WormProtectionLevel::Configured`, NEVER `Verified` (#28/#43)!
        let gov_backend = S3ObjectLockBackend::new(S3Config {
            endpoint: format!("http://{addr}/s3-gw"),
            region: "eu-central-1".to_string(),
            bucket: "test-bucket".to_string(),
            prefix: "backups".to_string(),
            access_key_id: "AKIATEST".to_string(),
            secret_access_key: SecretString::new("super-secret"),
            object_lock_mode: Some(S3ObjectLockMode::Governance),
            retention_days: 30,
            allow_insecure_http: true,
            multipart_part_size_bytes: 1024,
        })
        .unwrap();
        gov_backend
            .write_bytes("DB2WORM/gov.txt", b"gov")
            .await
            .unwrap();
        let gov_lock = gov_backend
            .verify_object_lock("DB2WORM/gov.txt")
            .await
            .unwrap();
        assert_eq!(gov_lock.mode, Some(S3ObjectLockMode::Governance));
        assert_eq!(gov_lock.level, WormProtectionLevel::Configured);

        // Unlocked object with multiple versions: `delete_all_versions` truly reclaims all versions (#28)!
        let unlocked_backend = S3ObjectLockBackend::new(S3Config {
            endpoint: format!("http://{addr}/s3-gw"),
            region: "eu-central-1".to_string(),
            bucket: "test-bucket".to_string(),
            prefix: "backups".to_string(),
            access_key_id: "AKIATEST".to_string(),
            secret_access_key: SecretString::new("super-secret"),
            object_lock_mode: None,
            retention_days: 0,
            allow_insecure_http: true,
            multipart_part_size_bytes: 1024,
        })
        .unwrap();
        // `overwrite_existing` on missing key must return NotFound (never create a locked object, #120)!
        assert!(matches!(
            unlocked_backend
                .overwrite_existing("DB2WORM/reclaim.bin", b"v1")
                .await,
            Err(StorageError::NotFound(_))
        ));
        unlocked_backend
            .write_bytes("DB2WORM/reclaim.bin", b"v1")
            .await
            .unwrap();
        unlocked_backend
            .overwrite_existing("DB2WORM/reclaim.bin", b"v2")
            .await
            .unwrap();
        assert_eq!(
            unlocked_backend
                .delete_all_versions("DB2WORM/reclaim.bin")
                .await
                .unwrap(),
            2
        );
        assert!(
            unlocked_backend
                .list_object_versions("DB2WORM/reclaim.bin")
                .await
                .unwrap()
                .is_empty()
        );

        // Multipart checksum mismatch MUST abort upload BEFORE CompleteMultipartUpload (#120)!
        let bad_sha = "0".repeat(64);
        assert!(matches!(
            backend
                .write_file_from_local_checked(
                    &archive,
                    "DB2WORM/eazybusiness/FULL/bad_sha.7z",
                    Some(&bad_sha),
                )
                .await,
            Err(StorageError::RemoteChecksumMismatch { .. })
        ));
        assert_eq!(state.lock().unwrap().aborted_uploads.len(), 1);
        assert_eq!(
            backend
                .file_size("DB2WORM/eazybusiness/FULL/bad_sha.7z")
                .await
                .unwrap(),
            None
        );

        // Interrupted multipart upload MUST call AbortMultipartUpload (#27)!
        state.lock().unwrap().fail_part_number = Some(2);
        let fail_err = backend
            .write_file_from_local(&archive, "DB2WORM/eazybusiness/FULL/aborted_mp.7z")
            .await;
        assert!(fail_err.is_err());
        assert_eq!(state.lock().unwrap().aborted_uploads.len(), 2);
        state.lock().unwrap().fail_part_number = None;

        // `read_bytes_capped` enforces cap on S3 GET (#120)
        assert!(matches!(
            backend
                .read_bytes_capped(&outcome.archive_rel_path, 16)
                .await,
            Err(StorageError::RemoteManifestInvalid { .. })
        ));

        // Corrupt/non-UTF-8/filename-mismatched manifests MUST NOT abort `reconstruct_manifests_in_dir` (#120)!
        unlocked_backend
            .write_bytes("DB2WORM/eazybusiness/FULL/corrupt.manifest.json", b"{bad")
            .await
            .unwrap();
        unlocked_backend
            .write_bytes(
                "DB2WORM/eazybusiness/FULL/bad_utf8.manifest.json",
                &[0xFF, 0xFE],
            )
            .await
            .unwrap();

        // ListObjectsV2 + zero-SQLite manifest reconstruction MUST find DB directory & healthy manifest!
        let dbs = backend.list_dir("DB2WORM").await.unwrap();
        assert!(dbs.iter().any(|d| d.is_dir && d.name == "eazybusiness"));

        let rebuilt = reconstruct_manifests_in_dir(&backend, "DB2WORM/eazybusiness/FULL")
            .await
            .unwrap();
        assert_eq!(rebuilt.len(), 1);
        assert_eq!(rebuilt[0], manifest);

        server.abort();
    }
}
