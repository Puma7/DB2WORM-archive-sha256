use std::collections::HashSet;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use db2worm_core::{
    BackupId, BackupKind, BackupManifest, GIB, MANIFEST_FILE_SUFFIX, MAX_STUCK_PART_FILES,
    PART_FILE_SUFFIX, WormProtectionLevel, sanitize_identifier,
};
use tracing::{info, warn};

use crate::backend::{StorageBackend, join_rel, normalize_rel_path};
use crate::error::StorageError;

/// Default grace period before an unknown `.part` file is treated as abandoned (#16).
pub const DEFAULT_PART_STALE_AGE_SECS: u64 = 3600;
/// Default capacity cap (10 GiB) for locked `.part` files before halting FULL/DIFF tiers (#59).
pub const DEFAULT_MAX_STUCK_PART_BYTES: u64 = 10 * GIB;
/// Maximum allowed `.manifest.json` payload size (4 MiB = 4,194,304 B) to prevent OOM (#105).
pub const MAX_REMOTE_MANIFEST_BYTES: usize = 4_194_304;

fn validate_manifest_byte_len(len: usize, path: &str) -> Result<(), StorageError> {
    if len > MAX_REMOTE_MANIFEST_BYTES {
        return Err(StorageError::RemoteManifestInvalid {
            path: path.to_string(),
            detail: format!("manifest exceeds {MAX_REMOTE_MANIFEST_BYTES} byte safety limit"),
        });
    }
    Ok(())
}

fn active_part_registry() -> &'static Mutex<HashSet<String>> {
    static REGISTRY: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashSet::new()))
}

struct ActivePartGuard {
    rel_path: String,
}

impl ActivePartGuard {
    fn register(rel_path: String) -> Self {
        if let Ok(mut guard) = active_part_registry().lock() {
            guard.insert(rel_path.clone());
        }
        Self { rel_path }
    }
}

impl Drop for ActivePartGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = active_part_registry().lock() {
            guard.remove(&self.rel_path);
        }
    }
}

fn is_active_part(rel_path: &str) -> bool {
    active_part_registry()
        .lock()
        .is_ok_and(|guard| guard.contains(rel_path))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadOptions {
    /// Minimum age before an unregistered `.part` file is eligible for cleanup/counting (#16).
    pub part_stale_age: Duration,
    /// Locked `.part` file count threshold for FULL/DIFF circuit breaker.
    pub max_stuck_part_count: usize,
    /// Locked `.part` capacity threshold for FULL/DIFF circuit breaker (`0` enforces count-only).
    pub max_stuck_part_bytes: u64,
    /// Documented operator override to keep FULL/DIFF uploads running despite old WORM-locked `.part` files (#59).
    pub override_stuck_part_breaker: bool,
    /// Verify remote archive SHA-256 and manifest readability before returning `Ok` (#37).
    pub verify_remote_content: bool,
}

impl Default for UploadOptions {
    fn default() -> Self {
        Self {
            part_stale_age: Duration::from_secs(DEFAULT_PART_STALE_AGE_SECS),
            max_stuck_part_count: MAX_STUCK_PART_FILES,
            max_stuck_part_bytes: DEFAULT_MAX_STUCK_PART_BYTES,
            override_stuck_part_breaker: false,
            verify_remote_content: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadOutcome {
    pub archive_rel_path: String,
    pub manifest_rel_path: String,
    pub cleaned_part_files: usize,
    pub stuck_part_files: usize,
    pub stuck_part_bytes: u64,
    pub stuck_part_warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WormProbeResult {
    pub probe_rel_path: String,
    pub detected_level: WormProtectionLevel,
    pub overwrite_blocked: bool,
    pub delete_blocked: bool,
    pub note: String,
}

/// Uploads a verified `.7z` archive and its `.manifest.json` using the WORM-safe atomic protocol
/// with default production safety options (`UploadOptions::default()`).
pub async fn upload_backup_atomic(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    local_archive_path: &Path,
    manifest: &BackupManifest,
) -> Result<UploadOutcome, StorageError> {
    upload_backup_atomic_with_options(
        backend,
        base_subdir,
        local_archive_path,
        manifest,
        &UploadOptions::default(),
    )
    .await
}

/// Uploads a verified `.7z` archive and its `.manifest.json` with explicit concurrency, breaker,
/// and remote-verification options (#16, #27, #37, #50, #59).
pub async fn upload_backup_atomic_with_options(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    local_archive_path: &Path,
    manifest: &BackupManifest,
    options: &UploadOptions,
) -> Result<UploadOutcome, StorageError> {
    manifest.validate()?;

    let clean_base = normalize_rel_path(base_subdir)?;
    let db_dir = sanitize_identifier(&manifest.database_name);
    let kind_dir = manifest.backup_kind.as_str();
    let target_dir = join_rel(&join_rel(&clean_base, &db_dir), kind_dir);

    backend.ensure_dir(&target_dir).await?;

    let (cleaned_part_files, stuck_part_files, stuck_part_bytes) =
        cleanup_leftover_parts(backend, &target_dir, options.part_stale_age, Utc::now()).await?;

    let mut stuck_part_warning = None;
    let count_exceeded = stuck_part_files >= options.max_stuck_part_count;
    let bytes_exceeded =
        options.max_stuck_part_bytes == 0 || stuck_part_bytes >= options.max_stuck_part_bytes;
    if stuck_part_files > 0 {
        let msg = format!(
            "{stuck_part_files} WORM-locked '.part' file(s) ({stuck_part_bytes} B) present in '{target_dir}'"
        );
        warn!("{msg}");
        stuck_part_warning = Some(msg);
    }

    // Never block LOG backups due to old WORM-locked `.part` leftovers (#59); for FULL/DIFF trip
    // only when both count & capacity thresholds are exceeded and operator override is not set.
    if manifest.backup_kind != BackupKind::Log
        && count_exceeded
        && bytes_exceeded
        && !options.override_stuck_part_breaker
    {
        return Err(StorageError::CircuitBreakerTripped {
            dir: target_dir,
            stuck_count: stuck_part_files,
            stuck_bytes: stuck_part_bytes,
            max_allowed: options.max_stuck_part_count,
        });
    }

    let archive_rel = join_rel(&target_dir, &manifest.archive_file_name);
    let manifest_json = manifest.to_pretty_json()?;
    let manifest_name = manifest.manifest_file_name();
    let manifest_rel = join_rel(&target_dir, &manifest_name);

    if backend.supports_atomic_direct_put() {
        // S3 single PUT / Multipart Upload is natively atomic: publish directly without creating `.part` garbage (#27/#28).
        backend
            .write_file_from_local(local_archive_path, &archive_rel)
            .await?;
        let remote_size = backend.file_size(&archive_rel).await?.unwrap_or(0);
        if remote_size != manifest.archive_size_bytes {
            return Err(StorageError::RemoteSizeMismatch {
                path: archive_rel,
                expected: manifest.archive_size_bytes,
                actual: remote_size,
            });
        }
        backend
            .write_bytes(&manifest_rel, manifest_json.as_bytes())
            .await?;
    } else {
        let part_name = BackupManifest::part_file_name(&manifest.archive_file_name);
        let part_rel = join_rel(&target_dir, &part_name);
        let _archive_part_guard = ActivePartGuard::register(part_rel.clone());

        if let Err(err) = backend
            .write_file_from_local(local_archive_path, &part_rel)
            .await
        {
            let _ = backend.delete_file(&part_rel).await;
            return Err(err);
        }

        let remote_size = backend.file_size(&part_rel).await?.unwrap_or(0);
        if remote_size != manifest.archive_size_bytes {
            let _ = backend.delete_file(&part_rel).await;
            return Err(StorageError::RemoteSizeMismatch {
                path: part_rel,
                expected: manifest.archive_size_bytes,
                actual: remote_size,
            });
        }

        if let Err(err) = backend.rename_no_replace(&part_rel, &archive_rel).await {
            let _ = backend.delete_file(&part_rel).await;
            return Err(err);
        }

        // Manifest is written LAST via `.part` -> rename so a backup is only visible once complete.
        let manifest_part_rel =
            join_rel(&target_dir, &BackupManifest::part_file_name(&manifest_name));
        let _manifest_part_guard = ActivePartGuard::register(manifest_part_rel.clone());

        if let Err(err) = backend
            .write_bytes(&manifest_part_rel, manifest_json.as_bytes())
            .await
        {
            let _ = backend.delete_file(&manifest_part_rel).await;
            return Err(err);
        }
        if let Err(err) = backend
            .rename_no_replace(&manifest_part_rel, &manifest_rel)
            .await
        {
            let _ = backend.delete_file(&manifest_part_rel).await;
            return Err(err);
        }
    }

    // End-to-end remote content verification BEFORE returning Ok (protects local staging cleanup, #37).
    if options.verify_remote_content {
        verify_published_backup(backend, &archive_rel, &manifest_rel, manifest).await?;
    }

    info!(
        archive = %archive_rel,
        manifest = %manifest_rel,
        size = manifest.archive_size_bytes,
        "Atomic WORM-safe backup upload completed"
    );

    Ok(UploadOutcome {
        archive_rel_path: archive_rel,
        manifest_rel_path: manifest_rel,
        cleaned_part_files,
        stuck_part_files,
        stuck_part_bytes,
        stuck_part_warning,
    })
}

async fn verify_published_backup(
    backend: &dyn StorageBackend,
    archive_rel: &str,
    manifest_rel: &str,
    expected: &BackupManifest,
) -> Result<(), StorageError> {
    if backend.supports_server_side_sha256() {
        // S3 already verified x-amz-checksum-sha256 server-side on PUT/UploadPart; avoid doubling
        // backup duration & egress fees by confirming HEAD size + remote manifest integrity (#105).
        let remote_size = backend.file_size(archive_rel).await?.unwrap_or(0);
        if remote_size != expected.archive_size_bytes {
            return Err(StorageError::RemoteSizeMismatch {
                path: archive_rel.to_string(),
                expected: expected.archive_size_bytes,
                actual: remote_size,
            });
        }
    } else {
        let (actual_sha, _) = backend.compute_remote_sha256(archive_rel).await?;
        if !actual_sha.eq_ignore_ascii_case(&expected.archive_sha256) {
            return Err(StorageError::RemoteChecksumMismatch {
                path: archive_rel.to_string(),
                expected: expected.archive_sha256.clone(),
                actual: actual_sha,
            });
        }
    }

    let raw_manifest = backend.read_bytes(manifest_rel).await?;
    validate_manifest_byte_len(raw_manifest.len(), manifest_rel)?;
    let text =
        String::from_utf8(raw_manifest).map_err(|e| StorageError::RemoteManifestInvalid {
            path: manifest_rel.to_string(),
            detail: format!("non-UTF-8 manifest content: {e}"),
        })?;
    let parsed =
        BackupManifest::from_json(&text).map_err(|e| StorageError::RemoteManifestInvalid {
            path: manifest_rel.to_string(),
            detail: e.to_string(),
        })?;
    if parsed.backup_id != expected.backup_id
        || !parsed
            .archive_sha256
            .eq_ignore_ascii_case(&expected.archive_sha256)
    {
        return Err(StorageError::RemoteManifestInvalid {
            path: manifest_rel.to_string(),
            detail: "remote manifest backup_id or archive_sha256 does not match uploaded manifest"
                .to_string(),
        });
    }
    Ok(())
}

fn is_part_fresh(
    modified_at_utc: Option<DateTime<Utc>>,
    stale_age: Duration,
    now_utc: DateTime<Utc>,
) -> bool {
    modified_at_utc
        .and_then(|mtime| (now_utc - mtime).to_std().ok())
        .is_some_and(|elapsed| elapsed < stale_age)
}

async fn cleanup_leftover_parts(
    backend: &dyn StorageBackend,
    target_dir: &str,
    stale_age: Duration,
    now_utc: DateTime<Utc>,
) -> Result<(usize, usize, u64), StorageError> {
    let entries = backend.list_dir(target_dir).await?;
    let mut cleaned = 0;
    let mut stuck = 0;
    let mut stuck_bytes: u64 = 0;

    for entry in entries {
        if entry.is_dir || !entry.name.ends_with(PART_FILE_SUFFIX) {
            continue;
        }
        let rel = join_rel(target_dir, &entry.name);
        // Never touch in-flight uploads owned by a concurrent task or newer than `stale_age` (#16).
        if is_active_part(&rel) || is_part_fresh(entry.modified_at_utc, stale_age, now_utc) {
            continue;
        }

        match backend.delete_file(&rel).await {
            Ok(()) => cleaned += 1,
            Err(StorageError::AccessDenied { .. }) => {
                warn!(file = %rel, size = entry.size_bytes, "Leftover .part file is WORM-locked");
                stuck += 1;
                stuck_bytes = stuck_bytes.saturating_add(entry.size_bytes);
            }
            Err(StorageError::NotFound(_)) => {}
            Err(other) => return Err(other),
        }
    }

    Ok((cleaned, stuck, stuck_bytes))
}

/// Active WORM probe: writes a probe file, waits for the NAS Auto-Lock timer,
/// and verifies that both overwriting and deleting fail with `AccessDenied`.
/// Non-`AccessDenied` transport/IO errors are propagated instead of misreported as `Standard` (#50).
pub async fn run_worm_probe(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    auto_lock_wait: Duration,
) -> Result<WormProbeResult, StorageError> {
    let clean_base = normalize_rel_path(base_subdir)?;
    let probe_dir = join_rel(&clean_base, "_worm_probes");
    backend.ensure_dir(&probe_dir).await?;

    let probe_name = format!("db2worm_probe_{}.txt", BackupId::new());
    let probe_rel = join_rel(&probe_dir, &probe_name);

    backend
        .write_bytes(&probe_rel, b"db2worm active WORM verification probe\n")
        .await?;

    if !auto_lock_wait.is_zero() {
        info!(
            probe = %probe_rel,
            wait_secs = auto_lock_wait.as_secs(),
            "Waiting for NAS WORM Auto-Lock timer before testing immutability"
        );
        tokio::time::sleep(auto_lock_wait).await;
    }

    let overwrite_blocked = match backend
        .overwrite_existing(&probe_rel, b"tampered-by-probe\n")
        .await
    {
        Ok(()) => false,
        Err(StorageError::AccessDenied { .. }) => true,
        Err(other) => return Err(other),
    };

    let delete_blocked = match backend.delete_file(&probe_rel).await {
        Ok(()) => false,
        Err(StorageError::AccessDenied { .. }) => true,
        Err(other) => return Err(other),
    };

    let (detected_level, note) = if overwrite_blocked && delete_blocked {
        (
            WormProtectionLevel::Configured,
            "WORM probe passed: storage blocked both overwrite and deletion.".to_string(),
        )
    } else {
        (
            WormProtectionLevel::Standard,
            format!(
                "WARNING: storage behaved mutably (overwrite_blocked={overwrite_blocked}, delete_blocked={delete_blocked}). Check WORM Auto-Lock timer and share permissions."
            ),
        )
    };

    Ok(WormProbeResult {
        probe_rel_path: probe_rel,
        detected_level,
        overwrite_blocked,
        delete_blocked,
        note,
    })
}

/// Reconstructs all valid `BackupManifest` entries directly from a NAS directory without SQLite.
pub async fn reconstruct_manifests_in_dir(
    backend: &dyn StorageBackend,
    rel_dir: &str,
) -> Result<Vec<BackupManifest>, StorageError> {
    let clean = normalize_rel_path(rel_dir)?;
    let mut manifests = Vec::new();
    let entries = backend.list_dir(&clean).await?;

    for entry in entries {
        if !entry.is_dir && entry.name.ends_with(MANIFEST_FILE_SUFFIX) {
            let rel = join_rel(&clean, &entry.name);
            let raw = backend.read_bytes(&rel).await?;
            validate_manifest_byte_len(raw.len(), &rel)?;
            let text = String::from_utf8_lossy(&raw);
            let parsed = BackupManifest::from_json(&text)?;
            manifests.push(parsed);
        }
    }

    manifests.sort_by_key(|m| m.created_at_utc);
    Ok(manifests)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod protocol_tests {
    use chrono::TimeZone;
    use tempfile::tempdir;

    use super::*;
    use crate::local::LocalStorageBackend;

    #[tokio::test]
    async fn part_freshness_boundary_constants_and_missing_local_file_cleanup() {
        // Kills arithmetic mutants on DEFAULT_MAX_STUCK_PART_BYTES (`10 * GIB`) and manifest size guard (#105).
        assert_eq!(DEFAULT_MAX_STUCK_PART_BYTES, 10 * 1024 * 1024 * 1024);
        assert_eq!(MAX_REMOTE_MANIFEST_BYTES, 4_194_304);
        assert!(validate_manifest_byte_len(MAX_REMOTE_MANIFEST_BYTES, "ok.manifest.json").is_ok());
        assert!(matches!(
            validate_manifest_byte_len(MAX_REMOTE_MANIFEST_BYTES + 1, "big.manifest.json"),
            Err(StorageError::RemoteManifestInvalid { .. })
        ));

        let mtime = Utc.with_ymd_and_hms(2026, 12, 17, 10, 0, 0).unwrap();
        let grace = Duration::from_secs(60);
        // 59s < 60s -> fresh; exact boundary 60s == 60s -> stale (kills `<` -> `<=` mutant!).
        assert!(is_part_fresh(
            Some(mtime),
            grace,
            mtime + chrono::Duration::seconds(59)
        ));
        assert!(!is_part_fresh(
            Some(mtime),
            grace,
            mtime + chrono::Duration::seconds(60)
        ));
        assert!(!is_part_fresh(
            Some(mtime),
            Duration::ZERO,
            mtime + chrono::Duration::seconds(1)
        ));
        assert!(!is_part_fresh(None, grace, mtime));
        assert!(!is_part_fresh(
            Some(mtime + chrono::Duration::seconds(10)),
            grace,
            mtime
        ));

        // Cover upload error cleanup when local source file is missing
        let nas = tempdir().unwrap();
        let local = LocalStorageBackend::new(nas.path()).unwrap();
        let fake_src = nas.path().join("does-not-exist.7z");
        let m = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: db2worm_core::DatabaseEngine::MsSql,
            database_name: "db".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: mtime,
            created_at_epoch: mtime.timestamp(),
            archive_file_name: "db.7z".to_string(),
            archive_size_bytes: 16,
            archive_sha256: "a".repeat(64),
            original_file_name: "db.bak".to_string(),
            original_size_bytes: 32,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
        };
        assert!(
            upload_backup_atomic(&local, "DB2WORM", &fake_src, &m)
                .await
                .is_err()
        );

        // Server-side SHA-256 fast-path skips re-downloading the archive while still enforcing size & manifest checks (#105).
        struct ServerSideShaBackend {
            inner: LocalStorageBackend,
            force_wrong_size: bool,
        }
        #[async_trait::async_trait]
        impl StorageBackend for ServerSideShaBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(rel_dir).await
            }
            async fn list_dir(
                &self,
                rel_dir: &str,
            ) -> Result<Vec<crate::backend::RemoteEntry>, StorageError> {
                self.inner.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &Path,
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
            async fn compute_remote_sha256(
                &self,
                _rel_path: &str,
            ) -> Result<(String, u64), StorageError> {
                panic!(
                    "compute_remote_sha256 must NOT be called when supports_server_side_sha256() is true"
                )
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                if self.force_wrong_size {
                    return Ok(Some(999_999));
                }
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
            fn supports_atomic_direct_put(&self) -> bool {
                true
            }
            fn supports_server_side_sha256(&self) -> bool {
                true
            }
        }

        let s3_dir = tempdir().unwrap();
        let src_file = s3_dir.path().join("src.7z");
        std::fs::write(&src_file, b"server-verified-archive-bytes").unwrap();
        let (sha, sz) = db2worm_core::sha256_file(&src_file).unwrap();
        let mut s3_m = m.clone();
        s3_m.archive_sha256 = sha;
        s3_m.archive_size_bytes = sz;
        let ok_s3 = ServerSideShaBackend {
            inner: LocalStorageBackend::new(s3_dir.path().join("bucket")).unwrap(),
            force_wrong_size: false,
        };
        let outcome = upload_backup_atomic(&ok_s3, "DB2WORM", &src_file, &s3_m)
            .await
            .unwrap();
        verify_published_backup(
            &ok_s3,
            &outcome.archive_rel_path,
            &outcome.manifest_rel_path,
            &s3_m,
        )
        .await
        .unwrap();

        let bad_size_s3 = ServerSideShaBackend {
            inner: LocalStorageBackend::new(s3_dir.path().join("bucket")).unwrap(),
            force_wrong_size: true,
        };
        assert!(matches!(
            verify_published_backup(
                &bad_size_s3,
                &outcome.archive_rel_path,
                &outcome.manifest_rel_path,
                &s3_m
            )
            .await,
            Err(StorageError::RemoteSizeMismatch { .. })
        ));
    }
}
