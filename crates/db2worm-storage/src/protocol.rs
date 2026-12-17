use std::collections::HashMap;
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

fn active_part_registry() -> &'static Mutex<HashMap<String, usize>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

struct ActivePartGuard {
    rel_path: String,
}

impl ActivePartGuard {
    fn register(rel_path: String) -> Self {
        if let Ok(mut guard) = active_part_registry().lock() {
            *guard.entry(rel_path.clone()).or_insert(0) += 1;
        }
        Self { rel_path }
    }
}

impl Drop for ActivePartGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = active_part_registry().lock()
            && let Some(count) = guard.get_mut(&self.rel_path)
        {
            if *count <= 1 {
                guard.remove(&self.rel_path);
            } else {
                *count -= 1;
            }
        }
    }
}

fn is_active_part(rel_path: &str) -> bool {
    active_part_registry()
        .lock()
        .is_ok_and(|guard| guard.contains_key(rel_path))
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
    /// When `true` (default), publish under `<subdir>/<db>/<TIER>/`; when `false`, publish flat under `<subdir>/<TIER>/` (#115).
    pub subfolder_per_database: bool,
}

impl Default for UploadOptions {
    fn default() -> Self {
        Self {
            part_stale_age: Duration::from_secs(DEFAULT_PART_STALE_AGE_SECS),
            max_stuck_part_count: MAX_STUCK_PART_FILES,
            max_stuck_part_bytes: DEFAULT_MAX_STUCK_PART_BYTES,
            override_stuck_part_breaker: false,
            verify_remote_content: true,
            subfolder_per_database: true,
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
    let kind_dir = manifest.backup_kind.as_str();
    let target_dir = if options.subfolder_per_database {
        let db_dir = sanitize_identifier(&manifest.database_name);
        join_rel(&join_rel(&clean_base, &db_dir), kind_dir)
    } else {
        join_rel(&clean_base, kind_dir)
    };

    backend.ensure_dir(&target_dir).await?;

    let (cleaned_part_files, stuck_part_files, stuck_part_bytes) =
        if backend.supports_atomic_direct_put() {
            // Direct-put stores (e.g. S3 single PUT / Multipart Upload) never create `.part` files;
            // skipping directory pagination avoids an unnecessary ListObjectsV2 round-trip per backup (#120).
            (0, 0, 0)
        } else {
            cleanup_leftover_parts(backend, &target_dir, options.part_stale_age, Utc::now()).await?
        };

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
        // S3 single PUT / Multipart Upload is natively atomic: publish directly without creating `.part` garbage (#27/#28),
        // verifying the transmitted byte stream against `manifest.archive_sha256` before finalizing (#120).
        backend
            .write_file_from_local_checked(
                local_archive_path,
                &archive_rel,
                Some(&manifest.archive_sha256),
            )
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
            if !matches!(err, StorageError::AlreadyExists(_)) {
                let _ = backend.delete_file(&part_rel).await;
            }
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
            if !matches!(err, StorageError::AlreadyExists(_)) {
                let _ = backend.delete_file(&manifest_part_rel).await;
            }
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

    let raw_manifest = backend
        .read_bytes_capped(manifest_rel, MAX_REMOTE_MANIFEST_BYTES)
        .await?;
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
    if stale_age.is_zero() {
        return false;
    }
    let Some(mtime) = modified_at_utc else {
        return false;
    };
    // Treat slightly future NAS timestamps (forward clock skew) as fresh so in-flight `.part`
    // uploads on another host are never deleted prematurely (#120).
    if mtime >= now_utc {
        return true;
    }
    (now_utc - mtime)
        .to_std()
        .is_ok_and(|elapsed| elapsed < stale_age)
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
/// Fault-tolerant (#120): skips oversized, non-UTF-8, malformed, or filename-mismatched manifests
/// with a warning so a single corrupt WORM file cannot block disaster recovery of healthy backups.
pub async fn reconstruct_manifests_in_dir(
    backend: &dyn StorageBackend,
    rel_dir: &str,
) -> Result<Vec<BackupManifest>, StorageError> {
    let clean = normalize_rel_path(rel_dir)?;
    let mut manifests = Vec::new();
    let entries = backend.list_dir(&clean).await?;

    for entry in entries {
        if entry.is_dir || !entry.name.ends_with(MANIFEST_FILE_SUFFIX) {
            continue;
        }
        let rel = join_rel(&clean, &entry.name);
        if entry.size_bytes > MAX_REMOTE_MANIFEST_BYTES as u64 {
            warn!(
                path = %rel,
                size = entry.size_bytes,
                "Skipping oversized remote manifest during directory reconstruction"
            );
            continue;
        }
        let raw = match backend
            .read_bytes_capped(&rel, MAX_REMOTE_MANIFEST_BYTES)
            .await
        {
            Ok(bytes) => bytes,
            Err(err) => {
                warn!(path = %rel, error = %err, "Skipping unreadable remote manifest during directory reconstruction");
                continue;
            }
        };
        if validate_manifest_byte_len(raw.len(), &rel).is_err() {
            warn!(path = %rel, size = raw.len(), "Skipping oversized remote manifest payload");
            continue;
        }
        let text = match String::from_utf8(raw) {
            Ok(t) => t,
            Err(err) => {
                warn!(path = %rel, error = %err, "Skipping non-UTF-8 remote manifest during directory reconstruction");
                continue;
            }
        };
        let parsed = match BackupManifest::from_json(&text) {
            Ok(m) => m,
            Err(err) => {
                warn!(path = %rel, error = %err, "Skipping malformed remote manifest during directory reconstruction");
                continue;
            }
        };
        if parsed.manifest_file_name() != entry.name {
            warn!(
                path = %rel,
                expected = %parsed.manifest_file_name(),
                "Skipping manifest whose filename does not match archive_file_name"
            );
            continue;
        }
        manifests.push(parsed);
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
        // Forward NAS clock skew must be treated as fresh when grace > 0, and stale when grace == 0 (#120).
        assert!(is_part_fresh(
            Some(mtime + chrono::Duration::seconds(10)),
            grace,
            mtime
        ));
        assert!(is_part_fresh(Some(mtime), grace, mtime));
        assert!(!is_part_fresh(
            Some(mtime + chrono::Duration::seconds(10)),
            Duration::ZERO,
            mtime
        ));

        // Refcounted ActivePartGuard must stay active until ALL overlapping guards drop (#120).
        let ref_key = "DB2WORM/refcount/FULL/overlap.7z.part".to_string();
        assert!(!is_active_part(&ref_key));
        let g1 = ActivePartGuard::register(ref_key.clone());
        let g2 = ActivePartGuard::register(ref_key.clone());
        assert!(is_active_part(&ref_key));
        drop(g1);
        assert!(is_active_part(&ref_key));
        drop(g2);
        assert!(!is_active_part(&ref_key));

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

        // Flat layout (`subfolder_per_database = false`) publishes directly under `<subdir>/<TIER>/` (#115).
        let flat_opts = UploadOptions {
            subfolder_per_database: false,
            ..Default::default()
        };
        let flat_outcome =
            upload_backup_atomic_with_options(&ok_s3, "DB2WORM", &src_file, &s3_m, &flat_opts)
                .await
                .unwrap();
        assert_eq!(
            flat_outcome.archive_rel_path,
            format!("DB2WORM/FULL/{}", s3_m.archive_file_name)
        );
    }

    #[tokio::test]
    async fn part_cleanup_on_write_error_and_reconstruct_filters_kill_mutants() {
        use std::sync::Mutex;

        use crate::RemoteEntry;

        // Direct test of `temp_download_path` with nested dir vs bare filename (kills backend.rs mutants)
        let nested_tmp = crate::backend::temp_download_path(Path::new("nested/dir/dump.7z"));
        assert_eq!(nested_tmp.parent(), Some(Path::new("nested/dir")));
        let bare_tmp = crate::backend::temp_download_path(Path::new("dump.7z"));
        assert_eq!(bare_tmp.parent(), Some(Path::new("")));
        assert!(
            bare_tmp
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".dump.7z.dl.")
        );

        #[derive(Clone, Copy)]
        enum FailMode {
            ArchiveAlreadyExists,
            ArchiveIo,
            ManifestAlreadyExists,
            ManifestIo,
        }

        struct FaultBackend {
            inner: LocalStorageBackend,
            mode: FailMode,
            deleted: Mutex<Vec<String>>,
        }

        #[async_trait::async_trait]
        impl StorageBackend for FaultBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(rel_dir).await
            }
            async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(rel_dir).await
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(rel_path).await
            }
            async fn write_bytes(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError> {
                match self.mode {
                    FailMode::ManifestAlreadyExists => {
                        return Err(StorageError::AlreadyExists(rel_path.to_string()));
                    }
                    FailMode::ManifestIo => {
                        return Err(StorageError::Io(std::io::Error::other("manifest io fail")));
                    }
                    _ => {}
                }
                self.inner.write_bytes(rel_path, data).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &Path,
                rel_path: &str,
            ) -> Result<u64, StorageError> {
                match self.mode {
                    FailMode::ArchiveAlreadyExists => {
                        return Err(StorageError::AlreadyExists(rel_path.to_string()));
                    }
                    FailMode::ArchiveIo => {
                        return Err(StorageError::Io(std::io::Error::other("archive io fail")));
                    }
                    _ => {}
                }
                self.inner.write_file_from_local(local_path, rel_path).await
            }
            async fn overwrite_existing(
                &self,
                rel_path: &str,
                data: &[u8],
            ) -> Result<(), StorageError> {
                self.inner.overwrite_existing(rel_path, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(rel_path).await
            }
            async fn rename_no_replace(
                &self,
                from_rel: &str,
                to_rel: &str,
            ) -> Result<(), StorageError> {
                self.inner.rename_no_replace(from_rel, to_rel).await
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                self.deleted.lock().unwrap().push(rel_path.to_string());
                let _ = self.inner.delete_file(rel_path).await;
                Ok(())
            }
        }

        let dir = tempdir().unwrap();
        let src = dir.path().join("db.7z");
        std::fs::write(&src, b"payload-bytes").unwrap();
        let (sha, sz) = db2worm_core::sha256_file(&src).unwrap();
        let now = Utc::now();
        let m = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: db2worm_core::BackupId::new(),
            engine: db2worm_core::DatabaseEngine::MsSql,
            database_name: "sales".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "sales_full.7z".to_string(),
            archive_size_bytes: sz,
            archive_sha256: sha,
            original_file_name: "sales.bak".to_string(),
            original_size_bytes: sz,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 1024,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.7".to_string(),
            source_id: None,
            pg_globals_status: None,
        };

        for (i, mode) in [
            FailMode::ArchiveAlreadyExists,
            FailMode::ArchiveIo,
            FailMode::ManifestAlreadyExists,
            FailMode::ManifestIo,
        ]
        .into_iter()
        .enumerate()
        {
            let fb = FaultBackend {
                inner: LocalStorageBackend::new(dir.path().join(format!("b_{i}"))).unwrap(),
                mode,
                deleted: Mutex::new(Vec::new()),
            };
            let res = upload_backup_atomic(&fb, "DB2WORM", &src, &m).await;
            assert!(res.is_err());
            let dels = fb.deleted.lock().unwrap().clone();
            match mode {
                FailMode::ArchiveAlreadyExists | FailMode::ManifestAlreadyExists => {
                    assert!(
                        dels.is_empty(),
                        "AlreadyExists must NEVER delete pre-existing .part file: {dels:?}"
                    );
                }
                FailMode::ArchiveIo | FailMode::ManifestIo => {
                    assert_eq!(
                        dels.len(),
                        1,
                        "non-AlreadyExists write error MUST clean up partial .part file"
                    );
                }
            }
        }

        // Recording mock backend for `reconstruct_manifests_in_dir` (kills `|| -> &&`, `> -> ==`, `> -> >=`)
        let valid_json = m.to_pretty_json().unwrap();
        let exact_pad_len = MAX_REMOTE_MANIFEST_BYTES - valid_json.len();
        let exact_boundary_bytes =
            format!("{valid_json}{}", " ".repeat(exact_pad_len)).into_bytes();
        assert_eq!(exact_boundary_bytes.len(), MAX_REMOTE_MANIFEST_BYTES);

        let mut wrong_name_m = m.clone();
        wrong_name_m.archive_file_name = "other_name.7z".to_string();
        let wrong_name_bytes = wrong_name_m.to_pretty_json().unwrap().into_bytes();

        struct ReconstructMock {
            exact_name: String,
            exact_bytes: Vec<u8>,
            wrong_name_bytes: Vec<u8>,
            read_paths: Mutex<Vec<String>>,
        }

        #[async_trait::async_trait]
        impl StorageBackend for ReconstructMock {
            async fn ensure_dir(&self, _: &str) -> Result<(), StorageError> {
                Ok(())
            }
            async fn write_file_from_local(&self, _: &Path, _: &str) -> Result<u64, StorageError> {
                Ok(0)
            }
            async fn list_dir(&self, _: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                Ok(vec![
                    RemoteEntry {
                        name: "dir_trick.manifest.json".to_string(),
                        is_dir: true,
                        size_bytes: 0,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "sales_full.7z".to_string(),
                        is_dir: false,
                        size_bytes: 128,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "too_big.manifest.json".to_string(),
                        is_dir: false,
                        size_bytes: (MAX_REMOTE_MANIFEST_BYTES + 2) as u64,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "unreadable.manifest.json".to_string(),
                        is_dir: false,
                        size_bytes: 100,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "bad_utf8.manifest.json".to_string(),
                        is_dir: false,
                        size_bytes: 4,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "bad_json.manifest.json".to_string(),
                        is_dir: false,
                        size_bytes: 4,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "mismatch.manifest.json".to_string(),
                        is_dir: false,
                        size_bytes: self.wrong_name_bytes.len() as u64,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: self.exact_name.clone(),
                        is_dir: false,
                        size_bytes: MAX_REMOTE_MANIFEST_BYTES as u64,
                        modified_at_utc: None,
                    },
                ])
            }
            async fn file_size(&self, _: &str) -> Result<Option<u64>, StorageError> {
                Ok(None)
            }
            async fn write_bytes(&self, _: &str, _: &[u8]) -> Result<(), StorageError> {
                Ok(())
            }
            async fn overwrite_existing(&self, _: &str, _: &[u8]) -> Result<(), StorageError> {
                Ok(())
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.read_paths.lock().unwrap().push(rel_path.to_string());
                if rel_path.ends_with("unreadable.manifest.json") {
                    Err(StorageError::Io(std::io::Error::other("read failed")))
                } else if rel_path.ends_with("bad_utf8.manifest.json") {
                    Ok(vec![0xFF, 0xFE, 0xFD, 0xFC])
                } else if rel_path.ends_with("bad_json.manifest.json") {
                    Ok(b"{bad".to_vec())
                } else if rel_path.ends_with("mismatch.manifest.json") {
                    Ok(self.wrong_name_bytes.clone())
                } else if rel_path.ends_with(&self.exact_name) {
                    Ok(self.exact_bytes.clone())
                } else {
                    panic!("unexpected read_bytes call for filtered entry: {rel_path}");
                }
            }
            async fn rename_no_replace(&self, _: &str, _: &str) -> Result<(), StorageError> {
                Ok(())
            }
            async fn delete_file(&self, _: &str) -> Result<(), StorageError> {
                Ok(())
            }
        }

        let rm = ReconstructMock {
            exact_name: m.manifest_file_name(),
            exact_bytes: exact_boundary_bytes,
            wrong_name_bytes,
            read_paths: Mutex::new(Vec::new()),
        };
        let found = reconstruct_manifests_in_dir(&rm, "DB2WORM/sales/FULL")
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0], m);
        let reads = rm.read_paths.lock().unwrap().clone();
        assert!(
            !reads.iter().any(|p| p.ends_with("dir_trick.manifest.json")
                || p.ends_with("sales_full.7z")
                || p.ends_with("too_big.manifest.json")),
            "filtered dir/non-manifest/oversized entries must never be read: {reads:?}"
        );
    }
}
