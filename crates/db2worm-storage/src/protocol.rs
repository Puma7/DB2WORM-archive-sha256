use std::path::Path;
use std::time::Duration;

use db2worm_core::{
    BackupId, BackupManifest, MANIFEST_FILE_SUFFIX, MAX_STUCK_PART_FILES, PART_FILE_SUFFIX,
    WormProtectionLevel, sanitize_identifier,
};
use tracing::{info, warn};

use crate::backend::{StorageBackend, join_rel, normalize_rel_path};
use crate::error::StorageError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadOutcome {
    pub archive_rel_path: String,
    pub manifest_rel_path: String,
    pub cleaned_part_files: usize,
    pub stuck_part_files: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WormProbeResult {
    pub probe_rel_path: String,
    pub detected_level: WormProtectionLevel,
    pub overwrite_blocked: bool,
    pub delete_blocked: bool,
    pub note: String,
}

/// Uploads a verified `.7z` archive and its `.manifest.json` using the WORM-safe atomic protocol:
/// 1. Cleanup unlocked leftover `.part` files; trip circuit breaker if `>= MAX_STUCK_PART_FILES` are WORM-locked.
/// 2. Stream upload to `<archive>.part`.
/// 3. Verify remote `.part` byte length matches `manifest.archive_size_bytes`.
/// 4. Atomic rename `<archive>.part` -> `<archive>` (no replace).
/// 5. Atomic upload & rename of `<archive>.manifest.json`.
pub async fn upload_backup_atomic(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    local_archive_path: &Path,
    manifest: &BackupManifest,
) -> Result<UploadOutcome, StorageError> {
    manifest.validate()?;

    let clean_base = normalize_rel_path(base_subdir)?;
    let db_dir = sanitize_identifier(&manifest.database_name);
    let kind_dir = manifest.backup_kind.as_str();
    let target_dir = join_rel(&join_rel(&clean_base, &db_dir), kind_dir);

    backend.ensure_dir(&target_dir).await?;

    // Circuit breaker against WORM-locked leftover `.part` files filling up the NAS.
    let (cleaned_part_files, stuck_part_files) =
        cleanup_leftover_parts(backend, &target_dir).await?;
    if stuck_part_files >= MAX_STUCK_PART_FILES {
        return Err(StorageError::CircuitBreakerTripped {
            dir: target_dir,
            stuck_count: stuck_part_files,
            max_allowed: MAX_STUCK_PART_FILES,
        });
    }

    let part_name = BackupManifest::part_file_name(&manifest.archive_file_name);
    let part_rel = join_rel(&target_dir, &part_name);
    let archive_rel = join_rel(&target_dir, &manifest.archive_file_name);

    backend
        .write_file_from_local(local_archive_path, &part_rel)
        .await?;

    let remote_size = backend.file_size(&part_rel).await?.unwrap_or(0);
    if remote_size != manifest.archive_size_bytes {
        let _ = backend.delete_file(&part_rel).await;
        return Err(StorageError::RemoteSizeMismatch {
            path: part_rel,
            expected: manifest.archive_size_bytes,
            actual: remote_size,
        });
    }

    backend.rename_no_replace(&part_rel, &archive_rel).await?;

    // Manifest is written LAST via `.part` -> rename so a backup is only valid once complete.
    let manifest_json = manifest.to_pretty_json()?;
    let manifest_name = manifest.manifest_file_name();
    let manifest_part_rel = join_rel(&target_dir, &BackupManifest::part_file_name(&manifest_name));
    let manifest_rel = join_rel(&target_dir, &manifest_name);

    backend
        .write_bytes(&manifest_part_rel, manifest_json.as_bytes())
        .await?;
    backend
        .rename_no_replace(&manifest_part_rel, &manifest_rel)
        .await?;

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
    })
}

async fn cleanup_leftover_parts(
    backend: &dyn StorageBackend,
    target_dir: &str,
) -> Result<(usize, usize), StorageError> {
    let entries = backend.list_dir(target_dir).await?;
    let mut cleaned = 0;
    let mut stuck = 0;

    for entry in entries {
        if !entry.is_dir && entry.name.ends_with(PART_FILE_SUFFIX) {
            let rel = join_rel(target_dir, &entry.name);
            match backend.delete_file(&rel).await {
                Ok(()) => cleaned += 1,
                Err(StorageError::AccessDenied { .. }) => {
                    warn!(file = %rel, "Leftover .part file is WORM-locked");
                    stuck += 1;
                }
                Err(StorageError::NotFound(_)) => {}
                Err(other) => return Err(other),
            }
        }
    }

    Ok((cleaned, stuck))
}

/// Active WORM probe: writes a probe file, waits for the NAS Auto-Lock timer,
/// and verifies that both overwriting and deleting fail with `AccessDenied`.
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

    let overwrite_blocked = matches!(
        backend
            .overwrite_existing(&probe_rel, b"tampered-by-probe\n")
            .await,
        Err(StorageError::AccessDenied { .. })
    );

    let delete_blocked = matches!(
        backend.delete_file(&probe_rel).await,
        Err(StorageError::AccessDenied { .. })
    );

    let (detected_level, note) = if overwrite_blocked && delete_blocked {
        (
            WormProtectionLevel::Configured,
            "WORM-Probe bestanden: Überschreiben und Löschen wurden vom Speicher blockiert."
                .to_string(),
        )
    } else {
        (
            WormProtectionLevel::Standard,
            format!(
                "WARNUNG: Speicher verhält sich veränderbar (overwrite_blocked={overwrite_blocked}, delete_blocked={delete_blocked}). WORM-Auto-Lock-Frist oder Freigabe-Einstellung prüfen!"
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
            let text = String::from_utf8_lossy(&raw);
            let parsed = BackupManifest::from_json(&text)?;
            manifests.push(parsed);
        }
    }

    manifests.sort_by_key(|m| m.created_at_utc);
    Ok(manifests)
}
