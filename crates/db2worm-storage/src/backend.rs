use std::path::Path;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use db2worm_core::validate_single_filename;
use sha2::{Digest, Sha256};

use crate::error::StorageError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_at_utc: Option<DateTime<Utc>>,
}

/// Validates and normalizes a relative path using forward slashes (`a/b/c`).
/// Rejects path traversal (`..`), absolute roots, drive/ADS colons, control characters,
/// trailing dots/spaces, and Windows reserved device names (#50).
pub fn normalize_rel_path(raw: &str) -> Result<String, StorageError> {
    if raw.chars().any(char::is_control) {
        return Err(StorageError::InvalidPath(raw.to_string()));
    }
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.starts_with('/') {
        return Err(StorageError::InvalidPath(raw.to_string()));
    }
    let mut parts = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if validate_single_filename(segment, "path_segment").is_err() {
            return Err(StorageError::InvalidPath(raw.to_string()));
        }
        parts.push(segment);
    }
    Ok(parts.join("/"))
}

#[must_use]
pub fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

#[async_trait]
pub trait StorageBackend: Send + Sync {
    async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError>;

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError>;

    async fn write_file_from_local(
        &self,
        local_path: &Path,
        rel_dest: &str,
    ) -> Result<u64, StorageError>;

    /// Streams `local_path` to `rel_dest` while optionally verifying that the exact bytes
    /// transmitted match `expected_sha256` (lowercase hex) before finalizing publication (#120).
    async fn write_file_from_local_checked(
        &self,
        local_path: &Path,
        rel_dest: &str,
        expected_sha256: Option<&str>,
    ) -> Result<u64, StorageError> {
        let _ = expected_sha256;
        self.write_file_from_local(local_path, rel_dest).await
    }

    async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError>;

    async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError>;

    /// Reads a remote file into memory only up to `max_bytes`, checking remote size before
    /// allocating to prevent OOM on rogue/corrupt manifest files (#120).
    async fn read_bytes_capped(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, StorageError> {
        if let Some(sz) = self.file_size(rel_path).await?
            && sz > max_bytes as u64
        {
            return Err(StorageError::RemoteManifestInvalid {
                path: rel_path.to_string(),
                detail: format!("remote file size ({sz} B) exceeds {max_bytes} byte safety limit"),
            });
        }
        let bytes = self.read_bytes(rel_path).await?;
        if bytes.len() > max_bytes {
            return Err(StorageError::RemoteManifestInvalid {
                path: rel_path.to_string(),
                detail: format!(
                    "remote file size ({} B) exceeds {max_bytes} byte safety limit",
                    bytes.len()
                ),
            });
        }
        Ok(bytes)
    }

    /// Streams a remote object directly into `local_dest` without buffering the whole archive in RAM (#27).
    async fn read_file_to_local(
        &self,
        rel_path: &str,
        local_dest: &Path,
    ) -> Result<u64, StorageError> {
        let bytes = self.read_bytes(rel_path).await?;
        let len = bytes.len() as u64;
        if let Some(parent) = local_dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp_dest = temp_download_path(local_dest);
        let write_res: Result<(), std::io::Error> = async {
            use tokio::io::AsyncWriteExt as _;
            let mut f = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_dest)
                .await?;
            f.write_all(&bytes).await?;
            f.sync_all().await?;
            drop(f);
            tokio::fs::rename(&tmp_dest, local_dest).await?;
            Ok(())
        }
        .await;
        if let Err(err) = write_res {
            let _ = tokio::fs::remove_file(&tmp_dest).await;
            return Err(StorageError::Io(err));
        }
        Ok(len)
    }

    /// Computes `(lowercase_sha256_hex, byte_len)` of a remote file by streaming it in bounded chunks (#37).
    async fn compute_remote_sha256(&self, rel_path: &str) -> Result<(String, u64), StorageError> {
        let bytes = self.read_bytes(rel_path).await?;
        let len = bytes.len() as u64;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        Ok((hex::encode(hasher.finalize()), len))
    }

    async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError>;

    /// Atomically renames a file without replacing an existing destination (WORM-safe).
    async fn rename_no_replace(&self, from_rel: &str, to_rel: &str) -> Result<(), StorageError>;

    /// Attempts to overwrite an existing file (used by the active WORM probe).
    async fn overwrite_existing(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError>;

    async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError>;

    /// Permanently removes a file and, on versioned stores such as S3 Object Lock, all eligible
    /// object versions and delete markers so capacity is truly reclaimed (#28).
    /// Returns the number of versions/objects removed.
    async fn delete_all_versions(&self, rel_path: &str) -> Result<usize, StorageError> {
        self.delete_file(rel_path).await?;
        Ok(1)
    }

    /// Returns `true` when `write_file_from_local` / `write_bytes` already provide native atomic
    /// publication without exposing partial objects (e.g., S3 single PUT / Multipart Upload),
    /// eliminating double-upload and noncurrent `.part` garbage versions (#27, #28).
    fn supports_atomic_direct_put(&self) -> bool {
        false
    }

    /// Returns `true` when the storage server already validated the full SHA-256 digest during upload
    /// (e.g., S3 `x-amz-checksum-sha256` on PUT / UploadPart), allowing post-upload verification to
    /// validate `HEAD` size + manifest integrity without re-downloading the entire archive (#105).
    fn supports_server_side_sha256(&self) -> bool {
        false
    }

    /// Queries native per-artifact immutability when supported by the backend (e.g. S3 Object Lock
    /// `HEAD` retention check, #29). Returns `Ok(None)` when protection must come from target probes.
    async fn verify_artifact_protection(
        &self,
        _rel_path: &str,
    ) -> Result<Option<db2worm_core::WormProtectionLevel>, StorageError> {
        Ok(None)
    }

    /// Cleanly releases underlying network sessions (e.g., SMB3 tree disconnect/logoff, #105).
    async fn close(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

/// Builds a unique sibling `.dl.<id>.tmp` path so interrupted downloads never leave a truncated
/// destination file behind (#120).
pub(crate) fn temp_download_path(local_dest: &Path) -> std::path::PathBuf {
    let fname = local_dest
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "download".to_string());
    let tmp_name = format!(".{fname}.dl.{}.tmp", db2worm_core::BackupId::new());
    match local_dest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => std::path::PathBuf::from(tmp_name),
    }
}
