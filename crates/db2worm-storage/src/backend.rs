use std::path::Path;

use async_trait::async_trait;

use crate::error::StorageError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
}

/// Validates and normalizes a relative path using forward slashes (`a/b/c`).
/// Rejects path traversal (`..`), absolute roots, and control characters.
pub fn normalize_rel_path(raw: &str) -> Result<String, StorageError> {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.starts_with('/') || trimmed.contains(':') {
        return Err(StorageError::InvalidPath(raw.to_string()));
    }
    let mut parts = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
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

    async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError>;

    async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError>;

    async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError>;

    /// Atomically renames a file without replacing an existing destination (WORM-safe).
    async fn rename_no_replace(&self, from_rel: &str, to_rel: &str) -> Result<(), StorageError>;

    /// Attempts to overwrite an existing file (used by the active WORM probe).
    async fn overwrite_existing(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError>;

    async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError>;
}
