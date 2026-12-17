use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use async_trait::async_trait;

use crate::backend::{RemoteEntry, StorageBackend, normalize_rel_path};
use crate::error::StorageError;

/// Local filesystem storage backend for local backups and automated WORM/chaos tests.
#[derive(Debug)]
pub struct LocalStorageBackend {
    root: PathBuf,
    /// Optional simulated WORM lock set (relative paths that reject overwrite/rename/delete).
    locked_paths: Mutex<HashSet<String>>,
    /// If true, any file becomes WORM-locked immediately upon `lock_all_existing()`.
    auto_lock_on_write: bool,
}

impl LocalStorageBackend {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        Ok(Self {
            root,
            locked_paths: Mutex::new(HashSet::new()),
            auto_lock_on_write: false,
        })
    }

    /// Creates a test backend that simulates WORM locking on files after write.
    pub fn new_simulated_worm(root: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let mut backend = Self::new(root)?;
        backend.auto_lock_on_write = true;
        Ok(backend)
    }

    pub fn lock_path(&self, rel_path: &str) -> Result<(), StorageError> {
        let norm = normalize_rel_path(rel_path)?;
        if let Ok(mut guard) = self.locked_paths.lock() {
            guard.insert(norm);
        }
        Ok(())
    }

    fn is_locked(&self, norm_path: &str) -> bool {
        self.locked_paths
            .lock()
            .is_ok_and(|guard| guard.contains(norm_path))
    }

    fn resolve(&self, rel_path: &str) -> Result<(String, PathBuf), StorageError> {
        let norm = normalize_rel_path(rel_path)?;
        let full = if norm.is_empty() {
            self.root.clone()
        } else {
            self.root
                .join(norm.replace('/', std::path::MAIN_SEPARATOR_STR))
        };
        Ok((norm, full))
    }
}

#[async_trait]
impl StorageBackend for LocalStorageBackend {
    async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
        let (_, full) = self.resolve(rel_dir)?;
        tokio::fs::create_dir_all(&full).await?;
        Ok(())
    }

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
        let (_, full) = self.resolve(rel_dir)?;
        if !full.exists() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        let mut rd = tokio::fs::read_dir(&full).await?;
        while let Some(entry) = rd.next_entry().await? {
            let meta = entry.metadata().await?;
            entries.push(RemoteEntry {
                name: entry.file_name().to_string_lossy().into_owned(),
                is_dir: meta.is_dir(),
                size_bytes: if meta.is_file() { meta.len() } else { 0 },
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    async fn write_file_from_local(
        &self,
        local_path: &Path,
        rel_dest: &str,
    ) -> Result<u64, StorageError> {
        let (norm, full) = self.resolve(rel_dest)?;
        if full.exists() {
            return Err(StorageError::AlreadyExists(norm));
        }
        if let Some(parent) = full.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let written = tokio::fs::copy(local_path, &full).await?;
        if self.auto_lock_on_write && !norm.ends_with(db2worm_core::PART_FILE_SUFFIX) {
            self.lock_path(&norm)?;
        }
        Ok(written)
    }

    async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
        let (norm, full) = self.resolve(rel_dest)?;
        if full.exists() {
            return Err(StorageError::AlreadyExists(norm));
        }
        if let Some(parent) = full.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(&full, data).await?;
        if self.auto_lock_on_write && !norm.ends_with(db2worm_core::PART_FILE_SUFFIX) {
            self.lock_path(&norm)?;
        }
        Ok(())
    }

    async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
        let (norm, full) = self.resolve(rel_path)?;
        if !full.exists() {
            return Err(StorageError::NotFound(norm));
        }
        Ok(tokio::fs::read(&full).await?)
    }

    async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
        let (_, full) = self.resolve(rel_path)?;
        match tokio::fs::metadata(&full).await {
            Ok(meta) if meta.is_file() => Ok(Some(meta.len())),
            Ok(_) => Ok(None),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(StorageError::Io(err)),
        }
    }

    async fn rename_no_replace(&self, from_rel: &str, to_rel: &str) -> Result<(), StorageError> {
        let (from_norm, from_full) = self.resolve(from_rel)?;
        let (to_norm, to_full) = self.resolve(to_rel)?;
        if self.is_locked(&from_norm) || self.is_locked(&to_norm) {
            return Err(StorageError::AccessDenied {
                path: from_norm,
                detail: "simulated WORM lock prevents rename".to_string(),
            });
        }
        if to_full.exists() {
            return Err(StorageError::AlreadyExists(to_norm));
        }
        tokio::fs::rename(&from_full, &to_full).await?;
        if self.auto_lock_on_write {
            self.lock_path(&to_norm)?;
        }
        Ok(())
    }

    async fn overwrite_existing(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError> {
        let (norm, full) = self.resolve(rel_path)?;
        if self.is_locked(&norm) {
            return Err(StorageError::AccessDenied {
                path: norm,
                detail: "simulated WORM lock prevents overwrite".to_string(),
            });
        }
        tokio::fs::write(&full, data).await?;
        Ok(())
    }

    async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
        let (norm, full) = self.resolve(rel_path)?;
        if self.is_locked(&norm) {
            return Err(StorageError::AccessDenied {
                path: norm,
                detail: "simulated WORM lock prevents deletion".to_string(),
            });
        }
        match tokio::fs::remove_file(&full).await {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(StorageError::NotFound(norm))
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                Err(StorageError::AccessDenied {
                    path: norm,
                    detail: err.to_string(),
                })
            }
            Err(err) => Err(StorageError::Io(err)),
        }
    }
}
