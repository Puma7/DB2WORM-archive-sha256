use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::backend::{RemoteEntry, StorageBackend, normalize_rel_path, temp_download_path};
use crate::error::StorageError;

const LOCAL_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Local filesystem storage backend for local backups and automated WORM/chaos tests.
#[derive(Debug)]
pub struct LocalStorageBackend {
    root: PathBuf,
    /// Optional simulated WORM lock set (relative paths that reject overwrite/rename/delete).
    locked_paths: Mutex<HashSet<String>>,
    /// If true, any file becomes WORM-locked immediately upon write/rename.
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

    /// Resolves `rel_path` under `self.root` and rejects any symlink along existing components (#50, #120).
    async fn resolve(&self, rel_path: &str) -> Result<(String, PathBuf), StorageError> {
        let norm = normalize_rel_path(rel_path)?;
        let mut current = self.root.clone();
        if !norm.is_empty() {
            for segment in norm.split('/') {
                current.push(segment);
                match tokio::fs::symlink_metadata(&current).await {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(StorageError::InvalidPath(format!(
                            "symlink component rejected inside storage root: '{norm}'"
                        )));
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => return Err(map_local_io(&norm, err)),
                }
            }
        }
        Ok((norm, current))
    }
}

fn map_local_io(norm_path: &str, err: std::io::Error) -> StorageError {
    match err.kind() {
        ErrorKind::NotFound => StorageError::NotFound(norm_path.to_string()),
        ErrorKind::AlreadyExists => StorageError::AlreadyExists(norm_path.to_string()),
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem => StorageError::AccessDenied {
            path: norm_path.to_string(),
            detail: err.to_string(),
        },
        _ => StorageError::Io(err),
    }
}

#[async_trait]
impl StorageBackend for LocalStorageBackend {
    async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
        let (norm, full) = self.resolve(rel_dir).await?;
        tokio::fs::create_dir_all(&full)
            .await
            .map_err(|err| map_local_io(&norm, err))?;
        Ok(())
    }

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
        let (norm, full) = self.resolve(rel_dir).await?;
        let mut rd = match tokio::fs::read_dir(&full).await {
            Ok(rd) => rd,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(map_local_io(&norm, err)),
        };
        let mut entries = Vec::new();
        while let Some(entry) = rd.next_entry().await? {
            let meta = match tokio::fs::symlink_metadata(entry.path()).await {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => return Err(StorageError::Io(err)),
            };
            // Never traverse or expose symlinks pointing outside the storage root (#50).
            if meta.file_type().is_symlink() {
                continue;
            }
            let modified_at_utc = meta.modified().ok().map(DateTime::<Utc>::from);
            entries.push(RemoteEntry {
                name: entry.file_name().to_string_lossy().into_owned(),
                is_dir: meta.is_dir(),
                size_bytes: if meta.is_file() { meta.len() } else { 0 },
                modified_at_utc,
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
        // Open source file FIRST so a missing local file never creates an empty remote `.part` (#50).
        let mut reader = tokio::fs::File::open(local_path).await?;
        let (norm, full) = self.resolve(rel_dest).await?;
        if let Some(parent) = full.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|err| map_local_io(&norm, err))?;
        }

        // Atomic `create_new(true)` eliminates TOCTOU overwrite races (#50).
        let mut dest = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&full)
            .await
            .map_err(|err| map_local_io(&norm, err))?;

        let mut buf = vec![0u8; LOCAL_STREAM_CHUNK_BYTES];
        let mut total: u64 = 0;
        let copy_res: Result<(), StorageError> = async {
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                dest.write_all(&buf[..n])
                    .await
                    .map_err(|err| map_local_io(&norm, err))?;
                total = total.saturating_add(n as u64);
            }
            dest.sync_all()
                .await
                .map_err(|err| map_local_io(&norm, err))?;
            Ok(())
        }
        .await;

        if let Err(err) = copy_res {
            drop(dest);
            let _ = tokio::fs::remove_file(&full).await;
            return Err(err);
        }

        if self.auto_lock_on_write && !norm.ends_with(db2worm_core::PART_FILE_SUFFIX) {
            self.lock_path(&norm)?;
        }
        Ok(total)
    }

    async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
        let (norm, full) = self.resolve(rel_dest).await?;
        if let Some(parent) = full.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|err| map_local_io(&norm, err))?;
        }
        let mut dest = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&full)
            .await
            .map_err(|err| map_local_io(&norm, err))?;
        let write_res: Result<(), std::io::Error> = async {
            dest.write_all(data).await?;
            dest.sync_all().await?;
            Ok(())
        }
        .await;
        if let Err(err) = write_res {
            drop(dest);
            let _ = tokio::fs::remove_file(&full).await;
            return Err(map_local_io(&norm, err));
        }
        if self.auto_lock_on_write && !norm.ends_with(db2worm_core::PART_FILE_SUFFIX) {
            self.lock_path(&norm)?;
        }
        Ok(())
    }

    async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
        let (norm, full) = self.resolve(rel_path).await?;
        tokio::fs::read(&full)
            .await
            .map_err(|err| map_local_io(&norm, err))
    }

    async fn read_bytes_capped(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, StorageError> {
        let (norm, full) = self.resolve(rel_path).await?;
        let file = tokio::fs::File::open(&full)
            .await
            .map_err(|err| map_local_io(&norm, err))?;
        let meta = file
            .metadata()
            .await
            .map_err(|err| map_local_io(&norm, err))?;
        if meta.len() > max_bytes as u64 {
            return Err(StorageError::RemoteManifestInvalid {
                path: norm,
                detail: format!(
                    "remote file size ({} B) exceeds {max_bytes} byte safety limit",
                    meta.len()
                ),
            });
        }
        let mut limited = file.take((max_bytes as u64).saturating_add(1));
        let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(max_bytes));
        limited
            .read_to_end(&mut buf)
            .await
            .map_err(|err| map_local_io(&norm, err))?;
        if buf.len() > max_bytes {
            return Err(StorageError::RemoteManifestInvalid {
                path: norm,
                detail: format!("remote file exceeded {max_bytes} byte safety limit during read"),
            });
        }
        Ok(buf)
    }

    async fn read_file_to_local(
        &self,
        rel_path: &str,
        local_dest: &Path,
    ) -> Result<u64, StorageError> {
        let (norm, full) = self.resolve(rel_path).await?;
        let mut reader = tokio::fs::File::open(&full)
            .await
            .map_err(|err| map_local_io(&norm, err))?;
        if let Some(parent) = local_dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp_dest = temp_download_path(local_dest);
        let copy_res: Result<u64, StorageError> = async {
            let mut writer = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_dest)
                .await?;
            let mut buf = vec![0u8; LOCAL_STREAM_CHUNK_BYTES];
            let mut total: u64 = 0;
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                writer.write_all(&buf[..n]).await?;
                total = total.saturating_add(n as u64);
            }
            writer.sync_all().await?;
            drop(writer);
            tokio::fs::rename(&tmp_dest, local_dest).await?;
            Ok(total)
        }
        .await;
        if let Err(err) = copy_res {
            let _ = tokio::fs::remove_file(&tmp_dest).await;
            return Err(err);
        }
        copy_res
    }

    async fn compute_remote_sha256(&self, rel_path: &str) -> Result<(String, u64), StorageError> {
        let (norm, full) = self.resolve(rel_path).await?;
        let mut reader = tokio::fs::File::open(&full)
            .await
            .map_err(|err| map_local_io(&norm, err))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; LOCAL_STREAM_CHUNK_BYTES];
        let mut total: u64 = 0;
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total = total.saturating_add(n as u64);
        }
        Ok((hex::encode(hasher.finalize()), total))
    }

    async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
        let (_, full) = self.resolve(rel_path).await?;
        match tokio::fs::symlink_metadata(&full).await {
            Ok(meta) if meta.is_file() => Ok(Some(meta.len())),
            Ok(_) => Ok(None),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(StorageError::Io(err)),
        }
    }

    async fn rename_no_replace(&self, from_rel: &str, to_rel: &str) -> Result<(), StorageError> {
        let (from_norm, from_full) = self.resolve(from_rel).await?;
        let (to_norm, to_full) = self.resolve(to_rel).await?;
        if self.is_locked(&from_norm) || self.is_locked(&to_norm) {
            return Err(StorageError::AccessDenied {
                path: from_norm,
                detail: "simulated WORM lock prevents rename".to_string(),
            });
        }
        if let Some(parent) = to_full.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|err| map_local_io(&to_norm, err))?;
        }
        // Atomic no-replace publication using `hard_link` + `remove_file` (#50), with safe fallback
        // for filesystems without hard-link support (e.g. FAT32/exFAT USB drives returning EPERM or
        // Windows ERROR_INVALID_FUNCTION, #120).
        match tokio::fs::hard_link(&from_full, &to_full).await {
            Ok(()) => {
                if let Err(err) = tokio::fs::remove_file(&from_full).await {
                    let _ = tokio::fs::remove_file(&to_full).await;
                    return Err(map_local_io(&from_norm, err));
                }
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                return Err(StorageError::AlreadyExists(to_norm));
            }
            Err(err) if is_hardlink_unsupported(&err) => {
                if tokio::fs::try_exists(&to_full)
                    .await
                    .map_err(|e| map_local_io(&to_norm, e))?
                {
                    return Err(StorageError::AlreadyExists(to_norm));
                }
                tokio::fs::rename(&from_full, &to_full)
                    .await
                    .map_err(|e| map_local_io(&from_norm, e))?;
            }
            Err(err) => return Err(map_local_io(&from_norm, err)),
        }
        if self.auto_lock_on_write {
            self.lock_path(&to_norm)?;
        }
        Ok(())
    }

    async fn overwrite_existing(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError> {
        let (norm, full) = self.resolve(rel_path).await?;
        if self.is_locked(&norm) {
            return Err(StorageError::AccessDenied {
                path: norm,
                detail: "simulated WORM lock prevents overwrite".to_string(),
            });
        }
        // Open existing file WITHOUT `create(true)` so missing probe files return `NotFound` (#50).
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&full)
            .await
            .map_err(|err| map_local_io(&norm, err))?;
        file.write_all(data)
            .await
            .map_err(|err| map_local_io(&norm, err))?;
        file.sync_all()
            .await
            .map_err(|err| map_local_io(&norm, err))?;
        Ok(())
    }

    async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
        let (norm, full) = self.resolve(rel_path).await?;
        if self.is_locked(&norm) {
            return Err(StorageError::AccessDenied {
                path: norm,
                detail: "simulated WORM lock prevents deletion".to_string(),
            });
        }
        tokio::fs::remove_file(&full)
            .await
            .map_err(|err| map_local_io(&norm, err))
    }
}

fn is_hardlink_unsupported(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        ErrorKind::Unsupported | ErrorKind::CrossesDevices | ErrorKind::PermissionDenied
    ) {
        return true;
    }
    #[cfg(windows)]
    if err.raw_os_error() == Some(1) {
        // ERROR_INVALID_FUNCTION (FAT32 / exFAT on Windows)
        return true;
    }
    false
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod local_tests {
    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn local_backend_error_mapping_no_replace_and_symlinks() {
        assert!(matches!(
            map_local_io("a", std::io::Error::from(ErrorKind::NotFound)),
            StorageError::NotFound(_)
        ));
        assert!(matches!(
            map_local_io("a", std::io::Error::from(ErrorKind::AlreadyExists)),
            StorageError::AlreadyExists(_)
        ));
        assert!(matches!(
            map_local_io("a", std::io::Error::from(ErrorKind::PermissionDenied)),
            StorageError::AccessDenied { .. }
        ));
        assert!(matches!(
            map_local_io("a", std::io::Error::from(ErrorKind::ReadOnlyFilesystem)),
            StorageError::AccessDenied { .. }
        ));
        assert!(matches!(
            map_local_io("a", std::io::Error::other("disk")),
            StorageError::Io(_)
        ));

        let dir = tempdir().unwrap();
        let backend = LocalStorageBackend::new(dir.path().join("nas")).unwrap();
        // Missing source file must NOT leave an empty destination file behind (#50).
        assert!(
            backend
                .write_file_from_local(&dir.path().join("no_such_src.7z"), "sub/never.part")
                .await
                .is_err()
        );
        assert_eq!(backend.file_size("sub/never.part").await.unwrap(), None);

        // Atomic rename_no_replace refuses to clobber existing target (#50).
        backend.write_bytes("sub/from.part", b"new").await.unwrap();
        backend.write_bytes("sub/to.7z", b"old").await.unwrap();
        assert!(matches!(
            backend
                .rename_no_replace("sub/from.part", "sub/to.7z")
                .await,
            Err(StorageError::AlreadyExists(_))
        ));
        assert_eq!(backend.read_bytes("sub/to.7z").await.unwrap(), b"old");

        // Cover `read_bytes_capped`, `read_file_to_local`, `compute_remote_sha256`, `overwrite_existing`,
        // missing dir/file paths, and `is_hardlink_unsupported`.
        assert!(matches!(
            backend.read_bytes_capped("sub/to.7z", 2).await,
            Err(StorageError::RemoteManifestInvalid { .. })
        ));
        assert_eq!(
            backend.read_bytes_capped("sub/to.7z", 10).await.unwrap(),
            b"old"
        );
        assert!(matches!(
            backend
                .read_file_to_local("sub/missing.7z", &dir.path().join("out.7z"))
                .await,
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            backend.compute_remote_sha256("sub/missing.7z").await,
            Err(StorageError::NotFound(_))
        ));
        assert!(backend.list_dir("no_such_dir").await.unwrap().is_empty());
        assert!(matches!(
            backend.delete_file("sub/missing.7z").await,
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            backend.overwrite_existing("sub/missing.7z", b"x").await,
            Err(StorageError::NotFound(_))
        ));
        backend
            .overwrite_existing("sub/to.7z", b"updated")
            .await
            .unwrap();
        assert_eq!(backend.read_bytes("sub/to.7z").await.unwrap(), b"updated");
        let (sha, len) = backend.compute_remote_sha256("sub/to.7z").await.unwrap();
        assert_eq!(len, 7);
        assert_eq!(sha.len(), 64);
        assert!(is_hardlink_unsupported(&std::io::Error::from(
            ErrorKind::Unsupported
        )));
        assert!(!is_hardlink_unsupported(&std::io::Error::from(
            ErrorKind::NotFound
        )));

        // On Unix (including Linux CI coverage), verify symlink escape is blocked in resolve & list_dir (#50).
        #[cfg(unix)]
        {
            let outside = dir.path().join("outside_secret.txt");
            std::fs::write(&outside, b"secret").unwrap();
            std::os::unix::fs::symlink(&outside, dir.path().join("nas").join("escape_link"))
                .unwrap();
            assert!(matches!(
                backend.read_bytes("escape_link").await,
                Err(StorageError::InvalidPath(_))
            ));
            let entries = backend.list_dir("").await.unwrap();
            assert!(!entries.iter().any(|e| e.name == "escape_link"));
        }
    }
}
