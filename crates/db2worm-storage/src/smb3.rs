use std::io::ErrorKind;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::DateTime;
use db2worm_core::SecretString;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use smb::connection::EncryptionMode;
use smb::{
    Client, ClientConfig, ConnectionConfig, CreateDisposition, CreateOptions, Dialect,
    DirAccessMask, Directory, FileAccessMask, FileAttributes, FileCreateArgs,
    FileDirectoryInformation, FileRenameInformation, GetLen, Resource, Status, UncPath,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::debug;

use crate::backend::{RemoteEntry, StorageBackend, normalize_rel_path, temp_download_path};
use crate::error::StorageError;

/// SMB3 streaming block size (64 KiB = 1 SMB2 credit).
/// `smb 0.13`'s `File::write_block` / `read_block` do not slice requests to the server's
/// negotiated `max_read_size`/`max_write_size`; 1 MiB requests require 16 credits and can
/// deadlock on Samba/NAS configurations granting fewer credits (#120).
const SMB_IO_CHUNK_BYTES: usize = 64 * 1024;
const DEFAULT_SMB_TIMEOUT_SECS: u64 = 30;
/// MS-ERREF `STATUS_CANNOT_DELETE` (0xC0000121) — frequently returned by WORM / immutable shares.
const NTSTATUS_CANNOT_DELETE: u32 = 0xC000_0121;
/// MS-ERREF `STATUS_MEDIA_WRITE_PROTECTED` (0xC00000A2) — returned by write-protected / WORM volumes.
const NTSTATUS_MEDIA_WRITE_PROTECTED: u32 = 0xC000_00A2;

#[derive(Debug, Clone)]
pub struct Smb3Config {
    /// UNC path of the share root (optional subpath supported), e.g. `\\100.64.0.10\sqlbackup\worm`.
    pub unc_share: String,
    pub username: String,
    pub password: SecretString,
    /// Require SMB3 transport encryption (enabled by default for defense-in-depth, required on OfflineLan).
    pub require_encryption: bool,
    /// Enforce at least SMB 3.0 dialect and prefer SMB 3.1.1 (disables legacy SMB1/SMB2).
    pub require_smb3: bool,
    pub timeout_secs: u64,
}

impl Smb3Config {
    #[must_use]
    pub fn new(
        unc_share: impl Into<String>,
        username: impl Into<String>,
        password: SecretString,
    ) -> Self {
        Self {
            unc_share: unc_share.into(),
            username: username.into(),
            password,
            require_encryption: true,
            require_smb3: true,
            timeout_secs: DEFAULT_SMB_TIMEOUT_SECS,
        }
    }
}

/// Splits a configured UNC share path into the share root (`\\host\share`) and an optional
/// normalized Windows relative subpath (e.g. `worm_sub\tier`), preventing `with_path` from
/// silently escaping configured subpaths (#50).
pub fn split_unc_share_and_subpath(raw_unc: &str) -> Result<(UncPath, String), StorageError> {
    let parsed = UncPath::from_str(raw_unc)
        .map_err(|err| StorageError::InvalidPath(format!("{raw_unc}: {err}")))?;
    let base_subpath = match parsed.path() {
        Some(sub) if !sub.trim().is_empty() => normalize_rel_path(sub)?.replace('/', "\\"),
        _ => String::new(),
    };
    let share_root = parsed.with_no_path();
    Ok((share_root, base_subpath))
}

#[must_use]
pub fn join_win_subpath(base_subpath: &str, win_rel: &str) -> String {
    match (base_subpath.is_empty(), win_rel.is_empty()) {
        (true, _) => win_rel.to_string(),
        (false, true) => base_subpath.to_string(),
        (false, false) => format!("{base_subpath}\\{win_rel}"),
    }
}

/// Pure-Rust SMB3 client with zero OS-level drive mounts (works identically on Windows & Linux).
pub struct Smb3StorageBackend {
    client: Client,
    share_root: UncPath,
    base_subpath: String,
}

impl Smb3StorageBackend {
    pub async fn connect(config: &Smb3Config) -> Result<Self, StorageError> {
        let (share_root, base_subpath) = split_unc_share_and_subpath(&config.unc_share)?;

        let mut conn_cfg = ConnectionConfig {
            timeout: Some(Duration::from_secs(config.timeout_secs)),
            encryption_mode: if config.require_encryption {
                EncryptionMode::Required
            } else {
                EncryptionMode::Allowed
            },
            allow_unsigned_guest_access: false,
            ..Default::default()
        };
        if config.require_smb3 {
            conn_cfg.min_dialect = Some(Dialect::Smb030);
            conn_cfg.max_dialect = Some(Dialect::Smb0311);
        }

        let client = Client::new(ClientConfig {
            connection: conn_cfg,
            ..Default::default()
        });

        debug!(
            share = %share_root,
            base_subpath = %base_subpath,
            user = %config.username,
            require_encryption = config.require_encryption,
            require_smb3 = config.require_smb3,
            "Connecting to SMB3 share without OS mount"
        );

        client
            .share_connect(
                &share_root,
                &config.username,
                config.password.expose().to_string(),
            )
            .await
            .map_err(|err| map_smb_error(&config.unc_share, err))?;

        Ok(Self {
            client,
            share_root,
            base_subpath,
        })
    }

    pub async fn close(&self) -> Result<(), StorageError> {
        self.client
            .close()
            .await
            .map_err(|err| StorageError::Smb(err.to_string()))
    }

    fn unc_for(&self, rel_path: &str) -> Result<(String, UncPath), StorageError> {
        let norm = normalize_rel_path(rel_path)?;
        let win_rel = join_win_subpath(&self.base_subpath, &norm.replace('/', "\\"));
        let unc = if win_rel.is_empty() {
            self.share_root.clone()
        } else {
            self.share_root.clone().with_path(&win_rel)
        };
        Ok((win_rel, unc))
    }
}

#[async_trait]
impl StorageBackend for Smb3StorageBackend {
    async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
        let norm = normalize_rel_path(rel_dir)?;
        let full_win = join_win_subpath(&self.base_subpath, &norm.replace('/', "\\"));
        if full_win.is_empty() {
            return Ok(());
        }
        let mut current = String::new();
        for segment in full_win.split('\\') {
            if segment.is_empty() {
                continue;
            }
            if !current.is_empty() {
                current.push('\\');
            }
            current.push_str(segment);
            let target = self.share_root.clone().with_path(&current);
            // Open existing ancestors with read-only permissions first so read-only intermediate
            // directories succeed; only request create/add_subdirectory when missing (#120).
            let open_existing = FileCreateArgs::default()
                .with_disposition(CreateDisposition::Open)
                .with_attributes(FileAttributes::new().with_directory(true))
                .with_options(CreateOptions::new().with_directory_file(true))
                .with_desired_access(
                    DirAccessMask::new()
                        .with_list_directory(true)
                        .with_synchronize(true)
                        .into(),
                );
            let resource = match self.client.create_file(&target, &open_existing).await {
                Ok(res) => res,
                Err(err) if is_not_found(&err) => {
                    let create_args = FileCreateArgs::default()
                        .with_disposition(CreateDisposition::OpenIf)
                        .with_attributes(FileAttributes::new().with_directory(true))
                        .with_options(CreateOptions::new().with_directory_file(true))
                        .with_desired_access(
                            DirAccessMask::new()
                                .with_list_directory(true)
                                .with_add_subdirectory(true)
                                .with_add_file(true)
                                .with_synchronize(true)
                                .into(),
                        );
                    self.client
                        .create_file(&target, &create_args)
                        .await
                        .map_err(|e| map_smb_error(&current, e))?
                }
                Err(err) => return Err(map_smb_error(&current, err)),
            };
            close_resource(resource).await;
        }
        Ok(())
    }

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
        let (win_rel, target) = self.unc_for(rel_dir)?;
        let args = FileCreateArgs::make_list_dir();
        let resource = match self.client.create_file(&target, &args).await {
            Ok(res) => res,
            Err(err) if is_not_found(&err) => return Ok(Vec::new()),
            Err(err) => return Err(map_smb_error(&win_rel, err)),
        };

        let dir = match resource {
            Resource::Directory(d) => Arc::new(d),
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a directory"
                )));
            }
        };

        let mut entries = Vec::new();
        let query_res: Result<(), StorageError> = async {
            let mut stream = Directory::query::<FileDirectoryInformation>(&dir, "*")
                .await
                .map_err(|err| map_smb_error(&win_rel, err))?;

            while let Some(item) = stream.next().await {
                let info = item.map_err(|err| map_smb_error(&win_rel, err))?;
                let name = info.file_name.to_string();
                if name == "." || name == ".." {
                    continue;
                }
                let modified_at_utc = if info.last_write_time.is_zero() {
                    None
                } else {
                    const WINDOWS_TO_UNIX_EPOCH_SECS: u64 = 11_644_473_600;
                    let since_1601 = info.last_write_time.since_epoch();
                    since_1601
                        .as_secs()
                        .checked_sub(WINDOWS_TO_UNIX_EPOCH_SECS)
                        .and_then(|s| DateTime::from_timestamp(s as i64, since_1601.subsec_nanos()))
                };
                entries.push(RemoteEntry {
                    name,
                    is_dir: info.file_attributes.directory(),
                    size_bytes: info.end_of_file,
                    modified_at_utc,
                });
            }
            Ok(())
        }
        .await;

        let _ = dir.close().await;
        query_res?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    async fn write_file_from_local(
        &self,
        local_path: &Path,
        rel_dest: &str,
    ) -> Result<u64, StorageError> {
        // Open local file BEFORE creating remote `.part` so missing sources never leave empty locked files (#50).
        let mut reader = tokio::fs::File::open(local_path).await?;
        let (win_rel, target) = self.unc_for(rel_dest)?;
        let args = make_create_new_write_only();
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;

        let file = match resource {
            Resource::File(f) => f,
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a file"
                )));
            }
        };

        let write_res: Result<u64, StorageError> = async {
            let mut buffer = vec![0u8; SMB_IO_CHUNK_BYTES];
            let mut offset: u64 = 0;

            loop {
                let n = reader.read(&mut buffer).await?;
                if n == 0 {
                    break;
                }
                let mut slice_offset = 0;
                while slice_offset < n {
                    let written = file
                        .write_block(&buffer[slice_offset..n], offset, None)
                        .await
                        .map_err(|err| map_io_error(&win_rel, err))?;
                    if written == 0 {
                        return Err(StorageError::Smb(format!(
                            "zero-byte SMB write at offset {offset} for '{win_rel}'"
                        )));
                    }
                    slice_offset += written;
                    offset = offset.saturating_add(written as u64);
                }
            }

            file.flush()
                .await
                .map_err(|err| map_io_error(&win_rel, err))?;
            Ok(offset)
        }
        .await;

        let close_res = file
            .close()
            .await
            .map_err(|err| map_smb_error(&win_rel, err));
        match write_res {
            Ok(offset) => {
                close_res?;
                Ok(offset)
            }
            Err(err) => Err(err),
        }
    }

    async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
        let (win_rel, target) = self.unc_for(rel_dest)?;
        let args = make_create_new_write_only();
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;
        write_all_and_close(resource, &win_rel, data).await
    }

    async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_file_read_data(true)
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;

        let file = match resource {
            Resource::File(f) => f,
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a file"
                )));
            }
        };

        let read_res: Result<Vec<u8>, StorageError> = async {
            let mut out = Vec::new();
            let mut buf = vec![0u8; SMB_IO_CHUNK_BYTES];
            let mut offset: u64 = 0;
            loop {
                let n = file
                    .read_block(&mut buf, offset, None, false)
                    .await
                    .map_err(|err| map_io_error(&win_rel, err))?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
                offset = offset.saturating_add(n as u64);
            }
            Ok(out)
        }
        .await;
        let _ = file.close().await;
        read_res
    }

    async fn read_bytes_capped(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_file_read_data(true)
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;

        let file = match resource {
            Resource::File(f) => f,
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a file"
                )));
            }
        };

        let read_res: Result<Vec<u8>, StorageError> = async {
            if let Ok(len) = file.get_len().await
                && len > max_bytes as u64
            {
                return Err(StorageError::RemoteManifestInvalid {
                    path: win_rel.clone(),
                    detail: format!(
                        "remote file size ({len} B) exceeds {max_bytes} byte safety limit"
                    ),
                });
            }
            let mut out = Vec::new();
            let mut buf = vec![0u8; SMB_IO_CHUNK_BYTES];
            let mut offset: u64 = 0;
            loop {
                let n = file
                    .read_block(&mut buf, offset, None, false)
                    .await
                    .map_err(|err| map_io_error(&win_rel, err))?;
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > max_bytes {
                    return Err(StorageError::RemoteManifestInvalid {
                        path: win_rel.clone(),
                        detail: format!("remote file exceeded {max_bytes} byte safety limit"),
                    });
                }
                out.extend_from_slice(&buf[..n]);
                offset = offset.saturating_add(n as u64);
            }
            Ok(out)
        }
        .await;
        let _ = file.close().await;
        read_res
    }

    async fn read_file_to_local(
        &self,
        rel_path: &str,
        local_dest: &Path,
    ) -> Result<u64, StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_file_read_data(true)
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;

        let file = match resource {
            Resource::File(f) => f,
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a file"
                )));
            }
        };

        let tmp_dest = temp_download_path(local_dest);
        let stream_res: Result<u64, StorageError> = async {
            if let Some(parent) = local_dest.parent().filter(|p| !p.as_os_str().is_empty()) {
                tokio::fs::create_dir_all(parent).await?;
            }
            let mut writer = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_dest)
                .await?;
            let mut buf = vec![0u8; SMB_IO_CHUNK_BYTES];
            let mut offset: u64 = 0;
            loop {
                let n = file
                    .read_block(&mut buf, offset, None, false)
                    .await
                    .map_err(|err| map_io_error(&win_rel, err))?;
                if n == 0 {
                    break;
                }
                writer.write_all(&buf[..n]).await?;
                offset = offset.saturating_add(n as u64);
            }
            writer.sync_all().await?;
            drop(writer);
            tokio::fs::rename(&tmp_dest, local_dest).await?;
            Ok(offset)
        }
        .await;
        let _ = file.close().await;
        if stream_res.is_err() {
            let _ = tokio::fs::remove_file(&tmp_dest).await;
        }
        stream_res
    }

    async fn compute_remote_sha256(&self, rel_path: &str) -> Result<(String, u64), StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_file_read_data(true)
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;

        let file = match resource {
            Resource::File(f) => f,
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a file"
                )));
            }
        };

        let hash_res: Result<(String, u64), StorageError> = async {
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; SMB_IO_CHUNK_BYTES];
            let mut offset: u64 = 0;
            loop {
                let n = file
                    .read_block(&mut buf, offset, None, false)
                    .await
                    .map_err(|err| map_io_error(&win_rel, err))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                offset = offset.saturating_add(n as u64);
            }
            Ok((hex::encode(hasher.finalize()), offset))
        }
        .await;
        let _ = file.close().await;
        hash_res
    }

    async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );
        let resource = match self.client.create_file(&target, &args).await {
            Ok(res) => res,
            Err(err) if is_not_found(&err) => return Ok(None),
            Err(err) => return Err(map_smb_error(&win_rel, err)),
        };

        let size = match resource {
            Resource::File(file) => {
                let len = file
                    .get_len()
                    .await
                    .map_err(|err| map_smb_error(&win_rel, err));
                let _ = file.close().await;
                Some(len?)
            }
            other => {
                close_resource(other).await;
                None
            }
        };
        Ok(size)
    }

    async fn rename_no_replace(&self, from_rel: &str, to_rel: &str) -> Result<(), StorageError> {
        let (from_win, from_unc) = self.unc_for(from_rel)?;
        let (to_win, _) = self.unc_for(to_rel)?;

        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_delete(true)
                .with_file_read_attributes(true)
                .with_synchronize(true),
        );
        let resource = self
            .client
            .create_file(&from_unc, &args)
            .await
            .map_err(|err| map_smb_error(&from_win, err))?;

        let file = match resource {
            Resource::File(f) => f,
            other => {
                close_resource(other).await;
                return Err(StorageError::InvalidPath(format!(
                    "'{from_win}' is not a file"
                )));
            }
        };

        let rename_info = FileRenameInformation {
            replace_if_exists: false.into(),
            root_directory: 0,
            file_name: to_win.as_str().into(),
        };

        let res = file.set_info(rename_info).await.map_err(|err| {
            let err_path = if extract_status(&err) == Some(Status::ObjectNameCollision as u32) {
                &to_win
            } else {
                &from_win
            };
            map_smb_error(err_path, err)
        });
        let _ = file.close().await;
        res
    }

    async fn overwrite_existing(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        // Use `CreateDisposition::Overwrite` (never `OverwriteIf`) so missing files fail with NotFound (#50).
        let args = FileCreateArgs::default()
            .with_disposition(CreateDisposition::Overwrite)
            .with_attributes(FileAttributes::new().with_archive(true))
            .with_options(CreateOptions::new().with_non_directory_file(true))
            .with_desired_access(
                FileAccessMask::new()
                    .with_file_write_data(true)
                    .with_file_write_attributes(true)
                    .with_synchronize(true),
            );
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;
        write_all_and_close(resource, &win_rel, data).await
    }

    async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_open_existing(
            FileAccessMask::new()
                .with_delete(true)
                .with_synchronize(true),
        );
        let resource = self
            .client
            .create_file(&target, &args)
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;

        match resource {
            Resource::File(file) => {
                let mark_res = file
                    .mark_for_deletion()
                    .await
                    .map_err(|err| map_smb_error(&win_rel, err));
                let close_res = file
                    .close()
                    .await
                    .map_err(|err| map_smb_error(&win_rel, err));
                // Propagate close() errors too because WORM enforcement can reject deletion on close (#105).
                mark_res.and(close_res)
            }
            other => {
                close_resource(other).await;
                Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a file"
                )))
            }
        }
    }

    async fn close(&self) -> Result<(), StorageError> {
        Smb3StorageBackend::close(self).await
    }
}

/// Minimal write-only `CreateDisposition::Create` args (avoiding `GENERIC_ALL`, which strict
/// WORM/append-only SMB shares can reject, #120).
fn make_create_new_write_only() -> FileCreateArgs {
    FileCreateArgs::default()
        .with_disposition(CreateDisposition::Create)
        .with_attributes(FileAttributes::new().with_archive(true))
        .with_options(CreateOptions::new().with_non_directory_file(true))
        .with_desired_access(
            FileAccessMask::new()
                .with_file_write_data(true)
                .with_file_write_attributes(true)
                .with_synchronize(true),
        )
}

async fn write_all_and_close(
    resource: Resource,
    win_rel: &str,
    data: &[u8],
) -> Result<(), StorageError> {
    let file = match resource {
        Resource::File(f) => f,
        other => {
            close_resource(other).await;
            return Err(StorageError::InvalidPath(format!(
                "'{win_rel}' is not a file"
            )));
        }
    };

    let write_res: Result<(), StorageError> = async {
        let mut offset: u64 = 0;
        for chunk in data.chunks(SMB_IO_CHUNK_BYTES) {
            let mut pos = 0;
            while pos < chunk.len() {
                let written = file
                    .write_block(&chunk[pos..], offset, None)
                    .await
                    .map_err(|err| map_io_error(win_rel, err))?;
                if written == 0 {
                    return Err(StorageError::Smb(format!(
                        "zero-byte SMB write at offset {offset} for '{win_rel}'"
                    )));
                }
                pos += written;
                offset = offset.saturating_add(written as u64);
            }
        }

        file.flush()
            .await
            .map_err(|err| map_io_error(win_rel, err))?;
        Ok(())
    }
    .await;

    let close_res = file
        .close()
        .await
        .map_err(|err| map_smb_error(win_rel, err));
    match write_res {
        Ok(()) => close_res,
        Err(err) => Err(err),
    }
}

async fn close_resource(resource: Resource) {
    match resource {
        Resource::File(f) => {
            let _ = f.close().await;
        }
        Resource::Directory(d) => {
            let _ = d.close().await;
        }
        Resource::Pipe(p) => {
            let _ = p.close().await;
        }
    }
}

fn extract_status(err: &smb::Error) -> Option<u32> {
    match err {
        smb::Error::ReceivedErrorMessage(status, _)
        | smb::Error::UnexpectedMessageStatus(status) => Some(*status),
        _ => None,
    }
}

fn is_not_found(err: &smb::Error) -> bool {
    matches!(
        extract_status(err),
        Some(s) if s == Status::ObjectNameNotFound as u32 || s == Status::ObjectPathNotFound as u32
    )
}

fn map_smb_error(path: &str, err: smb::Error) -> StorageError {
    if let Some(code) = extract_status(&err) {
        if code == Status::AccessDenied as u32
            || code == NTSTATUS_CANNOT_DELETE
            || code == NTSTATUS_MEDIA_WRITE_PROTECTED
        {
            return StorageError::AccessDenied {
                path: path.to_string(),
                detail: err.to_string(),
            };
        }
        if code == Status::FileIsADirectory as u32 {
            return StorageError::InvalidPath(format!("'{path}' is a directory"));
        }
        if code == Status::ObjectNameCollision as u32 {
            return StorageError::AlreadyExists(path.to_string());
        }
        if code == Status::ObjectNameNotFound as u32 || code == Status::ObjectPathNotFound as u32 {
            return StorageError::NotFound(path.to_string());
        }
    }
    if matches!(err, smb::Error::MissingPermissions(_)) {
        return StorageError::AccessDenied {
            path: path.to_string(),
            detail: err.to_string(),
        };
    }
    StorageError::Smb(format!("{path}: {err}"))
}

fn map_io_error(path: &str, err: std::io::Error) -> StorageError {
    if matches!(
        err.kind(),
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
    ) {
        return StorageError::AccessDenied {
            path: path.to_string(),
            detail: err.to_string(),
        };
    }
    // `smb` wraps NTSTATUS write/flush errors inside `io::ErrorKind::Other`; classify both typed
    // downcasts and stringified NTSTATUS errors (`smb 0.13` converts `smb::Error` via `.to_string()`, #120).
    if let Some(inner) = err.get_ref().and_then(|e| e.downcast_ref::<smb::Error>()) {
        if let Some(code) = extract_status(inner) {
            if code == Status::AccessDenied as u32
                || code == NTSTATUS_CANNOT_DELETE
                || code == NTSTATUS_MEDIA_WRITE_PROTECTED
            {
                return StorageError::AccessDenied {
                    path: path.to_string(),
                    detail: inner.to_string(),
                };
            }
            if code == Status::ObjectNameCollision as u32 {
                return StorageError::AlreadyExists(path.to_string());
            }
            if code == Status::ObjectNameNotFound as u32
                || code == Status::ObjectPathNotFound as u32
            {
                return StorageError::NotFound(path.to_string());
            }
        }
        if matches!(inner, smb::Error::MissingPermissions(_)) {
            return StorageError::AccessDenied {
                path: path.to_string(),
                detail: inner.to_string(),
            };
        }
    }
    let lower = err.to_string().to_ascii_lowercase();
    if [
        "accessdenied",
        "access_denied",
        "access denied",
        "0xc0000022",
        "c0000022",
        "cannot_delete",
        "cannotdelete",
        "0xc0000121",
        "c0000121",
        "media_write_protected",
        "mediawriteprotected",
        "0xc00000a2",
        "c00000a2",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        return StorageError::AccessDenied {
            path: path.to_string(),
            detail: err.to_string(),
        };
    }
    if lower.contains("objectnamecollision")
        || lower.contains("object_name_collision")
        || lower.contains("0xc0000035")
    {
        return StorageError::AlreadyExists(path.to_string());
    }
    if lower.contains("objectnamenotfound")
        || lower.contains("objectpathnotfound")
        || lower.contains("0xc0000034")
        || lower.contains("0xc000003a")
    {
        return StorageError::NotFound(path.to_string());
    }
    StorageError::Io(err)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod smb3_tests {
    use super::*;

    #[test]
    fn map_io_error_classifies_stringified_ntstatus_worm_errors() {
        assert_eq!(SMB_IO_CHUNK_BYTES, 64 * 1024);
        for msg in [
            "ReceivedErrorMessage(AccessDenied, ...)",
            "UnexpectedMessageStatus(0xC0000022)",
            "STATUS_CANNOT_DELETE (0xC0000121)",
            "STATUS_MEDIA_WRITE_PROTECTED (0xc00000a2)",
        ] {
            let err = std::io::Error::other(msg);
            assert!(
                matches!(
                    map_io_error("DB2WORM\\a.7z", err),
                    StorageError::AccessDenied { .. }
                ),
                "message '{msg}' must map to AccessDenied"
            );
        }
        assert!(matches!(
            map_io_error(
                "DB2WORM\\a.7z",
                std::io::Error::other("ObjectNameCollision")
            ),
            StorageError::AlreadyExists(_)
        ));
        assert!(matches!(
            map_io_error("DB2WORM\\a.7z", std::io::Error::other("0xC0000034")),
            StorageError::NotFound(_)
        ));
        assert!(matches!(
            map_io_error("DB2WORM\\a.7z", std::io::Error::other("network reset")),
            StorageError::Io(_)
        ));
    }
}
