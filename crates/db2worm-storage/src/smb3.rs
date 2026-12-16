use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use db2worm_core::SecretString;
use futures_util::StreamExt;
use smb::connection::EncryptionMode;
use smb::{
    Client, ClientConfig, ConnectionConfig, CreateDisposition, CreateOptions, Dialect,
    DirAccessMask, Directory, FileAccessMask, FileAttributes, FileCreateArgs,
    FileDirectoryInformation, FileRenameInformation, GetLen, Resource, Status, UncPath,
};
use tokio::io::AsyncReadExt;
use tracing::debug;

use crate::backend::{RemoteEntry, StorageBackend, normalize_rel_path};
use crate::error::StorageError;

/// Conservative SMB3 write/read block size (64 KiB fits every negotiated SMB3 max_write_size).
const SMB_IO_CHUNK_BYTES: usize = 64 * 1024;
const DEFAULT_SMB_TIMEOUT_SECS: u64 = 30;
/// MS-ERREF `STATUS_CANNOT_DELETE` (0xC0000121) — frequently returned by WORM / immutable shares.
const NTSTATUS_CANNOT_DELETE: u32 = 0xC000_0121;
/// MS-ERREF `STATUS_MEDIA_WRITE_PROTECTED` (0xC00000A2) — returned by write-protected / WORM volumes.
const NTSTATUS_MEDIA_WRITE_PROTECTED: u32 = 0xC000_00A2;

#[derive(Debug, Clone)]
pub struct Smb3Config {
    /// UNC path of the share root, e.g. `\\100.64.0.10\sqlbackup`.
    pub unc_share: String,
    pub username: String,
    pub password: SecretString,
    /// Require SMB3 transport encryption (highly recommended for OfflineLan; optional over Tailscale WireGuard).
    pub require_encryption: bool,
    /// Enforce at least SMB 3.0 dialect (disables legacy SMB1/SMB2).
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
            require_encryption: false,
            require_smb3: true,
            timeout_secs: DEFAULT_SMB_TIMEOUT_SECS,
        }
    }
}

/// Pure-Rust SMB3 client with zero OS-level drive mounts (works identically on Windows & Linux).
pub struct Smb3StorageBackend {
    client: Client,
    share_root: UncPath,
}

impl Smb3StorageBackend {
    pub async fn connect(config: &Smb3Config) -> Result<Self, StorageError> {
        let share_root = UncPath::from_str(&config.unc_share)
            .map_err(|err| StorageError::InvalidPath(format!("{}: {err}", config.unc_share)))?;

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
        }

        let client = Client::new(ClientConfig {
            connection: conn_cfg,
            ..Default::default()
        });

        debug!(
            share = %share_root,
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

        Ok(Self { client, share_root })
    }

    pub async fn close(&self) -> Result<(), StorageError> {
        self.client
            .close()
            .await
            .map_err(|err| StorageError::Smb(err.to_string()))
    }

    fn unc_for(&self, rel_path: &str) -> Result<(String, UncPath), StorageError> {
        let norm = normalize_rel_path(rel_path)?;
        let win_rel = norm.replace('/', "\\");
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
        if norm.is_empty() {
            return Ok(());
        }
        let mut current = String::new();
        for segment in norm.split('/') {
            if !current.is_empty() {
                current.push('\\');
            }
            current.push_str(segment);
            let target = self.share_root.clone().with_path(&current);
            let args = FileCreateArgs::default()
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
            let resource = self
                .client
                .create_file(&target, &args)
                .await
                .map_err(|err| map_smb_error(&current, err))?;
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
        let mut stream = Directory::query::<FileDirectoryInformation>(&dir, "*")
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;

        while let Some(item) = stream.next().await {
            let info = item.map_err(|err| map_smb_error(&win_rel, err))?;
            let name = info.file_name.to_string();
            if name == "." || name == ".." {
                continue;
            }
            entries.push(RemoteEntry {
                name,
                is_dir: info.file_attributes.directory(),
                size_bytes: info.end_of_file,
            });
        }
        drop(stream);
        let _ = dir.close().await;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    async fn write_file_from_local(
        &self,
        local_path: &Path,
        rel_dest: &str,
    ) -> Result<u64, StorageError> {
        let (win_rel, target) = self.unc_for(rel_dest)?;
        let args = FileCreateArgs::make_create_new(
            FileAttributes::new().with_archive(true),
            CreateOptions::new().with_non_directory_file(true),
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

        let mut reader = tokio::fs::File::open(local_path).await?;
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
        file.close()
            .await
            .map_err(|err| map_smb_error(&win_rel, err))?;
        Ok(offset)
    }

    async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
        let (win_rel, target) = self.unc_for(rel_dest)?;
        let args = FileCreateArgs::make_create_new(
            FileAttributes::new().with_archive(true),
            CreateOptions::new().with_non_directory_file(true),
        );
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
        let _ = file.close().await;
        Ok(out)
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
                    .map_err(|err| map_smb_error(&win_rel, err))?;
                let _ = file.close().await;
                Some(len)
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

        let res = file
            .set_info(rename_info)
            .await
            .map_err(|err| map_smb_error(&from_win, err));
        let _ = file.close().await;
        res
    }

    async fn overwrite_existing(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError> {
        let (win_rel, target) = self.unc_for(rel_path)?;
        let args = FileCreateArgs::make_overwrite(
            FileAttributes::new().with_archive(true),
            CreateOptions::new().with_non_directory_file(true),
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
                let r = file
                    .mark_for_deletion()
                    .await
                    .map_err(|err| map_smb_error(&win_rel, err));
                let _ = file.close().await;
                r
            }
            other => {
                close_resource(other).await;
                Err(StorageError::InvalidPath(format!(
                    "'{win_rel}' is not a file"
                )))
            }
        }
    }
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
    file.close()
        .await
        .map_err(|err| map_smb_error(win_rel, err))?;
    Ok(())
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
            || code == Status::FileIsADirectory as u32
        {
            return StorageError::AccessDenied {
                path: path.to_string(),
                detail: err.to_string(),
            };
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
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        return StorageError::AccessDenied {
            path: path.to_string(),
            detail: err.to_string(),
        };
    }
    StorageError::Io(err)
}
