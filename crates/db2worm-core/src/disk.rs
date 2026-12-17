use std::path::{Path, PathBuf};

use sysinfo::Disks;

use crate::error::CoreError;
use crate::types::BackupKind;

pub const GIB: u64 = 1024 * 1024 * 1024;

/// Minimum reserve for FULL/DIFF backups (20 GiB default headroom on top of projected backup size).
pub const DEFAULT_FULL_RESERVE_BYTES: u64 = 20 * GIB;
/// Hard emergency floor for LOG backups so transaction logs never fill the OS drive to 0 bytes.
pub const DEFAULT_LOG_RESERVE_BYTES: u64 = 5 * GIB;

#[derive(Debug, Clone, Copy)]
pub struct DiskGuardConfig {
    pub full_reserve_bytes: u64,
    pub diff_reserve_bytes: u64,
    pub log_reserve_bytes: u64,
    /// Multiplier applied to DB size for FULL staging (e.g. 1.5 covers native `.bak` + `.7z` temporarily).
    pub staging_multiplier_percent: u64,
}

impl Default for DiskGuardConfig {
    fn default() -> Self {
        Self {
            full_reserve_bytes: DEFAULT_FULL_RESERVE_BYTES,
            diff_reserve_bytes: DEFAULT_FULL_RESERVE_BYTES,
            log_reserve_bytes: DEFAULT_LOG_RESERVE_BYTES,
            staging_multiplier_percent: 150,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskCheckResult {
    pub mount_point: PathBuf,
    pub available_bytes: u64,
    pub required_bytes: u64,
}

impl DiskCheckResult {
    #[must_use]
    pub const fn is_sufficient(&self) -> bool {
        self.available_bytes >= self.required_bytes
    }
}

/// Calculates dynamically required free space on the staging volume for the given backup tier.
#[must_use]
pub fn required_staging_bytes(
    db_data_bytes: u64,
    backup_kind: BackupKind,
    config: &DiskGuardConfig,
) -> u64 {
    match backup_kind {
        BackupKind::Full => {
            let scaled = db_data_bytes.saturating_mul(config.staging_multiplier_percent) / 100;
            scaled.saturating_add(config.full_reserve_bytes)
        }
        BackupKind::Diff => {
            let projected = db_data_bytes / 2;
            projected.saturating_add(config.diff_reserve_bytes)
        }
        BackupKind::Log => config.log_reserve_bytes,
    }
}

/// Checks available bytes on the actual volume hosting `target_path` (works on Windows & Linux).
pub fn check_available_space(
    target_path: &Path,
    required_bytes: u64,
) -> Result<DiskCheckResult, CoreError> {
    let canonical = resolve_existing_ancestor(target_path)?;
    let disks = Disks::new_with_refreshed_list();

    let best_match = disks
        .list()
        .iter()
        .filter(|disk| path_is_on_mount(&canonical, disk.mount_point()))
        .max_by_key(|disk| disk.mount_point().as_os_str().len());

    let Some(disk) = best_match else {
        return Err(CoreError::DiskVolumeNotFound(
            canonical.display().to_string(),
        ));
    };

    let result = DiskCheckResult {
        mount_point: disk.mount_point().to_path_buf(),
        available_bytes: disk.available_space(),
        required_bytes,
    };

    if !result.is_sufficient() {
        return Err(CoreError::InsufficientDiskSpace {
            mount: result.mount_point.display().to_string(),
            available_bytes: result.available_bytes,
            required_bytes: result.required_bytes,
        });
    }

    Ok(result)
}

/// Returns available bytes on the volume hosting `target_path` without failing on a threshold.
pub fn available_space_bytes(target_path: &Path) -> Result<u64, CoreError> {
    Ok(check_available_space(target_path, 0)?.available_bytes)
}

fn resolve_existing_ancestor(path: &Path) -> Result<PathBuf, CoreError> {
    let mut current = path.to_path_buf();
    while !current.exists() {
        match current.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => current = parent.to_path_buf(),
            _ => {
                // Relative non-existent paths (e.g. `staging/sub`) resolve against the current directory (#50).
                if current.is_relative() {
                    current = std::env::current_dir().map_err(|source| CoreError::Io {
                        path: path.display().to_string(),
                        source,
                    })?;
                }
                break;
            }
        }
    }
    std::fs::canonicalize(&current).map_err(|source| CoreError::Io {
        path: current.display().to_string(),
        source,
    })
}

pub(crate) fn path_is_on_mount(canonical_path: &Path, mount_point: &Path) -> bool {
    let raw_path = canonical_path.to_string_lossy();
    let raw_mount = mount_point.to_string_lossy();
    let norm_path = normalize_mount_string(&raw_path);
    let norm_mount = normalize_mount_string(&raw_mount);

    if norm_mount.is_empty() {
        return false;
    }

    #[cfg(windows)]
    {
        let p = norm_path.replace('/', "\\").to_ascii_lowercase();
        let m = norm_mount.replace('/', "\\").to_ascii_lowercase();
        if m.ends_with('\\') {
            p.starts_with(&m)
        } else {
            p == m || p.starts_with(&format!("{m}\\"))
        }
    }
    #[cfg(not(windows))]
    {
        // Component-boundary check ensures `/var2/staging` never matches mount `/var` (#50).
        Path::new(&norm_path).starts_with(Path::new(&norm_mount))
    }
}

pub(crate) fn normalize_mount_string(raw: &str) -> String {
    // Handle `\\?\UNC\server\share\...` -> `\\server\share\...` before plain `\\?\` (#50).
    if let Some(rest) = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\unc\"))
    {
        format!(r"\\{rest}")
    } else {
        raw.strip_prefix(r"\\?\").unwrap_or(raw).to_string()
    }
}

/// Atomically replaces `dest` with `tmp` without ever pre-deleting the live destination file (#99).
/// On Windows, retries transient sharing violations from antivirus/indexers with brief backoff
/// and cleans up `tmp` if all attempts fail.
pub fn atomic_replace_file(tmp: &Path, dest: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        if let Err(err) = std::fs::rename(tmp, dest) {
            let _ = std::fs::remove_file(tmp);
            return Err(err);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut last_err = None;
        for delay_ms in [0u64, 25, 25, 25, 25] {
            if delay_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
            match std::fs::rename(tmp, dest) {
                Ok(()) => return Ok(()),
                Err(err) => last_err = Some(err),
            }
        }
        let _ = std::fs::remove_file(tmp);
        Err(last_err.unwrap_or_else(|| std::io::Error::other("atomic rename failed")))
    }
}
