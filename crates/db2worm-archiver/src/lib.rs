use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use db2worm_core::{CoreError, SecretString, sha256_file, validate_single_filename};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::{debug, info};
use zeroize::Zeroizing;

/// Balanced LZMA2 compression level: strong size reduction without saturating server RAM/CPU.
pub const DEFAULT_COMPRESSION_LEVEL: u8 = 3;
/// Default thread cap so 7-Zip does not starve a live SQL Server instance.
pub const DEFAULT_MAX_THREADS: u8 = 2;
/// Maximum valid 7-Zip compression level.
pub const MAX_COMPRESSION_LEVEL: u8 = 9;
/// Default safety timeout for a single 7-Zip subprocess invocation (4 hours for very large FULLs).
pub const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 4 * 3600;
/// Minimum 7-Zip version free of CVE-2025-11001, CVE-2025-11002, and CVE-2025-55188.
pub const MIN_SAFE_SEVEN_ZIP_VERSION: (u16, u16) = (25, 1);

#[cfg(windows)]
const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;

#[derive(Debug, Error)]
pub enum ArchiverError {
    #[error("7-Zip binary not found (searched bundled dir, standard locations, and PATH)")]
    BinaryNotFound,

    #[error("Required sibling 7-Zip DLL not found at '{0}'")]
    DllNotFound(String),

    #[error("7-Zip binary SHA-256 mismatch at '{path}': expected {expected}, got {actual}")]
    BinaryHashMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("Invalid compression level {0} (must be 0..=9)")]
    InvalidCompressionLevel(u8),

    #[error("Unsupported archiver configuration: {0}")]
    UnsupportedConfig(String),

    #[error("Archive password was supplied but is empty or whitespace-only")]
    EmptyPassword,

    #[error("Archive password must not contain CR, LF, or NUL control characters")]
    InvalidPassword,

    #[error("Input file '{0}' does not exist")]
    InputNotFound(String),

    #[error("Unsafe archive member rejected before extraction: {0}")]
    UnsafeArchiveMember(String),

    #[error("Archive uncompressed size ({actual_bytes} B) exceeds safety cap ({max_bytes} B)")]
    ArchiveTooLarge { actual_bytes: u64, max_bytes: u64 },

    #[error("7-Zip timed out after {0}s")]
    Timeout(u64),

    #[error("7-Zip exited with status {code:?}: {stderr}")]
    CommandFailed { code: Option<i32>, stderr: String },

    #[error("Core error: {0}")]
    Core(#[from] CoreError),

    #[error("Failed to execute 7-Zip process: {0}")]
    ProcessIo(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ArchiveFormatKind {
    #[default]
    SevenZip,
    Zip,
}

#[derive(Debug, Clone)]
pub struct SevenZipConfig {
    pub binary_path: PathBuf,
    /// Optional expected lowercase SHA-256 hex digest of the official `7z.exe`/`7zz` binary.
    pub expected_sha256: Option<String>,
    /// Optional expected lowercase SHA-256 hex digest of sibling `7z.dll` (checked when binary is `7z.exe`).
    pub expected_dll_sha256: Option<String>,
    pub format: ArchiveFormatKind,
    pub compression_level: u8,
    pub max_threads: Option<u8>,
    pub encrypt_headers: bool,
    pub low_priority: bool,
    /// Optional split volume size in MiB (e.g. `4096` -> `-v4096m`).
    pub split_volume_mb: Option<u64>,
    /// Pre-validated extra compression switches (e.g. `-m0=lzma2`, `-mmt=6`).
    pub extra_switches: Vec<String>,
    /// Optional upper bound on total uncompressed bytes extracted from a single archive (zip-bomb defense).
    pub max_extract_bytes: Option<u64>,
    /// Hard wall-clock timeout for a single 7-Zip child process (`kill_on_drop` enforced).
    pub command_timeout: Duration,
}

impl SevenZipConfig {
    /// Discovers an installed official 7-Zip binary across bundled, Windows & Linux default paths.
    pub fn discover() -> Result<Self, ArchiverError> {
        let binary_path = find_seven_zip_binary().ok_or(ArchiverError::BinaryNotFound)?;
        Ok(Self {
            binary_path,
            expected_sha256: None,
            expected_dll_sha256: None,
            format: ArchiveFormatKind::SevenZip,
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            max_threads: Some(DEFAULT_MAX_THREADS),
            encrypt_headers: true,
            low_priority: true,
            split_volume_mb: None,
            extra_switches: Vec::new(),
            max_extract_bytes: None,
            command_timeout: Duration::from_secs(DEFAULT_COMMAND_TIMEOUT_SECS),
        })
    }

    pub fn with_expected_sha256(mut self, sha256_hex: impl Into<String>) -> Self {
        self.expected_sha256 = Some(sha256_hex.into());
        self
    }

    pub fn with_expected_dll_sha256(mut self, sha256_hex: impl Into<String>) -> Self {
        self.expected_dll_sha256 = Some(sha256_hex.into());
        self
    }

    pub fn with_max_extract_bytes(mut self, max_bytes: u64) -> Self {
        self.max_extract_bytes = Some(max_bytes);
        self
    }

    pub fn validate(&self) -> Result<(), ArchiverError> {
        if self.compression_level > MAX_COMPRESSION_LEVEL {
            return Err(ArchiverError::InvalidCompressionLevel(
                self.compression_level,
            ));
        }
        if self.split_volume_mb.is_some() {
            return Err(ArchiverError::UnsupportedConfig(
                "Multi-volume split archives (split_volume_mb) are disabled until multi-volume WORM manifests exist; SMB3 streaming and S3 Multipart already support arbitrarily large single archives (#90)."
                    .to_string(),
            ));
        }
        if !self.binary_path.is_file() {
            return Err(ArchiverError::BinaryNotFound);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveResult {
    pub archive_path: PathBuf,
    pub archive_size_bytes: u64,
    pub archive_sha256: String,
    pub original_size_bytes: u64,
    pub encrypted: bool,
    pub header_encrypted: bool,
    pub compression_level: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveMemberInfo {
    pub path: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub is_symlink: bool,
}

/// Hash-verified wrapper around the official 7-Zip CLI (`7z.exe` / `7zz`).
/// Passwords are supplied strictly over piped stdin (never exposed on process `argv`).
#[derive(Debug, Clone)]
pub struct SevenZipArchiver {
    config: SevenZipConfig,
}

impl SevenZipArchiver {
    pub fn new(config: SevenZipConfig) -> Result<Self, ArchiverError> {
        config.validate()?;
        Ok(Self { config })
    }

    #[must_use]
    pub fn config(&self) -> &SevenZipConfig {
        &self.config
    }

    /// Computes and verifies the SHA-256 digest of the configured 7-Zip binary (and sibling `7z.dll`
    /// when invoking Windows `7z.exe`) before execution.
    pub fn verify_binary(&self) -> Result<String, ArchiverError> {
        self.config.validate()?;
        let (actual_hash, _) = sha256_file(&self.config.binary_path)?;
        if let Some(expected) = &self.config.expected_sha256
            && !actual_hash.eq_ignore_ascii_case(expected.trim())
        {
            return Err(ArchiverError::BinaryHashMismatch {
                path: self.config.binary_path.display().to_string(),
                expected: expected.clone(),
                actual: actual_hash,
            });
        }

        // On Windows `7z.exe` dynamically loads sibling `7z.dll` from its directory; verify it too!
        let is_7z_exe = self
            .config
            .binary_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("7z.exe"));
        if is_7z_exe && let Some(parent) = self.config.binary_path.parent() {
            let dll_path = parent.join("7z.dll");
            if !dll_path.is_file() {
                return Err(ArchiverError::DllNotFound(dll_path.display().to_string()));
            }
            if let Some(expected_dll) = &self.config.expected_dll_sha256 {
                let (actual_dll, _) = sha256_file(&dll_path)?;
                if !actual_dll.eq_ignore_ascii_case(expected_dll.trim()) {
                    return Err(ArchiverError::BinaryHashMismatch {
                        path: dll_path.display().to_string(),
                        expected: expected_dll.clone(),
                        actual: actual_dll,
                    });
                }
            }
        }

        Ok(actual_hash)
    }

    async fn verify_binary_async(&self) -> Result<String, ArchiverError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.verify_binary())
            .await
            .map_err(|e| ArchiverError::ProcessIo(std::io::Error::other(e.to_string())))?
    }

    /// Queries the 7-Zip banner and parses `(major, minor)` version (e.g. `(26, 6)`).
    pub async fn detect_version(&self) -> Result<Option<(u16, u16)>, ArchiverError> {
        self.verify_binary_async().await?;
        let mut cmd = self.build_base_command();
        cmd.arg("i");
        let output = self.run_command_with_stdin(cmd, None, false).await?;
        let banner = String::from_utf8_lossy(&output.stdout);
        Ok(parse_seven_zip_version(&banner))
    }

    /// Compresses and optionally AES-256 encrypts (with `-mhe=on`) a single backup file into `.7z`.
    pub async fn compress_file(
        &self,
        input_file: &Path,
        output_archive: &Path,
        password: Option<&SecretString>,
    ) -> Result<ArchiveResult, ArchiverError> {
        self.compress_files(input_file, &[], output_archive, password)
            .await
    }

    /// Compresses a primary backup file plus optional sidecar files (e.g., PostgreSQL `globals.sql`)
    /// into a single verified AES-256 (`-mhe=on`) `.7z` archive.
    /// The encryption password is sent strictly via piped stdin — never on `argv`.
    pub async fn compress_files(
        &self,
        input_file: &Path,
        extra_files: &[PathBuf],
        output_archive: &Path,
        password: Option<&SecretString>,
    ) -> Result<ArchiveResult, ArchiverError> {
        let valid_password = validate_optional_password(password)?;
        self.verify_binary_async().await?;

        let meta = tokio::fs::metadata(input_file)
            .await
            .map_err(|_| ArchiverError::InputNotFound(input_file.display().to_string()))?;
        if !meta.is_file() {
            return Err(ArchiverError::InputNotFound(
                input_file.display().to_string(),
            ));
        }
        let mut original_size_bytes = meta.len();
        for extra in extra_files {
            let em = tokio::fs::metadata(extra)
                .await
                .map_err(|_| ArchiverError::InputNotFound(extra.display().to_string()))?;
            if !em.is_file() {
                return Err(ArchiverError::InputNotFound(extra.display().to_string()));
            }
            original_size_bytes = original_size_bytes.saturating_add(em.len());
        }

        if tokio::fs::try_exists(output_archive).await? {
            tokio::fs::remove_file(output_archive).await?;
        }

        let mut cmd = self.build_base_command();
        let format_flag = match self.config.format {
            ArchiveFormatKind::SevenZip => "-t7z",
            ArchiveFormatKind::Zip => "-tzip",
        };
        cmd.arg("a")
            .arg(format_flag)
            .arg("-bd")
            .arg("-y")
            .arg(format!("-mx={}", self.config.compression_level));

        if let Some(threads) = self.config.max_threads {
            cmd.arg(format!("-mmt={threads}"));
        }
        if let Some(vol_mb) = self.config.split_volume_mb
            && vol_mb > 0
        {
            cmd.arg(format!("-v{vol_mb}m"));
        }
        for sw in &self.config.extra_switches {
            cmd.arg(sw);
        }

        let encrypted = valid_password.is_some();
        let header_encrypted = encrypted
            && self.config.format == ArchiveFormatKind::SevenZip
            && self.config.encrypt_headers;
        if encrypted {
            if self.config.format == ArchiveFormatKind::Zip {
                cmd.arg("-mem=AES256");
            } else if self.config.encrypt_headers {
                cmd.arg("-mhe=on");
            }
            // Bare `-p` instructs 7-Zip to read the passphrase from stdin without exposing it in argv.
            cmd.arg("-p");
        }

        cmd.arg("--").arg(output_archive).arg(input_file);
        for extra in extra_files {
            cmd.arg(extra);
        }

        debug!(
            input = %input_file.display(),
            output = %output_archive.display(),
            level = self.config.compression_level,
            encrypted,
            header_encrypted,
            "Running 7-Zip compression"
        );

        let output = self
            .run_command_with_stdin(cmd, valid_password, true)
            .await?;
        if !output.status.success() {
            return Err(ArchiverError::CommandFailed {
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        // Verify archive integrity immediately before hashing and upload (supports split .001 volumes).
        let primary_path = if tokio::fs::try_exists(output_archive).await? {
            output_archive.to_path_buf()
        } else {
            let mut vol1 = output_archive.as_os_str().to_os_string();
            vol1.push(".001");
            PathBuf::from(vol1)
        };
        self.test_archive_verified(&primary_path, valid_password)
            .await?;

        let hash_path = primary_path.clone();
        let (archive_sha256, archive_size_bytes) =
            tokio::task::spawn_blocking(move || sha256_file(&hash_path))
                .await
                .map_err(|e| ArchiverError::ProcessIo(std::io::Error::other(e.to_string())))??;

        info!(
            archive = %primary_path.display(),
            original_size_bytes,
            archive_size_bytes,
            "7-Zip archive created and verified"
        );

        Ok(ArchiveResult {
            archive_path: primary_path,
            archive_size_bytes,
            archive_sha256,
            original_size_bytes,
            encrypted,
            header_encrypted,
            compression_level: self.config.compression_level,
        })
    }

    /// Runs `7z t` to verify archive integrity and password correctness (passphrase via stdin only).
    pub async fn test_archive(
        &self,
        archive_path: &Path,
        password: Option<&SecretString>,
    ) -> Result<(), ArchiverError> {
        let valid_password = validate_optional_password(password)?;
        self.verify_binary_async().await?;
        self.test_archive_verified(archive_path, valid_password)
            .await
    }

    async fn test_archive_verified(
        &self,
        archive_path: &Path,
        valid_password: Option<&SecretString>,
    ) -> Result<(), ArchiverError> {
        let mut cmd = self.build_base_command();
        cmd.arg("t")
            .arg("-bd")
            .arg("-y")
            .arg("--")
            .arg(archive_path);

        let output = self
            .run_command_with_stdin(cmd, valid_password, false)
            .await?;
        if !output.status.success() {
            return Err(ArchiverError::CommandFailed {
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    /// Audits archive members (`7z l -slt`) against Zip-Slip, symlinks, and zip-bombs,
    /// then safely extracts regular files into `destination_dir`.
    pub async fn extract_archive(
        &self,
        archive_path: &Path,
        destination_dir: &Path,
        password: Option<&SecretString>,
    ) -> Result<Vec<ArchiveMemberInfo>, ArchiverError> {
        let valid_password = validate_optional_password(password)?;
        // Hash-verify the 7-Zip binary once per operation instead of re-hashing on list + extract (#105).
        self.verify_binary_async().await?;
        let listing = self
            .list_archive_verified(archive_path, valid_password)
            .await?;
        let members = parse_slt_members(&listing);
        validate_archive_members(&members, self.config.max_extract_bytes)?;

        tokio::fs::create_dir_all(destination_dir).await?;

        let mut out_arg = OsString::from("-o");
        out_arg.push(destination_dir.as_os_str());

        let mut cmd = self.build_base_command();
        cmd.arg("x")
            .arg("-bd")
            .arg("-y")
            .arg(out_arg)
            .arg("--")
            .arg(archive_path);

        let output = self
            .run_command_with_stdin(cmd, valid_password, false)
            .await?;
        if !output.status.success() {
            return Err(ArchiverError::CommandFailed {
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        // Verify every extracted member exists as a regular file (never a symlink).
        for member in &members {
            let dest = destination_dir.join(&member.path);
            let meta = tokio::fs::symlink_metadata(&dest).await.map_err(|_| {
                ArchiverError::UnsafeArchiveMember(format!(
                    "expected extracted file '{}' missing after 7-Zip extraction",
                    member.path
                ))
            })?;
            if !meta.file_type().is_file() {
                return Err(ArchiverError::UnsafeArchiveMember(format!(
                    "extracted entry '{}' is not a regular file",
                    member.path
                )));
            }
        }

        Ok(members)
    }

    /// Lists archive contents (`7z l -slt`). Fails if header encryption (`-mhe=on`) is active and no/wrong password is given.
    pub async fn list_archive(
        &self,
        archive_path: &Path,
        password: Option<&SecretString>,
    ) -> Result<String, ArchiverError> {
        let valid_password = validate_optional_password(password)?;
        self.verify_binary_async().await?;
        self.list_archive_verified(archive_path, valid_password)
            .await
    }

    async fn list_archive_verified(
        &self,
        archive_path: &Path,
        valid_password: Option<&SecretString>,
    ) -> Result<String, ArchiverError> {
        let mut cmd = self.build_base_command();
        cmd.arg("l")
            .arg("-slt")
            .arg("-bd")
            .arg("-y")
            .arg("--")
            .arg(archive_path);

        let output = self
            .run_command_with_stdin(cmd, valid_password, false)
            .await?;
        if !output.status.success() {
            return Err(ArchiverError::CommandFailed {
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn build_base_command(&self) -> Command {
        // Always spawn the verified binary directly (never unverified `$PATH` wrappers like `nice`).
        // On Linux, process niceness is configured cleanly via systemd `Nice=19`.
        let mut cmd = Command::new(&self.config.binary_path);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(windows)]
        if self.config.low_priority {
            cmd.creation_flags(BELOW_NORMAL_PRIORITY_CLASS);
        }

        cmd
    }

    async fn run_command_with_stdin(
        &self,
        mut cmd: Command,
        password: Option<&SecretString>,
        repeat_for_confirmation: bool,
    ) -> Result<std::process::Output, ArchiverError> {
        let mut child = cmd.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            if let Some(secret) = password {
                let mut payload = Zeroizing::new(Vec::with_capacity(secret.expose().len() * 2 + 2));
                payload.extend_from_slice(secret.expose().as_bytes());
                payload.push(b'\n');
                if repeat_for_confirmation {
                    // Some 7-Zip builds prompt twice (Enter + Reenter) when `-p` reads from stdin.
                    payload.extend_from_slice(secret.expose().as_bytes());
                    payload.push(b'\n');
                }
                let _ = stdin.write_all(&payload).await;
                let _ = stdin.flush().await;
            }
            // Close stdin immediately so 7-Zip never blocks waiting for interactive input.
            drop(stdin);
        }

        let timeout_secs = self.config.command_timeout.as_secs();
        tokio::time::timeout(self.config.command_timeout, child.wait_with_output())
            .await
            .map_err(|_| ArchiverError::Timeout(timeout_secs))?
            .map_err(ArchiverError::ProcessIo)
    }
}

fn validate_optional_password(
    password: Option<&SecretString>,
) -> Result<Option<&SecretString>, ArchiverError> {
    let Some(secret) = password else {
        return Ok(None);
    };
    let raw = secret.expose();
    if raw.trim().is_empty() {
        return Err(ArchiverError::EmptyPassword);
    }
    if raw.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(ArchiverError::InvalidPassword);
    }
    Ok(Some(secret))
}

/// Parses `7z l -slt` member sections into structured entries for pre-extraction security checks.
#[must_use]
pub fn parse_slt_members(listing: &str) -> Vec<ArchiveMemberInfo> {
    let Some((_, entries_part)) = listing.split_once("----------") else {
        return Vec::new();
    };
    let mut members = Vec::new();
    let mut cur_path: Option<String> = None;
    let mut cur_size: u64 = 0;
    let mut cur_dir = false;
    let mut cur_symlink = false;

    let flush = |members: &mut Vec<ArchiveMemberInfo>,
                 path: &mut Option<String>,
                 size: &mut u64,
                 is_dir: &mut bool,
                 is_symlink: &mut bool| {
        if let Some(p) = path.take() {
            members.push(ArchiveMemberInfo {
                path: p,
                size_bytes: *size,
                is_dir: *is_dir,
                is_symlink: *is_symlink,
            });
        }
        *size = 0;
        *is_dir = false;
        *is_symlink = false;
    };

    for raw_line in entries_part.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush(
                &mut members,
                &mut cur_path,
                &mut cur_size,
                &mut cur_dir,
                &mut cur_symlink,
            );
            continue;
        }
        if let Some(val) = line.strip_prefix("Path = ") {
            cur_path = Some(val.to_string());
        } else if let Some(val) = line.strip_prefix("Size = ") {
            cur_size = val.trim().parse::<u64>().unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("Folder = ") {
            cur_dir = val.trim() == "+";
        } else if let Some(val) = line.strip_prefix("Symbolic Link = ") {
            if !val.trim().is_empty() {
                cur_symlink = true;
            }
        } else if let Some(val) = line.strip_prefix("Attributes = ") {
            let attr = val.trim();
            if attr.starts_with('D') || attr.starts_with('d') {
                cur_dir = true;
            }
            // Windows reparse point (`L`) or Unix symlink mode (`l...` after space).
            if attr.contains('L') || attr.split_whitespace().any(|tok| tok.starts_with('l')) {
                cur_symlink = true;
            }
        }
    }
    flush(
        &mut members,
        &mut cur_path,
        &mut cur_size,
        &mut cur_dir,
        &mut cur_symlink,
    );
    members
}

/// Validates every parsed archive member against Zip-Slip traversal, symlinks, directories, and zip-bombs.
pub fn validate_archive_members(
    members: &[ArchiveMemberInfo],
    max_extract_bytes: Option<u64>,
) -> Result<(), ArchiverError> {
    if members.is_empty() {
        return Err(ArchiverError::UnsafeArchiveMember(
            "archive contains zero extractable members".to_string(),
        ));
    }
    let mut total_bytes: u64 = 0;
    for member in members {
        if member.is_symlink {
            return Err(ArchiverError::UnsafeArchiveMember(format!(
                "symlink member '{}' is forbidden",
                member.path
            )));
        }
        if member.is_dir {
            return Err(ArchiverError::UnsafeArchiveMember(format!(
                "directory member '{}' is forbidden (archives must contain flat files only)",
                member.path
            )));
        }
        validate_single_filename(&member.path, "archive_member")
            .map_err(|e| ArchiverError::UnsafeArchiveMember(e.to_string()))?;
        total_bytes = total_bytes.saturating_add(member.size_bytes);
    }
    if let Some(cap) = max_extract_bytes
        && total_bytes > cap
    {
        return Err(ArchiverError::ArchiveTooLarge {
            actual_bytes: total_bytes,
            max_bytes: cap,
        });
    }
    Ok(())
}

/// Parses `"7-Zip 26.06 ..."` or `"7-Zip (z) 24.09 ..."` banners into `(major, minor)`.
#[must_use]
pub fn parse_seven_zip_version(banner: &str) -> Option<(u16, u16)> {
    for line in banner.lines() {
        if !line.contains("7-Zip") {
            continue;
        }
        for tok in line.split_whitespace() {
            if let Some((maj, min)) = tok.split_once('.')
                && let (Ok(m), Ok(n)) = (maj.parse::<u16>(), min.parse::<u16>())
            {
                return Some((m, n));
            }
        }
    }
    None
}

/// Returns `true` if a detected 7-Zip version is older than `25.01` (affected by CVE-2025-11001/11002/55188).
#[must_use]
pub const fn is_known_vulnerable_version(version: (u16, u16)) -> bool {
    version.0 < MIN_SAFE_SEVEN_ZIP_VERSION.0
        || (version.0 == MIN_SAFE_SEVEN_ZIP_VERSION.0 && version.1 < MIN_SAFE_SEVEN_ZIP_VERSION.1)
}

#[must_use]
pub fn find_seven_zip_binary() -> Option<PathBuf> {
    let names: &[&str] = if cfg!(windows) {
        &["7z.exe", "7zz.exe"]
    } else {
        &["7zz", "7z"]
    };

    // Prefer a bundled official 7-Zip binary placed alongside the DB2WORM executable (MSI / tarball).
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        for name in names {
            let bundled = exe_dir.join(name);
            if bundled.is_file() {
                return Some(bundled);
            }
        }
    }

    let candidates: &[&str] = if cfg!(windows) {
        &[
            r"C:\Program Files\7-Zip\7z.exe",
            r"C:\Program Files (x86)\7-Zip\7z.exe",
        ]
    } else {
        &["/usr/bin/7zz", "/usr/local/bin/7zz", "/usr/bin/7z"]
    };

    for candidate in candidates {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use db2worm_core::verify_file_sha256;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn slt_parser_member_validation_and_version_checks_enforce_safety() {
        assert_eq!(
            parse_seven_zip_version("7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov"),
            Some((26, 6))
        );
        assert_eq!(
            parse_seven_zip_version("7-Zip (z) 24.09 (x64) : Linux"),
            Some((24, 9))
        );
        assert_eq!(parse_seven_zip_version("unrelated banner"), None);
        assert_eq!(parse_seven_zip_version("7-Zip without-numeric-ver"), None);
        assert!(is_known_vulnerable_version((24, 9)));
        assert!(is_known_vulnerable_version((25, 0)));
        assert!(!is_known_vulnerable_version((25, 1)));
        assert!(!is_known_vulnerable_version((26, 6)));

        assert!(parse_slt_members("no separator here").is_empty());

        let slt = "\
----------
Path = orders.bak
Size = 4096
Attributes = A

Path = ../evil.sh
Size = 10
Attributes = A

Path = link_out
Size = 0
Attributes = L -rw-r--r--
Symbolic Link = /etc/passwd

Path = unix_link
Size = 0
Attributes = _ lrwxrwxrwx

Path = folder_a
Size = 0
Folder = +
Attributes = D
";
        let members = parse_slt_members(slt);
        assert_eq!(members.len(), 5);
        assert!(members[3].is_symlink);
        assert!(members[4].is_dir);
        assert!(validate_archive_members(&members[0..1], Some(4096)).is_ok());
        assert!(matches!(
            validate_archive_members(&members[0..1], Some(4095)),
            Err(ArchiverError::ArchiveTooLarge {
                actual_bytes: 4096,
                max_bytes: 4095
            })
        ));
        assert!(matches!(
            validate_archive_members(&members[1..2], None),
            Err(ArchiverError::UnsafeArchiveMember(_))
        ));
        assert!(matches!(
            validate_archive_members(&members[2..3], None),
            Err(ArchiverError::UnsafeArchiveMember(_))
        ));
        assert!(matches!(
            validate_archive_members(&members[3..4], None),
            Err(ArchiverError::UnsafeArchiveMember(_))
        ));
        assert!(matches!(
            validate_archive_members(&members[4..5], None),
            Err(ArchiverError::UnsafeArchiveMember(_))
        ));
        assert!(matches!(
            validate_archive_members(&[], None),
            Err(ArchiverError::UnsafeArchiveMember(_))
        ));

        // Cross-platform verification of Windows sibling `7z.dll` presence & SHA-256 pinning
        let fake_dir = tempdir().unwrap();
        let fake_exe = fake_dir.path().join("7z.exe");
        std::fs::write(&fake_exe, b"fake-7z-exe").unwrap();
        let (exe_sha, _) = sha256_file(&fake_exe).unwrap();
        let fake_cfg = SevenZipConfig {
            binary_path: fake_exe.clone(),
            expected_sha256: Some(exe_sha),
            expected_dll_sha256: None,
            format: ArchiveFormatKind::SevenZip,
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            max_threads: Some(DEFAULT_MAX_THREADS),
            encrypt_headers: true,
            low_priority: true,
            split_volume_mb: None,
            extra_switches: Vec::new(),
            max_extract_bytes: None,
            command_timeout: Duration::from_secs(DEFAULT_COMMAND_TIMEOUT_SECS),
        };
        let no_dll_archiver = SevenZipArchiver::new(fake_cfg.clone()).unwrap();
        assert!(matches!(
            no_dll_archiver.verify_binary(),
            Err(ArchiverError::DllNotFound(_))
        ));
        let fake_dll = fake_dir.path().join("7z.dll");
        std::fs::write(&fake_dll, b"fake-7z-dll").unwrap();
        let (dll_sha, _) = sha256_file(&fake_dll).unwrap();
        let good_dll_archiver =
            SevenZipArchiver::new(fake_cfg.clone().with_expected_dll_sha256(dll_sha)).unwrap();
        assert!(good_dll_archiver.verify_binary().is_ok());
        let bad_dll_archiver =
            SevenZipArchiver::new(fake_cfg.with_expected_dll_sha256("0".repeat(64))).unwrap();
        assert!(matches!(
            bad_dll_archiver.verify_binary(),
            Err(ArchiverError::BinaryHashMismatch { .. })
        ));

        // Empty / whitespace / newline passwords must be rejected cleanly
        let empty = SecretString::new("   ");
        assert!(matches!(
            validate_optional_password(Some(&empty)),
            Err(ArchiverError::EmptyPassword)
        ));
        let newline = SecretString::new("abc\ndef");
        assert!(matches!(
            validate_optional_password(Some(&newline)),
            Err(ArchiverError::InvalidPassword)
        ));
    }

    #[tokio::test]
    async fn real_seven_zip_encrypts_via_stdin_without_argv_secret_and_roundtrips() {
        let Ok(mut cfg) = SevenZipConfig::discover() else {
            if std::env::var_os("CI").is_some() {
                panic!("7-Zip binary must be installed in CI");
            }
            return;
        };

        let archiver_unpinned = SevenZipArchiver::new(cfg.clone()).unwrap();
        let bin_hash = archiver_unpinned.verify_binary().unwrap();
        assert_eq!(bin_hash.len(), 64);

        let detected_ver = archiver_unpinned.detect_version().await.unwrap();
        assert!(detected_ver.is_some());

        // Tampered hash must fail closed.
        let bad_cfg = cfg.clone().with_expected_sha256("0".repeat(64));
        let bad_archiver = SevenZipArchiver::new(bad_cfg).unwrap();
        assert!(matches!(
            bad_archiver.verify_binary(),
            Err(ArchiverError::BinaryHashMismatch { .. })
        ));

        // On Windows `7z.exe`, tampered `expected_dll_sha256` must ALSO fail closed!
        if cfg!(windows)
            && cfg
                .binary_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("7z.exe"))
        {
            let bad_dll_cfg = cfg.clone().with_expected_dll_sha256("0".repeat(64));
            let bad_dll_archiver = SevenZipArchiver::new(bad_dll_cfg).unwrap();
            assert!(matches!(
                bad_dll_archiver.verify_binary(),
                Err(ArchiverError::BinaryHashMismatch { .. })
            ));
        }

        // Pinned valid hash succeeds.
        cfg = cfg.with_expected_sha256(bin_hash);
        let archiver = SevenZipArchiver::new(cfg).unwrap();

        let dir = tempdir().unwrap();
        let input = dir.path().join("eazybusiness_FULL.bak");
        let payload = b"Simulated SQL Server backup payload ".repeat(1000);
        std::fs::write(&input, &payload).unwrap();
        let (orig_hash, _) = sha256_file(&input).unwrap();

        let archive = dir.path().join("eazybusiness_FULL.7z");
        let password = SecretString::new("Db2Worm-Test-Passphrase!2026");

        // Empty password must NEVER downgrade silently to unencrypted archive!
        let blank_pw = SecretString::new("   ");
        assert!(matches!(
            archiver
                .compress_file(&input, &archive, Some(&blank_pw))
                .await,
            Err(ArchiverError::EmptyPassword)
        ));

        let res = archiver
            .compress_file(&input, &archive, Some(&password))
            .await
            .unwrap();
        assert!(res.encrypted);
        assert!(res.header_encrypted);
        assert!(res.archive_size_bytes < res.original_size_bytes);
        assert!(verify_file_sha256(&archive, &res.archive_sha256).unwrap());

        // Without password, `-mhe=on` must prevent listing even filenames (and never hang)!
        assert!(archiver.list_archive(&archive, None).await.is_err());
        let wrong = SecretString::new("wrong-password");
        assert!(archiver.list_archive(&archive, Some(&wrong)).await.is_err());

        // With correct password via stdin, listing & extraction match byte-for-byte.
        let listing = archiver
            .list_archive(&archive, Some(&password))
            .await
            .unwrap();
        assert!(listing.contains("eazybusiness_FULL.bak"));

        let out_dir = dir.path().join("restored");
        let members = archiver
            .extract_archive(&archive, &out_dir, Some(&password))
            .await
            .unwrap();
        assert_eq!(members.len(), 1);
        let restored = out_dir.join("eazybusiness_FULL.bak");
        assert!(verify_file_sha256(&restored, &orig_hash).unwrap());

        // Zip-bomb cap rejects archives whose uncompressed size exceeds max_extract_bytes
        let capped =
            SevenZipArchiver::new(archiver.config().clone().with_max_extract_bytes(10)).unwrap();
        assert!(matches!(
            capped
                .extract_archive(&archive, &dir.path().join("capped_out"), Some(&password))
                .await,
            Err(ArchiverError::ArchiveTooLarge { .. })
        ));

        // Multi-file archive (e.g., PostgreSQL dump + globals.sql sidecar)
        let sidecar = dir.path().join("shop_globals.sql");
        std::fs::write(&sidecar, b"CREATE ROLE app_user;\n").unwrap();
        let multi_archive = dir.path().join("shop_with_globals.7z");
        let multi_res = archiver
            .compress_files(
                &input,
                std::slice::from_ref(&sidecar),
                &multi_archive,
                Some(&password),
            )
            .await
            .unwrap();
        assert_eq!(
            multi_res.original_size_bytes,
            res.original_size_bytes + std::fs::metadata(&sidecar).unwrap().len()
        );
        let multi_list = archiver
            .list_archive(&multi_archive, Some(&password))
            .await
            .unwrap();
        assert!(multi_list.contains("shop_globals.sql"));
        assert!(matches!(
            archiver
                .compress_files(
                    &input,
                    &[dir.path().join("missing_globals.sql")],
                    &multi_archive,
                    None
                )
                .await,
            Err(ArchiverError::InputNotFound(_))
        ));

        // Corrupt archive error paths & overwriting existing archive
        let corrupt = dir.path().join("corrupt.7z");
        std::fs::write(&corrupt, b"not-a-valid-7z-archive").unwrap();
        assert!(matches!(
            archiver.test_archive(&corrupt, None).await,
            Err(ArchiverError::CommandFailed { .. })
        ));
        assert!(matches!(
            archiver.extract_archive(&corrupt, &out_dir, None).await,
            Err(ArchiverError::CommandFailed { .. })
        ));
        archiver
            .compress_file(&input, &archive, None)
            .await
            .unwrap();

        // Standard ZIP + AES-256 + extra switches + split volume roundtrip
        let mut zip_cfg = archiver.config().clone();
        zip_cfg.format = ArchiveFormatKind::Zip;
        zip_cfg.extra_switches = vec!["-mmt=2".to_string()];
        let zip_archiver = SevenZipArchiver::new(zip_cfg).unwrap();
        let zip_out = dir.path().join("sample.zip");
        let zip_res = zip_archiver
            .compress_file(&input, &zip_out, Some(&password))
            .await
            .unwrap();
        assert!(zip_res.encrypted);
        assert!(!zip_res.header_encrypted);

        // Multi-volume split_volume_mb MUST be rejected cleanly so multi-part archives never truncate silently (#90)
        let mut split_cfg = archiver.config().clone();
        split_cfg.split_volume_mb = Some(1);
        assert!(matches!(
            SevenZipArchiver::new(split_cfg),
            Err(ArchiverError::UnsupportedConfig(_))
        ));

        // Validation guards
        let mut bad_level = archiver.config().clone();
        bad_level.compression_level = 10;
        assert!(matches!(
            SevenZipArchiver::new(bad_level),
            Err(ArchiverError::InvalidCompressionLevel(10))
        ));
        assert!(matches!(
            archiver
                .compress_file(&dir.path().join("missing.bak"), &archive, None)
                .await,
            Err(ArchiverError::InputNotFound(_))
        ));
        assert!(matches!(
            archiver.compress_file(dir.path(), &archive, None).await,
            Err(ArchiverError::InputNotFound(_))
        ));
        assert!(matches!(
            archiver
                .compress_files(&input, &[dir.path().to_path_buf()], &archive, None)
                .await,
            Err(ArchiverError::InputNotFound(_))
        ));
        let mut missing_bin = archiver.config().clone();
        missing_bin.binary_path = dir.path().join("nonexistent-7z");
        assert!(matches!(
            SevenZipArchiver::new(missing_bin),
            Err(ArchiverError::BinaryNotFound)
        ));
    }
}
