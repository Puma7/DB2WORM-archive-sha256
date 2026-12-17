use std::path::{Path, PathBuf};
use std::process::Stdio;

use db2worm_core::{CoreError, SecretString, sha256_file};
use thiserror::Error;
use tokio::process::Command;
use tracing::{debug, info};

/// Balanced LZMA2 compression level: strong size reduction without saturating server RAM/CPU.
pub const DEFAULT_COMPRESSION_LEVEL: u8 = 3;
/// Default thread cap so 7-Zip does not starve a live SQL Server instance.
pub const DEFAULT_MAX_THREADS: u8 = 2;
/// Maximum valid 7-Zip compression level.
pub const MAX_COMPRESSION_LEVEL: u8 = 9;

#[cfg(windows)]
const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;

#[derive(Debug, Error)]
pub enum ArchiverError {
    #[error("7-Zip binary not found (searched configured path and default locations)")]
    BinaryNotFound,

    #[error("7-Zip binary SHA-256 mismatch at '{path}': expected {expected}, got {actual}")]
    BinaryHashMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("Invalid compression level {0} (must be 0..=9)")]
    InvalidCompressionLevel(u8),

    #[error("Input file '{0}' does not exist")]
    InputNotFound(String),

    #[error("7-Zip exited with status {code:?}: {stderr}")]
    CommandFailed { code: Option<i32>, stderr: String },

    #[error("Core error: {0}")]
    Core(#[from] CoreError),

    #[error("Failed to execute 7-Zip process: {0}")]
    ProcessIo(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct SevenZipConfig {
    pub binary_path: PathBuf,
    /// Optional expected lowercase SHA-256 hex digest of the official `7z.exe`/`7zz` binary.
    pub expected_sha256: Option<String>,
    pub compression_level: u8,
    pub max_threads: Option<u8>,
    pub encrypt_headers: bool,
    pub low_priority: bool,
}

impl SevenZipConfig {
    /// Discovers an installed official 7-Zip binary across Windows & Linux default paths.
    pub fn discover() -> Result<Self, ArchiverError> {
        let binary_path = find_seven_zip_binary().ok_or(ArchiverError::BinaryNotFound)?;
        Ok(Self {
            binary_path,
            expected_sha256: None,
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            max_threads: Some(DEFAULT_MAX_THREADS),
            encrypt_headers: true,
            low_priority: true,
        })
    }

    pub fn with_expected_sha256(mut self, sha256_hex: impl Into<String>) -> Self {
        self.expected_sha256 = Some(sha256_hex.into());
        self
    }

    pub fn validate(&self) -> Result<(), ArchiverError> {
        if self.compression_level > MAX_COMPRESSION_LEVEL {
            return Err(ArchiverError::InvalidCompressionLevel(
                self.compression_level,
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

/// Hash-verified wrapper around the official 7-Zip CLI (`7z.exe` / `7zz`).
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

    /// Computes and verifies the SHA-256 digest of the configured 7-Zip binary before execution.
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
        Ok(actual_hash)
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
    pub async fn compress_files(
        &self,
        input_file: &Path,
        extra_files: &[PathBuf],
        output_archive: &Path,
        password: Option<&SecretString>,
    ) -> Result<ArchiveResult, ArchiverError> {
        self.verify_binary()?;
        if !input_file.is_file() {
            return Err(ArchiverError::InputNotFound(
                input_file.display().to_string(),
            ));
        }
        let mut original_size_bytes = std::fs::metadata(input_file)?.len();
        for extra in extra_files {
            if !extra.is_file() {
                return Err(ArchiverError::InputNotFound(extra.display().to_string()));
            }
            original_size_bytes =
                original_size_bytes.saturating_add(std::fs::metadata(extra)?.len());
        }

        if output_archive.exists() {
            std::fs::remove_file(output_archive)?;
        }

        let mut cmd = self.build_base_command();
        cmd.arg("a")
            .arg("-t7z")
            .arg("-bd")
            .arg("-y")
            .arg(format!("-mx={}", self.config.compression_level));

        if let Some(threads) = self.config.max_threads {
            cmd.arg(format!("-mmt={threads}"));
        }

        let encrypted = password.is_some_and(|p| !p.is_empty());
        let header_encrypted = encrypted && self.config.encrypt_headers;
        if let Some(secret) = password
            && !secret.is_empty()
        {
            if self.config.encrypt_headers {
                cmd.arg("-mhe=on");
            }
            cmd.arg(format!("-p{}", secret.expose()));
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

        let output = cmd.output().await?;
        if !output.status.success() {
            return Err(ArchiverError::CommandFailed {
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        // Verify archive integrity immediately before hashing and upload.
        self.test_archive(output_archive, password).await?;

        let (archive_sha256, archive_size_bytes) = sha256_file(output_archive)?;
        info!(
            archive = %output_archive.display(),
            original_size_bytes,
            archive_size_bytes,
            "7-Zip archive created and verified"
        );

        Ok(ArchiveResult {
            archive_path: output_archive.to_path_buf(),
            archive_size_bytes,
            archive_sha256,
            original_size_bytes,
            encrypted,
            header_encrypted,
            compression_level: self.config.compression_level,
        })
    }

    /// Runs `7z t` to verify archive integrity and password correctness.
    pub async fn test_archive(
        &self,
        archive_path: &Path,
        password: Option<&SecretString>,
    ) -> Result<(), ArchiverError> {
        self.verify_binary()?;
        let mut cmd = self.build_base_command();
        cmd.arg("t").arg("-bd").arg("-y");
        apply_password_arg(&mut cmd, password);
        cmd.arg("--").arg(archive_path);

        let output = cmd.output().await?;
        if !output.status.success() {
            return Err(ArchiverError::CommandFailed {
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    /// Extracts an archive into `destination_dir` (used during restore and automated test restores).
    pub async fn extract_archive(
        &self,
        archive_path: &Path,
        destination_dir: &Path,
        password: Option<&SecretString>,
    ) -> Result<(), ArchiverError> {
        self.verify_binary()?;
        std::fs::create_dir_all(destination_dir)?;

        let mut cmd = self.build_base_command();
        cmd.arg("x").arg("-bd").arg("-y");
        apply_password_arg(&mut cmd, password);
        cmd.arg(format!("-o{}", destination_dir.display()))
            .arg("--")
            .arg(archive_path);

        let output = cmd.output().await?;
        if !output.status.success() {
            return Err(ArchiverError::CommandFailed {
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    /// Lists archive contents (`7z l -slt`). Fails if header encryption (`-mhe=on`) is active and no/wrong password is given.
    pub async fn list_archive(
        &self,
        archive_path: &Path,
        password: Option<&SecretString>,
    ) -> Result<String, ArchiverError> {
        self.verify_binary()?;
        let mut cmd = self.build_base_command();
        cmd.arg("l").arg("-slt").arg("-bd").arg("-y");
        apply_password_arg(&mut cmd, password);
        cmd.arg("--").arg(archive_path);

        let output = cmd.output().await?;
        if !output.status.success() {
            return Err(ArchiverError::CommandFailed {
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn build_base_command(&self) -> Command {
        #[cfg(unix)]
        if self.config.low_priority {
            let mut cmd = Command::new("nice");
            cmd.arg("-n")
                .arg("19")
                .arg(&self.config.binary_path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            return cmd;
        }

        let mut cmd = Command::new(&self.config.binary_path);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        if self.config.low_priority {
            cmd.creation_flags(BELOW_NORMAL_PRIORITY_CLASS);
        }

        cmd
    }
}

fn apply_password_arg(cmd: &mut Command, password: Option<&SecretString>) {
    match password {
        Some(secret) if !secret.is_empty() => {
            cmd.arg(format!("-p{}", secret.expose()));
        }
        _ => {
            // Pass empty password so 7-Zip fails immediately instead of hanging on an interactive prompt.
            cmd.arg("-p");
        }
    }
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

    #[tokio::test]
    async fn real_seven_zip_encrypts_headers_and_roundtrips() {
        let Ok(mut cfg) = SevenZipConfig::discover() else {
            // Skip gracefully on minimal CI runners without 7-Zip installed.
            return;
        };

        let archiver_unpinned = SevenZipArchiver::new(cfg.clone()).unwrap();
        let bin_hash = archiver_unpinned.verify_binary().unwrap();
        assert_eq!(bin_hash.len(), 64);

        // Tampered hash must fail closed.
        let bad_cfg = cfg.clone().with_expected_sha256("0".repeat(64));
        let bad_archiver = SevenZipArchiver::new(bad_cfg).unwrap();
        assert!(matches!(
            bad_archiver.verify_binary(),
            Err(ArchiverError::BinaryHashMismatch { .. })
        ));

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

        let res = archiver
            .compress_file(&input, &archive, Some(&password))
            .await
            .unwrap();
        assert!(res.encrypted);
        assert!(res.header_encrypted);
        assert!(res.archive_size_bytes < res.original_size_bytes);
        assert!(verify_file_sha256(&archive, &res.archive_sha256).unwrap());

        // Without password, `-mhe=on` must prevent listing even filenames!
        assert!(archiver.list_archive(&archive, None).await.is_err());
        let wrong = SecretString::new("wrong-password");
        assert!(archiver.list_archive(&archive, Some(&wrong)).await.is_err());

        // With correct password, listing & extraction match byte-for-byte.
        let listing = archiver
            .list_archive(&archive, Some(&password))
            .await
            .unwrap();
        assert!(listing.contains("eazybusiness_FULL.bak"));

        let out_dir = dir.path().join("restored");
        archiver
            .extract_archive(&archive, &out_dir, Some(&password))
            .await
            .unwrap();
        let restored = out_dir.join("eazybusiness_FULL.bak");
        assert!(verify_file_sha256(&restored, &orig_hash).unwrap());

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

        // Corrupt archive error paths for test_archive & extract_archive + overwriting existing archive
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
        // Overwriting an existing archive path cleans and re-creates it cleanly
        archiver
            .compress_file(&input, &archive, None)
            .await
            .unwrap();

        // Validation guards: invalid compression level and missing input file.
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

        // BinaryHashMismatch & BinaryNotFound guards
        let wrong_hash_cfg = archiver
            .config()
            .clone()
            .with_expected_sha256("0".repeat(64));
        let wrong_hash_archiver = SevenZipArchiver::new(wrong_hash_cfg).unwrap();
        assert!(matches!(
            wrong_hash_archiver.verify_binary(),
            Err(ArchiverError::BinaryHashMismatch { .. })
        ));
        let mut missing_bin = archiver.config().clone();
        missing_bin.binary_path = dir.path().join("nonexistent-7z");
        assert!(matches!(
            SevenZipArchiver::new(missing_bin),
            Err(ArchiverError::BinaryNotFound)
        ));
    }
}
