use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::CoreError;

/// Streaming read buffer size for SHA-256 hashing (256 KiB = 262,144 bytes, #105).
pub const HASH_BUFFER_SIZE_BYTES: usize = 262_144;

/// Computes lowercase hex SHA-256 and exact byte length of a file in a single streaming pass.
pub fn sha256_file(path: &Path) -> Result<(String, u64), CoreError> {
    let file = File::open(path).map_err(|source| CoreError::Io {
        path: path.display().to_string(),
        source,
    })?;

    let mut reader = BufReader::with_capacity(HASH_BUFFER_SIZE_BYTES, file);
    let mut hasher = Sha256::new();
    let total_bytes = std::io::copy(&mut reader, &mut hasher).map_err(|source| CoreError::Io {
        path: path.display().to_string(),
        source,
    })?;

    let digest = hex::encode(hasher.finalize());
    Ok((digest, total_bytes))
}

/// Verifies that a file matches an expected SHA-256 hex digest (case-insensitive).
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<bool, CoreError> {
    let (actual, _) = sha256_file(path)?;
    Ok(actual.eq_ignore_ascii_case(expected_hex.trim()))
}
