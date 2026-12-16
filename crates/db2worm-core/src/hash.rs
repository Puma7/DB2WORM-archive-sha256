use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::CoreError;

/// Streaming read buffer size for SHA-256 hashing (4 MiB = 4,194,304 bytes).
pub const HASH_BUFFER_SIZE_BYTES: usize = 4_194_304;

/// Computes lowercase hex SHA-256 and exact byte length of a file in a single streaming pass.
pub fn sha256_file(path: &Path) -> Result<(String, u64), CoreError> {
    let mut file = File::open(path).map_err(|source| CoreError::Io {
        path: path.display().to_string(),
        source,
    })?;

    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_SIZE_BYTES];
    let mut total_bytes: u64 = 0;

    loop {
        let read_bytes = file.read(&mut buffer).map_err(|source| CoreError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if read_bytes == 0 {
            break;
        }
        hasher.update(&buffer[..read_bytes]);
        total_bytes = total_bytes.saturating_add(read_bytes as u64);
    }

    let digest = hex::encode(hasher.finalize());
    Ok((digest, total_bytes))
}

/// Verifies that a file matches an expected SHA-256 hex digest (case-insensitive).
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<bool, CoreError> {
    let (actual, _) = sha256_file(path)?;
    Ok(actual.eq_ignore_ascii_case(expected_hex.trim()))
}
