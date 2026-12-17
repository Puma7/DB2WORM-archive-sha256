use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error at '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("Manifest serialization error: {0}")]
    ManifestSerialization(#[from] serde_json::Error),

    #[error("Invalid manifest: {0}")]
    InvalidManifest(String),

    #[error(
        "Insufficient disk space on '{mount}': available {available_bytes} bytes, required {required_bytes} bytes"
    )]
    InsufficientDiskSpace {
        mount: String,
        available_bytes: u64,
        required_bytes: u64,
    },

    #[error("Unable to determine disk volume for path '{0}'")]
    DiskVolumeNotFound(String),
}
