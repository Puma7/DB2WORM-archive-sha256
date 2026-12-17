use thiserror::Error;

#[derive(Debug, Error)]
pub enum MsSqlError {
    #[error("Invalid SQL Server identifier or path: {0}")]
    InvalidInput(String),

    #[error("Authentication method not supported on this platform: {0}")]
    UnsupportedAuth(String),

    #[error("No valid FULL backup found before target time")]
    NoFullBackupFound,

    #[error(
        "LSN gap detected in transaction log chain: expected LSN <= {expected_lsn}, next available log starts at {next_first_lsn} ({next_file})"
    )]
    LogGapDetected {
        expected_lsn: u128,
        next_first_lsn: u128,
        next_file: String,
    },

    #[error(
        "Backup chain only covers up to {covered_until}, before requested point-in-time {requested}"
    )]
    TargetTimeNotCovered {
        covered_until: String,
        requested: String,
    },

    #[error("Backup header could not be read or parsed for '{0}'")]
    MissingBackupHeader(String),

    #[error("SQL Server operation '{operation}' timed out after {timeout_secs}s")]
    Timeout {
        operation: String,
        timeout_secs: u64,
    },

    #[cfg(feature = "client")]
    #[error("SQL Server TDS driver error: {0}")]
    Tiberius(#[from] tiberius::error::Error),

    #[error("Network/I/O error connecting to SQL Server: {0}")]
    Io(#[from] std::io::Error),
}
