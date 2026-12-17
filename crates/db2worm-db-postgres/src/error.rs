use thiserror::Error;

#[derive(Debug, Error)]
pub enum PgError {
    #[error("PostgreSQL CLI tool '{0}' not found in configured path or PATH")]
    ToolNotFound(String),

    #[error("Invalid PostgreSQL configuration: {0}")]
    InvalidConfig(String),

    #[error("PostgreSQL command '{tool}' timed out after {timeout_secs}s and was terminated")]
    Timeout { tool: String, timeout_secs: u64 },

    #[error("PostgreSQL command '{tool}' exited with code {code:?}: {stderr}")]
    CommandFailed {
        tool: String,
        code: Option<i32>,
        stderr: String,
    },

    #[error("Invalid PostgreSQL WAL segment filename '{0}'")]
    InvalidWalFilename(String),

    #[error("No verified PostgreSQL base backup found before requested target time")]
    NoBaseBackupFound,

    #[error(
        "WAL gap detected on timeline {timeline}: expected segment '{expected}', next available is '{next_available}'"
    )]
    WalGapDetected {
        timeline: u32,
        expected: String,
        next_available: String,
    },

    #[error(
        "PostgreSQL PITR chain only covers up to {covered_until}, before requested {requested}"
    )]
    TargetTimeNotCovered {
        covered_until: String,
        requested: String,
    },

    #[error("Process I/O error: {0}")]
    Io(#[from] std::io::Error),
}
