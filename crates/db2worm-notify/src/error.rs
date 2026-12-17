use thiserror::Error;

#[derive(Debug, Error)]
pub enum NotifyError {
    #[error("HTTP delivery to '{host}' failed: {detail}")]
    HttpTransport { host: String, detail: String },

    #[error("HTTP delivery to '{host}' returned non-success status {status}")]
    HttpStatus { host: String, status: u16 },

    #[error("Invalid notification URL: {0}")]
    InvalidUrl(String),

    #[error("HTTP client initialization error: {0}")]
    HttpClient(#[from] reqwest::Error),

    #[error("SMTP delivery error: {0}")]
    Smtp(String),

    #[error("Alert state I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Alert state JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
