use thiserror::Error;

#[derive(Debug, Error)]
pub enum NotifyError {
    #[error("HTTP webhook / heartbeat error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("SMTP delivery error: {0}")]
    Smtp(String),

    #[error("Alert state I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Alert state JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
