use thiserror::Error;

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("Storage error during catalog reconstruction: {0}")]
    Storage(#[from] db2worm_storage::StorageError),

    #[error("Core domain error: {0}")]
    Core(#[from] db2worm_core::CoreError),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}
