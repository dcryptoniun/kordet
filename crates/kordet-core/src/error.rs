//! Error types for `kordet-core`.

use thiserror::Error;

/// Unified result type for `kordet-core`.
pub type Result<T> = std::result::Result<T, KordetError>;

/// Errors returned by the Kordet transfer engine.
#[derive(Debug, Error)]
pub enum KordetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP / network error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("SQLite state error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("URL parse error: {0}")]
    Url(#[from] url::ParseError),

    #[error("invalid configuration: {0}")]
    Config(String),

    #[error("disallowed endpoint: {0}")]
    DisallowedEndpoint(String),

    #[error("encryption error: {0}")]
    Crypto(String),

    #[error(
        "integrity verification failed for part {part_number}: expected {expected}, got {actual}"
    )]
    IntegrityMismatch {
        part_number: u32,
        expected: String,
        actual: String,
    },

    #[error("Merkle root mismatch: expected {expected}, got {actual}")]
    MerkleRootMismatch { expected: String, actual: String },

    #[error("invalid share link: {0}")]
    InvalidLink(String),

    #[error("storage API error ({status}): {message}")]
    StorageApi { status: u16, message: String },

    #[error("transfer not found: {0}")]
    TransferNotFound(String),

    #[error("transfer cancelled")]
    Cancelled,

    #[error("transfer paused")]
    Paused,

    #[error("payload exceeds maximum S3/R2 multipart limit (10,000 parts): {0}")]
    TooManyParts(String),

    #[error("archive path traversal rejected: {0}")]
    UnsafeArchivePath(String),

    #[error("rate limit parse error: {0}")]
    InvalidRate(String),

    #[error("signing error: {0}")]
    Signing(String),
}
