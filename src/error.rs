use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, VeilError>;

#[derive(Debug, Error)]
pub enum VeilError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("transaction not found: {0}")]
    TxNotFound(String),

    #[error("invalid transaction state: {id} is `{status}`, expected `{expected}`")]
    InvalidTxState {
        id: String,
        status: String,
        expected: String,
    },

    #[error("invalid workspace directory: {0}")]
    InvalidWorkspace(PathBuf),

    #[error(
        "concurrent drift detected: {count} file(s) changed in the real workspace while shadow was running (refusing to overwrite; pass --force to override):\n{files}"
    )]
    DriftConflict { count: usize, files: String },

    #[error("security violation: unsafe path or escaping symlink `{path}` ({reason})")]
    SecurityViolation { path: String, reason: String },

    #[error("missing command to execute (example: veil run -- claude -p \"...\")")]
    EmptyCommand,

    #[error("undo failed: {0}")]
    UndoFailed(String),

    #[error("sandbox configuration error: {0}")]
    Sandbox(String),
}
