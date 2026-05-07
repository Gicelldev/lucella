//! Error types for Lucella Protocol

use thiserror::Error;

#[derive(Debug, Error)]
pub enum LucellaError {
    #[error("Transport error: {0}")]
    Transport(String),

    #[error("Security error: {0}")]
    Security(String),

    #[error("Codec error: {0}")]
    Codec(String),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Replay attack detected: timestamp out of window")]
    ReplayAttack,

    #[error("Invalid signature")]
    InvalidSignature,

    #[error("Message too large: {size} bytes (max: {max} bytes)")]
    MessageTooLarge { size: usize, max: usize },

    #[error("Connection closed")]
    ConnectionClosed,

    #[error("Timeout after {ms}ms")]
    Timeout { ms: u64 },

    #[error("Rate limit exceeded")]
    RateLimitExceeded,

    #[error("Invalid schema: {0}")]
    InvalidSchema(String),

    #[error("Method not found: {0}")]
    MethodNotFound(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

pub type LucellaResult<T> = Result<T, LucellaError>;
