//! # Lucella Protocol
//!
//! **Luce** (Italian: light ☀️) × **Cella** (Latin: sacred space)
//!
//! A next-generation API communication protocol designed to outperform
//! REST and gRPC in security, latency, and developer experience.
//!
//! ## Modules
//! - [`protocol`] — Message framing and wire format
//! - [`codec`] — Binary/JSON dual-mode serialization
//! - [`security`] — HMAC signing, replay protection, rate limiting
//! - [`transport`] — Async TCP (QUIC in Phase 2)
//! - [`server`] — Async server with handler registry
//! - [`client`] — Client with typed request/response
//! - [`handler`] — Handler registry and method routing
//!
//! Built by Gilang Raja Rizqi Andana × Marcella Fredelia Agatha
//! GitHub: <https://github.com/Gicelldev/lucella>

pub mod client;
pub mod codec;
pub mod error;
pub mod handler;
pub mod protocol;
pub mod schema;
pub mod security;
pub mod server;
pub mod transport;

/// Lucella Protocol version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Protocol magic bytes — "LUCE" in ASCII
pub const MAGIC: &[u8; 4] = b"LUCE";

/// Default port for Lucella Protocol
pub const DEFAULT_PORT: u16 = 7777;

/// Maximum message size: 64MB
pub const MAX_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// Replay attack protection window: 30 seconds
pub const REPLAY_WINDOW_SECS: i64 = 30;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_magic_bytes() {
        assert_eq!(MAGIC, b"LUCE");
    }

    #[test]
    fn test_version_exists() {
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn test_default_port() {
        assert_eq!(DEFAULT_PORT, 7777);
    }

    #[test]
    fn test_max_message_size_reasonable() {
        // Must be > 0 and <= 1GB
        assert!(MAX_MESSAGE_SIZE > 0);
        assert!(MAX_MESSAGE_SIZE <= 1024 * 1024 * 1024);
    }

    #[test]
    fn test_replay_window_reasonable() {
        // Must be positive and reasonable (5s–300s)
        assert!(REPLAY_WINDOW_SECS >= 5);
        assert!(REPLAY_WINDOW_SECS <= 300);
    }
}
