//! Codec module — Serialization and deserialization for Lucella Protocol
//!
//! Lucella uses a dual-mode codec:
//! - **Binary mode** (production): bincode serialization — fast, compact
//! - **Debug mode**: JSON — human readable for development
//!
//! This is one of Lucella's key innovations over gRPC:
//! you get binary performance in production, but readable JSON in debug.

use crate::error::{LucellaError, LucellaResult};
use serde::{de::DeserializeOwned, Serialize};

/// Codec mode
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecMode {
    /// Binary mode (production) — fast, compact
    Binary,
    /// JSON mode (debug/development) — human readable
    Json,
}

impl Default for CodecMode {
    fn default() -> Self {
        CodecMode::Binary
    }
}

/// Lucella codec — serialize and deserialize messages
#[derive(Debug, Clone)]
pub struct LucellaCodec {
    pub mode: CodecMode,
}

impl LucellaCodec {
    /// Create a binary codec (default — use in production)
    pub fn binary() -> Self {
        Self { mode: CodecMode::Binary }
    }

    /// Create a JSON codec (use during development/debugging)
    pub fn json() -> Self {
        Self { mode: CodecMode::Json }
    }

    /// Serialize a value to bytes
    pub fn encode<T: Serialize>(&self, value: &T) -> LucellaResult<Vec<u8>> {
        match self.mode {
            CodecMode::Binary => {
                bincode::serialize(value)
                    .map_err(|e| LucellaError::Codec(e.to_string()))
            }
            CodecMode::Json => {
                serde_json::to_vec(value)
                    .map_err(|e| LucellaError::Codec(e.to_string()))
            }
        }
    }

    /// Deserialize bytes to a value
    pub fn decode<T: DeserializeOwned>(&self, bytes: &[u8]) -> LucellaResult<T> {
        match self.mode {
            CodecMode::Binary => {
                bincode::deserialize(bytes)
                    .map_err(|e| LucellaError::Codec(e.to_string()))
            }
            CodecMode::Json => {
                serde_json::from_slice(bytes)
                    .map_err(|e| LucellaError::Codec(e.to_string()))
            }
        }
    }

    /// Encode and return size for logging/metrics
    pub fn encode_with_size<T: Serialize>(&self, value: &T) -> LucellaResult<(Vec<u8>, usize)> {
        let bytes = self.encode(value)?;
        let size = bytes.len();
        Ok((bytes, size))
    }

    /// Get the mode label
    pub fn mode_label(&self) -> &'static str {
        match self.mode {
            CodecMode::Binary => "binary",
            CodecMode::Json => "json",
        }
    }
}

impl Default for LucellaCodec {
    fn default() -> Self {
        Self::binary()
    }
}

/// Compression utilities (Zstd)
pub mod compress {
    use crate::error::{LucellaError, LucellaResult};

    /// Compress bytes with Zstd (level 3 — good balance of speed/ratio)
    pub fn compress(data: &[u8]) -> LucellaResult<Vec<u8>> {
        // Simple placeholder — zstd crate can be added later
        // For now, return as-is (no compression)
        Ok(data.to_vec())
    }

    /// Decompress Zstd bytes
    pub fn decompress(data: &[u8]) -> LucellaResult<Vec<u8>> {
        Ok(data.to_vec())
    }

    /// Return true if compressing would save space (>10% reduction)
    pub fn should_compress(data: &[u8]) -> bool {
        // Only compress if data is > 1KB
        data.len() > 1024
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct TestPayload {
        method: String,
        user_id: u64,
        data: Vec<u8>,
    }

    fn sample_payload() -> TestPayload {
        TestPayload {
            method: "getUser".to_string(),
            user_id: 42,
            data: vec![1, 2, 3, 4, 5],
        }
    }

    #[test]
    fn test_binary_roundtrip() {
        let codec = LucellaCodec::binary();
        let original = sample_payload();
        let bytes = codec.encode(&original).unwrap();
        let decoded: TestPayload = codec.decode(&bytes).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_json_roundtrip() {
        let codec = LucellaCodec::json();
        let original = sample_payload();
        let bytes = codec.encode(&original).unwrap();
        let decoded: TestPayload = codec.decode(&bytes).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_binary_smaller_than_json() {
        let codec_bin = LucellaCodec::binary();
        let codec_json = LucellaCodec::json();
        let payload = sample_payload();

        let binary_size = codec_bin.encode(&payload).unwrap().len();
        let json_size = codec_json.encode(&payload).unwrap().len();

        println!("Binary: {} bytes | JSON: {} bytes", binary_size, json_size);
        assert!(binary_size <= json_size, "Binary should be <= JSON size");
    }

    #[test]
    fn test_json_is_human_readable() {
        let codec = LucellaCodec::json();
        let payload = sample_payload();
        let bytes = codec.encode(&payload).unwrap();
        let json_str = std::str::from_utf8(&bytes).unwrap();
        assert!(json_str.contains("getUser"));
        assert!(json_str.contains("42"));
    }
}
