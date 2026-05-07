//! Lucella Request/Response envelope
//!
//! Every Lucella request carries a method name and a payload.
//! Every response carries a success flag, payload, and optional error message.
//!
//! ## Wire format (binary mode)
//! The envelope is serialized with bincode and placed as the message payload.
//!
//! ## Security notes
//! - Method names are validated before dispatch (max 255 chars, safe charset)
//! - Error messages are sanitized — no internal stack traces exposed to clients
//! - Success/failure is explicit, never inferred from payload size

use crate::error::LucellaResult;
use serde::{Deserialize, Serialize};

/// Incoming request envelope
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LucellaRequest {
    /// Method name to invoke (e.g. "user/get", "chat.send")
    pub method: String,
    /// Raw serialized payload (method-specific)
    pub payload: Vec<u8>,
}

impl LucellaRequest {
    /// Create a new request
    pub fn new(method: impl Into<String>, payload: Vec<u8>) -> Self {
        Self {
            method: method.into(),
            payload,
        }
    }
}

/// Outgoing response envelope
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LucellaResponse {
    /// True if the handler succeeded
    pub success: bool,
    /// Response payload (populated if success = true)
    pub payload: Vec<u8>,
    /// Error message (populated if success = false)
    /// NOTE: Never include internal stack traces or sensitive info here
    pub error: Option<String>,
}

impl LucellaResponse {
    /// Create a successful response
    pub fn ok(payload: Vec<u8>) -> Self {
        Self {
            success: true,
            payload,
            error: None,
        }
    }

    /// Create an error response
    /// `message` should be user-safe (no internal details)
    pub fn err(message: impl Into<String>) -> Self {
        Self {
            success: false,
            payload: vec![],
            error: Some(message.into()),
        }
    }

    /// Check if response is successful
    pub fn is_ok(&self) -> bool {
        self.success
    }
}

/// Convert a `LucellaResult` into a `LucellaResponse`
/// Sanitizes internal error messages before sending to client
pub fn result_to_response(result: LucellaResult<Vec<u8>>) -> LucellaResponse {
    match result {
        Ok(payload) => LucellaResponse::ok(payload),
        Err(e) => {
            // Sanitize: expose type of error but not internal details
            let safe_message = sanitize_error_message(&e.to_string());
            LucellaResponse::err(safe_message)
        }
    }
}

/// Sanitize error message for client exposure
/// Removes file paths, line numbers, and internal Rust details
fn sanitize_error_message(msg: &str) -> String {
    // Keep error message but strip anything that looks like internal paths
    // In production you'd have a more sophisticated sanitizer
    if msg.contains("src/") || msg.contains(".rs:") {
        "Internal server error".to_string()
    } else {
        // Truncate to avoid info leakage via very long messages
        msg.chars().take(256).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_request_creation() {
        let req = LucellaRequest::new("user/get", b"payload".to_vec());
        assert_eq!(req.method, "user/get");
        assert_eq!(req.payload, b"payload");
    }

    #[test]
    fn test_response_ok() {
        let resp = LucellaResponse::ok(b"result".to_vec());
        assert!(resp.is_ok());
        assert_eq!(resp.payload, b"result");
        assert!(resp.error.is_none());
    }

    #[test]
    fn test_response_err() {
        let resp = LucellaResponse::err("Method not found");
        assert!(!resp.is_ok());
        assert!(resp.payload.is_empty());
        assert_eq!(resp.error.as_deref(), Some("Method not found"));
    }

    #[test]
    fn test_sanitize_internal_paths() {
        let internal = "error at src/server/mod.rs:42";
        let sanitized = sanitize_error_message(internal);
        assert_eq!(sanitized, "Internal server error");
        assert!(!sanitized.contains("src/"));
    }

    #[test]
    fn test_sanitize_long_message_truncated() {
        let long_msg = "a".repeat(1000);
        let sanitized = sanitize_error_message(&long_msg);
        assert!(sanitized.len() <= 256);
    }

    #[test]
    fn test_result_to_response_ok() {
        let result: LucellaResult<Vec<u8>> = Ok(b"data".to_vec());
        let resp = result_to_response(result);
        assert!(resp.is_ok());
        assert_eq!(resp.payload, b"data");
    }

    #[test]
    fn test_result_to_response_err() {
        use crate::error::LucellaError;
        let result: LucellaResult<Vec<u8>> =
            Err(LucellaError::MethodNotFound("test".to_string()));
        let resp = result_to_response(result);
        assert!(!resp.is_ok());
        assert!(resp.error.is_some());
    }
}
