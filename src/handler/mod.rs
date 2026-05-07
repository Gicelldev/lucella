//! Lucella Protocol — Handler Registry
//!
//! Enables routing incoming requests to registered async handler functions.
//!
//! ## Security
//! - Method names are validated: only alphanumeric, `.`, `/`, `_`, `-` (max 255 chars)
//! - Unknown methods return `MethodNotFound` error (no information leakage)
//! - Handlers are called with validated, bounded payloads only
//!
//! ## Example
//! ```rust,ignore
//! let mut registry = HandlerRegistry::new();
//! registry.register("echo", |payload| async move {
//!     Ok(payload) // echo back
//! });
//! let response = registry.dispatch("echo", b"hello".to_vec()).await;
//! ```

use crate::error::{LucellaError, LucellaResult};
use futures::future::BoxFuture;
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

/// Async handler function type
/// Takes raw payload bytes, returns raw response bytes
type Handler =
    Arc<dyn Fn(Vec<u8>) -> BoxFuture<'static, LucellaResult<Vec<u8>>> + Send + Sync>;

/// Maximum allowed length for a method name
const MAX_METHOD_NAME_LEN: usize = 255;

/// Validate a method name
/// Allowed: alphanumeric, `.`, `/`, `_`, `-`
/// Denied: empty, too long, special chars
pub fn validate_method_name(name: &str) -> LucellaResult<()> {
    if name.is_empty() {
        return Err(LucellaError::InvalidSchema(
            "Method name cannot be empty".to_string(),
        ));
    }
    if name.len() > MAX_METHOD_NAME_LEN {
        return Err(LucellaError::InvalidSchema(format!(
            "Method name too long: {} chars (max {})",
            name.len(),
            MAX_METHOD_NAME_LEN
        )));
    }
    for c in name.chars() {
        if !matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '/' | '_' | '-') {
            return Err(LucellaError::InvalidSchema(format!(
                "Invalid character in method name: '{}'. Allowed: a-z A-Z 0-9 . / _ -",
                c
            )));
        }
    }
    // Prevent path traversal: reject ".." sequences
    if name.contains("..") {
        return Err(LucellaError::InvalidSchema(
            "Method name must not contain '..' (path traversal)".to_string(),
        ));
    }
    // Prevent leading dot or slash
    if name.starts_with('.') || name.starts_with('/') {
        return Err(LucellaError::InvalidSchema(
            "Method name must not start with '.' or '/'".to_string(),
        ));
    }
    Ok(())
}

/// Handler registry — maps method names to async handlers
pub struct HandlerRegistry {
    handlers: HashMap<String, Handler>,
}

impl HandlerRegistry {
    /// Create an empty registry
    pub fn new() -> Self {
        Self {
            handlers: HashMap::new(),
        }
    }

    /// Register a handler for a method name
    ///
    /// # Errors
    /// Returns error if method name is invalid (see `validate_method_name`)
    pub fn register<F, Fut>(&mut self, method: &str, handler: F) -> LucellaResult<()>
    where
        F: Fn(Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = LucellaResult<Vec<u8>>> + Send + 'static,
    {
        validate_method_name(method)?;
        self.handlers.insert(
            method.to_string(),
            Arc::new(move |payload| Box::pin(handler(payload))),
        );
        Ok(())
    }

    /// Dispatch a request to the matching handler
    ///
    /// # Errors
    /// - `MethodNotFound` if no handler registered for this method
    /// - Any error the handler itself returns
    pub async fn dispatch(&self, method: &str, payload: Vec<u8>) -> LucellaResult<Vec<u8>> {
        // VUL-005: validate method name before lookup (prevents probing)
        validate_method_name(method)?;

        match self.handlers.get(method) {
            Some(handler) => handler(payload).await,
            None => Err(LucellaError::MethodNotFound(method.to_string())),
        }
    }

    /// Returns list of registered method names (for documentation/introspection)
    pub fn methods(&self) -> Vec<&str> {
        self.handlers.keys().map(String::as_str).collect()
    }

    /// Returns number of registered handlers
    pub fn len(&self) -> usize {
        self.handlers.len()
    }

    /// Returns true if no handlers registered
    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty()
    }
}

impl Default for HandlerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for HandlerRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandlerRegistry")
            .field("methods", &self.methods())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_method_names() {
        let valid = [
            "getUser",
            "user/profile",
            "user.get",
            "create-user",
            "method_name",
            "a",
            "A1.b2/c3_d4-e5",
        ];
        for name in &valid {
            assert!(
                validate_method_name(name).is_ok(),
                "Should be valid: {}",
                name
            );
        }
    }

    #[test]
    fn test_invalid_method_names() {
        let invalid = [
            "",                                         // empty
            "method name",                              // space
            "method!",                                  // exclamation
            "method\n",                                 // newline (injection)
            "method\0",                                 // null byte (injection)
            "method<script>",                           // XSS attempt
            "../../../etc/passwd",                      // path traversal attempt
            &"a".repeat(MAX_METHOD_NAME_LEN + 1),       // too long
        ];
        for name in &invalid {
            assert!(
                validate_method_name(name).is_err(),
                "Should be invalid: {:?}",
                name
            );
        }
    }

    #[tokio::test]
    async fn test_register_and_dispatch() {
        let mut registry = HandlerRegistry::new();
        registry
            .register("echo", |payload| async move { Ok(payload) })
            .unwrap();

        let result = registry
            .dispatch("echo", b"hello lucella".to_vec())
            .await
            .unwrap();
        assert_eq!(result, b"hello lucella");
    }

    #[tokio::test]
    async fn test_method_not_found() {
        let registry = HandlerRegistry::new();
        let err = registry
            .dispatch("nonexistent", vec![])
            .await
            .unwrap_err();
        assert!(matches!(err, LucellaError::MethodNotFound(_)));
    }

    #[tokio::test]
    async fn test_invalid_method_dispatch_rejected() {
        let registry = HandlerRegistry::new();
        // Attempt to dispatch with invalid method name (injection attempt)
        let err = registry
            .dispatch("method\0injection", vec![])
            .await
            .unwrap_err();
        // Should get InvalidSchema, not MethodNotFound (fail early)
        assert!(matches!(err, LucellaError::InvalidSchema(_)));
    }

    #[tokio::test]
    async fn test_multiple_handlers() {
        let mut registry = HandlerRegistry::new();
        registry
            .register("add", |payload| async move {
                // payload = [a, b], response = [a+b]
                if payload.len() < 2 {
                    return Err(LucellaError::Codec("Need 2 bytes".to_string()));
                }
                Ok(vec![payload[0].wrapping_add(payload[1])])
            })
            .unwrap();

        registry
            .register("noop", |_| async move { Ok(vec![]) })
            .unwrap();

        assert_eq!(registry.len(), 2);

        let result = registry.dispatch("add", vec![10, 32]).await.unwrap();
        assert_eq!(result, vec![42]);

        let result = registry.dispatch("noop", vec![]).await.unwrap();
        assert_eq!(result, Vec::<u8>::new());
    }

    #[test]
    fn test_duplicate_registration_overwrites() {
        let mut registry = HandlerRegistry::new();
        registry
            .register("echo", |_| async move { Ok(b"v1".to_vec()) })
            .unwrap();
        registry
            .register("echo", |_| async move { Ok(b"v2".to_vec()) })
            .unwrap();
        assert_eq!(registry.len(), 1); // still 1, overwritten
    }
}
