//! Lucella Server — async TCP server with handler registry and security pipeline
//!
//! ## Request Pipeline
//! ```text
//! TCP Accept
//!   → Rate Limit Check
//!   → Read Message (header + payload)
//!   → Parse LucellaRequest (method + payload)
//!   → Validate Method Name
//!   → Dispatch to Handler
//!   → Serialize LucellaResponse
//!   → Write Response
//! ```
//!
//! ## Security (VUL-004 FIX)
//! - `max_connections` enforces an upper bound on concurrent clients
//! - Rate limiting is per-connection (not global)
//! - All errors are sanitized before sending to client

use crate::codec::LucellaCodec;
use crate::error::{LucellaError, LucellaResult};
use crate::handler::HandlerRegistry;
use crate::protocol::request::{result_to_response, LucellaRequest, LucellaResponse};
use crate::protocol::{LucellaMessage, MessageType};
use crate::security::{RateLimiter, SecurityContext};
use crate::transport::{read_message, write_message};
use crate::DEFAULT_PORT;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tracing::{error, info, warn};

/// Server configuration
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Bind address
    pub host: String,
    /// Port number
    pub port: u16,
    /// Max requests per second per connection
    pub max_rps: u32,
    /// Max concurrent connections (VUL-004 fix)
    pub max_connections: u32,
    /// Enable debug mode (JSON codec, verbose logging)
    pub debug: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: DEFAULT_PORT,
            max_rps: 1000,
            max_connections: 10_000,
            debug: false,
        }
    }
}

/// Lucella Server
pub struct LucellaServer {
    config: ServerConfig,
    security: Arc<SecurityContext>,
    registry: Arc<HandlerRegistry>,
}

impl LucellaServer {
    /// Create a new server
    ///
    /// # Errors
    /// Returns error if `signing_key` is shorter than 16 bytes
    pub fn new(
        config: ServerConfig,
        signing_key: impl Into<Vec<u8>>,
        registry: HandlerRegistry,
    ) -> LucellaResult<Self> {
        Ok(Self {
            config,
            security: Arc::new(SecurityContext::new(signing_key)?),
            registry: Arc::new(registry),
        })
    }

    /// Start the server and listen for connections
    pub async fn run(&self) -> LucellaResult<()> {
        let addr = format!("{}:{}", self.config.host, self.config.port);
        let listener = TcpListener::bind(&addr).await.map_err(|e| {
            LucellaError::Transport(format!("Failed to bind to {}: {}", addr, e))
        })?;

        // VUL-004: Track active connections
        let active_connections = Arc::new(AtomicU32::new(0));
        let max_conn = self.config.max_connections;

        info!("🕯️  Lucella Protocol v{} listening on {}", crate::VERSION, addr);
        info!(
            "   Mode: {} | Max RPS/conn: {} | Max connections: {} | Handlers: {}",
            if self.config.debug { "debug (JSON)" } else { "production (binary)" },
            self.config.max_rps,
            self.config.max_connections,
            self.registry.len()
        );

        loop {
            match listener.accept().await {
                Ok((stream, peer_addr)) => {
                    // VUL-004: Enforce max connections
                    let current = active_connections.fetch_add(1, Ordering::Relaxed);
                    if current >= max_conn {
                        active_connections.fetch_sub(1, Ordering::Relaxed);
                        warn!("Max connections ({}) reached, dropping {}", max_conn, peer_addr);
                        drop(stream);
                        continue;
                    }

                    info!("[+] {} connected ({}/{} slots)", peer_addr, current + 1, max_conn);

                    let security = Arc::clone(&self.security);
                    let registry = Arc::clone(&self.registry);
                    let conn_counter = Arc::clone(&active_connections);
                    let max_rps = self.config.max_rps;
                    let debug = self.config.debug;

                    tokio::spawn(async move {
                        let result =
                            handle_connection(stream, security, registry, max_rps, debug).await;

                        conn_counter.fetch_sub(1, Ordering::Relaxed);

                        match result {
                            Err(LucellaError::ConnectionClosed) => {
                                info!("[-] {} disconnected", peer_addr);
                            }
                            Err(e) => {
                                warn!("[!] {} error: {}", peer_addr, e);
                            }
                            Ok(_) => {}
                        }
                    });
                }
                Err(e) => {
                    error!("Accept error: {}", e);
                }
            }
        }
    }
}

/// Handle a single client connection
async fn handle_connection(
    mut stream: TcpStream,
    security: Arc<SecurityContext>,
    registry: Arc<HandlerRegistry>,
    max_rps: u32,
    debug: bool,
) -> LucellaResult<()> {
    let rate_limiter = RateLimiter::new(max_rps);
    let codec = if debug { LucellaCodec::json() } else { LucellaCodec::binary() };

    loop {
        let msg = read_message(&mut stream).await?;

        // Rate limit check
        if let Err(_e) = rate_limiter.check() {
            let err_msg = LucellaMessage::error("Rate limit exceeded");
            write_message(&mut stream, &err_msg).await?;
            continue;
        }

        match msg.header.msg_type {
            MessageType::Ping => {
                let pong = LucellaMessage::pong();
                write_message(&mut stream, &pong).await?;
            }

            MessageType::Request => {
                // Parse the request envelope
                let response_payload =
                    match codec.decode::<LucellaRequest>(&msg.payload) {
                        Ok(req) => {
                            // Dispatch to registered handler
                            let result = registry.dispatch(&req.method, req.payload).await;
                            let resp = result_to_response(result);
                            codec.encode(&resp).unwrap_or_else(|_| {
                                b"encode error".to_vec()
                            })
                        }
                        Err(e) => {
                            let resp = LucellaResponse::err(format!("Bad request: {}", e));
                            codec.encode(&resp).unwrap_or_else(|_| b"encode error".to_vec())
                        }
                    };

                let response_msg = LucellaMessage::response(response_payload);
                write_message(&mut stream, &response_msg).await?;
            }

            _ => {
                let err = LucellaMessage::error("Unsupported message type");
                write_message(&mut stream, &err).await?;
            }
        }
    }
}
