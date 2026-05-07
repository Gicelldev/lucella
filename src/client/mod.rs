//! Lucella Client — sends requests to a Lucella server
//!
//! ## Usage
//! ```rust,ignore
//! let key = SecurityContext::generate_key();
//! let mut client = LucellaClient::connect(ClientConfig::default(), key).await?;
//! let latency = client.ping().await?;
//! let response = client.request(b"payload".to_vec()).await?;
//! ```

use crate::codec::LucellaCodec;
use crate::error::{LucellaError, LucellaResult};
use crate::protocol::request::{LucellaRequest, LucellaResponse};
use crate::protocol::{LucellaMessage, MessageType};
use crate::security::SecurityContext;
use crate::transport::{read_message, write_message};
use crate::DEFAULT_PORT;
use std::sync::Arc;
use tokio::net::TcpStream;
use tracing::{debug, info};

/// Lucella Client configuration
#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub host: String,
    pub port: u16,
    pub debug: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: DEFAULT_PORT,
            debug: false,
        }
    }
}

/// Lucella Client
pub struct LucellaClient {
    config: ClientConfig,
    security: Arc<SecurityContext>,
    stream: TcpStream,
    codec: LucellaCodec,
}

impl LucellaClient {
    /// Connect to a Lucella server
    pub async fn connect(
        config: ClientConfig,
        signing_key: impl Into<Vec<u8>>,
    ) -> LucellaResult<Self> {
        let addr = format!("{}:{}", config.host, config.port);
        info!("Connecting to Lucella server at {}", addr);

        let stream = TcpStream::connect(&addr).await.map_err(|e| {
            LucellaError::Transport(format!("Failed to connect to {}: {}", addr, e))
        })?;

        let codec = if config.debug {
            LucellaCodec::json()
        } else {
            LucellaCodec::binary()
        };

        info!("✅ Connected to {} [mode: {}]", addr, codec.mode_label());

        Ok(Self {
            security: Arc::new(SecurityContext::new(signing_key)?),
            stream,
            codec,
            config,
        })
    }

    /// Send a request to a named method and wait for response
    pub async fn call_method(
        &mut self,
        method: &str,
        payload: Vec<u8>,
    ) -> LucellaResult<Vec<u8>> {
        let req = LucellaRequest::new(method, payload);
        let req_bytes = self.codec.encode(&req)?;
        let msg = LucellaMessage::request(req_bytes);
        let request_id = msg.header.request_id_str();

        debug!("→ {} [{}]", method, request_id);
        write_message(&mut self.stream, &msg).await?;

        let resp_msg = read_message(&mut self.stream).await?;
        debug!("← {} [{}]", method, request_id);

        if resp_msg.header.msg_type == MessageType::Error {
            let err_msg = String::from_utf8_lossy(&resp_msg.payload).to_string();
            return Err(LucellaError::Protocol(err_msg));
        }

        let resp: LucellaResponse = self.codec.decode(&resp_msg.payload)?;
        if resp.is_ok() {
            Ok(resp.payload)
        } else {
            Err(LucellaError::Protocol(
                resp.error.unwrap_or_else(|| "Unknown error".to_string()),
            ))
        }
    }

    /// Send a raw payload and wait for response (low-level)
    pub async fn request(&mut self, payload: Vec<u8>) -> LucellaResult<Vec<u8>> {
        let msg = LucellaMessage::request(payload);
        let request_id = msg.header.request_id_str();
        debug!("Sending raw request {}", request_id);
        write_message(&mut self.stream, &msg).await?;
        let response = read_message(&mut self.stream).await?;
        debug!("Got response for {}", request_id);
        if response.header.msg_type == MessageType::Error {
            let err_msg = String::from_utf8_lossy(&response.payload).to_string();
            return Err(LucellaError::Protocol(err_msg));
        }
        Ok(response.payload)
    }

    /// Send a typed request to a method and decode the typed response
    pub async fn call<Req, Res>(&mut self, method: &str, req: &Req) -> LucellaResult<Res>
    where
        Req: serde::Serialize,
        Res: serde::de::DeserializeOwned,
    {
        let payload = self.codec.encode(req)?;
        let response_bytes = self.call_method(method, payload).await?;
        self.codec.decode::<Res>(&response_bytes)
    }

    /// Send a ping and wait for pong
    pub async fn ping(&mut self) -> LucellaResult<u128> {
        let start = std::time::Instant::now();
        let ping = LucellaMessage::ping();
        write_message(&mut self.stream, &ping).await?;
        let pong = read_message(&mut self.stream).await?;

        if pong.header.msg_type != MessageType::Pong {
            return Err(LucellaError::Protocol("Expected Pong".to_string()));
        }

        let latency_us = start.elapsed().as_micros();
        Ok(latency_us)
    }
}
