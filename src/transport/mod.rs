//! Transport layer for Lucella Protocol
//!
//! Handles low-level TCP connections (QUIC coming in Phase 2).
//! This is the Phase 1 foundation — we start with TCP, then upgrade to QUIC.

use crate::error::{LucellaError, LucellaResult};
use crate::protocol::{LucellaMessage, MessageHeader, HEADER_SIZE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, error};

/// Read a full Lucella message from a TCP stream
pub async fn read_message(stream: &mut TcpStream) -> LucellaResult<LucellaMessage> {
    // 1. Read header
    let mut header_buf = vec![0u8; HEADER_SIZE];
    stream.read_exact(&mut header_buf).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            LucellaError::ConnectionClosed
        } else {
            LucellaError::Transport(e.to_string())
        }
    })?;

    // 2. Parse header
    let header = MessageHeader::from_bytes(&header_buf)?;
    let payload_len = header.length as usize;

    debug!(
        request_id = %header.request_id_str(),
        msg_type = ?header.msg_type,
        payload_len,
        "Received message"
    );

    // 3. Read payload
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut payload).await.map_err(|e| {
            LucellaError::Transport(format!("Failed to read payload: {}", e))
        })?;
    }

    Ok(LucellaMessage { header, payload })
}

/// Write a Lucella message to a TCP stream
pub async fn write_message(
    stream: &mut TcpStream,
    msg: &LucellaMessage,
) -> LucellaResult<()> {
    let bytes = msg.to_bytes();

    debug!(
        request_id = %msg.header.request_id_str(),
        msg_type = ?msg.header.msg_type,
        total_bytes = bytes.len(),
        "Sending message"
    );

    stream.write_all(&bytes).await.map_err(|e| {
        LucellaError::Transport(format!("Failed to write message: {}", e))
    })?;

    stream.flush().await.map_err(|e| {
        LucellaError::Transport(format!("Failed to flush: {}", e))
    })?;

    Ok(())
}
