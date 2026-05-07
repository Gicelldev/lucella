//! Lucella Protocol — Message framing & protocol definitions
//!
//! Every message in Lucella has a fixed header followed by the payload.
//!
//! ## Message Format
//! ```text
//! ┌─────────────────────────────────────────────────┐
//! │  MAGIC (4 bytes)   "LUCE"                       │
//! │  VERSION (1 byte)  Protocol version              │
//! │  TYPE (1 byte)     Message type                  │
//! │  FLAGS (1 byte)    Compressed? Encrypted? etc.   │
//! │  RESERVED (1 byte) Future use                    │
//! │  LENGTH (4 bytes)  Payload length (big-endian)   │
//! │  REQUEST_ID (16 bytes) UUID v4                   │
//! │  TIMESTAMP (8 bytes) Unix timestamp ms           │
//! │  NONCE (8 bytes)   Anti-replay nonce             │
//! │  SIGNATURE (32 bytes) HMAC-SHA256                │
//! │─────────────────────────────────────────────────│
//! │  PAYLOAD (variable) Serialized data              │
//! └─────────────────────────────────────────────────┘
//! Total header: 76 bytes
//! ```

use crate::error::{LucellaError, LucellaResult};
use crate::{MAGIC, MAX_MESSAGE_SIZE};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub mod request;

/// Protocol version
pub const PROTOCOL_VERSION: u8 = 1;

/// Header size in bytes
pub const HEADER_SIZE: usize = 76;

/// Message types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MessageType {
    /// Single request → single response
    Request = 0x01,
    /// Response to a request
    Response = 0x02,
    /// Server streaming — server sends multiple responses
    StreamStart = 0x03,
    StreamChunk = 0x04,
    StreamEnd = 0x05,
    /// Bidirectional streaming
    BidiChunk = 0x06,
    /// Ping / keepalive
    Ping = 0x10,
    Pong = 0x11,
    /// Error response
    Error = 0xFF,
}

impl TryFrom<u8> for MessageType {
    type Error = LucellaError;
    fn try_from(v: u8) -> Result<Self, <MessageType as TryFrom<u8>>::Error> {
        match v {
            0x01 => Ok(MessageType::Request),
            0x02 => Ok(MessageType::Response),
            0x03 => Ok(MessageType::StreamStart),
            0x04 => Ok(MessageType::StreamChunk),
            0x05 => Ok(MessageType::StreamEnd),
            0x06 => Ok(MessageType::BidiChunk),
            0x10 => Ok(MessageType::Ping),
            0x11 => Ok(MessageType::Pong),
            0xFF => Ok(MessageType::Error),
            _ => Err(LucellaError::Protocol(format!("Unknown message type: {:#x}", v))),
        }
    }
}

/// Message flags (bitfield)
pub mod flags {
    /// Payload is compressed with Zstd
    pub const COMPRESSED: u8 = 0b0000_0001;
    /// Payload is encrypted (E2E)
    pub const ENCRYPTED: u8 = 0b0000_0010;
    /// Debug mode — human readable JSON
    pub const DEBUG: u8 = 0b0000_0100;
}

/// Lucella message header
#[derive(Debug, Clone)]
pub struct MessageHeader {
    /// Protocol magic: "LUCE"
    pub magic: [u8; 4],
    /// Protocol version
    pub version: u8,
    /// Message type
    pub msg_type: MessageType,
    /// Flags (compressed, encrypted, debug)
    pub flags: u8,
    /// Payload length
    pub length: u32,
    /// Unique request ID (UUID v4)
    pub request_id: [u8; 16],
    /// Timestamp (Unix ms) — anti-replay
    pub timestamp: i64,
    /// Random nonce — anti-replay
    pub nonce: u64,
    /// HMAC-SHA256 signature of header + payload
    pub signature: [u8; 32],
}

impl MessageHeader {
    /// Create a new message header
    pub fn new(msg_type: MessageType, flags: u8, payload_len: u32) -> Self {
        let id = Uuid::new_v4();
        Self {
            magic: *MAGIC,
            version: PROTOCOL_VERSION,
            msg_type,
            flags,
            length: payload_len,
            request_id: *id.as_bytes(),
            timestamp: Utc::now().timestamp_millis(),
            nonce: rand::random::<u64>(),
            signature: [0u8; 32], // filled by security layer
        }
    }

    /// Serialize header to bytes
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.msg_type as u8;
        buf[6] = self.flags;
        buf[7] = 0; // reserved
        buf[8..12].copy_from_slice(&self.length.to_be_bytes());
        buf[12..28].copy_from_slice(&self.request_id);
        buf[28..36].copy_from_slice(&self.timestamp.to_be_bytes());
        buf[36..44].copy_from_slice(&self.nonce.to_be_bytes());
        buf[44..76].copy_from_slice(&self.signature);
        buf
    }

    /// Deserialize header from bytes
    pub fn from_bytes(buf: &[u8]) -> LucellaResult<Self> {
        if buf.len() < HEADER_SIZE {
            return Err(LucellaError::Protocol(format!(
                "Header too short: {} bytes (expected {})",
                buf.len(),
                HEADER_SIZE
            )));
        }

        let magic: [u8; 4] = buf[0..4].try_into().unwrap();
        if &magic != MAGIC {
            return Err(LucellaError::Protocol(format!(
                "Invalid magic bytes: {:?}",
                magic
            )));
        }

        let version = buf[4];
        if version != PROTOCOL_VERSION {
            return Err(LucellaError::Protocol(format!(
                "Unsupported protocol version: {}",
                version
            )));
        }

        let msg_type = MessageType::try_from(buf[5])?;
        let flags = buf[6];
        let length = u32::from_be_bytes(buf[8..12].try_into().unwrap());

        if length as usize > MAX_MESSAGE_SIZE {
            return Err(LucellaError::MessageTooLarge {
                size: length as usize,
                max: MAX_MESSAGE_SIZE,
            });
        }

        let request_id: [u8; 16] = buf[12..28].try_into().unwrap();
        let timestamp = i64::from_be_bytes(buf[28..36].try_into().unwrap());
        let nonce = u64::from_be_bytes(buf[36..44].try_into().unwrap());
        let signature: [u8; 32] = buf[44..76].try_into().unwrap();

        Ok(Self {
            magic,
            version,
            msg_type,
            flags,
            length,
            request_id,
            timestamp,
            nonce,
            signature,
        })
    }

    /// Get request ID as UUID string
    pub fn request_id_str(&self) -> String {
        Uuid::from_bytes(self.request_id).to_string()
    }
}

/// A full Lucella message = header + payload
#[derive(Debug, Clone)]
pub struct LucellaMessage {
    pub header: MessageHeader,
    pub payload: Vec<u8>,
}

impl LucellaMessage {
    /// Create a new request message
    pub fn request(payload: Vec<u8>) -> Self {
        let header = MessageHeader::new(
            MessageType::Request,
            0,
            payload.len() as u32,
        );
        Self { header, payload }
    }

    /// Create a new response message
    pub fn response(payload: Vec<u8>) -> Self {
        let header = MessageHeader::new(
            MessageType::Response,
            0,
            payload.len() as u32,
        );
        Self { header, payload }
    }

    /// Create an error message
    pub fn error(error_msg: &str) -> Self {
        let payload = error_msg.as_bytes().to_vec();
        let header = MessageHeader::new(
            MessageType::Error,
            flags::DEBUG,
            payload.len() as u32,
        );
        Self { header, payload }
    }

    /// Create a ping message
    pub fn ping() -> Self {
        let header = MessageHeader::new(MessageType::Ping, 0, 0);
        Self { header, payload: vec![] }
    }

    /// Create a pong response
    pub fn pong() -> Self {
        let header = MessageHeader::new(MessageType::Pong, 0, 0);
        Self { header, payload: vec![] }
    }

    /// Serialize full message to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HEADER_SIZE + self.payload.len());
        buf.extend_from_slice(&self.header.to_bytes());
        buf.extend_from_slice(&self.payload);
        buf
    }

    /// Check if message is compressed
    pub fn is_compressed(&self) -> bool {
        self.header.flags & flags::COMPRESSED != 0
    }

    /// Check if message is in debug mode
    pub fn is_debug(&self) -> bool {
        self.header.flags & flags::DEBUG != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_header_serialization() {
        let header = MessageHeader::new(MessageType::Request, 0, 42);
        let bytes = header.to_bytes();
        assert_eq!(bytes.len(), HEADER_SIZE);

        let decoded = MessageHeader::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.magic, *MAGIC);
        assert_eq!(decoded.version, PROTOCOL_VERSION);
        assert_eq!(decoded.msg_type, MessageType::Request);
        assert_eq!(decoded.length, 42);
    }

    #[test]
    fn test_invalid_magic() {
        let mut bytes = [0u8; HEADER_SIZE];
        bytes[0..4].copy_from_slice(b"FAKE");
        let result = MessageHeader::from_bytes(&bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_message_roundtrip() {
        let payload = b"Hello, Lucella!".to_vec();
        let msg = LucellaMessage::request(payload.clone());
        let bytes = msg.to_bytes();

        assert_eq!(bytes.len(), HEADER_SIZE + payload.len());
        assert_eq!(&bytes[HEADER_SIZE..], payload.as_slice());
    }

    #[test]
    fn test_ping_pong() {
        let ping = LucellaMessage::ping();
        assert_eq!(ping.header.msg_type, MessageType::Ping);
        assert_eq!(ping.payload.len(), 0);

        let pong = LucellaMessage::pong();
        assert_eq!(pong.header.msg_type, MessageType::Pong);
    }
}
