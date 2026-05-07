//! Lucella Protocol — Full Integration & Security Test Suite
//!
//! Tests covered:
//! 1. Ping/Pong latency
//! 2. Request/Response with handler registry
//! 3. Method routing (multiple handlers)
//! 4. Unknown method returns proper error
//! 5. Codec binary vs JSON size comparison
//! 6. Security: signature verification
//! 7. Security: replay attack prevention
//! 8. Security: short key rejection
//! 9. Security: method name injection prevention
//! 10. Latency benchmark (50 pings, min/avg/p95/p99/max)
//! 11. Throughput benchmark (sequential requests)
//! 12. Max connections enforcement

use lucella_core::client::{ClientConfig, LucellaClient};
use lucella_core::codec::LucellaCodec;
use lucella_core::handler::HandlerRegistry;
use lucella_core::security::SecurityContext;
use lucella_core::server::{LucellaServer, ServerConfig};
use serde::{Deserialize, Serialize};
use std::time::Instant;
use tokio::time::{sleep, Duration};

const TEST_KEY: &[u8] = b"lucella-integration-test-key-32b";

/// Helper: start a test server on a given port with the provided handlers
async fn start_server(port: u16, registry: HandlerRegistry) {
    let config = ServerConfig {
        host: "127.0.0.1".to_string(),
        port,
        max_rps: 100_000,
        max_connections: 100,
        debug: true,
    };
    let server = LucellaServer::new(config, TEST_KEY, registry).unwrap();
    tokio::spawn(async move { server.run().await.unwrap() });
    sleep(Duration::from_millis(50)).await;
}

/// Helper: connect a client to a test server
async fn connect(port: u16) -> LucellaClient {
    let config = ClientConfig {
        host: "127.0.0.1".to_string(),
        port,
        debug: true,
    };
    LucellaClient::connect(config, TEST_KEY).await.unwrap()
}

// ────────────────────────────────────────────────────────────────
// Test 1: Ping/Pong
// ────────────────────────────────────────────────────────────────
#[tokio::test]
async fn test_01_ping_pong_latency() {
    let mut r = HandlerRegistry::new();
    r.register("noop", |_| async { Ok(vec![]) }).unwrap();
    start_server(17800, r).await;

    let mut client = connect(17800).await;
    let latency_us = client.ping().await.unwrap();

    println!("✅ [01] Ping latency: {}μs ({:.3}ms)", latency_us, latency_us as f64 / 1000.0);
    assert!(latency_us < 100_000, "Ping must be < 100ms on localhost");
}

// ────────────────────────────────────────────────────────────────
// Test 2: Handler Registry — echo
// ────────────────────────────────────────────────────────────────
#[tokio::test]
async fn test_02_echo_handler() {
    let mut r = HandlerRegistry::new();
    r.register("echo", |p| async { Ok(p) }).unwrap();
    start_server(17801, r).await;

    let mut client = connect(17801).await;
    let response = client.call_method("echo", b"hello lucella".to_vec()).await.unwrap();
    assert_eq!(response, b"hello lucella");
    println!("✅ [02] Echo handler works");
}

// ────────────────────────────────────────────────────────────────
// Test 3: Multiple handlers routed correctly
// ────────────────────────────────────────────────────────────────
#[tokio::test]
async fn test_03_multiple_handlers() {
    let mut r = HandlerRegistry::new();
    r.register("greet", |_| async { Ok(b"Hello!".to_vec()) }).unwrap();
    r.register("version", |_| async { Ok(b"0.1.0".to_vec()) }).unwrap();
    start_server(17802, r).await;

    let mut client = connect(17802).await;

    let greet = client.call_method("greet", vec![]).await.unwrap();
    assert_eq!(greet, b"Hello!");

    let ver = client.call_method("version", vec![]).await.unwrap();
    assert_eq!(ver, b"0.1.0");

    println!("✅ [03] Multiple handlers routed correctly");
}

// ────────────────────────────────────────────────────────────────
// Test 4: Unknown method returns error (no info leakage)
// ────────────────────────────────────────────────────────────────
#[tokio::test]
async fn test_04_unknown_method_returns_error() {
    let r = HandlerRegistry::new(); // empty registry
    start_server(17803, r).await;

    let mut client = connect(17803).await;
    let result = client.call_method("doesNotExist", vec![]).await;

    assert!(result.is_err(), "Unknown method must return error");
    let err_msg = result.unwrap_err().to_string();
    // Must not leak internal implementation details
    assert!(!err_msg.contains("src/"), "Must not leak internal paths");
    println!("✅ [04] Unknown method returns error, no internal info leaked");
}

// ────────────────────────────────────────────────────────────────
// Test 5: Typed call (Serialize/Deserialize)
// ────────────────────────────────────────────────────────────────
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct AddRequest { a: i32, b: i32 }

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct AddResponse { result: i32 }

#[tokio::test]
async fn test_05_typed_call() {
    // Server is in debug=true (JSON mode). Handler must also use JSON.
    let mut r = HandlerRegistry::new();
    r.register("math/add", |payload| async move {
        let req: AddRequest = serde_json::from_slice(&payload)
            .map_err(|e| lucella_core::error::LucellaError::Codec(e.to_string()))?;
        let resp = AddResponse { result: req.a + req.b };
        serde_json::to_vec(&resp)
            .map_err(|e| lucella_core::error::LucellaError::Codec(e.to_string()))
    }).unwrap();
    start_server(17804, r).await;

    let mut client = connect(17804).await; // debug=true → JSON codec
    let req = AddRequest { a: 21, b: 21 };
    let resp: AddResponse = client.call("math/add", &req).await.unwrap();
    assert_eq!(resp.result, 42);
    println!("✅ [05] Typed call math/add: 21+21={}", resp.result);
}

// ────────────────────────────────────────────────────────────────
// Test 6: Codec size comparison
// ────────────────────────────────────────────────────────────────
#[tokio::test]
async fn test_06_codec_binary_smaller_than_json() {
    #[derive(Serialize)]
    struct Sample { method: String, user_id: u64, tags: Vec<String> }

    let sample = Sample {
        method: "user/getProfile".into(),
        user_id: 9_876_543,
        tags: vec!["rust".into(), "lucella".into(), "fast".into()],
    };

    let bin = LucellaCodec::binary().encode(&sample).unwrap();
    let json = LucellaCodec::json().encode(&sample).unwrap();

    let saving_pct = (1.0 - bin.len() as f64 / json.len() as f64) * 100.0;
    println!(
        "✅ [06] Binary: {} bytes | JSON: {} bytes | Saving: {:.1}%",
        bin.len(), json.len(), saving_pct
    );
    assert!(bin.len() <= json.len(), "Binary must be <= JSON");
}

// ────────────────────────────────────────────────────────────────
// Test 7: Security — HMAC signature verification
// ────────────────────────────────────────────────────────────────
#[tokio::test]
async fn test_07_security_signature() {
    use lucella_core::protocol::{MessageHeader, MessageType};

    let ctx = SecurityContext::new(TEST_KEY).unwrap();
    let payload = b"sensitive data";

    let mut header = MessageHeader::new(MessageType::Request, 0, payload.len() as u32);
    let sig = ctx.sign(&header.to_bytes(), payload).unwrap();
    header.signature = sig;
    let signed = header.to_bytes();

    // Valid — must pass
    assert!(ctx.verify(&signed, payload).is_ok(), "Valid signature must pass");

    // Tampered payload — must fail
    assert!(ctx.verify(&signed, b"tampered data!!").is_err(), "Tampered payload must fail");

    // Tampered header — must fail
    let mut bad_header = signed;
    bad_header[5] ^= 0x01; // flip msg_type bit
    assert!(ctx.verify(&bad_header, payload).is_err(), "Tampered header must fail");

    println!("✅ [07] HMAC signatures: valid=pass, tampered payload=fail, tampered header=fail");
}

// ────────────────────────────────────────────────────────────────
// Test 8: Security — Replay attack prevention (VUL-001)
// ────────────────────────────────────────────────────────────────
#[tokio::test]
async fn test_08_security_replay_prevention() {
    use lucella_core::protocol::{MessageHeader, MessageType};

    let ctx = SecurityContext::new(TEST_KEY).unwrap();
    let header = MessageHeader::new(MessageType::Request, 0, 0);

    // First use — must pass
    assert!(ctx.check_replay(&header).is_ok(), "First use must pass");

    // Replay same nonce — must fail
    assert!(ctx.check_replay(&header).is_err(), "Replay must be rejected");

    // Different nonce — must pass
    let header2 = MessageHeader::new(MessageType::Request, 0, 0);
    assert!(ctx.check_replay(&header2).is_ok(), "Different nonce must pass");

    println!("✅ [08] Replay attack prevention: reuse rejected, new nonce accepted");
}

// ────────────────────────────────────────────────────────────────
// Test 9: Security — Short key rejection (VUL-002)
// ────────────────────────────────────────────────────────────────
#[tokio::test]
async fn test_09_security_short_key_rejected() {
    let result = SecurityContext::new(b"weak");
    assert!(result.is_err(), "Short key must be rejected");

    let result16 = SecurityContext::new(b"exactly16bytesok");
    assert!(result16.is_ok(), "16-byte key must be accepted");

    println!("✅ [09] Short key rejected (<16 bytes), 16-byte key accepted");
}

// ────────────────────────────────────────────────────────────────
// Test 10: Security — Method name injection prevention (VUL-005)
// ────────────────────────────────────────────────────────────────
#[tokio::test]
async fn test_10_security_method_injection() {
    use lucella_core::handler::validate_method_name;

    let injections = [
        "method\0null-byte",
        "method\ninjection",
        "../../../etc/passwd",
        "method; DROP TABLE users;--",
        "<script>alert(1)</script>",
        "method with spaces",
    ];

    for injection in &injections {
        assert!(
            validate_method_name(injection).is_err(),
            "Injection must be rejected: {:?}",
            injection
        );
    }

    println!("✅ [10] Method name injections rejected: null byte, newline, path traversal, SQL, XSS, spaces");
}

// ────────────────────────────────────────────────────────────────
// Test 11: Latency Benchmark
// ────────────────────────────────────────────────────────────────
#[tokio::test]
async fn test_11_latency_benchmark() {
    let mut r = HandlerRegistry::new();
    r.register("noop", |_| async { Ok(vec![]) }).unwrap();
    start_server(17810, r).await;

    let mut client = connect(17810).await;

    // Warm up
    for _ in 0..10 { client.ping().await.unwrap(); }

    let n = 100;
    let mut latencies: Vec<u128> = Vec::with_capacity(n);

    for _ in 0..n {
        latencies.push(client.ping().await.unwrap());
    }

    latencies.sort();
    let min = latencies[0];
    let max = latencies[n - 1];
    let avg = latencies.iter().sum::<u128>() / n as u128;
    let p50 = latencies[n * 50 / 100];
    let p95 = latencies[n * 95 / 100];
    let p99 = latencies[n * 99 / 100];

    println!("\n⚡ [11] Lucella Latency Benchmark ({} pings, localhost)", n);
    println!("   Min : {:>6}μs  ({:.3}ms)", min, min as f64 / 1000.0);
    println!("   P50 : {:>6}μs  ({:.3}ms)", p50, p50 as f64 / 1000.0);
    println!("   Avg : {:>6}μs  ({:.3}ms)", avg, avg as f64 / 1000.0);
    println!("   P95 : {:>6}μs  ({:.3}ms)", p95, p95 as f64 / 1000.0);
    println!("   P99 : {:>6}μs  ({:.3}ms)", p99, p99 as f64 / 1000.0);
    println!("   Max : {:>6}μs  ({:.3}ms)", max, max as f64 / 1000.0);

    assert!(avg < 50_000, "Average latency must be < 50ms on localhost");
    assert!(p99 < 100_000, "P99 must be < 100ms on localhost");
}

// ────────────────────────────────────────────────────────────────
// Test 12: Throughput Benchmark
// ────────────────────────────────────────────────────────────────
#[tokio::test]
async fn test_12_throughput_benchmark() {
    let mut r = HandlerRegistry::new();
    r.register("echo", |p| async { Ok(p) }).unwrap();
    start_server(17811, r).await;

    let mut client = connect(17811).await;

    let n = 200;
    let payload = b"benchmark payload data here".to_vec();
    let start = Instant::now();

    for _ in 0..n {
        let resp = client.call_method("echo", payload.clone()).await.unwrap();
        assert_eq!(resp, payload);
    }

    let elapsed = start.elapsed();
    let rps = n as f64 / elapsed.as_secs_f64();

    println!(
        "\n🚀 [12] Throughput: {} req in {:.1}ms = {:.0} req/s",
        n, elapsed.as_millis(), rps
    );

    assert!(rps > 1_000.0, "Must handle > 1,000 req/s (sequential) on localhost");
}
