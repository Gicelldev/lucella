//! Comprehensive Lucella Benchmark Suite
//!
//! Tests:
//! 1. Sequential ping latency (1000 pings)
//! 2. Sequential request/response throughput (1000 req)
//! 3. Concurrent connections (10 parallel clients)
//! 4. Payload size impact (tiny/small/medium/large)
//! 5. Echo handler throughput (realistic workload)
//! 6. Cold start latency (first request)

use lucella_core::client::{ClientConfig, LucellaClient};
use lucella_core::handler::HandlerRegistry;
use lucella_core::security::SecurityContext;
use lucella_core::server::{LucellaServer, ServerConfig};
use std::time::{Duration, Instant};
use tokio::time::sleep;

const BENCH_KEY: &[u8] = b"lucella-benchmark-key-32bytes-ok";
const HOST: &str = "127.0.0.1";

async fn start_bench_server(port: u16) {
    let mut registry = HandlerRegistry::new();
    registry.register("echo", |p| async { Ok(p) }).unwrap();
    registry.register("ping", |_| async { Ok(b"pong".to_vec()) }).unwrap();
    registry.register("compute", |p| async move {
        // Simulated lightweight compute
        let sum: u64 = p.iter().map(|&b| b as u64).sum();
        Ok(sum.to_le_bytes().to_vec())
    }).unwrap();

    let config = ServerConfig {
        host: HOST.to_string(),
        port,
        max_rps: 1_000_000,
        max_connections: 10_000,
        debug: false, // binary mode for max perf
    };
    let server = LucellaServer::new(config, BENCH_KEY, registry).unwrap();
    tokio::spawn(async move { server.run().await.unwrap() });
    sleep(Duration::from_millis(100)).await;
}

async fn connect_client(port: u16) -> LucellaClient {
    LucellaClient::connect(
        ClientConfig { host: HOST.to_string(), port, debug: false },
        BENCH_KEY,
    )
    .await
    .unwrap()
}

/// Statistics from a latency sample set
#[derive(Debug)]
struct Stats {
    n: usize,
    min_us: u128,
    max_us: u128,
    avg_us: u128,
    p50_us: u128,
    p95_us: u128,
    p99_us: u128,
    p999_us: u128,
    total_ms: f64,
    rps: f64,
}

impl Stats {
    fn from_latencies(mut latencies: Vec<u128>, total_elapsed: Duration) -> Self {
        latencies.sort();
        let n = latencies.len();
        let total_ms = total_elapsed.as_secs_f64() * 1000.0;
        Stats {
            n,
            min_us: latencies[0],
            max_us: latencies[n - 1],
            avg_us: latencies.iter().sum::<u128>() / n as u128,
            p50_us: latencies[n * 50 / 100],
            p95_us: latencies[n * 95 / 100],
            p99_us: latencies[n * 99 / 100],
            p999_us: latencies[n.saturating_sub(1).min(n * 999 / 1000)],
            total_ms,
            rps: n as f64 / total_elapsed.as_secs_f64(),
        }
    }

    fn print(&self, label: &str) {
        println!("  ┌─ {} ({'{}' requests})", label, self.n);
        println!("  │  Min     : {:>7}μs  ({:.3}ms)", self.min_us, self.min_us as f64 / 1000.0);
        println!("  │  P50     : {:>7}μs  ({:.3}ms)", self.p50_us, self.p50_us as f64 / 1000.0);
        println!("  │  Avg     : {:>7}μs  ({:.3}ms)", self.avg_us, self.avg_us as f64 / 1000.0);
        println!("  │  P95     : {:>7}μs  ({:.3}ms)", self.p95_us, self.p95_us as f64 / 1000.0);
        println!("  │  P99     : {:>7}μs  ({:.3}ms)", self.p99_us, self.p99_us as f64 / 1000.0);
        println!("  │  P999    : {:>7}μs  ({:.3}ms)", self.p999_us, self.p999_us as f64 / 1000.0);
        println!("  │  Max     : {:>7}μs  ({:.3}ms)", self.max_us, self.max_us as f64 / 1000.0);
        println!("  │  Total   : {:.2}ms", self.total_ms);
        println!("  └─ Throughput : {:.0} req/s", self.rps);
    }
}

// ── Benchmark 1: Ping Latency ─────────────────────────────────────────────────
#[tokio::test]
async fn bench_01_ping_latency_1000() {
    start_bench_server(18001).await;
    let mut client = connect_client(18001).await;

    // Warm up
    for _ in 0..50 { client.ping().await.unwrap(); }

    let n = 1000;
    let mut latencies = Vec::with_capacity(n);
    let start = Instant::now();
    for _ in 0..n {
        latencies.push(client.ping().await.unwrap());
    }
    let elapsed = start.elapsed();

    println!("\n{'='×60}");
    println!("  BENCH 1: Ping Latency (Lucella Binary, localhost)");
    println!("{'='×60}");
    Stats::from_latencies(latencies, elapsed).print("Ping/Pong");
}

// ── Benchmark 2: Echo Throughput ─────────────────────────────────────────────
#[tokio::test]
async fn bench_02_echo_throughput() {
    start_bench_server(18002).await;
    let mut client = connect_client(18002).await;

    // Warm up
    for _ in 0..50 {
        client.call_method("echo", b"warmup".to_vec()).await.unwrap();
    }

    let n = 1000;
    let mut latencies = Vec::with_capacity(n);
    let payload = b"Hello from Lucella Protocol!".to_vec();
    let start = Instant::now();

    for _ in 0..n {
        let t = Instant::now();
        client.call_method("echo", payload.clone()).await.unwrap();
        latencies.push(t.elapsed().as_micros());
    }
    let elapsed = start.elapsed();

    println!("\n{'='×60}");
    println!("  BENCH 2: Echo Throughput (28-byte payload)");
    println!("{'='×60}");
    Stats::from_latencies(latencies, elapsed).print("Echo");
}

// ── Benchmark 3: Payload Size Impact ──────────────────────────────────────────
#[tokio::test]
async fn bench_03_payload_size_impact() {
    start_bench_server(18003).await;
    let mut client = connect_client(18003).await;
    for _ in 0..20 {
        client.ping().await.unwrap();
    }

    let sizes = [
        ("Tiny  (8B)",   8usize),
        ("Small (64B)",  64),
        ("Med   (1KB)",  1024),
        ("Large (16KB)", 16 * 1024),
        ("XLarge(64KB)", 64 * 1024),
    ];

    println!("\n{'='×60}");
    println!("  BENCH 3: Payload Size Impact");
    println!("{'='×60}");

    for (label, size) in &sizes {
        let payload = vec![0xABu8; *size];
        let n = 200;
        let mut latencies = Vec::with_capacity(n);
        let start = Instant::now();

        for _ in 0..n {
            let t = Instant::now();
            let resp = client.call_method("echo", payload.clone()).await.unwrap();
            assert_eq!(resp.len(), *size);
            latencies.push(t.elapsed().as_micros());
        }
        let elapsed = start.elapsed();
        let stats = Stats::from_latencies(latencies, elapsed);
        println!(
            "  {:14} │ avg {:>5}μs │ p99 {:>5}μs │ {:>7.0} req/s",
            label, stats.avg_us, stats.p99_us, stats.rps
        );
    }
}

// ── Benchmark 4: Concurrent Clients ──────────────────────────────────────────
#[tokio::test]
async fn bench_04_concurrent_clients() {
    start_bench_server(18004).await;

    let client_counts = [1, 2, 5, 10];

    println!("\n{'='×60}");
    println!("  BENCH 4: Concurrent Clients Throughput");
    println!("{'='×60}");

    for &num_clients in &client_counts {
        let requests_per_client = 200usize;
        let start = Instant::now();

        let mut handles = Vec::new();
        for _ in 0..num_clients {
            handles.push(tokio::spawn(async move {
                let mut client = connect_client(18004).await;
                for _ in 0..requests_per_client {
                    client.ping().await.unwrap();
                }
            }));
        }

        for h in handles { h.await.unwrap(); }
        let elapsed = start.elapsed();
        let total = num_clients * requests_per_client;
        let rps = total as f64 / elapsed.as_secs_f64();

        println!(
            "  {:2} clients × {:3} req = {:4} req │ {:.2}ms │ {:>8.0} req/s",
            num_clients, requests_per_client, total,
            elapsed.as_secs_f64() * 1000.0, rps
        );
    }
}

// ── Benchmark 5: Cold Start ───────────────────────────────────────────────────
#[tokio::test]
async fn bench_05_cold_start() {
    start_bench_server(18005).await;

    // Measure connect + first request time
    let n = 20;
    let mut cold_latencies = Vec::with_capacity(n);

    for _ in 0..n {
        let start = Instant::now();
        let mut client = connect_client(18005).await;
        client.ping().await.unwrap();
        cold_latencies.push(start.elapsed().as_micros());
    }

    let avg: u128 = cold_latencies.iter().sum::<u128>() / n as u128;
    let min = cold_latencies.iter().min().copied().unwrap();
    let max = cold_latencies.iter().max().copied().unwrap();

    println!("\n{'='×60}");
    println!("  BENCH 5: Cold Start (connect + first request)");
    println!("{'='×60}");
    println!("  Min : {:>6}μs ({:.3}ms)", min, min as f64 / 1000.0);
    println!("  Avg : {:>6}μs ({:.3}ms)", avg, avg as f64 / 1000.0);
    println!("  Max : {:>6}μs ({:.3}ms)", max, max as f64 / 1000.0);
}
