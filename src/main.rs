//! Lucella Protocol — server entrypoint
//!
//! Dev mode uses a fixed key for easy testing.
//! Production: set LUCELLA_KEY environment variable.

use lucella_core::handler::HandlerRegistry;
use lucella_core::server::{LucellaServer, ServerConfig};
use tracing_subscriber::EnvFilter;

/// Fixed dev key — shared with Node.js benchmark
pub const DEV_KEY: &[u8] = b"lucella-dev-key-for-testing-32b!";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let key_str = std::env::var("LUCELLA_KEY")
        .unwrap_or_else(|_| "lucella-dev-key-for-testing-32b!".to_string());
    let signing_key = key_str.as_bytes().to_vec();

    let port: u16 = std::env::var("LUCELLA_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(7777);

    println!("🕯️  Lucella Protocol v{}", lucella_core::VERSION);
    println!("   Luce (light) × Cella (sacred space)");
    println!("   By Gilang × Cella — github.com/Gicelldev/lucella");
    println!();
    println!("   Host : 127.0.0.1:{}", port);
    println!("   Key  : {}...({} bytes)", &key_str[..8], signing_key.len());
    println!();

    let mut registry = HandlerRegistry::new();

    registry.register("ping", |_| async move {
        Ok(b"pong".to_vec())
    })?;

    registry.register("echo", |payload| async move {
        Ok(payload)
    })?;

    registry.register("info", |_| async move {
        Ok(format!(
            "Lucella Protocol v{} — Faster. Safer. Simpler.",
            lucella_core::VERSION
        ).into_bytes())
    })?;

    println!("✅ Handlers: ping, echo, info");
    println!("🚀 Listening on 127.0.0.1:{} ...", port);

    let config = ServerConfig {
        host: "127.0.0.1".to_string(),
        port,
        max_rps: 100_000,
        max_connections: 10_000,
        debug: true,
    };

    let server = LucellaServer::new(config, signing_key, registry)?;
    server.run().await?;

    Ok(())
}
