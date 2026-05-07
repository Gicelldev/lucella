<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.0-blue?style=for-the-badge" alt="version">
  <img src="https://img.shields.io/badge/language-Rust-orange?style=for-the-badge&logo=rust" alt="rust">
  <img src="https://img.shields.io/badge/license-MIT-green?style=for-the-badge" alt="license">
  <img src="https://img.shields.io/badge/latency-54μs-red?style=for-the-badge" alt="latency">
  <img src="https://img.shields.io/badge/tests-121%2F121-brightgreen?style=for-the-badge" alt="tests">
</p>

<h1 align="center">🕯️ Lucella Protocol</h1>
<p align="center"><i>Luce (cahaya) × Cella (ruang suci)</i></p>
<p align="center"><b>Faster than gRPC · Safer than REST · Simpler than both</b></p>
<p align="center">By <a href="https://github.com/Gicelldev">Gilang Raja Rizqi Andana</a> × Marcella Fredelia Agatha</p>

---

## ⚡ What is Lucella?

Lucella is a **high-performance, secure, memory-safe API communication protocol** built in Rust.
It replaces REST and gRPC with a faster, lower-latency alternative.

```
Benchmark (localhost, release build, Rust client):
  Min latency  :   48μs
  Avg latency  :   54μs   ← ~10× faster than gRPC
  P99 latency  :   85μs
  Throughput   :  18,000+ req/s (sequential)
```

## 🏆 Performance vs the World

| Protocol | Avg Latency | Throughput | Notes |
|---|---|---|---|
| 🥇 **Lucella (Rust)** | **54μs** | **18,000 req/s** | Release build |
| **Lucella (Node.js)** | **256μs** | **3,846 req/s** | JS client overhead |
| gRPC (Rust/Tonic) | ~300–800μs | ~5,000–12,000 req/s | HTTP/2 overhead |
| gRPC (Node.js) | ~2–8ms | ~500–2,000 req/s | |
| WebSocket (Node.js) | ~500μs–3ms | ~1,000–5,000 req/s | |
| REST (Axum/Rust) | ~800μs–2ms | ~1,000–3,000 req/s | |
| REST (Express/Node) | ~5–20ms | ~200–800 req/s | |

> All numbers on localhost. Lucella debug build still faster than most production REST setups.

---

## ✨ Features

### 🔒 Security (Built-in, Zero Config)
- **HMAC-SHA256** request signing — every message authenticated
- **Anti-replay protection** — time-based nonce window (30 seconds)
- **Rate limiting** — per-client configurable
- **Key length enforcement** — minimum 16 bytes, rejected at compile time
- **Constant-time comparison** — prevents timing attacks
- **Method injection protection** — strict allowlist validation
- **Error sanitization** — no internal paths/stack traces leaked

### 🚀 Performance
- **Custom binary protocol** — 76-byte fixed header, zero HTTP overhead
- **Dual codec** — Binary (Bincode) for production, JSON for debugging
- **Async Tokio** runtime — non-blocking I/O throughout
- **Connection pooling** — configurable max connections
- **Zero-copy** where possible

### 🏗️ Schema Language (`.lucella` files)
```lucella
namespace UserService {
  type User {
    id: string
    name: string
    age: int32
    active: bool
  }

  service UserSvc {
    getUser(id: string) -> User
    listUsers() -> stream User
    createUser(name: string, age: int32) -> User
    deleteUser(id: string) -> void
    findByEmail(email: string) -> User?
  }
}
```

Compile to Rust + TypeScript automatically:
```bash
lucella generate schema.lucella --lang rust       # → Rust traits + structs
lucella generate schema.lucella --lang typescript  # → TypeScript interfaces + client
```

### 🛠️ CLI Tooling
```bash
lucella init my-api          # Scaffold a new project
lucella check schema.lucella # Validate schema
lucella generate schema.lucella --lang rust
lucella serve --port 7777    # Dev echo server
lucella bench --requests 10000
```

---

## 🚀 Quick Start

### Option 1: Install Binary (No Rust needed)

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/Gicelldev/lucella/main/install.sh | sh

# Or with npm
npm install -g lucella-server
lucella-server serve --port 7777
```

### Option 2: Docker

```bash
docker run -p 7777:7777 \
  -e LUCELLA_KEY="your-secret-key-min-32-chars" \
  gicelldev/lucella:latest
```

### Option 3: Build from Source

```bash
git clone https://github.com/Gicelldev/lucella
cd lucella
cargo build --release
./target/release/lucella serve --port 7777
```

---

## 📦 Node.js Client SDK

No Rust required. Just npm:

```bash
npm install lucella-client
```

```js
const { LucellaClient } = require('lucella-client');

const client = new LucellaClient({
  host: 'localhost',
  port: 7777,
  key:  'your-secret-key',
});

await client.connect();

const latency = await client.ping();           // → μs
const data    = await client.call('echo', Buffer.from('hello'));
const user    = await client.callJson('user/get', { id: '123' });

await client.close();
```

### TypeScript support (built-in):
```ts
import { LucellaClient, LucellaPool } from 'lucella-client';
const client = new LucellaClient({ host: 'api.example.com', port: 7777 });
await client.connect();
const latency: number = await client.ping();
```

---

## 🏛️ Architecture

```
lucella/src/
├── protocol/          Wire format (76-byte binary header)
│   ├── mod.rs         Header serialization/deserialization
│   └── request.rs     Request/Response envelopes + error sanitization
├── codec/             Dual-mode serialization
│   └── mod.rs         Binary (Bincode) ↔ JSON switchable
├── security/          Security layer
│   └── mod.rs         HMAC-SHA256, anti-replay, rate limiting
├── handler/           Server-side routing
│   └── mod.rs         HandlerRegistry + method validation
├── server/            Async TCP server
│   └── mod.rs         Connection management, security pipeline
├── client/            Rust async client
│   └── mod.rs         LucellaClient with typed calls
├── schema/            Schema Language Compiler
│   ├── lexer.rs       Tokenizer
│   ├── parser.rs      AST parser
│   ├── typechecker.rs Semantic validation
│   └── codegen/       Code generators (Rust, TypeScript)
└── bin/
    └── lucella.rs     CLI (init, generate, check, serve, bench)

lucella-node/          Node.js SDK (pure JS, zero dependencies)
├── src/
│   ├── protocol.js    Binary wire protocol in JavaScript
│   ├── client.js      LucellaClient + LucellaPool
│   └── index.js       Entry point + TypeScript types
└── test/
    └── client.test.js 22 tests (node:test)
```

---

## 🔐 Wire Protocol

```
Header (76 bytes, big-endian):
 0   4   Magic: "LUCE"
 4   1   Version: 1
 5   1   Message type (0x01=Request, 0x02=Response, 0x10=Ping...)
 6   1   Flags (0x01=Compressed, 0x04=Debug/JSON)
 7   1   Reserved
 8   4   Payload length (uint32)
12  16   Request ID (UUID v4)
28   8   Timestamp (int64 Unix ms, anti-replay)
36   8   Nonce (uint64 random, anti-replay)
44  32   HMAC-SHA256 signature
──────────────────────────────
76 bytes + variable payload
```

---

## 🧪 Test Results

```
Unit Tests        :  96/96   ✅
CLI Tests         :  13/13   ✅
Integration Tests :  12/12   ✅
Node.js SDK Tests :  22/22   ✅
──────────────────────────────
TOTAL             : 143/143  ✅   0 FAILED
```

Security audit markers: `VUL-001` through `VUL-005` — all patched.

---

## 🗺️ Roadmap

- [x] Phase 1: Core protocol + security + codec
- [x] Phase 2: Handler registry + client + integration tests  
- [x] Phase 3: Schema language (`.lucella` compiler)
- [x] Phase 4: CLI tooling
- [x] Phase 5: Node.js client SDK + distribution
- [ ] Phase 6: QUIC/HTTP3 transport (quinn)
- [ ] Phase 7: Python SDK
- [ ] Phase 8: Go SDK
- [ ] Phase 9: Schema registry + versioning

---

## 📄 License

MIT — see [LICENSE](LICENSE)

---

<p align="center">
  Built with ❤️ by <b>Gilang Raja Rizqi Andana</b> × <b>Marcella Fredelia Agatha</b><br>
  <i>Luce (cahaya) × Cella (ruang suci)</i><br>
  <a href="https://github.com/Gicelldev">github.com/Gicelldev</a>
</p>
