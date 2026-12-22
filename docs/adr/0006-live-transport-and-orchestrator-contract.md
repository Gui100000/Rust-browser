# ADR 0006: Live Transport & Shared-Session Async Orchestrator Contract

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** Gui100000 / Rust-browser Architecture Team (`[META: OK] [HUMAN: OK]`)

---

## Context

**Rust-browser** exposes live loopback Model Context Protocol (MCP `2026-07-28` Streamable-HTTP) and Chrome DevTools Protocol (CDP HTTP/WebSocket) transports alongside an embeddable [`BrowserApp`](../../crates/browser-app/src/lib.rs) host library for Desktop, Android, and iOS targets.

Prior to this ADR, the workspace faced two structural tensions:

1. **Synchronous Ownership & Consuming Handoff in `live_transports.rs`:**
   - [`crates/browser-app/src/live_transports.rs`](../../crates/browser-app/src/live_transports.rs) currently wraps the synchronous `SharedStateOrchestrator<PureRustWebEngine>` in `Arc<Mutex<_>>` and consumes `BrowserApp` by value in `BrowserApp::into_shared_orchestrator(self)`.
   - Because `BrowserApp` owns `tabs`, `bookmarks`, `browsing_history`, `downloads`, `host_bridge`, `oauth_cookie_vault`, `cookie_jar`, `byok_vault`, and media/translation subsystems directly, consuming `self` detaches live transports from the running GUI/headless host and prevents concurrent MCP/CDP callers from sharing a live `BrowserApp` session alongside the main-thread `UiHost` boundary defined in [ADR 0004](./0004-gui-gpu-stack-alignment.md).
   - Meanwhile, [`crates/agent-mcp/src/async_orchestrator/mod.rs`](../../crates/agent-mcp/src/async_orchestrator/mod.rs) already provides a runtime-agnostic `AsyncSharedStateOrchestrator` with per-tab `AsyncTabSession` isolation, `HandoffWaitGate`, `GovernanceCore` delegation, and compile-time `Send` lock discipline.
2. **Divergent Transport Feature & Dependency Proposals:**
   - Multiple concurrent proposals for `rmcp` Streamable-HTTP and CDP WebSocket transports risked introducing default-enabled async runtimes (`tokio`, `async-std`, `smol`), duplicate or inline crate version pins in `crates/agent-mcp/Cargo.toml`, or C/C++ `-sys` transitive dependencies.
   - Mobile hosts embedding [`crates/browser-app-ffi/Cargo.toml`](../../crates/browser-app-ffi/Cargo.toml) (`default = []`) and `--no-default-features` builds require [`crates/agent-mcp/Cargo.toml`](../../crates/agent-mcp/Cargo.toml) to stay `std`-only and free of async runtimes and network transport crates by default.

All live transport choices must preserve the workspace's 100% Pure-Rust, `#![forbid(unsafe_code)]`, and permissive-licensing invariants from [ADR 0001](./0001-pure-rust-workspace-boundaries.md), [ADR 0003](./0003-pure-rust-policy-and-exception-registry.md), [ADR 0004](./0004-gui-gpu-stack-alignment.md), and [ADR 0005](./0005-tls-crypto-provider-policy.md).

## Decision

### 1. Standardize Live Transports on `AsyncSharedStateOrchestrator` Behind a Shared Session Boundary

1. **Single Async Dispatcher Reuse:** All future live MCP and CDP transport adapters in `agent-mcp` and `browser-app` **must** dispatch through the runtime-agnostic [`AsyncSharedStateOrchestrator`](../../crates/agent-mcp/src/async_orchestrator/mod.rs) rather than introducing parallel synchronous `Arc<Mutex<SharedStateOrchestrator<_>>>` dispatchers.
2. **Non-Consuming `BrowserApp` Session Boundary:** Live transport startup in `crates/browser-app/src/live_transports.rs` will migrate from `into_shared_orchestrator(self)` to a shared session handle owned by `BrowserApp` so `BrowserApp` stays alive alongside active MCP/CDP listeners, preserving access to `tabs`, `vaults`, `cookie_jar`, and `host_bridge` without violating [ADR 0004](./0004-gui-gpu-stack-alignment.md) main-thread `UiHost` separation.
3. **Lock & Isolation Discipline:** Transport adapters must respect `AsyncSharedStateOrchestrator` lock ordering (`core` before `session.state`, `services.subscription_events` strictly leaf-only, zero `std::sync` guards held across `.await`) and per-tab `StoragePartitionId` isolation.

### 2. Lock One Canonical Layered Opt-In Cargo Feature Matrix

Across [`crates/agent-mcp/Cargo.toml`](../../crates/agent-mcp/Cargo.toml), [`crates/browser-app/Cargo.toml`](../../crates/browser-app/Cargo.toml), and [`crates/browser-app-ffi/Cargo.toml`](../../crates/browser-app-ffi/Cargo.toml):

| Crate | Feature | Default? | Contract & Dependency Rule |
| --- | --- | --- | --- |
| `agent-mcp` | `default = []` | Yes | Strictly `std`-only, runtime-free, and transport-crate-free. Must never enable `tokio`, `async-std`, `smol`, `rmcp`, `tungstenite`, or HTTP/WS server crates by default. |
| `agent-mcp` | `rmcp-transport` | Opt-in | Enables one workspace-pinned `rmcp` crate version from root `Cargo.toml` (`default-features = false`, inherited via `rmcp.workspace = true`, `optional = true`). |
| `agent-mcp` | `cdp-tungstenite` | Opt-in | Enables one workspace-pinned Pure-Rust `tungstenite` crate version from root `Cargo.toml` (`default-features = false`, inherited via `tungstenite.workspace = true`, `optional = true`) when adopted. |
| `browser-app` | `rmcp-transport` | Opt-in | Forwards `agent-mcp/rmcp-transport` when adopted; excluded from `default` features and `--no-default-features` builds. |
| `browser-app` | `cdp-tungstenite` | Opt-in | Forwards `agent-mcp/cdp-tungstenite` when adopted; excluded from `default` features and `--no-default-features` builds. |
| `browser-app-ffi` | `default = []` | Yes | Mobile FFI bridge stays strictly runtime-free and transport-free by default (`cargo check -p browser-app-ffi --no-default-features` compiles with zero async runtime or network transport crates). |

1. **Single Workspace Version Pin:** Every optional transport crate (`rmcp`, `tungstenite`, and any Pure-Rust async helper required exclusively behind those opt-in features) **must** be declared once in root [`Cargo.toml`](../../Cargo.toml) `[workspace.dependencies]` with `default-features = false` and inherited via `workspace = true` in member manifests. Conflicting or inline version pins in `crates/agent-mcp/Cargo.toml` are forbidden.
2. **Minimal-Graph CI Exclusion:** Every optional third-party transport crate must be covered by `.github/workflows/ci.yml` (`single-feature-matrix` and `minimal-dependency-graph` exclusion list), enforced automatically by `tools/repo-tool`.

### 3. Pure-Rust, TLS, and Fail-Closed Security Invariants

1. **Zero C/C++ `-sys` Crates & `#![forbid(unsafe_code)]`:** Transport features must remain 100% Pure Rust under [`deny.toml`](../../deny.toml), introducing zero C/C++ `-sys` crates, zero `cc`/`cmake`/`bindgen` build dependencies, and zero `unsafe` code in workspace crates.
2. **ADR 0005 TLS Alignment:** Any TLS capability used by optional transport crates must preserve [ADR 0005](./0005-tls-crypto-provider-policy.md) (`rustls` with `default-features = false`, never pulling in `aws-lc-sys`, `ring`, `openssl-sys`, or `native-tls`).
3. **Fail-Closed Loopback & Governance Invariants:** Live MCP and CDP transports must preserve:
   - Strict loopback-only binding (`127.0.0.1` or `[::1]`; non-loopback addresses and ephemeral port `0` rejected fail-closed).
   - Fail-closed `TrustLevel` clamping (`UntrustedWebContent` default ceiling; `TrustedSystem` clamped to `UserDirect`; spoofed `ActorIdentity::Human` stripped).
   - `TaintFirewall`, `MerkleCircuitBreaker`, `WaitingForHuman` Zero-Token Sleep, bounded frame/session limits, and secret/bidi redaction.

### 4. Implementation Status (Truthfulness Separation)

- **Implemented Now:**
  - Runtime-agnostic `AsyncSharedStateOrchestrator` with per-tab isolation and `HandoffWaitGate` in [`crates/agent-mcp/src/async_orchestrator/mod.rs`](../../crates/agent-mcp/src/async_orchestrator/mod.rs).
  - Zero-dependency loopback `StreamableHttpServer` and `CdpServer` wired through synchronous `SharedStateOrchestrator` in [`crates/browser-app/src/live_transports.rs`](../../crates/browser-app/src/live_transports.rs).
  - Opt-in `cdp-tungstenite` (`agent-mcp/cdp-tungstenite`, `browser-app/cdp-tungstenite`) with one workspace-pinned Pure-Rust `tungstenite` dependency (`default-features = false, features = ["handshake"]`), preserving the zero-dependency Pure-Rust `sha1` + `ws_frame` fallback when disabled.
  - Runtime-free `default = []` manifests in [`crates/agent-mcp/Cargo.toml`](../../crates/agent-mcp/Cargo.toml) and [`crates/browser-app-ffi/Cargo.toml`](../../crates/browser-app-ffi/Cargo.toml).
  - Automated CI governance enforcement in `tools/repo-tool` (`audit.rs` and `audit_spec.rs`) via `.github/workflows/alignment-audit.yml`.
- **Planned (Serialized Follow-Up Feature PRs):**
  - Migrating `crates/browser-app/src/live_transports.rs` to a non-consuming shared session boundary backed by `AsyncSharedStateOrchestrator`.
  - Implementing opt-in `rmcp-transport` (`agent-mcp/rmcp-transport`, `browser-app/rmcp-transport`) with one workspace-pinned `rmcp` dependency.

## Consequences

### Positive
- Eliminates merge collisions and contradictory transport proposals across autonomous workspace loops by locking one shared session boundary and canonical feature matrix.
- Preserves zero-runtime, zero-network default and `--no-default-features` builds for `agent-mcp` and `browser-app-ffi` (Android/iOS/embedded hosts).
- Enforces single-version workspace dependency inheritance and CI `minimal-dependency-graph` parity automatically via `tools/repo-tool`.
- Keeps `BrowserApp` alive for concurrent GUI/headless host operation alongside live MCP and CDP listeners.

### Negative / Trade-offs
- Feature PRs implementing `rmcp-transport`, `cdp-tungstenite`, and the non-consuming `live_transports.rs` migration must be serialized after this governance ADR rather than bundled into a single large PR.
- Opt-in transport features require explicit updates to root `Cargo.toml` (`[workspace.dependencies]`), `deny.toml` (if any new license/advisory check is affected), and `.github/workflows/ci.yml` (`single-feature-matrix` and `minimal-dependency-graph`).

## Verification

- `cargo test --manifest-path tools/repo-tool/Cargo.toml`
- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state --self-test`
- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state --require-git-history`
- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-sync`
- `cargo check -p browser-app-ffi --no-default-features`
- `cargo test --workspace`
