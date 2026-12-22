# `agent-mcp`

Shared-state orchestration layer coordinating **MCP 2026-07-28** (stdio and Streamable-HTTP JSON-RPC 2.0 servers with Elicitation and Resource Subscriptions), **CDP** (loopback HTTP discovery and RFC 6455 WebSocket server), **Headless LLM Web Grounding**, multi-agent collaboration, deterministic rollback, session handoff, and WASI sandboxing over a single `WebEngineBackend`.

> **Status:** Sync and async orchestrators (`SharedStateOrchestrator`, `AsyncSharedStateOrchestrator`), `stdio_transport`, Streamable-HTTP `http_transport`, loopback `cdp_server`, `handoff_gate`, `multi_agent_bridge`, `rollback`, `session_handoff`, and `wasi_runtime` (`WasmiWasiSandbox` under `wasmi`) are **Implemented on `main`**.

## Allowed Internal Workspace Dependencies

- [`browser-core`](../browser-core/README.md)
- [`file-normalizer`](../file-normalizer/README.md)
- [`web-engine`](../web-engine/README.md)

## Cargo Features

`default = []` (WASI interpreter support is opt-in so minimal embeddings stay lightweight).

| Feature | Default | Description |
| --- | --- | --- |
| `rmcp-transport` | No | Opt-in 100% Pure-Rust `rmcp` + `tokio` async stdio (`transport-io`) and Streamable-HTTP (`transport-streamable-http-server`) transport shell (`rmcp_transport`). |
| `cdp-tungstenite` | No | Opt-in Pure-Rust `tungstenite` RFC 6455 WebSocket framing and handshake backend for `cdp_server` (falls back to zero-dep Pure-Rust `sha1` + `ws_frame` by default). |
| `wasmi` | No | Enables `web-engine/wasmi` and `WasmiWasiSandbox` in `wasi_runtime` for Pure-Rust WebAssembly/WASI execution. |

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `async_orchestrator` | `AsyncSharedStateOrchestrator`, `AsyncTabSession` | Runtime-agnostic asynchronous per-tab orchestrator for MCP, CDP, and headless grounding. |
| `cdp_server` | `CdpServer`, `CdpServerConfig`, `CdpServerHandle`, `CdpServerError` | Zero-dependency Pure-Rust loopback CDP HTTP discovery and RFC 6455 WebSocket server. |
| `handoff_gate` | `HandoffWaitGate`, `HandoffWaitFuture`, `HandoffGateEvent`, `BoxFuture` | Runtime-agnostic, cancellation-safe, zero-polling handoff wait gate. |
| `http_transport` | `StreamableHttpServer`, `StreamableHttpConfig`, `StreamableHttpHandle`, `McpSessionStore` | Zero-dependency Pure-Rust loopback Streamable-HTTP MCP `2026-07-28` server (`POST`/`GET` SSE/`DELETE`). |
| `multi_agent_bridge` | `MultiAgentBridge`, `BridgeChannelId`, `ParticipantDescriptor`, `HumanInspectionPolicy`, `LiveInspectionSnapshot` | Safe multi-agent and agent-to-LLM collaboration bridge with rate limiting, trust clamping, and human inspection. |
| `orchestrator` | `SharedStateOrchestrator<E: WebEngineBackend>`, `MAX_ACTIVE_HANDOFF_TICKETS`, `MAX_SUBSCRIPTION_EVENTS` | Coordinates shared browser state across MCP, CDP, and grounding with Zero-Token Sleep and Merkle circuit breaking. |
| `protocol` | `McpServerInterface`, `AsyncMcpServerInterface`, `McpJsonRpcDispatcher`, `CdpBridge`, `GroundingEndpoint`, `AgentError` | Protocol-agnostic MCP, CDP, and headless grounding traits, JSON-RPC 2.0 envelopes, and tool catalog. |
| `rmcp_transport` (`rmcp-transport`) | `RmcpStreamableHttpServer`, `RmcpStreamableHttpHandle`, `RmcpDispatchTarget`, `HostRmcpTarget`, `serve_rmcp_stdio_io` | Opt-in Pure-Rust `rmcp` + `tokio` async stdio and Streamable-HTTP transport shell with zero-polling `HandoffWaitGate` and SSE wakeup. |
| `rollback` | `RollbackJournal`, `AgentCheckpoint`, `RollbackOutcome` | Bounded, deterministic agent action checkpointing and human-directed rollback/restore. |
| `session_handoff` | `SessionHandoffWorkspace`, `HandoffPacket`, `HandoffPacketSummary` | Browser-hosted structured session handoff workspace for looped AI agents with trust-guarded saves. |
| `stdio_transport` | `StdioMcpServer`, `StdioServerConfig`, `JsonRpcFraming` | Pure-Rust JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server over `BufRead`/`Write` with fail-closed trust ceiling. |
| `wasi_runtime` | `WasmiWasiSandbox` (`wasmi`), `decode_base64_bounded`, `encode_base64` | Pure-Rust WebAssembly/WASI sandbox adapters and bounded base64 decoding. |

## Verification Commands

```bash
cargo check -p agent-mcp
cargo test -p agent-mcp
cargo test -p agent-mcp --features wasmi
cargo clippy -p agent-mcp --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p agent-mcp --no-deps
```

## External LLM Data-Sharing & Supply-Chain Boundaries

- **Loopback-Only Transports & Zero Built-In Telemetry:** `stdio_transport`, `http_transport`, and `cdp_server` bind strictly to local `stdin`/`stdout` or loopback (`127.0.0.1` / `[::1]`) with `Host`/`Origin` validation and zero built-in telemetry.
- **External LLM Payload Transmission:** When an external LLM client or hosted AI provider connects to MCP, CDP, or grounding transports, DOM/ARIA semantic graphs, incremental `SemanticDiff` updates, normalized 4-channel documents, Set-of-Mark overlays, and tool responses may leave the local device. While `HandoffController` is in `HandoffState::WaitingForHuman` (**Zero-Token Sleep**), orchestrators unconditionally reject all tool calls, subscriptions, CDP commands, and grounding requests.
- **OS FFI Crate Scope:** Consistent with [`deny.toml`](../../deny.toml), `agent-mcp` and its workspace dependencies contain zero C/C++ `-sys` build or system-library wrappers; only thin standard platform ABI / Wasm binding crates (`libc`, `winapi`, `js-sys`) appear transitively in `Cargo.lock`.

## Related Documentation

- [`PRIVACY.md`](../../PRIVACY.md)
- [`SECURITY.md`](../../SECURITY.md)
- [`ACCESSIBILITY.md`](../../ACCESSIBILITY.md)
- [`THIRD_PARTY_LICENSES.md`](../../THIRD_PARTY_LICENSES.md)
- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/security.md`](../../docs/security.md)
- [`docs/roadmap.md`](../../docs/roadmap.md)
