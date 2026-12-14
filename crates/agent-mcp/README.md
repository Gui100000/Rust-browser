# `agent-mcp`

Shared-state orchestration layer coordinating **MCP** (`rmcp`-ready traits with Elicitation and Resource Subscriptions), **CDP** (`CdpBridge`), and **Headless LLM Web Grounding** (`GroundingEndpoint`) over a single `WebEngineBackend`.

> **Status:** Protocol traits, `SharedStateOrchestrator`, Zero-Token Sleep enforcement, 3-action anti-loop circuit breaker, and bounded/validated `browser://` resource subscriptions are **Implemented on `main`**. Concrete `rmcp` transport wiring and live CDP/HTTP endpoints are **Planned for Phase 3**.

## Allowed Internal Workspace Dependencies

- [`browser-core`](../browser-core/README.md)
- [`file-normalizer`](../file-normalizer/README.md)
- [`web-engine`](../web-engine/README.md)

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `orchestrator` | `SharedStateOrchestrator<E: WebEngineBackend>`, `MAX_SUBSCRIPTIONS` (`64`), `MAX_RESOURCE_URI_LEN` (`256`) | Coordinates shared browser state across MCP, CDP, and grounding while enforcing Zero-Token Sleep, 3-action Merkle circuit breaking, and validated `browser://` subscriptions. |
| `protocol` | `McpServerInterface`, `McpToolCall`, `McpToolResponse`, `McpElicitationRequest`, `McpResourceSubscription`, `CdpBridge`, `CdpCommand`, `CdpResponse`, `GroundingEndpoint`, `GroundingRequest`, `GroundingResponse`, `AgentError` | Protocol-agnostic MCP, CDP, and headless grounding interfaces and DTOs. |

## Verification Commands

```bash
cargo check -p agent-mcp
cargo test -p agent-mcp
cargo clippy -p agent-mcp --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p agent-mcp --no-deps
```

## External LLM Data-Sharing & Supply-Chain Boundaries

- **Local-Only Default (Phases 1–2):** `agent-mcp` currently implements in-memory orchestration traits with zero built-in telemetry and no active outbound network transport.
- **External LLM Payload Transmission (Phase 3+):** When concrete `rmcp`, CDP, or HTTP grounding transports are connected to an external LLM client or hosted AI provider, DOM/ARIA semantic graphs, incremental `SemanticDiff` updates, normalized 4-channel documents, Set-of-Mark overlays, and tool responses may leave the local device. While `HandoffController` is in `HandoffState::WaitingForHuman` (**Zero-Token Sleep**), `SharedStateOrchestrator` unconditionally rejects all tool calls, subscriptions, CDP commands, and grounding requests so no sensitive human session data is emitted.
- **OS FFI Crate Scope:** Consistent with [`deny.toml`](../../deny.toml), `agent-mcp` and its workspace dependencies contain zero C/C++ `-sys` build or system-library wrappers; only thin standard platform ABI / Wasm binding crates (`libc`, `winapi`, `js-sys`) appear transitively in `Cargo.lock`.

## Related Documentation

- [`PRIVACY.md`](../../PRIVACY.md)
- [`SECURITY.md`](../../SECURITY.md)
- [`ACCESSIBILITY.md`](../../ACCESSIBILITY.md)
- [`THIRD_PARTY_LICENSES.md`](../../THIRD_PARTY_LICENSES.md)
- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/security.md`](../../docs/security.md)
- [`docs/roadmap.md`](../../docs/roadmap.md)
