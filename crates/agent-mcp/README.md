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

## Related Documentation

- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/security.md`](../../docs/security.md)
- [`docs/roadmap.md`](../../docs/roadmap.md)
