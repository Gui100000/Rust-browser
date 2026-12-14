# `browser-core`

Core Pure-Rust domain types, TOML configuration, tab/session management, triple-mode Handoff state machine (Zero-Token Sleep), 3-action anti-loop circuit breaker, fail-closed taint firewall, and cross-device form-factor abstractions.

`browser-core` is intentionally free of concrete GUI toolkits (`iced`, `egui`), concrete web engines (`blitz`, `boa_engine`), and desktop-only filesystem or process assumptions so it runs identically on Desktop, Tablet, and Phone targets.

## Allowed Internal Workspace Dependencies

- `none` (leaf crate in the workspace DAG — see [`docs/architecture.md`](../../docs/architecture.md))

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `config` | `BrowserConfig`, `ExecutionMode`, `PrivacyConfig`, `AgentConfig` | Granular TOML-serializable browser, privacy, and agent configuration (`from_toml` / `to_toml`). |
| `tab` | `TabManager`, `InMemoryTabManager`, `TabId`, `SessionId`, `TabState`, `TabSummary` | Platform-agnostic shared-session tab lifecycle management. |
| `handoff` | `HandoffController`, `HandoffState`, `ControlMode`, `HandoffReason` | Triple-mode Human <-> AI handoff state machine enforcing Zero-Token Sleep (`WaitingForHuman`) and `emergency_stop()`. |
| `circuit_breaker` | `AntiLoopCircuitBreaker`, `MerkleCircuitBreaker`, `CircuitBreakerStatus` | 3-action anti-loop circuit breaker tracking consecutive identical semantic Merkle hashes. |
| `taint` | `TaintFirewall`, `DefaultTaintFirewall`, `TaintedValue<T>`, `TrustLevel`, `ActionSensitivity`, `TaintDecision` | Fail-closed anti-prompt-injection firewall with immutable taint provenance. |
| `device` | `DeviceFormFactor`, `ViewportSize`, `DeviceCapabilities`, `DeviceProfile` | Cross-device breakpoints (`< 600px` Phone, `600..1024px` Tablet, `>= 1024px` Desktop). |
| `error` | `CoreError` | Structured domain error type. |

## Verification Commands

```bash
cargo check -p browser-core
cargo test -p browser-core
cargo clippy -p browser-core --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p browser-core --no-deps
```

## Related Documentation

- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/security.md`](../../docs/security.md)
- [`docs/cross-device.md`](../../docs/cross-device.md)
