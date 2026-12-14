# Security & Safety Model

**Rust-browser** is designed for hostile web environments where autonomous AI agents share live authenticated sessions with human operators. Security invariants are enforced at the type level in `browser-core`, at the orchestration layer in `agent-mcp`, and at the supply-chain layer in `deny.toml`.

> **Implementation Status:** Core security primitives (`DefaultTaintFirewall`, `MerkleCircuitBreaker`, `HandoffController` Zero-Token Sleep, and `SharedStateOrchestrator` subscription validation) are **Implemented & Verified on `main`**. Concrete network SSRF guards, live per-tab async sandboxing, and OS keyring `zeroize` handling are **Planned (Phases 3–5)**.

---

## 1. Anti-Prompt Injection Taint Firewall (`crates/browser-core/src/taint.rs`)

Web pages, downloaded documents, and third-party tool outputs can contain adversarial instructions (prompt injection). `browser-core::taint` separates untrusted data from trusted user directives using immutable provenance tracking and a fail-closed policy engine.

### Core Types

- **`TrustLevel`:**
  - `UntrustedWebContent` — Remote DOM, scripts, page text, or normalized external files.
  - `ExternalToolOutput` — Data returned by external tools or third-party integrations.
  - `UserDirect` — Explicit direct input from the local human operator.
  - `TrustedSystem` — Internal browser policy or verified static configuration.
- **`ActionSensitivity`:**
  - `ReadOnly`
  - `Navigation`
  - `FormSubmission`
  - `LocalFileUpload`
  - `CredentialAccess`
  - `PaymentOrDestructive`
- **`TaintedValue<T>`:** Wraps any value with private, immutable `trust: TrustLevel` and `provenance: String` fields (enforced by a `compile_fail` doctest). Callers parsing untrusted JSON must construct `TaintedValue::new(..., TrustLevel::UntrustedWebContent, ...)` explicitly rather than trusting deserialized trust levels.
- **`TaintDecision`:** `Allow`, `RequireHumanApproval { reason }`, or `Deny { reason }`.

### Fail-Closed Policy Matrix (`DefaultTaintFirewall`)

`DefaultTaintFirewall::default()` enables `strict = true`. Even when `strict = false`, `DefaultTaintFirewall::evaluate()` **always fails closed** for untrusted mutating or sensitive actions:

| `TrustLevel` | `ReadOnly` | `Navigation` / `FormSubmission` / `LocalFileUpload` | `CredentialAccess` / `PaymentOrDestructive` |
| --- | --- | --- | --- |
| `TrustedSystem` / `UserDirect` | `Allow` | `Allow` | `Allow` |
| `ExternalToolOutput` | `Allow` | `RequireHumanApproval` | `RequireHumanApproval` |
| `UntrustedWebContent` | `Allow` | `RequireHumanApproval` | `Deny` |

---

## 2. Anti-Loop Circuit Breaker (`crates/browser-core/src/circuit_breaker.rs`)

Autonomous agents can enter unproductive loops (e.g., clicking a disabled button or retrying a blocked navigation).

- **`AntiLoopCircuitBreaker` / `MerkleCircuitBreaker`:** Tracks consecutive identical `u64` Merkle root hashes from `web_engine::SemanticGraph::merkle_root_hash()`.
- **Default Threshold:** `3` consecutive non-mutating actions (`AgentConfig::circuit_breaker_max_repeats = 3`, minimum `1`).
- **Behavior:**
  - When a state hash mutates, `consecutive_repeats` resets to `0` (`CircuitBreakerStatus::Closed`).
  - When `3` consecutive actions produce the identical hash, the breaker returns `CircuitBreakerStatus::Tripped`.
  - In `agent-mcp::SharedStateOrchestrator`, a tripped breaker automatically calls `trigger_human_handoff(TabId(1), HandoffReason::CircuitBreakerTripped, ...)`, transitions the session into `HandoffState::WaitingForHuman`, pauses subscriptions, and returns `AgentError::CircuitBreakerTripped`.
  - Calling `SharedStateOrchestrator::resume_from_human()` resets the circuit breaker after human intervention completes.

---

## 3. Zero-Token Sleep Handoff (`crates/browser-core/src/handoff.rs`)

When an agent encounters a CAPTCHA, 2FA prompt, payment gate, circuit-breaker trip, or manual emergency stop, `HandoffController` enforces **Zero-Token Sleep**:

- **States:** `HandoffState::Active { mode: ControlMode }` and `HandoffState::WaitingForHuman { reason, previous_mode, token_emissions_suspended }`.
- **Unconditional Emission Block:** `HandoffController::can_emit_agent_updates()` unconditionally returns `false` whenever the state is `HandoffState::WaitingForHuman` (regardless of `zero_token_sleep`) or `ControlMode::HumanGui`.
- **No Bypass via `switch_mode`:** `HandoffController::switch_mode()` returns `Err(CoreError::InvalidTransition)` while in `WaitingForHuman`. Callers must explicitly exit human intervention via `resume_from_human(override_mode)`.
- **Emergency Stop (`emergency_stop()`):** Immediately transitions to `WaitingForHuman` with `HandoffReason::ManualEmergencyStop`, sets `token_emissions_suspended = true`, and preserves `previous_mode` even if triggered repeatedly.
- **Orchestrator Enforcement (`crates/agent-mcp/src/orchestrator.rs`):** While `can_emit_agent_updates()` is `false`, `SharedStateOrchestrator` rejects `handle_tool_call()`, `subscribe_resource()`, `dispatch_cdp()`, and `ground()` with `AgentError::ZeroTokenSleepActive`, suspending all LLM token emissions until the human hands control back.

---

## 4. MCP Subscription Bounds & URI Validation (`crates/agent-mcp/src/orchestrator.rs`)

To prevent resource exhaustion and malformed URI injection on MCP resource subscriptions:

- **Maximum Active Subscriptions:** Bounded by `MAX_SUBSCRIPTIONS = 64` per `SharedStateOrchestrator`.
- **URI Length Limit:** Bounded by `MAX_RESOURCE_URI_LEN = 256` bytes.
- **Scheme & Character Validation:** Only non-empty `browser://` URIs with a non-empty path and zero whitespace or control characters are accepted.

---

## 5. Multi-Tab Isolation & Sandbox Architecture

- **Implemented (Phase 1–2):**
  - `browser-core::tab::InMemoryTabManager` tracks isolated per-tab metadata (`TabId`, `SessionId`, `TabState::{Loading, Ready, Suspended, WaitingForHuman, Error}`).
  - Each `PureRustWebEngine` instance owns its own `DomDocument` and `BoaJsRuntime` context (`crates/web-engine/src/js.rs`), keeping JavaScript execution state self-contained.
- **Planned (Phase 3–4):**
  - Per-tab isolated async execution (`tokio` tasks), partitioned cookie jars, and SSRF/private-IP egress protection for agent-initiated network fetches.
  - Password migration in `browser-migrator` (Phase 5) will require explicit user authorization for OS keyring access and immediate memory scrubbing via `zeroize`.

---

## 6. Pure-Rust Supply-Chain Governance (`deny.toml`)

Supply-chain and memory-safety rules are enforced automatically in CI via [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) (`cargo-deny` and `cargo-audit`) and configured in [`deny.toml`](../deny.toml):

- **Zero C/C++ `-sys` FFI:** `openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, and `tesseract-sys` are explicitly banned in `[bans]`.
- **Permissive Licenses Only:** Only `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, and `Unlicense` are globally allowed. Copyleft (`GPL`, `AGPL`, `LGPL`) is rejected.
- **Isolated `MPL-2.0` Exceptions:** Strictly scoped in `[licenses.exceptions]` to `adblock` (optional `web-engine/adblock` feature) and future `symphonia*` audio decoding crates.
- **Strict Source Pinning:** `[sources]` denies unknown registries and arbitrary git dependencies; only `crates.io-index` is permitted. Wildcard version requirements are denied.
- **Advisory Scanning:** `cargo-audit` scans `Cargo.lock` against the RustSec advisory database on every PR and push to `main`.
