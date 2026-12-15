# Security & Safety Model

**Rust-browser** is designed for hostile web environments where autonomous AI agents share live authenticated sessions with human operators. Security invariants are enforced at the type level in `browser-core`, at the orchestration layer in `agent-mcp`, and at the supply-chain layer in `deny.toml`.

> **Implementation Status:** Core security primitives (`DefaultTaintFirewall`, `MerkleCircuitBreaker`, `HandoffController` Zero-Token Sleep, modularized sans-I/O `GovernanceCore` with 100%-parity `SharedStateOrchestrator` & `AsyncSharedStateOrchestrator` per-tab isolation and fine-grained lock splitting in PR #157, Pure-Rust zero-dep JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server & wire codec/dispatcher in `agent-mcp/src/{stdio_transport.rs,protocol/jsonrpc.rs}` (PR #141, #143; hardened with fail-closed `max_trust_level` ceiling default `UntrustedWebContent` & spoofed `ActorIdentity::Human` stripping in PR #174) wired live into `browser-app` CLI (`src/mcp_stdio.rs`, `--mcp-stdio`, `--mcp-framing`, `stderr`-only diagnostics; PR #155) alongside hardened loopback Streamable-HTTP MCP (`--mcp-http`) & RFC 6455 CDP WebSocket (`--remote-debugging-port`) servers (`http_transport/`, `cdp_server/`, `live_transports.rs`; PR #231, #234, #248), `WasmiWasiSandbox` & bounded base64 `module_bytes` decoding in `agent-mcp/src/wasi_runtime.rs` wired end-to-end into `browser-app` (PR #138), zero-polling `HandoffWaitGate`, hardened IPv6 SSRF classifiers in `browser-core/src/url_policy.rs` & `web-engine/src/backend/policy.rs` blocking NAT64/SIIT/6to4/Teredo/discard-only/documentation/benchmarking/deprecated site-local ranges (PR #175), opt-in 100% Pure-Rust HTTP/1.1 & HTTPS transport layer in `web-engine/src/net/` (`feature = "net"`, `rustls 0.23` + `rustls-rustcrypto` + `webpki-roots`, SSRF/DNS-rebinding protection & bounded `miniz_oxide`/Brotli decompression; PR #184, #229), non-pausable `AuditSink`/`FileAuditSink` & `AgentDisclosure`, scoped `clear_browsing_data`/`rotate_session`, `BrowsingHistoryStore` query secret redaction & `sanitize_download_filename` bidi/zero-width/dotfile hardening in `browser-core/src/browsing/`, `RightsPolicyEvaluator` in `browser-core/src/rights/`, BYOK `ApiKeyVault`/`TaintGuardedVault`, granular pre-authorization policies, agent OAuth/cookie vault & bidirectional 1,000-char sanitized authorization messages in `browser-core/src/authorization/` (PR #161), per-tab dual/secondary context isolation with `TabContextMode::DualIsolated` default ON & un-bypassable terminal sandbox/HITL in `browser-core/src/tab_context.rs` (PR #161) wired end-to-end across `browser-ui`, `agent-mcp`, `browser-app`, and `browser-app-ffi` (PR #166, #168, #171, #172, #178, #182), segmented browser action logs in `browser-core/src/action_log/`, `v3.0.0` built-in Modern Web Guidance & looped-agent handoff `SKILL.md` profiles (PR #256, #257), `Arc<SemanticGraph>` rollback journal with metadata-only MCP checkpoint summaries (`rollback.rs`; PR #150), multi-agent & session handoff governance with text-only chat controls, 10k-char cap, 1 msg/sec rate limit & automatic permanent spam ban (`multi_agent_bridge/`; PR #162), caller trust clamping, `UserDirect`-only Human gates, anti-overwrite & `ActorIdentity` sender binding (PR #177), Red-Team secret redaction & Unicode bidi/zero-width smuggling rejection (PR #187; 8/8 Red-Team tests passing in PR #183 & #187), and fail-closed `SessionHandoffWorkspace::save_packet` trust boundaries blocking lower-trust overwrites and eviction floods (`session_handoff.rs`; PR #176), agent translation override provenance, non-rendering char annotation + SHA-256 sidecar in `exact_copy.rs` (PR #163, #165), magic-byte format spoofing detection & bounded/redacted embedded metadata inspection in `file-normalizer::metadata` (PR #185), `BrowserApp` consolidation into `SharedStateOrchestrator<PureRustWebEngine>` with `HostBridgeState`, opt-in `gui-wgpu` persistent `WgpuEguiUiHost` desktop event loop in `browser-app/src/main.rs` (PR #135), zero production `.unwrap()`/`.expect()`/`panic!()` and `<1,000`-line modularization across all **9 of 9** workspace crates (PR #151), `WasiSandbox` & desktop-gated `TerminalBackend`/`DesktopOsTerminalRunner` HITL boundaries with linear single-use SHA-256 approval tokens and CLI/workdir `..` traversal & Unicode bidi/control-char rejection (`main.rs`, `terminal_runner.rs`; PR #217, #255), Pure-Rust `wasmi 2.0` Wasm runtime (`wasm/`) with deterministic `WasmExecutionReport::fuel_consumed` and `wasmtime`/`wasmtime-wasi` banned, Argon2id/XChaCha20Poly1305 encrypted migration exports in `browser-migrator/src/portable/`, modularized panic-safe `browser-app-ffi` (PR #160, #178, #244), `Cargo Deny` green across all features with `THIRD_PARTY_LICENSES.md` at 580 crates and Pure-Rust zero-dep `tools/repo-tool/` governance (PR #132, #184, #254), Pure-Rust `TlsProviderProfile` policy per [ADR 0005](./adr/0005-tls-crypto-provider-policy.md), and black-box adversarial security, Phase (c) live Red-Team binary stress (`crates/browser-app/tests/red_team_live_binary.rs`; PR #255), sync/async parity, E2E, and UX/WCAG 2.2/Unicode fuzzing suites across all 9 workspace crates) are **Implemented & Verified on `main` (through PR #256 / `5371f3e2`)**. Default-enabled production-audited outbound HTTPS transport and OS keyring decryption remain **Planned (Phases 3–5)**.
>
> **Vulnerability Reporting & Compliance Policies:** To report a security vulnerability privately and review response SLAs, see [`SECURITY.md`](../SECURITY.md). For GDPR/CCPA and AI payload disclosures, see [`PRIVACY.md`](../PRIVACY.md). For WCAG 2.2 readiness and third-party license notices, see [`ACCESSIBILITY.md`](../ACCESSIBILITY.md) and [`THIRD_PARTY_LICENSES.md`](../THIRD_PARTY_LICENSES.md).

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
- **Orchestrator Enforcement (`crates/agent-mcp/src/orchestrator/`):** While `can_emit_agent_updates()` is `false`, `SharedStateOrchestrator` rejects `handle_tool_call()`, `subscribe_resource()`, `dispatch_cdp()`, and `ground()` with `AgentError::ZeroTokenSleepActive`, suspending all LLM token emissions until the human hands control back.

---

## 4. MCP Subscription Bounds & URI Validation (`crates/agent-mcp/src/orchestrator/`)

To prevent resource exhaustion and malformed URI injection on MCP resource subscriptions:

- **Maximum Active Subscriptions:** Bounded by `MAX_SUBSCRIPTIONS = 64` per `SharedStateOrchestrator`.
- **URI Length Limit:** Bounded by `MAX_RESOURCE_URI_LEN = 256` bytes.
- **Scheme & Character Validation:** Only non-empty `browser://` URIs with a non-empty path and zero whitespace or control characters are accepted.

---

## 5. Multi-Tab Async Isolation, Worker-Thread JS & FFI Safety

All 6 core/engine/UI/migration/orchestration/app crates (`browser-core`, `web-engine`, `browser-migrator`, `browser-ui`, `agent-mcp`, `browser-app`) enforce `#![forbid(unsafe_code)]` at the crate root.

- **Implemented (through PR #256 / `5371f3e2`):**
  - **Per-Tab Dual/Secondary Context Isolation (`crates/browser-core/src/tab_context.rs`, `browser-ui/src/tab_context_ui.rs`, `agent-mcp/src/governance_core/tab_context.rs`, `browser-app/src/tab_context.rs`, `browser-app-ffi/src/tab_context.rs`; PR #161, #166, #168, #172, #178):** `TabContextRegistry` defaults every tab to `TabContextMode::DualIsolated` (default ON), isolating agent cookies, OAuth handles, and storage partitions in a `SecondaryTabContext` separate from the human's primary session. Selective Human->Agent copies require audited `SelectiveCopyRecord` entries, switching to unified shared context requires an explicit `UnifiedSharedRiskAck`, and terminal sandbox/HITL boundaries remain un-bypassable regardless of tab context mode.
  - **Fail-Closed `StdioMcpServer` Wire Trust Ceiling & Actor Sanitization (`crates/agent-mcp/src/stdio_transport.rs`; PR #174):** Wire `tools/call` requests are bounded by `StdioTransportConfig::max_trust_level` (defaulting fail-closed to `TrustLevel::UntrustedWebContent`, with `TrustLevel::TrustedSystem` clamped down to `TrustLevel::UserDirect`), and spoofed `ActorIdentity::Human` payloads from external stdio callers are stripped before dispatch.
  - **Hardened IPv6 SSRF Classifiers & Opt-In Pure-Rust HTTP/1.1 & HTTPS Transport (`crates/browser-core/src/url_policy.rs`, `crates/web-engine/src/backend/policy.rs`, `crates/web-engine/src/net/`; PR #175, #184):** URL and IPv6 SSRF policy classifiers block NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), SIIT, 6to4 (`2002::/16`), Teredo (`2001::/32`), discard-only (`100::/64`), documentation (`2001:db8::/32`), benchmarking (`2001:2::/48`), and deprecated site-local (`fec0::/10`) ranges alongside loopback, private, and link-local addresses. The opt-in `web-engine` `net` feature (`rustls 0.23` + `rustls-rustcrypto` + `webpki-roots`) enforces SSRF/DNS-rebinding checks on resolved peer addresses and bounded `miniz_oxide` response decompression.
  - **Sans-I/O `GovernanceCore` & Per-Tab Async Isolation (`crates/agent-mcp/src/governance_core/`, `async_orchestrator/`, `crates/web-engine/src/backend/`):** `GovernanceCore` unifies security and governance enforcement across `SharedStateOrchestrator` and `AsyncSharedStateOrchestrator` at 100% parity (PR #109, #128), with fine-grained lock splitting and off-lock preparation/normalization (PR #157), pairing a `WebEngineFactory` with isolated per-tab `AsyncTabSession` entries (`AsyncWebEngineBackend`, `StoragePartitionId`, `HandoffController`, `HandoffWaitGate`, `MerkleCircuitBreaker`, semantic graph baseline, and bounded subscriptions). In `browser-app`, engine and subsystem state are consolidated into a single `SharedStateOrchestrator<PureRustWebEngine>` with embedded `HostBridgeState`, opt-in `gui-wgpu` persistent `WgpuEguiUiHost` desktop event loop (PR #119, #123, #127, #135), and live Pure-Rust MCP `2026-07-28` stdio CLI (`src/mcp_stdio.rs`, `--mcp-stdio`, `--mcp-framing`, routing all diagnostics strictly to `stderr` so `stdout` carries only JSON-RPC 2.0 frames; PR #155).
  - **Zero Production Panic Sites & Safe Startup (All 9 Workspace Crates):** Production `.unwrap()`, `.expect()`, and `panic!()` sites have been eliminated across all 9 workspace crates (`browser-core`, `web-engine`, `file-normalizer`, `agent-mcp`, `browser-migrator`, `media-describer`, `browser-ui`, `browser-app`, `browser-app-ffi`) alongside `<1,000`-line module modularization (PR #112, #122, #124, #126, #127, #128, #130, #131, #134, #151), and `BrowserApp` startup is hardened to be non-panicking even under invalid or unusual initial configuration (PR #113).
  - **Zero-Polling Handoff Suspension (`crates/agent-mcp/src/handoff_gate.rs`):** `HandoffWaitGate` suspends per-tab Zero-Token Sleep waiters using only `std::sync::Mutex` and `std::task::Waker` (cancellation-safe, zero polling, `#![forbid(unsafe_code)]`).
  - **Dedicated Worker-Thread JS & Realm Reset (`crates/web-engine/src/js.rs`):** Persistent `BoaJsRuntime` executes on a dedicated worker thread with per-page realm reset and `JsExecutionLimits`, isolating script state across navigations and tabs.
  - **Scoped Session Erasure (`crates/browser-core/src/tab.rs`, `crates/browser-app/src/lib.rs`):** `BrowserApp::clear_browsing_data(ClearBrowsingDataScope)` and `rotate_session()` deterministically clear scoped session/tab/history state and rotate `SessionId` values while recording an audit entry.
  - **Modularized Panic-Safe C-ABI FFI Boundary (`crates/browser-app-ffi/src/`):** Modularized into focused private submodules (`accessibility`, `handoff`, `lifecycle`, `navigation`, `string_ffi`, `tab_context`, `translation`, `types`, `viewport`) with an FFI safety audit (PR #151, #178); minimal `unsafe` code is confined strictly to `extern "C"` entrypoints (covering tabs, viewport/orientation/safe-area, touch/overlay dismissal with accurate target classification in `browser_app_dismiss_overlay`, handoff, pre-auth with 1,000-char messages, dual tab context, agent translation overrides, WCAG 2.2 `AccessibilitySnapshot`, and `browser_app_set_media_preferences`; PR #101, #115, #160, #178) that validate all pointers and enum discriminants, catch Rust panics via `std::panic::catch_unwind`, and return explicit `FfiStatus` codes.
- **Planned (Phases 3–5):**
  - Partitioned persistent cookie jars and production-audited default TLS provider profiles per [ADR 0005](./adr/0005-tls-crypto-provider-policy.md).
  - Optional OS keyring decryption in `browser-migrator` with explicit user consent and immediate RAM scrubbing via `zeroize`.

---

## 6. Non-Pausable Audit Sink, Actor Disclosure & Rights Opt-Out

- **Non-Pausable Audit Trail & Segmented Action Logs (`crates/browser-core/src/audit.rs`, `crates/browser-core/src/action_log/`, `crates/browser-app/src/audit_file.rs`):** `AuditSink` (`InMemoryAuditSink` ring buffer and desktop-gated append-only JSONL `FileAuditSink`) records autonomous actions, taint decisions, emergency stops, session erasures, and handoff resolutions even while Zero-Token Sleep pauses agent emissions. Every `AuditRecord` passes through `redact_sensitive_text` before storage, `Debug` formatting, or JSONL export so tokens, passwords, cookies, and URL credentials are never leaked. Segmented browser action logs (`crates/browser-core/src/action_log/`) provide structured analysis and JSON/NDJSON export/import wired into `agent-mcp` (`session_handoff.rs`).
- **Actor Attribution & Disclosure (`crates/browser-core/src/audit.rs`, `crates/agent-mcp/`):** `ActorIdentity` and `AgentDisclosure` explicitly attribute human vs. agent actions across MCP, CDP, and grounding paths.
- **Browsing History Secret Redaction & Download Filename Hardening (`crates/browser-core/src/browsing/`):** `BrowsingHistoryStore` redacts sensitive query parameters before recording navigation entries (PR #102), and `DownloadRegistry` / `sanitize_download_filename` strips Unicode bidirectional (bidi) override characters, zero-width spoofing code points, control characters, path separators, and leading dotfile/traversal attacks (PR #110).
- **Web Rights, `robots.txt` & TDM Opt-Out (`crates/browser-core/src/rights/`, `crates/agent-mcp/`):** `RightsPolicyEvaluator` parses RFC 9309 `robots.txt`, W3C `/.well-known/tdmrep.json`, `X-Robots-Tag`, `TDM-Reservation`, and HTML `<meta>` directives in `#![forbid(unsafe_code)]` Pure Rust and fails closed on opted-out origins across MCP, CDP, and grounding.

---

## 7. BYOK Credential Vault, Pre-Auth/OAuth, Rollback, WASI Sandbox & Terminal HITL

- **BYOK API Key Vault & Granular Pre-Authorizations (`crates/browser-core/src/vault.rs`, `crates/browser-core/src/authorization/`, `crates/agent-mcp/`):**
  - Configuration metadata (`VaultConfig`, `ByokProviderRef`, `VaultKeyHandle`) stores only opaque handles and validated HTTPS endpoints—never raw keys.
  - `SecretApiKey` wraps secret bytes with zero-on-drop memory wiping in safe `#![forbid(unsafe_code)]` Pure Rust, redacted `Debug`, and intentionally omits `Serialize`, `Deserialize`, `Clone`, and `Display`.
  - `TaintGuardedVault` wraps `ApiKeyVault` (`ZeroizingMemoryVault`) and evaluates `ActionSensitivity::CredentialAccess` through `TaintFirewall`, failing closed (`Deny`) for `UntrustedWebContent` and requiring human approval for `ExternalToolOutput`.
  - Granular pre-authorization policies (`crates/browser-core/src/authorization/`, wired in `agent-mcp`) apply risk/trust scoring, scope-limited agent OAuth/cookie vault storage with fail-closed checks, and bidirectional 1,000-character sanitized authorization messages (`authorization/messages.rs`, `MAX_AUTH_MESSAGE_CHARS = 1_000`, `sanitize_auth_message`; PR #161) so agents and human operators exchange bounded, control-char-sanitized rationale without prompt-stuffing.
- **Action Checkpointing, Human-Directed Rollback & Multi-Agent Governance (`crates/agent-mcp/src/rollback.rs`, `multi_agent_bridge/`, `session_handoff.rs`):**
  - Every autonomous action can be checkpointed (`Arc<SemanticGraph>`) into a rollback journal with metadata-only MCP checkpoint summaries (PR #150) so a human operator can inspect and deterministically roll back agent actions after intervention without leaking or duplicating full semantic payloads.
  - Multi-agent and non-agentic LLM bridges expose live human inspection and session handoff workspaces without bypassing Zero-Token Sleep or taint gates, enforce text-only chat controls with a 10,000-character message cap (`MAX_BRIDGE_CHAT_MESSAGE_CHARS`), a 1 msg/sec rate limit (`MIN_AGENT_MESSAGE_INTERVAL_MS`), and automatic permanent spam bans (`multi_agent_bridge/chat_controls.rs`, `intervention.rs`; PR #162, #172), enforce caller trust clamping, `UserDirect`-only Human gates, anti-overwrite & `ActorIdentity` sender binding (PR #177), and apply Red-Team secret redaction & Unicode bidi/zero-width smuggling rejection across bridge broadcasts (PR #187), bringing 8/8 black-box Red-Team attack simulation tests (`tests/red_team_attack_simulation.rs`; PR #183, #187) to passing.
  - `SessionHandoffWorkspace::save_packet` (`crates/agent-mcp/src/session_handoff.rs`; PR #176) enforces fail-closed trust boundaries on both overwrites and capacity eviction: lower-trust callers cannot overwrite higher-trust packets (`SessionHandoffError::TrustDowngradeOverwriteDenied`), and lower-trust packet floods cannot evict higher-trust retained packets (`SessionHandoffError::EvictionTrustBoundaryDenied`).
- **Non-Rendering Character Visibility, Format Spoofing Detection & Authorized Translation Overrides (`crates/file-normalizer/src/{exact_copy.rs,metadata/}`, `crates/web-engine/src/translation/`; PR #163, #185):**
  - `exact_copy.rs` explicitly annotates invisible/bidi/control non-rendering characters (`annotate_non_rendering_chars`) to defeat hidden prompt-injection payloads and automatically exports untruncated artifacts above `10,000` characters (`MAX_INLINE_AGENT_COPY_CHARS`).
  - `FileMetadataInspector` (`crates/file-normalizer/src/metadata/`; PR #185) detects magic-byte format spoofing, computes SHA-256 digests, and extracts bounded/redacted embedded metadata with zero new dependencies.
  - `AgentTranslationOverride` (`DefaultEnglish`/`OriginalLanguage`/`UserRequestedLanguage`) carries explicit `TranslationOverrideProvenance` (`AuthorizedAgentTranslationOverride`) so untrusted page content cannot silently override agent language policy.
- **WASI Sandbox & Pure-Rust `wasmi 2.0` Wasm Runtime (`crates/browser-core/src/sandbox/`, `crates/web-engine/src/wasm/`, `crates/agent-mcp/src/wasi_runtime.rs`, `crates/browser-app/src/sandbox_terminal.rs`):**
  - `WasiSandbox` / `PolicyCheckingWasiSandbox` enforce deterministic fuel, memory, timeout, and virtual-directory bounds uniformly across Desktop, Tablet, and Phone targets.
  - `WasmRuntime` standardizes on Pure-Rust `wasmi 2.0` (`WasmiRuntime`) reporting deterministic `WasmExecutionReport::fuel_consumed` (PR #116) alongside `ValidatingWasmRuntime` (`#![forbid(unsafe_code)]`) with zero JIT (iOS W^X-safe) and zero `dep:cc`; `wasmtime` and `wasmtime-wasi` are explicitly banned.
  - `agent-mcp` bridges `WasmiRuntime` via `WasmiWasiSandbox` (with fail-closed `UnavailableWasiSandbox` when `wasmi` is disabled) and enforces strict pre-allocation size bounds and canonical RFC 4648 base64 validation (`decode_base64_bounded`) on MCP `run_wasi_tool` `module_bytes` payloads (PR #121), wired end-to-end into `browser-app` under the opt-in `wasmi` feature (PR #138).
- **Desktop-Gated Terminal HITL Boundary (`crates/browser-core/src/sandbox/`, `crates/browser-app/src/terminal_runner.rs`, `crates/browser-app/src/main.rs`):**
  - Terminal execution is disabled by default (`DisabledTerminalBackend`) and completely excluded on mobile/tablet form factors.
  - `PolicyCheckingTerminalBackend` and desktop-gated `DesktopOsTerminalRunner` fail closed unless a non-forged linear single-use SHA-256 `TerminalApprovalToken` is minted via `mint_terminal_approval_from_human(...)` after explicit human approval (PR #217).
  - CLI `--terminal-workdir` parsing, diagnostic error token echoing, and `DesktopTerminalRunnerConfig::validate()` reject parent-directory traversal (`..`) and Unicode control/bidirectional override characters (`main.rs`, `terminal_runner.rs`; PR #255).
- **Encrypted Portable Migration (`crates/browser-migrator/src/portable/`):**
  - `EncryptedPortableBundle` encrypts portable migration exports using Argon2id key derivation and XChaCha20Poly1305 authenticated encryption in `#![forbid(unsafe_code)]` Pure Rust, while validating imported URLs and redacting raw URLs/titles from error messages.
- **Black-Box Adversarial Security, Red-Team & Regression Test Suites (All 9 Workspace Crates):**
  - Dedicated adversarial integration suites validate site-description taint/sanitization (`media-describer`, PR #107, #235), pre-auth/action-log/browsing/filename hardening (`browser-core`, PR #108, #110, #238) and dual-context isolation & 1,000-char auth-messages invariants (`crates/browser-core/tests/adversarial_dual_context_auth_messages.rs`, PR #164), media format converter & Symphonia codec edge cases (`file-normalizer`, PR #114, #240) and exact-copy `>10k` auto-export, SHA-256 sidecar & non-rendering char markers (`crates/file-normalizer/tests/adversarial_exact_copy.rs`, PR #165), capture/translation/Wasm fuel metering & CSS/AccName (`web-engine`, PR #116, #247) and agent translation overrides & exact-selection Unicode fuzzing (`crates/web-engine/tests/adversarial_agent_translation_and_exact_selection.rs`, PR #165), rollback/multi-agent-bridge/handoff/HTTP MCP & CDP invariants (`agent-mcp`, PR #117, #176, #234), sync/async parity for dual-context, 1,000-char auth messages & chat controls (`crates/agent-mcp/tests/adversarial_dual_context_and_auth_messages.rs`, PR #170), bridge caller trust clamping & sender binding (`crates/agent-mcp/tests/adversarial_bridge_trust_security.rs`, PR #177), and black-box Red-Team adversarial attack simulation (`crates/agent-mcp/tests/red_team_attack_simulation.rs`, 8/8 tests passing; PR #183, #187), UX controls/WCAG 2.2/responsive ergonomics & `wgpu_host` chrome/fallback/accessibility (`browser-ui`, PR #118, #142, #245) plus adversarial dual tab context & 1,000-char auth message UX/WCAG 2.2/Unicode fuzzing across Desktop/Tablet/Phone Portrait & Landscape (`crates/browser-ui/tests/adversarial_tab_context_and_auth_messages.rs`, PR #173), C-ABI safety, fuzzing, `SetValue` bounds & dual-context/auth/translation FFI (`browser-app-ffi`, PR #144, #244, `tests/context_auth_translation_ffi.rs` in PR #178), SQLite/WAL/desktop/portable migration hardening (`browser-migrator`, PR #145, #242, #246), and black-box end-to-end orchestration, 5-feature user-spec integration, adversarial dual-context/chat/translation/exact-copy E2E, and Phase (c) `#![forbid(unsafe_code)]` live Red-Team malicious binary stress tests across `--mcp-stdio`, `--mcp-http`, `--remote-debugging-port`, and CLI args (`browser-app`, PR #146, #172, #179, `tests/red_team_live_binary.rs` in PR #255).

---

## 8. External LLM Data-Sharing Boundaries

The current runtime operates locally with zero built-in telemetry and no active outbound network transport. When an operator connects `agent-mcp` (`McpServerInterface`, `CdpBridge`, or `GroundingEndpoint`) to an external LLM client or hosted AI provider in Phase 3+:

- **Outbound Payloads:** DOM/ARIA semantic graphs, incremental `SemanticDiff` updates, 4-channel normalized bundles, Set-of-Mark overlays, CPU-rasterized PNG screenshots, and tool responses may leave the local device and be processed by the configured external LLM provider.
- **Mandatory Local Safeguards:** `DefaultTaintFirewall` fails closed on `CredentialAccess` and `PaymentOrDestructive` actions originating from untrusted web content, `TaintGuardedVault` prevents untrusted exfiltration of BYOK API keys, `RightsPolicyEvaluator` enforces site opt-outs, and `HandoffController` **Zero-Token Sleep** (`WaitingForHuman`) unconditionally blocks all agent emissions while the human interacts with sensitive prompts (CAPTCHAs, 2FA, logins, payments).
- **Privacy Disclosures:** See [`PRIVACY.md`](../PRIVACY.md) for full GDPR/CCPA controller responsibilities and `PrivacyConfig` default behavior (`adblock_enabled = false`, `send_do_not_track = false`, `strict_taint_firewall = true`).

---

## 9. Pure-Rust TLS Policy & Supply-Chain Governance (`deny.toml`, ADR 0005)

Supply-chain, cryptographic, and memory-safety rules are enforced automatically in CI via [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) (`cargo-deny`, `cargo-audit`, and license freshness checks), configured in [`deny.toml`](../deny.toml), and governed by [ADR 0003](./adr/0003-pure-rust-policy-and-exception-registry.md) and [ADR 0005](./adr/0005-tls-crypto-provider-policy.md):

- **Pure-Rust TLS Provider Policy (`crates/browser-app/src/tls_policy.rs`, `crates/web-engine/src/net/tls.rs`, [ADR 0005](./adr/0005-tls-crypto-provider-policy.md)):** `BrowserApp` defaults to `TlsProviderProfile::PureRustOfflineDefault` (`is_pure_rust() == true`, `is_production_release_allowed() == true`). Experimental unaudited Pure-Rust TLS (`PureRustRustCryptoExperimental`) and external C/assembly providers (`AuditedPostQuantumExternal`) are forbidden in production releases by default. The opt-in `web-engine` `net` feature (PR #184) uses `rustls 0.23` with `default-features = false` (`rustls-rustcrypto` + `webpki-roots`), preserving the decoupled `rustls-no-provider` seam with zero `ring`/`aws-lc-sys` dependencies.
- **Zero C/C++ `-sys` FFI, No `wasmtime`, & OS FFI Scope:** `openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, `tesseract-sys`, `cc` (with unreachable `android-activity` cross-target phantom wrapper scoped in `deny.toml` per PR #132), `cmake`, `bindgen`, `aws-lc-sys`, `ring`, `libsqlite3-sys`, `yeslogic-fontconfig-sys`, `wasmtime`, and `wasmtime-wasi` are explicitly banned in `[bans]` and enforced by `tools/repo-tool` (`audit-repo-state`). Thin standard platform ABI and WebAssembly binding crates (`libc`, `winapi`, `js-sys`) remain present transitively in `Cargo.lock` solely for OS syscall and `wasm32` target bindings without compiling or linking external C/C++ libraries.
- **Permissive Licenses Only:** Only `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, and `Unlicense` are globally allowed (with `egui`'s `default_fonts` feature removed in PR #132 to eliminate non-allowlisted font licenses). Copyleft (`GPL`, `AGPL`, `LGPL`) is rejected. Complete third-party crate attribution (`580` crates) is maintained automatically in [`THIRD_PARTY_LICENSES.md`](../THIRD_PARTY_LICENSES.md).
- **Isolated `MPL-2.0` Exceptions:** Strictly scoped in `[licenses.exceptions]` to `adblock` (optional `web-engine/adblock` feature) and `symphonia*` audio decoding crates.
- **Strict Source Pinning:** `[sources]` denies unknown registries and arbitrary git dependencies; only `crates.io-index` is permitted. Wildcard version requirements are denied.
- **Advisory Scanning:** `cargo-audit` scans `Cargo.lock` against the RustSec advisory database on every PR and push to `main`.
