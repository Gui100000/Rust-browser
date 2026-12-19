# Security & Safety Model

**Rust-browser** is designed for hostile web environments where autonomous AI agents share live authenticated sessions with human operators. Security invariants are enforced at the type level in `browser-core`, at the orchestration layer in `agent-mcp`, and at the supply-chain layer in `deny.toml`.

> **Implementation Status:** Core security primitives across all **9** workspace crates are **Implemented & Verified on `main`** (see [`CHANGELOG.md`](../CHANGELOG.md) for PR history):
>
> - **Core Policy & Isolation:** `DefaultTaintFirewall`, `MerkleCircuitBreaker`, `HandoffController` Zero-Token Sleep, `TabContextRegistry` (`DualIsolated` default ON), IPv6 SSRF classifiers, `AuditSink`/`FileAuditSink`, `RightsPolicyEvaluator`, `ApiKeyVault`/`TaintGuardedVault`, and `authorization/` pre-auth & OAuth vault.
> - **Orchestration & Transports:** Sans-I/O `GovernanceCore`, sync/async per-tab orchestrators, hardened `--mcp-stdio`, loopback `--mcp-http` & `--remote-debugging-port` CDP WS, `WasmiWasiSandbox`, `HandoffWaitGate`, `rollback`, `multi_agent_bridge/` chat controls, and fail-closed `session_handoff`.
> - **Runtime, Supply-Chain & Verification:** `#![forbid(unsafe_code)]`, zero production panics, `<1,000`-line modularization, `wasmi 2.0`, opt-in Pure-Rust `web-engine/net` TLS (ADR 0005 fail-closed runtime guard), Argon2id/XChaCha20Poly1305 exports, `browser-app-ffi`, `cargo-deny`/`cargo-audit`, and adversarial/Red-Team suites across all 9 crates.
> - **Planned (Remaining Phases 3–6):** Production-audited default outbound TLS and expanded OS keyring decryption remain tracked in [`docs/roadmap.md`](./roadmap.md).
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

### Implemented on `main`

- **Per-Tab Dual/Secondary Context Isolation (`tab_context.rs` across `browser-core`, `browser-ui`, `agent-mcp`, `browser-app`, `browser-app-ffi`):**
  - `TabContextRegistry` defaults every tab to `TabContextMode::DualIsolated` (default ON), isolating agent cookies, OAuth handles, and storage partitions in a `SecondaryTabContext` separate from the human's primary session.
  - Selective Human->Agent copies require audited `SelectiveCopyRecord` entries, unified shared mode requires an explicit `UnifiedSharedRiskAck`, and terminal sandbox/HITL boundaries remain un-bypassable.
- **Fail-Closed `StdioMcpServer` Wire Trust Ceiling (`crates/agent-mcp/src/stdio_transport.rs`):**
  - Wire `tools/call` requests are bounded by `StdioTransportConfig::max_trust_level` (defaulting fail-closed to `TrustLevel::UntrustedWebContent`, with `TrustLevel::TrustedSystem` clamped to `TrustLevel::UserDirect`), and spoofed `ActorIdentity::Human` payloads from external stdio callers are stripped before dispatch.
- **Hardened IPv6 SSRF Classifiers & Opt-In Pure-Rust HTTP/HTTPS (`url_policy.rs`, `web-engine/src/backend/policy.rs`, `web-engine/src/net/`):**
  - Classifiers block NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), SIIT, 6to4 (`2002::/16`), Teredo (`2001::/32`), discard-only (`100::/64`), documentation (`2001:db8::/32`), benchmarking (`2001:2::/48`), and deprecated site-local (`fec0::/10`) ranges alongside loopback, private, and link-local addresses.
  - Opt-in `web-engine/net` (`rustls 0.23` + `rustls-rustcrypto` + `webpki-roots`) enforces SSRF/DNS-rebinding checks on resolved peer addresses and bounded decompression.
- **Sans-I/O `GovernanceCore` & Per-Tab Async Isolation (`crates/agent-mcp/src/{governance_core/,async_orchestrator/}`):**
  - `GovernanceCore` unifies security and governance enforcement across `SharedStateOrchestrator` and `AsyncSharedStateOrchestrator` at 100% parity with fine-grained lock splitting and off-lock normalization.
  - Pairs a `WebEngineFactory` with isolated per-tab `AsyncTabSession` entries (`AsyncWebEngineBackend`, `StoragePartitionId`, `HandoffController`, `HandoffWaitGate`, `MerkleCircuitBreaker`, semantic baseline, and bounded subscriptions).
  - `browser-app` consolidates engine and subsystem state into `SharedStateOrchestrator<PureRustWebEngine>` with `HostBridgeState`, opt-in `gui-wgpu` `WgpuEguiUiHost`, and live Pure-Rust MCP stdio/HTTP/CDP CLI transports (`stderr`-only diagnostics on `--mcp-stdio`).
- **Zero Production Panic Sites & Safe Startup (All 9 Workspace Crates):**
  - Production `.unwrap()`, `.expect()`, and `panic!()` sites are eliminated across all 9 workspace crates alongside `<1,000`-line module modularization, and `BrowserApp` startup is non-panicking under invalid initial configuration.
- **Zero-Polling Handoff Suspension (`crates/agent-mcp/src/handoff_gate.rs`):** `HandoffWaitGate` suspends per-tab Zero-Token Sleep waiters using only `std::sync::Mutex` and `std::task::Waker` (cancellation-safe, zero polling, `#![forbid(unsafe_code)]`).
- **Dedicated Worker-Thread JS & Realm Reset (`crates/web-engine/src/js.rs`):** Persistent `BoaJsRuntime` executes on a dedicated worker thread with per-page realm reset and `JsExecutionLimits`, isolating script state across navigations and tabs.
- **Scoped Session Erasure (`crates/browser-core/src/tab.rs`, `crates/browser-app/src/lib.rs`):** `BrowserApp::clear_browsing_data(ClearBrowsingDataScope)` and `rotate_session()` deterministically clear scoped session/tab/history state and rotate `SessionId` values while recording an audit entry.
- **Modularized Panic-Safe C-ABI FFI Boundary (`crates/browser-app-ffi/src/`):**
  - Modularized into focused private submodules (`accessibility`, `handoff`, `lifecycle`, `navigation`, `string_ffi`, `tab_context`, `translation`, `types`, `viewport`).
  - Minimal `unsafe` code is confined strictly to validated `extern "C"` entrypoints (tabs, viewport/safe-area, overlay dismissal, handoff, pre-auth, dual context, translation overrides, WCAG 2.2 `AccessibilitySnapshot`, `@media` preferences) wrapped in `std::panic::catch_unwind` returning explicit `FfiStatus` codes.

### Planned (Phases 3–5)

- Partitioned persistent cookie jars and production-audited default TLS provider profiles per [ADR 0005](./adr/0005-tls-crypto-provider-policy.md).
- Optional OS keyring decryption in `browser-migrator` with explicit user consent and immediate RAM scrubbing via `zeroize`.

---

## 6. Non-Pausable Audit Sink, Actor Disclosure & Rights Opt-Out

- **Non-Pausable Audit Trail (`crates/browser-core/src/audit.rs`, `crates/browser-app/src/audit_file.rs`):** `AuditSink` (`InMemoryAuditSink` FIFO ring buffer and desktop-gated append-only JSONL `FileAuditSink`) records autonomous actions, taint decisions, emergency stops, session erasures, and handoff resolutions even while Zero-Token Sleep pauses agent emissions.
  - Every `AuditRecord` passes through `redact_sensitive_text` before storage, `Debug` formatting, or JSONL export so tokens, passwords, cookies, and URL credentials are never leaked.
- **Segmented Browser Action Logs (`crates/browser-core/src/action_log/`):** Provide structured analysis and JSON/NDJSON export/import wired into `agent-mcp` (`session_handoff.rs`).
- **Actor Attribution & Disclosure (`crates/browser-core/src/audit.rs`, `crates/agent-mcp/`):** `ActorIdentity` and `AgentDisclosure` explicitly attribute human vs. agent actions across MCP, CDP, and grounding paths.
- **Browsing History & Download Filename Hardening (`crates/browser-core/src/browsing/`):** `BrowsingHistoryStore` redacts sensitive query parameters before recording navigation entries, and `DownloadRegistry` / `sanitize_download_filename` strips Unicode bidirectional (bidi) overrides, zero-width spoofing code points, control characters, path separators, and leading dotfile/traversal attacks.
- **Web Rights, `robots.txt` & TDM Opt-Out (`crates/browser-core/src/rights/`, `crates/agent-mcp/`):** `RightsPolicyEvaluator` parses RFC 9309 `robots.txt`, W3C `/.well-known/tdmrep.json`, `X-Robots-Tag`, `TDM-Reservation`, and HTML `<meta>` directives in `#![forbid(unsafe_code)]` Pure Rust and fails closed on opted-out origins across MCP, CDP, and grounding.

---

## 7. BYOK Credential Vault, Pre-Auth/OAuth, Rollback, WASI Sandbox & Terminal HITL

- **BYOK API Key Vault & Granular Pre-Authorizations (`crates/browser-core/src/vault.rs`, `crates/browser-core/src/authorization/`, `crates/agent-mcp/`):**
  - Configuration metadata (`VaultConfig`, `ByokProviderRef`, `VaultKeyHandle`) stores only opaque handles and validated HTTPS endpoints—never raw keys.
  - `SecretApiKey` wraps secret bytes with zero-on-drop memory wiping in safe `#![forbid(unsafe_code)]` Pure Rust, redacted `Debug`, and intentionally omits `Serialize`, `Deserialize`, `Clone`, and `Display`.
  - `TaintGuardedVault` wraps `ApiKeyVault` (`ZeroizingMemoryVault`) and evaluates `ActionSensitivity::CredentialAccess` through `TaintFirewall`, failing closed (`Deny`) for `UntrustedWebContent` and requiring human approval for `ExternalToolOutput`.
  - Granular pre-authorization policies apply risk/trust scoring, scope-limited agent OAuth/cookie vault storage with fail-closed checks, and bidirectional 1,000-character sanitized authorization messages (`MAX_AUTH_MESSAGE_CHARS = 1_000`, `sanitize_auth_message`) so agents and human operators exchange bounded rationale without prompt-stuffing.
- **Action Checkpointing, Human-Directed Rollback & Multi-Agent Governance (`crates/agent-mcp/src/{rollback.rs,multi_agent_bridge/,session_handoff.rs}`):**
  - Autonomous actions can be checkpointed (`Arc<SemanticGraph>`) into a rollback journal with metadata-only MCP checkpoint summaries so human operators can inspect and deterministically roll back actions without duplicating full semantic payloads.
  - `MultiAgentBridge` exposes live human inspection without bypassing Zero-Token Sleep or taint gates, enforcing text-only chat, a 10,000-char cap (`MAX_BRIDGE_CHAT_MESSAGE_CHARS`), a 1 msg/sec rate limit (`MIN_AGENT_MESSAGE_INTERVAL_MS`), automatic permanent spam bans, caller trust clamping, `UserDirect`-only Human gates, `ActorIdentity` sender binding, and secret/bidi sanitization.
  - `SessionHandoffWorkspace::save_packet` enforces fail-closed trust boundaries on overwrites and capacity eviction: lower-trust callers cannot overwrite higher-trust packets (`TrustDowngradeOverwriteDenied`) or evict higher-trust retained packets (`EvictionTrustBoundaryDenied`).
- **Non-Rendering Character Visibility, Format Spoofing Detection & Authorized Translation Overrides (`crates/file-normalizer/src/{exact_copy.rs,metadata/}`, `crates/web-engine/src/translation/`):**
  - `exact_copy.rs` explicitly annotates invisible/bidi/control non-rendering characters (`annotate_non_rendering_chars`) to defeat hidden prompt-injection payloads and automatically exports untruncated artifacts above `10,000` characters (`MAX_INLINE_AGENT_COPY_CHARS`).
  - `FileMetadataInspector` (`crates/file-normalizer/src/metadata/`) detects magic-byte format spoofing, computes SHA-256 digests, and extracts bounded/redacted embedded metadata with zero new dependencies.
  - `AgentTranslationOverride` (`DefaultEnglish`/`OriginalLanguage`/`UserRequestedLanguage`) carries explicit `TranslationOverrideProvenance` (`AuthorizedAgentTranslationOverride`) so untrusted page content cannot silently override agent language policy.
- **WASI Sandbox & Pure-Rust `wasmi 2.0` Wasm Runtime (`crates/browser-core/src/sandbox/`, `crates/web-engine/src/wasm/`, `crates/agent-mcp/src/wasi_runtime.rs`, `crates/browser-app/src/sandbox_terminal.rs`):**
  - `WasiSandbox` / `PolicyCheckingWasiSandbox` enforce deterministic fuel, memory, timeout, and virtual-directory bounds uniformly across Desktop, Tablet, and Phone targets.
  - `WasmRuntime` standardizes on Pure-Rust `wasmi 2.0` (`WasmiRuntime`) reporting deterministic `WasmExecutionReport::fuel_consumed` alongside `ValidatingWasmRuntime` (`#![forbid(unsafe_code)]`) with zero JIT (iOS W^X-safe) and zero `dep:cc`; `wasmtime` and `wasmtime-wasi` are explicitly banned.
  - `agent-mcp` bridges `WasmiRuntime` via `WasmiWasiSandbox` (with fail-closed `UnavailableWasiSandbox` when `wasmi` is disabled) and enforces strict pre-allocation size bounds and canonical RFC 4648 base64 validation (`decode_base64_bounded`) on MCP `run_wasi_tool` `module_bytes` payloads, wired end-to-end into `browser-app` under the opt-in `wasmi` feature.
- **Desktop-Gated Terminal HITL Boundary (`crates/browser-core/src/sandbox/`, `crates/browser-app/src/terminal_runner.rs`, `crates/browser-app/src/main.rs`):**
  - Terminal execution is disabled by default (`DisabledTerminalBackend`) and completely excluded on mobile/tablet form factors.
  - `PolicyCheckingTerminalBackend` and desktop-gated `DesktopOsTerminalRunner` fail closed unless a non-forged linear single-use SHA-256 `TerminalApprovalToken` is minted via `mint_terminal_approval_from_human(...)` after explicit human approval.
  - CLI `--terminal-workdir` parsing, diagnostic error token echoing, and `DesktopTerminalRunnerConfig::validate()` reject parent-directory traversal (`..`) and Unicode control/bidirectional override characters.
- **Encrypted Portable Migration (`crates/browser-migrator/src/portable/`):**
  - `EncryptedPortableBundle` encrypts portable migration exports using Argon2id key derivation and XChaCha20Poly1305 authenticated encryption in `#![forbid(unsafe_code)]` Pure Rust, while validating imported URLs and redacting raw URLs/titles from error messages.
- **Black-Box Adversarial Security, Red-Team & Regression Test Suites (All 9 Workspace Crates):**
  - `browser-core` & `media-describer`: pre-auth/action-log/browsing/filename hardening, `redb`/keyring/vault boundaries, dual-context & 1,000-char auth messages (`adversarial_dual_context_auth_messages.rs`), and site-description taint/OCR/candle malformed-input tests.
  - `web-engine` & `file-normalizer`: HTTP/SSRF/redirect/cookie hardening, capture/translation/Wasm fuel metering, CSS/AccName, exact-copy `>10k` auto-export & non-rendering char markers, and bidirectional converter/Symphonia codec edge cases.
  - `agent-mcp`: rollback, handoff, sync/async dual-context & auth-message parity, bridge caller trust clamping (`adversarial_bridge_trust_security.rs`), HTTP MCP & CDP transport security, and black-box Red-Team attack simulation (`red_team_attack_simulation.rs`).
  - `browser-ui`, `browser-migrator`, `browser-app-ffi`, & `browser-app`: WCAG 2.2/Unicode fuzzing & desktop host tests, SQLite/WAL/TOCTOU migration hardening, C-ABI `SetValue`/dual-context/UTF-8 FFI fuzzing, and live Red-Team binary stress tests (`tests/red_team_live_binary.rs`).

---

## 8. External LLM Data-Sharing Boundaries

The default runtime operates locally with zero built-in telemetry; live outbound HTTP/HTTPS requires explicit opt-in (`net` + ADR 0005 runtime TLS gating). When an operator connects `agent-mcp` (`McpServerInterface`, `CdpBridge`, or `GroundingEndpoint`) to an external LLM client or hosted AI provider:

- **Outbound Payloads:** DOM/ARIA semantic graphs, incremental `SemanticDiff` updates, 4-channel normalized bundles, Set-of-Mark overlays, CPU-rasterized PNG screenshots, and tool responses may leave the local device and be processed by the configured external LLM provider.
- **Mandatory Local Safeguards:** `DefaultTaintFirewall` fails closed on `CredentialAccess` and `PaymentOrDestructive` actions originating from untrusted web content, `TaintGuardedVault` prevents untrusted exfiltration of BYOK API keys, `RightsPolicyEvaluator` enforces site opt-outs, and `HandoffController` **Zero-Token Sleep** (`WaitingForHuman`) unconditionally blocks all agent emissions while the human interacts with sensitive prompts (CAPTCHAs, 2FA, logins, payments).
- **Privacy Disclosures:** See [`PRIVACY.md`](../PRIVACY.md) for full GDPR/CCPA controller responsibilities and `PrivacyConfig` default behavior (`adblock_enabled = false`, `send_do_not_track = false`, `strict_taint_firewall = true`).

---

## 9. Pure-Rust TLS Policy & Supply-Chain Governance (`deny.toml`, ADR 0005)

Supply-chain, cryptographic, and memory-safety rules are enforced automatically in CI via [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) (`cargo-deny`, `cargo-audit`, and license freshness checks), configured in [`deny.toml`](../deny.toml), and governed by [ADR 0003](./adr/0003-pure-rust-policy-and-exception-registry.md) and [ADR 0005](./adr/0005-tls-crypto-provider-policy.md):

- **Pure-Rust TLS Provider Policy (`crates/browser-app/src/tls_policy.rs`, `crates/web-engine/src/net/tls.rs`, [ADR 0005](./adr/0005-tls-crypto-provider-policy.md)):**
  - `BrowserApp` defaults to `TlsProviderProfile::PureRustOfflineDefault` (`is_pure_rust() == true`, `is_production_release_allowed() == true`), with fail-closed runtime TLS gating (`--experimental-pure-rust-tls` / `browser_app_enable_experimental_tls`) for experimental `PureRustRustCryptoExperimental`.
  - Opt-in `web-engine/net` uses `rustls 0.23` with `default-features = false` (`rustls-rustcrypto` + `webpki-roots`), preserving zero `ring`/`aws-lc-sys` dependencies.
- **Zero C/C++ `-sys` FFI & No `wasmtime`:** `openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, `tesseract-sys`, `cc` (with unreachable `android-activity` cross-target wrapper scoped in `deny.toml`), `cmake`, `bindgen`, `aws-lc-sys`, `ring`, `libsqlite3-sys`, `yeslogic-fontconfig-sys`, `wasmtime`, and `wasmtime-wasi` are banned in `[bans]` and enforced by `tools/repo-tool` (`audit-repo-state`).
  - Thin standard platform ABI crates (`libc`, `winapi`, `js-sys`) remain present transitively solely for OS syscall and `wasm32` bindings without linking external C/C++ libraries.
- **Permissive Licenses Only:** Global allowed licenses are `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, and `Unlicense`; copyleft (`GPL`, `AGPL`, `LGPL`) is rejected. Complete third-party crate attribution is maintained automatically in [`THIRD_PARTY_LICENSES.md`](../THIRD_PARTY_LICENSES.md).
- **Isolated License Exceptions:** `MPL-2.0` is strictly scoped in `[licenses.exceptions]` to `adblock`, `cssparser`, `dtoa-short`, and `symphonia*`; `CDLA-Permissive-2.0` to `webpki-roots`; and `OFL-1.1`/`Ubuntu-font-1.0` to `epaint_default_fonts`.
- **Strict Source Pinning:** `[sources]` denies unknown registries and arbitrary git dependencies; only `crates.io-index` is permitted. Wildcard version requirements are denied.
- **Advisory Scanning:** `cargo-audit` scans `Cargo.lock` against the RustSec advisory database on every PR and push to `main`.
