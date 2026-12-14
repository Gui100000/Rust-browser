# AGENTS.md — Repository Rules for AI Coding Agents

This file defines mandatory navigation rules, workspace DAG boundaries, Pure-Rust governance constraints, and phase-gated development rules for AI coding agents working on `Gui100000/Rust-browser`.

---

## 1. Mandatory Reading Order Before Editing

Before planning or modifying code, inspect the relevant authoritative documents:

1. [`README.md`](./README.md) — Current workspace status, 9-crate table, Quickstart, and CLI smoke commands.
2. [`docs/architecture.md`](./docs/architecture.md) — Verified 9-crate DAG, trait boundaries, and triple-mode orchestration.
3. [`docs/roadmap.md`](./docs/roadmap.md) — 6-phase roadmap with entry/exit gates (Phases 1–2 implemented and Phases 3–5 core foundations merged through PR #187 / `3357de3c`, including PR #138–#187; remaining Phases 3–6 work planned).
4. [`docs/security.md`](./docs/security.md) — Fail-closed `TaintFirewall`, `MerkleCircuitBreaker`, `WaitingForHuman` Zero-Token Sleep, BYOK vault, granular pre-auth/OAuth, rollback journal, WASI/terminal HITL boundaries, and `deny.toml` supply-chain rules.
5. [`docs/cross-device.md`](./docs/cross-device.md) — `DeviceFormFactor` breakpoints, embeddable `BrowserApp` / `browser-app-ffi` C-ABI boundary, and `--no-default-features` mobile portability.
6. The target crate's `crates/<crate>/README.md` and `Cargo.toml`.

---

## 2. Verified 9-Crate Workspace DAG Boundaries

The Cargo workspace in [`Cargo.toml`](./Cargo.toml) (Rust 2024 edition, pinned toolchain `1.100.1`) enforces a strict **Directed Acyclic Graph (DAG)** with **zero circular dependencies**:

| Crate | Allowed Internal Workspace Deps | Strict Boundary Rules |
| --- | --- | --- |
| [`crates/browser-core`](./crates/browser-core/README.md) | `none` | Domain types, TOML `BrowserConfig`, `TabManager` (with per-tab navigation history), `tab_context.rs` (per-tab dual/secondary context isolation with `TabContextMode::DualIsolated` default ON & un-bypassable terminal sandbox/HITL; PR #161), `url_policy.rs` (hardened IPv6 SSRF classifier blocking NAT64/SIIT/6to4/Teredo/discard-only/documentation/benchmarking/deprecated site-local ranges; PR #175), `browsing/` (`BookmarkStore`, `BrowsingHistoryStore` with query secret redaction, `DownloadRegistry` with bidi/zero-width/dotfile filename hardening), `HandoffController`, `MerkleCircuitBreaker`, `DefaultTaintFirewall`, `audit`, `vault`, `sandbox/`, `rights/`, `authorization/` (including bidirectional 1,000-char sanitized auth messages in `messages.rs`; PR #161), `action_log/` (single-pass queries; PR #157), refreshed 3 built-in Modern Web Guidance `builtin_skills` (`modern-web-guidance-{human,agent,llm}`; PR #137), `DeviceFormFactor`. `#![forbid(unsafe_code)]`; `<1,000` prod lines/module & zero prod panics; **must never** depend on GUI toolkits, concrete web engines, or desktop-only filesystem/process APIs. |
| [`crates/web-engine`](./crates/web-engine/README.md) | `none` | `WebEngineBackend`, `AsyncWebEngineBackend`, `PureRustWebEngine`, `MockWebEngine` (`backend/`, including hardened IPv6 SSRF classifier in `backend/policy.rs`; PR #175), opt-in 100% Pure-Rust HTTP/1.1 & HTTPS transport layer (`net/` behind `feature = "net"` with `rustls 0.23` + `rustls-rustcrypto` + `webpki-roots`, SSRF/DNS-rebinding protection & bounded `miniz_oxide` decompression; PR #184), `html5ever` `dom/` (with Pure-Rust CSS `@media` query parsing & live responsive/WCAG 2.2 cascade; PR #140, #147), `taffy` `layout`, worker-thread `boa_engine` `js`, Pure-Rust `wasmi 2.0` `wasm/` with deterministic `WasmExecutionReport::fuel_consumed`, optional `adblock`, compressed Pure-Rust `miniz_oxide` PNG codec & pre-render static-frame deduplication (PR #156), CPU PNG/SoM `render`, viewport `recorder/`, granular `capture/`, `translation/` (with `AgentTranslationOverride::{DefaultEnglish, OriginalLanguage, UserRequestedLanguage}`; PR #163, #165), `SemanticGraph`/zero-`HashSet` `SemanticDiff` (`semantic/`; PR #149), `SetOfMarkOverlay`, `CompatibilityAnalyzer`. `#![forbid(unsafe_code)]`; `<1,000` prod lines/module & zero prod panics (PR #131); must compile with `--no-default-features`. |
| [`crates/media-describer`](./crates/media-describer/README.md) | `browser-core` | Object-safe async `MediaDescriber` trait, `MetadataFallbackDescriber`, and modularized functional/visual `site_description/` with taint provenance (`<1,000` prod lines/module & zero prod panics; PR #134). Keep free of heavy ML dependencies until Phase 6. |
| [`crates/file-normalizer`](./crates/file-normalizer/README.md) | `browser-core`, `web-engine` | `DocumentNormalizer`, `PlainTextNormalizer`, `HtmlNormalizer` (with projected fast paths in `html/extract.rs` & deduplicated `llm_compact`; PR #148), `exact_copy.rs` (100% indentation preservation, explicit non-rendering char markers & >10k-char untruncated auto-export; PR #163), 4-channel `NormalizedBundle` / `FourChannelBundle`, `video/` submodules, Pure-Rust bidirectional `converter/` submodules (with compressed `miniz_oxide` PNG codec in PR #156; `<1,000` prod lines/module & zero prod panics), zero-new-dep `media_editor/` (`PostCaptureMediaEditor`) & `metadata/` (`FileMetadataInspector` with format spoofing detection & SHA-256 digests; PR #185), optional `yolowdoc`/`yolowpdf`/`ocrs`, query-only `Bm25Slicer` & `Bm25ChunkIndex` (`tantivy`). Must preserve 100% code indentation and compile with `--no-default-features`. |
| [`crates/browser-migrator`](./crates/browser-migrator/README.md) | `browser-core` | Portable JSON bundles (`JsonPortableMigrator`, always enabled), Argon2id+XChaCha20Poly1305 encrypted exports (`portable/` submodules), Netscape HTML/CSV, zero-dep SQLite 3 B-tree reader (`sqlite_reader/` submodules), and desktop scraping (`desktop/` submodules, `feature = "desktop-profiles"`). `#![forbid(unsafe_code)]`; `<1,000` prod lines/module & zero prod panics; must compile and pass tests with `--no-default-features`. |
| [`crates/browser-ui`](./crates/browser-ui/README.md) | `browser-core` | Modularized `layout/` (Landscape/Portrait ergonomics), `shell/` (`UiShell`, `HeadlessUiShell`), `host/` (main-thread `UiHost` boundary, ADR 0004), `InputEvent`, `browsing` controls, `safety_prompt/` pre-auth UI (with bidirectional 1,000-char auth messages; PR #166), `tab_context_ui.rs` & `wgpu_host/tab_context.rs` dual/secondary context UI controls (AccessKit `NodeId(19..=23)`; PR #166, #169, #173), `translation_ui.rs` Agent Translation Override & `ai_inspector` Multi-Agent Text Chat Moderation UI controls (`shell/drawers.rs`, `wgpu_host/drawers.rs`, AccessKit `NodeId(24..=28)`; PR #182), `ai_inspector` live inspector/rollback, `action_log_ui` viewer, `HandoffSwitchState`, `GranularSettingsModel`, `AccessKitBridge` (`0.25.2`, `accessibility/`), opt-in `gui-wgpu` `WgpuEguiUiHost` (`wgpu_host/` with `egui 0.38`/`wgpu 30`/`winit 0.30`/AccessKit). `#![forbid(unsafe_code)]`; `<1,000` prod lines/module & zero prod panics (PR #130); default build (`default = []`) stays decoupled from concrete GUI toolkits. |
| [`crates/agent-mcp`](./crates/agent-mcp/README.md) | `browser-core`, `file-normalizer`, `web-engine` | Modularized sans-I/O `governance_core/` (fine-grained lock splitting & off-lock preparation in PR #157; `tab_context.rs` & `translation_and_copy.rs` in PR #168, #171), `orchestrator/` (`SharedStateOrchestrator`), 100%-parity per-tab `async_orchestrator/` (`AsyncSharedStateOrchestrator`; adversarial parity suite in PR #170), `multi_agent_bridge/` (text-only chat controls, 10k-char cap, 1 msg/sec rate limit & permanent spam ban in PR #162; caller trust clamping, `UserDirect`-only Human gates, anti-overwrite & `ActorIdentity` sender binding in PR #177; Red-Team secret redaction & Unicode bidi/zero-width smuggling rejection in PR #187, with 8/8 `red_team_attack_simulation.rs` tests passing in PR #183 & #187), `protocol/` (`CdpBridge`, `GroundingEndpoint`, zero-dep JSON-RPC 2.0 / MCP `2026-07-28` wire codec & dispatcher in `jsonrpc.rs`/`tool_catalog.rs`/`mcp_builders.rs`; PR #143, #168, #171), Pure-Rust stdio transport server (`stdio_transport.rs` hardened with fail-closed `max_trust_level` ceiling default `UntrustedWebContent` & spoofed `ActorIdentity::Human` stripping; PR #141, #174), `WasmiWasiSandbox` & bounded base64 `module_bytes` (`wasi_runtime.rs`), MCP `2026-07-28` handoff tickets, `HandoffWaitGate`, `Arc<SemanticGraph>` `rollback` journal with metadata-only MCP summaries (PR #150), `session_handoff` workspace with fail-closed `save_packet` overwrite & eviction trust boundaries (PR #176), default built-in guidance skills. `#![forbid(unsafe_code)]`; `<1,000` prod lines/module & zero prod panics (PR #128); must enforce Zero-Token Sleep, 3-action circuit breaker, and bounded/validated `browser://` subscriptions. |
| [`crates/browser-app`](./crates/browser-app/README.md) | All 7 core/domain crates (`agent-mcp`, `browser-core`, `browser-migrator`, `browser-ui`, `file-normalizer`, `media-describer`, `web-engine`) | Modularized embeddable library (`BrowserApp`, `AppHostTarget`, `mcp_stdio`; PR #127, #155) consolidating engine/subsystems into `SharedStateOrchestrator<PureRustWebEngine>` with embedded `HostBridgeState`, end-to-end wiring of all 5 user-approved features (`tab_context.rs`, `pre_auth.rs`, `subsystems.rs`, `handoff_ui.rs`, `ai_inspector.rs`; PR #172, adversarial E2E suite in PR #179), end-to-end WCAG 2.2 CSS `@media` preference cascade wiring (PR #160), end-to-end opt-in `wasmi 2.0` WASI sandbox wiring (PR #138), pre-auth/OAuth, AI inspector/rollback, action log, capture, translation, converter, site describer, browsing controls/drawers, built-in guidance skills, non-panicking startup, desktop-gated `FileAuditSink` & `DesktopOsTerminalRunner`, `TlsProviderProfile` (ADR 0005), and thin CLI binary (`src/main.rs`) with opt-in `gui-wgpu` persistent `WgpuEguiUiHost` desktop event loop (`--gui`, `--dry-run`; PR #135) and live Pure-Rust MCP `2026-07-28` stdio CLI (`--mcp-stdio`, `--mcp-framing <auto|ndjson|content-length>`, `-h`/`--help`; PR #155). `#![forbid(unsafe_code)]`; `<1,000` prod lines/module & zero prod panics; must compile and pass tests with `--no-default-features`. |
| [`crates/browser-app-ffi`](./crates/browser-app-ffi/README.md) | `browser-app`, `browser-core`, `browser-ui` | Modularized (`accessibility`, `handoff`, `lifecycle`, `navigation`, `string_ffi`, `tab_context`, `translation`, `types`, `viewport` private submodules & FFI safety audit; PR #151, #178) panic-safe C-ABI FFI bridge (`rlib`, `staticlib`, `cdylib`) and checked-in C99 header (`include/browser_app_ffi.h`) for Desktop, Android (`arm64-v8a` APK shell in `android/`; PR #186), and iOS host shells (tabs, viewport/orientation/safe-area, touch/overlay dismissal, handoff, pre-auth with 1,000-char messages, dual tab context, agent translation overrides, WCAG 2.2 `AccessibilitySnapshot`, and `browser_app_set_media_preferences` C-ABI; PR #160, #178). `<1,000` prod lines/module & zero prod panics; `unsafe` confined strictly to validated `extern "C"` entrypoints wrapped in `std::panic::catch_unwind`; defaults to minimal portable features (`default = []`). |

---

## 3. Pure-Rust & `deny.toml` Non-Negotiable Constraints

Every change must preserve [`deny.toml`](./deny.toml):

- **Zero C/C++ `-sys` crates & No `wasmtime`:** Never introduce `openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, `tesseract-sys`, `cc`, `cmake`, `bindgen`, `aws-lc-sys`, `ring`, `libsqlite3-sys`, `yeslogic-fontconfig-sys`, `wasmtime`, or `wasmtime-wasi`. Standardize on Pure-Rust `wasmi 2.0` for WebAssembly execution.
- **Minimal features:** Declare workspace dependencies with `default-features = false` and opt into explicit Pure-Rust features only.
- **Permissive licenses only:** Global allowed licenses are `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, and `Unlicense`.
- **Isolated `MPL-2.0`:** Allowed **only** for `adblock` (behind the optional `web-engine/adblock` feature) and future `symphonia*` crates. Never widen `MPL-2.0` globally.
- **Never commit `vendor_reference/`:** The 13 reference repositories are study references ignored by [`.gitignore`](./.gitignore).

---

## 4. Phase-Gated Development & Truthfulness Rules

1. **Respect Phase Gates:** Follow [`docs/roadmap.md`](./docs/roadmap.md). Phases 1–2 and Phases 3–5 core foundations (through PR #187 / `3357de3c`, including PR #138–#187) are **Implemented & Merged on `main`**. Keep `browser-ui` / `browser-app` GUI toolkits (`egui 0.38`/`wgpu 30`/`winit 0.30`) strictly behind the opt-in `gui-wgpu` feature (with `egui` `default_fonts` removed and `android-activity` `cc` wrapper scoped in `deny.toml` per PR #132) and `web-engine` Pure-Rust HTTP/1.1 & HTTPS transport behind the opt-in `net` feature (PR #184) so default and mobile builds stay lightweight, keep production modules `<1,000` lines with zero production `.unwrap()`/`.expect()`/`panic!()` across all **9 of 9** workspace crates, and do not pull Phase 6 ML runtimes (`candle`/`symphonia`) into earlier-phase PRs unless the task explicitly targets that phase.
2. **Truthfulness Rule:** Never document unimplemented features as if they already exist in production. Always separate **Implemented (Verified on `main`)** from **Planned (Remaining Phases 3–6)**.
3. **Security & Reliability Invariants Cannot Be Weakened:**
   - `TaintedValue<T>` fields remain private and immutable after construction.
   - `DefaultTaintFirewall` fails closed for `UntrustedWebContent` and `ExternalToolOutput` on mutating or sensitive actions, even when `strict = false`.
   - `HandoffController::can_emit_agent_updates()` unconditionally returns `false` in `HandoffState::WaitingForHuman` and `ControlMode::HumanGui`.
   - `HandoffController::switch_mode()` must never bypass `WaitingForHuman`; callers must use `resume_from_human()`.
   - `GovernanceCore` / `SharedStateOrchestrator` / `AsyncSharedStateOrchestrator` enforce `MAX_SUBSCRIPTIONS` (`64`), `MAX_RESOURCE_URI_LEN` (`256`), and the `browser://` URI scheme, with zero production `.expect()` panics in `agent-mcp` and non-panicking `BrowserApp` startup.
   - `sanitize_download_filename` strips Unicode bidi overrides, zero-width spoofing characters, and dotfile/traversal payloads, and `BrowsingHistoryStore` redacts sensitive query parameters.
   - `TabContextRegistry` defaults to `TabContextMode::DualIsolated` (secondary per-tab context isolation with un-bypassable terminal sandbox/HITL and explicit `UnifiedSharedRiskAck` for shared mode; PR #161, #166, #168, #172), `authorization::messages` bounds and sanitizes bidirectional authorization messages to `1,000` chars (`MAX_AUTH_MESSAGE_CHARS`; PR #161, #166, #168, #172), and `MultiAgentBridge` enforces text-only chat controls, a `10,000`-char cap (`MAX_BRIDGE_CHAT_MESSAGE_CHARS`), a 1 msg/sec rate limit (`MIN_AGENT_MESSAGE_INTERVAL_MS`), and automatic permanent spam bans (PR #162, #172).
   - `StdioMcpServer` (`agent-mcp/src/stdio_transport.rs`) enforces a fail-closed `max_trust_level` ceiling (default `TrustLevel::UntrustedWebContent`, `TrustedSystem` clamped to `UserDirect`) and strips spoofed `ActorIdentity::Human` from wire requests (PR #174).
   - IPv6 SSRF classifiers in `browser-core/src/url_policy.rs` and `web-engine/src/backend/policy.rs` block NAT64, SIIT, 6to4, Teredo, discard-only, documentation, benchmarking, and deprecated site-local ranges (PR #175).
   - `SessionHandoffWorkspace::save_packet` (`agent-mcp/src/session_handoff.rs`) enforces fail-closed trust boundaries blocking lower-trust overwrites (`TrustDowngradeOverwriteDenied`) and eviction floods (`EvictionTrustBoundaryDenied`) (PR #176).
   - `MultiAgentBridge` (`agent-mcp/src/multi_agent_bridge/`) enforces caller trust clamping, `UserDirect`-only Human gates, anti-overwrite & `ActorIdentity` sender binding (PR #177), plus secret redaction and Unicode bidi/zero-width smuggling rejection (PR #187; 8/8 Red-Team attack simulation tests passing in `tests/red_team_attack_simulation.rs`, PR #183 & #187).
   - `web-engine/src/net/` (`feature = "net"`, `rustls 0.23` + `rustls-rustcrypto` + `webpki-roots`; PR #184) enforces SSRF/DNS-rebinding protection and bounded `miniz_oxide` decompression.
4. **GitHub Actions Compatibility:** This repository uses Git **SHA-256** object format. Any workflow file under `.github/workflows/` **must** use `actions/checkout@v7` (earlier versions fail on SHA-256 repositories).

---

## 5. Required Verification Before Completing Any Task

Run the relevant checks before committing and opening a PR:

```bash
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p web-engine --features adblock
cargo test -p browser-migrator --no-default-features
cargo test -p web-engine --no-default-features
cargo test -p file-normalizer --no-default-features
cargo test -p browser-app --no-default-features
cargo test -p browser-app-ffi --no-default-features
python3 scripts/audit_repo_state.py --self-test
python3 scripts/audit_repo_state.py
./scripts/check_docs_sync.sh
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

If you modify `Cargo.toml`, `Cargo.lock`, or `deny.toml`, also run:

```bash
cargo deny check licenses bans sources
```
