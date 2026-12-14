# 6-Phase Development Roadmap

This document is the authoritative English roadmap for **Rust-browser** (`Gui100000/Rust-browser`), defining explicit entry and exit gates for Phases 1 through 6.

> **Current Status:** **Phase 1** and **Phase 2** are **Implemented & Merged on `main`**. Core foundational milestones for **Phases 3–5** — including opt-in `wasmi 2.0` WASI sandbox end-to-end wiring in `browser-app` (PR #138), Pure-Rust CSS `@media` query parsing & live responsive/WCAG 2.2 cascade wired end-to-end across `web-engine`, `browser-app`, and `browser-app-ffi` (`browser_app_set_media_preferences` C-ABI; PR #140, #147, #160), Pure-Rust zero-dep JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server & wire codec/dispatcher (hardened with fail-closed `max_trust_level` ceiling default `UntrustedWebContent` & spoofed `ActorIdentity::Human` stripping in PR #174) wired live into `browser-app` CLI (`--mcp-stdio`, `--mcp-framing`, `--gui`, `-h`/`--help`; PR #141, #143, #155), opt-in 100% Pure-Rust HTTP/1.1 & HTTPS transport layer (`web-engine/src/net/`, `feature = "net"` with `rustls 0.23` + `rustls-rustcrypto` + `webpki-roots`, SSRF/DNS-rebinding protection & bounded `miniz_oxide` decompression; PR #184), zero-new-dep `PostCaptureMediaEditor` (`media_editor/`) & `FileMetadataInspector` (`metadata/`) in `file-normalizer` (PR #185), hot-path optimizations across `file-normalizer`, `web-engine`, `agent-mcp`, and `browser-core` (PR #156, #157), end-to-end wiring of all 5 user-approved features across `browser-core`, `web-engine`, `file-normalizer`, `browser-ui`, `agent-mcp`, `browser-app`, and `browser-app-ffi` (PR #161–#166, #168–#173, #178, #179, #182 — including Agent Translation Override & Multi-Agent Text Chat Moderation UI controls with AccessKit `NodeId(24..=28)` in PR #182 and mobile C-ABI exposure in PR #178), hardened IPv6 SSRF classifiers in `browser-core` and `web-engine` (PR #175), fail-closed trust boundaries on `SessionHandoffWorkspace::save_packet` (PR #176), `MultiAgentBridge` caller trust clamping, `UserDirect`-only Human gates, anti-overwrite & `ActorIdentity` sender binding (PR #177) plus Red-Team secret redaction & Unicode bidi/zero-width smuggling rejection (PR #187, 8/8 Red-Team tests passing in PR #183 & #187), `browser-app-ffi` modularization completing `<1,000`-line modularization and zero production panics across all **9 of 9** workspace crates (PR #151), installable `arm64-v8a` Android `.apk` packaging shell (`android/`) and on-demand multi-platform VM/mobile FFI/Android APK CI workflow (`.github/workflows/build-artifacts.yml`; PR #181, #186), and black-box adversarial security, Red-Team, sync/async parity, E2E, and UX/WCAG 2.2/Unicode fuzzing test suites across all 9 crates — are **Implemented & Merged on `main` through PR #187 (`3357de3c`, including PR #138–#187)** on Rust 2024 (`1.100.1`), while `anyrender_vello`/`blitz-dom` GPU web viewport rendering, concrete `rmcp`/CDP network transports, desktop profile scrapers, iOS Swift host shell wrapper, and **Phase 6** local ML remain **Planned**.

---

## Summary Table

| Phase | Status | Primary Crates | Goal |
| --- | --- | --- | --- |
| **Phase 1** | **Implemented & Merged on `main`** | All 9 workspace crates | Workspace DAG (Rust 2024 / `1.100.1`), Pure-Rust governance (`deny.toml`), core policies, cross-device boundaries, community health files, and smoke tests. |
| **Phase 2** | **Implemented & Merged on `main`** | `web-engine`, `file-normalizer` | Pure-Rust HTML/CSS/layout/JS/`wasmi 2.0`/adblock engine, Merkle semantic diffing, Set-of-Mark, 4-channel normalization, bidirectional media format converter, 100% code indentation preservation, and `tantivy` BM25 indexing. |
| **Phase 3** | **In Progress (Core Foundations, Live MCP Stdio CLI & Opt-In Pure-Rust HTTP/HTTPS Transport Merged through PR #187; `rmcp`/CDP Planned)** | `agent-mcp`, `browser-core`, `web-engine`, `file-normalizer`, `media-describer`, `browser-app` | Modularization (`<1,000` prod lines/module) & zero production `.unwrap()`/`.expect()`/`panic!()` across all **9 of 9** workspace crates (completed by PR #151 `browser-app-ffi` modularization & FFI safety audit), `Cargo Deny` green (`THIRD_PARTY_LICENSES.md` at 580 crates; PR #132, #184), opt-in 100% Pure-Rust HTTP/1.1 & HTTPS transport (`web-engine/src/net/`, `feature = "net"`, `rustls 0.23` + `rustls-rustcrypto` + `webpki-roots`, SSRF/DNS-rebinding protection & bounded `miniz_oxide` decompression; PR #184), sans-I/O `governance_core/` with 100%-parity per-tab `async_orchestrator/`, fine-grained lock splitting, off-lock preparation/normalization & single-pass `action_log` queries (PR #157), per-tab `TabContextRegistry`, bidirectional 1,000-char auth messages, agent translation overrides & exact-copy `>10k` auto-export MCP wiring + adversarial sync/async parity tests (PR #168, #170, #171), Pure-Rust zero-dep JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server (`stdio_transport.rs` hardened in PR #174) & wire codec/dispatcher wired live into `browser-app` CLI (`--mcp-stdio`, `--mcp-framing`; PR #141, #143, #155), `WasmiWasiSandbox` & end-to-end opt-in `wasmi 2.0` WASI sandbox wiring (PR #138), 3 refreshed built-in Modern Web Guidance `SKILL.md` profiles (PR #137), MCP `2026-07-28` handoff tickets, Zero-Token Sleep `HandoffWaitGate`, hardened IPv6 SSRF classifiers (PR #175), compressed Pure-Rust `miniz_oxide` PNG codec & static-frame dedup (PR #156), CPU PNG/SoM rasterizer, modularized `recorder/`, `capture/`, `dom/` (with CSS `@media` cascade; PR #140, #147), `translation/` (with agent translation overrides; PR #163, #165), `exact_copy.rs` (PR #163, #165), zero-new-dep `PostCaptureMediaEditor` (`media_editor/`) & `FileMetadataInspector` (`metadata/`) in `file-normalizer` (PR #185), `wasm/`, `site_description/`, `file-normalizer::converter/`, performance fast paths (PR #148–#150), worker-thread `BoaJsRuntime`, `wasmi 2.0` (`wasmtime` banned), non-pausable audit/disclosure, BYOK vault, `authorization/` pre-auth/OAuth + 1,000-char auth messages & `tab_context.rs` dual/secondary context isolation (PR #161), `action_log/` segmented logs, per-tab history & `browsing/` hardened stores, `multi_agent_bridge/` (text-only chat controls & spam ban in PR #162; caller trust clamping, `UserDirect`-only Human gates, anti-overwrite & `ActorIdentity` sender binding in PR #177; Red-Team secret redaction & Unicode bidi/zero-width smuggling rejection in PR #187 with 8/8 Red-Team tests passing in PR #183 & #187), `session_handoff.rs` overwrite/eviction trust boundaries (PR #176), `sandbox/` WASI & desktop-gated `DesktopOsTerminalRunner` HITL boundaries, `rights/` `robots.txt`/TDM opt-out, Pure-Rust TLS policy (ADR 0005), `BrowserApp` consolidation & 5-feature E2E wiring (PR #172, adversarial E2E suite in PR #179), and black-box adversarial QA suites across all 9 crates; concrete `rmcp`/CDP transports planned. |
| **Phase 4** | **In Progress (Opt-in `gui-wgpu` `WgpuEguiUiHost` & Desktop Event Loop, `HostBridgeState`, End-to-End CSS `@media` Cascade, UX/UI & Accessibility Merged through PR #187; GPU Web Viewport Planned)** | `browser-ui`, `browser-app`, `web-engine` | Opt-in `gui-wgpu` `WgpuEguiUiHost` (`wgpu_host/` with `egui 0.38`/`wgpu 30`/`winit 0.30`/AccessKit), persistent `WgpuEguiUiHost` desktop event loop in `browser-app/src/main.rs` (`--features gui-wgpu`, `--gui`, `--dry-run`, display-server guard; PR #135, #155), embedded `HostBridgeState` in `BrowserApp`, Pure-Rust CSS `@media` query parsing & live responsive/WCAG 2.2 cascade wired end-to-end across `PureRustWebEngine`, `browser-app`, and `browser-app-ffi` (`browser_app_set_media_preferences`; PR #140, #147, #160), modularized `shell/`, `layout/`, `host/`, `accessibility/`, `safety_prompt/`, human browsing controls (`browsing.rs`), granular pre-auth prompts with bidirectional 1,000-char auth messages & per-tab dual/secondary context UI controls (`tab_context_ui.rs`, `wgpu_host/tab_context.rs`, AccessKit `NodeId(19..=23)`; PR #166, #169), Agent Translation Override (`translation_ui.rs`) & Multi-Agent Text Chat Moderation UI controls (`ai_inspector.rs`, `shell/drawers.rs`, `wgpu_host/drawers.rs`, AccessKit `NodeId(24..=28)`; PR #182), live AI inspector/rollback (`ai_inspector.rs`), segmented action log viewer (`action_log_ui.rs`), Landscape/Portrait ergonomics, adversarial `browser-ui` UX/WCAG 2.2/Unicode fuzzing & `wgpu_host` chrome/fallback/accessibility suites across Desktop/Tablet/Phone Portrait & Landscape (PR #118, #142, #173), unified AccessKit `0.25.2` chrome+viewport bridge, WCAG 2.2 preferences, HiDPI `scale_factor` propagation, and main-thread `UiHost` boundary (ADR 0004); `anyrender_vello`/`blitz-dom` GPU web viewport rendering and live Headless <-> Headful window hot-swap planned. |
| **Phase 5** | **In Progress (`PureRustWebEngine` Consolidation, Modularized SQLite/HTML/CSV, Encryption, Modularized FFI, Android APK Shell & Build Artifacts CI Merged through PR #187; Scrapers & iOS Wrapper Planned)** | `browser-migrator`, `browser-app`, `browser-app-ffi` | `BrowserApp` modularization (PR #127) & engine/subsystem consolidation into `SharedStateOrchestrator<PureRustWebEngine>` with end-to-end wiring of all 5 user-approved features (PR #172, adversarial E2E suite in PR #179), modularized Pure-Rust SQLite 3 B-tree parser (`sqlite_reader/`), Netscape HTML/CSV portable formats, Argon2id/XChaCha20Poly1305 encrypted exports (`portable/`), `desktop/` scaffolding, modularized `browser-app-ffi` C-ABI crate (`accessibility`, `handoff`, `lifecycle`, `navigation`, `string_ffi`, `tab_context`, `translation`, `types`, `viewport` submodules & FFI safety audit in PR #151 & #178; tabs, viewport/orientation/safe-area, touch/overlay dismissal, handoff, pre-auth with 1,000-char messages, dual tab context, agent translation overrides, WCAG 2.2 `AccessibilitySnapshot`, and `browser_app_set_media_preferences` C-ABI in PR #160 & #178), installable `arm64-v8a` Android `.apk` packaging shell (`android/`; PR #186), on-demand multi-platform VM/mobile FFI/Android APK CI workflow (`.github/workflows/build-artifacts.yml`; PR #181, #186), black-box adversarial C-ABI, SQLite/migration, and end-to-end test suites (PR #144, #145, #146, #172, #178, #179), and 8-target Android/iOS/ARM64 CI matrix; TOML bundles, desktop profile scrapers, OS keyring decryption, and concrete iOS Swift host shell wrapper planned. |
| **Phase 6** | **Upcoming (Planned)** | `media-describer`, `file-normalizer` | Local Pure-Rust multimodal ML (`candle` + `ocrs` + `symphonia`) for offline image, audio, and video description/transcription. |

---

## Phase 1: Workspace Foundation, Governance & Cross-Device Boundaries

**Status:** **Implemented & Merged on `main`**

### Entry Gate
- Clean repository initialized with Rust stable toolchain and permissive MIT license.

### Scope Delivered
- 8-crate Cargo workspace (`browser-core`, `web-engine`, `file-normalizer`, `media-describer`, `agent-mcp`, `browser-migrator`, `browser-ui`, `browser-app`) with a verified acyclic dependency graph.
- Pure-Rust & permissive license governance via [`deny.toml`](../deny.toml) (zero C/C++ `-sys` crates, isolated `MPL-2.0` exceptions).
- `browser-core`: TOML `BrowserConfig`, `InMemoryTabManager`, `HandoffController` with Zero-Token Sleep (`WaitingForHuman`), `MerkleCircuitBreaker` (3-action anti-loop), fail-closed `DefaultTaintFirewall` with immutable `TaintedValue<T>`, and `DeviceFormFactor` breakpoints.
- `browser-migrator`: Portable JSON migration (`JsonPortableMigrator`) + `desktop-profiles` feature gate.
- `browser-ui`: `ResponsiveLayout`, `InputEvent`, `HandoffSwitchState`, `GranularSettingsModel`, and `HeadlessUiShell`.
- `agent-mcp`: `SharedStateOrchestrator` protocol traits, Zero-Token Sleep, circuit breaker, and bounded `browser://` resource subscriptions.
- `media-describer`: Object-safe async `MediaDescriber` trait and `MetadataFallbackDescriber`.
- `browser-app`: Embeddable `BrowserApp` library + CLI entrypoint (`--headless`) with Headless <-> GUI state hot-swap.

### Exit Gate (Verified)
- `cargo check --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `cargo deny check licenses bans sources` pass cleanly.
- `--no-default-features` portable checks pass for `browser-migrator` and `browser-app`.

---

## Phase 2: Pure-Rust Web Engine & 4-Channel Document Normalization

**Status:** **Implemented & Merged on `main`**

### Entry Gate
- Phase 1 exit gate satisfied and merged on `main`.

### Scope Delivered
- `web-engine`:
  - `PureRustWebEngine` backed by `html5ever` DOM parsing and CSS computed-style cascade (`dom.rs`).
  - `taffy` flexbox/block layout engine (`layout.rs`, feature `layout`) producing bounding boxes for `SetOfMarkOverlay`.
  - `boa_engine` Pure-Rust JavaScript runtime (`js.rs`, feature `js`) with `DisabledJsRuntime` fallback.
  - Optional `adblock` (`adblock-rust`, `MPL-2.0` isolated behind `feature = "adblock"`) with `NoopContentBlocker` default.
  - `SemanticGraph`, deterministic recursive Merkle root hashing, incremental `SemanticDiff`, `TokenBudgetFilter`, and `CompatibilityAnalyzer`.
- `file-normalizer`:
  - `PlainTextNormalizer` and `HtmlNormalizer` producing 4-channel bundles (`content.md` + image/video/audio manifests) with 100% code indentation preservation across fenced Markdown, `<pre>`, `<code>`, CSS `white-space: pre`/`pre-wrap`/`break-spaces`, and monospace web editors (GitHub, Monaco, CodeMirror, Colab).
  - Optional Pure-Rust converters: `YolowDocNormalizer` (`yolowdoc`, feature `documents`), `YolowPdfNormalizer` (`yolowpdf`, feature `pdf`), and `OcrsTranscriber` (`ocrs`, feature `ocr`), composed via `UniversalNormalizer`.
  - Local BM25 chunk indexing via `Bm25ChunkIndex` (`tantivy`, feature `search`) to prevent LLM context window overflow.

### Exit Gate (Verified)
- `cargo test --workspace` and `cargo test -p web-engine --features adblock` pass cleanly.
- Minimal `--no-default-features` builds pass for `web-engine` and `file-normalizer`.
- `cargo deny check licenses bans sources` confirms zero C/C++ `-sys` crates and isolated `MPL-2.0` handling.

---

## Phase 3: Concrete MCP/CDP Server, Grounding API & Security Enforcement

**Status:** **In Progress — Core Foundations, Live Pure-Rust MCP Stdio CLI & Opt-In Pure-Rust HTTP/HTTPS Transport Implemented & Merged on `main` through PR #187 (`3357de3c`, including PR #138–#187); Concrete `rmcp`/CDP Transports Planned**

### Entry Gate
- Phase 2 exit gate satisfied on `main`.
- Living documentation suite, community health files (`CODE_OF_CONDUCT.md`, `SUPPORT.md`, `CHANGELOG.md`, `llms.txt`), GitHub SEO/registry metadata automation (PR #104–#105), and docs/alignment CI active (PR #100, #139, #152, #154, #158, #159, #167, #180).

### Implemented on `main` (through PR #187)
- **Workspace Toolchain, Refactoring, Cargo Deny & Pure-Rust Wasm (`Cargo.toml`, `web-engine`, `file-normalizer`, `browser-ui`, `browser-core`, `browser-migrator`, `agent-mcp`, `media-describer`, `browser-app`, `browser-app-ffi`, `deny.toml`):**
  - Migrated all 9 crates to **Rust 2024** edition pinned to toolchain `1.100.1` with workspace `#![forbid(unsafe_code)]` lints and CI `rustfmt` verification (PR #83–#84).
  - Standardized on Pure-Rust `wasmi 2.0` (`WasmRuntime`), banned `wasmtime`/`wasmtime-wasi` in `deny.toml` and `scripts/audit_repo_state.py` (PR #80), and added deterministic `WasmExecutionReport::fuel_consumed` reporting (PR #116).
  - Modularized oversized modules to `<1,000` production lines per module with zero production `.unwrap()`/`.expect()`/`panic!()` across all 9 workspace crates while preserving public APIs: `web-engine` (`backend/`, `capture/`, `dom/`, `recorder/`, `semantic/`, `translation/`, `wasm/`; PR #111, #131), `file-normalizer` (`video/`, `converter/`; PR #111, #124), `browser-ui` (`accessibility/`, `host/`, `layout/`, `shell/`; PR #111, #130), `browser-migrator` (`desktop/`, `portable/`, `sqlite_reader/`; PR #122), `browser-core` (`action_log/`, `authorization/`, `browsing/`, `rights/`, `sandbox/`; PR #126), `browser-app` (`lib.rs` submodules; PR #127), `agent-mcp` (`async_orchestrator/`, `governance_core/`, `multi_agent_bridge/`, `orchestrator/`, `protocol/`; PR #128), `media-describer` (`site_description/`; PR #134), and `browser-app-ffi` (`accessibility`, `handoff`, `lifecycle`, `navigation`, `string_ffi`, `types`, `viewport` private submodules & FFI safety audit; PR #151).
  - Resolved `Cargo Deny` CI license and cross-target `cc` ban for opt-in `gui-wgpu`: removed `egui` `default_fonts`, scoped the unreachable `android-activity` `cc` wrapper in `deny.toml`, and kept `THIRD_PARTY_LICENSES.md` synced (currently 580 crates following opt-in `web-engine/net`; PR #132, #184).
  - Added crates.io/docs.rs registry discovery metadata across all 9 crates (PR #105) and automated GitHub metadata/social preview sync (PR #104).
- **Non-Blocking MCP, Sans-I/O Governance, WASI Runtime, Rollback, Multi-Agent & Session Handoff (`web-engine`, `agent-mcp`):**
  - Extracted and modularized sans-I/O `GovernanceCore` (`crates/agent-mcp/src/governance_core/`) bringing `AsyncSharedStateOrchestrator` (`async_orchestrator/`) to 100% parity with `SharedStateOrchestrator` (`orchestrator/`), added fine-grained lock splitting & off-lock preparation/normalization (PR #157), added consolidation accessors, seeded default built-in Modern Web Guidance skills, and removed all production panics (PR #109, #112, #128).
  - Added Pure-Rust `WasmiWasiSandbox` adapter (`crates/agent-mcp/src/wasi_runtime.rs`), fail-closed `UnavailableWasiSandbox` fallback, and bounded canonical RFC 4648 base64 `module_bytes` decoding (`decode_base64_bounded`) for MCP `run_wasi_tool` (PR #121), wired opt-in `wasmi 2.0` WASI sandbox end-to-end in `browser-app` (PR #138).
  - Added Pure-Rust zero-dependency JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server (`crates/agent-mcp/src/stdio_transport.rs`; PR #141, hardened with fail-closed `max_trust_level` ceiling default `UntrustedWebContent` & spoofed `ActorIdentity::Human` stripping in PR #174) and wire codec/dispatcher (`crates/agent-mcp/src/protocol/jsonrpc.rs`, `tool_catalog.rs`, `mcp_builders.rs`; PR #143, #168, #171), wired per-tab `TabContextRegistry`, bidirectional 1,000-char auth messages, agent translation overrides, and exact-copy `>10k` auto-export across sync/async orchestrators with adversarial parity tests (PR #168, #170, #171), and wired stdio transport live into `crates/browser-app` (`src/mcp_stdio.rs`, `src/main.rs`, `--mcp-stdio`, `--mcp-framing <auto|ndjson|content-length>`, `--gui`, `-h`/`--help`, `stderr`-only diagnostics, and black-box subprocess tests in `tests/mcp_stdio_cli.rs`; PR #155).
  - MCP `2026-07-28` non-blocking handoff tickets (`HandoffTicket`, `McpToolOutcome`) and `subscriptions/listen` contract.
  - Zero-polling, cancellation-safe Zero-Token Sleep `HandoffWaitGate` (`crates/agent-mcp/src/handoff_gate.rs`).
  - Runtime-agnostic `AsyncWebEngineBackend` + per-tab `WebEngineFactory` (`crates/web-engine/src/backend/`) paired with `AsyncSharedStateOrchestrator` and per-tab `AsyncTabSession` / `StoragePartitionId` isolation.
  - Step-by-step action checkpointing (`Arc<SemanticGraph>`) and human-directed rollback journal with metadata-only MCP checkpoint summaries (`crates/agent-mcp/src/rollback.rs`, PR #90, #150).
  - Multi-agent & non-agentic LLM bridge with live human inspection, text-only chat controls, 10,000-character message cap (`MAX_BRIDGE_CHAT_MESSAGE_CHARS`), 1 msg/sec rate limit (`MIN_AGENT_MESSAGE_INTERVAL_MS`), automatic permanent spam ban (`crates/agent-mcp/src/multi_agent_bridge/`, PR #93, #128, #162), caller trust clamping, `UserDirect`-only Human gates, anti-overwrite & `ActorIdentity` sender binding (PR #177), and Red-Team secret redaction & Unicode bidi/zero-width smuggling rejection (PR #187; 8/8 `tests/red_team_attack_simulation.rs` tests passing in PR #183 & #187).
  - Session handoff workspace and action-log / pre-authorization MCP wiring (`crates/agent-mcp/src/session_handoff.rs`, PR #98), hardened with fail-closed `save_packet` trust boundaries blocking lower-trust overwrites (`TrustDowngradeOverwriteDenied`) and eviction floods (`EvictionTrustBoundaryDenied`) (PR #176).
  - Opt-in 100% Pure-Rust HTTP/1.1 & HTTPS transport layer (`crates/web-engine/src/net/`, `feature = "net"` with `rustls 0.23` + `rustls-rustcrypto` + `webpki-roots`, SSRF/DNS-rebinding protection, and bounded `miniz_oxide` decompression; PR #184).
- **Headless Visual Grounding, Granular Capture, Translation & Bidirectional Conversion (`web-engine`, `file-normalizer`, `media-describer`):**
  - GPU-free Pure-Rust CPU PNG screenshot & Set-of-Mark rasterizer (`render.rs`) with compressed Pure-Rust `miniz_oxide` PNG codec & pre-render static-frame deduplication (PR #156), modularized viewport video recording (`recorder/`, PR #87, #131), and modularized granular screenshot/video capture (`capture/`, PR #97, #131).
  - Modularized 100% Pure-Rust web page translation engine (`crates/web-engine/src/translation/`, PR #92, #131) with agent translation overrides (`AgentTranslationOverride::{DefaultEnglish, OriginalLanguage, UserRequestedLanguage}` and `AuthorizedAgentTranslationOverride` provenance; PR #163).
  - Exact copy/selection extraction (`crates/file-normalizer/src/exact_copy.rs`) preserving 100% indentation, annotating non-rendering characters (`annotate_non_rendering_chars`), and auto-exporting untruncated artifacts above 10,000 characters (`MAX_INLINE_AGENT_COPY_CHARS`; PR #163).
  - Modularized functional and visual site text description (`crates/media-describer/src/site_description/`, PR #91, #134).
  - Pure-Rust bidirectional media format converter modularized under `crates/file-normalizer/src/converter/` with production panic sites removed across `converter/` and `html.rs` (PR #95, #124) and compressed `miniz_oxide` PNG codec in `converter/image.rs` (PR #156), zero-new-dep `PostCaptureMediaEditor` (`media_editor/`) and `FileMetadataInspector` (`metadata/` with format spoofing detection & SHA-256 digests; PR #185), plus hot-path optimizations: `llm_compact` deduplication, `HtmlNormalizer` projected fast paths (`html/extract.rs`), query-only `Bm25Slicer` (`slicer.rs`; PR #148), and zero-`HashSet` Merkle semantic diff fast paths (`web-engine/src/semantic/diff.rs`; PR #149).
  - Persistent `BoaJsRuntime` running on a dedicated worker thread with per-page realm reset (`crates/web-engine/src/js.rs`).
- **Compliance Audit, Browsing Stores, Pre-Auth/OAuth, Action Logs, BYOK Vault, App Wiring, Sandbox & Adversarial QA (`browser-core`, `agent-mcp`, `browser-app`):**
  - Non-pausable `AuditSink` / `InMemoryAuditSink`, desktop-gated JSONL `FileAuditSink`, `ActorIdentity`, `AgentDisclosure`, and scoped `clear_browsing_data` / `rotate_session`.
  - Per-tab navigation history stack (`crates/browser-core/src/tab.rs`), `BookmarkStore`, `BrowsingHistoryStore` (query secret redaction), and `DownloadRegistry` (`crates/browser-core/src/browsing/`, PR #102, #126) with `sanitize_download_filename` hardened against bidi/zero-width/dotfile attacks (PR #110).
  - Granular pre-authorization policies, risk/trust scoring, agent OAuth/cookie vault, bidirectional 1,000-character sanitized authorization messages (`crates/browser-core/src/authorization/messages.rs`), and per-tab dual/secondary context isolation (`crates/browser-core/src/tab_context.rs`, `TabContextMode::DualIsolated` default ON with un-bypassable terminal sandbox/HITL; PR #88–#89, #126, #161).
  - Segmented browser action logs with single-pass query paths (PR #157), analyzer, and JSON/NDJSON export/import (`crates/browser-core/src/action_log/`, PR #94, #126).
  - 3 refreshed built-in `"Modern Web Guidance"` `SKILL.md` profiles (`modern-web-guidance-human`, `modern-web-guidance-agent`, `modern-web-guidance-llm`) reflecting the full browser toolset through PR #135 (`crates/browser-core/src/builtin_skills.rs`, PR #85, #137).
  - End-to-end `BrowserApp` wiring (`pre_auth.rs`, `tab_context.rs`, `ai_inspector.rs`, `action_log.rs`, `subsystems.rs`, `browsing.rs`, `handoff_ui.rs`) consolidated into `SharedStateOrchestrator<PureRustWebEngine>` with non-panicking startup and full integration of all 5 user-approved features (PR #106, #113, #119, #172).
  - Hardened IPv6 SSRF classifiers in `crates/browser-core/src/url_policy.rs` and `crates/web-engine/src/backend/policy.rs` blocking NAT64, SIIT, 6to4, Teredo, discard-only, documentation, benchmarking, and deprecated site-local ranges (PR #175).
  - Pure-Rust RFC 9309 `robots.txt` and W3C TDM opt-out `RightsPolicyEvaluator` (`crates/browser-core/src/rights/`, PR #126) enforced across MCP, CDP, and grounding.
  - BYOK `ApiKeyVault`, zero-on-drop `SecretApiKey`, `ZeroizingMemoryVault`, and fail-closed `TaintGuardedVault` wired into `agent-mcp`.
  - Pure-Rust `WasiSandbox` and desktop-gated `TerminalBackend` / `DesktopOsTerminalRunner` HITL approval boundaries (`crates/browser-core/src/sandbox/`, PR #81, #86, #126) wired across `browser-core`, `agent-mcp`, and `browser-app`.
  - Pure-Rust TLS provider policy (`TlsProviderProfile`) and [ADR 0005](./adr/0005-tls-crypto-provider-policy.md).
  - Black-box adversarial security, Red-Team & regression test suites across all 9 workspace crates: `media-describer` (PR #107), `browser-core` (PR #108, plus dual-context & 1,000-char auth-messages regression suite in PR #164), `file-normalizer` (PR #114, plus exact-copy `>10k` auto-export, SHA-256 sidecar & non-rendering char markers adversarial suite in PR #165), `web-engine` (PR #116, plus agent translation overrides & exact-selection Unicode fuzz suite in PR #165), `agent-mcp` (PR #117, plus adversarial sync/async parity tests in PR #170, bridge trust security in PR #177, and 8/8 passing Red-Team adversarial attack simulation suite in `tests/red_team_attack_simulation.rs` in PR #183 & #187), `browser-ui` (PR #118, #142, plus adversarial UX/WCAG 2.2/Unicode fuzzing suite across Desktop/Tablet/Phone Portrait & Landscape in PR #173), `browser-app-ffi` (PR #144, plus dual-context/auth/translation FFI suite in PR #178), `browser-migrator` (PR #145), and `browser-app` (PR #146, 5-feature end-to-end suite in PR #172, and adversarial dual-context/chat/translation/exact-copy E2E suite in PR #179).

### Remaining Planned Scope
- Wire concrete `rmcp` v2.2+ transport in `agent-mcp` with live **MCP Elicitation** and **Resource Subscriptions**.
- Implement live CDP WebSocket/JSON-RPC bridge (`CdpBridge`) and headless CLI/HTTP Web Search Grounding endpoint (`GroundingEndpoint`) backed by `PureRustWebEngine` and `UniversalNormalizer`.
- Wire `web-engine/net` outbound HTTPS/TLS transport into default/production-audited TLS profiles per [ADR 0005](./adr/0005-tls-crypto-provider-policy.md).

### Exit Gate
- End-to-end integration tests verify live MCP Elicitation, Zero-Token Sleep (zero emitted frames while `WaitingForHuman`), 3-action circuit breaker handoff, and taint firewall blocking of untrusted sensitive actions.
- All CI checks (`ci.yml` and `docs.yml`) pass with zero C/C++ `-sys` dependencies.

---

## Phase 4: Native Human GUI, GPU Rendering & Live Hot-Swap

**Status:** **In Progress — Opt-in `gui-wgpu` `WgpuEguiUiHost` & Persistent Desktop Event Loop, `HostBridgeState`, End-to-End CSS `@media` Cascade, UX/UI Models & Accessibility Implemented & Merged on `main` through PR #187 (`3357de3c`, including PR #138–#187); GPU Web Viewport Composition Planned**

### Entry Gate
- Phase 3 exit gate satisfied on `main`.

### Implemented on `main` (through PR #187)
- **Opt-in `gui-wgpu` `WgpuEguiUiHost`, Persistent Desktop Event Loop & `BrowserApp` `HostBridgeState` Wiring (`browser-ui`, `browser-app`, ADR 0004):**
  - Added opt-in `gui-wgpu` feature in `browser-ui` providing main-thread `!Send + !Sync` `WgpuEguiUiHost` (`crates/browser-ui/src/wgpu_host/{mod,accessibility,chrome,drawers,tab_context,viewport,tests}.rs`) with `egui 0.38` (without `default_fonts`; PR #132), `wgpu 30`, `winit 0.30`, and `AccessKit 0.25.2` (`accesskit_winit`) integration for desktop multi-pane chrome, drawers, dual tab context & 1,000-char auth message panels (`wgpu_host/tab_context.rs`; PR #166), GPU texture/CPU RGBA viewport binding, and AccessKit forwarding (PR #125, #166).
  - Wired opt-in `gui-wgpu` feature and persistent `WgpuEguiUiHost` desktop event loop in `crates/browser-app/src/main.rs` (`--dry-run` flag, display-server detection, `HostBridgeState` command draining, and `ChromeRenderAction` -> `BrowserApp` synchronization; PR #135).
  - Embedded and wired thread-safe `HostBridgeState` (`Send + Sync`) in `BrowserApp` (`crates/browser-app/src/lib.rs`) to bridge application state with main-thread `UiHost` implementations across repeated `Headless <-> Gui` transitions (PR #123).
  - Zero-dependency default build (`default = []`) retains the `#![forbid(unsafe_code)]` split between `HostBridgeState` and `UiHost` / `HeadlessStubUiHost` (`crates/browser-ui/src/host/`) per accepted [ADR 0004](./adr/0004-gui-gpu-stack-alignment.md) (modularized in PR #130).
- **Human Browser UX/UI Models, Responsive Ergonomics & Adversarial Suites (`browser-ui`, PR #99, #118, #130, #142, #166, #169, #173, #182):**
  - Core browsing controls (`crates/browser-ui/src/browsing.rs`), granular pre-authorization prompts with bidirectional 1,000-char auth messages (`crates/browser-ui/src/safety_prompt/`), per-tab dual/secondary context UI controls (`crates/browser-ui/src/tab_context_ui.rs`, `DualIsolated` default ON, `UnifiedShared` risk-ack, selective Human->Agent copy, AccessKit `NodeId(19..=23)`; PR #166, #169), Agent Translation Override (`crates/browser-ui/src/translation_ui.rs`) & Multi-Agent Text Chat Moderation UI controls (`crates/browser-ui/src/ai_inspector.rs`, `shell/drawers.rs`, `wgpu_host/drawers.rs`, AccessKit `NodeId(24..=28)`; PR #182), live AI inspector/rollback (`crates/browser-ui/src/ai_inspector.rs`), segmented action log viewer (`crates/browser-ui/src/action_log_ui.rs`), and modularized Landscape/Portrait ergonomics (`crates/browser-ui/src/layout/`, `shell/`), verified by adversarial UX/WCAG 2.2/Unicode fuzzing, responsive ergonomics, and `wgpu_host` chrome/fallback/accessibility test suites across Desktop/Tablet/Phone Portrait & Landscape (PR #118, #130, #142, #173).
- **Unified Accessibility, CSS `@media` Cascade & WCAG 2.2 Metrics (`browser-ui`, `browser-app`, `web-engine`):**
  - Pure-Rust CSS `@media` query parsing (`crates/web-engine/src/dom/media.rs`) wired end-to-end across `PureRustWebEngine`, `browser-app`, and `browser-app-ffi` (`browser_app_set_media_preferences` C-ABI) for live responsive viewport and WCAG 2.2 accessibility (`prefers-reduced-motion`, `prefers-contrast`, `prefers-color-scheme`) cascade evaluation (PR #140, #147, #160).
  - Opt-in AccessKit `0.25.2` unified chrome + viewport tree bridge (`AccessKitBridge`) and focus-boundary traversal refactored into `crates/browser-ui/src/accessibility/` submodules (PR #111).
  - WCAG 2.2 preferences (`prefers_reduced_motion`, `font_scale`, BCP 47 `lang` validation) and explicit HiDPI `scale_factor` propagation across `browser-app`, `browser-ui`, and `web-engine`.

### Remaining Planned Scope
- Integrate GPU-accelerated web viewport rendering (`anyrender_vello`/`blitz-dom`) with zero-copy `TextureHandleId` composition into `WgpuEguiUiHost`.
- Wire live Headless <-> Headful window attach/detach in `browser-app` without dropping active tabs, cookies, or JS state, plus end-to-end physical Handoff switch and emergency-stop keyboard shortcut (`Stop Agent / Take Control`) in the live event loop.

### Exit Gate
- Interactive desktop smoke tests confirm Headless <-> GUI hot-swap, responsive layout adaptation across Phone/Tablet/Desktop viewports, live `AccessKit` tree generation, and zero regressions in `--no-default-features` portable builds.

---

## Phase 5: Universal Browser Migration & Mobile Host Embedding

**Status:** **In Progress — `BrowserApp` `PureRustWebEngine` Consolidation, Modularized SQLite/HTML/CSV, Encryption, Modularized C-ABI FFI, Android APK Shell & Build Artifacts CI Implemented & Merged on `main` through PR #187 (`3357de3c`, including PR #138–#187); Desktop Scrapers & iOS Wrapper Planned**

### Entry Gate
- Phase 4 exit gate satisfied on `main`.

### Implemented on `main` (through PR #187)
- **`BrowserApp` Engine & Subsystem Consolidation (`browser-app`, PR #119):**
  - Consolidated `BrowserApp` engine and subsystems into `SharedStateOrchestrator<PureRustWebEngine>`, replacing the Phase 1 `MockWebEngine` split-brain orchestrator with unified `PureRustWebEngine` orchestration.
- **Modularized Pure-Rust Migration Parsers & Encrypted Exports (`browser-migrator`, PR #122):**
  - Zero-dependency, `#![forbid(unsafe_code)]`, read-only SQLite 3 B-tree page & record parser (`crates/browser-migrator/src/sqlite_reader/`).
  - Pure-Rust Netscape HTML bookmark and RFC 4180 CSV bookmark/history import/export (`crates/browser-migrator/src/formats.rs`) with URL validation and error redaction.
  - Argon2id + XChaCha20Poly1305 authenticated encrypted portable migration exports (`EncryptedPortableBundle` in `crates/browser-migrator/src/portable/`) and feature-gated desktop profile scaffolding (`crates/browser-migrator/src/desktop/`).
- **Mobile Host Embedding, Android APK Packaging & Cross-Compilation CI (`browser-app-ffi`, `android/`, `.github/workflows/ci.yml`, `.github/workflows/build-artifacts.yml`):**
  - Modularized panic-safe Pure-Rust C-ABI FFI crate (`crates/browser-app-ffi/src/{accessibility,handoff,lifecycle,navigation,string_ffi,tab_context,translation,types,viewport}.rs`; FFI safety audit in PR #151, expanded in PR #178) exporting `rlib`/`staticlib`/`cdylib` and checked-in C99 header (`include/browser_app_ffi.h`) covering tabs, viewport/orientation/safe-area, touch/overlay dismissal (with accurate target classification in `browser_app_dismiss_overlay`), handoff, pre-auth (including 1,000-char messages), dual tab context, agent translation overrides, WCAG 2.2 `AccessibilitySnapshot`, and `browser_app_set_media_preferences` C-ABI (PR #101, #115, #160, #178), verified by black-box adversarial C-ABI fuzzing/safety, dual-context/auth/translation FFI, SQLite/migration, and end-to-end test suites (PR #144, #145, #146, #178, #179).
  - Installable `arm64-v8a` Android `.apk` packaging shell (`android/` with JNI `browser_jni.c`, `BrowserFfiBridge.kt`, and `MainActivity.kt`; PR #186) and on-demand multi-platform VM executable, mobile FFI, and `android-apk` CI build workflow (`.github/workflows/build-artifacts.yml`; PR #181, #186).
  - 8-target Android/iOS/ARM64 CI cross-check matrix (`aarch64-linux-android`, `armv7-linux-androideabi`, `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios`, `aarch64-unknown-linux-gnu`, `aarch64-pc-windows-msvc`, `x86_64-apple-darwin`).

### Remaining Planned Scope
- Implement concrete desktop profile detection and bidirectional import/export in `browser-migrator` (gated behind `desktop-profiles`) for the top 25–30 browsers across Linux, Windows, and macOS (Chromium family, Gecko/Firefox family, WebKit/other).
- Add TOML bundle serialization alongside JSON (`PortableMigrator`) and optional OS-keyring password decryption with explicit user consent and immediate RAM scrubbing via `zeroize`.
- Wire `UniversalNormalizer` across remaining `browser-app` document ingestion paths and provide a concrete iOS Swift host shell wrapper atop `browser-app-ffi` (alongside the Android APK shell in `android/`).

### Exit Gate
- Migration round-trip tests pass across Chromium, Gecko, and portable JSON/TOML fixtures; `desktop-profiles` remains cleanly excluded under `--no-default-features`.
- Mobile library targets compile cleanly without desktop filesystem or keyring dependencies.

---

## Phase 6: Local Pure-Rust Multimodal Tiny AI (`media-describer`)

**Status:** **Upcoming (Planned)**

### Entry Gate
- Phase 5 exit gate satisfied on `main`.

### Planned Scope
- Implement local Pure-Rust `MediaDescriber` backends using `symphonia` (audio decoding, `MPL-2.0` isolated) and `candle` (Pure-Rust ML runtime) for offline image captioning (micro-VLM) and audio/video transcription (e.g., Whisper-tiny), building on `ocrs` OCR support from Phase 2.
- Allow autonomous agents to request low-token text descriptions or inspect raw media artifacts on demand.

### Exit Gate
- Offline `MediaDescriber` benchmarks and integration tests pass with 100% Pure-Rust builds and compliant `deny.toml` license checks.
