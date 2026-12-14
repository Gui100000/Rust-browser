# Architecture Overview

**Rust-browser** is a **100% Pure Rust** AI-native hybrid browser built around a single shared-state core that serves three operating modes—**Human GUI**, **Autonomous MCP/CDP Agent**, and **Headless LLM Web Grounding**—across **Desktop, Tablet, and Phone** form factors.

> **Implementation Status:** Phases 1 and 2 are implemented and verified on `main`, along with Phases 3–5 core foundations merged through PR #155 (`66ad01ca`, including PR #138–#155 and governance sync PR #154 / `e9b2609a`) on Rust 2024 (`1.100.1`), including opt-in `wasmi 2.0` WASI sandbox end-to-end wiring in `browser-app` (PR #138), Pure-Rust CSS `@media` query parsing & live responsive/WCAG 2.2 cascade in `web-engine` (PR #140, #147), Pure-Rust zero-dep JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server & wire codec/dispatcher in `agent-mcp` (PR #141, #143), black-box adversarial suites across all 9 crates (PR #142, #144–#146), hot-path optimizations across `file-normalizer`, `web-engine`, and `agent-mcp` (PR #148–#150), `browser-app-ffi` modularization into 7 focused private submodules with FFI safety audit completing `<1,000`-line modularization and zero production panics across all **9 of 9** workspace crates (PR #151), and live Pure-Rust MCP `2026-07-28` stdio CLI wiring (`--mcp-stdio`, `--mcp-framing`, `--gui`, `-h`/`--help`) in `browser-app` (PR #155). `anyrender_vello`/`blitz-dom` GPU web viewport rendering, live `rmcp`/CDP/HTTPS network transports, full desktop profile scrapers, and Phase 6 local ML remain behind clean trait boundaries as documented in [`docs/roadmap.md`](./roadmap.md).

---

## 1. 9-Crate Workspace Dependency DAG

The workspace defined in [`Cargo.toml`](../Cargo.toml) is a strict **Directed Acyclic Graph (DAG)** with zero circular dependencies, continuously verified by [`scripts/check_docs_sync.sh`](../scripts/check_docs_sync.sh):

```text
                         ┌─────────────────────────────────────┐
                         │           browser-app-ffi           │
                         │  Panic-safe C-ABI FFI bridge (C99)  │
                         │  (depends on browser-app/core/ui)   │
                         └──────────────────┬──────────────────┘
                                            ▼
                         ┌─────────────────────────────────────┐
                         │             browser-app             │
                         │  Embeddable lib + CLI entrypoint    │
                         │ (depends on all 7 core/domain crates)│
                         └──┬──────┬──────────┬──────────┬─────┘
                            │      │          │          │
        ┌───────────────────┘      │          │          └──────────────────┐
        ▼                          ▼          ▼                             ▼
┌──────────────┐  ┌──────────────────┐  ┌───────────┐              ┌─────────────────┐
│  browser-ui  │  │ browser-migrator │  │ agent-mcp │              │ media-describer │
└──────┬───────┘  └────────┬─────────┘  └─┬───┬───┬─┘              └────────┬────────┘
       │                   │              │   │   │                         │
       │                   │    ┌─────────┘   │   └──────────────┐          │
       │                   │    │             ▼                  │          │
       │                   │    │      ┌─────────────────┐       │          │
       │                   │    │      │ file-normalizer │       │          │
       │                   │    │      └───┬─────────┬───┘       │          │
       ▼                   ▼    ▼          ▼         ▼           ▼          │
     ┌────────────────────────────────────────┐  ┌────────────────────────────┐
     │              browser-core              │◄─┘        web-engine          │
     │              (0 internal)              │  │        (0 internal)        │
     └────────────────────────────────────────┘  └────────────────────────────┘
```

### Layering Principles

1. **Zero-Dependency Leaf Crates (`browser-core`, `web-engine`):**
   - `browser-core` (`#![forbid(unsafe_code)]`) owns domain policies, handoff state machines, security primitives (`taint`, `audit`, `vault`, `sandbox`, `rights`), and device abstractions with zero GUI or web-engine dependencies.
   - `web-engine` (`#![forbid(unsafe_code)]`) encapsulates HTML/CSS parsing, layout, worker-thread JS execution, GPU-free CPU PNG/Set-of-Mark rendering, pluggable Wasm validation, optional adblocking, semantic graph extraction, and Merkle diffing behind `WebEngineBackend` and `AsyncWebEngineBackend`.
2. **Domain & Adapter Layer (`media-describer`, `file-normalizer`, `browser-migrator`, `browser-ui`, `agent-mcp`):**
   - `media-describer` depends only on `browser-core` to define the async `MediaDescriber` boundary with zero heavy ML dependencies until Phase 6.
   - `file-normalizer` depends on `browser-core` and `web-engine` to transform documents and web pages into 4-channel bundles (`NormalizedBundle` / `FourChannelBundle`) and BM25 search chunks.
   - `browser-migrator` (`#![forbid(unsafe_code)]`) and `browser-ui` (`#![forbid(unsafe_code)]`) depend only on `browser-core`, keeping migration, SQLite 3 B-tree reading, encrypted exports, responsive layout, AccessKit `0.25.2` bridging, and main-thread `UiHost` state decoupled from web engines and GUI toolkits.
   - `agent-mcp` (`#![forbid(unsafe_code)]`) bridges `browser-core`, `web-engine`, and `file-normalizer` to orchestrate synchronous and runtime-agnostic async per-tab MCP, CDP, and headless grounding over shared state.
3. **Composition Root & C-ABI FFI Layer (`browser-app`, `browser-app-ffi`):**
   - `browser-app` (`#![forbid(unsafe_code)]`) wires all 7 workspace crates into an embeddable library (`BrowserApp`) and a thin desktop CLI entrypoint (`crates/browser-app/src/main.rs`), adding desktop-gated `FileAuditSink`, scoped erasure, WASI/terminal sandbox wiring, and Pure-Rust `TlsProviderProfile` governance.
   - `browser-app-ffi` wraps `BrowserApp` behind an opaque `BrowserAppHandle` and C99 header (`include/browser_app_ffi.h`) for Desktop, Android, and iOS host shells, confining minimal `unsafe` code strictly to validated `extern "C"` entrypoints guarded by `std::panic::catch_unwind`.

---

## 2. Core Trait Boundaries & Implementations

| Crate | Core Trait(s) | Implemented on `main` (through PR #155 / `66ad01ca`) | Planned (Remaining Phases 3–6) |
| --- | --- | --- | --- |
| [`browser-core`](../crates/browser-core/README.md) | `TabManager`, `TaintFirewall`, `AntiLoopCircuitBreaker`, `AuditSink`, `ApiKeyVault`, `WasiSandbox`, `TerminalBackend`, `RightsOriginFetcher` | `InMemoryTabManager` (with per-tab navigation history & `rotate_session`), `browsing/` (`BookmarkStore`, `BrowsingHistoryStore` with query secret redaction, `DownloadRegistry` with bidi/zero-width/dotfile filename hardening), `DefaultTaintFirewall`, `MerkleCircuitBreaker`, `HandoffController`, `BrowserConfig`, `InMemoryAuditSink`, `AgentDisclosure`, `ZeroizingMemoryVault`, `TaintGuardedVault`, granular `authorization/` (pre-auth policies, risk/trust scoring, agent OAuth/cookie vault), segmented `action_log/` (analyzer + JSON/NDJSON export/import), 3 refreshed built-in Modern Web Guidance `builtin_skills` profiles (`modern-web-guidance-{human,agent,llm}`; PR #137), `sandbox/` (`PolicyCheckingWasiSandbox`, `DisabledTerminalBackend`, `PolicyCheckingTerminalBackend`), `rights/` (`RightsPolicyEvaluator`) | Partitioned persistent cookie/storage backends (Phase 3–4) |
| [`web-engine`](../crates/web-engine/README.md) | `WebEngineBackend`, `AsyncWebEngineBackend`, `WebEngineFactory`, `JsRuntime`, `ScreenshotRenderer`, `WasmRuntime`, `ContentBlocker` | `PureRustWebEngine` (with live CSS `@media` responsive/WCAG 2.2 cascade; PR #147), `AsyncPureRustWebEngine`, `AsyncPureRustWebEngineFactory`, `SyncToAsyncEngine`, `MockWebEngine`, `AsyncMockWebEngine` (`backend/`), `dom/` submodules (including Pure-Rust CSS `@media` query parser `dom/media.rs`; PR #140), `taffy` `layout`, persistent worker-thread `BoaJsRuntime` (per-page realm reset), `DisabledJsRuntime`, `CpuSoftwareRenderer`, `AutoFallbackRenderer`, GPU-free viewport video `recorder/`, granular `capture/`, Pure-Rust web page `translation/` engine, Pure-Rust `wasmi 2.0` `WasmiRuntime` (`wasm/`) with deterministic `WasmExecutionReport::fuel_consumed` (`wasmtime`/`wasmtime-wasi` banned) & `ValidatingWasmRuntime`, `AdblockContentBlocker`, `NoopContentBlocker`, zero-`HashSet` `semantic/` diffing submodules (PR #131, #149) | GPU web viewport rendering (`anyrender_vello`/`blitz-dom`, ADR 0004) (Phase 4) |
| [`file-normalizer`](../crates/file-normalizer/README.md) | `DocumentNormalizer`, `OcrTranscriber` | `PlainTextNormalizer`, `HtmlNormalizer` (with deduplicated `llm_compact` & projected fast paths in `html/extract.rs`; PR #148), `UniversalNormalizer`, `video/` submodules, zero-panic audited Pure-Rust bidirectional media format `converter/` submodules, optional `YolowDocNormalizer` (`yolowdoc`), `YolowPdfNormalizer` (`yolowpdf`), `OcrsTranscriber` (`ocrs`), query-only `Bm25Slicer` & `Bm25ChunkIndex` (`tantivy`) | Streaming download pipeline integration with live browser tabs (Phase 3–4) |
| [`media-describer`](../crates/media-describer/README.md) | `MediaDescriber` | `MetadataFallbackDescriber` and modularized functional + visual `site_description/` (with taint provenance; PR #134) | Local Pure-Rust ML backends via `candle` + `symphonia` (Phase 6) |
| [`agent-mcp`](../crates/agent-mcp/README.md) | `McpServerInterface`, `CdpBridge`, `GroundingEndpoint` | Modularized sans-I/O `governance_core/`, `orchestrator/` (`SharedStateOrchestrator<E>`), 100%-parity runtime-agnostic per-tab `async_orchestrator/` (`AsyncSharedStateOrchestrator<F>`), `multi_agent_bridge/`, `protocol/` (`CdpBridge`, `GroundingEndpoint`, zero-dep JSON-RPC 2.0 / MCP `2026-07-28` wire codec & dispatcher in `jsonrpc.rs`/`tool_catalog.rs`; PR #143), Pure-Rust stdio transport server (`stdio_transport.rs`; PR #141), `WasmiWasiSandbox` adapter & bounded base64 `module_bytes` (`wasi_runtime.rs`), MCP `2026-07-28` non-blocking `HandoffTicket`, zero-polling `HandoffWaitGate`, WASI/desktop-terminal HITL tool wiring, `Arc<SemanticGraph>` `rollback` journal with metadata-only MCP checkpoint summaries (PR #150), `session_handoff` workspace, non-pausable `AuditSink` & `AgentDisclosure`, `RightsPolicyEvaluator` opt-out gate, BYOK vault governance, bounded `browser://` subscriptions, zero production panics (PR #128) | Concrete `rmcp` transport, live CDP WebSocket, HTTP/CLI grounding server (Phase 3) |
| [`browser-migrator`](../crates/browser-migrator/README.md) | `PortableMigrator`, `DesktopProfileScraper` (`desktop-profiles`) | `JsonPortableMigrator`, Argon2id + XChaCha20Poly1305 `EncryptedPortableBundle` (`portable/` submodules), Pure-Rust Netscape HTML & RFC 4180 CSV (`formats`), zero-dependency read-only SQLite 3 B-tree parser (`sqlite_reader/` submodules), `StubDesktopProfileScraper` (`desktop/` submodules) | TOML bundle support, concrete scrapers for top 25–30 browsers, OS keyring decryption with `zeroize` (Phase 5) |
| [`browser-ui`](../crates/browser-ui/README.md) | `UiShell`, `UiHost`, `AccessibilityBridge` | Modularized `shell/` (`HeadlessUiShell`), `layout/` (`ResponsiveLayout` Landscape/Portrait ergonomics), `host/` (`HostBridgeState`, `!Send + !Sync` `HeadlessStubUiHost`), `accessibility/` (`AccessKitBridge` `0.25.2`), `browsing` controls, `safety_prompt` granular pre-auth UI, `ai_inspector` live inspector/rollback, `action_log_ui` segmented log viewer, `HandoffSwitchState`, `GranularSettingsModel`, `InputEvent`, WCAG 2.2 preferences, HiDPI `scale_factor`, and opt-in `gui-wgpu` `WgpuEguiUiHost` (`wgpu_host/` with `egui 0.38`/`wgpu 30`/`winit 0.30`/AccessKit per ADR 0004; PR #125, #130) | GPU web viewport composition via `anyrender_vello`/`blitz-dom` (Phase 4) |
| [`browser-app`](../crates/browser-app/README.md) | — (Composition root) | Modularized `BrowserApp` (`AppHostTarget::{Desktop, Android, Ios}`, `mcp_stdio`; PR #127, #155) consolidating engine & subsystems into `SharedStateOrchestrator<PureRustWebEngine>` with embedded `HostBridgeState`, opt-in `gui-wgpu` persistent `WgpuEguiUiHost` desktop event loop in `src/main.rs` (`--gui`, `--dry-run`, display-server guard; PR #135), opt-in `wasmi 2.0` WASI sandbox wired end-to-end (PR #138), live Pure-Rust MCP `2026-07-28` stdio CLI (`--mcp-stdio`, `--mcp-framing <auto|ndjson|content-length>`, `-h`/`--help`, `stderr`-only diagnostics; PR #155), pre-auth/OAuth vault, AI inspector/rollback, segmented action logs, site describer, translation, format converter, granular capture, browsing controls/drawers, refreshed built-in Modern Web Guidance skills, non-panicking startup, Headless <-> GUI state hot-swap, scoped `clear_browsing_data` / `rotate_session`, desktop-gated `FileAuditSink` & `DesktopOsTerminalRunner`, DPI/font-scale forwarding, WASI/terminal sandbox wiring, `TlsProviderProfile` (ADR 0005) | Live Headless <-> Headful window attach/detach & `anyrender_vello`/`blitz-dom` GPU web viewport composition (Phase 4) |
| [`browser-app-ffi`](../crates/browser-app-ffi/README.md) | — (C-ABI FFI surface) | Modularized (`accessibility`, `handoff`, `lifecycle`, `navigation`, `string_ffi`, `types`, `viewport` private submodules & FFI safety audit; PR #151) opaque `BrowserAppHandle` mobile C-ABI bridge (tabs, viewport/orientation/safe-area, touch/overlay dismissal with accurate target classification in `browser_app_dismiss_overlay`, handoff, pre-auth, WCAG 2.2 `AccessibilitySnapshot`), `FfiStatus` error codes, `std::panic::catch_unwind` FFI guards, checked-in C99 header (`include/browser_app_ffi.h`), 8-target Android/iOS/ARM64 CI cross-check matrix | Concrete Android JNI/Kotlin & iOS Swift host shell wrappers (Phase 5) |

---

## 3. Triple-Mode Shared-State Orchestration

All three operating modes share one in-memory session, tab manager, and web engine backend rather than duplicating browser instances:

1. **Human GUI (`ControlMode::HumanGui`):** Interactive browsing with responsive layouts (`DesktopMultiPane`, `TabletSplitView`, `PhoneCompactSinglePane`). While in `HumanGui`, `HandoffController::can_emit_agent_updates()` returns `false`.
2. **Autonomous AI Agent (`ControlMode::AutonomousAgent` / `ControlMode::Collaborative`):** Drives the shared session through `McpServerInterface` (`navigate`, `noop_probe`, resource subscriptions, elicitation) and `CdpBridge` (`Page.navigate`). Every mutating action computes a deterministic `SemanticGraph` Merkle root hash, emits compact `SemanticDiff` deltas, and feeds `MerkleCircuitBreaker`.
3. **Headless LLM Web Grounding (`ControlMode::HeadlessGrounding`):** Fast, token-efficient extraction via `GroundingEndpoint::ground()` returning structured Markdown, semantic graph nodes, and token-budgeted snapshots (`TokenBudgetFilter`).

### Zero-Token Sleep & Headless <-> GUI Hot-Swap

- **Zero-Token Sleep:** Calling `HandoffController::request_human_intervention(reason)` or `emergency_stop()` transitions the controller to `HandoffState::WaitingForHuman`. `SharedStateOrchestrator` pauses all active `McpResourceSubscription` entries, records a `McpElicitationRequest`, and rejects MCP/CDP/grounding calls with `AgentError::ZeroTokenSleepActive` until `resume_from_human()` is invoked.
- **Hot-Swap:** `BrowserApp::hot_swap_mode(ExecutionMode)` switches between `ExecutionMode::Headless` and `ExecutionMode::Gui` while preserving open tabs (`InMemoryTabManager`) and handoff state. Concrete window attach/detach is planned for Phase 4.

---

## 4. Dual AI Representation & 4-Channel Normalization

- **Semantic Graph & Merkle Diffing (`crates/web-engine/src/semantic/`):** Refactored into focused submodules (`mod.rs`, `aria.rs`, `extract.rs`, `diff.rs`, `registry.rs`) extracting a compact ARIA/DOM `SemanticGraph` with deterministic Merkle hashes (`merkle_root_hash()`), zero-`HashSet` `SemanticDiff` incremental fast paths (PR #149), `TokenBudgetFilter`, and `SetOfMarkOverlay` bounding boxes computed via `taffy` (`crates/web-engine/src/layout.rs`).
- **4-Channel Document Bundle (`crates/file-normalizer/src/bundle.rs`, `html.rs`, `html/extract.rs`):** Normalizes HTML (with deduplicated `llm_compact` and `HtmlNormalizer` projected fast paths; PR #148), plain text, Markdown, Office/ODF/EPUB/archive files (`documents`), PDFs (`pdf`), and OCR text (`ocr`) into a structured bundle with `content.md` plus `images_manifest.json`, `video_manifest.json`, and `audio_manifest.json`, preserving 100% code indentation across fenced Markdown, `<pre>`, `<code>`, CSS `white-space: pre`/`pre-wrap`/`break-spaces`, and monospace web editors (GitHub, Monaco, CodeMirror, Colab).
- **Local BM25 Search (`crates/file-normalizer/src/search.rs`, `slicer.rs`):** Query-only `Bm25Slicer` (PR #148) and `Bm25ChunkIndex` (`tantivy`, gated behind `feature = "search"`) slice large Markdown documents into bounded chunks so agents can query relevant sections without overflowing LLM context windows.

---

## 5. Architectural Modules & Memory-Safety Invariants (PR #52–#155)

All core, engine, UI, migration, orchestration, and application crates (`browser-core`, `web-engine`, `browser-migrator`, `browser-ui`, `agent-mcp`, `browser-app`) enforce `#![forbid(unsafe_code)]` at the workspace/crate root on Rust 2024 (`1.100.1`). Only `browser-app-ffi` uses minimal `unsafe` code at its validated C-ABI boundary. Oversized monolithic modules across all **9 of 9** workspace crates — `browser-core` (`action_log/`, `authorization/`, `browsing/`, `rights/`, `sandbox/`), `web-engine` (`backend/`, `capture/`, `dom/`, `recorder/`, `semantic/`, `translation/`, `wasm/`), `file-normalizer` (`video/`, `converter/`), `media-describer` (`site_description/`), `agent-mcp` (`async_orchestrator/`, `governance_core/`, `multi_agent_bridge/`, `orchestrator/`, `protocol/`), `browser-migrator` (`desktop/`, `portable/`, `sqlite_reader/`), `browser-ui` (`accessibility/`, `host/`, `layout/`, `shell/`, `wgpu_host/`), `browser-app` (`lib.rs` submodules + `mcp_stdio.rs`), and `browser-app-ffi` (`accessibility`, `handoff`, `lifecycle`, `navigation`, `string_ffi`, `types`, `viewport` private submodules; PR #151) — have been modularized to `<1,000` production lines per module with zero production `.unwrap()`/`.expect()`/`panic!()` while preserving all public APIs (PR #111, #122, #124, #126, #127, #128, #130, #131, #134, #151).

- **`browser_core::{audit, vault, sandbox/, rights/, authorization/, action_log/, browsing/, builtin_skills, tab}` (`#![forbid(unsafe_code)]`):**
  - `audit`: Non-pausable `AuditSink` / `InMemoryAuditSink`, `ActorIdentity`, `AgentDisclosure`, and `redact_sensitive_text` so compliance records continue during Zero-Token Sleep without leaking secrets.
  - `vault`: Zero-on-drop `SecretApiKey` (redacted `Debug`, no `Serialize`/`Deserialize`/`Clone`/`Display`), `ApiKeyVault`, `ZeroizingMemoryVault`, and fail-closed `TaintGuardedVault`.
  - `authorization/` (`mod.rs`, `oauth_vault.rs`, `risk.rs`, `store.rs`, `tests.rs`): Granular pre-authorization policies, risk/trust scoring, and agent OAuth/cookie vault storage (PR #126).
  - `action_log/` (`mod.rs`, `types.rs`, `store.rs`, `analyzer.rs`, `serialization.rs`, `tests.rs`): Segmented browser action logs, analyzer, and JSON/NDJSON export/import (PR #126).
  - `browsing/` (`mod.rs`, `bookmarks.rs`, `history.rs`, `downloads.rs`, `tests.rs`) & `tab`: Per-tab navigation history stack (`tab.rs`), `BookmarkStore`, `BrowsingHistoryStore` (with query secret redaction), and `DownloadRegistry` with `sanitize_download_filename` hardened against Unicode bidi overrides, zero-width spoofing, and dotfile/traversal attacks (PR #102, #110, #126).
  - `builtin_skills`: 3 refreshed built-in `"Modern Web Guidance"` `SKILL.md` profiles (`modern-web-guidance-human`, `modern-web-guidance-agent`, `modern-web-guidance-llm`) reflecting the full browser toolset through PR #135 (PR #137).
  - `sandbox/` (`mod.rs`, `policy.rs`, `wasi.rs`, `terminal.rs`, `tests.rs`): Deterministic `WasiSandbox` / `PolicyCheckingWasiSandbox` (fuel, memory, timeout, virtual directory bounds) and desktop-gated `TerminalBackend` (`DisabledTerminalBackend` by default, `PolicyCheckingTerminalBackend` requiring `TerminalApprovalToken` from human approval; PR #126).
  - `rights/` (`mod.rs`, `policy.rs`, `evaluator.rs`, `tests.rs`): Zero-FFI RFC 9309 `robots.txt` and W3C `tdmrep.json` / `X-Robots-Tag` / HTML `<meta>` `RightsPolicyEvaluator` (PR #126).
- **`web_engine::{render, recorder/, capture/, dom/, translation/, wasm/, js, backend/, semantic/}` (`#![forbid(unsafe_code)]`):**
  - `render`, `recorder/`, `capture/`: GPU-free Pure-Rust CPU PNG screenshot & Set-of-Mark rasterizer, modularized viewport video recorder (`config.rs`, `encode.rs`, `session.rs`), and modularized granular screenshot/video capture (`geometry.rs`, `pipeline.rs`, `requests.rs`; PR #131).
  - `dom/`: Modularized `html5ever` DOM parser, Pure-Rust CSS `@media` query parser & live responsive/WCAG 2.2 cascade (`css.rs`, `media.rs`, `parser.rs`, `style.rs`; PR #131, #140, #147).
  - `translation/`: Modularized 100% Pure-Rust web page translation engine (`cache.rs`, `engine.rs`, `language.rs`, `text.rs`, `translator.rs`; PR #131).
  - `wasm/`: Modularized pluggable `WasmRuntime` trait (`binary.rs`, `runtime.rs`), Pure-Rust `wasmi 2.0` interpreter backend (`WasmiRuntime`) reporting deterministic `WasmExecutionReport::fuel_consumed` (PR #116, #131; `wasmtime`/`wasmtime-wasi` banned), and iOS W^X-safe `ValidatingWasmRuntime` (zero JIT, zero `dep:cc`).
  - `js`: Persistent `BoaJsRuntime` isolated on a dedicated worker thread with per-page realm reset.
  - `backend/` (`mod.rs`, `pure_rust.rs`, `mock.rs`, `async_adapter.rs`, `policy.rs`, `tests.rs`): Runtime-agnostic `AsyncWebEngineBackend` and per-tab `WebEngineFactory` (`AsyncPureRustWebEngineFactory`, `AsyncMockWebEngineFactory`).
  - `semantic/` (`mod.rs`, `aria.rs`, `extract.rs`, `diff.rs`, `registry.rs`, `tests.rs`): ARIA/DOM semantic extraction, deterministic Merkle hashing, zero-`HashSet` incremental diffing (PR #149), and element registry.
- **`file_normalizer::{bundle, html/, slicer, converter/, video/}` & `media_describer::site_description/`:**
  - `bundle`, `html/` (`html.rs`, `html/extract.rs`), `slicer`: Deduplicated `llm_compact`, `HtmlNormalizer` projected fast paths, and query-only `Bm25Slicer` (PR #148).
  - `converter/` (`mod.rs`, `types.rs`, `text.rs`, `structured.rs`, `image.rs`, `video_audio.rs`, `fallback.rs`, `tests.rs`): Pure-Rust bidirectional media format converter modularized with production panic sites removed across `converter/` and `html.rs` (PR #124).
  - `video/` (`mod.rs`, `mp4.rs`, `ebml.rs`, `manifest.rs`, `normalizer.rs`, `helpers.rs`, `tests.rs`): Pure-Rust MP4/EBML container parsing and video channel normalization.
  - `site_description/` (`mod.rs`, `describer.rs`, `types.rs`, `tests.rs`): Modularized functional and visual site text description with mandatory taint provenance (PR #134).
- **`browser_migrator::{desktop/, portable/, sqlite_reader/, formats}` (`#![forbid(unsafe_code)]`):**
  - `portable/` (`mod.rs`, `types.rs`, `crypto.rs`, `tests.rs`): `JsonPortableMigrator` and Argon2id + XChaCha20Poly1305 `EncryptedPortableBundle` (PR #122).
  - `sqlite_reader/` (`mod.rs`, `types.rs`, `btree.rs`, `record.rs`, `extractors.rs`, `tests.rs`): Zero-dependency read-only SQLite 3 B-tree page & record parser (PR #122).
  - `desktop/` (`mod.rs`, `authorization.rs`, `path_policy.rs`, `scraper.rs`, `tests.rs`): Feature-gated (`desktop-profiles`) desktop profile authorization, path policy, and scraper scaffolding (PR #122).
- **`browser_ui::{host/, wgpu_host/, shell/, layout/, accessibility/, browsing, safety_prompt, ai_inspector, action_log_ui}` (`#![forbid(unsafe_code)]`):**
  - `host/` (`mod.rs`, `bridge.rs`, `stub.rs`, `tests.rs`): Splits thread-safe `HostBridgeState` (`Send + Sync`) from main-thread-only `!Send + !Sync` `UiHost` (`HeadlessStubUiHost`), preventing `winit::EventLoop` re-creation panics across repeated `Headless <-> Gui` hot-swaps ([ADR 0004](./adr/0004-gui-gpu-stack-alignment.md); PR #130).
  - `wgpu_host/` (`mod.rs`, `chrome.rs`, `drawers.rs`, `viewport.rs`, `accessibility.rs`, `tests.rs`; opt-in `feature = "gui-wgpu"`): Main-thread `!Send + !Sync` `WgpuEguiUiHost` integrating `egui 0.38` (without `default_fonts`; PR #132), `wgpu 30`, `winit 0.30`, and `AccessKit 0.25.2` (`accesskit_winit`) with desktop multi-pane chrome, drawers, GPU texture/CPU RGBA viewport binding, and AccessKit forwarding (PR #125).
  - `accessibility/` (`mod.rs`, `accesskit_bridge.rs`, `bridge.rs`, `focus.rs`, `tab_tree.rs`, `viewport.rs`, `tests.rs`): Unified AccessKit `0.25.2` chrome + viewport tree bridge (`AccessKitBridge`), focus-boundary traversal, and WCAG 2.2 preferences (`prefers_reduced_motion`, `font_scale`, BCP 47 `lang`).
  - `shell/` (`mod.rs`, `drawers.rs`, `input_routing.rs`, `state.rs`, `tests.rs`), `layout/` (`mod.rs`, `orientation.rs`, `regions.rs`, `tests.rs`), `browsing`, `safety_prompt`, `ai_inspector`, `action_log_ui`: Human browser UX/UI controls, granular pre-auth prompts, live AI inspector/rollback, segmented action log viewer, and Landscape/Portrait responsive ergonomics verified by an adversarial UX/WCAG 2.2 suite (PR #99, #118, #130).
- **`agent_mcp::{governance_core/, orchestrator/, async_orchestrator/, multi_agent_bridge/, protocol/, stdio_transport, wasi_runtime, handoff_gate, rollback, session_handoff}` (`#![forbid(unsafe_code)]`):**
  - `governance_core/` (`mod.rs`, `audit.rs`, `core.rs`, `dispatch.rs`, `handlers.rs`, `parsing.rs`, `pipeline.rs`, `policy.rs`, `services.rs`): Sans-I/O `GovernanceCore` shared by `SharedStateOrchestrator` (`orchestrator/`) and `AsyncSharedStateOrchestrator` (`async_orchestrator/`) for 100% governance parity, consolidation accessors, default built-in Modern Web Guidance skills seeding, and zero production panics (PR #109, #112, #128).
  - `stdio_transport` & `protocol/` (`mod.rs`, `cdp.rs`, `grounding.rs`, `jsonrpc.rs`, `mcp.rs`, `sync_adapter.rs`, `tool_catalog.rs`, `tests.rs`): Pure-Rust zero-dependency JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server (`stdio_transport.rs`; PR #141), wire codec/dispatcher (`jsonrpc.rs`, `tool_catalog.rs`; PR #143), CDP/grounding protocol definitions, and `session_handoff` workspace with action-log / pre-authorization MCP wiring (PR #128).
  - `wasi_runtime`: `WasmiWasiSandbox` adapter bridging `web_engine::WasmiRuntime` to `browser_core::WasiSandbox`, fail-closed `UnavailableWasiSandbox` fallback, and bounded canonical RFC 4648 base64 decoder (`decode_base64_bounded`) for MCP `run_wasi_tool` `module_bytes` payloads (PR #121).
  - `handoff_gate`: Runtime-agnostic, cancellation-safe, zero-polling `HandoffWaitGate` backed solely by `std::sync::Mutex` and `std::task::Waker`.
  - `async_orchestrator/` (`mod.rs`, `handoff.rs`, `subsystems.rs`, `tools.rs`, `traits.rs`, `tests.rs`): Per-tab `AsyncSharedStateOrchestrator` pairing `WebEngineFactory` with isolated `AsyncTabSession` entries (`StoragePartitionId`, `HandoffController`, `HandoffWaitGate`, `MerkleCircuitBreaker`; PR #128).
  - `rollback`: Step-by-step action checkpointing (`Arc<SemanticGraph>`) and human-directed rollback journal with metadata-only MCP checkpoint summaries (PR #150).
  - `multi_agent_bridge/` (`mod.rs`, `bridge.rs`, `types.rs`, `tests.rs`): Multi-agent & non-agentic LLM bridge with live human inspection (PR #128).
- **`browser_app::{bootstrap, navigation, handoff_ui, accessibility_bridge, privacy_migration, sandbox_terminal, audit_file, terminal_runner, tls_policy, pre_auth, ai_inspector, action_log, subsystems, browsing, mcp_stdio, main}` (`#![forbid(unsafe_code)]`):**
  - Modularized `lib.rs` into focused private submodules (PR #127), consolidating engine and subsystem state into `SharedStateOrchestrator<PureRustWebEngine>` (PR #119), embedding/wiring `HostBridgeState` for main-thread ADR 0004 host integration (PR #123), and wiring the opt-in `wasmi 2.0` WASI sandbox end-to-end (`bootstrap.rs`, `sandbox_terminal.rs`; PR #138), alongside end-to-end wiring for pre-auth/OAuth vault, AI inspector/rollback, segmented action logs, site describer, translation, format converter, granular capture, core browsing controls/drawers, built-in Modern Web Guidance skills, and non-panicking startup (PR #106, #113).
  - `mcp_stdio.rs` & `main.rs`: Wires `agent_mcp::StdioMcpServer` directly against `BrowserApp::orchestrator_mut()` via `BrowserApp::serve_mcp_stdio` (`parse_mcp_framing`, `default_mcp_stdio_config`), exposing `--mcp-stdio`, `--mcp-framing <auto|ndjson|content-length>`, `--gui`, `--headless`, `--dry-run`, and `-h`/`--help` with `stderr`-only diagnostics in `--mcp-stdio` mode (PR #155). Under `feature = "gui-wgpu"`, runs the persistent main-thread `WgpuEguiUiHost` desktop event loop (`egui 0.38` + `wgpu 30` + `winit 0.30` + `AccessKit 0.25`) with display-server detection, `HostBridgeState` command draining, and `ChromeRenderAction` -> `BrowserApp` synchronization (PR #135).
  - `audit_file`: Desktop-gated (`feature = "desktop-profiles"`) append-only JSONL `FileAuditSink`.
  - `terminal_runner`: Desktop-gated `DesktopOsTerminalRunner` requiring human-minted `TerminalApprovalToken`.
  - `tls_policy`: Runtime `TlsProviderProfile` governance defaulting to `PureRustOfflineDefault` and enforcing the decoupled `rustls-no-provider` seam ([ADR 0005](./adr/0005-tls-crypto-provider-policy.md)).
- **`browser-app-ffi` (Modularized Panic-Safe C-ABI Boundary):**
  - Modularized `lib.rs` into 7 focused private submodules (`accessibility`, `handoff`, `lifecycle`, `navigation`, `string_ffi`, `types`, `viewport`) with an FFI safety audit (PR #151), exposing `BrowserAppHandle` and C99 header `include/browser_app_ffi.h` covering tabs, viewport/orientation/safe-area, touch/overlay dismissal (with accurate target classification in `browser_app_dismiss_overlay`), handoff, pre-auth, and WCAG 2.2 `AccessibilitySnapshot` (PR #101, #115); every `extern "C"` entrypoint validates pointers and enum discriminants, catches Rust panics via `std::panic::catch_unwind`, and returns explicit `FfiStatus` codes.

---

## 6. Module Ownership Summary

- **Core policies, audit, vault, sandbox & rights:** [`crates/browser-core/`](../crates/browser-core/README.md)
- **Web parsing, layout, worker-thread JS, CPU render, Wasm & semantic diffing:** [`crates/web-engine/`](../crates/web-engine/README.md)
- **4-channel normalization, indentation preservation & BM25 indexing:** [`crates/file-normalizer/`](../crates/file-normalizer/README.md)
- **Multimodal media description boundary:** [`crates/media-describer/`](../crates/media-describer/README.md)
- **Sync & async per-tab MCP / CDP / Grounding orchestration:** [`crates/agent-mcp/`](../crates/agent-mcp/README.md)
- **Cross-platform SQLite/HTML/CSV/encrypted migration & desktop scrapers:** [`crates/browser-migrator/`](../crates/browser-migrator/README.md)
- **Responsive UI layout, AccessKit bridge, input & main-thread `UiHost`:** [`crates/browser-ui/`](../crates/browser-ui/README.md)
- **Application assembly, `FileAuditSink`, TLS policy & host embedding:** [`crates/browser-app/`](../crates/browser-app/README.md)
- **Panic-safe C-ABI FFI bridge for Desktop, Android & iOS:** [`crates/browser-app-ffi/`](../crates/browser-app-ffi/README.md)

See [`docs/adr/0001-pure-rust-workspace-boundaries.md`](./adr/0001-pure-rust-workspace-boundaries.md) for workspace boundary rationale, [`docs/adr/0002-four-channel-bundle-contract.md`](./adr/0002-four-channel-bundle-contract.md) for the 4-channel bundle contract, [`docs/adr/0003-pure-rust-policy-and-exception-registry.md`](./adr/0003-pure-rust-policy-and-exception-registry.md) for canonical Pure-Rust/`deny.toml` policy, [`docs/adr/0004-gui-gpu-stack-alignment.md`](./adr/0004-gui-gpu-stack-alignment.md) for GPU/GUI stack alignment and main-thread `UiHost`, [`docs/adr/0005-tls-crypto-provider-policy.md`](./adr/0005-tls-crypto-provider-policy.md) for Pure-Rust TLS provider governance, and [`repo-state.json`](../repo-state.json) for the machine-readable workspace manifest.
