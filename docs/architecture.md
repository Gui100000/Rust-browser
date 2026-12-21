# Architecture Overview

**Rust-browser** is a **100% Pure Rust** AI-native hybrid browser built around a single shared-state core that serves three operating modes—**Human GUI**, **Autonomous MCP/CDP Agent**, and **Headless LLM Web Grounding**—across **Desktop, Tablet, and Phone** form factors.

> **Implementation Status:** Phases 1–2 are implemented on `main`, and Phases 3–5 core foundations are merged across all **9** workspace crates on Rust 2024 (`1.100.1`): `<1,000`-line modularization, zero prod panics, zero-dep Pure-Rust `tools/repo-tool`, opt-in `web-engine/net` & `vello_cpu`+`parley` CSS, live stdio/HTTP MCP & CDP WS CLI, opt-in `rmcp-transport`, `gui-wgpu` + AccessKit, and `browser-app-ffi` + Android shell (see [`CHANGELOG.md`](../CHANGELOG.md) for PR history).
>
> `anyrender_vello`/`blitz-dom` GPU web viewport rendering, full desktop profile scrapers, iOS Swift/VoiceOver host shell wrapper, and Phase 6 local ML remain behind clean trait boundaries per [`docs/roadmap.md`](./roadmap.md).

---

## 1. 9-Crate Workspace Dependency DAG

The workspace defined in [`Cargo.toml`](../Cargo.toml) is a strict **Directed Acyclic Graph (DAG)** with zero circular dependencies, continuously verified by [`tools/repo-tool`](../tools/repo-tool/Cargo.toml) (`check-docs-sync`):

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

| Crate | Core Trait(s) | Implemented on `main` | Planned (Phases 3–6) |
| --- | --- | --- | --- |
| [`browser-core`](../crates/browser-core/README.md) | `TabManager`, `TaintFirewall`, `AntiLoopCircuitBreaker`, `AuditSink`, `ApiKeyVault`, `WasiSandbox`, `TerminalBackend`, `RightsOriginFetcher` | `InMemoryTabManager`, `tab_context`, `url_policy`, `browsing/`, `DefaultTaintFirewall`, `MerkleCircuitBreaker`, `HandoffController`, `audit`, `vault`, `redb`/`os_keyring`, `authorization/`, `action_log/`, `builtin_skills`, `sandbox/`, `rights/`, `updater` | Persistent cookie/storage (Ph 3–4) |
| [`web-engine`](../crates/web-engine/README.md) | `WebEngineBackend`, `AsyncWebEngineBackend`, `WebEngineFactory`, `JsRuntime`, `ScreenshotRenderer`, `WasmRuntime`, `ContentBlocker` | `PureRustWebEngine`, `AsyncPureRustWebEngine`, SSRF policy, opt-in `net/` (`rustls`, Brotli), `dom/` CSS/`@media`, `taffy`, `BoaJsRuntime`/`SubprocessJsRuntime`, CPU & `vello_cpu`+`parley`, `recorder/`, `capture/`, `translation/`, `wasmi 2.0`, `adblock`, `semantic/` | GPU viewport (`anyrender_vello`) |
| [`file-normalizer`](../crates/file-normalizer/README.md) | `DocumentNormalizer`, `OcrTranscriber` | `PlainTextNormalizer`, `HtmlNormalizer`, `exact_copy.rs`, `UniversalNormalizer`, `video/`, `converter/` (incl. opt-in `Symphonia 0.6`), `PostCaptureMediaEditor` (`media_editor/`), `FileMetadataInspector` (`metadata/`), opt-in `yolowdoc`/`yolowpdf`/`ocrs`, `Bm25Slicer` & `Bm25ChunkIndex` (`tantivy`) | Streaming download pipeline integration with live browser tabs (Phase 3–4) |
| [`media-describer`](../crates/media-describer/README.md) | `MediaDescriber` | `MetadataFallbackDescriber`, modularized functional + visual `site_description/` with taint provenance, opt-in `ocrs`/`candle` feature parity | Full offline multimodal VLM/Whisper weights via `candle` + `symphonia` (Phase 6) |
| [`agent-mcp`](../crates/agent-mcp/README.md) | `McpServerInterface`, `CdpBridge`, `GroundingEndpoint` | Sans-I/O `governance_core/`, `orchestrator/`, `async_orchestrator/`, `multi_agent_bridge/`, `protocol/`, `stdio_transport`, loopback `http_transport/` & `cdp_server/`, opt-in `rmcp-transport` (`rmcp 3.16`), `WasmiWasiSandbox`, `HandoffWaitGate`, `rollback`, `session_handoff` | Expanded multi-transport grounding integrations (Phase 3–4) |
| [`browser-migrator`](../crates/browser-migrator/README.md) | `PortableMigrator`, `DesktopProfileScraper` | `JsonPortableMigrator`, Argon2id+XChaCha20Poly1305 `EncryptedPortableBundle` (`portable/`), Netscape HTML/CSV (`formats`), zero-dep SQLite 3 B-tree reader (`sqlite_reader/` + `sqlparser`/WAL), `desktop/` scraper scaffolding | TOML bundles, scrapers for top 25–30 browsers, OS keyring decryption with `zeroize` (Phase 5) |
| [`browser-ui`](../crates/browser-ui/README.md) | `UiShell`, `UiHost`, `AccessibilityBridge` | `shell/`, `layout/`, `host/` (`HostBridgeState`, `HeadlessStubUiHost`), `accessibility/` (`AccessKitBridge` `0.25.2`), `browsing`, `safety_prompt/`, `tab_context_ui`, `translation_ui`, `ai_inspector`, `action_log_ui`, `GranularSettingsModel`, opt-in `gui-wgpu` `WgpuEguiUiHost` | GPU web viewport composition via `anyrender_vello`/`blitz-dom` (Phase 4) |
| [`browser-app`](../crates/browser-app/README.md) | — (Composition root) | `BrowserApp` (`SharedStateOrchestrator`, `HostBridgeState`, `live_session`), `--mcp-stdio`, `--mcp-http`, `--remote-debugging-port`, `--terminal-workdir`, opt-in `net`/`persistence`/`desktop-keyring`/`media`/`updater`/`gui-wgpu`/`wasmi`/`rmcp-transport`, `FileAuditSink`, `DesktopOsTerminalRunner` | GPU viewport composition & live window attach/detach polish (Phase 4) |
| [`browser-app-ffi`](../crates/browser-app-ffi/README.md) | — (C-ABI FFI surface) | Panic-safe `BrowserAppHandle` C-ABI bridge (`include/browser_app_ffi.h`) for tabs, viewport/safe-area, overlays, handoff, pre-auth, dual context, translation, WCAG 2.2 `AccessibilitySnapshot`, `@media`, and assistive actions; plus `android/` `arm64-v8a` APK shell | iOS Swift/VoiceOver host shell wrapper & Play/App Store signing (Phase 5) |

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

- **Semantic Graph & Merkle Diffing (`crates/web-engine/src/semantic/`):** Refactored into focused submodules (`mod.rs`, `aria.rs`, `extract.rs`, `diff.rs`, `registry.rs`) extracting a compact ARIA/DOM `SemanticGraph` with deterministic Merkle hashes (`merkle_root_hash()`), zero-`HashSet` `SemanticDiff` incremental fast paths, `TokenBudgetFilter`, and `SetOfMarkOverlay` bounding boxes computed via `taffy` (`crates/web-engine/src/layout.rs`).
- **4-Channel Document Bundle (`crates/file-normalizer/src/{bundle.rs,html.rs,html/extract.rs}`):** Normalizes HTML (deduplicated `llm_compact` and `HtmlNormalizer` projected fast paths), plain text, Markdown, Office/ODF/EPUB/archive files (`documents`), PDFs (`pdf`), and OCR text (`ocr`) into `content.md` plus `images_manifest.json`, `video_manifest.json`, and `audio_manifest.json`.
  - Preserves 100% code indentation across fenced Markdown, `<pre>`, `<code>`, CSS `white-space: pre`/`pre-wrap`/`break-spaces`, and monospace web editors (GitHub, Monaco, CodeMirror, Colab).
- **Exact Copy & >10k Auto-Export (`crates/file-normalizer/src/exact_copy.rs`):** Extracts exact DOM/HTML/text selections with 100% indentation preservation, explicit non-rendering character markers (`annotate_non_rendering_chars`), and automatic untruncated artifact export above `MAX_INLINE_AGENT_COPY_CHARS` (`10,000` chars) via `AgentCopyPayload`.
- **Local BM25 Search (`crates/file-normalizer/src/search.rs`, `slicer.rs`):** Query-only `Bm25Slicer` and `Bm25ChunkIndex` (`tantivy`, gated behind `feature = "search"`) slice large Markdown documents into bounded chunks so agents can query relevant sections without overflowing LLM context windows.

---

## 5. Architectural Modules & Memory-Safety Invariants

All core, engine, UI, migration, orchestration, and application crates (`browser-core`, `web-engine`, `browser-migrator`, `browser-ui`, `agent-mcp`, `browser-app`) enforce `#![forbid(unsafe_code)]` at the workspace/crate root on Rust 2024 (`1.100.1`). Only `browser-app-ffi` uses minimal `unsafe` code at its validated C-ABI boundary.

All **9 of 9** workspace crates are modularized to `<1,000` production lines per module with zero production `.unwrap()`/`.expect()`/`panic!()` while preserving all public APIs:

- **`browser-core` (`#![forbid(unsafe_code)]`):**
  - `audit`: Non-pausable `AuditSink` / `InMemoryAuditSink`, `ActorIdentity`, `AgentDisclosure`, and `redact_sensitive_text` so compliance records continue during Zero-Token Sleep without leaking secrets.
  - `vault`: Zero-on-drop `SecretApiKey` (redacted `Debug`, no `Serialize`/`Deserialize`/`Clone`/`Display`), `ApiKeyVault`, `ZeroizingMemoryVault`, and fail-closed `TaintGuardedVault`.
  - `authorization/`: Granular pre-authorization policies, risk/trust scoring, agent OAuth/cookie vault storage, and bidirectional 1,000-char sanitized authorization messages (`MAX_AUTH_MESSAGE_CHARS`, `AuthorizationRequest`, `HumanAuthorizationResponse`).
  - `tab_context`: Per-tab dual/secondary context isolation (`TabContextRegistry`, `SecondaryTabContext`, `TabContextMode::DualIsolated` default ON, explicit `UnifiedSharedRiskAck`, selective copy audit, and un-bypassable terminal sandbox/HITL).
  - `url_policy`: Hardened IPv6 SSRF classifier blocking NAT64, SIIT, 6to4, Teredo, discard-only, documentation, benchmarking, and deprecated site-local ranges alongside private/loopback/link-local addresses.
  - `action_log/`: Segmented browser action logs with single-pass query paths, analyzer, and JSON/NDJSON export/import.
  - `browsing/` & `tab`: Per-tab navigation history stack (`tab.rs`), `BookmarkStore`, `BrowsingHistoryStore` (with query secret redaction), and `DownloadRegistry` with `sanitize_download_filename` hardened against Unicode bidi overrides, zero-width spoofing, and dotfile/traversal attacks.
  - `builtin_skills`: 3 `v3.0.0` built-in `"Modern Web Guidance"` `SKILL.md` profiles (`modern-web-guidance-human`, `modern-web-guidance-agent`, `modern-web-guidance-llm`) reflecting the full browser toolset.
  - `sandbox/`: Deterministic `WasiSandbox` / `PolicyCheckingWasiSandbox` (fuel, memory, timeout, virtual directory bounds) and desktop-gated `TerminalBackend` (`DisabledTerminalBackend` by default, `PolicyCheckingTerminalBackend` requiring human-minted `TerminalApprovalToken`).
  - `rights/`: Zero-FFI RFC 9309 `robots.txt` and W3C `tdmrep.json` / `X-Robots-Tag` / HTML `<meta>` `RightsPolicyEvaluator`.
- **`web-engine` (`#![forbid(unsafe_code)]`):**
  - `net/` (opt-in `feature = "net"`): 100% Pure-Rust HTTP/1.1 & HTTPS transport layer (`rustls 0.23` + `rustls-rustcrypto` + `webpki-roots`), SSRF/DNS-rebinding protection, HTTP POST/cookies/keep-alive pool, bounded `miniz_oxide` + `brotli-decompressor` decompression, and `encoding_rs` charset-aware HTML decoding.
  - `render/`, `recorder/`, `capture/`: GPU-free CPU PNG & Set-of-Mark rasterizer (`miniz_oxide` PNG codec + static-frame deduplication), opt-in `vello_cpu` + `parley` `vector-render` rasterizer painting real CSS visual styling, modularized viewport video recorder, and granular screenshot/video capture.
  - `dom/`: Modularized `html5ever` DOM parser, `muskitty-css-parser`, Pure-Rust CSS `@media` query parser, and computed visual style values (`css.rs`, `media.rs`, `parser.rs`, `style.rs`, `values.rs`).
  - `translation/`: Modularized 100% Pure-Rust web page translation engine (`cache.rs`, `engine.rs`, `language.rs`, `text.rs`, `translator.rs`) with `AgentTranslationOverride` and `AuthorizedAgentTranslationOverride` provenance.
  - `wasm/`: Pluggable `WasmRuntime` trait, Pure-Rust `wasmi 2.0` interpreter (`WasmiRuntime`) reporting deterministic `WasmExecutionReport::fuel_consumed` (`wasmtime`/`wasmtime-wasi` banned), and iOS W^X-safe `ValidatingWasmRuntime` (zero JIT, zero `dep:cc`).
  - `js`: Persistent `BoaJsRuntime` isolated on a dedicated worker thread with per-page realm reset, plus optional `SubprocessJsRuntime` isolation.
  - `backend/`: Runtime-agnostic `AsyncWebEngineBackend`, per-tab `WebEngineFactory`, and hardened IPv6 SSRF URL policy enforcement in `policy.rs`.
  - `semantic/`: ARIA/DOM semantic extraction with inherited HTML `lang`, W3C AccName, `aria-describedby`, deterministic Merkle hashing, zero-`HashSet` incremental diffing, and element registry.
- **`file-normalizer` & `media-describer`:**
  - `bundle`, `html/`, `slicer`: Deduplicated `llm_compact`, `HtmlNormalizer` projected fast paths, and query-only `Bm25Slicer`.
  - `converter/`: Pure-Rust bidirectional media format converter (`image`, `hound`, `ammonia`, `csv`, opt-in `Symphonia 0.6` audio) with zero production panics.
  - `media_editor/` & `metadata/`: Zero-new-dep `PostCaptureMediaEditor` (zoom/crop, resize, FPS retiming, universal export) and `FileMetadataInspector` (magic-byte format spoofing detection, SHA-256 digests, bounded/redacted embedded metadata).
  - `video/`: Pure-Rust MP4/EBML container parsing and video channel normalization.
  - `media_describer::site_description/`: Modularized functional and visual site text description with mandatory taint provenance.
- **`browser-migrator` (`#![forbid(unsafe_code)]`):**
  - `portable/`: `JsonPortableMigrator` and Argon2id + XChaCha20Poly1305 `EncryptedPortableBundle`.
  - `sqlite_reader/`: Zero-dependency read-only SQLite 3 B-tree page & record parser with `sqlparser` DDL and WAL support.
  - `desktop/`: Feature-gated (`desktop-profiles`) desktop profile authorization, path policy, and scraper scaffolding.
- **`browser-ui` (`#![forbid(unsafe_code)]`):**
  - `host/`: Splits thread-safe `HostBridgeState` (`Send + Sync`) from main-thread-only `!Send + !Sync` `UiHost` (`HeadlessStubUiHost`), preventing `winit::EventLoop` re-creation panics across repeated `Headless <-> Gui` hot-swaps ([ADR 0004](./adr/0004-gui-gpu-stack-alignment.md)).
  - `wgpu_host/` (opt-in `feature = "gui-wgpu"`): Main-thread `!Send + !Sync` `WgpuEguiUiHost` integrating `egui 0.38`, `wgpu 30`, `winit 0.30`, and `AccessKit 0.25.2` (`accesskit_winit`) with multi-pane chrome, drawers, dual tab context & 1,000-char auth panels, live chrome bounds, `WindowEvent`/`ActionRequested` forwarding, and a keyboard/focus router.
  - `accessibility/`: Unified AccessKit `0.25.2` chrome + viewport tree bridge (`AccessKitBridge`, `NodeId(1..=32)`), focus-boundary traversal, and WCAG 2.2 preferences (`prefers_reduced_motion`, `font_scale`, BCP 47 `lang`).
  - `shell/`, `layout/`, `browsing`, `safety_prompt/`, `tab_context_ui`, `translation_ui`, `ai_inspector`, `action_log_ui`: Human browser UX/UI controls, granular pre-auth prompts, dual tab context UI, translation & chat moderation controls, live AI inspector/rollback, segmented action log viewer, and Landscape/Portrait responsive ergonomics.
- **`agent-mcp` (`#![forbid(unsafe_code)]`):**
  - `governance_core/`: Sans-I/O `GovernanceCore` shared by `SharedStateOrchestrator` (`orchestrator/`) and `AsyncSharedStateOrchestrator` (`async_orchestrator/`) for 100% governance parity, per-tab `TabContextRegistry`, bidirectional 1,000-char auth messages, translation overrides, exact-copy `>10k` auto-export, and default Modern Web Guidance skills seeding.
  - `stdio_transport`, `http_transport/`, `cdp_server/`, `rmcp_transport`, & `protocol/`: Pure-Rust JSON-RPC 2.0 / MCP `2026-07-28` stdio server (fail-closed `max_trust_level` ceiling & spoofed `ActorIdentity::Human` stripping), loopback Streamable-HTTP MCP & RFC 6455 CDP WebSocket servers, opt-in `rmcp 3.16` transport shell, and fail-closed `session_handoff` (`v3.0.0` `LOOPED_AGENT_HANDOFF_SKILL_MD`).
  - `wasi_runtime`: `WasmiWasiSandbox` adapter bridging `web_engine::WasmiRuntime` to `browser_core::WasiSandbox`, fail-closed `UnavailableWasiSandbox` fallback, and bounded canonical RFC 4648 base64 decoder (`decode_base64_bounded`) for MCP `run_wasi_tool` payloads.
  - `handoff_gate`: Runtime-agnostic, cancellation-safe, zero-polling `HandoffWaitGate` backed solely by `std::sync::Mutex` and `std::task::Waker`.
  - `async_orchestrator/`: Per-tab `AsyncSharedStateOrchestrator` pairing `WebEngineFactory` with isolated `AsyncTabSession` entries (`StoragePartitionId`, `HandoffController`, `HandoffWaitGate`, `MerkleCircuitBreaker`).
  - `rollback`: Step-by-step action checkpointing (`Arc<SemanticGraph>`) and human-directed rollback journal with metadata-only MCP checkpoint summaries.
  - `multi_agent_bridge/`: Multi-agent & non-agentic LLM bridge with live human inspection, text-only chat controls, 10,000-char cap, 1 msg/sec rate limit, spam bans, caller trust clamping, `UserDirect`-only Human gates, `ActorIdentity` sender binding, and secret/bidi sanitization.
- **`browser-app` (`#![forbid(unsafe_code)]`):**
  - Consolidates engine and subsystem state into `SharedStateOrchestrator<PureRustWebEngine>` with `HostBridgeState`, unified `live_session`, `wasmi 2.0` WASI sandbox, dual tab context, 1,000-char auth messages, moderation, translation overrides, exact copy, pre-auth/OAuth, action logs, and non-panicking startup.
  - `mcp_stdio.rs`, `live_transports.rs`, `tab_manager.rs`, `vault.rs`, `tls_policy.rs`, & `main.rs`: Expose `--mcp-stdio`, `--mcp-http`, `--remote-debugging-port`, `--terminal-workdir` (hardened against `..` traversal and Unicode bidi/control chars), `--gui`/`--headless`/`--dry-run`, plus opt-in `gui-wgpu`, `net` (ADR 0005 fail-closed runtime TLS guard), `persistence`, `desktop-keyring`, `media`, `updater`, and `rmcp-transport`.
  - `audit_file` & `terminal_runner`: Desktop-gated (`feature = "desktop-profiles"`) append-only JSONL `FileAuditSink` and `DesktopOsTerminalRunner` requiring human-minted `TerminalApprovalToken` and rejecting `..` traversal or Unicode bidi/control characters.
- **`browser-app-ffi` & `android/` (Panic-Safe C-ABI Boundary & Android APK Shell):**
  - Modularized into focused private submodules (`accessibility`, `handoff`, `lifecycle`, `navigation`, `string_ffi`, `tab_context`, `translation`, `types`, `viewport`), exposing `BrowserAppHandle` and C99 header `include/browser_app_ffi.h` for tabs, viewport/safe-area, overlays, handoff, pre-auth, dual context, translation, WCAG 2.2 `AccessibilitySnapshot`, `@media`, and assistive action dispatch.
  - Every `extern "C"` entrypoint validates pointers and enum discriminants, catches Rust panics via `std::panic::catch_unwind`, and returns explicit `FfiStatus` codes.
  - `android/` (`android/README.md`, `browser_jni.c`, `BrowserFfiBridge.kt`, `AccessibleViewportView.kt`, `MainActivity.kt`) packages `browser-app-ffi` into an installable `arm64-v8a` Android `.apk` shell with an `AccessibilityNodeProvider` virtual accessibility tree built via `.github/workflows/build-artifacts.yml`.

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

### Architecture Decision Records & Manifest

- [ADR 0001 — Pure-Rust Workspace Boundaries](./adr/0001-pure-rust-workspace-boundaries.md)
- [ADR 0002 — Four-Channel Bundle Contract](./adr/0002-four-channel-bundle-contract.md)
- [ADR 0003 — Pure-Rust Policy & Exception Registry](./adr/0003-pure-rust-policy-and-exception-registry.md)
- [ADR 0004 — GUI/GPU Stack Alignment](./adr/0004-gui-gpu-stack-alignment.md)
- [ADR 0005 — TLS Crypto Provider Policy](./adr/0005-tls-crypto-provider-policy.md)
- [ADR 0006 — Live Transport & Orchestrator Contract](./adr/0006-live-transport-and-orchestrator-contract.md)
- [ADR 0007 — Ed25519 Self-Updater & `redb` Persistence](./adr/0007-ed25519-updater-and-redb-persistence.md)
- [ADR 0008 — Standalone Pure-Rust `tools/repo-tool`](./adr/0008-standalone-pure-rust-repo-tool.md)
- [ADR 0009 — Isolated JS Worker Subprocess](./adr/0009-isolated-js-worker-subprocess.md)
- Machine-readable workspace manifest: [`repo-state.json`](../repo-state.json)
