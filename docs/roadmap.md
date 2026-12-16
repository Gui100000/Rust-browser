# 6-Phase Development Roadmap

This document is the authoritative English roadmap for **Rust-browser** (`Gui100000/Rust-browser`), defining explicit entry and exit gates for Phases 1 through 6.

> **Current Status:** **Phases 1–2** are **Implemented on `main`**, and **Phases 3–5** core foundations (9-crate modularization, Pure-Rust `tools/repo-tool`, live MCP/CDP CLI, opt-in `net`/`persistence`/`desktop-keyring`/`media`, `vello_cpu`+`parley` CSS, `gui-wgpu`+AccessKit, FFI+Android shell, `v3.0.0` skills, and live Red-Team QA) are **Merged on `main`**. GPU viewport, `rmcp`, scrapers, iOS shell, and **Phase 6** ML remain **Planned**. See [`CHANGELOG.md`](../CHANGELOG.md).

---

## Summary Table

| Phase | Status | Primary Crates | Goal |
| --- | --- | --- | --- |
| **Phase 1** | **Implemented & Merged on `main`** | All 9 workspace crates | Workspace DAG (Rust 2024 / `1.100.1`), Pure-Rust governance (`deny.toml`), core policies, cross-device boundaries, community health files, and smoke tests. |
| **Phase 2** | **Implemented & Merged on `main`** | `web-engine`, `file-normalizer` | Pure-Rust HTML/CSS/layout/JS/`wasmi 2.0`/adblock engine, Merkle semantic diffing, Set-of-Mark, 4-channel normalization, bidirectional media format converter, 100% code indentation preservation, and `tantivy` BM25 indexing. |
| **Phase 3** | **In Progress (Foundations, Stdio/HTTP MCP & CDP WS Merged)** | `agent-mcp`, `browser-core`, `web-engine`, `file-normalizer`, `media-describer`, `browser-app` | `<1,000`-line modularization & zero prod panics, opt-in `net` + Brotli/`encoding_rs`, sans-I/O `GovernanceCore`, stdio & loopback HTTP MCP + CDP WebSocket servers, `WasmiWasiSandbox`, unified translation/moderation, `exact_copy`, media editor/metadata, dual context, and adversarial suites; `rmcp` planned. |
| **Phase 4** | **In Progress (Opt-In `gui-wgpu` Host, AccessKit & CSS Render Merged; GPU Viewport Planned)** | `browser-ui`, `browser-app`, `web-engine` | Opt-in `gui-wgpu` `WgpuEguiUiHost` (`egui 0.38`/`wgpu 30`/`winit 0.30`/AccessKit `0.25.2`), OS AccessKit events/actions & `egui` keyboard/focus router, `vello_cpu`+`parley` CSS styling, HTML `lang`/W3C AccName extraction, `HostBridgeState`, CSS `@media` cascade, and WCAG 2.2 accessibility. |
| **Phase 5** | **In Progress (Consolidation, FFI & Android Virtual Tree Merged; Scrapers/iOS Planned)** | `browser-migrator`, `browser-app`, `browser-app-ffi` | `BrowserApp` consolidation onto `PureRustWebEngine`, SQLite 3 B-tree reader, HTML/CSV & encrypted exports, modularized `browser-app-ffi` C-ABI & assistive action dispatch, `arm64-v8a` Android APK shell with `AccessibilityNodeProvider` virtual tree (`android/`), and 8-target mobile CI matrix. |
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

**Status:** **In Progress — Core Foundations, Stdio/Loopback HTTP MCP & CDP WebSocket Servers, and Opt-In HTTP/HTTPS Transport Implemented on `main`; `rmcp` Transport & Production TLS Gate Planned**

### Entry Gate
- Phase 2 exit gate satisfied on `main`.
- Living documentation suite, community health files (`CODE_OF_CONDUCT.md`, `SUPPORT.md`, `CHANGELOG.md`, `llms.txt`), registry metadata automation, and docs/alignment CI active.

### Implemented on `main`
- **Workspace Governance, Modularization & Pure-Rust Wasm:**
  - Migrated all 9 crates to **Rust 2024** (`1.100.1`) with `#![forbid(unsafe_code)]`, CI `rustfmt`, and registry discovery metadata across all 9 crates.
  - Standardized on Pure-Rust `wasmi 2.0` (`WasmRuntime` with deterministic `fuel_consumed` and memory/table budgets) and banned `wasmtime`/`wasmtime-wasi` in `deny.toml`.
  - Modularized all 9 crates to `<1,000` production lines per module with zero production `.unwrap()`/`.expect()`/`panic!()`, keeping `Cargo Deny` green across all features, and replaced all Python/Shell repo maintenance scripts with standalone zero-dependency Pure-Rust `tools/repo-tool/` (`#![forbid(unsafe_code)]`, `std`-only, Rust 2024).
- **MCP Orchestration, Sans-I/O Governance, WASI & Multi-Agent Bridge (`web-engine`, `agent-mcp`, `browser-app`):**
  - Sans-I/O `GovernanceCore` powering `SharedStateOrchestrator` and 100%-parity per-tab `AsyncSharedStateOrchestrator` with fine-grained lock splitting and off-lock preparation.
  - Pure-Rust zero-dependency JSON-RPC 2.0 / MCP `2026-07-28` stdio (`--mcp-stdio`), loopback Streamable-HTTP MCP (`--mcp-http <ADDR>`), and RFC 6455 CDP WebSocket (`--remote-debugging-port <PORT>`) servers wired live into `browser-app` (`live_transports.rs`) with resource subscriptions.
  - Opt-in `browser-app` runtime features (`net` with `TlsProviderProfile` TLS gating, `persistence` with versioned `config.toml` and `redb` tab/audit storage via `--profile-dir`, `desktop-keyring` OS keyring vault, `media` Symphonia audio decoding, and `updater` Ed25519 self-updater) wired end-to-end with black-box CLI and feature integration tests.
  - Pure-Rust `WasmiWasiSandbox` wired end-to-end in `browser-app`, plus MCP `2026-07-28` handoff tickets, Zero-Token Sleep `HandoffWaitGate`, unified `BrowserApp` moderation/translation orchestration, and `Arc<SemanticGraph>` rollback checkpoints.
  - Hardened `MultiAgentBridge` (text-only chat controls, 10k-char cap, 1 msg/sec rate limit, spam bans, trust clamping, `ActorIdentity` binding, secret redaction, Unicode bidi/zero-width rejection) and fail-closed `SessionHandoffWorkspace::save_packet`.
  - Opt-in 100% Pure-Rust HTTP/1.1 & HTTPS transport layer (`web-engine/src/net/`, `feature = "net"` with `rustls 0.23` + `rustls-rustcrypto` + `webpki-roots`, SSRF/DNS-rebinding protection, bounded `miniz_oxide` + Brotli decompression, and `encoding_rs` charset-aware HTML decoding).
- **Visual Grounding, Capture, Translation & Media Conversion (`web-engine`, `file-normalizer`, `media-describer`):**
  - GPU-free CPU PNG/SoM rasterizer with compressed `miniz_oxide` PNG codec, opt-in `vello_cpu` + `parley` vector renderer painting real CSS visual styling, viewport video recorder, and granular capture profiles.
  - Pure-Rust web page translation (`translation/`) with live providers & agent overrides, HTML `lang` + W3C AccName + `aria-describedby` semantic extraction, `exact_copy.rs`, and functional/visual `site_description/`.
  - Zero-panic audited bidirectional media `converter/`, `PostCaptureMediaEditor` (`media_editor/`), `FileMetadataInspector` (`metadata/` with format-spoofing detection), persistent worker-thread `BoaJsRuntime`, and normalization/Merkle diff fast paths.
- **Security, Compliance, Browsing Stores & Adversarial QA (`browser-core`, `agent-mcp`, `browser-app`):**
  - Non-pausable `AuditSink`/`FileAuditSink`, `AgentDisclosure`, `RightsPolicyEvaluator` (`robots.txt`/TDM opt-out), BYOK `ApiKeyVault`/`TaintGuardedVault`, opt-in `redb`/OS keyring persistence, and Pure-Rust `TlsProviderProfile` ([ADR 0005](./adr/0005-tls-crypto-provider-policy.md)).
  - Per-tab navigation history, hardened `BookmarkStore`/`BrowsingHistoryStore`/`DownloadRegistry`, segmented `action_log/`, granular pre-auth/OAuth with bidirectional 1,000-char messages, `TabContextMode::DualIsolated` default ON, and WASI/terminal HITL boundaries.
  - Hardened IPv6 SSRF classifiers in `browser-core` and `web-engine`, CLI path-traversal/bidi validation in `browser-app`, and `v3.0.0` built-in Modern Web Guidance & looped-agent handoff `SKILL.md` profiles, backed by adversarial security suites across all 9 crates and Phase (c) live Red-Team binary stress tests (`red_team_live_binary.rs`).

### Remaining Planned Scope
- Wire concrete `rmcp` v2.2+ transport in `agent-mcp` alongside the Pure-Rust stdio and loopback Streamable-HTTP MCP servers, and expose headless CLI/HTTP Web Search Grounding (`GroundingEndpoint`).
- Wire `web-engine/net` outbound HTTPS/TLS transport into default/production-audited TLS profiles per [ADR 0005](./adr/0005-tls-crypto-provider-policy.md).

### Exit Gate
- End-to-end integration tests verify live MCP Elicitation, Zero-Token Sleep (zero emitted frames while `WaitingForHuman`), 3-action circuit breaker handoff, and taint firewall blocking of untrusted sensitive actions.
- All CI checks (`ci.yml` and `docs.yml`) pass with zero C/C++ `-sys` dependencies.

---

## Phase 4: Native Human GUI, GPU Rendering & Live Hot-Swap

**Status:** **In Progress — Opt-in `gui-wgpu` Desktop Host, Live Chrome Wiring, CSS `@media` Cascade & Accessibility Implemented on `main`; GPU Web Viewport Composition Planned**

### Entry Gate
- Phase 3 exit gate satisfied on `main`.

### Implemented on `main`
- **Opt-in `gui-wgpu` Desktop Host & `HostBridgeState` (`browser-ui`, `browser-app`, ADR 0004):**
  - Opt-in `gui-wgpu` feature providing main-thread `WgpuEguiUiHost` (`egui 0.38`, `wgpu 30`, `winit 0.30`, `AccessKit 0.25.2`) with multi-pane chrome, drawers, dual tab context, and 1,000-char auth panels.
  - Persistent `WgpuEguiUiHost` desktop event loop (`--features gui-wgpu`, `--gui`, `--dry-run`) with `desktop_host.rs` wiring all `ChromeRenderAction` and `ShellActionCommand` variants end-to-end into `BrowserApp`.
  - Embedded thread-safe `HostBridgeState` in `BrowserApp` while keeping the default build (`default = []`) decoupled from GUI toolkits per [ADR 0004](./adr/0004-gui-gpu-stack-alignment.md).
- **Human Browser UX/UI Models & Responsive Ergonomics (`browser-ui`):**
  - Core browsing controls, granular pre-auth prompts, per-tab dual context controls (`AccessKit` `NodeId(19..=23)`), agent translation override & multi-agent chat moderation controls (`NodeId(24..=28)`), AI inspector/rollback, and segmented action log viewer.
  - Responsive Desktop/Tablet/Phone Portrait & Landscape ergonomics verified by adversarial UX, WCAG 2.2, and Unicode fuzzing suites.
- **Unified Accessibility & CSS `@media` Cascade (`browser-ui`, `browser-app`, `web-engine`):**
  - Pure-Rust CSS `@media` query parsing wired end-to-end across `PureRustWebEngine`, `browser-app`, and `browser-app-ffi` (`browser_app_set_media_preferences`), plus HTML `lang` preservation, W3C AccName computation, and `aria-describedby` extraction.
  - Unified `AccessKitBridge` (`0.25.2`) chrome+viewport bridge with live `egui` chrome bounds, `accesskit_winit` OS `WindowEvent`/`ActionRequested` dispatch, frame-level `egui` keyboard/focus router, `prefers_reduced_motion`, `font_scale`, BCP 47 `lang`, and HiDPI `scale_factor`.

### Remaining Planned Scope
- Integrate GPU-accelerated web viewport rendering (`anyrender_vello`/`blitz-dom`) with zero-copy `TextureHandleId` composition into `WgpuEguiUiHost`.
- Wire live Headless <-> Headful window attach/detach in `browser-app` without dropping active tabs, cookies, or JS state, plus end-to-end physical Handoff switch and emergency-stop keyboard shortcut (`Stop Agent / Take Control`) in the live event loop.

### Exit Gate
- Interactive desktop smoke tests confirm Headless <-> GUI hot-swap, responsive layout adaptation across Phone/Tablet/Desktop viewports, live `AccessKit` tree generation, and zero regressions in `--no-default-features` portable builds.

---

## Phase 5: Universal Browser Migration & Mobile Host Embedding

**Status:** **In Progress — Engine Consolidation, Migration Parsers, C-ABI FFI & Android APK Shell Implemented on `main`; Full Desktop Scrapers & iOS Wrapper Planned**

### Entry Gate
- Phase 4 exit gate satisfied on `main`.

### Implemented on `main`
- **`BrowserApp` Engine & Subsystem Consolidation (`browser-app`):**
  - Consolidated `BrowserApp` engine and subsystems into `SharedStateOrchestrator<PureRustWebEngine>`, replacing the Phase 1 `MockWebEngine` split-brain orchestrator and wiring all core subsystems end-to-end.
- **Modularized Pure-Rust Migration Parsers & Encrypted Exports (`browser-migrator`):**
  - Zero-dependency, `#![forbid(unsafe_code)]`, read-only SQLite 3 B-tree page & record parser (`sqlite_reader/`), Netscape HTML & RFC 4180 CSV import/export (`formats.rs`), Argon2id+XChaCha20Poly1305 encrypted exports (`portable/`), and `desktop/` profile scaffolding.
- **Mobile Host Embedding, Android APK Packaging & Cross-Compilation CI (`browser-app-ffi`, `android/`):**
  - Modularized panic-safe Pure-Rust C-ABI FFI crate (`rlib`/`staticlib`/`cdylib`) with C99 header (`include/browser_app_ffi.h`) covering tabs, viewport/safe-area, overlay dismissal, handoff, pre-auth, dual context, translation, WCAG 2.2 snapshots, assistive action dispatch (`browser_app_dispatch_accessibility_action`), and `@media` preferences.
  - Installable `arm64-v8a` Android `.apk` packaging shell (`android/` with JNI `browser_jni.c`, `BrowserFfiBridge.kt`, `AccessibleViewportView.kt` `AccessibilityNodeProvider` virtual tree, `MainActivity.kt`), on-demand build-artifacts CI, and 8-target mobile cross-check matrix.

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
