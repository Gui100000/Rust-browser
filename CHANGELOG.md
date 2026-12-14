# Changelog

All notable changes to **Rust-browser** (`Gui100000/Rust-browser`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Pre-Release Notice:** Rust-browser has not yet published a tagged release (`v0.1.0` is upcoming). Entries under `[Unreleased]` summarize verified milestones implemented on `main` through PR #155 (`66ad01ca`, with governance sync PR #154 / `e9b2609a`); `anyrender_vello`/`blitz-dom` GPU web viewport rendering, live `rmcp`/CDP/HTTPS network transports, desktop profile scrapers, and Phase 6 local ML backends remain planned per [`docs/roadmap.md`](./docs/roadmap.md).

---

## [Unreleased]

### Added

- **9-Crate Pure-Rust Workspace & Architecture (Phases 1–5 Foundations):**
  - Established an acyclic 9-crate Cargo workspace (`browser-core`, `web-engine`, `file-normalizer`, `media-describer`, `agent-mcp`, `browser-migrator`, `browser-ui`, `browser-app`, and `browser-app-ffi`) governed by `deny.toml` (zero C/C++ `-sys` crates, permissive licenses, isolated `MPL-2.0` exceptions for optional `adblock` and future `symphonia`), `#![forbid(unsafe_code)]` across workspace library crates, and ADRs 0001–0005.
  - Added `crates/browser-app-ffi` panic-safe C-ABI bridge (`rlib`, `staticlib`, `cdylib`) with checked-in C99 header (`include/browser_app_ffi.h`) and an 8-target Android/iOS/ARM64 CI cross-check matrix.
- **Pure-Rust Web Engine, Translation & Visual Grounding (`web-engine`):**
  - Implemented `PureRustWebEngine` (`html5ever` DOM/CSS cascade, `taffy` flexbox/block layout, persistent worker-thread `BoaJsRuntime` with per-page realm reset, optional `adblock` content blocking), Merkle semantic diffing, Set-of-Mark overlays, and compatibility diagnostics.
  - Added a 100% Pure-Rust Web Page Translation Engine (`web-engine`).
  - Added GPU-free Pure-Rust CPU software PNG screenshot & Set-of-Mark rasterization (`ScreenshotRenderer`, `CpuSoftwareRenderer`, `AutoFallbackRenderer`), GPU-free viewport video recording, and granular screenshot/video capture (`capture.rs`) with device profiles, orientation, aspect ratio, quality, FPS, and zoomed region crops.
  - Standardized on Pure-Rust `wasmi 2.0` `WasmRuntime` (with `wasmtime` explicitly banned in `deny.toml`) and added deterministic `WasmExecutionReport::fuel_consumed` reporting (PR #116).
  - Added Pure-Rust CSS `@media` query parsing (`dom/media.rs`) and wired live responsive & WCAG 2.2 accessibility media-query cascade into `PureRustWebEngine` (PR #140, #147).
- **4-Channel Document Normalization & Media Converter (`file-normalizer`, `media-describer`):**
  - Implemented two-layer 4-channel document normalization (`PlainTextNormalizer`, `HtmlNormalizer`, optional `yolowdoc`/`yolowpdf`/`ocrs`, and `tantivy` `Bm25ChunkIndex`) preserving 100% code indentation across fenced Markdown, `<pre>`, `<code>`, CSS `white-space`, and monospace web editors.
  - Added a Pure-Rust bidirectional media format converter in `file-normalizer`.
  - Added functional and visual site text description alongside async `MediaDescriber` and `MetadataFallbackDescriber` in `media-describer`.
- **MCP/CDP Orchestration, Sans-I/O Governance, Rollback & Multi-Agent Bridge (`agent-mcp`):**
  - Implemented triple-mode shared-state orchestration (`SharedStateOrchestrator`, runtime-agnostic per-tab `AsyncSharedStateOrchestrator` with `WebEngineFactory` isolation), MCP `2026-07-28` non-blocking handoff tickets, Zero-Token Sleep `HandoffWaitGate`, 3-action `MerkleCircuitBreaker`, `CdpBridge`, and headless LLM `GroundingEndpoint`.
  - Extracted sans-I/O `GovernanceCore` (`governance_core.rs`) bringing `AsyncSharedStateOrchestrator` to 100% governance parity with `SharedStateOrchestrator`, added consolidation accessors, seeded default built-in Modern Web Guidance skills, and eliminated all production `.expect()` panics (PR #109, #112).
  - Added step-by-step action checkpointing and human-directed rollback in `agent-mcp`.
  - Added a multi-agent and non-agentic LLM bridge with live human inspection and session handoff workspace with action-log/pre-auth MCP wiring in `agent-mcp`.
  - Added Pure-Rust `WasmiWasiSandbox` adapter (`wasi_runtime.rs`), fail-closed `UnavailableWasiSandbox` fallback, and bounded canonical RFC 4648 base64 `module_bytes` decoding (`decode_base64_bounded`) for MCP `run_wasi_tool` execution in `agent-mcp` (PR #121).
  - Added Pure-Rust zero-dependency JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server (`stdio_transport.rs`) and wire codec/dispatcher (`protocol/jsonrpc.rs`, `protocol/tool_catalog.rs`) in `agent-mcp` (PR #141, #143).
- **Browsing Stores, WASI/Terminal Sandbox, Action Logs, Pre-Authorizations & App Wiring (`browser-core`, `browser-app`, `agent-mcp`):**
  - Added per-tab navigation history stack (`tab.rs`), `BookmarkStore`, `BrowsingHistoryStore` (with query secret redaction), and `DownloadRegistry` (`browsing.rs`) in `browser-core` (PR #102).
  - Added Pure-Rust `WasiSandbox` and desktop-gated `TerminalBackend` / `DesktopOsTerminalRunner` with HITL approval boundaries wired across `browser-core`, `browser-app`, and `agent-mcp`.
  - Added segmented browser action logs, analyzer, and JSON/NDJSON export/import in `browser-core`.
  - Added granular pre-authorization policies, risk/trust scoring, and agent OAuth/cookie vault storage in `browser-core`.
  - Added built-in Modern Web Guidance `SKILL.md` profiles in `browser-core` and refreshed all 3 profiles (`modern-web-guidance-human`, `modern-web-guidance-agent`, `modern-web-guidance-llm`) to reflect the full browser toolset through PR #135 (PR #137).
  - Wired `BrowserApp` end-to-end across pre-auth/OAuth vault, AI inspector/rollback, segmented action logs, site describer, web page translation, format converter, granular capture, core browsing controls/drawers, built-in Modern Web Guidance skills, and non-panicking startup (PR #106, #113).
  - Consolidated `BrowserApp` engine and subsystems into `SharedStateOrchestrator<PureRustWebEngine>` (PR #119), embedded/wired `HostBridgeState` in `BrowserApp` for main-thread ADR 0004 host integration (PR #123), wired the opt-in `gui-wgpu` feature and persistent `WgpuEguiUiHost` desktop event loop (`egui 0.38` + `wgpu 30` + `winit 0.30` + `AccessKit 0.25`, `--dry-run` flag, display-server guard) in `browser-app/src/main.rs` (PR #135), wired the opt-in `wasmi 2.0` WASI sandbox end-to-end in `browser-app` (PR #138), and wired the Pure-Rust MCP `2026-07-28` stdio JSON-RPC 2.0 CLI (`crates/browser-app/src/mcp_stdio.rs`, `--mcp-stdio`, `--mcp-framing <auto|ndjson|content-length>`, `--gui`, `-h`/`--help`, with diagnostics routed strictly to `stderr` and black-box subprocess tests in `tests/mcp_stdio_cli.rs`; PR #155).
- **UI, Accessibility, Mobile FFI & Migration Foundations (`browser-ui`, `browser-app-ffi`, `browser-migrator`):**
  - Added responsive Desktop/Tablet/Phone layout breakpoints (`DeviceFormFactor`), unified input routing, opt-in AccessKit `0.25.2` chrome+viewport bridge (`AccessKitBridge`), WCAG 2.2 preferences (`prefers_reduced_motion`, `font_scale`, BCP 47 `lang`), HiDPI `scale_factor` propagation, and main-thread `UiHost` boundary (ADR 0004).
  - Added human browser UX/UI controls (`browsing.rs`), granular pre-auth prompts (`safety_prompt.rs`), live AI inspector/rollback (`ai_inspector.rs`), segmented action log viewer (`action_log_ui.rs`), and Landscape/Portrait responsive ergonomics in `browser-ui` (PR #99).
  - Added opt-in `gui-wgpu` feature in `browser-ui` providing main-thread `!Send + !Sync` `WgpuEguiUiHost` (`wgpu_host/` submodules) with `egui 0.38`, `wgpu 30`, `winit 0.30`, and `AccessKit 0.25.2` (`accesskit_winit`) integration per ADR 0004 (PR #125).
  - Expanded the `browser-app-ffi` mobile C-ABI bridge (`include/browser_app_ffi.h`, `src/lib.rs`) with tabs, viewport/orientation/safe-area, touch/overlay dismissal, handoff, pre-auth, and WCAG 2.2 `AccessibilitySnapshot` support (PR #101).
  - Added portable JSON migration (`JsonPortableMigrator`), Argon2id + XChaCha20Poly1305 encrypted exports (`EncryptedPortableBundle`), Pure-Rust Netscape HTML & RFC 4180 CSV import/export, and a zero-dependency read-only SQLite 3 B-tree parser (`sqlite_reader`).
- **Community Health, Release Automation, SEO & Adversarial QA:**
  - Added `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1), `SUPPORT.md`, `CHANGELOG.md`, `llms.txt`, `.github/ISSUE_TEMPLATE/config.yml`, and `.github/release.yml`.
  - Added GitHub SEO metadata automation (`.github/repo-metadata.json`, 1280x640 `.github/social-preview.png`/`.svg`, `.github/workflows/repo-metadata-sync.yml`) and crates.io/docs.rs registry discovery metadata with sync validation across all 9 workspace crates (PR #104, #105).
  - Added post-merge `alignment-audit.yml` workflow and hardened `scripts/audit_repo_state.py` and `scripts/check_docs_sync.sh` (PR #100).
  - Added adversarial security & regression test suites across all 9 workspace crates: `media-describer`, `browser-core`, `file-normalizer`, `web-engine`, `agent-mcp`, `browser-ui` (UX controls, WCAG 2.2, responsive ergonomics, and `wgpu_host` chrome/fallback/accessibility), `browser-app-ffi` (C-ABI safety & fuzzing), `browser-migrator` (SQLite, desktop & portable migration), and `browser-app` (black-box end-to-end) (PR #107, #108, #114, #116, #117, #118, #142, #144, #145, #146).
  - Configured cross-platform release packaging (6 targets, `browser-app-ffi` libraries, `cargo-about` notices, upstream `NOTICE`, CycloneDX 1.5 SBOMs, `SHA256SUMS.txt`) and rustdoc GitHub Pages artifact publishing in `.github/workflows/docs.yml`.

### Changed

- Migrated the workspace to **Rust 2024** edition, pinned toolchain `1.100.1` (`rust-toolchain.toml`), enforced workspace safety lints, and added CI `rustfmt` verification.
- Updated `.github/ISSUE_TEMPLATE/*.yml`, `.github/labeler.yml`, and `docs/github-automation.md` for full 9-crate workspace parity (including `browser-app-ffi`).
- Refactored 4 oversized monolithic modules (`web-engine/src/backend.rs`, `web-engine/src/semantic.rs`, `file-normalizer/src/video.rs`, `browser-ui/src/accessibility.rs`) into 22 focused private submodules (`<1,000` lines each) preserving public APIs (PR #111).
- Modularized `browser-migrator` (`desktop/`, `sqlite_reader/`, `portable/` submodules; PR #122), `file-normalizer::converter` (`converter/` submodules with production zero-panic audit; PR #124), 5 monolithic `browser-core` modules (`action_log/`, `authorization/`, `browsing/`, `rights/`, `sandbox/` submodules; PR #126), `browser-app` (`lib.rs` split into focused private submodules; PR #127), `agent-mcp` (`async_orchestrator/`, `governance_core/`, `multi_agent_bridge/`, `orchestrator/`, `protocol/`; PR #128), `browser-ui` (`host/`, `layout/`, `shell/`; PR #130), `web-engine` (`capture/`, `dom/`, `recorder/`, `translation/`, `wasm/`; PR #131), `media-describer` (`site_description/`; PR #134), and `browser-app-ffi` (`lib.rs` split into 7 focused private submodules `accessibility`, `handoff`, `lifecycle`, `navigation`, `string_ffi`, `types`, `viewport` with FFI safety audit; PR #151) — completing `<1,000` production lines per module and zero production `.unwrap()`/`.expect()`/`panic!()` across all 9 workspace crates while preserving public APIs.
- Optimized normalization, diffing, and rollback hot paths: deduplicated `llm_compact`, added `HtmlNormalizer` projected fast paths (`html/extract.rs`), and added query-only `Bm25Slicer` in `file-normalizer` (PR #148); eliminated `HashSet` rebuilds in `web-engine` Merkle semantic diffing (PR #149); and moved `Arc<SemanticGraph>` into `agent-mcp` rollback checkpoints with metadata-only MCP checkpoint summaries (PR #150).

### Fixed

- Accurately classified dismissed overlay target in `browser_app_dismiss_overlay` in `browser-app-ffi` (PR #115).
- Resolved `Cargo Deny` CI license and cross-target `cc` ban for opt-in `gui-wgpu`: removed `egui`'s `default_fonts` feature (eliminating non-allowlisted font licenses), scoped the unreachable `android-activity` `cc` wrapper in `deny.toml`, and refreshed `THIRD_PARTY_LICENSES.md` to 535 crates (PR #132).
- Fixed broken relative links in `docs/adr/0004-gui-gpu-stack-alignment.md` following PR #130 `browser-ui` modularization (`shell/mod.rs`, `host/mod.rs`), synced governance/docs through PR #137, and excluded `#[cfg(test)]` literals from CLI flag extraction in `scripts/check_docs_sync.sh` (PR #139); fixed stale `crates/browser-ui/src/layout.rs` path in `ACCESSIBILITY.md` to `crates/browser-ui/src/layout/mod.rs` (PR #152).

### Security

- Implemented fail-closed `DefaultTaintFirewall` with immutable `TaintedValue<T>`, non-pausable `AuditSink` / desktop-gated JSONL `FileAuditSink`, `ActorIdentity`, `AgentDisclosure`, scoped `clear_browsing_data` / `rotate_session`, RFC 9309 `robots.txt` & W3C TDM `RightsPolicyEvaluator`, BYOK `ApiKeyVault` / `TaintGuardedVault`, and Pure-Rust TLS provider policy (`TlsProviderProfile`, ADR 0005).
- Hardened `sanitize_download_filename` in `browser-core` against Unicode bidirectional (bidi) override, zero-width spoofing, and dotfile/traversal attacks (PR #110), and added query secret redaction to `BrowsingHistoryStore` (PR #102).
- Removed all production `.expect()` panics in `agent-mcp` (PR #112), audited and removed production panic sites in `file-normalizer` (PR #124), hardened `BrowserApp` startup to be non-panicking on invalid/unusual initial configuration (PR #113), audited FFI safety while modularizing `browser-app-ffi` (PR #151), and verified zero production `.unwrap()`/`.expect()`/`panic!()` across all 9 workspace crates (`browser-core`, `web-engine`, `file-normalizer`, `agent-mcp`, `browser-migrator`, `media-describer`, `browser-ui`, `browser-app`, `browser-app-ffi`) through PR #151.
- Enforced automated `cargo-deny`, `cargo-audit`, compliance doc sync (`scripts/check_docs_sync.sh`), and `THIRD_PARTY_LICENSES.md` freshness checks in CI.
