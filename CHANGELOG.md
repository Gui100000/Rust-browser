# Changelog

All notable changes to **Rust-browser** (`Gui100000/Rust-browser`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Pre-Release Notice:** Rust-browser has not yet published a tagged release (`v0.1.0` is upcoming). Entries under `[Unreleased]` summarize verified milestones implemented on `main`; concrete network transports, live GPU/GUI chrome, desktop profile scrapers, and Phase 6 local ML backends remain planned per [`docs/roadmap.md`](./docs/roadmap.md).

---

## [Unreleased]

### Added

- **9-Crate Pure-Rust Workspace & Architecture (Phases 1–5 Foundations):**
  - Established an acyclic 9-crate Cargo workspace (`browser-core`, `web-engine`, `file-normalizer`, `media-describer`, `agent-mcp`, `browser-migrator`, `browser-ui`, `browser-app`, and `browser-app-ffi`) governed by `deny.toml` (zero C/C++ `-sys` crates, permissive licenses, isolated `MPL-2.0` exceptions for optional `adblock` and future `symphonia`), `#![forbid(unsafe_code)]` across workspace library crates, and ADRs 0001–0005.
  - Added `crates/browser-app-ffi` panic-safe C-ABI bridge (`rlib`, `staticlib`, `cdylib`) with checked-in C99 header (`include/browser_app_ffi.h`) and an 8-target Android/iOS/ARM64 CI cross-check matrix.
- **Pure-Rust Web Engine, Translation & Visual Grounding (`web-engine`):**
  - Implemented `PureRustWebEngine` (`html5ever` DOM/CSS cascade, `taffy` flexbox/block layout, persistent worker-thread `BoaJsRuntime` with per-page realm reset, optional `adblock` content blocking), Merkle semantic diffing, Set-of-Mark overlays, and compatibility diagnostics.
  - Added a 100% Pure-Rust Web Page Translation Engine (`web-engine`).
  - Added GPU-free Pure-Rust CPU software PNG screenshot & Set-of-Mark rasterization (`ScreenshotRenderer`, `CpuSoftwareRenderer`, `AutoFallbackRenderer`) and GPU-free viewport video recording.
  - Standardized on Pure-Rust `wasmi 2.0` `WasmRuntime` (with `wasmtime` explicitly banned in `deny.toml`).
- **4-Channel Document Normalization & Media Converter (`file-normalizer`, `media-describer`):**
  - Implemented two-layer 4-channel document normalization (`PlainTextNormalizer`, `HtmlNormalizer`, optional `yolowdoc`/`yolowpdf`/`ocrs`, and `tantivy` `Bm25ChunkIndex`) preserving 100% code indentation across fenced Markdown, `<pre>`, `<code>`, CSS `white-space`, and monospace web editors.
  - Added a Pure-Rust bidirectional media format converter in `file-normalizer`.
  - Added functional and visual site text description alongside async `MediaDescriber` and `MetadataFallbackDescriber` in `media-describer`.
- **MCP/CDP Orchestration, Rollback & Multi-Agent Bridge (`agent-mcp`):**
  - Implemented triple-mode shared-state orchestration (`SharedStateOrchestrator`, runtime-agnostic per-tab `AsyncSharedStateOrchestrator` with `WebEngineFactory` isolation), MCP `2026-07-28` non-blocking handoff tickets, Zero-Token Sleep `HandoffWaitGate`, 3-action `MerkleCircuitBreaker`, `CdpBridge`, and headless LLM `GroundingEndpoint`.
  - Added step-by-step action checkpointing and human-directed rollback in `agent-mcp`.
  - Added a multi-agent and non-agentic LLM bridge with live human inspection in `agent-mcp`.
- **WASI/Terminal Sandbox, Action Logs, Pre-Authorizations & Profiles (`browser-core`, `browser-app`, `agent-mcp`):**
  - Added Pure-Rust `WasiSandbox` and desktop-gated `TerminalBackend` / `DesktopOsTerminalRunner` with HITL approval boundaries wired across `browser-core`, `browser-app`, and `agent-mcp`.
  - Added segmented browser action logs, analyzer, and JSON/NDJSON export/import in `browser-core`.
  - Added granular pre-authorization policies, risk/trust scoring, and agent OAuth/cookie vault storage in `browser-core`.
  - Added built-in Modern Web Guidance `SKILL.md` profiles in `browser-core`.
- **UI, Accessibility & Migration Foundations (`browser-ui`, `browser-migrator`):**
  - Added responsive Desktop/Tablet/Phone layout breakpoints (`DeviceFormFactor`), unified input routing, opt-in AccessKit `0.25.2` chrome+viewport bridge (`AccessKitBridge`), WCAG 2.2 preferences (`prefers_reduced_motion`, `font_scale`, BCP 47 `lang`), HiDPI `scale_factor` propagation, and main-thread `UiHost` boundary (ADR 0004).
  - Added portable JSON migration (`JsonPortableMigrator`), Argon2id + XChaCha20Poly1305 encrypted exports (`EncryptedPortableBundle`), Pure-Rust Netscape HTML & RFC 4180 CSV import/export, and a zero-dependency read-only SQLite 3 B-tree parser (`sqlite_reader`).
- **Community Health, Release Automation & Discoverability:**
  - Added `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1), `SUPPORT.md`, `CHANGELOG.md`, `llms.txt`, `.github/ISSUE_TEMPLATE/config.yml`, and `.github/release.yml`.
  - Configured cross-platform release packaging (6 targets, `browser-app-ffi` libraries, `cargo-about` notices, upstream `NOTICE`, CycloneDX 1.5 SBOMs, `SHA256SUMS.txt`) and rustdoc GitHub Pages artifact publishing in `.github/workflows/docs.yml`.

### Changed

- Migrated the workspace to **Rust 2024** edition, pinned toolchain `1.100.1` (`rust-toolchain.toml`), enforced workspace safety lints, and added CI `rustfmt` verification.
- Updated `.github/ISSUE_TEMPLATE/*.yml`, `.github/labeler.yml`, and `docs/github-automation.md` for full 9-crate workspace parity (including `browser-app-ffi`).

### Security

- Implemented fail-closed `DefaultTaintFirewall` with immutable `TaintedValue<T>`, non-pausable `AuditSink` / desktop-gated JSONL `FileAuditSink`, `ActorIdentity`, `AgentDisclosure`, scoped `clear_browsing_data` / `rotate_session`, RFC 9309 `robots.txt` & W3C TDM `RightsPolicyEvaluator`, BYOK `ApiKeyVault` / `TaintGuardedVault`, and Pure-Rust TLS provider policy (`TlsProviderProfile`, ADR 0005).
- Enforced automated `cargo-deny`, `cargo-audit`, compliance doc sync (`scripts/check_docs_sync.sh`), and `THIRD_PARTY_LICENSES.md` freshness checks in CI.
