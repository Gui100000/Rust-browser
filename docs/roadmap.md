# 6-Phase Development Roadmap

This document is the authoritative English roadmap for **Rust-browser** (`Gui100000/Rust-browser`), defining explicit entry and exit gates for Phases 1 through 6.

> **Current Status:** **Phase 1** and **Phase 2** are **Implemented & Merged on `main`**. Core foundational milestones for **Phases 3–5** are **Implemented & Merged on `main` through PR #98 (`46e585f6`, including PR #97 `c28e0ea`)** on Rust 2024 (`1.100.1`), while concrete transports, GPU/GUI chrome, desktop profile scrapers, and **Phase 6** local ML remain **Planned**.

---

## Summary Table

| Phase | Status | Primary Crates | Goal |
| --- | --- | --- | --- |
| **Phase 1** | **Implemented & Merged on `main`** | All 9 workspace crates | Workspace DAG (Rust 2024 / `1.100.1`), Pure-Rust governance (`deny.toml`), core policies, cross-device boundaries, community health files, and smoke tests. |
| **Phase 2** | **Implemented & Merged on `main`** | `web-engine`, `file-normalizer` | Pure-Rust HTML/CSS/layout/JS/`wasmi 2.0`/adblock engine, Merkle semantic diffing, Set-of-Mark, 4-channel normalization, bidirectional media format converter, 100% code indentation preservation, and `tantivy` BM25 indexing. |
| **Phase 3** | **In Progress (Core Foundations Merged through PR #98; Transport Planned)** | `agent-mcp`, `browser-core`, `web-engine`, `media-describer`, `browser-app` | MCP `2026-07-28` handoff tickets, Zero-Token Sleep `HandoffWaitGate`, per-tab `AsyncSharedStateOrchestrator`/`AsyncWebEngineBackend`, CPU PNG/SoM rasterizer, viewport video recorder & granular capture (`capture.rs`), Pure-Rust web page translation (`translation.rs`), functional+visual site description (`site_description.rs`), worker-thread `BoaJsRuntime`, `wasmi 2.0` (`wasmtime` banned), non-pausable audit/disclosure, BYOK vault, granular pre-auth/OAuth (`authorization.rs`), segmented action logs (`action_log.rs`), built-in `SKILL.md` profiles, rollback journal (`rollback.rs`), multi-agent bridge (`multi_agent_bridge.rs`), session handoff workspace (`session_handoff.rs`), WASI/desktop-gated `DesktopOsTerminalRunner` HITL boundaries, `robots.txt`/TDM opt-out, and Pure-Rust TLS policy (ADR 0005); concrete `rmcp`/CDP/HTTP transports planned. |
| **Phase 4** | **In Progress (Accessibility & Host Foundations Merged through PR #98; GPU/GUI Planned)** | `browser-ui`, `browser-app`, `web-engine` | Unified AccessKit `0.25.2` chrome+viewport bridge, WCAG 2.2 preferences, HiDPI `scale_factor` propagation, and main-thread `UiHost` boundary (ADR 0004); concrete `egui 0.38` GUI chrome, `wgpu 30`/`anyrender_vello`/`blitz-dom` rendering, and live Headless <-> Headful window hot-swap planned. |
| **Phase 5** | **In Progress (SQLite/HTML/CSV, Encryption & FFI Merged through PR #98; Scrapers Planned)** | `browser-migrator`, `browser-app`, `browser-app-ffi` | Pure-Rust SQLite 3 B-tree parser, Netscape HTML/CSV portable formats, Argon2id/XChaCha20Poly1305 encrypted exports, `browser-app-ffi` C-ABI crate, and 8-target Android/iOS/ARM64 CI matrix; TOML bundles, desktop profile scrapers, OS keyring decryption, and full `PureRustWebEngine` wiring in `browser-app` planned. |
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

**Status:** **In Progress — Core Foundations Implemented & Merged on `main` through PR #98 (`46e585f6`, including PR #97 `c28e0ea`); Concrete Network/Transport Wiring Planned**

### Entry Gate
- Phase 2 exit gate satisfied on `main`.
- Living documentation suite, community health files (`CODE_OF_CONDUCT.md`, `SUPPORT.md`, `CHANGELOG.md`, `llms.txt`), and docs/alignment CI active.

### Implemented on `main` (through PR #98)
- **Workspace Toolchain & Pure-Rust Wasm (`Cargo.toml`, `web-engine`, `deny.toml`):**
  - Migrated all 9 crates to **Rust 2024** edition pinned to toolchain `1.100.1` with workspace `#![forbid(unsafe_code)]` lints and CI `rustfmt` verification (PR #83–#84).
  - Standardized on Pure-Rust `wasmi 2.0` (`WasmRuntime`) and banned `wasmtime`/`wasmtime-wasi` in `deny.toml` and `scripts/audit_repo_state.py` (PR #80).
- **Non-Blocking MCP, Rollback, Multi-Agent & Session Handoff (`web-engine`, `agent-mcp`):**
  - MCP `2026-07-28` non-blocking handoff tickets (`HandoffTicket`, `McpToolOutcome`) and `subscriptions/listen` contract.
  - Zero-polling, cancellation-safe Zero-Token Sleep `HandoffWaitGate` (`crates/agent-mcp/src/handoff_gate.rs`).
  - Runtime-agnostic `AsyncWebEngineBackend` + per-tab `WebEngineFactory` paired with `AsyncSharedStateOrchestrator` and per-tab `AsyncTabSession` / `StoragePartitionId` isolation.
  - Step-by-step action checkpointing and human-directed rollback journal (`crates/agent-mcp/src/rollback.rs`, PR #90).
  - Multi-agent & non-agentic LLM bridge with live human inspection (`crates/agent-mcp/src/multi_agent_bridge.rs`, PR #93).
  - Session handoff workspace and action-log / pre-authorization MCP wiring (`crates/agent-mcp/src/session_handoff.rs`, PR #98).
- **Headless Visual Grounding, Granular Capture, Translation & Bidirectional Conversion (`web-engine`, `file-normalizer`, `media-describer`):**
  - GPU-free Pure-Rust CPU PNG screenshot & Set-of-Mark rasterizer (`render.rs`), viewport video recording (`recorder.rs`, PR #87), and granular screenshot/video capture with device profiles, orientation, aspect ratio, quality, FPS, and zoomed region crops (`capture.rs`, PR #97 `c28e0ea`).
  - 100% Pure-Rust web page translation engine (`crates/web-engine/src/translation.rs`, PR #92).
  - Functional and visual site text description (`crates/media-describer/src/site_description.rs`, PR #91).
  - Pure-Rust bidirectional media format converter (`crates/file-normalizer/src/converter.rs`, PR #95).
  - Persistent `BoaJsRuntime` running on a dedicated worker thread with per-page realm reset (`crates/web-engine/src/js.rs`).
- **Compliance Audit, Pre-Auth/OAuth, Action Logs, BYOK Vault, Sandbox & TLS Policy (`browser-core`, `agent-mcp`, `browser-app`):**
  - Non-pausable `AuditSink` / `InMemoryAuditSink`, desktop-gated JSONL `FileAuditSink`, `ActorIdentity`, `AgentDisclosure`, and scoped `clear_browsing_data` / `rotate_session`.
  - Granular pre-authorization policies, risk/trust scoring, and agent OAuth/cookie vault (`crates/browser-core/src/authorization.rs`, PR #88–#89).
  - Segmented browser action logs, analyzer, and JSON/NDJSON export/import (`crates/browser-core/src/action_log.rs`, PR #94).
  - Built-in Modern Web Guidance `SKILL.md` profiles (`crates/browser-core/src/builtin_skills.rs`, PR #85).
  - Pure-Rust RFC 9309 `robots.txt` and W3C TDM opt-out `RightsPolicyEvaluator` enforced across MCP, CDP, and grounding.
  - BYOK `ApiKeyVault`, zero-on-drop `SecretApiKey`, `ZeroizingMemoryVault`, and fail-closed `TaintGuardedVault` wired into `agent-mcp`.
  - Pure-Rust `WasiSandbox` and desktop-gated `TerminalBackend` / `DesktopOsTerminalRunner` HITL approval boundaries wired across `browser-core`, `agent-mcp`, and `browser-app` (PR #81, #86).
  - Pure-Rust TLS provider policy (`TlsProviderProfile`) and [ADR 0005](./adr/0005-tls-crypto-provider-policy.md).

### Remaining Planned Scope
- Wire concrete `rmcp` v2.2+ transport in `agent-mcp` with live **MCP Elicitation** and **Resource Subscriptions**.
- Implement live CDP WebSocket/JSON-RPC bridge (`CdpBridge`) and headless CLI/HTTP Web Search Grounding endpoint (`GroundingEndpoint`) backed by `PureRustWebEngine` and `UniversalNormalizer`.
- Wire outbound HTTPS/TLS transport over the decoupled `rustls-no-provider` seam ([ADR 0005](./adr/0005-tls-crypto-provider-policy.md)) with SSRF/private-network egress enforcement.

### Exit Gate
- End-to-end integration tests verify live MCP Elicitation, Zero-Token Sleep (zero emitted frames while `WaitingForHuman`), 3-action circuit breaker handoff, and taint firewall blocking of untrusted sensitive actions.
- All CI checks (`ci.yml` and `docs.yml`) pass with zero C/C++ `-sys` dependencies.

---

## Phase 4: Native Human GUI, GPU Rendering & Live Hot-Swap

**Status:** **In Progress — Accessibility & Main-Thread Host Foundations Implemented & Merged on `main` through PR #98 (`46e585f6`); Concrete GPU/GUI Chrome Planned**

### Entry Gate
- Phase 3 exit gate satisfied on `main`.

### Implemented on `main` (through PR #98)
- **Unified Accessibility & WCAG 2.2 Metrics (`browser-ui`, `browser-app`, `web-engine`):**
  - Opt-in AccessKit `0.25.2` unified chrome + viewport tree bridge (`AccessKitBridge`) and focus-boundary traversal (`crates/browser-ui/src/accessibility.rs`).
  - WCAG 2.2 preferences (`prefers_reduced_motion`, `font_scale`, BCP 47 `lang` validation) and explicit HiDPI `scale_factor` propagation across `browser-app`, `browser-ui`, and `web-engine`.
- **Main-Thread `UiHost` Boundary & GPU/GUI Stack Alignment (`browser-ui`, ADR 0004):**
  - Zero-dependency, `#![forbid(unsafe_code)]` split between `Send + Sync` `HostBridgeState` and main-thread `!Send + !Sync` `UiHost` / `HeadlessStubUiHost` (`crates/browser-ui/src/host.rs`).
  - Accepted [ADR 0004](./adr/0004-gui-gpu-stack-alignment.md) standardizing Phase 4 on `wgpu 30` + `winit 0.30` + `egui 0.38` + `blitz-dom` / `anyrender_vello` (dropping `iced 0.14.0`).

### Remaining Planned Scope
- Implement concrete `UiShell` / `UiHost` in `browser-ui` using `egui 0.38` (`egui-wgpu 0.38`, `egui-winit 0.38`) with tree-style tabs, URL bar, history, bookmarks, download manager, and collapsible AI agent side panel.
- Integrate GPU-accelerated web viewport rendering (`wgpu 30`/`anyrender_vello`/`blitz-dom`) with zero-copy `TextureHandleId` composition.
- Implement the physical top/bottom Handoff control switch (`Human Mode` <-> `AI Agent Mode` <-> `Collaborative`) plus an emergency-stop keyboard shortcut (`Stop Agent / Take Control`).
- Implement live Headless <-> Headful window attach/detach in `browser-app` without dropping active tabs, cookies, or JS state.
- Expose granular TOML settings (`BrowserConfig` / `GranularSettingsModel`) in the native settings panel.

### Exit Gate
- Interactive desktop smoke tests confirm Headless <-> GUI hot-swap, responsive layout adaptation across Phone/Tablet/Desktop viewports, live `AccessKit` tree generation, and zero regressions in `--no-default-features` portable builds.

---

## Phase 5: Universal Browser Migration & Mobile Host Embedding

**Status:** **In Progress — Pure-Rust Formats, SQLite Parser, Encrypted Exports & C-ABI FFI Implemented & Merged on `main` through PR #98 (`46e585f6`); Desktop Scrapers & Full Engine Wiring Planned**

### Entry Gate
- Phase 4 exit gate satisfied on `main`.

### Implemented on `main` (through PR #98)
- **Pure-Rust Migration Parsers & Encrypted Exports (`browser-migrator`):**
  - Zero-dependency, `#![forbid(unsafe_code)]`, read-only SQLite 3 B-tree page & record parser (`crates/browser-migrator/src/sqlite_reader.rs`).
  - Pure-Rust Netscape HTML bookmark and RFC 4180 CSV bookmark/history import/export (`crates/browser-migrator/src/formats.rs`) with URL validation and error redaction.
  - Argon2id + XChaCha20Poly1305 authenticated encrypted portable migration exports (`EncryptedPortableBundle` in `crates/browser-migrator/src/portable.rs`).
- **Mobile Host Embedding & Cross-Compilation CI (`browser-app-ffi`, `.github/workflows/ci.yml`):**
  - Panic-safe Pure-Rust C-ABI FFI crate (`crates/browser-app-ffi/`) exporting `rlib`/`staticlib`/`cdylib` and checked-in C99 header (`include/browser_app_ffi.h`).
  - 8-target Android/iOS/ARM64 CI cross-check matrix (`aarch64-linux-android`, `armv7-linux-androideabi`, `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios`, `aarch64-unknown-linux-gnu`, `aarch64-pc-windows-msvc`, `x86_64-apple-darwin`).

### Remaining Planned Scope
- Implement concrete desktop profile detection and bidirectional import/export in `browser-migrator` (gated behind `desktop-profiles`) for the top 25–30 browsers across Linux, Windows, and macOS (Chromium family, Gecko/Firefox family, WebKit/other).
- Add TOML bundle serialization alongside JSON (`PortableMigrator`) and optional OS-keyring password decryption with explicit user consent and immediate RAM scrubbing via `zeroize`.
- Replace Phase 1 `MockWebEngine`/`PlainTextNormalizer` defaults in `browser-app` with `PureRustWebEngine`/`UniversalNormalizer`.
- Provide concrete Android JNI/Kotlin and iOS Swift host shell wrappers atop `browser-app-ffi`.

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
