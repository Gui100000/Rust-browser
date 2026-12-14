# 6-Phase Development Roadmap

This document is the authoritative English roadmap for **Rust-browser** (`Gui100000/Rust-browser`), defining explicit entry and exit gates for Phases 1 through 6.

> **Current Status:** **Phase 1** and **Phase 2** are **Implemented & Merged on `main`**. **Phases 3–6** are **Upcoming (Planned)**.

---

## Summary Table

| Phase | Status | Primary Crates | Goal |
| --- | --- | --- | --- |
| **Phase 1** | **Implemented & Merged on `main`** | All 8 workspace crates | Workspace DAG, Pure-Rust governance (`deny.toml`), core policies, cross-device boundaries, and smoke tests. |
| **Phase 2** | **Implemented & Merged on `main`** | `web-engine`, `file-normalizer` | Pure-Rust HTML/CSS/layout/JS/adblock engine, Merkle semantic diffing, Set-of-Mark, 4-channel normalization, 100% code indentation preservation, and `tantivy` BM25 indexing. |
| **Phase 3** | **Upcoming (Planned)** | `agent-mcp`, `browser-core`, `browser-app` | Concrete `rmcp` transport (Elicitation & Subscriptions), live CDP bridge, headless grounding server, and end-to-end taint/circuit-breaker enforcement over `PureRustWebEngine`. |
| **Phase 4** | **Upcoming (Planned)** | `browser-ui`, `browser-app`, `web-engine` | Native Pure-Rust GUI (`iced`/`egui`), GPU viewport rendering (`wgpu`/`vello`/`blitz`), `AccessKit` desktop accessibility, physical Handoff switch, and live Headless <-> Headful window hot-swap. |
| **Phase 5** | **Upcoming (Planned)** | `browser-migrator`, `browser-app` | Concrete import/export for top 25–30 browsers (Chromium, Gecko, WebKit), TOML bundle support, OS keyring decryption with `zeroize`, and Android/iOS host shell embedding. |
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

**Status:** **Upcoming (Planned)**

### Entry Gate
- Phase 2 exit gate satisfied on `main`.
- Living documentation suite and docs CI active.

### Planned Scope
- Wire concrete `rmcp` v2.2+ transport in `agent-mcp` with native **MCP Elicitation** (human approval & intervention prompts) and **Resource Subscriptions** (event-driven wakeups with zero polling).
- Implement live CDP WebSocket/JSON-RPC bridge (`CdpBridge`) and headless CLI/HTTP Web Search Grounding endpoint (`GroundingEndpoint`) backed by `PureRustWebEngine` and `UniversalNormalizer`.
- Connect `DefaultTaintFirewall` directly into every mutating MCP/CDP tool call so `UntrustedWebContent` triggers fail-closed denials or HITL elicitation gates automatically.
- Introduce per-tab async isolation (`tokio` tasks, isolated `BoaJsRuntime` contexts, partitioned cookie jars) and SSRF/private-network request guards.

### Exit Gate
- End-to-end integration tests verify MCP Elicitation, Zero-Token Sleep (zero emitted frames while `WaitingForHuman`), 3-action circuit breaker handoff, and taint firewall blocking of untrusted sensitive actions.
- All CI checks (`ci.yml` and `docs.yml`) pass with zero C/C++ `-sys` dependencies.

---

## Phase 4: Native Human GUI, GPU Rendering & Live Hot-Swap

**Status:** **Upcoming (Planned)**

### Entry Gate
- Phase 3 exit gate satisfied on `main`.

### Planned Scope
- Implement concrete `UiShell` in `browser-ui` using a permissive Pure-Rust GUI toolkit (`iced` or `egui`) with tree-style tabs, URL bar, history, bookmarks, download manager, and collapsible AI agent side panel.
- Integrate GPU-accelerated web viewport rendering (`wgpu`/`vello`/`blitz`) and native desktop accessibility via `AccessKit`.
- Implement the physical top/bottom Handoff control switch (`Human Mode` <-> `AI Agent Mode` <-> `Collaborative`) plus an emergency-stop keyboard shortcut (`Stop Agent / Take Control`).
- Implement live Headless <-> Headful window attach/detach in `browser-app` without dropping active tabs, cookies, or JS state.
- Expose granular TOML settings (`BrowserConfig` / `GranularSettingsModel`) in the native settings panel.

### Exit Gate
- Interactive desktop smoke tests confirm Headless <-> GUI hot-swap, responsive layout adaptation across Phone/Tablet/Desktop viewports, `AccessKit` tree generation, and zero regressions in `--no-default-features` portable builds.

---

## Phase 5: Universal Browser Migration & Mobile Host Embedding

**Status:** **Upcoming (Planned)**

### Entry Gate
- Phase 4 exit gate satisfied on `main`.

### Planned Scope
- Implement concrete desktop profile detection and bidirectional import/export in `browser-migrator` (gated behind `desktop-profiles`) for the top 25–30 browsers across Linux, Windows, and macOS (Chromium family, Gecko/Firefox family, WebKit/other).
- Add TOML bundle serialization alongside JSON (`PortableMigrator`) and optional OS-keyring password decryption with explicit user consent and immediate RAM scrubbing via `zeroize`.
- Replace Phase 1 `MockWebEngine`/`PlainTextNormalizer` defaults in `browser-app` with `PureRustWebEngine`/`UniversalNormalizer`.
- Provide embeddable host-shell FFI/JNI/Swift bridges for `AppHostTarget::Android` and `AppHostTarget::Ios`.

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
