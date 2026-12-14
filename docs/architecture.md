# Architecture Overview

**Rust-browser** is a **100% Pure Rust** AI-native hybrid browser built around a single shared-state core that serves three operating modes—**Human GUI**, **Autonomous MCP/CDP Agent**, and **Headless LLM Web Grounding**—across **Desktop, Tablet, and Phone** form factors.

> **Implementation Status:** Phases 1 and 2 are implemented and verified on `main`. Phases 3–6 remain behind clean trait boundaries as documented in [`docs/roadmap.md`](./roadmap.md).

---

## 1. 8-Crate Workspace Dependency DAG

The workspace defined in [`Cargo.toml`](../Cargo.toml) is a strict **Directed Acyclic Graph (DAG)** with zero circular dependencies, continuously verified by [`scripts/check_docs_sync.sh`](../scripts/check_docs_sync.sh):

```text
                         ┌─────────────────────────────────────┐
                         │             browser-app             │
                         │  Embeddable lib + CLI entrypoint    │
                         │  (depends on all 7 workspace crates)│
                         └──┬──────┬──────────┬──────────┬─────┘
                            │      │          │          │
        ┌───────────────────┘      │          │          └──────────────────┐
        ▼                          ▼          ▼                             ▼
┌──────────────┐  ┌──────────────────┐  ┌───────────┐              ┌─────────────────┐
│  browser-ui  │  │ browser-migrator │  │ agent-mcp │              │ media-describer │
└──────┬───────┘  └────────┬─────────┘  └─┬───┬───┬─┘              │  (0 internal)   │
       │                   │              │   │   │                └─────────────────┘
       │                   │    ┌─────────┘   │   └──────────────┐
       │                   │    │             ▼                  │
       │                   │    │      ┌─────────────────┐       │
       │                   │    │      │ file-normalizer │       │
       │                   │    │      └────────┬────────┘       │
       ▼                   ▼    ▼               ▼                ▼
     ┌────────────────────────────┐      ┌────────────────────────────┐
     │        browser-core        │      │         web-engine         │
     │        (0 internal)        │      │        (0 internal)        │
     └────────────────────────────┘      └────────────────────────────┘
```

### Layering Principles

1. **Zero-Dependency Leaf Crates (`browser-core`, `web-engine`, `media-describer`):**
   - `browser-core` owns domain policies, handoff state machines, security primitives, and device abstractions with zero GUI or web-engine dependencies.
   - `web-engine` encapsulates HTML/CSS parsing, layout, JS execution, optional adblocking, semantic graph extraction, and Merkle diffing behind `WebEngineBackend`.
   - `media-describer` defines the async `MediaDescriber` boundary with zero heavy ML dependencies until Phase 6.
2. **Domain & Adapter Layer (`file-normalizer`, `browser-migrator`, `browser-ui`, `agent-mcp`):**
   - `file-normalizer` depends only on `web-engine` to transform documents and web pages into 4-channel bundles (`NormalizedBundle` / `FourChannelBundle`) and BM25 search chunks.
   - `browser-migrator` and `browser-ui` depend only on `browser-core`, keeping migration and responsive layout logic decoupled from web engines and GUI toolkits.
   - `agent-mcp` bridges `browser-core`, `web-engine`, and `file-normalizer` to orchestrate MCP, CDP, and headless grounding over shared state.
3. **Composition Root (`browser-app`):**
   - `browser-app` wires all 7 workspace crates into an embeddable library (`BrowserApp`) and a thin desktop CLI entrypoint (`crates/browser-app/src/main.rs`).

---

## 2. Core Trait Boundaries & Implementations

| Crate | Core Trait(s) | Implemented on `main` (Phases 1–2) | Planned (Phases 3–6) |
| --- | --- | --- | --- |
| [`browser-core`](../crates/browser-core/README.md) | `TabManager`, `TaintFirewall`, `AntiLoopCircuitBreaker` | `InMemoryTabManager`, `DefaultTaintFirewall`, `MerkleCircuitBreaker`, `HandoffController`, `BrowserConfig` (TOML) | Per-tab isolated async runtime & partitioned cookie jars (Phase 3–4) |
| [`web-engine`](../crates/web-engine/README.md) | `WebEngineBackend`, `JsRuntime`, `ContentBlocker` | `PureRustWebEngine` (`html5ever`, `taffy`, `boa_engine`, optional `adblock`), `MockWebEngine`, `BoaJsRuntime`, `DisabledJsRuntime`, `AdblockContentBlocker`, `NoopContentBlocker` | GPU rendering (`vello`/`wgpu`/`blitz`) and Wasm/WASI hooks (Phase 4) |
| [`file-normalizer`](../crates/file-normalizer/README.md) | `DocumentNormalizer`, `OcrTranscriber` | `PlainTextNormalizer`, `HtmlNormalizer`, `UniversalNormalizer`, optional `YolowDocNormalizer` (`yolowdoc`), `YolowPdfNormalizer` (`yolowpdf`), `OcrsTranscriber` (`ocrs`), `Bm25ChunkIndex` (`tantivy`) | Streaming download pipeline integration with live browser tabs (Phase 3–4) |
| [`media-describer`](../crates/media-describer/README.md) | `MediaDescriber` | `MetadataFallbackDescriber` (alt-text & metadata fallback) | Local Pure-Rust ML backends via `candle` + `symphonia` (Phase 6) |
| [`agent-mcp`](../crates/agent-mcp/README.md) | `McpServerInterface`, `CdpBridge`, `GroundingEndpoint` | `SharedStateOrchestrator<E: WebEngineBackend>` with Zero-Token Sleep, 3-action circuit breaker, and bounded `browser://` subscriptions | Concrete `rmcp` transport (Elicitation + Subscriptions), live CDP socket, HTTP/CLI grounding server (Phase 3) |
| [`browser-migrator`](../crates/browser-migrator/README.md) | `PortableMigrator`, `DesktopProfileScraper` (`desktop-profiles`) | `JsonPortableMigrator` (`PortableMigrationBundle`), `StubDesktopProfileScraper` | TOML bundle support, concrete scrapers for top 25–30 browsers, OS keyring decryption with `zeroize` (Phase 5) |
| [`browser-ui`](../crates/browser-ui/README.md) | `UiShell` | `HeadlessUiShell`, `ResponsiveLayout`, `HandoffSwitchState`, `GranularSettingsModel`, `InputEvent` | Concrete native GUI (`iced`/`egui`) with `AccessKit` accessibility and GPU web viewport (Phase 4) |
| [`browser-app`](../crates/browser-app/README.md) | — (Composition root) | `BrowserApp` (`AppHostTarget::{Desktop, Android, Ios}`), Headless <-> GUI state hot-swap (`MockWebEngine`, `PlainTextNormalizer`, `HeadlessUiShell`) | Live `PureRustWebEngine`/`HtmlNormalizer` wiring, GUI window hot-swap, Android/iOS host embedding (Phases 4–5) |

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

- **Semantic Graph & Merkle Diffing (`crates/web-engine/src/semantic.rs`):** Extracts a compact ARIA/DOM `SemanticGraph` with deterministic Merkle hashes (`merkle_root_hash()`), `SemanticDiff` incremental updates, `TokenBudgetFilter`, and `SetOfMarkOverlay` bounding boxes computed via `taffy` (`crates/web-engine/src/layout.rs`).
- **4-Channel Document Bundle (`crates/file-normalizer/src/bundle.rs`):** Normalizes HTML, plain text, Markdown, Office/ODF/EPUB/archive files (`documents`), PDFs (`pdf`), and OCR text (`ocr`) into a structured bundle with `content.md` plus `images_manifest.json`, `video_manifest.json`, and `audio_manifest.json`, preserving 100% code indentation across fenced Markdown, `<pre>`, `<code>`, CSS `white-space: pre`/`pre-wrap`/`break-spaces`, and monospace web editors (GitHub, Monaco, CodeMirror, Colab).
- **Local BM25 Search (`crates/file-normalizer/src/search.rs`):** `Bm25ChunkIndex` (`tantivy`, gated behind `feature = "search"`) slices large Markdown documents into bounded chunks so agents can query relevant sections without overflowing LLM context windows.

---

## 5. Module Ownership Summary

- **Core policies & security:** [`crates/browser-core/`](../crates/browser-core/README.md)
- **Web parsing, layout, JS, adblock & semantic diffing:** [`crates/web-engine/`](../crates/web-engine/README.md)
- **4-channel normalization, indentation preservation & BM25 indexing:** [`crates/file-normalizer/`](../crates/file-normalizer/README.md)
- **Multimodal media description boundary:** [`crates/media-describer/`](../crates/media-describer/README.md)
- **MCP / CDP / Grounding orchestration:** [`crates/agent-mcp/`](../crates/agent-mcp/README.md)
- **Cross-platform & desktop browser migration:** [`crates/browser-migrator/`](../crates/browser-migrator/README.md)
- **Responsive UI layout, input & handoff view models:** [`crates/browser-ui/`](../crates/browser-ui/README.md)
- **Application assembly & host embedding:** [`crates/browser-app/`](../crates/browser-app/README.md)

See [`docs/adr/0001-pure-rust-workspace-boundaries.md`](./adr/0001-pure-rust-workspace-boundaries.md) for workspace boundary rationale, [`docs/adr/0003-pure-rust-policy-and-exception-registry.md`](./adr/0003-pure-rust-policy-and-exception-registry.md) for canonical Pure-Rust/`deny.toml` policy and exception governance, and [`repo-state.json`](../repo-state.json) for the machine-readable workspace manifest.
