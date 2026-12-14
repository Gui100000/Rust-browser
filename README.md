# Rust-browser — 100% Pure-Rust AI Hybrid Browser

[![CI](https://img.shields.io/github/actions/workflow/status/Gui100000/Rust-browser/ci.yml?branch=main&label=CI&logo=github)](https://github.com/Gui100000/Rust-browser/actions/workflows/ci.yml)
[![Docs CI](https://img.shields.io/github/actions/workflow/status/Gui100000/Rust-browser/docs.yml?branch=main&label=Docs%20CI&logo=github)](https://github.com/Gui100000/Rust-browser/actions/workflows/docs.yml)
[![License: MIT / Apache-2.0](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-blue.svg)](./LICENSE)
[![Rust 2024 | 1.100.1](https://img.shields.io/badge/Rust-2024%20%7C%201.100.1-orange.svg?logo=rust)](./rust-toolchain.toml)
[![100% Pure Rust | Zero -sys](https://img.shields.io/badge/100%25%20Pure%20Rust-Zero%20--sys-brightgreen.svg)](./deny.toml)

A **100% Pure Rust** (Rust 2024, zero C/C++ `-sys` crates) AI-native hybrid browser engineered for **Desktop, Tablet, and Phone** with triple-mode shared-state orchestration (**Human GUI**, **Autonomous MCP/CDP Agent**, and **Headless LLM Grounding**), **Zero-Token Sleep** human handoff, fail-closed taint security, and strict permissive licensing.

### 9-Crate Architecture at a Glance

- **Core & Engine Leaves:** `browser-core` (policies, taint firewall, Zero-Token Sleep, BYOK vault, `authorization/` pre-auth/OAuth, `action_log/`, per-tab history, `browsing/` bookmarks/history/downloads stores, `rights/`, `sandbox/` WASI/terminal HITL boundaries) · `web-engine` (`html5ever`, `taffy`, worker-thread `boa_engine`, `wasmi 2.0` with deterministic `fuel_consumed`, optional `adblock`, CPU PNG/SoM & granular video capture, Pure-Rust web page translation)
- **Domain & Orchestration:** `file-normalizer` (4-channel bundles, 100% code indentation preservation, zero-panic audited bidirectional `converter/`, `tantivy` BM25) · `media-describer` (functional+visual site description, Phase 6 ML boundary) · `agent-mcp` (sans-I/O `GovernanceCore`, 100%-parity per-tab async MCP/CDP/grounding, `WasmiWasiSandbox` & bounded base64 `module_bytes`, rollback journal, multi-agent bridge, session handoff workspace, 0 production `.expect()`) · `browser-migrator` (`sqlite_reader/` B-tree parser, `portable/` encrypted JSON, HTML/CSV, `desktop/`) · `browser-ui` (browsing controls, pre-auth prompts, AI inspector, action log viewer, Landscape/Portrait ergonomics, AccessKit `0.25.2`, main-thread `UiHost`, opt-in `gui-wgpu` `WgpuEguiUiHost` with `egui 0.38`/`wgpu 30`/`winit 0.30`/AccessKit)
- **App & Mobile FFI:** `browser-app` (embeddable runtime consolidating engine & subsystems into `SharedStateOrchestrator<PureRustWebEngine>` with embedded `HostBridgeState` + safe non-panicking startup + opt-in `gui-wgpu` persistent `WgpuEguiUiHost` desktop event loop + Pure-Rust MCP `2026-07-28` stdio CLI `--mcp-stdio` + `DesktopOsTerminalRunner` + TLS policy) · `browser-app-ffi` (modularized panic-safe C-ABI FFI bridge & C99 header with tabs, viewport/safe-area, touch/overlay dismissal, handoff, pre-auth, and WCAG 2.2 `AccessibilitySnapshot`)

### Quickstart (Runnable Today on `main`)

```bash
# 1. Type-check and test all 9 workspace crates (Rust 2024 / 1.100.1)
cargo check --workspace
cargo test --workspace

# 2. Run the unified CLI entrypoint (add `--features gui-wgpu` for the persistent desktop event loop)
cargo run -p browser-app -- --help
cargo run -p browser-app -- --gui
cargo run -p browser-app --features gui-wgpu -- --gui
cargo run -p browser-app --features gui-wgpu -- --dry-run
cargo run -p browser-app -- --headless
cargo run -p browser-app -- --mcp-stdio
cargo run -p browser-app -- --mcp-stdio --mcp-framing auto
cargo run -p browser-app -- --mcp-stdio --mcp-framing ndjson
cargo run -p browser-app -- --mcp-stdio --mcp-framing content-length

# 3. Verify mobile/portable builds (--no-default-features) and governance sync
cargo test -p browser-app-ffi --no-default-features
python3 scripts/audit_repo_state.py
./scripts/check_docs_sync.sh
```

> **Current Workspace Status (Phases 1–2 Implemented; Phases 3–5 Foundations Merged through PR #164 / `90b7d08a`, including PR #138–#164; Phase 6 Planned):**
> - **Implemented on `main`:** 9-crate Rust 2024 (`1.100.1`) Pure-Rust workspace with `<1,000` production lines per module and zero production `.unwrap()`/`.expect()`/`panic!()` across all **9 of 9** workspace crates (completed by PR #151 `browser-app-ffi` modularization & FFI safety audit), `Cargo Deny` green across all features (`egui` `default_fonts` removed, `android-activity` `cc` wrapper scoped, `THIRD_PARTY_LICENSES.md` at 535 crates; PR #132), crates.io/docs.rs registry metadata across all 9 crates & automated GitHub SEO metadata/social preview sync; `web-engine` (`html5ever`, Pure-Rust CSS `@media` query parsing & live responsive/WCAG 2.2 cascade in PR #140 & #147, `taffy`, worker-thread `boa_engine`, Pure-Rust `wasmi 2.0` with deterministic `WasmExecutionReport::fuel_consumed` and `wasmtime`/`wasmtime-wasi` banned, optional `adblock`, compressed Pure-Rust `miniz_oxide` PNG codec & pre-render static-frame deduplication in PR #156, CPU PNG/SoM rasterizer, GPU-free viewport video recording & granular capture, Pure-Rust web page translation with agent translation overrides `DefaultEnglish`/`OriginalLanguage`/`UserRequestedLanguage` in PR #163, zero-`HashSet` Merkle semantic diff fast paths in PR #149, modularized `backend/`, `capture/`, `dom/`, `recorder/`, `semantic/`, `translation/`, `wasm/` submodules); `file-normalizer` (4-channel bundles, deduplicated `llm_compact`, `HtmlNormalizer` projected fast paths in `html/extract.rs` & query-only `Bm25Slicer` in PR #148, compressed `miniz_oxide` PNG codec in `converter/image.rs` in PR #156, `exact_copy.rs` with 100% indentation preservation, explicit non-rendering char markers & >10k-char untruncated auto-export in PR #163, modularized `video/` and zero-panic audited `converter/` submodules, optional `yolowdoc`/`yolowpdf`/`ocrs`, `tantivy` BM25); `media-describer` (modularized `site_description/` functional + visual site text description & metadata fallback); `browser-core` (taint firewall, Zero-Token Sleep, circuit breaker, non-pausable `AuditSink`, `AgentDisclosure`, `rights/` `robots.txt`/TDM opt-out, BYOK `ApiKeyVault`/`TaintGuardedVault`, `authorization/` granular pre-authorizations/risk scoring/agent OAuth & cookie storage + bidirectional 1,000-char sanitized authorization messages in PR #161, `tab_context.rs` per-tab dual/secondary context isolation with `TabContextMode::DualIsolated` default ON & un-bypassable terminal sandbox/HITL in PR #161, `action_log/` segmented browser action logs with single-pass queries in PR #157 & JSON/NDJSON export/import, per-tab navigation history stack, `browsing/` `BookmarkStore`/`BrowsingHistoryStore` with query secret redaction/`DownloadRegistry` with bidi/zero-width/dotfile filename hardening, 3 refreshed built-in Modern Web Guidance `SKILL.md` profiles `modern-web-guidance-{human,agent,llm}` in PR #137, `sandbox/` WASI/terminal HITL boundaries); `agent-mcp` (modularized `governance_core/`, `orchestrator/`, `async_orchestrator/`, `multi_agent_bridge/`, `protocol/`, fine-grained lock splitting & off-lock preparation/normalization in PR #157, 100%-parity per-tab `AsyncSharedStateOrchestrator`, Pure-Rust zero-dep JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server in `stdio_transport.rs` & wire codec/dispatcher in `protocol/jsonrpc.rs` + `protocol/tool_catalog.rs` in PR #141 & #143, `WasmiWasiSandbox` & bounded base64 `module_bytes` in `wasi_runtime.rs`, MCP `2026-07-28` handoff tickets, zero-polling `HandoffWaitGate`, `Arc<SemanticGraph>` rollback checkpoints & metadata-only MCP checkpoint summaries in PR #150, multi-agent text-only chat controls with 10k-char cap, 1 msg/sec rate limit & automatic permanent spam ban in PR #162, session handoff workspace & action-log/pre-auth MCP wiring, default built-in guidance skills, zero production panics); `browser-ui` (modularized `shell/`, `layout/`, `host/`, `accessibility/`, `wgpu_host/`, browsing controls, granular pre-auth prompts, live AI inspector/rollback, segmented action log viewer, Landscape/Portrait ergonomics, AccessKit `0.25.2` chrome+viewport bridge, WCAG 2.2 & HiDPI, main-thread `UiHost`/`HostBridgeState` boundary and opt-in `gui-wgpu` `WgpuEguiUiHost` with `egui 0.38`/`wgpu 30`/`winit 0.30`/AccessKit per [ADR 0004](./docs/adr/0004-gui-gpu-stack-alignment.md)); `browser-migrator` (modularized `sqlite_reader/`, `portable/` Argon2id+XChaCha20Poly1305 encrypted exports, Netscape HTML/CSV, `desktop/`); `browser-app` (modularized `lib.rs` submodules, `SharedStateOrchestrator<PureRustWebEngine>` engine & subsystem consolidation, embedded `HostBridgeState`, end-to-end WCAG 2.2 CSS `@media` preference cascade wiring in PR #160, opt-in `gui-wgpu` feature & persistent `WgpuEguiUiHost` desktop event loop in `src/main.rs` with `--gui`/`--dry-run` in PR #135, opt-in `wasmi 2.0` WASI sandbox wired end-to-end in PR #138, live Pure-Rust MCP `2026-07-28` stdio CLI mode in `src/mcp_stdio.rs` & `src/main.rs` with `--mcp-stdio`, `--mcp-framing <auto|ndjson|content-length>`, `--help`, and `stderr`-only diagnostics in PR #155, built-in guidance skills, non-panicking startup, `DesktopOsTerminalRunner`, `FileAuditSink`, Pure-Rust `TlsProviderProfile` per [ADR 0005](./docs/adr/0005-tls-crypto-provider-policy.md)); `browser-app-ffi` (modularized private submodules `accessibility`, `handoff`, `lifecycle`, `navigation`, `string_ffi`, `types`, `viewport` & FFI safety audit in PR #151; expanded panic-safe mobile C-ABI bridge for tabs, viewport/orientation/safe-area, touch/overlay dismissal, handoff, pre-auth, WCAG 2.2 `AccessibilitySnapshot`, and `browser_app_set_media_preferences` C-ABI in PR #160 + 8-target Android/iOS/ARM64 CI); black-box adversarial security, dual-context & auth-messages (PR #164), C-ABI, SQLite/migration, `gui-wgpu`, MCP stdio CLI, and end-to-end test suites across all 9 workspace crates (PR #107, #108, #114, #116–#118, #142, #144–#146, #155, #164); and full community health & discoverability files ([`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md), [`SUPPORT.md`](./SUPPORT.md), [`CHANGELOG.md`](./CHANGELOG.md), [`llms.txt`](./llms.txt)).
> - **Planned (Behind Clean Traits):** Concrete `rmcp` transport / live CDP WebSocket / outbound HTTPS transport (Phase 3), `anyrender_vello`/`blitz-dom` GPU web viewport rendering & live Headless <-> GUI window attach/detach (Phase 4), TOML/desktop profile scrapers & OS keyring decryption (Phase 5), and local multimodal ML backends (`candle`/`symphonia`, Phase 6).

---

## Documentation Index

### Core Guides & ADRs

- [**CONTRIBUTING.md**](./CONTRIBUTING.md) — Rust toolchain setup, `vendor_reference/` setup, Pure-Rust & `deny.toml` governance, local verification commands, and PR expectations.
- [**AGENTS.md**](./AGENTS.md) — Repository navigation rules, verified 9-crate DAG boundaries, security invariants, and phase-gated development rules for AI coding agents.
- [**docs/architecture.md**](./docs/architecture.md) — Expanded 9-crate dependency DAG, trait boundaries, `#![forbid(unsafe_code)]` module invariants, triple-mode shared-state orchestration, and module ownership.
- [**docs/roadmap.md**](./docs/roadmap.md) — Authoritative 6-phase roadmap with entry and exit gates (Phases 1–2 implemented and Phases 3–5 foundations merged through PR #164 / `90b7d08a`, including PR #138–#164; remaining Phases 3–6 work planned).
- [**docs/security.md**](./docs/security.md) — Fail-closed taint firewall, 3-action anti-loop circuit breaker, Zero-Token Sleep (`WaitingForHuman`), non-pausable audit/disclosure, BYOK vault, granular pre-auth/OAuth, rollback journal, segmented action logs, WASI/terminal HITL boundaries, `robots.txt`/TDM opt-out, Pure-Rust TLS policy, and supply-chain governance.
- [**docs/cross-device.md**](./docs/cross-device.md) — `DeviceFormFactor` breakpoints, responsive UI layouts, embeddable `BrowserApp` / `browser-app-ffi` C-ABI library boundary, and `--no-default-features` platform feature gates.
- [**docs/github-automation.md**](./docs/github-automation.md) — GitHub Actions CI/CD workflows (including post-merge `alignment-audit.yml`), PR automation, release packaging, and branch protection rules.
- [**docs/adr/0001-pure-rust-workspace-boundaries.md**](./docs/adr/0001-pure-rust-workspace-boundaries.md) — ADR 0001: Pure-Rust workspace boundaries & governance ([ADR template](./docs/adr/template.md)).
- [**docs/adr/0002-four-channel-bundle-contract.md**](./docs/adr/0002-four-channel-bundle-contract.md) — ADR 0002: Two-layer 4-channel normalization bundle contract (on-disk layout vs. in-memory `NormalizedBundle` enrichment & projection).
- [**docs/adr/0003-pure-rust-policy-and-exception-registry.md**](./docs/adr/0003-pure-rust-policy-and-exception-registry.md) — ADR 0003: Single canonical Pure-Rust & `deny.toml` policy ownership and formal ADR Exception Registry.
- [**docs/adr/0004-gui-gpu-stack-alignment.md**](./docs/adr/0004-gui-gpu-stack-alignment.md) — ADR 0004: GPU/GUI stack alignment (`wgpu 30`, `winit 0.30`, `egui 0.38`, `blitz-dom`) and main-thread `UiHost` boundary.
- [**docs/adr/0005-tls-crypto-provider-policy.md**](./docs/adr/0005-tls-crypto-provider-policy.md) — ADR 0005: Pure-Rust TLS crypto provider policy (`TlsProviderProfile`, `rustls-no-provider` seam) and Post-Quantum (`X25519MLKEM768`) governance.
- [**repo-state.json**](./repo-state.json) & [**scripts/audit_repo_state.py**](./scripts/audit_repo_state.py) — Machine-readable workspace state manifest and standalone audit script (refresh `repo-state.json` whenever a PR adds crates, updates workspace milestones, or changes `deny.toml` exceptions).

### Compliance, Community & Discoverability

- [**PRIVACY.md**](./PRIVACY.md) — Privacy policy, GDPR/CCPA data flows, zero-telemetry disclosure, external LLM data-sharing boundaries, and `PrivacyConfig` default status.
- [**SECURITY.md**](./SECURITY.md) — Private vulnerability disclosure policy, response SLAs, and supported phase scope.
- [**ACCESSIBILITY.md**](./ACCESSIBILITY.md) — WCAG 2.2 settings (`AccessibilityConfig`), unified AccessKit `0.25.2` chrome+viewport bridge, and Phase 4 native accessibility plan.
- [**THIRD_PARTY_LICENSES.md**](./THIRD_PARTY_LICENSES.md) — Auto-generated third-party crate license inventory and `MPL-2.0` source-availability notices (`adblock` / planned `symphonia`).
- [**CODE_OF_CONDUCT.md**](./CODE_OF_CONDUCT.md) · [**SUPPORT.md**](./SUPPORT.md) · [**CHANGELOG.md**](./CHANGELOG.md) · [**llms.txt**](./llms.txt) — Community health guidelines, support routing, release history, and AI-discoverable documentation index.

### Workspace Crate Guides

- [`browser-core`](./crates/browser-core/README.md) — Domain types, TOML config, tab manager (with per-tab navigation history), `BookmarkStore`, `BrowsingHistoryStore`, `DownloadRegistry` (bidi/dotfile hardened), Handoff controller, circuit breaker, taint firewall, BYOK vault, granular pre-auth/OAuth, segmented action logs, built-in `SKILL.md` profiles, and `DeviceFormFactor`.
- [`web-engine`](./crates/web-engine/README.md) — `WebEngineBackend`, `PureRustWebEngine` (`html5ever`, `taffy`, worker-thread `boa_engine`, `wasmi 2.0` with deterministic `fuel_consumed`, optional `adblock`), granular screenshot/video capture, Pure-Rust web page translation, Merkle semantic diffing, and Set-of-Mark overlays.
- [`file-normalizer`](./crates/file-normalizer/README.md) — 4-channel document normalization, 100% code indentation preservation, Pure-Rust bidirectional media format converter, optional `yolowdoc`/`yolowpdf`/`ocrs`, and `tantivy` BM25 search.
- [`media-describer`](./crates/media-describer/README.md) — Async `MediaDescriber` trait, functional & visual site text description (`site_description`), and `MetadataFallbackDescriber` (ready for Phase 6 local ML).
- [`agent-mcp`](./crates/agent-mcp/README.md) — Sans-I/O `GovernanceCore`, `SharedStateOrchestrator`, 100%-parity per-tab `AsyncSharedStateOrchestrator`, `WasmiWasiSandbox` & bounded base64 `module_bytes`, rollback journal, multi-agent & non-agentic LLM bridge, session handoff workspace, CDP, headless LLM web grounding, and zero production `.expect()`.
- [`browser-migrator`](./crates/browser-migrator/README.md) — Cross-platform JSON portable migration (`JsonPortableMigrator`), Argon2id+XChaCha20Poly1305 encrypted exports (`portable/`), SQLite 3 B-tree reader (`sqlite_reader/`), Netscape HTML/CSV, and feature-gated `desktop-profiles` scraping (`desktop/`).
- [`browser-ui`](./crates/browser-ui/README.md) — Browsing controls, pre-auth prompts, AI inspector/rollback, action log viewer, responsive PC/Tablet/Phone Landscape/Portrait layouts, unified input, AccessKit `0.25.2` bridge, main-thread `UiHost` boundary, opt-in `gui-wgpu` `WgpuEguiUiHost` (`wgpu_host/` with `egui 0.38`/`wgpu 30`/`winit 0.30`/AccessKit), Handoff switch view model, and `HeadlessUiShell`.
- [`browser-app`](./crates/browser-app/README.md) — Embeddable `BrowserApp` library consolidating engine & subsystems into `SharedStateOrchestrator<PureRustWebEngine>` with embedded `HostBridgeState`, non-panicking startup, `DesktopOsTerminalRunner`, `FileAuditSink`, Pure-Rust `TlsProviderProfile`, and unified Headless + GUI desktop CLI entrypoint.
- [`browser-app-ffi`](./crates/browser-app-ffi/README.md) — Expanded panic-safe C-ABI FFI bridge (`rlib`, `staticlib`, `cdylib`) and C99 header (`include/browser_app_ffi.h`) for Desktop, Android, and iOS host shells (tabs, viewport/safe-area, touch/overlay dismissal, handoff, pre-auth, WCAG 2.2 `AccessibilitySnapshot`).

---

## 9-Crate Architecture & Dependency Flow

The workspace is structured as a strict **Directed Acyclic Graph (DAG)** with **zero circular dependencies**, verified by `cargo metadata --no-deps --format-version 1` and [`scripts/check_docs_sync.sh`](./scripts/check_docs_sync.sh).

```text
                         ┌─────────────────────────────────────┐
                         │           browser-app-ffi           │
                         │  Panic-safe C-ABI FFI bridge (C99)  │
                         │  (depends on browser-app/core/ui)   │
                         └──────────────────┬──────────────────┘
                                            ▼
                         ┌─────────────────────────────────────┐
                         │             browser-app             │
                         │  Unified lib + desktop entrypoint   │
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

| Crate | Internal Workspace Deps | Responsibility | Key Boundaries |
| --- | --- | --- | --- |
| `crates/browser-core` | `none` | Core domain types, TOML config, tab/session manager (with per-tab navigation history, `tab_context.rs` dual/secondary context isolation with `TabContextMode::DualIsolated` default ON & un-bypassable terminal sandbox/HITL in PR #161, and scoped `clear_browsing_data`/`rotate_session`), `browsing/` (`BookmarkStore`, `BrowsingHistoryStore` with query secret redaction, `DownloadRegistry` with bidi/zero-width/dotfile filename hardening), triple-mode Handoff state machine (Zero-Token Sleep), 3-action anti-loop circuit breaker, taint firewall, non-pausable `audit` (`AuditSink`/`AgentDisclosure`), BYOK `vault` (`ApiKeyVault`/`TaintGuardedVault`), granular `authorization/` (pre-auth policies, risk/trust scoring, agent OAuth/cookie vault, bidirectional 1,000-char sanitized auth messages in PR #161), segmented `action_log/` (single-pass queries in PR #157 + analyzer + JSON/NDJSON export/import), built-in Modern Web Guidance `builtin_skills`, `sandbox/` (`WasiSandbox`/desktop-gated `TerminalBackend`), `rights/` (`robots.txt`/TDM opt-out), and `DeviceFormFactor`. | `#![forbid(unsafe_code)]`; free of GUI (`egui`), concrete web engines (`blitz`/`boa_engine`), and desktop-only process/filesystem assumptions. |
| `crates/web-engine` | `none` | `WebEngineBackend`, runtime-agnostic `AsyncWebEngineBackend` & `WebEngineFactory`, `PureRustWebEngine` (`backend/` submodules, `html5ever` DOM/CSS cascade with Pure-Rust CSS `@media` query parsing & live responsive/WCAG 2.2 cascade in PR #140 & #147, `taffy` layout, persistent worker-thread `BoaJsRuntime` with per-page realm reset, Pure-Rust `wasmi 2.0` Wasm runtime with deterministic `WasmExecutionReport::fuel_consumed`, optional `adblock`), compressed Pure-Rust `miniz_oxide` PNG codec & pre-render static-frame deduplication (PR #156), GPU-free CPU PNG & Set-of-Mark `render` rasterizer, viewport video `recorder`, granular `capture` (device profiles, orientation, aspect ratio, quality, FPS, zoomed region crops), Pure-Rust web page `translation` engine (with agent translation overrides `DefaultEnglish`/`OriginalLanguage`/`UserRequestedLanguage` in PR #163), `MockWebEngine`, zero-`HashSet` Merkle semantic diffing (`semantic/` submodules; PR #149), and compatibility diagnostics. | `#![forbid(unsafe_code)]`; zero internal workspace dependencies; optional `js`, `layout`, `wasmi`, and `adblock` (`MPL-2.0` isolated) Cargo features; compiles cleanly with `--no-default-features`. |
| `crates/media-describer` | `browser-core` | Object-safe async `MediaDescriber` trait, functional & visual site text description (`site_description`), and `MetadataFallbackDescriber` scaffolding (`Image`, `Video`, `Audio`) with mandatory taint provenance and explicit URI scheme validation. | Minimal dependency graph (`browser-core` only) and zero heavy ML dependencies; ready for `candle`/`symphonia` in Phase 6. |
| `crates/file-normalizer` | `browser-core`, `web-engine` | Two-layer 4-channel document normalization ([ADR 0002](./docs/adr/0002-four-channel-bundle-contract.md)) with mandatory taint provenance and explicit URI scheme validation: on-disk 4-channel layout (`content.md`, `images_manifest.json` + `images/`, `video_manifest.json` + `video/`, `audio_manifest.json` + `audio/`) and in-memory `NormalizedBundle` enrichment (`raw`, `semantic_graph`, `code_blocks`) with `ChannelSelection` / `ProjectedNormalizedBundle` projection (deduplicated `llm_compact` & `HtmlNormalizer` projected fast paths in `html/extract.rs`; PR #148); `exact_copy.rs` (100% indentation preservation, explicit non-rendering char markers & >10k-char untruncated auto-export; PR #163); `PlainTextNormalizer`, `HtmlNormalizer`, `video/` submodules, zero-panic audited Pure-Rust bidirectional media format `converter/` submodules (with compressed `miniz_oxide` PNG codec in PR #156), optional Pure-Rust converters (`yolowdoc`, `yolowpdf`, `ocrs`), query-only `Bm25Slicer`, and `Bm25ChunkIndex` (`tantivy`). | Preserves 100% code indentation across fenced Markdown, `<pre>`, `<code>`, CSS `white-space`, and monospace web editors; optional converters/search gated behind Cargo features (`documents`, `pdf`, `ocr`, `search`). |
| `crates/browser-migrator` | `browser-core` | Bidirectional migration interfaces with explicit platform-gated Cargo features: portable JSON bundles (`JsonPortableMigrator`) with Argon2id + XChaCha20Poly1305 encrypted exports (`EncryptedPortableBundle`, `portable/` submodules), Pure-Rust Netscape HTML & RFC 4180 CSV (`formats`), zero-dependency read-only SQLite 3 B-tree parser (`sqlite_reader/` submodules), and `desktop-profiles` local scraping scaffolding (`desktop/` submodules, desktop only; TOML bundle serialization planned for Phase 5). | `#![forbid(unsafe_code)]`; compiles cleanly with `--no-default-features` for Android/iOS without desktop FS or keyring assumptions; zero `toml` dependency currently. |
| `crates/browser-ui` | `browser-core` | Human browser UX/UI controls (`browsing`), granular pre-auth prompts (`safety_prompt`), live AI inspector/rollback (`ai_inspector`), segmented action log viewer (`action_log_ui`), responsive PC/Tablet/Phone Landscape/Portrait layout breakpoints, deterministic chrome geometry, unified touch/pointer/keyboard input, HiDPI `scale_factor` & WCAG 2.2 preferences (`prefers_reduced_motion`, `font_scale`, BCP 47 `lang`), unified AccessKit `0.25.2` chrome+viewport bridge (`accessibility/` submodules), main-thread `UiHost`/`HostBridgeState` boundary and opt-in `gui-wgpu` `WgpuEguiUiHost` (`wgpu_host/` submodules with `egui 0.38`/`wgpu 30`/`winit 0.30`/AccessKit per [ADR 0004](./docs/adr/0004-gui-gpu-stack-alignment.md)), Handoff switch view model, granular settings, and `HeadlessUiShell`. | `#![forbid(unsafe_code)]`; default build (`default = []`) stays decoupled from concrete GPU/GUI toolkits (`gui-wgpu` is strictly opt-in). |
| `crates/agent-mcp` | `browser-core`, `file-normalizer`, `web-engine` | Sans-I/O `GovernanceCore` (with fine-grained lock splitting & off-lock preparation in PR #157) powering `SharedStateOrchestrator` and 100%-parity per-tab `AsyncSharedStateOrchestrator` (with `WebEngineFactory`, consolidation accessors, default built-in guidance skills, and zero production `.expect()`), Pure-Rust zero-dep JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server (`stdio_transport.rs`) & wire codec/dispatcher (`protocol/jsonrpc.rs`, `protocol/tool_catalog.rs`; PR #141, #143), `WasmiWasiSandbox` adapter & bounded base64 `module_bytes` (`wasi_runtime.rs`), MCP `2026-07-28` non-blocking handoff tickets, Zero-Token Sleep `HandoffWaitGate`, WASI/desktop-terminal HITL tool wiring, `Arc<SemanticGraph>` action checkpointing & metadata-only MCP summaries in `rollback` journal (PR #150), `multi_agent_bridge` (multi-agent & non-agentic LLM bridge with live human inspection, text-only chat controls, 10k-char cap, 1 msg/sec rate limit & automatic permanent spam ban; PR #162), `session_handoff` workspace & action-log/pre-auth MCP wiring, non-pausable `AuditSink` & `AgentDisclosure`, `RightsPolicyEvaluator` opt-out gate, BYOK vault governance, CDP bridge, and headless LLM web grounding. | `#![forbid(unsafe_code)]`; enforces Zero-Token Sleep (`WaitingForHuman`), 3-action anti-loop circuit breaker, and fail-closed taint checks; concrete `rmcp` transport wiring planned for Phase 3. |
| `crates/browser-app` | `agent-mcp`, `browser-core`, `browser-migrator`, `browser-ui`, `file-normalizer`, `media-describer`, `web-engine` | Unified entrypoint (`src/lib.rs` modularized into focused private submodules + `src/mcp_stdio.rs` + `src/main.rs`) supporting `Headless`/`Gui` state hot-swap, host-target embedding (`Desktop`, `Android`, `Ios`), `SharedStateOrchestrator<PureRustWebEngine>` engine & subsystem consolidation, embedded `HostBridgeState` wiring, end-to-end WCAG 2.2 CSS `@media` preference cascade wiring (PR #160), opt-in `gui-wgpu` persistent `WgpuEguiUiHost` desktop event loop (`egui 0.38`/`wgpu 30`/`winit 0.30`/`AccessKit 0.25`, `--gui`, `--dry-run`; PR #135), opt-in `wasmi 2.0` WASI sandbox wired end-to-end (PR #138), live Pure-Rust MCP `2026-07-28` stdio CLI (`--mcp-stdio`, `--mcp-framing <auto|ndjson|content-length>`, `-h`/`--help`; PR #155), pre-auth/OAuth vault, AI inspector/rollback, segmented action logs, site describer, translation, format converter, granular capture, core browsing controls/drawers, refreshed built-in Modern Web Guidance skills, non-panicking startup, scoped `clear_browsing_data`/`rotate_session`, desktop-gated `FileAuditSink` & `DesktopOsTerminalRunner`, DPI/font-scale forwarding, WASI/terminal sandbox boundaries, and Pure-Rust `TlsProviderProfile` policy ([ADR 0005](./docs/adr/0005-tls-crypto-provider-policy.md)). | `#![forbid(unsafe_code)]`; consolidates `PureRustWebEngine` inside `SharedStateOrchestrator`, embeds `HostBridgeState`, runs the opt-in `gui-wgpu` desktop event loop, and serves `--mcp-stdio` JSON-RPC 2.0 over `stdin`/`stdout` with `stderr`-only diagnostics; live `anyrender_vello`/`blitz-dom` GPU web viewport composition planned for Phase 4. |
| `crates/browser-app-ffi` | `browser-app`, `browser-core`, `browser-ui` | Modularized (`accessibility`, `handoff`, `lifecycle`, `navigation`, `string_ffi`, `types`, `viewport` private submodules & FFI safety audit; PR #151) Pure-Rust, panic-safe C-ABI FFI bridge (`rlib`, `staticlib`, `cdylib`) over an opaque `BrowserAppHandle` with checked-in C99 header (`include/browser_app_ffi.h`) covering tabs, viewport/orientation/safe-area, touch/overlay dismissal (`browser_app_dismiss_overlay`), handoff, pre-auth, WCAG 2.2 `AccessibilitySnapshot`, and `browser_app_set_media_preferences` C-ABI (PR #160), plus 8-target Android/iOS/ARM64 CI cross-check matrix. | Zero new third-party dependencies; `<1,000` prod lines/module & zero prod panics; `unsafe` confined strictly to validated `extern "C"` entrypoints wrapped in `std::panic::catch_unwind`; defaults to minimal portable features (`default = []`). |

---

## Roadmap: Implemented vs. Planned (Phases 1–6)

| Phase | Status | Scope & Key Crates |
| --- | --- | --- |
| **Phase 1** | **Implemented** | Pure-Rust Cargo workspace DAG (Rust 2024 / `1.100.1`), `browser-core` (config, tab manager, Handoff state machine, Zero-Token Sleep, circuit breaker, taint firewall, device form factors), `browser-migrator` JSON portable bundles (`JsonPortableMigrator`) + `desktop-profiles` feature gate, `browser-ui` layout/input/handoff models + `HeadlessUiShell`, `agent-mcp` `SharedStateOrchestrator` traits & circuit breaker, `media-describer` `MetadataFallbackDescriber`, `browser-app` unified library/CLI entrypoint, and `deny.toml` Pure-Rust governance. |
| **Phase 2** | **Implemented** | `web-engine` Pure-Rust engine (`PureRustWebEngine` with `html5ever`, `taffy`, `boa_engine`, `wasmi 2.0`, optional `adblock`, Merkle semantic diffing, Set-of-Mark overlays) and `file-normalizer` 4-channel pipeline (`PlainTextNormalizer`, `HtmlNormalizer` with 100% indentation preservation, bidirectional media format converter, optional `yolowdoc`/`yolowpdf`/`ocrs` converters, and `tantivy` `Bm25ChunkIndex`). |
| **Phase 3** | **In Progress (Core Foundations & Live MCP Stdio CLI Implemented; Network Transports Planned)** | **Implemented (through PR #164 / `90b7d08a`, including PR #138–#164):** Modularization (`<1,000` prod lines/module) and zero production `.unwrap()`/`.expect()`/`panic!()` across all **9 of 9** workspace crates (completed by PR #151 `browser-app-ffi` modularization & FFI safety audit); `Cargo Deny` green fix (`THIRD_PARTY_LICENSES.md` at 535 crates; PR #132); sans-I/O `GovernanceCore` (`governance_core/`) with 100%-parity per-tab `AsyncSharedStateOrchestrator` (`async_orchestrator/`), fine-grained lock splitting, off-lock preparation/normalization & single-pass `action_log` queries (PR #157), Pure-Rust zero-dep JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server (`stdio_transport.rs`) & wire codec/dispatcher (`protocol/jsonrpc.rs`, `protocol/tool_catalog.rs`; PR #141, #143) wired live into `browser-app` CLI (`src/mcp_stdio.rs`, `--mcp-stdio`, `--mcp-framing <auto|ndjson|content-length>`, `--gui`, `-h`/`--help`; PR #155), `WasmiWasiSandbox` & end-to-end opt-in `wasmi 2.0` WASI sandbox wiring in `browser-app` (PR #138), refreshed 3 built-in Modern Web Guidance `SKILL.md` profiles (PR #137); MCP `2026-07-28` non-blocking handoff tickets, Zero-Token Sleep `HandoffWaitGate`, per-tab `AsyncWebEngineBackend`; Pure-Rust CSS `@media` query parsing & live responsive/WCAG 2.2 cascade in `PureRustWebEngine` (PR #140, #147); performance fast paths (`file-normalizer` deduplicated `llm_compact`, `HtmlNormalizer` projected fast paths & query-only `Bm25Slicer` in PR #148; `web-engine` zero-`HashSet` Merkle semantic diff in PR #149; `agent-mcp` `Arc<SemanticGraph>` rollback checkpoints & metadata-only MCP summaries in PR #150; compressed Pure-Rust `miniz_oxide` PNG codec & pre-render static-frame deduplication in PR #156); GPU-free CPU PNG/SoM rasterizer, viewport video recording (`recorder/`) & granular capture (`capture/`), Pure-Rust web page translation (`translation/`) with agent translation overrides (`DefaultEnglish`/`OriginalLanguage`/`UserRequestedLanguage`) & `file-normalizer::exact_copy` with non-rendering char markers + >10k-char auto-export (PR #163), persistent worker-thread `BoaJsRuntime`, Pure-Rust `wasmi 2.0` Wasm runtime (`wasm/`) with deterministic `WasmExecutionReport::fuel_consumed` (`wasmtime` banned); functional+visual site description (`site_description/`); zero-panic audited `file-normalizer::converter/` submodules; non-pausable `AuditSink`/`FileAuditSink`, `AgentDisclosure`, scoped `clear_browsing_data`/`rotate_session`, `rights/` `robots.txt`/TDM opt-out policy, BYOK `ApiKeyVault`/`TaintGuardedVault`, `authorization/` granular pre-authorizations/risk scoring/agent OAuth & cookie vault + bidirectional 1,000-char sanitized auth messages & per-tab dual/secondary context isolation (`TabContextMode::DualIsolated` default ON, un-bypassable terminal sandbox/HITL; PR #161), `action_log/` segmented browser action logs, per-tab navigation history & `browsing/` hardened stores, `multi_agent_bridge/` (with text-only chat controls, 10k-char cap, 1 msg/sec rate limit & automatic permanent spam ban; PR #162), `session_handoff.rs`, `sandbox/` WASI & desktop-gated `DesktopOsTerminalRunner` HITL boundaries, Pure-Rust TLS policy ([ADR 0005](./docs/adr/0005-tls-crypto-provider-policy.md)), `BrowserApp` consolidation with non-panicking startup, and black-box adversarial security/regression suites across all 9 crates (PR #107, #108, #114, #116–#118, #142, #144–#146, #155, #164). **Planned:** Concrete `rmcp` transport wiring, live CDP socket, HTTP/CLI grounding server, and outbound TLS/HTTP transport. |
| **Phase 4** | **In Progress (Opt-in `gui-wgpu` `WgpuEguiUiHost` & Desktop Event Loop, `HostBridgeState`, End-to-End CSS `@media` Cascade, UX/UI & Accessibility Implemented; GPU Web Viewport Planned)** | **Implemented (through PR #164 / `90b7d08a`, including PR #138–#164):** Opt-in `gui-wgpu` `WgpuEguiUiHost` (`wgpu_host/` submodules with `egui 0.38`, `wgpu 30`, `winit 0.30`, and `AccessKit 0.25.2`/`accesskit_winit` per [ADR 0004](./docs/adr/0004-gui-gpu-stack-alignment.md)), persistent `WgpuEguiUiHost` desktop event loop in `browser-app/src/main.rs` (`--features gui-wgpu`, `--gui`, `--dry-run`, display-server detection; PR #135, #155), embedded `HostBridgeState` wiring in `BrowserApp`, Pure-Rust CSS `@media` query parsing & live responsive/WCAG 2.2 cascade wired end-to-end across `PureRustWebEngine`, `browser-app`, and `browser-app-ffi` (`browser_app_set_media_preferences`; PR #140, #147, #160), modularized `browser-ui` (`shell/`, `layout/`, `host/`, `accessibility/`), human browser UX/UI controls (`browsing.rs`), granular pre-auth prompts (`safety_prompt.rs`), live AI inspector/rollback (`ai_inspector.rs`), segmented action log viewer (`action_log_ui.rs`), Landscape/Portrait ergonomics, adversarial `browser-ui` UX/WCAG 2.2 & `wgpu_host` chrome/fallback/accessibility suites (PR #118, #142), unified AccessKit `0.25.2` chrome+viewport bridge, WCAG 2.2 `prefers_reduced_motion`/`font_scale`/BCP 47 `lang`, and HiDPI `scale_factor` propagation. **Planned:** `anyrender_vello`/`blitz-dom` GPU web viewport rendering and live Headless <-> GUI window attach/detach in `browser-app`. |
| **Phase 5** | **In Progress (`PureRustWebEngine` Consolidation, Modularized SQLite/HTML/CSV, Encryption, Modularized FFI & Adversarial Suites Implemented; Scrapers Planned)** | **Implemented (through PR #164 / `90b7d08a`, including PR #138–#164):** `BrowserApp` modularization & engine/subsystem consolidation into `SharedStateOrchestrator<PureRustWebEngine>` (PR #119, #127), modularized Pure-Rust read-only SQLite 3 B-tree parser (`sqlite_reader/`), Netscape HTML & RFC 4180 CSV portable formats (`formats`), Argon2id/XChaCha20Poly1305 encrypted migration exports (`portable/` `EncryptedPortableBundle`), `desktop/` scaffolding (PR #122), modularized Pure-Rust `browser-app-ffi` C-ABI crate (`accessibility`, `handoff`, `lifecycle`, `navigation`, `string_ffi`, `types`, `viewport` submodules & FFI safety audit in PR #151; `include/browser_app_ffi.h`, tabs, viewport/orientation/safe-area, touch/overlay dismissal, handoff, pre-auth, WCAG 2.2 `AccessibilitySnapshot`, and `browser_app_set_media_preferences` C-ABI in PR #160), black-box adversarial C-ABI, SQLite/migration, and end-to-end test suites (PR #144, #145, #146), and 8-target Android/iOS/ARM64 CI cross-check matrix. **Planned:** TOML bundle serialization, concrete desktop profile scrapers, OS keyring decryption, and concrete Android/iOS host shell wrappers. |
| **Phase 6** | **Planned** | `media-describer` local multimodal ML backends (`candle`, `symphonia`) for offline image/video/audio description and transcription. |

---

## Cross-Device Strategy (PC, Tablet, Phone)

- **Form-Factor & Breakpoints:** `browser-core::device::DeviceFormFactor` (`Desktop`, `Tablet`, `Phone`) and `browser-ui::layout::LayoutMode` adapt chrome placement (`TopAddressBar` on Desktop/Tablet, `BottomReachableBar` on Phone) and safe-area insets dynamically from viewport dimensions (`< 600px` Phone, `600..1024px` Tablet, `>= 1024px` Desktop).
- **Embeddable App & C-ABI FFI Boundary:** `browser-app` exposes a library crate (`BrowserApp`) and `browser-app-ffi` wraps it behind a panic-safe C99 header (`include/browser_app_ffi.h`) so desktop executables (`src/main.rs`) and mobile host shells (Android JNI/NDK or iOS Swift/FFI) share the exact same runtime, tab state, and handoff machine.
- **Platform-Gated Features:** `browser-migrator` splits functionality into:
  - **Portable API (always enabled):** Cross-platform bookmarks, history, and settings JSON import/export (`PortableMigrationBundle` via `JsonPortableMigrator`) with zero desktop filesystem or OS keyring dependencies.
  - **Desktop Local Profile Scraping (`feature = "desktop-profiles"`):** Enabled by default for desktop Linux/Windows/macOS builds; disabled cleanly via `--no-default-features` on mobile targets.

---

## Pure-Rust & License Governance

Governance is enforced via [`deny.toml`](./deny.toml) and governed by [ADR 0003](./docs/adr/0003-pure-rust-policy-and-exception-registry.md) (see also [`repo-state.json`](./repo-state.json)):

- **100% Pure Rust & OS FFI Scope:** Zero C/C++ `-sys` build or system-library wrappers in `Cargo.lock`. Known FFI and non-Pure-Rust traps (`openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, `tesseract-sys`, `cc`, `cmake`, `bindgen`, `aws-lc-sys`, `ring`, `libsqlite3-sys`, `yeslogic-fontconfig-sys`, `wasmtime`, `wasmtime-wasi`) are explicitly denied in `[bans]` and enforced by `scripts/audit_repo_state.py`. Thin standard platform ABI and WebAssembly binding crates (`libc`, `winapi`, `js-sys`) remain present transitively for OS syscalls and `wasm32` targets without introducing C/C++ build toolchains.
- **Dependency Hygiene:** Workspace dependencies use `default-features = false` with minimal Pure-Rust features enabled explicitly.
- **Permissive Licensing:** Only `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, and `Unlicense` are globally allowed. Copyleft licenses (`GPL`, `AGPL`, `LGPL`) are rejected. See [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md) for the complete crate inventory.
- **Isolated `MPL-2.0` Exceptions:** Strictly scoped in `deny.toml` `[licenses.exceptions]` for optional adblock (`adblock`) and future audio (`symphonia`) components only.
- **External LLM Data-Sharing Boundary:** Phases 1–2 run strictly locally with zero built-in telemetry and no active outbound network transport. When connected to an external MCP, CDP, or grounding LLM client (Phase 3+), DOM/ARIA semantic graphs, normalized 4-channel bundles, and Set-of-Mark overlays may be transmitted to the operator's configured external LLM provider; **Zero-Token Sleep** (`WaitingForHuman`) halts all agent emissions during human intervention. See [`PRIVACY.md`](./PRIVACY.md) and [`docs/security.md`](./docs/security.md).

---

## Local Verification Commands

```bash
# Type-check all 9 workspace crates
cargo check --workspace

# Verify mobile/portable-only builds (no desktop profile scraping)
cargo check -p browser-migrator --no-default-features
cargo test -p browser-migrator --no-default-features
cargo test -p browser-app-ffi --no-default-features

# Lint all crates and test targets with warnings denied
cargo clippy --workspace --all-targets -- -D warnings

# Run all unit and workspace integration smoke tests
cargo test --workspace

# Run the unified application binary:
# - Help (-h / --help): prints CLI usage and exits cleanly
cargo run -p browser-app -- --help

# - Default (no flags) or explicit GUI mode (--gui): selects ExecutionMode::Gui and prints a Phase 1 status line
#   (when built with `--features gui-wgpu` on desktop with a display server, launches WgpuEguiUiHost):
#   Rust-browser Phase 1 initialized | host=Desktop mode=Gui layout=DesktopMultiPane tabs=1 desktop_profiles=true handoff="Human Mode"
cargo run -p browser-app
cargo run -p browser-app -- --gui
cargo run -p browser-app --features gui-wgpu -- --gui

# - Headless mode (--headless): selects ExecutionMode::Headless and prints:
#   Rust-browser Phase 1 initialized | host=Desktop mode=Headless layout=DesktopMultiPane tabs=1 desktop_profiles=true handoff="Headless Grounding"
cargo run -p browser-app -- --headless

# - Opt-in gui-wgpu desktop dry-run (--dry-run): initializes WgpuEguiUiHost and drains initial bridge commands without opening a window
cargo run -p browser-app --features gui-wgpu -- --dry-run

# - Pure-Rust MCP 2026-07-28 stdio JSON-RPC 2.0 server (--mcp-stdio): initializes in Headless mode, serves stdin/stdout,
#   and routes all startup/diagnostic logs strictly to stderr.
#   Framing modes for `--mcp-framing <auto|ndjson|content-length>`: `auto` (default), `ndjson`, or `content-length`
#   (combine with `--dry-run` to validate initialization without entering the stdin/stdout loop).
cargo run -p browser-app -- --mcp-stdio
cargo run -p browser-app -- --mcp-stdio --mcp-framing auto --dry-run
cargo run -p browser-app -- --mcp-stdio --mcp-framing ndjson
cargo run -p browser-app -- --mcp-stdio --mcp-framing content-length

# Verify README documentation, AGENTS.md/repo-state.json counts, compliance docs, and PrivacyConfig defaults stay synced
./scripts/check_docs_sync.sh

# Verify THIRD_PARTY_LICENSES.md matches Cargo.lock and deny.toml
python3 scripts/generate_third_party_licenses.py --check

# Verify repo-state.json alignment with Cargo.toml, governance files, deny.toml, and milestone freshness
python3 scripts/audit_repo_state.py
python3 scripts/audit_repo_state.py --self-test

# Verify Pure-Rust and license governance (requires cargo-deny)
cargo deny check licenses bans sources

# Inspect dependency graph (verify zero circular deps and zero -sys crates)
cargo tree --workspace
```
