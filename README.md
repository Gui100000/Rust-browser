# Rust-browser — 100% Pure-Rust AI Hybrid Browser

[![CI](https://img.shields.io/github/actions/workflow/status/Gui100000/Rust-browser/ci.yml?branch=main&label=CI&logo=github)](https://github.com/Gui100000/Rust-browser/actions/workflows/ci.yml)
[![Docs CI](https://img.shields.io/github/actions/workflow/status/Gui100000/Rust-browser/docs.yml?branch=main&label=Docs%20CI&logo=github)](https://github.com/Gui100000/Rust-browser/actions/workflows/docs.yml)
[![Pre-release](https://img.shields.io/github/v/release/Gui100000/Rust-browser?include_prereleases&label=Pre-release)](https://github.com/Gui100000/Rust-browser/releases)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/Gui100000/Rust-browser)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Rust 2024 | 1.100.1](https://img.shields.io/badge/Rust-2024%20%7C%201.100.1-orange.svg?logo=rust)](./rust-toolchain.toml)
[![100% Pure Rust | Zero -sys](https://img.shields.io/badge/100%25%20Pure%20Rust-Zero%20--sys-brightgreen.svg)](./deny.toml)

A **100% Pure Rust** (Rust 2024, zero C/C++ `-sys` crates) AI-native hybrid browser engineered for **Desktop, Tablet, and Phone** with triple-mode shared-state orchestration (**Human GUI**, **Autonomous MCP/CDP Agent**, and **Headless LLM Grounding**), **Zero-Token Sleep** human handoff, fail-closed taint security, and strict permissive licensing.

![Rust-browser — 100% Pure-Rust AI-native hybrid browser for Desktop, Tablet, and Phone featuring triple-mode orchestration, Pure-Rust web engine, and fail-closed security](./.github/social-preview.png)

> **Pre-Built Downloads (No Compilation Required):** Grab ready-to-run [Windows x86_64 (`v0.1.0-pre.3-windows`)](https://github.com/Gui100000/Rust-browser/releases/tag/v0.1.0-pre.3-windows) or [Android ARM64 (`v0.1.0-pre.3-android`)](https://github.com/Gui100000/Rust-browser/releases/tag/v0.1.0-pre.3-android) prereleases on [GitHub Releases](https://github.com/Gui100000/Rust-browser/releases).
> Or launch a zero-install cloud workspace in [GitHub Codespaces](https://codespaces.new/Gui100000/Rust-browser) ([`.devcontainer/devcontainer.json`](./.devcontainer/devcontainer.json): Rust `1.100.1`, ports `8787` & `9222` pre-forwarded).
> **Code Signing & Policies:** Current Windows prerelease builds are unsigned while Windows Authenticode code signing is in onboarding (verify `SHA256SUMS.txt` before running; see [`SECURITY.md`](./SECURITY.md) and [`PRIVACY.md`](./PRIVACY.md)).
> Once onboarding is active, Windows releases will be signed via SignPath Foundation. Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

### Quickstart (Runnable Today on `main`)

```bash
# 1. Launch the desktop GUI (opt-in Pure-Rust wgpu + egui host)
cargo run -p browser-app --features gui-wgpu -- --gui

# 2. Start the MCP 2026-07-28 stdio JSON-RPC 2.0 server (Headless mode)
cargo run -p browser-app -- --mcp-stdio

# 3. Run the full 9-crate workspace test suite (Rust 2024 / 1.100.1)
cargo test --workspace
```

See [Local Verification Commands](#local-verification-commands) for all CLI flags, opt-in Cargo features, and governance checks.

### MCP Client Configuration (Claude Desktop / Cursor)

Point any MCP stdio client at the compiled `browser-app` binary:

```json
{
  "mcpServers": {
    "rust-browser": {
      "command": "browser-app",
      "args": ["--mcp-stdio"]
    }
  }
}
```

### 9-Crate Architecture at a Glance

- **Core & Engine Leaves:** `browser-core` (policies, taint firewall, Zero-Token Sleep, BYOK vault, pre-auth/OAuth, dual tab context, action logs, browsing stores, rights, WASI/terminal HITL) and `web-engine` (`html5ever`, CSS `@media`, `taffy`, worker-thread `boa_engine`, `wasmi 2.0`, optional `adblock`/`net`, CPU PNG/SoM, video capture, Pure-Rust translation).
- **Domain & Orchestration:** `file-normalizer` (4-channel bundles, 100% indentation, `exact_copy`, converter/editor, metadata inspector, `tantivy` BM25), `media-describer` (site description & Phase 6 ML boundary), `agent-mcp` (sans-I/O `GovernanceCore`, sync/async MCP/CDP/grounding, stdio transport, rollback, multi-agent bridge), `browser-migrator` (SQLite B-tree, encrypted JSON, HTML/CSV, `desktop/`), and `browser-ui` (controls, drawers, AccessKit `0.25.2`, opt-in `gui-wgpu`).
- **App & Mobile FFI:** `browser-app` (embeddable runtime consolidating engine and subsystems into `SharedStateOrchestrator<PureRustWebEngine>` with `HostBridgeState`, opt-in `gui-wgpu` desktop loop, `--mcp-stdio`/`--mcp-http`/`--remote-debugging-port` CLI, opt-in `net`/`persistence`/`desktop-keyring`/`media` features, `DesktopOsTerminalRunner`, and TLS policy) and `browser-app-ffi` (panic-safe C-ABI FFI bridge & C99 header for Desktop, Android APK shell, and iOS).

> **Current Workspace Status (Phases 1–2 Implemented; Phases 3–5 Foundations Merged on `main`; Phase 6 Planned):**
> - **Implemented on `main`:** 9-crate Rust 2024 (`1.100.1`) Pure-Rust workspace (`<1,000` LOC/mod, zero prod panics, `Cargo Deny`, `tools/repo-tool`), `PureRustWebEngine` (`vello_cpu`+`parley` CSS, Brotli/`encoding_rs`, AccName), `file-normalizer`, `agent-mcp` (opt-in `rmcp-transport`/`rmcp 3.16`), `browser-app` MCP/CDP & opt-in `net`/`persistence`/`desktop-keyring`/`media`, `gui-wgpu`+AccessKit, FFI+Android shell, `v3.0.0` skills, Red-Team QA. See [`CHANGELOG.md`](./CHANGELOG.md).
> - **Planned (Behind Clean Traits):** `anyrender_vello`/`blitz-dom` GPU web viewport rendering & live Headless <-> GUI window attach/detach (Phase 4), TOML/desktop profile scrapers, OS keyring decryption & iOS Swift/VoiceOver host shell wrapper (Phase 5), and local multimodal ML backends (`candle`/`symphonia`, Phase 6).

---

## Documentation Index

### Core Guides & ADRs

- [**CONTRIBUTING.md**](./CONTRIBUTING.md) — Rust toolchain setup, `vendor_reference/` setup, Pure-Rust & `deny.toml` governance, local verification commands, and PR expectations.
- [**AGENTS.md**](./AGENTS.md) — Repository navigation rules, verified 9-crate DAG boundaries, security invariants, and phase-gated development rules for AI coding agents.
- [**docs/architecture.md**](./docs/architecture.md) — Expanded 9-crate dependency DAG, trait boundaries, `#![forbid(unsafe_code)]` module invariants, triple-mode shared-state orchestration, and module ownership.
- [**docs/roadmap.md**](./docs/roadmap.md) — Authoritative 6-phase roadmap with entry and exit gates (Phases 1–2 implemented and Phases 3–5 foundations merged on `main`; remaining Phases 3–6 work planned; see [`CHANGELOG.md`](./CHANGELOG.md) for PR history).
- [**docs/security.md**](./docs/security.md) — Fail-closed taint firewall, 3-action anti-loop circuit breaker, Zero-Token Sleep (`WaitingForHuman`), non-pausable audit/disclosure, BYOK vault, granular pre-auth/OAuth, rollback journal, segmented action logs, WASI/terminal HITL boundaries, `robots.txt`/TDM opt-out, Pure-Rust TLS policy, and supply-chain governance.
- [**docs/cross-device.md**](./docs/cross-device.md) — `DeviceFormFactor` breakpoints, responsive UI layouts, embeddable `BrowserApp` / `browser-app-ffi` C-ABI library boundary, and `--no-default-features` platform feature gates.
- [**docs/pure-rust-web-compatibility.md**](./docs/pure-rust-web-compatibility.md) — Honest guide to what works today in the 100% Pure-Rust web stack (`html5ever`, `taffy`, `vello_cpu`/`parley`, `boa_engine`, `rustls-rustcrypto`) and remaining real-world SPA limitations.
- [**docs/github-automation.md**](./docs/github-automation.md) — GitHub Actions CI/CD workflows (including post-merge `alignment-audit.yml`), PR automation, release packaging, and branch protection rules.
- [**docs/adr/0001-pure-rust-workspace-boundaries.md**](./docs/adr/0001-pure-rust-workspace-boundaries.md) — ADR 0001: Pure-Rust workspace boundaries & governance ([ADR template](./docs/adr/template.md)).
- [**docs/adr/0002-four-channel-bundle-contract.md**](./docs/adr/0002-four-channel-bundle-contract.md) — ADR 0002: Two-layer 4-channel normalization bundle contract (on-disk layout vs. in-memory `NormalizedBundle` enrichment & projection).
- [**docs/adr/0003-pure-rust-policy-and-exception-registry.md**](./docs/adr/0003-pure-rust-policy-and-exception-registry.md) — ADR 0003: Single canonical Pure-Rust & `deny.toml` policy ownership and formal ADR Exception Registry.
- [**docs/adr/0004-gui-gpu-stack-alignment.md**](./docs/adr/0004-gui-gpu-stack-alignment.md) — ADR 0004: GPU/GUI stack alignment (`wgpu 30`, `winit 0.30`, `egui 0.38`, `blitz-dom`) and main-thread `UiHost` boundary.
- [**docs/adr/0005-tls-crypto-provider-policy.md**](./docs/adr/0005-tls-crypto-provider-policy.md) — ADR 0005: Pure-Rust TLS crypto provider policy (`TlsProviderProfile`, `rustls-no-provider` seam) and Post-Quantum (`X25519MLKEM768`) governance.
- [**docs/adr/0006-live-transport-and-orchestrator-contract.md**](./docs/adr/0006-live-transport-and-orchestrator-contract.md) — ADR 0006: Live MCP/CDP transport and shared-session `AsyncSharedStateOrchestrator` contract.
- [**docs/adr/0007-ed25519-updater-and-redb-persistence.md**](./docs/adr/0007-ed25519-updater-and-redb-persistence.md) — ADR 0007: Opt-in Pure-Rust Ed25519 self-updater and default `redb 5.0.1` persistence.
- [**docs/adr/0008-standalone-pure-rust-repo-tool.md**](./docs/adr/0008-standalone-pure-rust-repo-tool.md) — ADR 0008: Standalone zero-dependency Pure-Rust `tools/repo-tool` governance workspace.
- [**docs/adr/0009-isolated-js-worker-subprocess.md**](./docs/adr/0009-isolated-js-worker-subprocess.md) — ADR 0009: Process-isolated Pure-Rust `boa_engine` JavaScript worker subprocess (`SubprocessJsRuntime`).
- [**repo-state.json**](./repo-state.json) & [**tools/repo-tool**](./tools/repo-tool/Cargo.toml) — Machine-readable workspace state manifest and standalone Pure-Rust governance CLI tool (refresh `repo-state.json` whenever a PR adds crates, updates workspace milestones, or changes `deny.toml` exceptions).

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

The workspace is structured as a strict **Directed Acyclic Graph (DAG)** with **zero circular dependencies**, verified by `cargo metadata --no-deps --format-version 1` and [`tools/repo-tool`](./tools/repo-tool/Cargo.toml) (`check-docs-sync`).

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
| `crates/browser-core` | `none` | Core domain types, TOML config, tab/session & dual-context isolation, hardened browsing stores, IPv6 SSRF policy, Zero-Token Sleep handoff, circuit breaker, taint firewall, audit/BYOK vault, pre-auth/OAuth, action logs, guidance skills, WASI/terminal HITL, rights, and `DeviceFormFactor`. | `#![forbid(unsafe_code)]`; free of GUI (`egui`), web engines, and desktop-only FS/process assumptions. |
| `crates/web-engine` | `none` | `WebEngineBackend`, `AsyncWebEngineBackend`, `PureRustWebEngine` (`html5ever`, CSS `@media`, `taffy`, worker-thread `boa_engine`, `wasmi 2.0`, opt-in `net` HTTP/HTTPS & `adblock`), CPU PNG/SoM capture, video recorder, translation engine, Merkle semantic diffing, and diagnostics. | `#![forbid(unsafe_code)]`; zero internal deps; opt-in `js`, `layout`, `wasmi`, `net`, `adblock`; compiles with `--no-default-features`. |
| `crates/media-describer` | `browser-core` | Object-safe async `MediaDescriber` trait, functional & visual site text description (`site_description`), and `MetadataFallbackDescriber` (`Image`, `Video`, `Audio`) with taint provenance and URI validation. | Minimal dependency graph (`browser-core` only); opt-in `candle`/`ocr` behind features for Phase 6 ML. |
| `crates/file-normalizer` | `browser-core`, `web-engine` | 4-channel normalization ([ADR 0002](./docs/adr/0002-four-channel-bundle-contract.md)), `exact_copy`, `PlainTextNormalizer`, `HtmlNormalizer`, bidirectional media `converter/`, `PostCaptureMediaEditor`, `FileMetadataInspector`, optional `yolowdoc`/`yolowpdf`/`ocrs`, and `tantivy` BM25 search. | Preserves 100% code indentation; optional converters/search gated behind Cargo features (`documents`, `pdf`, `ocr`, `search`). |
| `crates/browser-migrator` | `browser-core` | Portable JSON migration (`JsonPortableMigrator`), Argon2id+XChaCha20Poly1305 encrypted exports (`portable/`), Netscape HTML/CSV, read-only SQLite 3 B-tree parser (`sqlite_reader/`), and `desktop-profiles` scraping (`desktop/`; TOML planned Phase 5). | `#![forbid(unsafe_code)]`; compiles cleanly with `--no-default-features` for mobile; zero `toml` dependency currently. |
| `crates/browser-ui` | `browser-core` | Browsing controls, pre-auth prompts, dual tab context, translation & multi-agent moderation UI, AI inspector/rollback, action log viewer, responsive Landscape/Portrait layouts, AccessKit `0.25.2`, `UiHost` boundary, and opt-in `gui-wgpu` `WgpuEguiUiHost` ([ADR 0004](./docs/adr/0004-gui-gpu-stack-alignment.md)). | `#![forbid(unsafe_code)]`; default build (`default = []`) stays decoupled from concrete GPU/GUI toolkits (`gui-wgpu` opt-in). |
| `crates/agent-mcp` | `browser-core`, `file-normalizer`, `web-engine` | Sans-I/O `GovernanceCore`, sync/async orchestrators, zero-dep JSON-RPC 2.0 / MCP `2026-07-28` stdio server, `WasmiWasiSandbox`, handoff tickets & `HandoffWaitGate`, rollback journal, hardened `MultiAgentBridge`, `SessionHandoffWorkspace`, CDP, and grounding. | `#![forbid(unsafe_code)]`; enforces Zero-Token Sleep, circuit breaker, and fail-closed taint checks; opt-in `rmcp-transport` (`rmcp 3.16`) merged. |
| `crates/browser-app` | `agent-mcp`, `browser-core`, `browser-migrator`, `browser-ui`, `file-normalizer`, `media-describer`, `web-engine` | Embeddable `BrowserApp` (`SharedStateOrchestrator`, `HostBridgeState`), `gui-wgpu`, stdio/HTTP MCP & CDP CLI, opt-in `net`/`persistence`/`desktop-keyring`/`media`, WASI/terminal, `FileAuditSink`, and [ADR 0005](./docs/adr/0005-tls-crypto-provider-policy.md) TLS. | `#![forbid(unsafe_code)]`; `--no-default-features` clean; GPU viewport planned Phase 4. |
| `crates/browser-app-ffi` | `browser-app`, `browser-core`, `browser-ui` | Panic-safe C-ABI FFI bridge (`rlib`, `staticlib`, `cdylib`) and C99 header (`include/browser_app_ffi.h`) for Desktop, Android (`arm64-v8a` APK shell in `android/`), and iOS host shells (tabs, viewport, handoff, pre-auth, dual context, translation, WCAG 2.2 snapshots). | `unsafe` confined strictly to validated `extern "C"` entrypoints wrapped in `catch_unwind`; defaults to `default = []`. |

---

## Roadmap: Implemented vs. Planned (Phases 1–6)

Full PR-by-PR history is maintained in [`CHANGELOG.md`](./CHANGELOG.md); see [`docs/roadmap.md`](./docs/roadmap.md) for entry and exit gates.

| Phase | Status | Scope & Key Crates |
| --- | --- | --- |
| **Phase 1** | **Implemented** | Acyclic 9-crate Rust 2024 workspace, `browser-core` policies/handoff/taint firewall, `browser-migrator` `JsonPortableMigrator`, `browser-ui` layout/shell, `agent-mcp` traits, `media-describer` fallback, `browser-app` entrypoint, and `deny.toml` governance. |
| **Phase 2** | **Implemented** | `web-engine` Pure-Rust engine (`html5ever`, `taffy`, `boa_engine`, `wasmi 2.0`, opt-in `adblock`, Merkle diffing, Set-of-Mark) and `file-normalizer` 4-channel pipeline (100% indentation preservation, converter, optional doc/PDF/OCR, `tantivy` BM25). |
| **Phase 3** | **In Progress (Foundations, Stdio/HTTP MCP, `rmcp-transport` & CDP WS Merged)** | `<1,000`-line modularization & zero prod panics, opt-in `web-engine/net` HTTP/HTTPS + Brotli/`encoding_rs`, sans-I/O `GovernanceCore`, stdio + loopback Streamable-HTTP MCP, opt-in `rmcp-transport` (`rmcp 3.16`), & RFC 6455 CDP WebSocket servers, `WasmiWasiSandbox`, unified translation/moderation, `exact_copy`, media editor/metadata, dual tab context, and adversarial security suites. |
| **Phase 4** | **In Progress (Opt-In `gui-wgpu` Host, AccessKit & CSS Render Merged)** | Opt-in `gui-wgpu` `WgpuEguiUiHost` (`egui 0.38`/`wgpu 30`/`winit 0.30`/AccessKit `0.25.2`), OS AccessKit events/actions & `egui` keyboard/focus router, `vello_cpu`+`parley` CSS styling, HTML `lang`/W3C AccName extraction, `HostBridgeState`, CSS `@media` cascade, and WCAG 2.2 controls. **Planned:** `anyrender_vello`/`blitz-dom` GPU viewport & live Headless <-> GUI attach/detach. |
| **Phase 5** | **In Progress (Consolidation, FFI & Android Virtual Tree Merged)** | `BrowserApp` consolidation onto `PureRustWebEngine`, SQLite 3 B-tree reader, HTML/CSV & encrypted exports, modularized `browser-app-ffi` C-ABI & assistive action dispatch, `arm64-v8a` Android APK shell with `AccessibilityNodeProvider` virtual tree (`android/`), and 8-target mobile CI matrix. **Planned:** TOML bundles, full desktop scrapers, OS keyring decryption & iOS Swift/VoiceOver wrapper. |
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

- **100% Pure Rust & OS FFI Scope:** Zero C/C++ `-sys` wrappers in `Cargo.lock`. Known FFI traps (`openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, `tesseract-sys`, `cc`, `cmake`, `bindgen`, `aws-lc-sys`, `ring`, `libsqlite3-sys`, `yeslogic-fontconfig-sys`, `wasmtime`, `wasmtime-wasi`) are denied in `[bans]` and checked by `tools/repo-tool` (`audit-repo-state`). Thin OS/Wasm bindings (`libc`, `winapi`, `js-sys`) remain transitive without C/C++ toolchains.
- **Dependency Hygiene:** Workspace dependencies use `default-features = false` with minimal Pure-Rust features enabled explicitly.
- **Permissive Licensing:** Only `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, and `Unlicense` are globally allowed. Copyleft licenses (`GPL`, `AGPL`, `LGPL`) are rejected. See [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md) for the complete crate inventory.
- **Isolated `MPL-2.0` Exceptions:** Strictly scoped in `deny.toml` `[licenses.exceptions]` for optional adblock (`adblock`) and future audio (`symphonia`) components only.
- **External LLM Data-Sharing Boundary:** Phases 1–2 run locally with zero built-in telemetry. When connected to an external MCP, CDP, or grounding client (Phase 3+), semantic graphs, 4-channel bundles, and overlays may be sent to the configured provider; **Zero-Token Sleep** (`WaitingForHuman`) halts all agent emissions during human intervention. See [`PRIVACY.md`](./PRIVACY.md) and [`docs/security.md`](./docs/security.md).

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
# - Help (-h / --help) and Version (-V / --version): print CLI usage or version + target triple and exit cleanly
cargo run -p browser-app -- --help
cargo run -p browser-app -- --version

# - Default (no flags) or explicit GUI mode (--gui): selects ExecutionMode::Gui and prints a clean status line
#   (when built with `--features gui-wgpu` on desktop with a display server, launches WgpuEguiUiHost):
#   Rust-browser initialized | host=Desktop mode=GUI layout="Desktop Multi-Pane" tabs=1 desktop_profiles=true handoff="Human Mode"
cargo run -p browser-app
cargo run -p browser-app -- --gui
cargo run -p browser-app --features gui-wgpu -- --gui

# - Headless mode (--headless): selects ExecutionMode::Headless and prints:
#   Rust-browser initialized | host=Desktop mode=Headless layout="Desktop Multi-Pane" tabs=1 desktop_profiles=true handoff="Headless Grounding"
cargo run -p browser-app -- --headless

# - Opt-in gui-wgpu desktop dry-run (--dry-run): initializes WgpuEguiUiHost and drains initial bridge commands without opening a window
cargo run -p browser-app --features gui-wgpu -- --dry-run

# - Startup URLs (--url <URL> / positional [--] [URL...]): open one or more validated URLs at launch
cargo run -p browser-app -- --headless --dry-run --url https://www.rust-lang.org example.com

# - Pure-Rust MCP 2026-07-28 stdio JSON-RPC 2.0 server (--mcp-stdio): initializes in Headless mode, serves stdin/stdout,
#   and routes all startup/diagnostic logs strictly to stderr.
#   Framing modes for `--mcp-framing <auto|ndjson|content-length>`: `auto` (default), `ndjson`, or `content-length`
#   (combine with `--dry-run` to validate initialization without entering the stdin/stdout loop).
cargo run -p browser-app -- --mcp-stdio
cargo run -p browser-app -- --mcp-stdio --mcp-framing auto --dry-run
cargo run -p browser-app -- --mcp-stdio --mcp-framing ndjson
cargo run -p browser-app -- --mcp-stdio --mcp-framing content-length

# - Pure-Rust loopback Streamable-HTTP MCP 2026-07-28 (--mcp-http <ADDR>) and CDP WebSocket (--remote-debugging-port <PORT>):
#   Binds strictly to loopback addresses; omit `--dry-run` to keep serving live HTTP MCP or CDP discovery + WebSocket connections.
cargo run -p browser-app -- --mcp-http 127.0.0.1:8787
cargo run -p browser-app -- --mcp-http 127.0.0.1:8787 --dry-run
cargo run -p browser-app -- --remote-debugging-port 9222
cargo run -p browser-app -- --remote-debugging-port 9222 --dry-run
cargo run -p browser-app --features gui-wgpu -- --gui --mcp-http 127.0.0.1:8787 --remote-debugging-port 9222 --transport-trust-ceiling user-direct --dry-run

# - Opt-in `browser-app` Cargo features:
#   `net` (Pure-Rust rustls-rustcrypto HTTPS/TLS; offline by default under ADR 0005; pass `--experimental-pure-rust-tls` on non-production builds to opt in, or `--offline` to force offline fallback),
#   `persistence` (redb tab store), `desktop-keyring` (OS keyring API key vault), and `media` (Symphonia audio decoding):
cargo run -p browser-app --features net -- --headless --dry-run
cargo run -p browser-app --features net -- --headless --experimental-pure-rust-tls --dry-run
cargo run -p browser-app --features net -- --headless --offline --dry-run
cargo run -p browser-app --features persistence,desktop-keyring,media -- --headless --dry-run
cargo test -p browser-app --features net,persistence,desktop-keyring,media --test live_features

# - Custom profile directory (--profile-dir <PATH>) for versioned config.toml, tabs.redb, and audit.redb:
cargo run -p browser-app --features persistence -- --profile-dir <PATH> --headless --dry-run

# - Export or import bookmarks as Netscape HTML (.html/.htm) or CSV (.csv):
cargo run -p browser-app -- --export-bookmarks bookmarks.html
cargo run -p browser-app -- --import-bookmarks bookmarks.csv

# - Opt-in Ed25519 signed desktop self-updater (`--features updater,net`):
#   Selects `stable` (default) or `prerelease` channel via `--update-channel <CHANNEL>`:
cargo run -p browser-app --features updater,net -- --check-update --update-channel stable
cargo run -p browser-app --features updater,net -- --apply-update --update-channel prerelease
cargo run -p browser-app --features updater -- --rollback-update

# - Opt-in desktop HITL terminal allowlisted working directory (--terminal-workdir <PATH>, requires desktop-profiles):
cargo run -p browser-app -- --terminal-workdir <PATH> --dry-run

# - Isolated Pure-Rust boa_engine JS worker process over stdin/stdout (--js-worker, requires js):
cargo run -p browser-app -- --js-worker

# Verify README documentation, AGENTS.md/repo-state.json counts, compliance docs, and PrivacyConfig defaults stay synced
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-sync

# Verify THIRD_PARTY_LICENSES.md matches Cargo.lock and deny.toml
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- generate-licenses --check

# Verify repo-state.json alignment with Cargo.toml, governance files, deny.toml, and milestone freshness
cargo test --manifest-path tools/repo-tool/Cargo.toml
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state --self-test

# Verify Pure-Rust and license governance (requires cargo-deny)
cargo deny check licenses bans sources

# Inspect dependency graph (verify zero circular deps and zero -sys crates)
cargo tree --workspace
```
