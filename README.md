# Rust-browser — Pure Rust AI Hybrid Browser

A **100% Pure Rust** AI-native hybrid browser designed for **PC, Tablet, and Phone** with triple-mode shared-state orchestration (Human GUI, Autonomous MCP/CDP Agent, and Headless LLM Grounding), Zero-Token Sleep handoff, and strict permissive licensing.

> **Current Workspace Status (Phases 1–2 Implemented, Phases 3–6 Planned):** Phase 1 established the 8-crate Cargo workspace, cross-device architectural boundaries, Pure-Rust & license governance (`deny.toml`), and baseline smoke tests. Phase 2 implemented the Pure-Rust `web-engine` (`html5ever`, `taffy`, `boa_engine`, optional `adblock`) and 4-channel `file-normalizer` (`PlainTextNormalizer`, `HtmlNormalizer`, optional `yolowdoc`/`yolowpdf`/`ocrs`, and `tantivy` BM25 search). Concrete `rmcp` transport wiring (Phase 3), GUI toolkits (`iced`/`egui`, Phase 4), TOML/desktop migration (Phase 5), and local multimodal ML backends (`candle`/`symphonia`, Phase 6) remain deferred behind clean traits.

---

## Documentation Index

### Core Guides & ADRs

- [**CONTRIBUTING.md**](./CONTRIBUTING.md) — Rust toolchain setup, `vendor_reference/` setup, Pure-Rust & `deny.toml` governance, local verification commands, and PR expectations.
- [**AGENTS.md**](./AGENTS.md) — Repository navigation rules, verified 8-crate DAG boundaries, security invariants, and phase-gated development rules for AI coding agents.
- [**docs/architecture.md**](./docs/architecture.md) — Expanded 8-crate dependency DAG, trait boundaries, triple-mode shared-state orchestration, and module ownership.
- [**docs/roadmap.md**](./docs/roadmap.md) — Authoritative 6-phase roadmap with entry and exit gates (Phases 1–2 implemented on `main`; Phases 3–6 planned).
- [**docs/security.md**](./docs/security.md) — Fail-closed taint firewall, 3-action anti-loop circuit breaker, Zero-Token Sleep (`WaitingForHuman`), multi-tab isolation, and supply-chain governance.
- [**docs/cross-device.md**](./docs/cross-device.md) — `DeviceFormFactor` breakpoints, responsive UI layouts, embeddable `BrowserApp` library boundary, and `--no-default-features` platform feature gates.
- [**docs/github-automation.md**](./docs/github-automation.md) — GitHub Actions CI/CD workflows, PR automation, and branch protection rules.
- [**docs/adr/0001-pure-rust-workspace-boundaries.md**](./docs/adr/0001-pure-rust-workspace-boundaries.md) — ADR 0001: 8-crate Pure-Rust workspace boundaries & governance ([ADR template](./docs/adr/template.md)).
- [**docs/adr/0002-four-channel-bundle-contract.md**](./docs/adr/0002-four-channel-bundle-contract.md) — ADR 0002: Two-layer 4-channel normalization bundle contract (on-disk layout vs. in-memory `NormalizedBundle` enrichment & projection).
- [**docs/adr/0003-pure-rust-policy-and-exception-registry.md**](./docs/adr/0003-pure-rust-policy-and-exception-registry.md) — ADR 0003: Single canonical Pure-Rust & `deny.toml` policy ownership and formal ADR Exception Registry.
- [**repo-state.json**](./repo-state.json) & [**scripts/audit_repo_state.py**](./scripts/audit_repo_state.py) — Machine-readable workspace state manifest and standalone audit script (refresh `repo-state.json` whenever a PR adds crates, updates workspace milestones, or changes `deny.toml` exceptions).

### Compliance, Legal & Accessibility

- [**PRIVACY.md**](./PRIVACY.md) — Privacy policy, GDPR/CCPA data flows, zero-telemetry disclosure, external LLM data-sharing boundaries, and `PrivacyConfig` default status.
- [**SECURITY.md**](./SECURITY.md) — Private vulnerability disclosure policy, response SLAs, and supported phase scope.
- [**ACCESSIBILITY.md**](./ACCESSIBILITY.md) — WCAG 2.2 settings (`AccessibilityConfig`), current Phase 1–2 status, and Phase 4 `AccessKit` native accessibility plan.
- [**THIRD_PARTY_LICENSES.md**](./THIRD_PARTY_LICENSES.md) — Auto-generated third-party crate license inventory and `MPL-2.0` source-availability notices (`adblock` / planned `symphonia`).

### Workspace Crate Guides

- [`browser-core`](./crates/browser-core/README.md) — Domain types, TOML config, tab manager, Handoff controller, circuit breaker, taint firewall, and `DeviceFormFactor`.
- [`web-engine`](./crates/web-engine/README.md) — `WebEngineBackend`, `PureRustWebEngine` (`html5ever`, `taffy`, `boa_engine`, optional `adblock`), Merkle semantic diffing, and Set-of-Mark overlays.
- [`file-normalizer`](./crates/file-normalizer/README.md) — 4-channel document normalization, 100% code indentation preservation, optional `yolowdoc`/`yolowpdf`/`ocrs`, and `tantivy` BM25 search.
- [`media-describer`](./crates/media-describer/README.md) — Async `MediaDescriber` trait and `MetadataFallbackDescriber` (ready for Phase 6 local ML).
- [`agent-mcp`](./crates/agent-mcp/README.md) — `SharedStateOrchestrator` for MCP (`rmcp`-ready), CDP, and headless LLM web grounding.
- [`browser-migrator`](./crates/browser-migrator/README.md) — Cross-platform JSON portable migration (`JsonPortableMigrator`) and feature-gated `desktop-profiles` scraping.
- [`browser-ui`](./crates/browser-ui/README.md) — Responsive PC/Tablet/Phone layout breakpoints, unified input, Handoff switch view model, and `HeadlessUiShell`.
- [`browser-app`](./crates/browser-app/README.md) — Embeddable `BrowserApp` library and unified Headless + GUI desktop CLI entrypoint.
- [`browser-app-ffi`](./crates/browser-app-ffi/README.md) — Panic-safe C-ABI FFI bridge (`rlib`, `staticlib`, `cdylib`) and C99 header (`include/browser_app_ffi.h`) for Desktop, Android, and iOS host shells.

---

## 8-Crate Architecture & Dependency Flow

The workspace is structured as a strict **Directed Acyclic Graph (DAG)** with **zero circular dependencies**, verified by `cargo metadata --no-deps --format-version 1` and [`scripts/check_docs_sync.sh`](./scripts/check_docs_sync.sh).

```text
                         ┌─────────────────────────────────────┐
                         │             browser-app             │
                         │  Unified lib + desktop entrypoint   │
                         │  (depends on all 7 workspace crates)│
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
| `crates/browser-core` | `none` | Core domain types, TOML config, in-memory tab/session manager, triple-mode Handoff state machine (with Zero-Token Sleep), 3-action anti-loop circuit breaker, taint firewall, and `DeviceFormFactor` (`Desktop`, `Tablet`, `Phone`). | Free of GUI (`iced`/`egui`), concrete web engines (`blitz`/`boa_engine`), and desktop-only process/filesystem assumptions. |
| `crates/web-engine` | `none` | `WebEngineBackend` trait, `PureRustWebEngine` (`html5ever` DOM/CSS cascade, `taffy` layout, `boa_engine` JS runtime, optional `adblock`), `MockWebEngine`, DOM/ARIA semantic graph, deterministic Merkle hashing & incremental `SemanticDiff`, Set-of-Mark overlays, and compatibility diagnostics. | Zero internal workspace dependencies; optional `js`, `layout`, and `adblock` (`MPL-2.0` isolated) Cargo features; compiles cleanly with `--no-default-features`. |
| `crates/media-describer` | `browser-core` | Object-safe async `MediaDescriber` trait and `MetadataFallbackDescriber` scaffolding (`Image`, `Video`, `Audio`) with mandatory taint provenance and explicit URI scheme validation. | Minimal dependency graph (`browser-core` only) and zero heavy ML dependencies; ready for `candle`/`symphonia` in Phase 6. |
| `crates/file-normalizer` | `browser-core`, `web-engine` | Two-layer 4-channel document normalization ([ADR 0002](./docs/adr/0002-four-channel-bundle-contract.md)) with mandatory taint provenance and explicit URI scheme validation: on-disk 4-channel layout (`content.md`, `images_manifest.json` + `images/`, `video_manifest.json` + `video/`, `audio_manifest.json` + `audio/`) and in-memory `NormalizedBundle` enrichment (`raw`, `semantic_graph`, `code_blocks`) with `ChannelSelection` / `ProjectedNormalizedBundle` projection; `PlainTextNormalizer` (`text/plain`, `text/markdown`, `CodeSourceStyle::FencedMarkdown`), `HtmlNormalizer` (`text/html`, `application/xhtml+xml`, `PreTag`, `CodeTag`, `CssWhiteSpacePre`, `MonospaceEditor`), optional Pure-Rust converters (`yolowdoc`, `yolowpdf`, `ocrs`), and `Bm25ChunkIndex` (`tantivy`). | Preserves 100% code indentation across fenced Markdown, `<pre>`, `<code>`, CSS `white-space`, and monospace web editors; optional converters/search gated behind Cargo features (`documents`, `pdf`, `ocr`, `search`). |
| `crates/browser-migrator` | `browser-core` | Bidirectional migration interfaces with explicit platform-gated Cargo features: portable JSON bundles via `JsonPortableMigrator` (all targets; TOML bundle serialization planned for Phase 5) and `desktop-profiles` local scraping scaffolding (desktop only). | Compiles cleanly with `--no-default-features` for Android/iOS without desktop FS or keyring assumptions; zero `toml` dependency in Phase 1. |
| `crates/browser-ui` | `browser-core` | Responsive PC/Tablet/Phone layout breakpoints, unified touch/pointer/keyboard input abstraction, Handoff switch view model, granular settings model, and `HeadlessUiShell`. | Decoupled from concrete GUI toolkits (`iced`/`egui` planned for Phase 4). |
| `crates/agent-mcp` | `browser-core`, `file-normalizer`, `web-engine` | Shared-state orchestration (`SharedStateOrchestrator`) for MCP (`rmcp`-ready traits), CDP bridge, and headless LLM web grounding endpoints. | Enforces Zero-Token Sleep (`WaitingForHuman`) and 3-action anti-loop circuit breaker; concrete `rmcp` transport wiring planned for Phase 3. |
| `crates/browser-app` | `agent-mcp`, `browser-core`, `browser-migrator`, `browser-ui`, `file-normalizer`, `media-describer`, `web-engine` | Unified entrypoint (`src/lib.rs` + `src/main.rs`) supporting `Headless` and `Gui` mode state hot-swap and host-target embedding (`Desktop`, `Android`, `Ios`). | Phase 1 entrypoint currently wires `MockWebEngine`, `PlainTextNormalizer`, and `HeadlessUiShell` (no GUI window yet); full Phase 2+ engine/GUI wiring planned for Phases 4–5. |
| `crates/browser-app-ffi` | `browser-app`, `browser-core`, `browser-ui` | Pure-Rust, panic-safe C-ABI FFI bridge (`rlib`, `staticlib`, `cdylib`) over an opaque `BrowserAppHandle` with checked-in C99 header (`include/browser_app_ffi.h`). | Zero new third-party dependencies; defaults to minimal portable features (`default = []`) so Android/iOS host shells link cleanly without desktop filesystem scraping. |

---

## Roadmap: Implemented vs. Planned (Phases 1–6)

| Phase | Status | Scope & Key Crates |
| --- | --- | --- |
| **Phase 1** | **Implemented** | 8-crate Cargo workspace, `browser-core` (config, tab manager, Handoff state machine, Zero-Token Sleep, circuit breaker, taint firewall, device form factors), `browser-migrator` JSON portable bundles (`JsonPortableMigrator`) + `desktop-profiles` feature gate, `browser-ui` layout/input/handoff models + `HeadlessUiShell`, `agent-mcp` `SharedStateOrchestrator` traits & circuit breaker, `media-describer` `MetadataFallbackDescriber`, `browser-app` unified library/CLI entrypoint, and `deny.toml` Pure-Rust governance. |
| **Phase 2** | **Implemented** | `web-engine` Pure-Rust engine (`PureRustWebEngine` with `html5ever`, `taffy`, `boa_engine`, optional `adblock`, Merkle semantic diffing, Set-of-Mark overlays) and `file-normalizer` 4-channel pipeline (`PlainTextNormalizer`, `HtmlNormalizer` with 100% indentation preservation across `<pre>`, `<code>`, CSS `white-space`, and monospace editors, optional `yolowdoc`/`yolowpdf`/`ocrs` converters, and `tantivy` `Bm25ChunkIndex`). |
| **Phase 3** | **Planned** | `agent-mcp` concrete `rmcp` transport wiring (elicitation & resource subscriptions), live CDP bridge, and headless grounding server backed by `PureRustWebEngine`. |
| **Phase 4** | **Planned** | `browser-ui` concrete GUI shell (`iced`/`egui`), GPU rendering (`wgpu`/`vello`), native desktop accessibility (`AccessKit`), and live Headless <-> GUI window hot-swap in `browser-app`. |
| **Phase 5** | **Planned** | `browser-migrator` TOML bundle serialization and concrete desktop profile scrapers, full `PureRustWebEngine`/`HtmlNormalizer` integration in `browser-app`, and Android/iOS host shell embedding. |
| **Phase 6** | **Planned** | `media-describer` local multimodal ML backends (`candle`, `symphonia`) for offline image/video/audio description and transcription. |

---

## Cross-Device Strategy (PC, Tablet, Phone)

- **Form-Factor & Breakpoints:** `browser-core::device::DeviceFormFactor` (`Desktop`, `Tablet`, `Phone`) and `browser-ui::layout::LayoutMode` adapt chrome placement (`TopAddressBar` on Desktop/Tablet, `BottomReachableBar` on Phone) and safe-area insets dynamically from viewport dimensions (`< 600px` Phone, `600..1024px` Tablet, `>= 1024px` Desktop).
- **Embeddable App Boundary:** `browser-app` exposes a library crate (`BrowserApp`) so desktop executables (`src/main.rs`) and mobile host shells (Android JNI/NDK or iOS Swift/FFI) share the exact same runtime, tab state, and handoff machine.
- **Platform-Gated Features:** `browser-migrator` splits functionality into:
  - **Portable API (always enabled):** Cross-platform bookmarks, history, and settings JSON import/export (`PortableMigrationBundle` via `JsonPortableMigrator`) with zero desktop filesystem or OS keyring dependencies.
  - **Desktop Local Profile Scraping (`feature = "desktop-profiles"`):** Enabled by default for desktop Linux/Windows/macOS builds; disabled cleanly via `--no-default-features` on mobile targets.

---

## Pure-Rust & License Governance

Governance is enforced via [`deny.toml`](./deny.toml) and governed by [ADR 0003](./docs/adr/0003-pure-rust-policy-and-exception-registry.md) (see also [`repo-state.json`](./repo-state.json)):

- **100% Pure Rust & OS FFI Scope:** Zero C/C++ `-sys` build or system-library wrappers in `Cargo.lock`. Known FFI traps (`openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, `tesseract-sys`, `cc`, `cmake`, `bindgen`, `aws-lc-sys`, `ring`, `libsqlite3-sys`, `yeslogic-fontconfig-sys`) are explicitly denied in `[bans]`. Thin standard platform ABI and WebAssembly binding crates (`libc`, `winapi`, `js-sys`) remain present transitively for OS syscalls and `wasm32` targets without introducing C/C++ build toolchains.
- **Dependency Hygiene:** Workspace dependencies use `default-features = false` with minimal Pure-Rust features enabled explicitly.
- **Permissive Licensing:** Only `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, and `Unlicense` are globally allowed. Copyleft licenses (`GPL`, `AGPL`, `LGPL`) are rejected. See [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md) for the complete crate inventory.
- **Isolated `MPL-2.0` Exceptions:** Strictly scoped in `deny.toml` `[licenses.exceptions]` for optional adblock (`adblock`) and future audio (`symphonia`) components only.
- **External LLM Data-Sharing Boundary:** Phases 1–2 run strictly locally with zero built-in telemetry and no active outbound network transport. When connected to an external MCP, CDP, or grounding LLM client (Phase 3+), DOM/ARIA semantic graphs, normalized 4-channel bundles, and Set-of-Mark overlays may be transmitted to the operator's configured external LLM provider; **Zero-Token Sleep** (`WaitingForHuman`) halts all agent emissions during human intervention. See [`PRIVACY.md`](./PRIVACY.md) and [`docs/security.md`](./docs/security.md).

---

## Local Verification Commands

```bash
# Type-check all 8 workspace crates
cargo check --workspace

# Verify mobile/portable-only migrator build (no desktop profile scraping)
cargo check -p browser-migrator --no-default-features
cargo test -p browser-migrator --no-default-features

# Lint all crates and test targets with warnings denied
cargo clippy --workspace --all-targets -- -D warnings

# Run all unit and workspace integration smoke tests
cargo test --workspace

# Run the unified application binary:
# - Default (no flags): selects ExecutionMode::Gui and prints a Phase 1 status line
#   (does not launch a GUI window yet):
#   Rust-browser Phase 1 initialized | host=Desktop mode=Gui layout=DesktopMultiPane tabs=1 desktop_profiles=true handoff="Human Mode"
cargo run -p browser-app

# - Headless mode (--headless): selects ExecutionMode::Headless and prints:
#   Rust-browser Phase 1 initialized | host=Desktop mode=Headless layout=DesktopMultiPane tabs=1 desktop_profiles=true handoff="Headless Grounding"
cargo run -p browser-app -- --headless

# Verify README documentation, compliance docs, and PrivacyConfig defaults stay synced
./scripts/check_docs_sync.sh

# Verify THIRD_PARTY_LICENSES.md matches Cargo.lock and deny.toml
python3 scripts/generate_third_party_licenses.py --check

# Verify repo-state.json alignment with Cargo.toml, governance files, and deny.toml
python3 scripts/audit_repo_state.py
python3 scripts/audit_repo_state.py --self-test

# Verify Pure-Rust and license governance (requires cargo-deny)
cargo deny check licenses bans

# Inspect dependency graph (verify zero circular deps and zero -sys crates)
cargo tree --workspace
```
