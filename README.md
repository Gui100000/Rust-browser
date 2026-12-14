# Rust-browser — Pure Rust AI Hybrid Browser

A **100% Pure Rust** AI-native hybrid browser designed for **PC, Tablet, and Phone** with triple-mode shared-state orchestration (Human GUI, Autonomous MCP/CDP Agent, and Headless LLM Grounding), Zero-Token Sleep handoff, and strict permissive licensing.

> **Current Workspace Status (Phases 1–2 Implemented; Phases 3–5 Foundations Merged through PR #79; Phase 6 Planned):** Phase 1 established the Pure-Rust Cargo workspace, cross-device architectural boundaries, Pure-Rust & license governance (`deny.toml`), and baseline smoke tests. Phase 2 implemented the Pure-Rust `web-engine` (`html5ever`, `taffy`, `boa_engine`, optional `adblock`) and 4-channel `file-normalizer` (`PlainTextNormalizer`, `HtmlNormalizer`, optional `yolowdoc`/`yolowpdf`/`ocrs`, and `tantivy` BM25 search). Subsequent milestones through PR #79 (`823f5aa7`) delivered core Phases 3–5 foundations on `main`: MCP `2026-07-28` non-blocking handoff tickets and Zero-Token Sleep `HandoffWaitGate`, runtime-agnostic `AsyncWebEngineBackend` + `AsyncSharedStateOrchestrator` with per-tab `WebEngineFactory` isolation, GPU-free CPU PNG & Set-of-Mark rasterization, persistent worker-thread `BoaJsRuntime`, pluggable `WasmRuntime`, unified AccessKit `0.25.2` chrome+viewport bridge & main-thread `UiHost` boundary ([ADR 0004](./docs/adr/0004-gui-gpu-stack-alignment.md)), Pure-Rust SQLite 3 B-tree parser / Netscape HTML & CSV / Argon2id+XChaCha20Poly1305 encrypted migration exports, `browser-app-ffi` C-ABI crate + 8-target Android/iOS/ARM64 CI cross-check matrix, non-pausable `AuditSink`/`FileAuditSink`, `AgentDisclosure`, scoped `clear_browsing_data`/`rotate_session`, `robots.txt`/TDM opt-out enforcement, BYOK `ApiKeyVault`/`TaintGuardedVault`, WASI/desktop-gated terminal HITL boundaries, and Pure-Rust TLS provider policy ([ADR 0005](./docs/adr/0005-tls-crypto-provider-policy.md)). Concrete `rmcp` transport wiring (Phase 3), live GPU/GUI chrome (`egui 0.38`/`wgpu 30`/`blitz-dom`, Phase 4), TOML/desktop profile scrapers (Phase 5), and local multimodal ML backends (`candle`/`symphonia`, Phase 6) remain deferred behind clean traits.

---

## Documentation Index

### Core Guides & ADRs

- [**CONTRIBUTING.md**](./CONTRIBUTING.md) — Rust toolchain setup, `vendor_reference/` setup, Pure-Rust & `deny.toml` governance, local verification commands, and PR expectations.
- [**AGENTS.md**](./AGENTS.md) — Repository navigation rules, verified 8-crate DAG boundaries, security invariants, and phase-gated development rules for AI coding agents.
- [**docs/architecture.md**](./docs/architecture.md) — Expanded 9-crate dependency DAG, trait boundaries, `#![forbid(unsafe_code)]` module invariants, triple-mode shared-state orchestration, and module ownership.
- [**docs/roadmap.md**](./docs/roadmap.md) — Authoritative 6-phase roadmap with entry and exit gates (Phases 1–2 implemented and Phases 3–5 foundations merged through PR #79; remaining Phases 3–6 work planned).
- [**docs/security.md**](./docs/security.md) — Fail-closed taint firewall, 3-action anti-loop circuit breaker, Zero-Token Sleep (`WaitingForHuman`), non-pausable audit/disclosure, BYOK vault, WASI/terminal HITL boundaries, `robots.txt`/TDM opt-out, Pure-Rust TLS policy, and supply-chain governance.
- [**docs/cross-device.md**](./docs/cross-device.md) — `DeviceFormFactor` breakpoints, responsive UI layouts, embeddable `BrowserApp` library boundary, and `--no-default-features` platform feature gates.
- [**docs/github-automation.md**](./docs/github-automation.md) — GitHub Actions CI/CD workflows, PR automation, and branch protection rules.
- [**docs/adr/0001-pure-rust-workspace-boundaries.md**](./docs/adr/0001-pure-rust-workspace-boundaries.md) — ADR 0001: Pure-Rust workspace boundaries & governance ([ADR template](./docs/adr/template.md)).
- [**docs/adr/0002-four-channel-bundle-contract.md**](./docs/adr/0002-four-channel-bundle-contract.md) — ADR 0002: Two-layer 4-channel normalization bundle contract (on-disk layout vs. in-memory `NormalizedBundle` enrichment & projection).
- [**docs/adr/0003-pure-rust-policy-and-exception-registry.md**](./docs/adr/0003-pure-rust-policy-and-exception-registry.md) — ADR 0003: Single canonical Pure-Rust & `deny.toml` policy ownership and formal ADR Exception Registry.
- [**docs/adr/0004-gui-gpu-stack-alignment.md**](./docs/adr/0004-gui-gpu-stack-alignment.md) — ADR 0004: GPU/GUI stack alignment (`wgpu 30`, `winit 0.30`, `egui 0.38`, `blitz-dom`) and main-thread `UiHost` boundary.
- [**docs/adr/0005-tls-crypto-provider-policy.md**](./docs/adr/0005-tls-crypto-provider-policy.md) — ADR 0005: Pure-Rust TLS crypto provider policy (`TlsProviderProfile`, `rustls-no-provider` seam) and Post-Quantum (`X25519MLKEM768`) governance.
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
| `crates/browser-core` | `none` | Core domain types, TOML config, tab/session manager (with scoped `clear_browsing_data`/`rotate_session`), triple-mode Handoff state machine (Zero-Token Sleep), 3-action anti-loop circuit breaker, taint firewall, non-pausable `audit` (`AuditSink`/`AgentDisclosure`), BYOK `vault` (`ApiKeyVault`/`TaintGuardedVault`), `sandbox` (`WasiSandbox`/desktop-gated `TerminalBackend`), `rights` (`robots.txt`/TDM opt-out), and `DeviceFormFactor`. | `#![forbid(unsafe_code)]`; free of GUI (`egui`), concrete web engines (`blitz`/`boa_engine`), and desktop-only process/filesystem assumptions. |
| `crates/web-engine` | `none` | `WebEngineBackend`, runtime-agnostic `AsyncWebEngineBackend` & `WebEngineFactory`, `PureRustWebEngine` (`html5ever` DOM/CSS cascade, `taffy` layout, persistent worker-thread `BoaJsRuntime` with per-page realm reset, optional `adblock`), GPU-free CPU PNG & Set-of-Mark `render` rasterizer, pluggable `WasmRuntime` (`wasm`), `MockWebEngine`, Merkle semantic diffing, and compatibility diagnostics. | `#![forbid(unsafe_code)]`; zero internal workspace dependencies; optional `js`, `layout`, and `adblock` (`MPL-2.0` isolated) Cargo features; compiles cleanly with `--no-default-features`. |
| `crates/media-describer` | `browser-core` | Object-safe async `MediaDescriber` trait and `MetadataFallbackDescriber` scaffolding (`Image`, `Video`, `Audio`) with mandatory taint provenance and explicit URI scheme validation. | Minimal dependency graph (`browser-core` only) and zero heavy ML dependencies; ready for `candle`/`symphonia` in Phase 6. |
| `crates/file-normalizer` | `browser-core`, `web-engine` | Two-layer 4-channel document normalization ([ADR 0002](./docs/adr/0002-four-channel-bundle-contract.md)) with mandatory taint provenance and explicit URI scheme validation: on-disk 4-channel layout (`content.md`, `images_manifest.json` + `images/`, `video_manifest.json` + `video/`, `audio_manifest.json` + `audio/`) and in-memory `NormalizedBundle` enrichment (`raw`, `semantic_graph`, `code_blocks`) with `ChannelSelection` / `ProjectedNormalizedBundle` projection; `PlainTextNormalizer` (`text/plain`, `text/markdown`, `CodeSourceStyle::FencedMarkdown`), `HtmlNormalizer` (`text/html`, `application/xhtml+xml`, `PreTag`, `CodeTag`, `CssWhiteSpacePre`, `MonospaceEditor`), optional Pure-Rust converters (`yolowdoc`, `yolowpdf`, `ocrs`), and `Bm25ChunkIndex` (`tantivy`). | Preserves 100% code indentation across fenced Markdown, `<pre>`, `<code>`, CSS `white-space`, and monospace web editors; optional converters/search gated behind Cargo features (`documents`, `pdf`, `ocr`, `search`). |
| `crates/browser-migrator` | `browser-core` | Bidirectional migration interfaces with explicit platform-gated Cargo features: portable JSON bundles (`JsonPortableMigrator`) with Argon2id + XChaCha20Poly1305 encrypted exports (`EncryptedPortableBundle`), Pure-Rust Netscape HTML & RFC 4180 CSV (`formats`), zero-dependency read-only SQLite 3 B-tree parser (`sqlite_reader`), and `desktop-profiles` local scraping scaffolding (desktop only; TOML bundle serialization planned for Phase 5). | `#![forbid(unsafe_code)]`; compiles cleanly with `--no-default-features` for Android/iOS without desktop FS or keyring assumptions; zero `toml` dependency currently. |
| `crates/browser-ui` | `browser-core` | Responsive PC/Tablet/Phone layout breakpoints, deterministic chrome geometry, unified touch/pointer/keyboard input, HiDPI `scale_factor` & WCAG 2.2 preferences (`prefers_reduced_motion`, `font_scale`, BCP 47 `lang`), unified AccessKit `0.25.2` chrome+viewport bridge (`AccessKitBridge`), main-thread `UiHost`/`HostBridgeState` boundary ([ADR 0004](./docs/adr/0004-gui-gpu-stack-alignment.md)), Handoff switch view model, granular settings, and `HeadlessUiShell`. | `#![forbid(unsafe_code)]`; decoupled from concrete GPU/GUI toolkits (`egui 0.38`/`wgpu 30` planned for Phase 4). |
| `crates/agent-mcp` | `browser-core`, `file-normalizer`, `web-engine` | Shared-state orchestration (`SharedStateOrchestrator` and runtime-agnostic per-tab `AsyncSharedStateOrchestrator` with `WebEngineFactory`), MCP `2026-07-28` non-blocking handoff tickets, Zero-Token Sleep `HandoffWaitGate`, non-pausable `AuditSink` & `AgentDisclosure`, `RightsPolicyEvaluator` opt-out gate, BYOK vault governance, CDP bridge, and headless LLM web grounding. | `#![forbid(unsafe_code)]`; enforces Zero-Token Sleep (`WaitingForHuman`), 3-action anti-loop circuit breaker, and fail-closed taint checks; concrete `rmcp` transport wiring planned for Phase 3. |
| `crates/browser-app` | `agent-mcp`, `browser-core`, `browser-migrator`, `browser-ui`, `file-normalizer`, `media-describer`, `web-engine` | Unified entrypoint (`src/lib.rs` + `src/main.rs`) supporting `Headless`/`Gui` state hot-swap, host-target embedding (`Desktop`, `Android`, `Ios`), scoped `clear_browsing_data`/`rotate_session`, desktop-gated `FileAuditSink`, DPI/font-scale forwarding, WASI/terminal sandbox boundaries, and Pure-Rust `TlsProviderProfile` policy ([ADR 0005](./docs/adr/0005-tls-crypto-provider-policy.md)). | `#![forbid(unsafe_code)]`; currently wires `MockWebEngine`, `PlainTextNormalizer`, and `HeadlessUiShell` (no GUI window yet); full Phase 2+ engine/GUI wiring planned for Phases 4–5. |
| `crates/browser-app-ffi` | `browser-app`, `browser-core`, `browser-ui` | Pure-Rust, panic-safe C-ABI FFI bridge (`rlib`, `staticlib`, `cdylib`) over an opaque `BrowserAppHandle` with checked-in C99 header (`include/browser_app_ffi.h`) and 8-target Android/iOS/ARM64 CI cross-check matrix. | Zero new third-party dependencies; `unsafe` confined strictly to validated `extern "C"` entrypoints wrapped in `std::panic::catch_unwind`; defaults to minimal portable features (`default = []`). |

---

## Roadmap: Implemented vs. Planned (Phases 1–6)

| Phase | Status | Scope & Key Crates |
| --- | --- | --- |
| **Phase 1** | **Implemented** | Pure-Rust Cargo workspace DAG, `browser-core` (config, tab manager, Handoff state machine, Zero-Token Sleep, circuit breaker, taint firewall, device form factors), `browser-migrator` JSON portable bundles (`JsonPortableMigrator`) + `desktop-profiles` feature gate, `browser-ui` layout/input/handoff models + `HeadlessUiShell`, `agent-mcp` `SharedStateOrchestrator` traits & circuit breaker, `media-describer` `MetadataFallbackDescriber`, `browser-app` unified library/CLI entrypoint, and `deny.toml` Pure-Rust governance. |
| **Phase 2** | **Implemented** | `web-engine` Pure-Rust engine (`PureRustWebEngine` with `html5ever`, `taffy`, `boa_engine`, optional `adblock`, Merkle semantic diffing, Set-of-Mark overlays) and `file-normalizer` 4-channel pipeline (`PlainTextNormalizer`, `HtmlNormalizer` with 100% indentation preservation across `<pre>`, `<code>`, CSS `white-space`, and monospace editors, optional `yolowdoc`/`yolowpdf`/`ocrs` converters, and `tantivy` `Bm25ChunkIndex`). |
| **Phase 3** | **In Progress (Core Foundations Implemented; Transport Planned)** | **Implemented (through PR #79):** MCP `2026-07-28` non-blocking handoff tickets, Zero-Token Sleep `HandoffWaitGate`, runtime-agnostic `AsyncWebEngineBackend` + `AsyncSharedStateOrchestrator` with per-tab `WebEngineFactory` isolation, GPU-free CPU PNG & Set-of-Mark rasterizer, persistent worker-thread `BoaJsRuntime` with per-page realm reset, pluggable `WasmRuntime` trait, non-pausable `AuditSink`/`FileAuditSink`, `AgentDisclosure`, scoped `clear_browsing_data`/`rotate_session`, `robots.txt`/TDM opt-out policy, BYOK `ApiKeyVault`/`TaintGuardedVault`, WASI/desktop-gated terminal HITL boundaries, and Pure-Rust TLS provider policy ([ADR 0005](./docs/adr/0005-tls-crypto-provider-policy.md)). **Planned:** Concrete `rmcp` transport wiring, live CDP socket, HTTP/CLI grounding server, and outbound TLS/HTTP transport. |
| **Phase 4** | **In Progress (Accessibility & Host Foundations Implemented; GPU/GUI Planned)** | **Implemented (through PR #79):** Unified AccessKit `0.25.2` chrome+viewport accessibility bridge (`AccessKitBridge`), WCAG 2.2 `prefers_reduced_motion`/`font_scale`/BCP 47 `lang`, HiDPI `scale_factor` propagation, and main-thread `UiHost`/`HostBridgeState` boundary ([ADR 0004](./docs/adr/0004-gui-gpu-stack-alignment.md)). **Planned:** Concrete `egui 0.38` GUI shell, `wgpu 30`/`anyrender_vello`/`blitz-dom` GPU rendering, and live Headless <-> GUI window attach/detach in `browser-app`. |
| **Phase 5** | **In Progress (SQLite/HTML/CSV, Encryption & FFI Implemented; Scrapers Planned)** | **Implemented (through PR #79):** Pure-Rust read-only SQLite 3 B-tree parser (`sqlite_reader`), Netscape HTML & RFC 4180 CSV portable formats (`formats`), Argon2id/XChaCha20Poly1305 encrypted migration exports (`EncryptedPortableBundle`), Pure-Rust `browser-app-ffi` C-ABI crate (`include/browser_app_ffi.h`), and 8-target Android/iOS/ARM64 CI cross-check matrix. **Planned:** TOML bundle serialization, concrete desktop profile scrapers, OS keyring decryption, and full `PureRustWebEngine`/`UniversalNormalizer` wiring in `browser-app`. |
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
