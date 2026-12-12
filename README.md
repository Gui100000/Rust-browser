# Rust-browser — Pure Rust AI Hybrid Browser

A **100% Pure Rust** AI-native hybrid browser designed for **PC, Tablet, and Phone** with triple-mode shared-state orchestration (Human GUI, Autonomous MCP/CDP Agent, and Headless LLM Grounding), Zero-Token Sleep handoff, and strict permissive licensing.

> **Phase 1 Status:** Establishes the 8-crate Cargo workspace, trait and cross-device architectural boundaries, Pure-Rust & license governance (`deny.toml`), and baseline smoke tests across all crates. Heavy Phase 2+ engine/GUI/protocol crates (`blitz`, `boa_engine`, `iced`, `rmcp`, etc.) are intentionally deferred behind clean traits.

---

## 8-Crate Architecture & Dependency Flow

The workspace is structured as a strict **Directed Acyclic Graph (DAG)** with **zero circular dependencies**.

```text
                             ┌──────────────────┐
                             │   browser-app    │  Unified lib + desktop binary
                             └────────┬─────────┘  (Headless <-> GUI hot-swap;
                                      │             embeddable on Android/iOS)
       ┌───────────┬────────────┬─────┴─────┬───────────────┬──────────────┐
       ▼           ▼            ▼           ▼               ▼              ▼
  browser-ui   agent-mcp  file-normalizer media-describer browser-migrator web-engine
       │           │            │           │               │              │
       │           ├────────────┘           │               │              │
       │           ├────────────────────────┼───────────────┼──────────────┤
       │           │            └───────────┼───────────────┼──────────────┤
       │           │                        │               │              │
       └───────────┴────────────────────────┴───────────────┴──────────────┘
                                            ▼
                                    ┌──────────────┐
                                    │ browser-core │  Pure domain types & policies
                                    └──────────────┘  (Zero GUI/Engine/Desktop-FS)
```

| Crate | Responsibility | Key Boundaries |
| --- | --- | --- |
| `crates/browser-core` | Core domain types, TOML config, in-memory tab/session manager, triple-mode Handoff state machine (with Zero-Token Sleep), 3-action anti-loop circuit breaker, taint firewall, and `DeviceFormFactor` (`Desktop`, `Tablet`, `Phone`). | Free of GUI (`iced`/`egui`), concrete web engines (`blitz`/`boa`), and desktop-only process/filesystem assumptions. |
| `crates/web-engine` | `WebEngineBackend` trait, DOM/ARIA semantic graph, deterministic pure-Rust Merkle hashing & incremental `SemanticDiff`, Set-of-Mark overlays, and structured compatibility diagnostics. | Decoupled from concrete `blitz`/`boa_engine` implementations (Phase 2). |
| `crates/file-normalizer` | 4-channel document normalization bundle (`raw`, `markdown`, `semantic_graph`, `code_blocks` with 100% indentation preservation) and `DocumentNormalizer` trait. | Preserves whitespace/indentation across `<pre>`, `<code>`, CSS `white-space: pre`, and monospace editors. |
| `crates/agent-mcp` | Shared-state orchestration interfaces for MCP (`rmcp`-ready elicitation & subscriptions), CDP bridge, and headless LLM web grounding endpoints. | Enforces Zero-Token Sleep (`WaitingForHuman`) and 3-action circuit breaker on shared session state. |
| `crates/browser-migrator` | Bidirectional migration interfaces with explicit platform-gated Cargo features: portable JSON/TOML bundles (all targets) and `desktop-profiles` local scraping (desktop only). | Compiles cleanly with `--no-default-features` for Android/iOS without desktop FS or keyring assumptions. |
| `crates/media-describer` | Object-safe async `MediaDescriber` trait and metadata/alt-text description scaffolding (`Image`, `Video`, `Audio`). | Zero heavy runtime/ML dependencies in Phase 1; ready for `ocrs`/`candle`/`symphonia` in later phases. |
| `crates/browser-ui` | Responsive PC/Tablet/Phone layout breakpoints, unified touch/pointer/keyboard input abstraction, Handoff switch view model, and granular settings model. | Decoupled from concrete GUI toolkits (`iced`/`egui`). |
| `crates/browser-app` | Unified entrypoint (`src/lib.rs` + `src/main.rs`) supporting `Headless` and `Gui` modes with hot-swap and host-target embedding (`Desktop`, `Android`, `Ios`). | Library boundary allows desktop binaries and mobile host shells to embed the same browser core. |

---

## Cross-Device Strategy (PC, Tablet, Phone)

- **Form-Factor & Breakpoints:** `browser-core::device::DeviceFormFactor` (`Desktop`, `Tablet`, `Phone`) and `browser-ui::layout::LayoutMode` adapt chrome placement (`TopAddressBar` on Desktop/Tablet, `BottomReachableBar` on Phone) and safe-area insets dynamically from viewport dimensions (`< 600px` Phone, `600..1024px` Tablet, `>= 1024px` Desktop).
- **Embeddable App Boundary:** `browser-app` exposes a library crate (`BrowserApp`) so desktop executables (`src/main.rs`) and mobile host shells (Android JNI/NDK or iOS Swift/FFI) share the exact same runtime, tab state, and handoff machine.
- **Platform-Gated Features:** `browser-migrator` splits functionality into:
  - **Portable API (always enabled):** Cross-platform bookmarks, history, and settings import/export (`PortableMigrationBundle`) with zero desktop filesystem or OS keyring dependencies.
  - **Desktop Local Profile Scraping (`feature = "desktop-profiles"`):** Enabled by default for desktop Linux/Windows/macOS builds; disabled cleanly via `--no-default-features` on mobile targets.

---

## Pure-Rust & License Governance

Governance is enforced via [`deny.toml`](./deny.toml):

- **100% Pure Rust:** Zero C/C++ `-sys` crates in `Cargo.lock`. Known FFI traps (`openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, `tesseract-sys`) are explicitly denied in `[bans]`.
- **Dependency Hygiene:** Workspace dependencies use `default-features = false` with minimal Pure-Rust features enabled explicitly.
- **Permissive Licensing:** Only `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, and `Unlicense` are globally allowed. Copyleft licenses (`GPL`, `AGPL`, `LGPL`) are rejected.
- **Isolated `MPL-2.0` Exceptions:** Strictly scoped in `deny.toml` `[licenses.exceptions]` for future adblock (`adblock`) and audio (`symphonia`) components only.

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

# Run the unified application binary in Headless or GUI mode
cargo run -p browser-app -- --headless
cargo run -p browser-app -- --gui

# Verify Pure-Rust and license governance (requires cargo-deny)
cargo deny check licenses bans

# Inspect dependency graph (verify zero circular deps and zero -sys crates)
cargo tree --workspace
```
