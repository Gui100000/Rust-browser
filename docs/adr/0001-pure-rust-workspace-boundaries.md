# ADR 0001: 9-Crate Pure-Rust Workspace Boundaries & Governance

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** Gui100000 / Rust-browser Architecture Team

---

## Context

**Rust-browser** aims to deliver a triple-mode AI hybrid browser (Human GUI, Autonomous MCP/CDP Agent, and Headless LLM Web Grounding) across Desktop, Tablet, and Phone targets while adhering to three non-negotiable pillars:

1. **100% Pure Rust:** Zero C/C++ `-sys` bindings or native build toolchains (`openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, `tesseract-sys`, `cc`, `cmake`, `bindgen`, `aws-lc-sys`, `ring`, `libsqlite3-sys`, `yeslogic-fontconfig-sys`, `wasmtime`, `wasmtime-wasi`) so the workspace compiles natively with Cargo and avoids cross-compilation and memory-safety hazards.
2. **Permissive Licensing:** Global dependencies must use permissive licenses (`MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, `Unlicense`), with `MPL-2.0` strictly isolated to optional adblock (`adblock`) and future audio (`symphonia*`) components.
3. **Cross-Device & Phase-Gated Evolution:** Core domain logic, web rendering, document normalization, migration, UI, and local ML must evolve cleanly across Phases 1–6 without forcing desktop or ML dependencies onto mobile or headless builds.

A monolithic single-crate layout would couple GUI toolkits, desktop filesystem scrapers, and heavy engines into every build target and make dependency auditing brittle.

## Decision

We organize [`Cargo.toml`](../../Cargo.toml) as a **9-crate Directed Acyclic Graph (DAG)** with strict dependency boundaries and automated `deny.toml` governance:

1. **Zero-Internal-Dependency Leaf Crates:**
   - `crates/browser-core` — Domain types, TOML config, `TabManager`, `HandoffController` (Zero-Token Sleep), `MerkleCircuitBreaker`, `DefaultTaintFirewall`, and `DeviceFormFactor`.
   - `crates/web-engine` — `WebEngineBackend` trait, `PureRustWebEngine` (`html5ever`, `taffy`, `boa_engine`, `wasmi`, optional `adblock`/`net`/`vector-render`), `MockWebEngine`, `SemanticGraph`, Merkle `SemanticDiff`, `SetOfMarkOverlay`, and `CompatibilityAnalyzer`.
2. **Focused Domain & Adapter Crates:**
   - `crates/media-describer` (depends on `browser-core`) — Object-safe async `MediaDescriber` trait, `MetadataFallbackDescriber`, and taint-aware `site_description` (opt-in `ocr`/`candle` features for Phase 6 ML).
   - `crates/file-normalizer` (depends on `browser-core`, `web-engine`) — Two-layer 4-channel document normalization (`PlainTextNormalizer`, `HtmlNormalizer`, `exact_copy`, optional `yolowdoc`/`yolowpdf`/`ocrs`/`symphonia`) and `Bm25ChunkIndex` (`tantivy`).
   - `crates/browser-migrator` (depends on `browser-core`) — Always-available portable JSON bundles (`JsonPortableMigrator`) plus desktop local scraping gated behind `feature = "desktop-profiles"`.
   - `crates/browser-ui` (depends on `browser-core`) — Responsive PC/Tablet/Phone layout, input, handoff switch, settings models, `UiShell` / `HeadlessUiShell`, `UiHost` boundary, and opt-in `gui-wgpu` (`egui 0.38`/`wgpu 30`/`winit 0.30`).
   - `crates/agent-mcp` (depends on `browser-core`, `file-normalizer`, `web-engine`) — `SharedStateOrchestrator` and `AsyncSharedStateOrchestrator` implementing `McpServerInterface`, `CdpBridge`, and `GroundingEndpoint`.
3. **Embeddable Composition Root & C-ABI Boundary:**
   - `crates/browser-app` (depends on `agent-mcp`, `browser-core`, `browser-migrator`, `browser-ui`, `file-normalizer`, `media-describer`, `web-engine`) — Exposes `BrowserApp` as a library for Desktop, Android, and iOS host shells alongside a thin desktop CLI binary (`src/main.rs`).
   - `crates/browser-app-ffi` (depends on `browser-app`, `browser-core`, `browser-ui`) — Panic-safe C-ABI boundary (`rlib`, `staticlib`, `cdylib`) for Desktop, Android, and iOS host shells, confining `unsafe` strictly to validated `extern "C"` entrypoints under scoped `unsafe_op_in_unsafe_fn = "deny"`.
4. **Automated Governance:**
   - [`deny.toml`](../../deny.toml) enforces permissive licenses, isolated `MPL-2.0` exceptions, banned C/C++ FFI crates, and `crates.io-index`-only sources.
   - All workspace dependencies use `default-features = false` with explicit Pure-Rust feature selection.

## Consequences

### Positive
- Zero circular dependencies across the entire workspace, enforced by Cargo and [`tools/repo-tool`](../../tools/repo-tool/Cargo.toml) (`check-docs-sync`).
- Mobile and minimal builds (`--no-default-features`) compile cleanly without desktop filesystem, OS keyring, JS, layout, or converter overhead.
- Phase 2–6 engines (`PureRustWebEngine`, `rmcp`, `egui`/`wgpu`/`winit` per [ADR 0004](./0004-gui-gpu-stack-alignment.md), `candle`/`symphonia`) plug behind stable traits without rewriting `browser-core`.
- `MPL-2.0` isolation for `adblock` (behind `web-engine/adblock`) and future `symphonia` stays auditable via `cargo deny`.

### Negative / Trade-offs
- Requires maintaining trait boundaries and cross-crate DTOs across 9 `Cargo.toml` manifests.
- Feature-flag combinations (`--no-default-features`, `--features adblock`) must be tested explicitly in CI.

## Verification

- `cargo check --workspace` and `cargo test --workspace`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test -p web-engine --features adblock`
- `--no-default-features` checks for `browser-migrator`, `web-engine`, `file-normalizer`, and `browser-app`
- `cargo deny check advisories licenses bans sources`
- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-sync`
