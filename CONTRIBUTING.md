# Contributing to Rust-browser

Thank you for contributing to **Rust-browser** (`Gui100000/Rust-browser`), a **100% Pure Rust** AI-native hybrid browser for Desktop, Tablet, and Phone.

This guide covers GitHub Codespaces / local toolchain setup, finding starter issues and Q&A, cloning the optional `vendor_reference/` study repositories, Pure-Rust and license governance, local verification commands, and pull request expectations.

---

## 1. Prerequisites, Codespaces & Rust Toolchain Setup

### Option A: GitHub Codespaces / Devcontainer (Fastest)

Open this repository in **GitHub Codespaces** (or VS Code Dev Containers) using [`.devcontainer/devcontainer.json`](./.devcontainer/devcontainer.json). The devcontainer pre-installs Rust `1.100.1` (`minimal` profile) with `rustfmt`, `clippy`, `cargo-deny`, `cargo-audit`, and `rust-analyzer`, and pre-fetches workspace dependencies automatically.

### Option B: Local Rust Toolchain (`rust-toolchain.toml`)

Install [`rustup`](https://rustup.rs/). This repository pins its toolchain in [`rust-toolchain.toml`](./rust-toolchain.toml) (`channel = "1.100.1"`, `profile = "minimal"`, `components = ["rustfmt", "clippy"]`), so running any `cargo` or `rustup` command inside the repo automatically installs and activates the pinned toolchain:

```bash
rustup show active-toolchain
```

Install the recommended security and governance CLI tools:

```bash
cargo install cargo-deny --locked
cargo install cargo-audit --locked
```

Optional but helpful for faster local test runs:

```bash
cargo install cargo-nextest --locked
```

### Finding Starter Tasks & Asking Questions

- **Starter Issues:** Browse open [`good first issue`](https://github.com/Gui100000/Rust-browser/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) tasks to find well-scoped entry points.
- **Q&A & Design Discussions:** Ask setup questions, propose ideas, or check architecture trade-offs in [GitHub Discussions](https://github.com/Gui100000/Rust-browser/discussions) (see also [`SUPPORT.md`](./SUPPORT.md)).

---

## 2. Setting Up `vendor_reference/` (Optional Reference Repositories)

The workspace compiles completely standalone from crates.io without cloning external repositories. However, when studying or integrating upstream Pure-Rust browser, rendering, JS, MCP, document-normalization, GUI/GPU, or ML crates, clone the optional reference repositories into `vendor_reference/`.

`vendor_reference/` is listed in [`.gitignore`](./.gitignore) so cloned reference repositories are never tracked or committed to this repository.

```bash
mkdir -p vendor_reference
cd vendor_reference

# 1. HTML/CSS & GPU Rendering (Pure Rust)
git clone https://github.com/DioxusLabs/blitz.git

# 2. JavaScript Engine (Pure Rust, zero V8/C++)
git clone https://github.com/boa-dev/boa.git

# 3. Headless AI Browser & CDP/Stealth References
git clone https://github.com/project-oxi/oxibrowser.git
git clone https://github.com/h4ckf0r0day/obscura.git

# 4. Official MCP Rust SDK
git clone https://github.com/modelcontextprotocol/rust-sdk.git

# 5. Pure-Rust Document & PDF Converters
git clone https://github.com/YOLOW92/yolowdoc.git
git clone https://github.com/YOLOW92/yolowpdf.git

# 6. Pure-Rust OCR (zero Tesseract/C++)
git clone https://github.com/robertknight/ocrs.git

# 7. Native Adblock & Anti-Tracking
git clone https://github.com/brave/adblock-rust.git

# 8. Local BM25 Full-Text Indexing
git clone https://github.com/quickwit-oss/tantivy.git

# 9. Pure-Rust Audio Decoding & Local ML Runtime
git clone https://github.com/pdeljanov/Symphonia.git
git clone https://github.com/huggingface/candle.git

# 10. Permissive Native GUI & GPU Stack (ADR 0004: egui, wgpu, winit)
git clone https://github.com/emilk/egui.git
git clone https://github.com/gfx-rs/wgpu.git
git clone https://github.com/rust-windowing/winit.git
```

See [`docs/adr/0004-gui-gpu-stack-alignment.md`](./docs/adr/0004-gui-gpu-stack-alignment.md) for how `egui`, `wgpu`, and `winit` are aligned under the opt-in `gui-wgpu` feature.

Verify that git ignores `vendor_reference/`:

```bash
git status --short
```

---

## 3. Pure-Rust & License Governance (`deny.toml`)

All contributions must comply with [`deny.toml`](./deny.toml):

- **100% Pure Rust & OS FFI Scope:** Do not introduce C/C++ `-sys` crates or FFI traps. `deny.toml` explicitly bans `openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, `tesseract-sys`, `cc`, `cmake`, `bindgen`, `aws-lc-sys`, `ring`, `libsqlite3-sys`, `yeslogic-fontconfig-sys`, `wasmtime`, and `wasmtime-wasi`. Standard platform ABI and Wasm binding crates (`libc`, `winapi`, `js-sys`) are permitted only as thin transitive OS/Wasm bindings with zero C/C++ build toolchains.
- **Dependency Hygiene:** Declare dependencies in the root [`Cargo.toml`](./Cargo.toml) with `default-features = false` and enable only the minimal Pure-Rust features required. Wildcard versions are denied.
- **Permissive Licensing & Attribution:** Global allowed licenses are `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, and `Unlicense`. Copyleft licenses (`GPL`, `AGPL`, `LGPL`) are rejected. Whenever `Cargo.lock` changes, regenerate [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md) with `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- generate-licenses`.
- **Isolated `MPL-2.0` Exceptions:** Strictly scoped in `[licenses.exceptions]` to `adblock` (behind the optional `web-engine/adblock` feature), merged `symphonia*` audio crates (behind the `file-normalizer/media` feature), and `ammonia`'s `cssparser`/`dtoa-short`. Do not add `MPL-2.0` to the global `allow` list.
- **Trusted Sources:** Only crates from `https://github.com/rust-lang/crates.io-index` are permitted in `Cargo.lock` (unknown registries and git dependencies are denied).
- **External LLM Data-Sharing Boundary:** Features that expose page content, normalized bundles, or tool outputs to external LLM/MCP clients must respect Zero-Token Sleep (`WaitingForHuman`), fail-closed taint checks, and the disclosures in [`PRIVACY.md`](./PRIVACY.md).

---

## 4. Workspace Architecture & Crate Boundaries

Before making changes, review:

- [`docs/architecture.md`](./docs/architecture.md) — 9-crate Directed Acyclic Graph (DAG), trait boundaries, and triple-mode orchestration.
- [`docs/roadmap.md`](./docs/roadmap.md) — Authoritative 6-phase roadmap (Phases 1–2 implemented and Phases 3–5 foundations merged on `main`; remaining Phases 3–6 work planned).
- [`docs/security.md`](./docs/security.md) — Taint firewall, anti-loop circuit breaker, Zero-Token Sleep, and supply-chain rules.
- [`docs/cross-device.md`](./docs/cross-device.md) — PC/Tablet/Phone breakpoints, embeddable library boundary, and platform feature gates.
- [`docs/adr/0001-pure-rust-workspace-boundaries.md`](./docs/adr/0001-pure-rust-workspace-boundaries.md) — Architectural Decision Record for workspace boundaries.
- [`docs/adr/0004-gui-gpu-stack-alignment.md`](./docs/adr/0004-gui-gpu-stack-alignment.md) — ADR 0004 GUI/GPU stack alignment (`egui`, `wgpu`, `winit`, and main-thread `UiHost`).
- [`PRIVACY.md`](./PRIVACY.md) — Privacy policy, GDPR/CCPA data flows, external LLM data-sharing boundaries, and `PrivacyConfig` defaults.
- [`SECURITY.md`](./SECURITY.md) — Vulnerability disclosure policy, response SLAs, and supported phase scope.
- [`ACCESSIBILITY.md`](./ACCESSIBILITY.md) — WCAG 2.2 settings, merged `AccessKit 0.25.2` bridge (`accesskit` / `accesskit_winit` in `browser-ui`), and remaining Phase 4–6 milestones.
- [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md) — Auto-generated third-party crate license notices and MPL-2.0 source-availability disclosures.

Never introduce circular dependencies between workspace crates.

---

## 5. Local Verification Commands

Run the full verification suite locally before opening a pull request:

```bash
# 1. Type-check and test all 9 workspace crates
cargo check --workspace
cargo test --workspace

# 2. Test optional MPL-2.0 isolated adblock feature
cargo test -p web-engine --features adblock

# 3. Verify cross-device portable builds (--no-default-features)
cargo check -p browser-migrator --no-default-features
cargo test -p browser-migrator --no-default-features
cargo check -p web-engine --no-default-features
cargo test -p web-engine --no-default-features
cargo check -p file-normalizer --no-default-features
cargo test -p file-normalizer --no-default-features
cargo check -p browser-app --no-default-features
cargo test -p browser-app --no-default-features
cargo check -p browser-app-ffi --no-default-features
cargo test -p browser-app-ffi --no-default-features

# 4. Lint with Clippy (warnings denied)
cargo clippy --workspace --all-targets -- -D warnings

# 5. Build workspace rustdoc with warnings denied
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# 6. Verify repo governance, workflows, module sizes, docs gate/sync, licenses, and Wiki staging
cargo test --manifest-path tools/repo-tool/Cargo.toml
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state --self-test
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-workflows
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-module-size
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-gate
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-sync
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- generate-licenses --check
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- stage-wiki

# 7. Verify Pure-Rust and license governance
cargo deny check licenses bans sources

# 8. Check RustSec security advisories
cargo audit
```

See [`tools/repo-tool/README.md`](./tools/repo-tool/README.md) for all `repo-tool` subcommands and flags, and [`docs/github-automation.md`](./docs/github-automation.md) for the full CI workflow and `CI Required Gate` matrix.

For Android shell changes (`android/`), also run the Kotlin JUnit (`./gradlew --no-daemon testDebugUnitTest`) and host C99 JNI unit tests (`browser_jni_test.c`) documented in [`android/README.md`](./android/README.md#testing).

---

## 6. Human-Centric Quality Standards

Technical builds alone are not sufficient for merge readiness. Every pull request must also meet these human-centric quality rules (enforced by `tools/repo-tool` `check-docs-sync` and `audit-repo-state`):

- **Doc Readability & Concise Core Guides:** Keep prose bullets and table rows in `README.md`, `AGENTS.md`, `docs/roadmap.md`, and `CONTRIBUTING.md` at or below 500 characters outside fenced code blocks and badge lines. Record granular PR-by-PR history in [`CHANGELOG.md`](./CHANGELOG.md), keeping at most 2 milestone `PR #NNN` citations in each core guide.
- **Plain-Language CLI & UI Copy:** User-facing CLI banners, help text, and error messages in `crates/browser-app/src/main.rs` and UI prompts must use clear, plain language—never raw `{:?}` Debug output or stale `"Phase 1"` banners.
- **End-to-End Desktop Control Wiring:** Every `ChromeRenderAction` variant defined in `browser-ui` must be wired end-to-end into `BrowserApp` in `crates/browser-app/src/desktop_host.rs` without silent wildcard drops.

---

## 7. Pull Request Expectations

- **PR Template:** Follow [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md) and complete every technical and human-centric checklist item.
- **Issue Linkage & Automated Triage Transitions:** Cite tracked issues in the PR description using `Closes #N`, `Fixes #N`, or `Resolves #N` (outside HTML comments and code fences). On ready-for-review same-repo PRs, automation removes `needs-triage`, applies `in-progress`, and maintains one status notice on each linked issue; closing an unmerged PR removes `in-progress` and restores `needs-triage` unless a priority or terminal label is set.
- **Title & Description:** Provide a clear, descriptive PR title (at least 5 characters, no `WIP`/`TODO` prefix on ready-for-review PRs) and a non-empty description summarizing what changed and how it was verified.
- **Truthful Documentation:** Update `README.md`, `docs/`, and the affected `crates/*/README.md` whenever public APIs, Cargo features, CLI flags, or workspace dependencies change. Always distinguish implemented behavior on `main` from planned Phase 3–6 work.
- **CI Checks:** Ensure all required workflows in [`.github/workflows/ci.yml`](./.github/workflows/ci.yml) and [`.github/workflows/docs.yml`](./.github/workflows/docs.yml) pass cleanly. See [`docs/github-automation.md`](./docs/github-automation.md) for details on automated labeling and merge checks.
