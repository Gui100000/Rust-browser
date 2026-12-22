# ADR 0008: Standalone Zero-Dependency Pure-Rust `tools/repo-tool` Workspace

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** Gui100000 / Rust-browser Architecture Team (`[META: OK] [HUMAN: OK]`)

---

## Context

Repository governance for **Rust-browser** requires automated verification of `repo-state.json`, `deny.toml` policy parity, documentation and ADR synchronization, third-party license inventory generation, workflow hygiene, hot-surface lock validation, module-size enforcement, and GitHub Wiki staging.

Early repository automation relied on ad-hoc Python and shell scripts (`scripts/audit_repo_state.py`, `scripts/check_docs_sync.sh`, `scripts/generate_third_party_licenses.py`). Maintaining a separate Python/Bash toolchain alongside a 100% Pure-Rust browser introduced cross-platform portability friction (Windows vs. Linux/macOS), inconsistent TOML/JSON parsing, and unverified scripting logic outside Cargo's type system and unit test runner.

At the same time, adding maintenance CLI crates into the root `Cargo.toml` workspace would pollute the browser's `Cargo.lock`, `cargo-deny` license graph, and default workspace build times.

## Decision

### 1. Isolate `tools/repo-tool` as a Standalone Zero-Dependency Pure-Rust Workspace

- [`tools/repo-tool/Cargo.toml`](../../tools/repo-tool/Cargo.toml) declares an independent Cargo `[workspace]` (`edition = "2024"`, `license = "MIT"`, `publish = false`) with **zero external crate dependencies** (`std`-only).
- Both [`tools/repo-tool/Cargo.toml`](../../tools/repo-tool/Cargo.toml) (`[lints.rust] unsafe_code = "forbid"`) and [`tools/repo-tool/src/main.rs`](../../tools/repo-tool/src/main.rs) (`#![forbid(unsafe_code)]`) enforce zero `unsafe` code.
- Because `tools/repo-tool` uses only the Rust standard library (including internal `json.rs` and `toml_parser.rs` parsers), it compiles offline in seconds with zero `Cargo.lock` contention against the main 9-crate workspace.

### 2. Canonical Governance CLI Replacing Retired Scripts

`tools/repo-tool` (documented in [`tools/repo-tool/README.md`](../../tools/repo-tool/README.md)) is the single authoritative CLI for repository maintenance and CI governance across [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml), [`.github/workflows/docs.yml`](../../.github/workflows/docs.yml), and [`.github/workflows/alignment-audit.yml`](../../.github/workflows/alignment-audit.yml):

- `audit-repo-state` (and `--self-test`): Validates [`repo-state.json`](../../repo-state.json), [`deny.toml`](../../deny.toml) Pure-Rust bans and scoped exceptions, ADR sync, workspace dependency inheritance, issue templates, and CI manifest parity.
- `audit-workflows`: Enforces GitHub Actions SHA-256 `actions/checkout@v7`, least-privilege `permissions`, `timeout-minutes`, `concurrency`, and supply-chain workflow policies.
- `build-docs-pages`: Generates and validates SEO rustdoc GitHub Pages artifacts (`index.html`, `robots.txt`, `sitemap.xml`, `social-preview.png`) in `target/doc`.
- `check-docs-gate`: Runs the unified Docs CI gate covering required docs, ADR registration, issue templates, internal links/`#anchors`, and `check-docs-sync`.
- `check-docs-sync`: Verifies README/AGENTS/ADR/llms.txt/per-crate README parity, CLI flags, `PrivacyConfig` defaults, `ChromeRenderAction` wiring, doc readability (`<= 500`-char lines), and `THIRD_PARTY_LICENSES.md` freshness.
- `check-hotsurface`: Validates hot-surface file-lock leases and `.github/labeler.yml` parity.
- `check-module-size`: Enforces the `< 1,000` production lines per Rust module invariant across `crates/*/src/` and `tools/*/src/`.
- `generate-licenses` & `generate-compliance-bundle`: Generates and checks `THIRD_PARTY_LICENSES.md` and per-target release compliance bundles.
- `stage-wiki`: Stages deterministic GitHub Wiki pages with link rewriting and slug collision checks.

### 3. Modularity & Testability Rules

- Every production Rust file under `tools/repo-tool/src/` must remain strictly `< 1,000` production lines (zero allowlist entries in `check-module-size`).
- Every new governance check must include positive and negative unit tests (`cargo test --manifest-path tools/repo-tool/Cargo.toml`) and plain-language, actionable error diagnostics naming the offending file and mismatch.

## Consequences

### Positive
- Eliminates Python/shell governance script drift across Linux, macOS, and Windows contributors and CI runners.
- Compiles fast with zero third-party dependencies, zero `Cargo.lock` contention with the 9 browser crates, and `#![forbid(unsafe_code)]`.
- Enables rich unit testing and `--self-test` mutation testing of every governance rule.

### Negative / Trade-offs
- Requires maintaining small internal `std`-only JSON and TOML parsers tailored to repository manifests rather than importing `serde_json` or `toml`.
- Contributors modifying governance rules must run `tools/repo-tool` tests explicitly via `--manifest-path tools/repo-tool/Cargo.toml`.

## Verification

- `cargo test --manifest-path tools/repo-tool/Cargo.toml`
- `cargo clippy --manifest-path tools/repo-tool/Cargo.toml --all-targets -- -D warnings`
- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state --self-test`
- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-gate`
- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-sync`
- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-module-size`
