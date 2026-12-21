# `tools/repo-tool` — Pure-Rust Repository Governance CLI

`tools/repo-tool` is a standalone, **zero-dependency (`std`-only)** Pure-Rust (`edition = "2024"`, `#![forbid(unsafe_code)]`) CLI that enforces repository governance, documentation parity, workflow hygiene, third-party license notices, hot-surface leases, release compliance bundles, and GitHub Wiki staging for `Gui100000/Rust-browser`.

It lives in its own `[workspace]` at [`tools/repo-tool/Cargo.toml`](./Cargo.toml) so it compiles quickly with zero crates.io dependencies and never pollutes the main 9-crate browser workspace graph.

---

## Quickstart

Run any subcommand from the repository root:

```bash
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- --help
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- <subcommand> [options]
```

Run `repo-tool`'s own unit test suite:

```bash
cargo test --manifest-path tools/repo-tool/Cargo.toml
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Command succeeded (or `-h` / `--help` was printed). |
| `1` | One or more governance checks, validations, or external tool invocations failed. |
| `2` | Invalid CLI usage (missing subcommand, unknown subcommand/flag, or invalid flag value). |

---

## Subcommands

### 1. `audit-repo-state`

Validates `repo-state.json` against live `Cargo.toml` workspace members, `deny.toml` required bans (including `wasmtime` and `wasmtime-wasi`), `README.md` / `AGENTS.md` crate counts, issue template parity, security governance files, and milestone commit lag. Also runs the built-in `io_cancel_lint` static check (`src/io_cancel_lint.rs`), which scans `crates/*/src/**/*.rs` to reject `io::ErrorKind::Interrupted` in cancellable `Read`/`Write` wrappers (preventing infinite retry spin-loops).

```bash
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state [options]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--repo-root PATH` | Repository root (inferred from `CARGO_MANIFEST_DIR`) | Root directory of the repository to audit. |
| `--manifest PATH` | `<repo-root>/repo-state.json` | Path to the `repo-state.json` manifest. |
| `--check-spec PATH` | *(none; repeatable)* | Optional specification Markdown file(s) to scan for stale crate/dependency claims. |
| `--max-commit-lag N` | `3` | Maximum allowed commit lag between `repo-state.json` milestone metadata and `HEAD`. |
| `--require-git-history` | `false` | Fail if full Git history is unavailable when checking milestone commit lag. |
| `--self-test` | `false` | Run built-in self-tests for ban-list, drift, and spec-scanning rules before auditing. |

### 2. `audit-workflows`

Audits every `.github/workflows/*.yml` file for workflow hygiene and least-privilege compliance: requires `./.github/actions/setup-rust` (rejecting hardcoded `toolchain:` inputs or direct `dtolnay/rust-toolchain@*` usage), SHA-pinned third-party actions, Node 24 action majors, and explicit read-only top-level `permissions:` (keeping write grants job-local).

```bash
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-workflows [--repo-root PATH]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--repo-root PATH` | Repository root | Root directory containing `.github/workflows/`. |

### 3. `check-docs-sync`

Verifies that `README.md`, `CONTRIBUTING.md`, `AGENTS.md`, `docs/roadmap.md`, `PRIVACY.md`, `SECURITY.md`, `ACCESSIBILITY.md`, and `THIRD_PARTY_LICENSES.md` stay aligned with live workspace metadata, `browser-app` CLI flags, `PrivacyConfig` defaults, and readability rules (`<= 500` chars per prose bullet/table row and `<= 2` inline `PR #NNN` citations per core guide).

```bash
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-sync [options] [README_PATH] [MAIN_RS_PATH]
```

| Flag / Argument | Default | Description |
| --- | --- | --- |
| `--max-commit-lag N` | `3` | Maximum allowed commit lag for milestone freshness checks (CI uses `15` on PRs, `3` on `main`). |
| `--require-git-history` | `false` | Require full Git history when validating milestone commit lag. |
| `README_PATH` | `<repo-root>/README.md` | Optional positional override for the root `README.md` path. |
| `MAIN_RS_PATH` | `<repo-root>/crates/browser-app/src/main.rs` | Optional positional override for `browser-app`'s `main.rs`. |

### 4. `check-hotsurface`

Validates the hot-surface lease registry (`hot-surfaces.json`), checks changed files for active lease conflicts, verifies `.github/labeler.yml` parity, and enforces C-ABI symbol uniqueness in `crates/browser-app-ffi/include/browser_app_ffi.h`.

```bash
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-hotsurface [options]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--repo-root PATH` | Repository root | Root directory of the repository. |
| `--registry PATH` | `<repo-root>/hot-surfaces.json` | Path to the hot-surface lease registry JSON file. |
| `--header PATH` | `<repo-root>/crates/browser-app-ffi/include/browser_app_ffi.h` | Path to the checked-in C99 FFI header for symbol uniqueness checks. |
| `--changed-file PATH` | *(none; repeatable)* | Changed repository-relative file path to test against hot-surface globs. |
| `--changed-files-from PATH` | *(none)* | File containing newline-separated changed paths to evaluate. |
| `--pr-number N` | *(none)* | Positive integer PR number of the caller (avoids self-conflict on its own active lease). |
| `--loop-id ID` | *(none)* | Automation loop ID of the caller (avoids self-conflict on its own active lease). |
| `--check-labeler` | `false` | Verify every hot-surface label exists in `.github/labeler.yml`. |
| `--json` | `false` | Emit machine-readable JSON evaluation output. |

### 5. `generate-compliance-bundle`

Coordinates pinned `cargo-about`, `cargo-cyclonedx`, and `cargo metadata --filter-platform <target> --locked` across one or more `(manifest, features)` pairs to produce a deduplicated `THIRD_PARTY_LICENSES.txt`, aggregated upstream `NOTICE`, and merged CycloneDX 1.5 `.cdx.json` SBOM with expected/forbidden crate validation.

```bash
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- generate-compliance-bundle \
  --manifest crates/browser-app/Cargo.toml [options]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--repo-root PATH` | Repository root | Root directory of the repository. |
| `--target TRIPLE` | Host target triple | Rust target triple passed to `cargo metadata --filter-platform`. |
| `--manifest PATH` | *(required; repeatable)* | Cargo manifest path participating in the bundle. Precedes per-manifest flags below. |
| `--features CSV` | *(none)* | Comma-separated feature list applied to the preceding `--manifest`. |
| `--no-default-features` | `false` | Pass `--no-default-features` for the preceding `--manifest`. |
| `--describe MODE` | `crate` | CycloneDX describe mode for the preceding `--manifest` (`binaries`, `crate`, or `all-cargo-targets`). |
| `--output-dir PATH` | `dist` | Base output directory for generated compliance files. |
| `--licenses-out PATH` | `<output-dir>/THIRD_PARTY_LICENSES.txt` | Output path for the unified third-party license text. |
| `--notice-out PATH` | `<output-dir>/NOTICE` | Output path for aggregated upstream `NOTICE` files. |
| `--sbom-out PATH` | `dist/sbom.cdx.json` | Output path for the merged CycloneDX 1.5 JSON SBOM. |
| `--about-config PATH` | Repository `about.toml` | Optional override for the `cargo-about` configuration file. |
| `--about-template PATH` | Repository `about.hbs` | Optional override for the `cargo-about` Handlebars template. |
| `--label TEXT` | `Rust-browser` | Human-readable product label embedded in generated headers. |
| `--expect-crate CSV` | *(none; repeatable)* | Crate name(s) that must appear in the resulting SBOM. |
| `--forbid-crate CSV` | *(none; repeatable)* | Crate name(s) that must not appear in the resulting SBOM. |

### 6. `generate-licenses`

Deterministically generates or verifies [`THIRD_PARTY_LICENSES.md`](../../THIRD_PARTY_LICENSES.md) from `cargo metadata --format-version 1 --all-features --locked` and `deny.toml` target/license metadata.

```bash
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- generate-licenses [--check] [--output PATH]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--check` | `false` | Verify the existing file matches regenerated output without writing; exits `1` on drift. |
| `--output PATH` | `<repo-root>/THIRD_PARTY_LICENSES.md` | Target Markdown file to write or check. |

### 7. `stage-wiki`

Stages GitHub Wiki pages from [`.github/wiki-manifest.json`](../../.github/wiki-manifest.json), checks for missing files or slug collisions, rewrites relative Markdown links outside code blocks/spans (preserving `#fragment` anchors for Wiki slugs and converting non-Wiki links to `https://github.com/<owner>/<repo>/blob/<branch>/<path>`), generates `_Sidebar.md`, and fails if any relative link remains unrewritten.

```bash
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- stage-wiki [options]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--repo-root PATH` | Repository root | Root directory of the repository. |
| `--manifest PATH` | `<repo-root>/.github/wiki-manifest.json` | Path to the declarative Wiki manifest JSON. |
| `--output PATH` | `<system-temp>/rust-browser-wiki-stage` | Directory where staged Wiki `.md` pages and `_Sidebar.md` are written. |
| `--repo OWNER/REPO` | Manifest `repository` | Override `OWNER/REPO` used for rewritten GitHub blob URLs. |
| `--branch BRANCH` | Manifest `default_branch` | Override branch name used for rewritten GitHub blob URLs. |

---

## CI & Composite Action Integration

See [`docs/github-automation.md`](../../docs/github-automation.md) for the full GitHub Actions workflow catalog. `tools/repo-tool` is invoked automatically in:

| Workflow / Action | Invoked Commands |
| --- | --- |
| `.github/workflows/ci.yml` (`compliance-and-licenses`) | `cargo test`, `audit-workflows`, `generate-licenses --check`, `check-docs-sync --require-git-history --max-commit-lag`, `audit-repo-state --self-test --require-git-history --max-commit-lag` |
| `.github/workflows/alignment-audit.yml` | `cargo test`, `audit-repo-state --self-test`, `audit-repo-state --require-git-history` (non-PR), `audit-workflows`, `check-hotsurface --check-labeler`, `check-docs-sync` |
| `.github/workflows/docs.yml` | `generate-licenses --check`, `check-docs-sync --require-git-history --max-commit-lag` |
| `.github/workflows/devcontainer-ci.yml` | `audit-repo-state --self-test` |
| `.github/actions/stage-wiki` (`wiki-sync.yml`) | `stage-wiki` |
| `.github/actions/generate-compliance-bundle` (`release.yml`, `prerelease-windows-android.yml`, `build-artifacts.yml`) | `generate-compliance-bundle` |
