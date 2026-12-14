# GitHub Actions CI/CD & Repository Automation Guide

This document describes the GitHub Actions workflows, repository hygiene files, and one-time GitHub repository settings for `Gui100000/Rust-browser`.

---

## Workflows (`.github/workflows/`)

### 1. `ci.yml` — Workspace CI
Triggers on `push` to `main`, `pull_request` targeting `main`, and manual `workflow_dispatch`. Cancels superseded PR runs automatically while letting `main` runs complete.

| Job ID | Display Name (Status Check) | What It Verifies |
| --- | --- | --- |
| `check-and-test` | `Workspace Check & Test` | `cargo check --workspace`, `cargo test --workspace`, `cargo test -p web-engine --features adblock` |
| `clippy` | `Clippy Lint` | `cargo clippy --workspace --all-targets -- -D warnings` |
| `cross-device` | `Cross-Device Portable Checks` | `--no-default-features` check & test for `browser-migrator`, `web-engine`, `file-normalizer`, `agent-mcp`, and `browser-app`, plus `cargo tree --no-default-features` dependency graph assertions |
| `cargo-deny` | `Cargo Deny (Licenses & Pure-Rust Bans)` | `cargo deny check licenses bans sources` via `EmbarkStudios/cargo-deny-action@v2` |
| `cargo-audit` | `Cargo Audit (Security Advisories)` | RustSec advisory scan via `rustsec/audit-check@v2` |

### 2. `pr-automation.yml` — PR Labeling, Hygiene & Auto-Merge
Triggers on `pull_request` (`opened`, `synchronize`, `reopened`, `edited`, `labeled`, `ready_for_review`).

- **Auto-Label PR:** Applies labels based on `.github/labeler.yml` matching all 8 workspace crates (`browser-core`, `web-engine`, `file-normalizer`, `agent-mcp`, `browser-migrator`, `media-describer`, `browser-ui`, `browser-app`) plus `ci`, `docs`, and `dependencies`.
- **PR Hygiene & Pure-Rust Check:** Ensures PRs have a descriptive title (at least 5 characters, no `WIP`/`TODO` prefix on non-draft PRs) and a non-empty description. When `Cargo.toml`, `Cargo.lock`, or `deny.toml` is modified, posts a single idempotent Pure-Rust & license governance checklist reminder.
- **Auto-Merge Readiness:** Runs `gh pr merge --auto --squash` on non-draft same-repo PRs labeled `auto-merge` or authored by `@Gui100000`, `google-labs-stitch[bot]`, `dependabot[bot]`, `renovate[bot]`, or `github-actions[bot]`. Before enabling auto-merge, it inspects `mergeStateStatus`: when `BLOCKED`, `UNSTABLE`, or `BEHIND` (branch protection is gating the merge), it safely enables auto-merge; when `CLEAN` (e.g., branch protection required status checks are not yet configured on `main`), it verifies that all `ci.yml` check runs on the head commit have already completed with `success` before merging, otherwise logging a `::notice::` and exiting cleanly without merging prematurely. If repository-level auto-merge is not yet enabled, the workflow also logs a notice and exits cleanly without failing.

### 3. `pr-recovery.yml` — On-Demand PR Recovery
Triggered manually via **Actions -> PR Recovery -> Run workflow** (`workflow_dispatch`).

| Input | Description |
| --- | --- |
| `pr_number` | Pull Request number to act upon (integer). |
| `action` | One of `reopen`, `update-branch`, `add-label`, or `enable-auto-merge`. |
| `label` | Label name to apply when `action` is `add-label` (defaults to `auto-merge`). |

### 4. `release.yml` — Tag-Triggered Cross-Platform Releases
Triggers on version tags matching `v*` (e.g., `v0.1.0`).

- Builds and tests the workspace across `ubuntu-latest` (`x86_64-unknown-linux-gnu`), `macos-latest` (`aarch64-apple-darwin`), and `windows-latest` (`x86_64-pc-windows-msvc`).
- Packages `browser-app` (`browser-app.exe` on Windows) alongside `LICENSE` and `README.md`, generates `SHA256SUMS.txt`, and publishes a GitHub Release with auto-generated release notes.

---

## Repository Hygiene Files (`.github/`)

- **`.github/dependabot.yml`** — Weekly dependency update PRs (Mondays at 09:00 UTC) for `cargo` and `github-actions`, labeled with `dependencies` and `auto-merge`.
- **`.github/labeler.yml`** — Path-to-label rules consumed by `actions/labeler@v7`.
- **`.github/PULL_REQUEST_TEMPLATE.md`** — PR checklist covering 100% Pure Rust compliance, `deny.toml`, cross-device `--no-default-features` checks, and tests.
- **`.github/ISSUE_TEMPLATE/bug_report.yml`** & **`feature_request.yml`** — Structured GitHub Issue Forms scoped to the 8-crate workspace.
- **`.github/CODEOWNERS`** — Routes review ownership to `@Gui100000`.

---

## One-Time GitHub Repository Settings

To unlock full PR automation and auto-merge functionality, the repository owner (`@Gui100000`) should enable these settings once in the GitHub UI:

1. **Enable Auto-Merge:**
   - Navigate to **Settings -> General -> Pull Requests**
   - Check **Allow auto-merge** (and optionally **Automatically delete head branches**).
2. **Grant GitHub Actions Workflow Permissions:**
   - Navigate to **Settings -> Actions -> General -> Workflow permissions**
   - Select **Read and write permissions**
   - Check **Allow GitHub Actions to create and approve pull requests**
   - Click **Save**.

---

## Recommended Branch Protection (`main`)

Under **Settings -> Branches -> Add branch protection rule** (or **Rulesets**) for `main`:

- Enable **Require a pull request before merging**.
- Enable **Require status checks to pass before merging** and **Require branches to be up to date before merging**.
- Select the following required status checks from `ci.yml`:
  - `Workspace Check & Test`
  - `Clippy Lint`
  - `Cross-Device Portable Checks`
  - `Cargo Deny (Licenses & Pure-Rust Bans)`
  - `Cargo Audit (Security Advisories)`
