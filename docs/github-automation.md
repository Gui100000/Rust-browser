# GitHub Actions CI/CD & Repository Automation Guide

This document describes the GitHub Actions workflows, repository hygiene files, and one-time GitHub repository settings for `Gui100000/Rust-browser`.

---

## Workflows (`.github/workflows/`)

### 1. `ci.yml` — Workspace CI
Triggers on `push` to `main`, `pull_request` targeting `main`, daily `schedule` (`17 3 * * *` UTC), manual `workflow_dispatch`, and `workflow_call` (with optional `ref` input). Cancels superseded PR runs automatically while letting `main` runs complete.

| Job ID | Display Name (Status Check) | What It Verifies |
| --- | --- | --- |
| `workspace-matrix` | `Workspace Check & Test (${{ matrix.os }})` | `cargo check --workspace`, `cargo test --workspace`, and `cargo test -p browser-app --test desktop_e2e_harness --features gui-wgpu,vector-render,net` on priority desktop runners (`ubuntu-latest`, `windows-latest`; blocking) |
| `workspace-macos-advisory` | `Workspace Check & Test (macos-latest)` | Advisory (`continue-on-error: true`, `timeout-minutes: 30`, excluded from `CI Required Gate`) workspace check, test, and desktop E2E harness on `macos-latest` so macOS runner capacity or cancellations never block merges |
| `no-default-features-matrix` | `Minimal Build (All 9 Crates --no-default-features)` | Batched `cargo check`, `cargo test`, and `cargo clippy -D warnings` with `--no-default-features` across all 9 workspace crates |
| `single-feature-matrix` | `Feature Matrix (${{ matrix.group }})` | Batched isolated `--no-default-features --features <feature>` check, test, and clippy across 4 logical crate groups covering every opt-in workspace feature and key combinations |
| `all-features-and-clippy` | `Workspace All-Features Test & Clippy` | `cargo fmt --all -- --check`, workspace clippy (default and `--all-features`), and `cargo test --workspace --all-features` |
| `minimal-dependency-graph` | `Verify Minimal Dependency Graphs (--no-default-features)` | Asserts no optional engine or desktop crates leak into `--no-default-features` `cargo tree` graphs |
| `mobile-and-arm64-check` | `Mobile & ARM64 Cross-Check (Android, Linux & Windows ARM64)` | Priority cross-compilation checks (`aarch64-linux-android`, `armv7-linux-androideabi`, `aarch64-unknown-linux-gnu`, `aarch64-pc-windows-msvc`; blocking) for `browser-app` and `browser-app-ffi` |
| `mobile-ios-advisory` | `Mobile & ARM64 Cross-Check (aarch64-apple-ios)` | Advisory (`continue-on-error: true`, `timeout-minutes: 30`, excluded from `CI Required Gate`) cross-compilation checks for deferred Apple targets (`aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios`, `x86_64-apple-darwin`) |
| `cargo-deny` | `Cargo Deny (Licenses & Pure-Rust Bans)` | `cargo deny check advisories licenses bans sources` via `taiki-e/install-action@cargo-deny` |
| `cargo-audit` | `Cargo Audit (Security Advisories)` | RustSec advisory scan via `rustsec/audit-check@v2` |
| `compliance-and-licenses` | `Compliance Docs, License Notices & PrivacyConfig Sync` | Runs `repo-tool` unit tests, `audit-workflows`, `check-module-size`, `generate-licenses --check`, `check-docs-sync --require-git-history --max-commit-lag` (`15` on PRs, `3` on `main`), and `audit-repo-state --self-test --require-git-history --max-commit-lag` |
| `android-tests` | `Android JNI & Kotlin Unit Tests` | Runs Android JNI C sanitizer tests, Gradle Kotlin JUnit tests (`testDebugUnitTest`), and `androidTest` compilation (`compileDebugAndroidTestKotlin`) |
| `ci-required-gate` | `CI Required Gate` | Aggregator gate (`if: always()`) that succeeds when all 10 required blocking CI jobs (Linux, Windows, Android, feature matrices, clippy, minimal deps, cargo-deny, cargo-audit, compliance) report `success`, excluding non-blocking macOS/iOS advisory jobs |

### 2. `pr-automation.yml` — PR Labeling, Milestone Assignment, Hygiene, Issue Linkage, Auto-Merge & Branch Cleanup
Triggers on `pull_request` (`opened`, `synchronize`, `reopened`, `edited`, `labeled`, `ready_for_review`, `closed`), half-hourly `schedule` (`7,37 * * * *`), and manual `workflow_dispatch`. Pre-merge jobs (`label`, `milestone`, `hygiene`, `auto-merge`) are guarded with `github.event_name == 'pull_request' && github.event.action != 'closed'`.

- **Auto-Label PR:** Applies labels based on `.github/labeler.yml` matching all 9 workspace crates (`browser-core`, `web-engine`, `file-normalizer`, `agent-mcp`, `browser-migrator`, `media-describer`, `browser-ui`, `browser-app`, `browser-app-ffi`) plus `ci`, `docs`, `dependencies`, `codespaces`, `android`, `mobile`, `ffi`, `chore`, `security`, `privacy`, `accessibility`, and `architecture`.
- **Auto-Assign Active Milestone:** For same-repo PRs with no milestone, checks out `refs/heads/main`, reads `version` from `.github/prerelease-manifest.json`, checks `v<version>` is `open` in `.github/milestones.yml`, and assigns it idempotently via `GITHUB_TOKEN`. Existing milestones are preserved untouched; fork PRs and missing/closed milestones skip cleanly.
- **PR Hygiene & Pure-Rust Check:** Ensures PRs have a descriptive title (at least 5 characters, no `WIP`/`TODO` prefix on non-draft PRs) and a non-empty description, and emits a non-blocking `::notice::` when a non-bot PR description has no `Closes`/`Fixes`/`Resolves #N` reference. When `Cargo.toml`, `Cargo.lock`, or `deny.toml` is modified, posts a single idempotent Pure-Rust & license governance checklist reminder.
- **Issue Linkage & Triage Transitions (`issue-linkage`):** Runs for same-repo PRs (`timeout-minutes: 10`, `contents: read`, `issues: write`, `pull-requests: read`, Node 24 `actions/github-script@v9`).
  - Parses `Closes`, `Fixes`, and `Resolves` `#N` references (singular/plural, case-insensitive) from `pull_request.body` after stripping HTML comments and fenced code blocks.
  - On non-draft `opened`/`edited`/`reopened`/`ready_for_review`, removes `needs-triage` (ignoring `404`), adds `in-progress`, and upserts one idempotent `<!-- linked-pr-status -->` comment per linked issue.
  - On `closed`, removes `in-progress` and updates/posts the status comment; when `merged == true`, also removes `needs-triage` and closes any still-open linked issue (`state_reason: "completed"`); when `merged == false`, restores `needs-triage` if no priority or terminal label is set.
- **Auto-Merge Readiness (`auto-merge`):** Runs on non-draft same-repo PRs labeled `auto-merge` or authored by `@Gui100000`, `google-labs-stitch[bot]`, `dependabot[bot]`, `renovate[bot]`, or `github-actions[bot]` after hot-surface serialization arbitration.
  - Enables `gh pr merge --auto --squash --delete-branch` on `BLOCKED`/`UNSTABLE`/`BEHIND` (falling back to direct squash-merge if GitHub returns a clean-status error with green CI), and directly squash-merges already-`CLEAN` PRs once `CI Required Gate` and all blocking checks succeed.
- **Auto-Merge Re-Evaluation Sweep (`auto-merge-sweep`):** Runs on `schedule`, `workflow_dispatch`, and `pull_request: closed` (when merged or carrying a `hot-surface:` label) against static `refs/heads/main`.
  - Closes obsolete non-draft bot PRs (`google-labs-stitch[bot]`, `github-actions[bot]`) that have 0 changed files against `main` (at least 5m old), conflict on regenerated sync artifacts (`THIRD_PARTY_LICENSES.md`, `.github/repo-state.json`, `CHANGELOG.md`), or fail required checks while superseded by a higher-numbered `CLEAN` PR on identical production files, respecting `do-not-close`/`keep-open` labels and never closing human PRs.
  - Directly squash-merges already-`CLEAN` PRs (or enables squash auto-merge on `BLOCKED`/`UNSTABLE`/`BEHIND`) once hot-surface slots clear, and posts rate-limited `@dependabot rebase` (1 per 6h per head SHA) on unblocked `DIRTY`/`BEHIND` `dependabot[bot]` PRs.
  - Reconciles open non-PR issues (without `keep-open`) by closing acknowledged `RUSTSEC-*` advisories listed in `.cargo/audit.toml` and issues carrying an already-merged `<!-- linked-pr-status -->` comment.
- **Cleanup Merged PR Branch (`cleanup-merged-branch`):** Runs on `closed` when `merged == true` for same-repo PRs (`timeout-minutes: 10`, `contents: write`, `pull-requests: read`, SHA-pinned `actions/github-script@v9`). Skips `main`, the base branch, protected branches, `release/*`, `gh-pages`, `stitch/pr-assets`, and branches referenced by open PRs. Deletes `heads/<branch>` idempotently (`404`/`422` missing-ref treated as success).

### 3. `pr-recovery.yml` — On-Demand PR Recovery
Triggered manually via **Actions -> PR Recovery -> Run workflow** (`workflow_dispatch`) with top-level `contents: read` and job-level `contents: write` + `pull-requests: write` scoped to `recover`.

| Input | Description |
| --- | --- |
| `pr_number` | Pull Request number to act upon (integer). |
| `action` | One of `reopen`, `update-branch`, `add-label`, or `enable-auto-merge` (passes `--delete-branch`). |
| `label` | Label name to apply when `action` is `add-label` (defaults to `auto-merge`). |

- **Canonical Label Preservation (`add-label`):** Checks case-insensitively whether the requested label already exists on the repository and applies existing labels directly with `gh pr edit` without modifying their metadata.
  - Only when a label is missing does the workflow check out the repository with `actions/checkout@v7`, read its canonical color and description from `.github/labels.yml`, and create it without `--force` (falling back to creating without `--force` if unlisted).

### 4. `docs.yml` — Docs CI & Rustdoc GitHub Pages Artifact
Triggers on `push` to `main`, `pull_request` targeting `main`, daily `schedule` (`47 3 * * *` UTC), `workflow_dispatch`, and `workflow_call` (with optional `ref` input).

- Verifies required root documentation, community health, compliance, ADR, and crate `README.md` files exist.
- Verifies all internal Markdown links (including `llms.txt` relative links) resolve cleanly inside the repository.
- Verifies `.gitignore` excludes `vendor_reference/` and runs `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-gate --require-git-history --max-commit-lag` (`15` on PRs, `3` on `main`) to validate required docs, ADR registration, issue templates, internal links/`#anchors`, docs sync, and `THIRD_PARTY_LICENSES.md` freshness.
- Builds workspace and `repo-tool` rustdoc with `RUSTDOCFLAGS="-D warnings"` (`--no-default-features`, `--all-features`, and default `cargo doc --workspace --no-deps`), then runs `build-docs-pages` to generate and validate the 9-crate `target/doc/index.html` landing page, `robots.txt`, `sitemap.xml`, and `social-preview.png` on all triggers.
- On `push`, `workflow_dispatch`, or `schedule` on `refs/heads/main`, uploads `target/doc` via `actions/upload-pages-artifact@v5` and runs the guarded `deploy-pages` job, which checks whether GitHub Pages is configured for GitHub Actions (`build_type == "workflow"`) before invoking `actions/deploy-pages@v5` so CI never fails while Pages is disabled.

### 5. `release.yml` — Tag-Triggered Cross-Platform Releases
Triggers on version tags matching `v*` (e.g., `v0.1.0`).

- Runs `cargo test --workspace` and builds both the production `browser-app` release binary (`DESKTOP_FEATURES="desktop-profiles,gui-wgpu,wasmi,persistence,desktop-keyring,media,vector-render,updater,adblock"`) and the `browser-app-ffi` static and dynamic C-ABI libraries across **6 desktop release targets** (plus dedicated `mobile-ffi-android`, `mobile-ffi-ios`, `android-apk`, and `*-preview-net` mobile jobs):

| Runner | Target Triple | Archive | Binary | FFI Libraries (`ffi/lib/`) |
| --- | --- | --- | --- | --- |
| `ubuntu-latest` | `x86_64-unknown-linux-gnu` | `.tar.gz` | `browser-app` | `libbrowser_app_ffi.a`, `libbrowser_app_ffi.so` |
| `ubuntu-24.04-arm` | `aarch64-unknown-linux-gnu` | `.tar.gz` | `browser-app` | `libbrowser_app_ffi.a`, `libbrowser_app_ffi.so` |
| `macos-latest` | `aarch64-apple-darwin` | `.tar.gz` | `browser-app` | `libbrowser_app_ffi.a`, `libbrowser_app_ffi.dylib` |
| `macos-latest` | `x86_64-apple-darwin` | `.tar.gz` | `browser-app` | `libbrowser_app_ffi.a`, `libbrowser_app_ffi.dylib` |
| `windows-latest` | `x86_64-pc-windows-msvc` | `.zip` | `browser-app.exe` | `browser_app_ffi.lib`, `browser_app_ffi.dll` |
| `windows-11-arm` | `aarch64-pc-windows-msvc` | `.zip` | `browser-app.exe` | `browser_app_ffi.lib`, `browser_app_ffi.dll` |

- Packages each platform archive with `browser-app`, `ffi/include/browser_app_ffi.h`, the target's static & dynamic `browser-app-ffi` libraries under `ffi/lib/`, `LICENSE`, `README.md`, `THIRD_PARTY_LICENSES.txt` (generated via `cargo-about` with `--features "$DESKTOP_FEATURES"`), and aggregated upstream dependency `NOTICE` notices.
- Generates and validates a per-target CycloneDX 1.5 JSON SBOM (`rust-browser-<tag>-<target>.cdx.json`) via `cargo-cyclonedx` with `--features "$DESKTOP_FEATURES"`, verifies expected feature-gated crates (`wgpu`, `wasmi`, `rustls`, `redb`, `keyring`, `symphonia`, `vello_cpu`, `ed25519-dalek`) are present, and runs native `--help` and `--dry-run` smoke checks.
- Generates and verifies `SHA256SUMS.txt` covering all 6 release archives and all 6 CycloneDX SBOM files, then publishes a GitHub Release with categorized release notes (`gh release create --generate-notes` configured by `.github/release.yml`).

### 6. `alignment-audit.yml` — Post-Merge Alignment Audit
Triggers on `push` to `main`, `pull_request` targeting `main`, manual `workflow_dispatch`, and `workflow_call` (with optional `ref` input). Uses `actions/checkout@v7` with `fetch-depth: 1` on `pull_request` and `fetch-depth: 0` on non-PR runs (Git SHA-256 compatible with full commit history) to catch manifest, ban-list, hot-surface, and documentation drift automatically:

- Runs `cargo test --manifest-path tools/repo-tool/Cargo.toml` and `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state --self-test` to verify the Pure-Rust audit tool's own ban-list, drift, and spec-scanning checks.
- On non-PR events (`github.event_name != 'pull_request'`), runs `audit-repo-state --require-git-history` to verify `repo-state.json` matches all 9 workspace crates, `deny.toml` enforces all required bans (including `wasmtime` and `wasmtime-wasi`), `README.md` / `AGENTS.md` match the live crate count, `io_cancel_lint` passes, and milestone commit lag stays within 3 commits.
- Verifies workflow hygiene across all `.github/workflows/*.yml` via `audit-workflows`, rejecting hardcoded `toolchain:` inputs, direct `dtolnay/rust-toolchain@*` / `@stable` tags (requiring `./.github/actions/setup-rust`), deprecated Node 20 action majors, and non-read-only top-level `permissions:` (requiring explicit read-only root `permissions:` such as `contents: read`, rejecting missing `permissions:`, `write-all`, or any top-level `: write` grant so write scopes stay job-local).
- Validates the hot-surface lease registry (`hot-surfaces.json`), `.github/labeler.yml` parity, and C-ABI symbol uniqueness via `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-hotsurface --check-labeler`.
- Enforces the `< 1,000` production lines per Rust module ratchet across `crates/*/src/` and `tools/*/src/` via `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-module-size`.
- Runs `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-sync` to verify internal workspace dependency tables, CLI flags, compliance docs, `PrivacyConfig` defaults, and `THIRD_PARTY_LICENSES.md` freshness.

### 7. `repo-metadata-sync.yml` — Automated Repository Metadata, Settings & Social Preview Sync
Triggers on `pull_request`/`push` to `main` for `.github/repo-metadata.json`, `.github/social-preview.{png,svg}`, or `.github/workflows/repo-metadata-sync.yml`, plus 6-hourly `schedule` (`41 */6 * * *` UTC), `workflow_dispatch` (optional `dry_run`, default `false`), and `workflow_call`. Uses SHA-pinned `actions/checkout@v7` (static `refs/heads/main` on `workflow_call`/`schedule`), Python 3 stdlib, and `gh` CLI:

- **`Validate Repo Metadata & Social Preview` (runs on PRs, `main`, `schedule`, `workflow_dispatch`, and `workflow_call` with read-only `contents: read`):**
  - Verifies `.github/repo-metadata.json` is valid JSON with an empty (to clear) or 50–160 character single-line About `description`, an optional valid `http(s)` `homepage` URL (empty string clears), 0–20 unique lowercase alphanumeric/hyphen `topics` (`[]` clears), and optional boolean repository settings (`has_issues`, `has_wiki`, `has_discussions`, `has_projects`, `has_pages`, `allow_squash_merge`, `allow_merge_commit`, `allow_rebase_merge`, `allow_auto_merge`, `delete_branch_on_merge`).
  - Verifies `.github/social-preview.svg` is valid XML declaring `1280x640` dimensions and `.github/social-preview.png` is a valid `1280x640` pixel PNG under 1 MB.
- **`Sync GitHub Repository Metadata` (runs on `push` to `main`, `schedule`, `workflow_dispatch`, and `workflow_call` after validation):**
  - **Homepage Reachability Guard:** Before sending `PATCH repos/$REPO`, probes any non-empty `homepage` URL with Python 3 stdlib (`HEAD`, falling back to `GET` on `405`/`501`, following redirects with a 10s timeout). Includes `homepage` in the PATCH payload only on HTTP `2xx`; otherwise omits `homepage`, emits a `::warning::`, and still syncs `description`, `topics`, and repository settings.
  - **Idempotent Live Sync:** Diffs live repository metadata and settings against `.github/repo-metadata.json`, skips write API calls when already in sync, and applies only drifted fields via `gh api` (`PATCH repos/$REPO` and `PUT repos/$REPO/topics`) using the optional `REPO_ADMIN_TOKEN` secret (`has_pages` is reported read-only in the drift table).
  - **Dry-Run & Missing-Token Drift Summary:** When `REPO_ADMIN_TOKEN` is unset or `dry_run` is `true`, reads live repository state via `GITHUB_TOKEN`, emits a `::warning::` (or `::notice::` on dry-run), writes a live-vs-manifest drift table, copy-pasteable `gh api` fallback commands, and remaining one-time owner UI steps to `$GITHUB_STEP_SUMMARY`, and exits `0` so `main` and forks stay non-blocking.

### 8. `prerelease-windows-android.yml` — Manifest-Driven Windows & Android Prereleases
Triggers on `push` to `main` and `pull_request` targeting `main` when `.github/prerelease-manifest.json`, `.github/workflows/prerelease-windows-android.yml`, or `.github/actions/{smoke-test-desktop,generate-compliance-bundle,prerelease-cleanup-renumber}/**` changes.
Also triggers on a staggered 30-minute `schedule` (`23,53 * * * *` UTC), manual `workflow_dispatch` (`publish_windows`/`publish_android` overrides), and guarded `workflow_run` (`completed` `push` or `schedule` runs of `"CI"` on `main` with `conclusion == 'success'` and same-repo `head_repository`) so `GITHUB_TOKEN` auto-merges of `.github/prerelease-manifest.json` publish automatically without manual dispatch.
All `pull_request` runs are **validation-only** (`publish_windows` and `publish_android` are forced to `false`); builds and idempotent publishing run only when an enabled release tag is missing on GitHub Releases.

- **`validate-manifest` (`contents: read`, runs first):** Validates `.github/prerelease-manifest.json` (version, distinct `v*` tags, single-line titles, boolean `enabled` flags, and positive integer `android.version_code`), resolves `target_sha` (`git rev-parse HEAD` on `workflow_run`/`schedule`, `github.sha` otherwise), skips platforms whose release tag already exists, and short-circuits all downstream jobs cleanly when both tags are already published.
- **`ensure-prerelease-cleanup` (`contents: write`, gated on missing publish targets):** Runs `./.github/actions/prerelease-cleanup-renumber` under `prerelease-lifecycle-main` concurrency only when `publish_windows` or `publish_android` is `true`.
- **Windows x86_64 pipeline (`build-windows` -> `publish-windows`):** Builds the full-feature `browser-app.exe` (`DESKTOP_FEATURES`), runs `./.github/actions/smoke-test-desktop`, generates compliance notices and CycloneDX SBOM via `./.github/actions/generate-compliance-bundle`, and packages `rust-browser-<version>-windows-x86_64.zip` plus standalone `.bin.gz`.
  - Generates and verifies inner and outer `SHA256SUMS.txt` and idempotently publishes the versioned prerelease via `gh release create --prerelease`.
- **Android ARM64 pipeline (`build-android-ffi` -> `build-android-apk` -> `publish-android`):** Cross-compiles `libbrowser_app_ffi.so` for `aarch64-linux-android` (`--no-default-features --features "$MOBILE_FFI_FEATURES"`) with C99 header validation, runs `./.github/actions/generate-compliance-bundle`, and passes `-PrustBrowserVersionCode` / `-PrustBrowserVersionName` to Gradle.
  - Optionally signs `app-release.apk` with v2/v3 signatures when `ANDROID_KEYSTORE_*` secrets are configured (falling back to unsigned release + debug APK when absent), verifies `unzip -l`, `aapt2 dump badging`, and `apksigner verify --print-certs` (when signed), then idempotently publishes the Android prerelease with `SHA256SUMS.txt`.
- **Rolling Update Manifest (`publish-prerelease-manifest`):** Checks whether both `UPDATE_SIGNING_KEY_HEX` and `UPDATE_SIGNING_KEY_ID` are provisioned; when either secret is unset, emits a `::warning::` and `$GITHUB_STEP_SUMMARY` note and exits `0` (keeping the workflow green without affecting versioned prereleases), while automatically signing and publishing the floating `prerelease` `update-manifest.json` + `.sig` as soon as both secrets are configured.

### 9. `codeql.yml` — CodeQL Advanced Setup (Static Security Analysis)
Triggers on `push` to `main`, `pull_request` targeting `main`, daily `schedule` (`30 4 * * *` UTC), guarded `workflow_run` (`completed` `push` and `schedule` runs of `"CI"` on `main` with `conclusion == 'success'` and same-repo `head_repository`), and `workflow_dispatch`. Uses top-level `contents: read`, PR `concurrency` (`cancel-in-progress` on `pull_request`), `timeout-minutes: 30`, and job-level `contents: read`, `actions: read`, and `security-events: write`.

- **CodeQL v4 Matrix & Build Modes:** Runs `actions/checkout@v7` and Node 24 `github/codeql-action/{init,analyze}@v4` with `config-file: ./.github/codeql/codeql-config.yml` across 4 languages:
  - `rust` and `actions` (`build-mode: none`).
  - `java-kotlin` (`build-mode: manual`): sets up JDK 17 (`actions/setup-java@v6`), SHA-pinned `gradle/actions/setup-gradle`, and Android SDK 36, then runs `./gradlew --no-daemon --max-workers=2 :app:compileDebugKotlin` in `android/` without installing NDK or cross-compiling Rust.
  - `c-cpp` (`build-mode: manual`): compiles `android/app/src/main/cpp/browser_jni.c` with the runner Android NDK `aarch64-linux-android*-clang` (`-c -std=c99 -Wall -Wextra -Werror -I crates/browser-app-ffi/include`).
- **Production vs. Test Separation (`.github/codeql/codeql-config.yml`):** Scans 100% of production Rust (`crates/**/*.rs`, `tools/**/*.rs`), GitHub Actions (`.github/workflows/**`), Android Kotlin (`android/app/src/main/java/dev/rustbrowser/**`), and C/C++ (`android/app/src/main/cpp/**`, `crates/browser-app-ffi/include/**`) while excluding test fixtures and benchmarks (`**/tests/**`, `**/src/tests.rs`, `**/src/**/tests.rs`, `**/src/*_tests.rs`, `**/src/**/*_tests.rs`, `**/benches/**`).

### 10. `labels-and-milestones.yml` — Labels and Milestones Sync
Triggers on `pull_request` and `push` to `main` for `.github/labels.yml`, `.github/milestones.yml`, `.github/prerelease-manifest.json`, `.github/labeler.yml`, `.github/release.yml`, `.github/dependabot.yml`, `.github/ISSUE_TEMPLATE/*.yml`, and triage/PR/security/label-sync workflows (`issue-triage.yml`, `pr-automation.yml`, `pr-recovery.yml`, `security-watch.yml`, `labels-and-milestones.yml`).
Also triggers on a staggered 2-hourly `schedule` (`29 */2 * * *` UTC), manual `workflow_dispatch`, `workflow_call` (with optional `ref` input), and guarded `workflow_run` (`completed` `push` and `schedule` runs of `"CI"` on `main` only; `"PR Automation"` is excluded to prevent PR lifecycle fan-out).

- **Auto-Merge Handling (`schedule` Sweep + `workflow_run` Parity + `preflight` Gate):** Because `pr-automation.yml` merges PRs using `GITHUB_TOKEN`, GitHub Actions suppresses downstream `push` and `pull_request: [closed]` events on `main`. The 2-hourly `schedule` sweep (`29 */2 * * *` UTC) and `workflow_run` parity for `push` or `schedule` runs of `"CI"` on `main` (matching `codeql.yml`) keep labels and milestones synced with zero extra secrets.
- **`preflight` (`timeout-minutes: 5`, `contents: read`, `actions: read`):** Passes `should_run=true` immediately on `pull_request`, `push`, and `workflow_dispatch`.
  - On `schedule`, `workflow_call`, and guarded same-repo `workflow_run` (`push`/`schedule`, `conclusion == 'success'`), checks out static `refs/heads/main` and resolves `lastSyncedSha` from prior successful `main` runs (`push`, `workflow_dispatch`, `schedule`, or `workflow_run`) so unchanged commits exit with `should_run=false`. Downstream `validate` and `sync` likewise check out static `refs/heads/main`.
- **`validate` (`contents: read`):** Runs when `needs.preflight.outputs.should_run == 'true'` and verifies `.github/labels.yml` (unique names, 6-char hex colors, <=100-char descriptions) and `.github/milestones.yml` (`open`/`closed` states, non-empty descriptions, optional `due_on`, and prerelease parity):
  - **Cross-file label validation:** Case-insensitively checks every label referenced by `.github/labeler.yml`, `.github/release.yml`, `.github/dependabot.yml`, `.github/ISSUE_TEMPLATE/*.yml`, `issue-triage.yml`, `pr-automation.yml` (including `const *_LABEL` strings and `PROTECTED_PR_LABELS` / `KEEP_OPEN_ISSUE_LABELS` sets), `pr-recovery.yml`, and `security-watch.yml` (failing if any label is missing or if extraction yields zero labels for a monitored workflow).
  - **Prerelease milestone parity:** Reads `version` from `.github/prerelease-manifest.json` and requires `.github/milestones.yml` to declare an `open` milestone titled `v<version>` while every other prerelease milestone matching `v*-pre.*` is explicitly `closed`.
  - **Optional `due_on` field:** Each milestone entry may omit `due_on`, set `due_on: null`, or provide a quoted ISO 8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`, validated as a real calendar date/time).
- **`sync` (`contents: read`, `issues: write`):** Runs when `needs.preflight.outputs.should_run == 'true'` on `push` to `main`, `schedule`, `workflow_dispatch`, `workflow_call`, or guarded same-repo `workflow_run` (`push` or `schedule` runs of `"CI"` on `main`) using only `GITHUB_TOKEN` (with `cancel-in-progress: false` on `refs/heads/main`).
  - Compares desired manifests against live GitHub labels and milestones (`title`, `state`, `description`, and `due_on`), sends `due_on: null` when clearing a removed due date, and performs zero write API calls when GitHub state already matches `main`.
- **`backfill-merged-prs` (`workflow_dispatch` with `backfill_merged_prs: true`, default `false`):** Optional on-demand job (`timeout-minutes: 10`, `contents: read`, `issues: write`, `pull-requests: write`) running after `sync` against static `refs/heads/main`.
  - Resolves the active open `v<version>` milestone from `.github/prerelease-manifest.json` and `.github/milestones.yml`, and idempotently assigns it to recent merged pull requests targeting `main` whose `milestone` is `null` (leaving existing milestones, unmerged closed PRs, and issues untouched).

### 11. `wiki-sync.yml` — Automated GitHub Wiki Sync
Triggers on `pull_request` and `push` to `main` when `docs/**`, `crates/*/README.md`, `android/README.md`, root documentation files (`README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `PRIVACY.md`, `ACCESSIBILITY.md`, `SUPPORT.md`), [`.github/wiki-manifest.json`](../.github/wiki-manifest.json), `.github/workflows/wiki-sync.yml`, `.github/actions/stage-wiki/**`, or `tools/repo-tool/**` changes.
Also triggers on a staggered 2-hourly `schedule` (`19 */2 * * *` UTC), manual `workflow_dispatch`, `workflow_call` (with optional `ref` input), and guarded `workflow_run` (`completed` `push` and `schedule` runs of `"CI"` on `main` only; `"PR Automation"` is excluded to prevent PR lifecycle fan-out).

- **Auto-Merge Handling (`schedule` Sweep + `workflow_run` Parity + `preflight` Gate):** Because `GITHUB_TOKEN` auto-merges suppress downstream `push` and `pull_request: [closed]` events on `main`, the 2-hourly `schedule` sweep (`19 */2 * * *` UTC) and `workflow_run` parity for `push` or `schedule` runs of `"CI"` on `main` ensure Wiki updates publish automatically with zero extra secrets.
- **`preflight` (`timeout-minutes: 5`, `contents: read`, `actions: read`, zero Rust compilation):** Passes `should_run=true` immediately on `pull_request`, `push`, and `workflow_dispatch`.
  - On `schedule`, `workflow_call`, and guarded same-repo `workflow_run` (`push`/`schedule`, `conclusion == 'success'`), checks out static `refs/heads/main` and resolves `lastSyncedSha` from prior successful `main` runs (`push`, `workflow_dispatch`, `schedule`, or `workflow_run`) so unchanged commits skip `validate` and `sync` without installing Rust. Downstream `validate` also checks out static `refs/heads/main`.
- **Declarative Manifest & Pure-Rust Staging (`.github/wiki-manifest.json` + `repo-tool stage-wiki`):** `.github/wiki-manifest.json` is the single source of truth for all 14 core pages (including `android/README.md` as `Android-Shell`), extra top-level `docs/*.md` guides, ADRs in `docs/adr/*.md` (excluding `template.md`, mapped to `ADR-*`), all 9 crate guides in `crates/*/README.md` (`Crate-*`), and grouped `_Sidebar.md` sections.
  - Running `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- stage-wiki` validates every mapped file, rejects slug collisions, rewrites relative Markdown links outside code blocks/spans (preserving `#fragment` anchors for Wiki slugs and rewriting non-Wiki paths to `https://github.com/<owner>/<repo>/blob/main/<path>`), generates `_Sidebar.md`, and fails on unrewritten relative links.
- **`validate` (`contents: read`):** Runs when `needs.preflight.outputs.should_run == 'true'`, invokes `./.github/actions/stage-wiki` with `stage-dir: ${{ runner.temp }}/wiki-stage`, and uploads the staged directory via `actions/upload-artifact@v7` (eliminating duplicate staging logic).
- **`sync` (`contents: write`):** Runs when `needs.preflight.outputs.should_run == 'true'` on `push` to `main`, `schedule`, `workflow_dispatch`, `workflow_call`, or guarded same-repo `workflow_run` (`push` or `schedule` runs of `"CI"` on `main`) using only `GITHUB_TOKEN` (`cancel-in-progress: false` on `refs/heads/main`).
  - Downloads the staged artifact via `actions/download-artifact@v8`, clones `${GITHUB_REPOSITORY}.wiki.git` (exiting cleanly with a `::notice::` if Wikis are uninitialized), prunes tracked orphaned `.md` pages absent from the artifact without touching `.git/` or non-Markdown assets, copies staged pages, stages with `git add -A`, and skips commit/push when `git status --porcelain` is empty.

### 12. `issue-triage.yml` — Automated Issue Triage, Labeling & Duplicate Hints
Triggers on `issues` (`opened`, `edited`, `reopened`) with per-issue concurrency, `timeout-minutes: 10`, and least-privilege permissions (`contents: read` at workflow level; `issues: write` scoped to the `triage` job).

- **Triage & Priority Guard:** On `opened` and `reopened` issues, applies `needs-triage` unless a priority (`priority:critical`, `priority:high`, `priority:medium`, `priority:low`), active-triage (`in-progress`, `needs-info`), or terminal (`duplicate`, `invalid`, `wontfix`) label is already assigned.
- **Structured Issue Form Parsing:** Parses `### <Heading>` form sections (ignoring fenced code blocks and `_No response_` placeholders) from the four templates in `.github/ISSUE_TEMPLATE/` to idempotently apply crate (`browser-core`..`browser-app-ffi`, `ci`, `docs`, `mobile`), platform (`platform:windows`, `platform:android`, `platform:macos`, `platform:linux`, `platform:ios`), and category (`bug`, `enhancement`, `compatibility`, `regression`, `security`) labels.
- **Title-Only Fallback & Manifest Parity:** When no recognized Issue Form headings are present, applies a bounded title-only fallback (also covering `accessibility`, `docs`, `ci`, and `RUSTSEC-*` advisory labels) while ignoring raw `issue.body` text to avoid false positives from logs. Every literal label referenced in `issue-triage.yml` is cross-checked against `.github/labels.yml` by `labels-and-milestones.yml`.
- **Duplicate-Similarity Hints (`opened` only):** Uses Node 24 `actions/github-script@v9` to sanitize `issue.title` (stripping template prefixes, punctuation, and stop words), queries `github.rest.search.issuesAndPullRequests` scoped to `repo:<owner>/<repo> is:issue`, excludes the current issue, and posts one idempotent `<!-- duplicate-similarity-hint -->` comment listing up to 3 candidates.
  - Rate-limit or query errors (`403`/`422`/`429`) log `core.warning` without failing the triage job.

### 13. `cancel-closed-pr-runs.yml` — Automatic Closed-PR Run Cancellation
Triggers on `pull_request` (`closed`) with top-level `contents: read`, job-level `actions: write` scoped to `cancel-runs`, and `timeout-minutes: 10`. Uses `actions/github-script@v9` to cancel any still-queued, waiting, or in-progress PR workflow runs for the closed or merged PR's number, head SHA, or same-repo non-`main` branch so superseded runs never starve the runner pool.

### 14. `post-merge-orchestrator.yml` — Zero-Secret Post-Merge Orchestrator
Triggers on `pull_request` (`closed`) targeting `main` when `merged == true` and `merged_by.login == 'github-actions[bot]'`. When invoked for eligible merges, `detect-changes` inspects the merged PR's files and calls reusable `workflow_call` targets against `merge_commit_sha`:

- Always runs `alignment-audit.yml`, `docs.yml`, and `ci.yml` against `merge_commit_sha`.
- Conditionally invokes `repo-metadata-sync.yml`, `devcontainer-ci.yml`, `wiki-sync.yml`, and `labels-and-milestones.yml` only when their watched paths changed on the merged PR.
- **`GITHUB_TOKEN` Event Suppression Note:** GitHub Actions suppresses downstream `pull_request: [closed]` and `push` events for merges performed with `GITHUB_TOKEN` (including `pr-automation.yml` auto-merges), so `post-merge-orchestrator.yml` does not fire on `GITHUB_TOKEN` merges. Staggered `schedule` sweeps and `workflow_run` (`push || schedule` runs of `"CI"` on `main`) in `wiki-sync.yml` and `labels-and-milestones.yml` provide guaranteed zero-secret post-merge sync coverage.

### 15. `branch-cleanup.yml` — Automated Stale Merged Branch Sweeper
Triggers on a daily `schedule` (`17 4 * * *`) and manual `workflow_dispatch` with top-level `contents: read`, job-level `contents: write` + `pull-requests: read`, `concurrency` (`cancel-in-progress: false`), `timeout-minutes: 15`, and SHA-pinned `actions/checkout@v7` + `actions/github-script@v9` (using only `GITHUB_TOKEN`).

| Input (`workflow_dispatch`) | Type | Default | Description |
| --- | --- | --- | --- |
| `dry_run` | `boolean` | `true` | Preview verified merged stale branches in `$GITHUB_STEP_SUMMARY` without deleting them. Scheduled runs execute with `dry_run=false`. |
| `min_age_hours` | `number` | `24` | Minimum hours since a branch's tip commit before it becomes eligible for deletion. |

- **Strict Safety Rules:** Never deletes `main`, Git tags (`refs/tags/*`), protected branches, `release/*`, `gh-pages`, `stitch/pr-assets`, or any branch referenced as head or base by an open PR. Never deletes by commit subject match alone.
- **Verification & Reporting:** Deletes a non-main same-repo branch only when a closed merged PR matches both its name and tip SHA, or `git merge-base --is-ancestor` confirms strict ancestry in `origin/main`. Writes a Markdown summary of scanned, deleted/eligible, and skipped branches (with reasons) to `$GITHUB_STEP_SUMMARY`.

### 16. `build-artifacts.yml` — On-Demand Multi-Platform Executable, Mobile FFI & Android APK Artifacts
Triggers via manual `workflow_dispatch` (configurable `profile`: `release`/`debug` and `include_gui_wgpu` boolean) and on `pull_request` to `main` when `.github/workflows/build-artifacts.yml`, `.github/actions/smoke-test-desktop/**`, or `.github/actions/generate-compliance-bundle/**` changes. Uses top-level `contents: read` and PR `concurrency`.

- **`desktop-artifacts`:** Builds `browser-app` on `windows-latest`, `ubuntu-latest`, and `macos-latest`, runs desktop smoke tests (`./.github/actions/smoke-test-desktop`), attaches compliance/SBOM bundles (`./.github/actions/generate-compliance-bundle`), and uploads archives without creating a GitHub Release.
- **`mobile-ffi-android`, `mobile-ffi-ios`, `mobile-ffi-bundle`, & `android-apk`:** Cross-compiles `browser-app-ffi` for Android and iOS targets, bundles C99 headers + libraries, and builds/uploads the installable `arm64-v8a` Android `.apk` artifact.

### 17. `devcontainer-ci.yml` — Pure-Rust DevContainer Validation & CLI Smoke Tests
Triggers on `pull_request` and `push` to `main` for `.devcontainer/**`, `rust-toolchain.toml`, `deny.toml`, `tools/repo-tool/**`, or `.github/workflows/devcontainer-ci.yml`, plus `workflow_dispatch` and `workflow_call` (with optional `ref`). Uses top-level `contents: read` and PR `concurrency`.

- **`validate-devcontainer`:** Verifies `.devcontainer/devcontainer.json` is valid strict JSON, matches the pinned toolchain channel in `rust-toolchain.toml`, and references zero banned C/C++ `-sys` apt packages (`libssl-dev`, `libsqlite3-dev`, `libfontconfig-dev`, `libtesseract-dev`).
- **`smoke-test-devcontainer`:** Exercises the Pure-Rust DevContainer CLI smoke checks (`browser-app` and `repo-tool`) to keep GitHub Codespaces reproducible.

### 18. `prerelease-cleanup-renumber.yml` — Idempotent Prerelease Cleanup & Renumbering
Triggers on `push` to `main` when `.github/prerelease-manifest.json`, `.github/workflows/prerelease-cleanup-renumber.yml`, or `.github/actions/prerelease-cleanup-renumber/**` changes, plus manual `workflow_dispatch` (with optional `dry_run` boolean).

- **`cleanup-and-renumber` (`contents: write`, `timeout-minutes: 20`):** Invokes the pure-bash composite action `./.github/actions/prerelease-cleanup-renumber` under `prerelease-lifecycle-main` concurrency (`cancel-in-progress: false`) to idempotently clean up superseded prereleases and handle tag renumbering.

### 19. `security-watch.yml` — Daily Scheduled RustSec & Cargo-Deny Watch
Triggers on a daily `schedule` (`0 6 * * *` UTC) and manual `workflow_dispatch` with top-level `contents: read` and non-cancelling concurrency (`cancel-in-progress: false`).

- **`cargo-deny` (`timeout-minutes: 15`):** Runs `cargo deny check advisories licenses bans sources` via `taiki-e/install-action@cargo-deny` to catch newly published advisories even when commits pause.
- **`cargo-audit` (`contents: read`, `issues: write`, `timeout-minutes: 15`):** Runs `rustsec/audit-check@v2` and automatically labels open `RUSTSEC-YYYY-NNNN` advisory issues with `security` and `needs-triage` (unless already triaged).

### 20. `pr-check-control.yml` — Authorized PR Check Control
Provides end-to-end operator and Stitch automation control over Pull Request checks and workflow runs with top-level `contents: read`, job-level `contents: read` + `actions: write` + `checks: write` + `statuses: write` + `pull-requests: write`, `timeout-minutes: 10`, per-PR serialized `concurrency` (`cancel-in-progress: false`), zero `actions/checkout` steps (never checks out fork PR code), and SHA-pinned Node 24 `actions/github-script@v9`.

- **Triggers:**
  - **Manual (`workflow_dispatch`):** Run via **Actions -> PR Check Control -> Run workflow** with inputs `pr_number`, `action`, `target_type`, `target_name`, `conclusion`, `target_id`, `reason`, `dry_run`, and `post_pr_comment`.
  - **Programmatic (`repository_dispatch`):** Trigger with `event_type: "pr-check-control"` and matching fields in `client_payload` for Stitch or authorized API automation.
  - **PR Slash Command (`issue_comment` `created`):** Guarded to PR comments starting with `/pr-check <action> [target=<name>] [type=<type>] [conclusion=<conclusion>] [id=<numeric_id>] [dry-run=<true|false>] [comment=<true|false>] [reason=<text>]`, parsed strictly in JavaScript with zero shell interpolation.
- **Strict Actor Authorization:** Before performing any mutation, verifies live collaborator permissions via `repos.getCollaboratorPermissionLevel` and requires `admin`, `maintain`, or `write` access (explicitly allowing trusted automation bots `google-labs-stitch[bot]` and `github-actions[bot]` only on authenticated `workflow_dispatch` / `repository_dispatch` events). Fork contributors and read-only actors are rejected fail-closed.
- **Supported Actions:**

| Action | Default Target | Behavior & GitHub API Semantics |
| --- | --- | --- |
| `unblock` | `CI Required Gate` (`check-run`) | Posts an authorized passing (`success`) check run and/or commit status override on the PR head SHA. |
| `reevaluate-gate` | `CI Required Gate` (`check-run`) | Inspects all latest blocking upstream check runs on the PR head SHA (excluding non-blocking macOS/iOS advisory checks) and posts `success` if all are `success`/`skipped`/`neutral`, or `failure` with a breakdown table otherwise. |
| `rerun-failed` | `*` (`workflow-run`) | Reruns failed jobs (`reRunWorkflowFailedJobs`) on matching failed/cancelled completed workflow runs for the PR head SHA (or a specific `target_id`). |
| `rerun-all` | `*` (`workflow-run`) | Reruns full matching completed workflow runs (`reRunWorkflow`) for the PR head SHA (latest run per workflow unless `target_id` is set). |
| `block` | `CI Required Gate` (`check-run`) | Posts a blocking/failing check run (`failure` / `action_required` / `cancelled`) and/or commit status on the PR head SHA (or cancels active runs when `target_type=workflow-run`). |
| `cancel` | `*` (`workflow-run`) | Cancels active (`queued`, `waiting`, `in_progress`, `requested`, `pending`) workflow runs linked to the PR. |
| `delete` | `*` (`workflow-run`) | Deletes matching completed workflow runs via `deleteWorkflowRun` (`target_name=stale` deletes only superseded runs while keeping the newest per workflow; active runs must be cancelled first). When `target_type` is `check-run`/`commit-status`/`both`, transparently applies `dismiss` semantics since GitHub REST API does not support deleting check runs or commit statuses. |
| `dismiss` | `CI Required Gate` (`check-run`) | Posts a superseding `neutral`/`skipped` check run and/or cleared commit status (`success` state, matching GitHub Commit Status API constraints) with full operator audit metadata. |
| `modify` | `CI Required Gate` (`check-run`) | Updates an existing check run in-place via `checks.update` (falling back to a superseding `checks.create` when owned by another GitHub App or workflow run) and/or updates a commit status. |

- **Audit Trail:** Every run writes a structured Markdown table of planned (`dry_run: true`) or executed mutations to `$GITHUB_STEP_SUMMARY` and optionally posts the audit summary on the PR when `post_pr_comment` is `true` (default on `/pr-check` comments).

---

## `tools/repo-tool` Governance CLI Reference

All repository governance, license-notice, hot-surface, compliance-bundle, and Wiki staging checks are implemented in the standalone `std`-only Pure-Rust CLI at [`tools/repo-tool/`](../tools/repo-tool/README.md) (`cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- <subcommand>`):

| Subcommand | What It Verifies or Generates | Workflows / Composite Actions |
| --- | --- | --- |
| `audit-repo-state` | Validates `repo-state.json`, `deny.toml` bans, crate counts, milestone freshness, spec scans, and built-in `io_cancel_lint` (`ErrorKind::Interrupted` guard). | `ci.yml`, `alignment-audit.yml`, `devcontainer-ci.yml` |
| `audit-workflows` | Enforces `.github/workflows/*.yml` hygiene (`setup-rust`, SHA-pinned third-party actions, Node 24 majors, read-only top-level `permissions:`). | `ci.yml`, `alignment-audit.yml` |
| `build-docs-pages` | Generates and validates SEO rustdoc GitHub Pages artifacts (`index.html`, `robots.txt`, `sitemap.xml`, `social-preview.png`) in `target/doc`. | `docs.yml` |
| `check-docs-gate` | Runs the unified Docs CI gate: required docs, ADR registration, issue templates, internal links/`#anchors`, and `check-docs-sync`. | `docs.yml` |
| `check-docs-sync` | Checks `README.md` crate tables, CLI flags, compliance docs, `PrivacyConfig` defaults, line length (`<= 500` chars), and `PR #NNN` citation caps. | `ci.yml`, `alignment-audit.yml`, `docs.yml` (via `check-docs-gate`) |
| `check-hotsurface` | Validates `hot-surfaces.json`, `.github/labeler.yml` parity (`--check-labeler`), lease conflicts, and C-ABI symbol uniqueness in `browser_app_ffi.h`. | `alignment-audit.yml` |
| `check-module-size` | Enforces `< 1,000` production lines per Rust module across `crates/*/src/` and `tools/*/src/` (watchlist at `950..=999` lines). | `ci.yml`, `alignment-audit.yml` |
| `generate-compliance-bundle` | Coordinates `cargo-about`, `cargo-cyclonedx`, and `cargo metadata` to emit `THIRD_PARTY_LICENSES.txt`, `NOTICE`, and CycloneDX 1.5 SBOMs. | `.github/actions/generate-compliance-bundle` (`release.yml`, `prerelease-windows-android.yml`, `build-artifacts.yml`) |
| `generate-licenses` | Regenerates or verifies (`--check`) `THIRD_PARTY_LICENSES.md` from `Cargo.lock` and `deny.toml`. | `ci.yml`, `docs.yml` (via `check-docs-gate`) |
| `stage-wiki` | Stages and validates GitHub Wiki pages and `_Sidebar.md` from `.github/wiki-manifest.json`, rewriting relative Markdown links. | `.github/actions/stage-wiki` (`wiki-sync.yml`) |

See [`tools/repo-tool/README.md`](../tools/repo-tool/README.md) for full flag descriptions, defaults, and exit codes.

---

## Repository Hygiene & Community Health Files

- **`.github/dependabot.yml`** — Weekly dependency update PRs (Mondays at 09:00 UTC) for `cargo` and `github-actions`, labeled with `dependencies` and `auto-merge`.
- **`.github/labeler.yml`** — Path-to-label rules consumed by `actions/labeler@v7` across all 9 workspace crates plus `ci`, `docs`, `dependencies`, `codespaces`, `android`, `mobile`, `ffi`, `chore`, `security`, `privacy`, `accessibility`, and `architecture`.
- **`.github/labels.yml`** & **`.github/milestones.yml`** — Versioned label and release milestone manifests (including optional `due_on` UTC timestamps and active `v<version>` prerelease parity against `.github/prerelease-manifest.json`) validated and idempotently synced by `labels-and-milestones.yml`.
- **`.github/wiki-manifest.json`** — Declarative Wiki manifest driving `repo-tool stage-wiki` and `wiki-sync.yml` (core docs, ADRs, crate READMEs, slug rules, and `_Sidebar.md` sections).
- **`.github/release.yml`** — Categorized release-note configuration for `gh release create --generate-notes` aligned with `.github/labeler.yml` labels.
- **`.github/PULL_REQUEST_TEMPLATE.md`** — PR template with a visible `Closes #` prompt and checklist covering issue linkage, 100% Pure Rust compliance, `deny.toml`, cross-device `--no-default-features` checks, and tests.
- **`.github/ISSUE_TEMPLATE/config.yml`**, **`bug_report.yml`**, **`feature_request.yml`**, **`platform_compatibility.yml`**, & **`security_or_compat_regression.yml`** — Four structured GitHub Issue Forms scoped to the 9-crate workspace (with `security_or_compat_regression.yml` restricted to non-embargoed reports), plus `config.yml` disabling blank issues and routing reporters to GitHub Private Vulnerability Reporting (`SECURITY.md`), GitHub Discussions, and `SUPPORT.md`.
- **`.github/CODEOWNERS`** — Routes review ownership to `@Gui100000`.
- **`.github/repo-metadata.json`** — Versioned single source of truth for the GitHub About description, homepage URL, and curated topics synced by `repo-metadata-sync.yml` (verified by `docs.yml` required-files checks).
- **`.github/prerelease-manifest.json`** — Versioned manifest driving `prerelease-windows-android.yml` with the target prerelease `version`, per-platform `enabled` flags, `v*` release tags, and release titles for Windows x86_64 and Android ARM64 prereleases; also cross-checked by `labels-and-milestones.yml` so `.github/milestones.yml` keeps `v<version>` open and closes superseded `v*-pre.*` milestones.
- **`.github/social-preview.svg`** & **`.github/social-preview.png`** — MIT-licensed editable vector source and rendered `1280x640` (<1 MB) OpenGraph social preview image for GitHub link cards (verified by `docs.yml` and `repo-metadata-sync.yml`).
- **Root community & discoverability files:** [`CODE_OF_CONDUCT.md`](../CODE_OF_CONDUCT.md) (Contributor Covenant v2.1), [`SUPPORT.md`](../SUPPORT.md), [`CHANGELOG.md`](../CHANGELOG.md), and [`llms.txt`](../llms.txt) (llmstxt.org index).

---

## One-Time GitHub Repository Settings

To unlock full PR automation, auto-merge, and rustdoc publishing, the repository owner (`@Gui100000`) should enable these settings once in the GitHub UI:

1. **Enable Auto-Merge & Native Head Branch Deletion (Defense-in-Depth):**
   - Navigate to **Settings -> General -> Pull Requests**
   - Check **Allow auto-merge** and **Automatically delete head branches** (recommended as defense-in-depth alongside `pr-automation.yml` `--delete-branch` / `cleanup-merged-branch` and `branch-cleanup.yml`; all three layers are idempotent).
2. **Grant GitHub Actions Workflow Permissions:**
   - Navigate to **Settings -> Actions -> General -> Workflow permissions**
   - Select **Read and write permissions**
   - Check **Allow GitHub Actions to create and approve pull requests**
   - Click **Save**.
3. **Enable GitHub Pages for Rustdoc Publishing:**
   - Navigate to **Settings -> Pages -> Build and deployment**
   - Set **Source** to **GitHub Actions**
   - Once enabled, pushes to `main` publish the workspace rustdoc site generated by `docs.yml` to `https://gui100000.github.io/Rust-browser/`.
   - After `https://gui100000.github.io/Rust-browser/` returns HTTP `200`, restore `"homepage": "https://gui100000.github.io/Rust-browser/"` in [`.github/repo-metadata.json`](../.github/repo-metadata.json) so `repo-metadata-sync.yml` passes the HTTP reachability guard and publishes the homepage URL.
4. **Configure `REPO_ADMIN_TOKEN` Secret for Automated Metadata Sync (Optional):**
   - Because GitHub's default `GITHUB_TOKEN` cannot modify repository settings (About description, homepage, or topics), create a fine-grained Personal Access Token scoped **only** to `Gui100000/Rust-browser` with **Repository permissions -> Administration: Read and write**.
   - Navigate to **Settings -> Secrets and variables -> Actions -> New repository secret**, name it `REPO_ADMIN_TOKEN`, and save the token value.
   - Once configured, merges to `main` (or manual runs of **Actions -> Repo Metadata Sync -> Run workflow**, optionally with `dry_run: true`) automatically sync [`.github/repo-metadata.json`](../.github/repo-metadata.json) to GitHub. When absent, the workflow emits a `::warning::`, writes a live-vs-manifest drift table and manual `gh api` commands to `$GITHUB_STEP_SUMMARY`, and exits `0`.
5. **Upload the Social Preview Image (One-Time GitHub UI Step):**
   - GitHub does not expose a public REST or GraphQL API to upload repository social preview images, so upload [`.github/social-preview.png`](../.github/social-preview.png) once in the web UI:
   - Navigate to **Settings -> General -> Social preview -> Edit -> Upload an image...**
   - Select `.github/social-preview.png` (`1280x640` px, <1 MB, MIT-licensed; editable source at [`.github/social-preview.svg`](../.github/social-preview.svg)).
6. **Switch CodeQL from Default Setup to Advanced Setup (One-Time GitHub UI Step):**
   - Navigate to **Settings -> Code security -> Code scanning -> CodeQL analysis**.
   - Disable **Default setup** (or switch to **Advanced setup**) so `.github/workflows/codeql.yml` uploads SARIF results cleanly with `.github/codeql/codeql-config.yml` without conflicting with GitHub's Default Setup.

---

## Repository Discovery Metadata (`.github/repo-metadata.json`)

Repository discovery metadata is version-controlled in [`.github/repo-metadata.json`](../.github/repo-metadata.json) and synced automatically on `main` when `REPO_ADMIN_TOKEN` is configured (or can be applied manually via the repository **About** sidebar gear icon):

- **Description:** `100% Pure-Rust AI-native hybrid browser for Desktop, Tablet, and Phone with MCP/CDP orchestration, Zero-Token Sleep, and strict permissive licensing.`
- **Website (Homepage URL):** Kept empty (`""`) in `.github/repo-metadata.json` while GitHub Pages is disabled so automated sync never publishes a dead `404` link. Restore `"https://gui100000.github.io/Rust-browser/"` once GitHub Pages returns HTTP `200`.
- **Topics (12 curated slugs):** `rust`, `pure-rust`, `browser`, `web-engine`, `ai-agent`, `mcp`, `cdp`, `llm-grounding`, `cross-platform`, `accessibility`, `wasm`, `security`
- **Social Preview Image:** [`.github/social-preview.png`](../.github/social-preview.png) (`1280x640` px, <1 MB) generated from [`.github/social-preview.svg`](../.github/social-preview.svg).

To apply description and topics manually without configuring `REPO_ADMIN_TOKEN` (matching the fallback commands printed in `$GITHUB_STEP_SUMMARY`):

```bash
gh api --method PATCH repos/Gui100000/Rust-browser \
  -f description='100% Pure-Rust AI-native hybrid browser for Desktop, Tablet, and Phone with MCP/CDP orchestration, Zero-Token Sleep, and strict permissive licensing.'

gh api --method PUT repos/Gui100000/Rust-browser/topics --input - <<'JSON'
{
  "names": [
    "rust", "pure-rust", "browser", "web-engine", "ai-agent", "mcp",
    "cdp", "llm-grounding", "cross-platform", "accessibility", "wasm", "security"
  ]
}
JSON
```

---

## Recommended Branch Protection (`main`)

Under **Settings -> Branches -> Add branch protection rule** (or **Rulesets**) for `main`:

- Enable **Require a pull request before merging**.
- Enable **Require status checks to pass before merging** and **Require branches to be up to date before merging**.
- Select the following required status check from `ci.yml`:
  - `CI Required Gate`
