use super::ci_parity::*;
use super::codeql::*;
use super::watermarks::*;
use super::workflows::*;
use super::*;
use crate::json::{JsonValue, parse_json};

const SAMPLE_CI_YML: &str = r#"name: CI

on:
  push:
    branches:
      - main

jobs:
  workspace-matrix:
    name: Workspace Check & Test (${{ matrix.os }})
    runs-on: ubuntu-latest
    steps:
      - name: Check workspace
        run: cargo check --workspace

  cargo-deny:
    name: Cargo Deny (Licenses & Pure-Rust Bans)
    runs-on: ubuntu-latest
    steps:
      - name: Run cargo-deny
        run: cargo deny check

  ci-required-gate:
    name: CI Required Gate
    runs-on: ubuntu-latest
    if: always()
    needs:
      - workspace-matrix
      - cargo-deny
    steps:
      - name: Verify all CI jobs succeeded
        run: echo ok
"#;

const SAMPLE_PR_AUTOMATION_YML: &str = r#"name: PR Automation
jobs:
  auto-merge:
    name: Auto-Merge Readiness
    runs-on: ubuntu-latest
    steps:
      - name: Enable auto-merge
        run: |
          ci_ready="$(printf '%s' "$check_runs_json" | jq -r '
            def required_checks: [
              "CI Required Gate"
            ];
            "true"
          ')"
"#;

const SAMPLE_DOCS_MD: &str = r#"# GitHub Actions Guide

## Recommended Branch Protection (`main`)

Under **Settings -> Branches -> Add branch protection rule** for `main`:

- Enable **Require status checks to pass before merging**.
- Select the following required status check from `ci.yml`:
  - `CI Required Gate`
"#;

#[test]
fn ci_cross_workflow_parity_passes_when_aligned() {
    let errors = check_ci_cross_workflow_parity(
        SAMPLE_CI_YML,
        Some(SAMPLE_PR_AUTOMATION_YML),
        Some(SAMPLE_DOCS_MD),
    );
    assert!(
        errors.is_empty(),
        "expected valid parity without errors, got: {errors:?}"
    );
}

#[test]
fn ci_cross_workflow_parity_detects_missing_gate_needs() {
    let missing_needs_ci = SAMPLE_CI_YML.replace("      - cargo-deny\n", "");
    let errors = check_ci_cross_workflow_parity(
        &missing_needs_ci,
        Some(SAMPLE_PR_AUTOMATION_YML),
        Some(SAMPLE_DOCS_MD),
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("ci-required-gate") && e.contains("cargo-deny")),
        "expected missing `needs` error for cargo-deny, got: {errors:?}"
    );
}

#[test]
fn ci_cross_workflow_parity_detects_stale_pr_automation_check() {
    let stale_pr_auto = SAMPLE_PR_AUTOMATION_YML.replace("\"CI Required Gate\"", "\"Clippy Lint\"");
    let errors =
        check_ci_cross_workflow_parity(SAMPLE_CI_YML, Some(&stale_pr_auto), Some(SAMPLE_DOCS_MD));
    assert!(
        errors
            .iter()
            .any(|e| e.contains("pr-automation.yml") && e.contains("Clippy Lint")),
        "expected stale pr-automation.yml check error, got: {errors:?}"
    );
}

#[test]
fn ci_cross_workflow_parity_detects_stale_docs_check() {
    let stale_docs = SAMPLE_DOCS_MD.replace("`CI Required Gate`", "`Cross-Device Portable Checks`");
    let errors = check_ci_cross_workflow_parity(
        SAMPLE_CI_YML,
        Some(SAMPLE_PR_AUTOMATION_YML),
        Some(&stale_docs),
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("docs/github-automation.md")
                && e.contains("Cross-Device Portable Checks")),
        "expected stale docs/github-automation.md check error, got: {errors:?}"
    );
}

#[test]
fn ci_cross_workflow_parity_allows_non_blocking_advisory_jobs_outside_gate() {
    let ci_with_advisory = r#"name: CI
jobs:
  workspace-matrix:
    name: Workspace Check & Test (${{ matrix.os }})
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os:
          - ubuntu-latest
          - windows-latest
    steps:
      - run: cargo test --workspace

  workspace-macos-advisory:
    name: Workspace Check & Test (macos-latest)
    runs-on: macos-latest
    continue-on-error: true
    steps:
      - run: cargo test --workspace

  mobile-and-arm64-check:
    name: Mobile & ARM64 Cross-Check (Android, Linux & Windows ARM64)
    runs-on: ubuntu-latest
    steps:
      - run: echo aarch64-linux-android

  mobile-ios-advisory:
    name: Mobile & ARM64 Cross-Check (aarch64-apple-ios)
    runs-on: ubuntu-latest
    continue-on-error: true
    steps:
      - run: echo aarch64-apple-ios

  ci-required-gate:
    name: CI Required Gate
    runs-on: ubuntu-latest
    if: always()
    needs:
      - workspace-matrix
      - mobile-and-arm64-check
    steps:
      - run: echo ok
"#;
    let errors = check_ci_cross_workflow_parity(
        ci_with_advisory,
        Some(SAMPLE_PR_AUTOMATION_YML),
        Some(SAMPLE_DOCS_MD),
    );
    assert!(
        errors.is_empty(),
        "expected non-blocking macOS/iOS advisory jobs outside gate to pass, got: {errors:?}"
    );
}

#[test]
fn ci_cross_workflow_parity_rejects_advisory_job_in_gate_and_apple_in_blocking_jobs() {
    let bad_ci = r#"name: CI
jobs:
  workspace-matrix:
    name: Workspace Check & Test (${{ matrix.os }})
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os:
          - ubuntu-latest
          - macos-latest
          - windows-latest
    steps:
      - run: cargo test --workspace

  workspace-macos-advisory:
    name: Workspace Check & Test (macos-latest)
    runs-on: macos-latest
    continue-on-error: true
    steps:
      - run: cargo test --workspace

  mobile-and-arm64-check:
    name: Mobile & ARM64 Cross-Check
    runs-on: ubuntu-latest
    steps:
      - run: echo aarch64-linux-android aarch64-apple-ios

  ci-required-gate:
    name: CI Required Gate
    runs-on: ubuntu-latest
    if: always()
    needs:
      - workspace-matrix
      - workspace-macos-advisory
      - mobile-and-arm64-check
    steps:
      - run: echo ok
"#;
    let errors = check_ci_cross_workflow_parity(
        bad_ci,
        Some(SAMPLE_PR_AUTOMATION_YML),
        Some(SAMPLE_DOCS_MD),
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("must not gate non-blocking advisory")
                && e.contains("workspace-macos-advisory")),
        "expected gated advisory job error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("workspace-matrix") && e.contains("macos-latest")),
        "expected macos-latest in blocking workspace-matrix error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("mobile-and-arm64-check") && e.contains("apple-ios")),
        "expected apple-ios in blocking mobile-and-arm64-check error, got: {errors:?}"
    );
}

struct TempDirCleanup(PathBuf);

impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_synthetic_workflow_repo(label: &str) -> (PathBuf, TempDirCleanup) {
    let root = std::env::temp_dir().join(format!(
        "repo_tool_wf_hygiene_{label}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::create_dir_all(root.join(".github/workflows"));
    let _ = fs::create_dir_all(root.join(".github/actions/setup-rust"));
    let _ = fs::create_dir_all(root.join(".github/actions/smoke-test-desktop"));
    let _ = fs::create_dir_all(root.join(".github/actions/stage-wiki"));

    let _ = fs::write(
        root.join(".github/actions/setup-rust/action.yml"),
        "name: Setup Rust\nruns:\n  using: composite\n  steps:\n    - uses: dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31 # master\n      with:\n        toolchain: ${{ steps.read-toolchain.outputs.channel }}\n    - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3\n",
    );
    let _ = fs::write(
        root.join(".github/actions/smoke-test-desktop/action.yml"),
        "name: Smoke Test\nruns:\n  using: composite\n  steps:\n    - run: echo ok\n",
    );
    let _ = fs::write(
        root.join(".github/actions/stage-wiki/action.yml"),
        "name: Stage Wiki\nruns:\n  using: composite\n  steps:\n    - uses: ./.github/actions/setup-rust\n",
    );

    let _ = fs::write(
        root.join(".github/workflows/ci.yml"),
        "name: CI\npermissions:\n  contents: read\nenv:\n  MOBILE_FFI_FEATURES: net,vector-render,layout\njobs:\n  test:\n    timeout-minutes: 15\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./.github/actions/setup-rust\n      - uses: taiki-e/install-action@501bf3595e5fdb7b77ce4ef5d2296dfecfe6602c # v2.91.3\n      - uses: rustsec/audit-check@69366f33c96575abad1ee0dba8212993eecbe998 # v2.0.0\n      - run: |\n          # browser-app updater,net\n          # browser-app-ffi net,vector-render,layout\n          echo --features net,vector-render,layout --target \"$TARGET\"\n          uses: actions/checkout@v3\n",
    );
    let _ = fs::write(
        root.join(".github/workflows/release.yml"),
        "name: Release\npermissions:\n  contents: read\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: vector-render,layout\n  MOBILE_FFI_PREVIEW_NET_FEATURES: net,vector-render,layout\n  DESKTOP_FFI_FEATURES: vector-render\n  DESKTOP_FFI_PREVIEW_NET_FEATURES: net,vector-render\njobs:\n  build:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./.github/actions/setup-rust\n        with:\n          cache: \"false\"\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-offline.cdx.json\n          expected-crates: vello_cpu\n          forbidden-crates: rustls-rustcrypto,rustls-pq-rustcrypto\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-preview-net.cdx.json\n          expected-crates: rustls,vello_cpu\n          forbidden-crates: aws-lc-sys,ring,openssl-sys,native-tls\n      - uses: ./.github/actions/smoke-test-desktop\n      - run: echo android-arm64-apk-offline android-arm64-apk-preview-net\n  release:\n    timeout-minutes: 15\n    permissions:\n      contents: write\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let _ = fs::write(
        root.join(".github/workflows/build-artifacts.yml"),
        "name: Build\npermissions:\n  contents: read\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: net,vector-render,layout\njobs:\n  build:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./.github/actions/setup-rust\n      - uses: ./.github/actions/smoke-test-desktop\n",
    );
    let _ = fs::write(
        root.join(".github/workflows/prerelease-windows-android.yml"),
        "name: Prerelease\npermissions:\n  contents: read\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: net,vector-render,layout\njobs:\n  build:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./.github/actions/setup-rust\n        with:\n          cache: \"false\"\n      - uses: ./.github/actions/setup-rust\n        with:\n          cache: \"false\"\n      - uses: ./.github/actions/smoke-test-desktop\n",
    );
    let _ = fs::create_dir_all(root.join(".github/codeql"));
    let _ = fs::write(
        root.join(".github/workflows/codeql.yml"),
        "name: CodeQL\npermissions:\n  contents: read\njobs:\n  analyze:\n    timeout-minutes: 30\n    permissions:\n      contents: read\n      actions: read\n      security-events: write\n    strategy:\n      fail-fast: false\n      matrix:\n        include:\n          - language: rust\n            build-mode: none\n          - language: actions\n            build-mode: none\n          - language: c-cpp\n            build-mode: manual\n          - language: java-kotlin\n            build-mode: manual\n    steps:\n      - uses: actions/checkout@v7\n      - uses: github/codeql-action/init@v4\n        with:\n          languages: ${{ matrix.language }}\n          build-mode: ${{ matrix.build-mode }}\n          config-file: ./.github/codeql/codeql-config.yml\n      - uses: github/codeql-action/analyze@v4\n",
    );
    let _ = fs::write(
        root.join(".github/codeql/codeql-config.yml"),
        "name: \"Rust-browser CodeQL Config\"\npaths-ignore:\n  - \"**/tests/**\"\n  - \"**/src/tests.rs\"\n  - \"**/src/**/tests.rs\"\n  - \"**/src/*_tests.rs\"\n  - \"**/src/**/*_tests.rs\"\n  - \"**/benches/**\"\n",
    );

    let guard = TempDirCleanup(root.clone());
    (root, guard)
}

#[test]
fn workflow_hygiene_passes_on_clean_repo_and_ignores_run_blocks() {
    let (root, _guard) = make_synthetic_workflow_repo("clean");
    let report = audit_workflows(&root);
    assert!(
        report.errors.is_empty(),
        "expected clean synthetic workflow repo to pass, got: {:?}",
        report.errors
    );
    assert_eq!(report.workflow_files_checked, 5);
    assert_eq!(report.action_files_checked, 3);
}

#[test]
fn workflow_hygiene_rejects_codeql_v3_actions() {
    let (root, _guard) = make_synthetic_workflow_repo("codeql_v3");
    let _ = fs::write(
        root.join(".github/workflows/codeql.yml"),
        "name: CodeQL\njobs:\n  analyze:\n    steps:\n      - uses: actions/checkout@v7\n      - uses: github/codeql-action/init@v3\n      - uses: github/codeql-action/analyze@v3\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/codeql.yml:6:")
                && e.contains("github/codeql-action/init@v3")
                && e.contains("github/codeql-action/init@v4")),
        "expected codeql init@v3 error, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/codeql.yml:7:")
                && e.contains("github/codeql-action/analyze@v3")
                && e.contains("github/codeql-action/analyze@v4")),
        "expected codeql analyze@v3 error, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_rejects_deprecated_github_script_v7() {
    let (root, _guard) = make_synthetic_workflow_repo("github_script_v7");
    let _ = fs::write(
        root.join(".github/workflows/issue-triage.yml"),
        "name: Triage\njobs:\n  triage:\n    steps:\n      - uses: actions/github-script@v7\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/issue-triage.yml:5:")
                && e.contains("actions/github-script@v7")
                && e.contains("actions/github-script@v9")),
        "expected github-script@v7 error, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_rejects_unpinned_master_ref_in_composite_action() {
    let (root, _guard) = make_synthetic_workflow_repo("unpinned_master");
    let _ = fs::write(
        root.join(".github/actions/setup-rust/action.yml"),
        "name: Setup Rust\nruns:\n  using: composite\n  steps:\n    - uses: dtolnay/rust-toolchain@master\n      with:\n        toolchain: ${{ steps.read-toolchain.outputs.channel }}\n    - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/actions/setup-rust/action.yml:5:")
                && e.contains("dtolnay/rust-toolchain@master")
                && e.contains("mutable branch")),
        "expected mutable branch error in composite action, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_rejects_unlisted_third_party_action() {
    let (root, _guard) = make_synthetic_workflow_repo("unlisted_third_party");
    let _ = fs::write(
        root.join(".github/workflows/extra.yml"),
        "name: Extra\njobs:\n  extra:\n    steps:\n      - uses: unknown-org/unapproved-action@0123456789abcdef0123456789abcdef01234567 # v1.0.0\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/extra.yml:5:")
                && e.contains("unlisted third-party action")
                && e.contains("unknown-org/unapproved-action")),
        "expected unlisted third-party action error, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_rejects_job_missing_timeout_minutes() {
    let (root, _guard) = make_synthetic_workflow_repo("missing_timeout");
    let _ = fs::write(
        root.join(".github/workflows/extra.yml"),
        "name: Extra\njobs:\n  unbounded-job:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/extra.yml")
                && e.contains("unbounded-job")
                && e.contains("timeout-minutes")),
        "expected missing timeout-minutes error, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_allows_reusable_workflow_caller_without_job_timeout() {
    let (root, _guard) = make_synthetic_workflow_repo("reusable_caller");
    let _ = fs::write(
        root.join(".github/workflows/orchestrator.yml"),
        "name: Orchestrator\npermissions:\n  contents: read\njobs:\n  detect:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v7\n  call-ci:\n    needs: detect\n    uses: ./.github/workflows/ci.yml\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report.errors.is_empty(),
        "expected reusable workflow caller job to pass hygiene audit without job-level timeout-minutes, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_rejects_top_level_write_permissions_in_core_workflows() {
    let (root, _guard) = make_synthetic_workflow_repo("top_level_write_perms");
    let _ = fs::write(
        root.join(".github/workflows/ci.yml"),
        "name: CI\npermissions:\n  contents: read\n  pull-requests: write\nenv:\n  MOBILE_FFI_FEATURES: net,vector-render,layout\njobs:\n  test:\n    timeout-minutes: 15\n    steps:\n      - uses: actions/checkout@v7\n      - run: |\n          # browser-app updater,net\n          # browser-app-ffi net,vector-render,layout\n          echo --features net,vector-render,layout --target \"$TARGET\"\n",
    );
    let _ = fs::write(
        root.join(".github/workflows/pr-automation.yml"),
        "name: PR Automation\npermissions:\n  contents: write\njobs:\n  label:\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/ci.yml") && e.contains("pull-requests: write")),
        "expected top-level write permission error for ci.yml, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/pr-automation.yml")
                && e.contains("contents: write")),
        "expected top-level write permission error for pr-automation.yml, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_rejects_top_level_write_all_and_write_grants_in_any_workflow() {
    let (root, _guard) = make_synthetic_workflow_repo("all_workflows_top_level_perms");
    let _ = fs::write(
        root.join(".github/workflows/codeql.yml"),
        "name: CodeQL\npermissions:\n  contents: read\n  security-events: write\njobs:\n  analyze:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - uses: github/codeql-action/init@v4\n      - uses: github/codeql-action/analyze@v4\n",
    );
    let _ = fs::write(
        root.join(".github/workflows/pr-recovery.yml"),
        "name: PR Recovery\npermissions: write-all\njobs:\n  recover:\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let _ = fs::write(
        root.join(".github/workflows/custom.yml"),
        "name: Custom\njobs:\n  run:\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/codeql.yml")
                && e.contains("security-events: write")),
        "expected top-level security-events: write error for codeql.yml, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/pr-recovery.yml")
                && e.contains("permissions: write-all")),
        "expected top-level write-all error for pr-recovery.yml, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/custom.yml")
                && e.contains("missing explicit top-level `permissions:`")),
        "expected missing top-level permissions error for custom.yml, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_allows_read_only_top_level_shorthands_with_job_writes() {
    let (root, _guard) = make_synthetic_workflow_repo("readonly_top_level_shorthands");
    let _ = fs::write(
        root.join(".github/workflows/empty-root.yml"),
        "name: Empty Root\npermissions: {}\njobs:\n  cancel:\n    timeout-minutes: 10\n    permissions:\n      actions: write\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let _ = fs::write(
        root.join(".github/workflows/read-all-root.yml"),
        "name: Read All Root\npermissions: read-all\njobs:\n  triage:\n    timeout-minutes: 10\n    permissions:\n      issues: write\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report.errors.is_empty(),
        "expected read-only top-level permissions shorthands to pass, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_rejects_missing_permissions_and_non_publish_release_write() {
    let (root, _guard) = make_synthetic_workflow_repo("release_write_scope");
    let _ = fs::write(
        root.join(".github/workflows/release.yml"),
        "name: Release\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: vector-render,layout\n  DESKTOP_FFI_FEATURES: vector-render\njobs:\n  build:\n    timeout-minutes: 30\n    permissions:\n      contents: write\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./.github/actions/setup-rust\n        with:\n          cache: \"false\"\n      - uses: ./.github/actions/smoke-test-desktop\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/release.yml")
                && e.contains("missing explicit top-level `permissions:`")),
        "expected missing top-level permissions error, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/release.yml")
                && e.contains("non-publish job `build`")
                && e.contains("contents: write")),
        "expected non-publish job contents: write error, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_rejects_cached_release_setup_rust_and_setup_gradle() {
    let (root, _guard) = make_synthetic_workflow_repo("release_cached_steps");
    let _ = fs::write(
        root.join(".github/workflows/release.yml"),
        "name: Release\npermissions:\n  contents: read\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: vector-render,layout\n  DESKTOP_FFI_FEATURES: vector-render\njobs:\n  build:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - name: Setup Rust without cache false\n        uses: ./.github/actions/setup-rust\n        with:\n          targets: x86_64-unknown-linux-gnu\n      - name: Setup Gradle without cache-disabled\n        uses: gradle/actions/setup-gradle@e8fca55a592a1b6a1217db26eec54c8faaf5aceb # v6.5.0\n        with:\n          validate-wrappers: true\n      - uses: ./.github/actions/smoke-test-desktop\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/release.yml")
                && e.contains("./.github/actions/setup-rust")
                && e.contains("cache: \"false\"")),
        "expected setup-rust cache error in release.yml, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/release.yml")
                && e.contains("gradle/actions/setup-gradle")
                && e.contains("cache-disabled: true")),
        "expected setup-gradle cache-disabled error in release.yml, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_allows_release_with_disabled_caches_and_ignores_run_blocks() {
    let (root, _guard) = make_synthetic_workflow_repo("release_clean_caches");
    let _ = fs::write(
        root.join(".github/workflows/release.yml"),
        "name: Release\npermissions:\n  contents: read\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: vector-render,layout\n  MOBILE_FFI_PREVIEW_NET_FEATURES: net,vector-render,layout\n  DESKTOP_FFI_FEATURES: vector-render\n  DESKTOP_FFI_PREVIEW_NET_FEATURES: net,vector-render\njobs:\n  build:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - name: Setup Rust\n        uses: ./.github/actions/setup-rust\n        with:\n          targets: x86_64-unknown-linux-gnu\n          cache: \"false\"\n      - name: Setup Gradle\n        uses: gradle/actions/setup-gradle@e8fca55a592a1b6a1217db26eec54c8faaf5aceb # v6.5.0\n        with:\n          validate-wrappers: true\n          cache-disabled: true\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-offline.cdx.json\n          expected-crates: vello_cpu\n          forbidden-crates: rustls-rustcrypto,rustls-pq-rustcrypto\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-preview-net.cdx.json\n          expected-crates: rustls,vello_cpu\n          forbidden-crates: aws-lc-sys,ring,openssl-sys,native-tls\n      - name: Script mentioning setup-rust\n        run: |\n          echo \"uses: ./.github/actions/setup-rust\"\n          echo \"uses: actions/cache@v4\"\n          echo android-arm64-apk-offline android-arm64-apk-preview-net\n      - uses: ./.github/actions/smoke-test-desktop\n  release:\n    timeout-minutes: 15\n    permissions:\n      contents: write\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report.errors.is_empty(),
        "expected hardened release.yml to pass, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_rejects_codeql_missing_language_or_wrong_build_mode() {
    let (root, _guard) = make_synthetic_workflow_repo("codeql_missing_lang");
    let _ = fs::write(
        root.join(".github/workflows/codeql.yml"),
        "name: CodeQL\npermissions:\n  contents: read\njobs:\n  analyze:\n    timeout-minutes: 30\n    permissions:\n      contents: read\n      actions: read\n      security-events: write\n    strategy:\n      matrix:\n        include:\n          - language: rust\n            build-mode: autobuild\n          - language: actions\n            build-mode: none\n          - language: c-cpp\n            build-mode: none\n    steps:\n      - uses: actions/checkout@v7\n      - uses: github/codeql-action/init@v4\n        with:\n          config-file: ./.github/codeql/codeql-config.yml\n      - uses: github/codeql-action/analyze@v4\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/codeql.yml")
                && e.contains("rust")
                && e.contains("build-mode: none")),
        "expected wrong build-mode error for rust, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/codeql.yml")
                && e.contains("c-cpp")
                && e.contains("build-mode: manual")),
        "expected wrong build-mode error for c-cpp, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/codeql.yml")
                && e.contains("java-kotlin")
                && e.contains("missing required language")),
        "expected missing java-kotlin language error, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_rejects_codeql_missing_config_file_and_permissions() {
    let (root, _guard) = make_synthetic_workflow_repo("codeql_missing_config_perm");
    let _ = fs::write(
        root.join(".github/workflows/codeql.yml"),
        "name: CodeQL\npermissions:\n  contents: read\njobs:\n  analyze:\n    timeout-minutes: 30\n    permissions:\n      contents: read\n    strategy:\n      matrix:\n        include:\n          - language: rust\n            build-mode: none\n          - language: actions\n            build-mode: none\n          - language: c-cpp\n            build-mode: manual\n          - language: java-kotlin\n            build-mode: manual\n    steps:\n      - uses: actions/checkout@v7\n      - uses: github/codeql-action/init@v4\n        with:\n          languages: ${{ matrix.language }}\n      - uses: github/codeql-action/analyze@v4\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/codeql.yml")
                && e.contains("security-events: write")),
        "expected missing security-events: write error, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/codeql.yml") && e.contains("actions: read")),
        "expected missing actions: read error, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/codeql.yml") && e.contains("config-file")),
        "expected missing config-file error, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_rejects_codeql_config_production_paths_ignore_and_missing_test_ignores() {
    let (root, _guard) = make_synthetic_workflow_repo("codeql_config_prod_ignore");
    let _ = fs::write(
        root.join(".github/codeql/codeql-config.yml"),
        "name: \"Broken\"\npaths-ignore:\n  - \"**/src/tests.rs\"\n  - \"**/src/**/tests.rs\"\n  - \"**/src/*_tests.rs\"\n  - \"**/src/**/*_tests.rs\"\n  - \"**/benches/**\"\n  - \"crates/**\"\n  - \"./tools/repo-tool/**\"\n  - \"**/android/**\"\n  - \".github/workflows/**\"\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/codeql/codeql-config.yml") && e.contains("**/tests/**")),
        "expected missing **/tests/** exclusion error, got: {:?}",
        report.errors
    );
    for forbidden in [
        "crates/**",
        "./tools/repo-tool/**",
        "**/android/**",
        ".github/workflows/**",
    ] {
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/codeql/codeql-config.yml")
                    && e.contains(forbidden)
                    && e.contains("excludes production code")),
            "expected forbidden production paths-ignore error for `{forbidden}`, got: {:?}",
            report.errors
        );
    }
}

#[test]
fn validate_repo_state_rejects_missing_codeql_and_security_governance_files() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."));
    let manifest_raw = fs::read_to_string(repo_root.join("repo-state.json"))
        .expect("live repo-state.json must be readable");
    let tmp_dir = std::env::temp_dir().join(format!(
        "repo_tool_sec_gov_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::create_dir_all(&tmp_dir);
    let _guard = TempDirCleanup(tmp_dir.clone());

    for &required_path in REQUIRED_SECURITY_GOVERNANCE_FILES {
        let mut parsed = parse_json(&manifest_raw).expect("valid repo-state.json");
        if let Some(arr) = parsed
            .get_mut("governance_files")
            .and_then(JsonValue::as_array_mut)
        {
            arr.retain(|v| v.as_str() != Some(required_path));
        }
        let manifest_path = tmp_dir.join(format!(
            "missing_{}.json",
            required_path.replace(['/', '.'], "_")
        ));
        fs::write(&manifest_path, parsed.to_json_string()).expect("write mutated manifest");

        let errors = validate_repo_state(
            repo_root,
            &manifest_path,
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("Security governance drift") && e.contains(required_path)),
            "expected security governance drift error when `{required_path}` is omitted, got: {errors:?}"
        );
    }
}

#[test]
fn workflow_hygiene_enforces_dual_offline_and_preview_net_release_lanes() {
    let (root, _guard) = make_synthetic_workflow_repo("release_dual_lanes_bad");
    let _ = fs::write(
        root.join(".github/workflows/release.yml"),
        "name: Release\npermissions:\n  contents: read\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: net,vector-render,layout\n  MOBILE_FFI_PREVIEW_NET_FEATURES: vector-render,layout\n  DESKTOP_FFI_FEATURES: vector-render\n  DESKTOP_FFI_PREVIEW_NET_FEATURES: vector-render\njobs:\n  build:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./.github/actions/setup-rust\n        with:\n          cache: \"false\"\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-offline.cdx.json\n          expected-crates: vello_cpu\n          forbidden-crates: ring\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-preview-net.cdx.json\n          expected-crates: vello_cpu\n          forbidden-crates: openssl-sys\n      - uses: ./.github/actions/smoke-test-desktop\n  release:\n    timeout-minutes: 15\n    permissions:\n      contents: write\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("ADR 0005 violation")),
        "expected ADR 0005 offline net error, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("MOBILE_FFI_PREVIEW_NET_FEATURES must include `net`")),
        "expected preview-net mobile net error, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("DESKTOP_FFI_PREVIEW_NET_FEATURES must include `net`")),
        "expected preview-net desktop net error, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("must forbid `rustls-rustcrypto`")),
        "expected offline rustls-rustcrypto ban error, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("must require `rustls`")),
        "expected preview-net rustls requirement error, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("must forbid `aws-lc-sys`")),
        "expected preview-net aws-lc-sys ban error, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("android-arm64-apk-preview-net")),
        "expected missing preview-net APK lane error, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_policy_self_test_passes() {
    assert!(
        run_workflow_policy_self_test().is_ok(),
        "expected workflow policy self-test to pass"
    );
}

#[test]
fn workflow_hygiene_passes_on_live_repository() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."));
    let report = audit_workflows(repo_root);
    assert!(
        report.errors.is_empty(),
        "expected live repository workflows to pass hygiene audit, got: {:?}",
        report.errors
    );
    assert!(report.workflow_files_checked > 0);
    assert!(report.action_files_checked >= 3);
}

#[test]
fn extract_milestone_pr_commit_supports_plain_and_backticked_tokens() {
    assert_eq!(
        extract_milestone_pr_commit("Merged through PR #386 (2ac0fcdd, covering Wave 2)"),
        Some(("386".into(), "2ac0fcdd".into()))
    );
    assert_eq!(
        extract_milestone_pr_commit("Entries through PR #386 (`2ac0fcdd`, covering PRs)."),
        Some(("386".into(), "2ac0fcdd".into()))
    );
    assert_eq!(
        extract_milestone_pr_commit("Entries through PR `#386` (`2ac0fcdd`)."),
        Some(("386".into(), "2ac0fcdd".into()))
    );
    assert_eq!(
        extract_milestone_pr_commit("Current baseline (`#386` / `2ac0fcdd`) on main."),
        Some(("386".into(), "2ac0fcdd".into()))
    );
    assert_eq!(
        extract_milestone_pr_commit("Current baseline (#386 / 2ac0fcdd) on main."),
        Some(("386".into(), "2ac0fcdd".into()))
    );
    assert_eq!(
        extract_milestone_pr_commit("Too short PR #386 (abc123) or unclosed PR #386 (`2ac0fcdd)"),
        None
    );
}

#[test]
fn commit_subject_matches_pr_enforces_exact_pr_number_boundaries() {
    assert!(commit_subject_matches_pr(
        "fix(browser-app-ffi): delegate translation state (#530)",
        "530"
    ));
    assert!(commit_subject_matches_pr(
        "docs: sync watermarks for PR #530 on main",
        "530"
    ));
    assert!(!commit_subject_matches_pr(
        "fix(browser-app-ffi): delegate translation state (#530)",
        "53"
    ));
    assert!(!commit_subject_matches_pr(
        "docs: sync watermarks for PR #530 on main",
        "53"
    ));
    assert!(!commit_subject_matches_pr(
        "unrelated commit message",
        "530"
    ));
}

#[test]
fn watermark_accuracy_catches_latest_merged_pr_mismatch_and_degrades_without_git() {
    let base = std::env::temp_dir().join(format!(
        "repo_tool_watermark_nogit_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(base.join("docs")).unwrap();
    fs::write(
        base.join("CHANGELOG.md"),
        "# Changelog\n> Merged through PR #100 (`abcdef01`).\n## [Unreleased]\n",
    )
    .unwrap();

    let matching_manifest = parse_json(
        r#"{"schema_version": 1, "latest_merged_pr": 100, "milestone_phase": "Merged through PR #100 (abcdef01)"}"#,
    )
    .unwrap();

    // Without .git and require_git_history=false, degrades gracefully with zero errors.
    let ok_errors = check_watermark_accuracy(
        &base,
        &matching_manifest,
        ValidateOptions {
            max_commit_lag: 3,
            require_git_history: false,
            check_milestone_lag: true,
        },
    );
    assert!(
        ok_errors.is_empty(),
        "expected graceful degradation without .git, got: {ok_errors:?}"
    );

    // With require_git_history=true, reports missing .git metadata.
    let req_errors = check_watermark_accuracy(
        &base,
        &matching_manifest,
        ValidateOptions {
            max_commit_lag: 3,
            require_git_history: true,
            check_milestone_lag: true,
        },
    );
    assert!(
        req_errors
            .iter()
            .any(|e| e.contains("Git repository metadata not found")),
        "expected missing .git error when require_git_history=true, got: {req_errors:?}"
    );

    // Mismatched latest_merged_pr vs milestone_phase is caught even without git history.
    let mismatch_manifest = parse_json(
        r#"{"schema_version": 1, "latest_merged_pr": 99, "milestone_phase": "Merged through PR #100 (abcdef01)"}"#,
    )
    .unwrap();
    let mismatch_errors = check_watermark_accuracy(
        &base,
        &mismatch_manifest,
        ValidateOptions {
            max_commit_lag: 3,
            require_git_history: false,
            check_milestone_lag: true,
        },
    );
    assert!(
        mismatch_errors
            .iter()
            .any(|e| e.contains("latest_merged_pr") && e.contains("99") && e.contains("PR #100")),
        "expected latest_merged_pr mismatch error, got: {mismatch_errors:?}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn watermark_accuracy_verifies_git_subject_and_lag_across_core_docs() {
    use std::process::Command;

    let base = std::env::temp_dir().join(format!(
        "repo_tool_watermark_git_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(base.join("docs")).unwrap();
    let repo_str = base.to_string_lossy().to_string();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo_str)
            .args(args)
            .output()
            .expect("git command should execute");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test User"]);

    fs::write(base.join("a.txt"), "one\n").unwrap();
    git(&["add", "a.txt"]);
    git(&["commit", "-q", "-m", "feat: first milestone (#100)"]);
    let sha_100 = git(&["rev-parse", "--short=8", "HEAD"]);

    fs::write(base.join("b.txt"), "two\n").unwrap();
    git(&["add", "b.txt"]);
    git(&["commit", "-q", "-m", "fix: second milestone (#101)"]);
    let sha_101 = git(&["rev-parse", "--short=8", "HEAD"]);

    // 1. Passing case: all four files match PR #101 (sha_101) with 0 lag.
    fs::write(
        base.join("CHANGELOG.md"),
        format!("# Changelog\n> Merged through PR #101 (`{sha_101}`).\n## [Unreleased]\n"),
    )
    .unwrap();
    fs::write(
        base.join("docs/architecture.md"),
        format!("# Architecture\n> Status through PR #101 (`{sha_101}`).\n"),
    )
    .unwrap();
    fs::write(
        base.join("docs/security.md"),
        format!("# Security\n> Status through PR #101 (`{sha_101}`).\n"),
    )
    .unwrap();
    let manifest_ok = parse_json(&format!(
        r#"{{"schema_version": 1, "latest_merged_pr": 101, "milestone_phase": "Merged through PR #101 ({sha_101})"}}"#
    ))
    .unwrap();

    let pass_errors = check_watermark_accuracy(
        &base,
        &manifest_ok,
        ValidateOptions {
            max_commit_lag: 0,
            require_git_history: true,
            check_milestone_lag: true,
        },
    );
    assert!(
        pass_errors.is_empty(),
        "expected aligned watermarks to pass, got: {pass_errors:?}"
    );

    // 2. Failing case: wrong PR number paired with sha_101 in docs/architecture.md,
    //    and stale sha_100 (lag=1 > max_commit_lag=0) in docs/security.md and CHANGELOG.md.
    fs::write(
        base.join("CHANGELOG.md"),
        format!("# Changelog\n> Merged through PR #100 (`{sha_100}`).\n## [Unreleased]\n"),
    )
    .unwrap();
    fs::write(
        base.join("docs/architecture.md"),
        format!("# Architecture\n> Status through PR #999 (`{sha_101}`).\n"),
    )
    .unwrap();
    fs::write(
        base.join("docs/security.md"),
        format!("# Security\n> Status through PR #100 (`{sha_100}`).\n"),
    )
    .unwrap();

    let fail_errors = check_watermark_accuracy(
        &base,
        &manifest_ok,
        ValidateOptions {
            max_commit_lag: 0,
            require_git_history: true,
            check_milestone_lag: true,
        },
    );
    assert!(
        fail_errors
            .iter()
            .any(|e| e.contains("docs/architecture.md")
                && e.contains("PR #999")
                && e.contains("does not match commit")),
        "expected PR-to-commit mismatch error for docs/architecture.md, got: {fail_errors:?}"
    );
    assert!(
        fail_errors
            .iter()
            .any(|e| e.contains("CHANGELOG.md") && e.contains("lags HEAD by 1 commits")),
        "expected lag error for CHANGELOG.md, got: {fail_errors:?}"
    );
    assert!(
        fail_errors
            .iter()
            .any(|e| e.contains("docs/security.md") && e.contains("lags HEAD by 1 commits")),
        "expected lag error for docs/security.md, got: {fail_errors:?}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr_0003_bidirectional_check_reports_stale_active_row_with_exc_id_and_crate() {
    use super::adr_sync::check_adr_0003_integrity;

    let base = std::env::temp_dir().join(format!(
        "repo_tool_adr0003_stale_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _cleanup = TempDirCleanup(base.clone());
    fs::create_dir_all(base.join("docs/adr")).unwrap();
    fs::write(
        base.join(ADR_0003_REL_PATH),
        r#"# ADR 0003

## Section 2
Active exceptions: `EXC-0001`, `EXC-0009`.

### 3. Formal ADR Exception Registry

| ID | Crate(s) | Scope | Justification | Owner | Status |
| --- | --- | --- | --- | --- | --- |
| `EXC-0001` | `adblock` | Crate-scoped `MPL-2.0` | Optional adblock | Maintainers | Active |
| `EXC-0009` | `retired-crate` | Crate-scoped `MPL-2.0` | Removed from deny.toml | Maintainers | Active |
"#,
    )
    .unwrap();

    let mut deny_lic = BTreeSet::new();
    deny_lic.insert(("MPL-2.0".to_string(), "adblock".to_string()));
    let deny_wrap = BTreeSet::new();

    let errors = check_adr_0003_integrity(&base, &deny_lic, &deny_wrap);
    assert!(
        errors.iter().any(|e| {
            e.contains("stale active license exception")
                && e.contains("EXC-0009")
                && e.contains("retired-crate")
        }),
        "expected stale ADR 0003 error with EXC-0009 and retired-crate, got: {errors:?}"
    );
}

#[test]
fn docs_workflow_parity_rejects_inline_python_and_missing_gate_steps() {
    let bad_docs = r#"name: Docs CI
permissions:
  contents: read
jobs:
  docs-lint:
    runs-on: ubuntu-latest
    steps:
      - run: |
          python3 - <<'PY'
          print("hello")
          PY
      - run: cargo doc --workspace --no-deps
"#;
    let mut errors = Vec::new();
    check_docs_workflow_parity(".github/workflows/docs.yml", bad_docs, &[], &mut errors);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("inline Python is disallowed")),
        "expected inline Python error, got: {errors:?}"
    );
    assert!(
        errors.iter().any(|e| e.contains("check-docs-gate")),
        "expected missing check-docs-gate error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("tools/repo-tool/Cargo.toml")),
        "expected missing repo-tool rustdoc error, got: {errors:?}"
    );
    assert!(
        errors.iter().any(|e| e.contains("setup-rust")),
        "expected missing setup-rust error, got: {errors:?}"
    );
}

#[test]
fn reusable_workflow_permission_parity_passes_when_caller_covers_all_callee_jobs() {
    let (root, _guard) = make_synthetic_workflow_repo("reusable_perm_pass");
    let _ = fs::write(
        root.join(".github/workflows/callee.yml"),
        "name: Callee\non:\n  workflow_call:\npermissions:\n  contents: read\njobs:\n  preflight:\n    timeout-minutes: 10\n    permissions:\n      contents: read\n      actions: read\n    steps:\n      - uses: actions/checkout@v7\n  backfill:\n    if: github.event_name == 'workflow_dispatch'\n    timeout-minutes: 10\n    permissions:\n      contents: read\n      issues: write\n      pull-requests: write\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let _ = fs::write(
        root.join(".github/workflows/caller.yml"),
        "name: Caller\npermissions:\n  contents: read\njobs:\n  invoke:\n    permissions:\n      contents: read\n      actions: read\n      issues: write\n      pull-requests: write\n    uses: ./.github/workflows/callee.yml\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report.errors.is_empty(),
        "expected matching reusable workflow permissions to pass, got: {:?}",
        report.errors
    );
}

#[test]
fn reusable_workflow_permission_parity_rejects_omitted_scope_and_read_write_downgrade() {
    let (root, _guard) = make_synthetic_workflow_repo("reusable_perm_mismatch");
    let _ = fs::write(
        root.join(".github/workflows/callee.yml"),
        "name: Callee\non:\n  workflow_call:\npermissions:\n  contents: read\njobs:\n  backfill:\n    if: github.event_name == 'workflow_dispatch'\n    timeout-minutes: 10\n    permissions:\n      contents: read\n      issues: write\n      pull-requests: write\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let _ = fs::write(
        root.join(".github/workflows/caller.yml"),
        "name: Caller\npermissions:\n  contents: read\njobs:\n  invoke:\n    permissions:\n      contents: read\n      issues: read\n    uses: ./.github/workflows/callee.yml\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/caller.yml")
                && e.contains("invoke")
                && e.contains("pull-requests: write")
                && e.contains("pull-requests: none")),
        "expected omitted pull-requests: write error, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/caller.yml")
                && e.contains("invoke")
                && e.contains("issues: write")
                && e.contains("issues: read")),
        "expected downgraded issues: read vs write error, got: {:?}",
        report.errors
    );
}

#[test]
fn reusable_workflow_permission_parity_supports_top_level_inheritance_and_shorthands() {
    let (root, _guard) = make_synthetic_workflow_repo("reusable_perm_inherit_shorthand");
    let _ = fs::write(
        root.join(".github/workflows/callee-read.yml"),
        "name: Callee Read\non:\n  workflow_call:\npermissions:\n  contents: read\n  actions: read\njobs:\n  check:\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let _ = fs::write(
        root.join(".github/workflows/callee-write.yml"),
        "name: Callee Write\non:\n  workflow_call:\npermissions:\n  contents: read\njobs:\n  sync:\n    timeout-minutes: 10\n    permissions:\n      contents: read\n      pull-requests: write\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let _ = fs::write(
        root.join(".github/workflows/caller-inherit.yml"),
        "name: Caller Inherit\npermissions:\n  contents: read\n  actions: read\njobs:\n  invoke-ok:\n    uses: ./.github/workflows/callee-read.yml\n  invoke-read-all:\n    permissions: read-all\n    uses: ./.github/workflows/callee-read.yml\n  invoke-write-all:\n    permissions: write-all\n    uses: ./.github/workflows/callee-write.yml\n  invoke-read-all-insufficient:\n    permissions: read-all\n    uses: ./.github/workflows/callee-write.yml\n",
    );
    let report = audit_workflows(&root);
    assert!(
        !report.errors.iter().any(|e| e.contains("invoke-ok")),
        "expected top-level inherited permissions to pass, got: {:?}",
        report.errors
    );
    assert!(
        !report.errors.iter().any(|e| e.contains("invoke-read-all`")),
        "expected read-all shorthand to satisfy read scopes, got: {:?}",
        report.errors
    );
    assert!(
        !report.errors.iter().any(|e| e.contains("invoke-write-all")),
        "expected write-all shorthand to satisfy write scopes, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("invoke-read-all-insufficient")
                && e.contains("pull-requests: write")
                && e.contains("pull-requests: read")),
        "expected read-all to fail against pull-requests: write, got: {:?}",
        report.errors
    );
}

#[test]
fn reusable_workflow_permission_parity_checks_callee_read_all_shorthand() {
    let (root, _guard) = make_synthetic_workflow_repo("reusable_perm_callee_read_all");
    let _ = fs::write(
        root.join(".github/workflows/callee-all.yml"),
        "name: Callee All\non:\n  workflow_call:\npermissions: read-all\njobs:\n  check:\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let _ = fs::write(
        root.join(".github/workflows/caller-scoped.yml"),
        "name: Caller Scoped\npermissions:\n  contents: read\njobs:\n  invoke-scoped:\n    permissions:\n      contents: read\n    uses: ./.github/workflows/callee-all.yml\n  invoke-read-all:\n    permissions: read-all\n    uses: ./.github/workflows/callee-all.yml\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("invoke-scoped") && e.contains("permissions: read-all")),
        "expected scoped caller to fail against callee read-all, got: {:?}",
        report.errors
    );
    assert!(
        !report.errors.iter().any(|e| e.contains("invoke-read-all")),
        "expected read-all caller to satisfy callee read-all, got: {:?}",
        report.errors
    );
}

#[test]
fn extract_pr_number_from_commit_subject_handles_squash_and_merge_commits() {
    assert_eq!(
        extract_pr_number_from_commit_subject("feat(net): enforce redirect parity (#560)"),
        Some(560)
    );
    assert_eq!(
        extract_pr_number_from_commit_subject(
            "Merge pull request #561 from Gui100000/stitch/branch"
        ),
        Some(561)
    );
    assert_eq!(
        extract_pr_number_from_commit_subject("fix: backport (#12) for Wave 28 (#562)"),
        Some(562)
    );
    assert_eq!(
        extract_pr_number_from_commit_subject("chore: local wip commit without pr"),
        None
    );
    assert_eq!(
        extract_pr_number_from_commit_subject("chore: invalid (#0)"),
        None
    );
}

#[test]
fn watermark_verification_handles_shallow_clone_non_ancestor_and_latest_pr_hint() {
    use std::process::Command;

    let base = std::env::temp_dir().join(format!(
        "repo_tool_watermark_shallow_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _cleanup = TempDirCleanup(base.clone());
    let origin = base.join("origin");
    let shallow = base.join("shallow");
    fs::create_dir_all(&origin).unwrap();

    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&origin, &["init", "-b", "main"]);
    run_git(&origin, &["config", "user.email", "test@example.com"]);
    run_git(&origin, &["config", "user.name", "Test User"]);

    fs::write(origin.join("a.txt"), "1\n").unwrap();
    run_git(&origin, &["add", "."]);
    run_git(&origin, &["commit", "-m", "feat: first (#200)"]);
    let sha_200 = run_git(&origin, &["rev-parse", "--short=8", "HEAD"]);

    // Create a side branch commit that is NOT an ancestor of main.
    run_git(&origin, &["checkout", "-q", "-b", "side"]);
    fs::write(origin.join("side.txt"), "side\n").unwrap();
    run_git(&origin, &["add", "."]);
    run_git(&origin, &["commit", "-m", "feat: side branch (#205)"]);
    let sha_side = run_git(&origin, &["rev-parse", "--short=8", "HEAD"]);
    run_git(&origin, &["checkout", "-q", "main"]);

    fs::write(origin.join("a.txt"), "2\n").unwrap();
    run_git(&origin, &["add", "."]);
    run_git(&origin, &["commit", "-m", "fix: second (#201)"]);

    fs::write(origin.join("a.txt"), "3\n").unwrap();
    run_git(&origin, &["add", "."]);
    run_git(&origin, &["commit", "-m", "docs: third (#202)"]);

    // 1. Within lag tolerance (lag=2 <= 2): passes cleanly.
    let mut pass_errs = Vec::new();
    verify_git_watermark(
        &origin,
        "repo-state.json",
        "200",
        &sha_200,
        2,
        true,
        &mut pass_errs,
    );
    assert!(
        pass_errs.is_empty(),
        "expected lag=2 with max_commit_lag=2 to pass, got: {pass_errs:?}"
    );

    // 2. Exceeding lag tolerance (lag=2 > 1): fails with latest merged PR #202 hint.
    let mut lag_errs = Vec::new();
    verify_git_watermark(
        &origin,
        "repo-state.json",
        "200",
        &sha_200,
        1,
        true,
        &mut lag_errs,
    );
    assert!(
        lag_errs.iter().any(|e| {
            e.contains("lags HEAD by 2 commits") && e.contains("latest merged PR on HEAD is #202")
        }),
        "expected lag error mentioning latest merged PR #202, got: {lag_errs:?}"
    );

    // 3. Non-ancestor commit on side branch is rejected.
    let mut non_anc_errs = Vec::new();
    verify_git_watermark(
        &origin,
        "repo-state.json",
        "205",
        &sha_side,
        5,
        true,
        &mut non_anc_errs,
    );
    assert!(
        non_anc_errs
            .iter()
            .any(|e| e.contains("not an ancestor of HEAD") && e.contains(&sha_side)),
        "expected non-ancestor error, got: {non_anc_errs:?}"
    );

    // 4. Shallow clone (depth 1): skips gracefully without require_git_history,
    //    and reports shallow-clone guidance with require_git_history=true.
    let origin_url = format!("file://{}", origin.display());
    run_git(
        &base,
        &[
            "clone",
            "--depth",
            "1",
            &origin_url,
            &shallow.to_string_lossy(),
        ],
    );

    let mut shallow_skip_errs = Vec::new();
    verify_git_watermark(
        &shallow,
        "repo-state.json",
        "200",
        &sha_200,
        1,
        false,
        &mut shallow_skip_errs,
    );
    assert!(
        shallow_skip_errs.is_empty(),
        "expected shallow clone without require_git_history to skip gracefully, got: {shallow_skip_errs:?}"
    );

    let mut shallow_req_errs = Vec::new();
    verify_git_watermark(
        &shallow,
        "repo-state.json",
        "200",
        &sha_200,
        1,
        true,
        &mut shallow_req_errs,
    );
    assert!(
        shallow_req_errs
            .iter()
            .any(|e| e.contains("shallow git clone") && e.contains("fetch-depth: 0")),
        "expected shallow clone diagnostic with require_git_history=true, got: {shallow_req_errs:?}"
    );
}

#[test]
fn workflow_hygiene_rejects_missing_rustls_pq_rustcrypto_in_offline_sbom() {
    let (root, _guard) = make_synthetic_workflow_repo("release_missing_pq_ban");
    let _ = fs::write(
        root.join(".github/workflows/release.yml"),
        "name: Release\npermissions:\n  contents: read\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: vector-render,layout\n  MOBILE_FFI_PREVIEW_NET_FEATURES: net,vector-render,layout\n  DESKTOP_FFI_FEATURES: vector-render\n  DESKTOP_FFI_PREVIEW_NET_FEATURES: net,vector-render\njobs:\n  build:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./.github/actions/setup-rust\n        with:\n          cache: \"false\"\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-offline.cdx.json\n          expected-crates: vello_cpu\n          forbidden-crates: rustls-rustcrypto\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-preview-net.cdx.json\n          expected-crates: rustls,vello_cpu\n          forbidden-crates: aws-lc-sys,ring,openssl-sys,native-tls\n      - uses: ./.github/actions/smoke-test-desktop\n      - run: echo android-arm64-apk-offline android-arm64-apk-preview-net\n  release:\n    timeout-minutes: 15\n    permissions:\n      contents: write\n    steps:\n      - uses: actions/checkout@v7\n",
    );
    let report = audit_workflows(&root);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(".github/workflows/release.yml")
                && e.contains("rustls-pq-rustcrypto")),
        "expected missing rustls-pq-rustcrypto offline SBOM error, got: {:?}",
        report.errors
    );
}

#[test]
fn workflow_hygiene_validates_pr_automation_cargo_serialization_gate() {
    let (root, _guard) = make_synthetic_workflow_repo("pr_automation_cargo_gate");
    let _ = fs::write(
        root.join(".github/workflows/pr-automation.yml"),
        "name: PR Automation\npermissions:\n  contents: read\njobs:\n  auto-merge:\n    timeout-minutes: 10\n    steps:\n      - run: echo missing cargo gate\n",
    );
    let bad = audit_workflows(&root);
    assert!(
        bad.errors
            .iter()
            .any(|e| e.contains("pr-automation.yml") && e.contains("cargo-lock-queue")),
        "expected missing cargo-lock-queue gate error, got: {:?}",
        bad.errors
    );

    let _ = fs::write(
        root.join(".github/workflows/pr-automation.yml"),
        "name: PR Automation\npermissions:\n  contents: read\nconcurrency:\n  group: pr-automation-${{ github.ref }}\n  cancel-in-progress: false\njobs:\n  auto-merge:\n    timeout-minutes: 10\n    steps:\n      - run: |\n          const CARGO_QUEUE_LABEL = \"cargo-lock-queue\";\n          const CARGO_SURFACE_LABEL = \"hot-surface:cargo-manifests\";\n          const CARGO_MANIFEST_RE = /(^|\\/)Cargo\\.toml$|^Cargo\\.lock$|^deny\\.toml$/;\n          // checks autoMergeRequest across open Cargo PRs\n  auto-merge-sweep:\n    timeout-minutes: 10\n    steps:\n      - run: echo sweep\n",
    );
    let good = audit_workflows(&root);
    assert!(
        good.errors.is_empty(),
        "expected valid pr-automation.yml cargo gate to pass, got: {:?}",
        good.errors
    );
}

#[test]
fn adr_0005_tls_release_policy_enforces_stable_release_and_offline_sbom() {
    let (root, _guard) = make_synthetic_workflow_repo("adr0005_tls_policy");
    let _ = fs::create_dir_all(root.join("crates/browser-app/src"));
    let _ = fs::create_dir_all(root.join("docs/adr"));
    let _ = fs::write(
        root.join("crates/browser-app/src/tls_policy.rs"),
        "impl TlsCryptoProvider {\n    pub const fn is_production_release_allowed(self) -> bool {\n        match self {\n            Self::PureRustRustCryptoExperimental => false,\n        }\n    }\n}\n",
    );
    let _ = fs::write(
        root.join(ADR_0005_REL_PATH),
        "# ADR 0005\nEnforces `is_production_release_allowed()`, `rustls-rustcrypto`, `rustls-pq-rustcrypto`, and `cargo-lock-queue`.\n",
    );
    let _ = fs::write(
        root.join(".github/workflows/release.yml"),
        "name: Release\nenv:\n  RUST_BROWSER_BUILD_CHANNEL: \"production\"\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: vector-render,layout\n  DESKTOP_FFI_FEATURES: vector-render\njobs:\n  build:\n    steps:\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-offline.cdx.json\n          forbidden-crates: rustls-rustcrypto,rustls-pq-rustcrypto\n",
    );

    let clean = adr_sync::check_adr_0005_tls_release_policy(&root);
    assert!(clean.is_empty(), "expected clean ADR 0005 audit, got: {clean:?}");

    // Inject `net` into DESKTOP_FEATURES and drop `rustls-pq-rustcrypto` from offline SBOM.
    let _ = fs::write(
        root.join(".github/workflows/release.yml"),
        "name: Release\nenv:\n  RUST_BROWSER_BUILD_CHANNEL: \"production\"\n  DESKTOP_FEATURES: updater,net,vector-render\n  MOBILE_FFI_FEATURES: vector-render,layout\n  DESKTOP_FFI_FEATURES: vector-render\njobs:\n  build:\n    steps:\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-offline.cdx.json\n          forbidden-crates: rustls-rustcrypto\n",
    );
    let errs = adr_sync::check_adr_0005_tls_release_policy(&root);
    assert!(
        errs.iter()
            .any(|e| e.contains("DESKTOP_FEATURES") && e.contains("ADR 0005")),
        "expected DESKTOP_FEATURES net violation, got: {errs:?}"
    );
    assert!(
        errs.iter()
            .any(|e| e.contains("rustls-pq-rustcrypto") && e.contains("ADR 0005")),
        "expected rustls-pq-rustcrypto offline SBOM violation, got: {errs:?}"
    );
}

