use super::governance::*;
use super::parity::*;
use super::truth_guards::*;
use super::*;
use crate::compliance_sync::{check_markdown_readability, count_pr_citations, is_badge_line};

#[test]
fn parses_badge_and_pr_citations() {
    assert!(is_badge_line(
        "[![CI](https://example.com/ci.svg)](https://example.com/ci)"
    ));
    assert!(!is_badge_line("Regular text line"));
    assert_eq!(count_pr_citations("Merged in PR #10 and pr #248."), 2);
    assert_eq!(count_pr_citations("Not a APR #10 match."), 0);
}

#[test]
fn extracts_macro_calls_with_nested_parens() {
    let src = r#"fn main() { println!("hello ({})", foo(1)); eprintln!("Phase 1"); }"#;
    let calls = extract_macro_calls(src, "println");
    assert_eq!(calls.len(), 1);
    assert!(calls[0].1.contains("foo(1)"));
    assert!(contains_phase_1("Starting Phase 1 shell"));
    assert!(!contains_phase_1("Phase 10"));
}

#[test]
fn validates_keywords_and_categories() {
    assert!(is_valid_keyword("pure-rust"));
    assert!(!is_valid_keyword("-bad"));
    assert!(is_valid_category("web-programming::http-client"));
    assert!(!is_valid_category("Invalid_Cat"));
}

#[test]
fn contributor_funnel_drift_guard_passes_for_aligned_fixtures() {
    let contributing = r#"
# Contributing
Use `rust-toolchain.toml` (`1.100.1`).
```bash
git clone https://github.com/emilk/egui.git
git clone https://github.com/gfx-rs/wgpu.git
git clone https://github.com/rust-windowing/winit.git
```
"#;
    let issue_config = r#"
blank_issues_enabled: false
contact_links:
  - name: GitHub Discussions
    url: https://github.com/Gui100000/Rust-browser/discussions
    about: Ask questions in Discussions.
"#;
    let support = r#"
| **General questions** | Ask in [GitHub Discussions](https://github.com/Gui100000/Rust-browser/discussions). |
"#;
    let mut errors = Vec::new();
    validate_contributor_funnel_docs(contributing, issue_config, support, &mut errors);
    assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
}

#[test]
fn contributor_funnel_drift_guard_allows_no_discussions_when_blank_issues_enabled() {
    let contributing = "Use `rust-toolchain.toml`.\n";
    let issue_config = "blank_issues_enabled: true\n";
    let support =
        "Ask in [GitHub Discussions](https://github.com/Gui100000/Rust-browser/discussions).\n";
    let mut errors = Vec::new();
    validate_contributor_funnel_docs(contributing, issue_config, support, &mut errors);
    assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
}

#[test]
fn contributor_funnel_drift_guard_catches_all_regressions() {
    let contributing = r#"
```bash
rustup toolchain install stable --component clippy
rustup default stable
git clone https://github.com/iced-rs/iced.git
```
"#;
    let issue_config = r#"
blank_issues_enabled: false
contact_links:
  - name: Support
    url: https://github.com/Gui100000/Rust-browser/blob/main/SUPPORT.md
    about: Read SUPPORT.md.
"#;
    let support = r#"
| **General questions** | Use [GitHub Discussions](https://github.com/Gui100000/Rust-browser/discussions) (if enabled). |
"#;
    let mut errors = Vec::new();
    validate_contributor_funnel_docs(contributing, issue_config, support, &mut errors);
    assert_eq!(errors.len(), 5, "expected 5 errors, got: {errors:?}");
    assert!(
        errors
            .iter()
            .any(|e| e.contains("CONTRIBUTING.md") && e.contains("rust-toolchain.toml"))
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("CONTRIBUTING.md") && e.contains("iced-rs/iced"))
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("config.yml") && e.contains("blank_issues_enabled: false"))
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("SUPPORT.md") && e.contains("(if enabled)"))
    );
}

#[test]
fn changelog_readability_enforces_500_char_limit_without_pr_cap() {
    let long_line = format!("- {}", "a".repeat(505));
    let ok_many_prs = "- Summarizes PR #1, PR #2, PR #3, and PR #4.\n";
    let mut errors = Vec::new();
    check_markdown_readability("CHANGELOG.md", ok_many_prs, false, &mut errors);
    assert!(errors.is_empty(), "expected no errors, got: {errors:?}");

    check_markdown_readability("CHANGELOG.md", &long_line, false, &mut errors);
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("CHANGELOG.md:1") && errors[0].contains("500"));
}

#[test]
fn changelog_freshness_catches_missing_header_marker_and_pr_drift() {
    let no_git_dir = std::env::temp_dir().join("repo_tool_no_git_dir_fixture");
    let missing_header = "# Changelog\n\n## [Unreleased]\n\n- PR #386 (`2ac0fcdd`)\n";
    let mut errors = Vec::new();
    validate_changelog_freshness(
        &no_git_dir,
        missing_header,
        Some(386),
        DocsSyncOptions::default(),
        &mut errors,
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("CHANGELOG.md") && e.contains("## [Unreleased]")),
        "expected missing header marker error, got: {errors:?}"
    );

    let drifted = "# Changelog\n\n> Summary through PR #350 (`2ac0fcdd`).\n\n## [Unreleased]\n";
    let mut drift_errors = Vec::new();
    validate_changelog_freshness(
        &no_git_dir,
        drifted,
        Some(386),
        DocsSyncOptions {
            max_commit_lag: 3,
            require_git_history: false,
        },
        &mut drift_errors,
    );
    assert!(
        drift_errors
            .iter()
            .any(|e| e.contains("PR #350") && e.contains("PR #386")),
        "expected PR drift error, got: {drift_errors:?}"
    );
}

#[test]
fn git_milestone_lag_respects_require_git_history_and_custom_max_lag() {
    let base = std::env::temp_dir().join(format!(
        "repo_tool_git_lag_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let origin = base.join("origin");
    let shallow = base.join("shallow");
    let _ = fs::create_dir_all(&origin);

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
    run_git(&origin, &["config", "user.name", "Test"]);
    fs::write(origin.join("a.txt"), "1\n").unwrap();
    run_git(&origin, &["add", "."]);
    run_git(&origin, &["commit", "-m", "c1"]);
    let first_sha = run_git(&origin, &["rev-parse", "--short=8", "HEAD"]);

    for n in 2..=5 {
        fs::write(origin.join("a.txt"), format!("{n}\n")).unwrap();
        run_git(&origin, &["add", "."]);
        run_git(&origin, &["commit", "-m", &format!("c{n}")]);
    }

    // Full repo: lag is 4 commits -> fails with max_commit_lag=3, passes with max_commit_lag=4
    let mut errs_default = Vec::new();
    check_git_milestone_lag(
        &origin,
        "`CHANGELOG.md`",
        "10",
        &first_sha,
        DocsSyncOptions {
            max_commit_lag: 3,
            require_git_history: true,
        },
        &mut errs_default,
    );
    assert!(
        errs_default
            .iter()
            .any(|e| e.contains("lags HEAD by 4 commits")),
        "expected lag=4 failure, got: {errs_default:?}"
    );

    let mut errs_custom = Vec::new();
    check_git_milestone_lag(
        &origin,
        "`CHANGELOG.md`",
        "10",
        &first_sha,
        DocsSyncOptions {
            max_commit_lag: 4,
            require_git_history: true,
        },
        &mut errs_custom,
    );
    assert!(
        errs_custom.is_empty(),
        "expected lag=4 to pass with max_commit_lag=4, got: {errs_custom:?}"
    );

    // Shallow clone (depth 1) cannot see first_sha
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

    let mut errs_shallow_skip = Vec::new();
    check_git_milestone_lag(
        &shallow,
        "`CHANGELOG.md`",
        "10",
        &first_sha,
        DocsSyncOptions {
            max_commit_lag: 3,
            require_git_history: false,
        },
        &mut errs_shallow_skip,
    );
    assert!(
        errs_shallow_skip.is_empty(),
        "expected shallow clone without --require-git-history to skip, got: {errs_shallow_skip:?}"
    );

    let mut errs_shallow_req = Vec::new();
    check_git_milestone_lag(
        &shallow,
        "`CHANGELOG.md`",
        "10",
        &first_sha,
        DocsSyncOptions {
            max_commit_lag: 3,
            require_git_history: true,
        },
        &mut errs_shallow_req,
    );
    assert!(
        errs_shallow_req
            .iter()
            .any(|e| e.contains("shallow git clone") && e.contains("fetch-depth: 0")),
        "expected shallow clone with --require-git-history to fail, got: {errs_shallow_req:?}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn extract_pub_mod_names_ignores_pub_crate_and_cfg_test_but_keeps_following_pub_mods() {
    let src = r#"
//! Crate docs
#![forbid(unsafe_code)]

pub mod alpha;
pub(crate) mod governance_core;
pub(super) mod internal_helper;
#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
pub mod desktop_host;
#[cfg(test)]
mod tests;
pub mod tls_policy;
#[cfg(test)]
pub mod test_only_mod;
#[cfg(test)]
mod inline_tests {
    pub mod nested_ignored;
}
pub mod omega;
"#;
    let mods = extract_pub_mod_names(src);
    let expected: BTreeSet<String> = ["alpha", "desktop_host", "tls_policy", "omega"]
        .into_iter()
        .map(str::to_string)
        .collect();
    assert_eq!(mods, expected);
}

#[test]
fn extract_c_abi_symbols_ignores_comments_and_captures_declarations() {
    let header = r#"
/**
 * Frees strings with browser_app_comment_only().
 */
// browser_app_line_comment_only()
int32_t browser_app_create(uint32_t host, BrowserAppHandle **out);
int32_t browser_app_destroy(BrowserAppHandle *handle);
int32_t browser_app_dispatch_accessibility_action(
    BrowserAppHandle *handle,
    uint64_t node_id
);
"#;
    let syms = extract_c_abi_symbols(header);
    let expected: BTreeSet<String> = [
        "browser_app_create",
        "browser_app_destroy",
        "browser_app_dispatch_accessibility_action",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(syms, expected);
}

#[test]
fn crate_readme_parity_passes_for_aligned_fixture() {
    let readme = r#"
# `example-crate`

Features: `net`, `wasmi`.
Modules: `backend`, `tls_policy`.
CLI: `--headless`, `--mcp-stdio`.
FFI: `browser_app_create`, `browser_app_destroy`.
"#;
    let features: BTreeSet<String> = ["net", "wasmi"].into_iter().map(str::to_string).collect();
    let pub_mods: BTreeSet<String> = ["backend", "tls_policy"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let cli_flags: BTreeSet<String> = ["--headless", "--mcp-stdio"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let ffi_symbols: BTreeSet<String> = ["browser_app_create", "browser_app_destroy"]
        .into_iter()
        .map(str::to_string)
        .collect();

    let mut errors = Vec::new();
    validate_crate_readme_parity(
        "example-crate",
        "crates/example-crate/README.md",
        readme,
        &features,
        &pub_mods,
        &cli_flags,
        &ffi_symbols,
        &mut errors,
    );
    assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
}

#[test]
fn crate_readme_parity_catches_missing_feature_pub_mod_cli_flag_and_ffi_symbol() {
    let readme = "# `example-crate`\n\nOnly documents `net` and `backend`.\n";
    let features: BTreeSet<String> = ["net", "wasmi"].into_iter().map(str::to_string).collect();
    let pub_mods: BTreeSet<String> = ["backend", "tls_policy"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let cli_flags: BTreeSet<String> = ["--headless"].into_iter().map(str::to_string).collect();
    let ffi_symbols: BTreeSet<String> = ["browser_app_edit_captured_media_json"]
        .into_iter()
        .map(str::to_string)
        .collect();

    let mut errors = Vec::new();
    validate_crate_readme_parity(
        "example-crate",
        "crates/example-crate/README.md",
        readme,
        &features,
        &pub_mods,
        &cli_flags,
        &ffi_symbols,
        &mut errors,
    );
    assert_eq!(errors.len(), 4, "expected 4 errors, got: {errors:?}");
    assert!(
        errors
            .iter()
            .any(|e| e.contains("example-crate") && e.contains("wasmi"))
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("example-crate") && e.contains("tls_policy"))
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("example-crate") && e.contains("--headless"))
    );
    assert!(errors.iter().any(|e| {
        e.contains("example-crate") && e.contains("browser_app_edit_captured_media_json")
    }));
}

#[test]
fn llms_txt_sync_passes_for_aligned_fixture() {
    let llms = "\
# Rust-browser

Strict 2-crate workspace on `main`.

- [Web Compat](./docs/pure-rust-web-compatibility.md)
- [DevContainer](./.devcontainer/devcontainer.json)
- [ADR 0001](./docs/adr/0001-pure-rust-workspace-boundaries.md)
- [GitHub Automation](./docs/github-automation.md): `ci.yml`, `devcontainer-ci.yml`, `docs.yml`.
- [browser-core](./crates/browser-core/README.md)
- [web-engine](./crates/web-engine/README.md)
";
    let crates = vec!["browser-core".to_string(), "web-engine".to_string()];
    let adrs = vec!["docs/adr/0001-pure-rust-workspace-boundaries.md".to_string()];
    let workflows = vec![
        "ci.yml".to_string(),
        "devcontainer-ci.yml".to_string(),
        "docs.yml".to_string(),
    ];
    let cli_flags = BTreeSet::new();
    let mut errors = Vec::new();
    validate_llms_txt_sync(
        llms,
        crates.len(),
        &crates,
        &adrs,
        &workflows,
        &cli_flags,
        &mut errors,
    );
    assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
}

#[test]
fn llms_txt_sync_catches_missing_links_workflows_and_stale_claims() {
    let llms = "\
# Rust-browser

Strict 8-crate workspace; concrete network transports and live GPU/GUI chrome remain planned behind clean traits.

- [GitHub Automation](./docs/github-automation.md): `devcontainer-ci.yml`, `docs.yml`.
- [browser-core](./crates/browser-core/README.md)
";
    let crates = vec!["browser-core".to_string(), "web-engine".to_string()];
    let adrs = vec![
        "docs/adr/0001-pure-rust-workspace-boundaries.md".to_string(),
        "docs/adr/0006-live-transport-and-orchestrator-contract.md".to_string(),
    ];
    let workflows = vec![
        "ci.yml".to_string(),
        "devcontainer-ci.yml".to_string(),
        "docs.yml".to_string(),
    ];
    let cli_flags = BTreeSet::new();
    let mut errors = Vec::new();
    validate_llms_txt_sync(
        llms,
        crates.len(),
        &crates,
        &adrs,
        &workflows,
        &cli_flags,
        &mut errors,
    );

    assert!(
        errors.iter().any(|e| e.contains("8-crate")),
        "expected stale crate count error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("crates/web-engine/README.md")),
        "expected missing crate link error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("docs/pure-rust-web-compatibility.md")),
        "expected missing web-compatibility link error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains(".devcontainer/devcontainer.json")),
        "expected missing devcontainer link error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("docs/adr/0001-pure-rust-workspace-boundaries.md")),
        "expected missing ADR 0001 link error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("docs/adr/0006-live-transport-and-orchestrator-contract.md")),
        "expected missing ADR 0006 link error, got: {errors:?}"
    );
    assert!(
        errors.iter().any(|e| e.contains("`ci.yml`")),
        "expected missing ci.yml error (must not match devcontainer-ci.yml), got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("concrete network transports")),
        "expected stale network transports claim error, got: {errors:?}"
    );
    assert!(
        errors.iter().any(|e| e.contains("live gpu/gui chrome")),
        "expected stale GPU/GUI chrome claim error, got: {errors:?}"
    );
}

#[test]
fn llms_txt_directory_scanners_ignore_non_yaml_and_template_files() {
    let base = std::env::temp_dir().join(format!(
        "repo_tool_llms_scan_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let adr_dir = base.join("docs/adr");
    let wf_dir = base.join(".github/workflows");
    fs::create_dir_all(&adr_dir).unwrap();
    fs::create_dir_all(&wf_dir).unwrap();
    fs::create_dir_all(wf_dir.join("nested.yml")).unwrap();

    fs::write(adr_dir.join("template.md"), "# template\n").unwrap();
    fs::write(adr_dir.join("0001-first.md"), "# 1\n").unwrap();
    fs::write(adr_dir.join("0002-second.md"), "# 2\n").unwrap();
    fs::write(adr_dir.join("notes.txt"), "ignore\n").unwrap();

    fs::write(wf_dir.join("ci.yml"), "name: CI\n").unwrap();
    fs::write(wf_dir.join("docs.yaml"), "name: Docs\n").unwrap();
    fs::write(wf_dir.join("README.md"), "ignore\n").unwrap();

    assert_eq!(
        collect_adr_rel_paths(&base),
        vec![
            "docs/adr/0001-first.md".to_string(),
            "docs/adr/0002-second.md".to_string(),
        ]
    );
    assert_eq!(
        collect_workflow_filenames(&base),
        vec!["ci.yml".to_string(), "docs.yaml".to_string()]
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn check_doc_readability_discovers_top_level_docs_and_skips_adr_subdirs() {
    let base = std::env::temp_dir().join(format!(
        "repo_tool_doc_readability_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let docs_dir = base.join("docs");
    let adr_dir = docs_dir.join("adr");
    fs::create_dir_all(&adr_dir).unwrap();

    fs::write(base.join("AGENTS.md"), "# Agents\nConcise.\n").unwrap();
    fs::write(base.join("CONTRIBUTING.md"), "# Contributing\nConcise.\n").unwrap();
    fs::write(
        base.join("CHANGELOG.md"),
        "# Changelog\n- Entry (PR #1, PR #2, PR #3, PR #4).\n",
    )
    .unwrap();
    fs::write(base.join("llms.txt"), "# Rust-browser\nConcise.\n").unwrap();
    fs::write(docs_dir.join("roadmap.md"), "# Roadmap\nConcise.\n").unwrap();

    // Top-level docs/*.md guide with an over-length line and 3 PR citations should fail.
    let long_line = "x".repeat(crate::compliance_sync::MAX_DOC_LINE_CHARS + 1);
    fs::write(
        docs_dir.join("new-guide.md"),
        format!("# New Guide\n{long_line}\nRefs: PR #10, PR #11, PR #12.\n"),
    )
    .unwrap();

    // Historical ADR under docs/adr/*.md should NOT be checked by top-level docs/*.md scan.
    fs::write(
        adr_dir.join("0001-historical.md"),
        format!("# ADR\n{long_line}\nRefs: PR #1, PR #2, PR #3, PR #4.\n"),
    )
    .unwrap();

    let mut errors = Vec::new();
    check_doc_readability(&base, "# README\nConcise.\n", &mut errors);

    assert!(
        errors
            .iter()
            .any(|e| e.contains("docs/new-guide.md:2") && e.contains("exceeds max line length")),
        "expected over-length error for docs/new-guide.md, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("docs/new-guide.md") && e.contains("inline `PR #NNN` citations")),
        "expected PR citation error for docs/new-guide.md, got: {errors:?}"
    );
    assert!(
        !errors.iter().any(|e| e.contains("docs/adr/")),
        "docs/adr/*.md must be excluded from top-level docs/*.md scan, got: {errors:?}"
    );
    assert!(
        !errors.iter().any(|e| e.starts_with("`CHANGELOG.md")),
        "CHANGELOG.md should allow >2 PR citations when lines stay <= 500 chars, got: {errors:?}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn check_doc_readability_rejects_overlength_line_in_changelog() {
    let base = std::env::temp_dir().join(format!(
        "repo_tool_changelog_len_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let docs_dir = base.join("docs");
    fs::create_dir_all(&docs_dir).unwrap();

    fs::write(base.join("AGENTS.md"), "# Agents\nConcise.\n").unwrap();
    fs::write(base.join("CONTRIBUTING.md"), "# Contributing\nConcise.\n").unwrap();
    fs::write(base.join("llms.txt"), "# Rust-browser\nConcise.\n").unwrap();
    fs::write(docs_dir.join("roadmap.md"), "# Roadmap\nConcise.\n").unwrap();

    let long_changelog = format!("# Changelog\n- {} (PR #1, PR #2, PR #3)\n", "a".repeat(510));
    fs::write(base.join("CHANGELOG.md"), long_changelog).unwrap();

    let mut errors = Vec::new();
    check_doc_readability(&base, "# README\nConcise.\n", &mut errors);

    assert!(
        errors
            .iter()
            .any(|e| e.contains("CHANGELOG.md:2") && e.contains("exceeds max line length")),
        "expected over-length line error for CHANGELOG.md, got: {errors:?}"
    );
    assert!(
        !errors
            .iter()
            .any(|e| e.contains("CHANGELOG.md") && e.contains("inline `PR #NNN` citations")),
        "CHANGELOG.md must not enforce PR citation cap, got: {errors:?}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn readme_license_badge_passes_when_matching_cargo_toml() {
    let readme = "# Rust-browser\n[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)\n";
    let mut errors = Vec::new();
    validate_readme_license_badge(readme, "MIT", &mut errors);
    assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
}

#[test]
fn readme_license_badge_catches_mismatch_and_missing_badge() {
    let dual_badge = "# Rust-browser\n[![License: MIT / Apache-2.0](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-blue.svg)](./LICENSE)\n";
    let mut errors = Vec::new();
    validate_readme_license_badge(dual_badge, "MIT", &mut errors);
    assert!(
        errors.iter().any(|e| {
            e.contains("README.md:2") && e.contains("MIT / Apache-2.0") && e.contains("MIT")
        }),
        "expected license mismatch error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("badge URL references Apache")),
        "expected Apache URL error, got: {errors:?}"
    );

    let mut missing_errors = Vec::new();
    validate_readme_license_badge(
        "# Rust-browser\nNo badge here.\n",
        "MIT",
        &mut missing_errors,
    );
    assert!(
        missing_errors
            .iter()
            .any(|e| e.contains("missing a License badge")),
        "expected missing badge error, got: {missing_errors:?}"
    );
}

#[test]
fn readme_duplicate_cli_examples_passes_for_distinct_commands_and_separate_blocks() {
    let readme = r#"
```bash
cargo run -p browser-app -- --mcp-stdio
```

```bash
cargo run -p browser-app -- --mcp-stdio
cargo run -p browser-app -- --version
cargo run -p browser-app --features updater,net -- --check-update --update-channel stable
```
"#;
    let mut errors = Vec::new();
    validate_readme_no_duplicate_cli_examples(readme, &mut errors);
    assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
}

#[test]
fn readme_duplicate_cli_examples_catches_exact_and_reordered_feature_duplicates() {
    let readme = r#"
```bash
cargo run -p browser-app -- --version
cargo run -p browser-app --features updater,net -- --check-update --update-channel stable
cargo run -p browser-app -- --version
cargo run -p browser-app --features net,updater -- --check-update --update-channel stable
```
"#;
    let mut errors = Vec::new();
    validate_readme_no_duplicate_cli_examples(readme, &mut errors);
    assert_eq!(
        errors.len(),
        2,
        "expected 2 duplicate errors, got: {errors:?}"
    );
    assert!(errors.iter().any(|e| e.contains("--version")));
    assert!(errors.iter().any(|e| e.contains("--check-update")));
}

fn sample_feature_specs() -> BTreeMap<String, CrateFeatureSpec> {
    let mut map = BTreeMap::new();
    map.insert(
        "browser-app".to_string(),
        CrateFeatureSpec {
            default_features: ["desktop-profiles", "persistence"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            all_features: ["desktop-profiles", "persistence", "net", "gui-wgpu"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        },
    );
    map.insert(
        "browser-app-ffi".to_string(),
        CrateFeatureSpec {
            default_features: BTreeSet::new(),
            all_features: ["desktop-profiles", "net"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        },
    );
    map
}

#[test]
fn cross_device_feature_matrix_passes_when_all_features_match() {
    let md = r#"
- **Android APK Shell (`android/`):** Implemented on `main`.

| Crate | Default Features | Feature Gate(s) | Behavior |
| --- | --- | --- | --- |
| [`browser-app`](../crates/browser-app/Cargo.toml) | `["desktop-profiles", "persistence"]` | `desktop-profiles`, `persistence`, `net`, `gui-wgpu` | Portable |
| [`browser-app-ffi`](../crates/browser-app-ffi/Cargo.toml) | `[]` | `desktop-profiles`, `net` | C-ABI |
"#;
    let mut errors = Vec::new();
    validate_cross_device_feature_matrix(md, &sample_feature_specs(), true, &mut errors);
    assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
}

#[test]
fn cross_device_feature_matrix_catches_missing_default_optional_and_android_deferral() {
    let md = r#"
- **Planned Mobile Host SDK Packaging:** Full Android (Kotlin/JNI AAR) and iOS (Swift/XCFramework) host shell packaging remains deferred to Phase 5.

| Crate | Default Features | Feature Gate(s) | Behavior |
| --- | --- | --- | --- |
| [`browser-app`](../crates/browser-app/Cargo.toml) | `["desktop-profiles", "stale-feat"]` | `desktop-profiles`, `persistence` | Portable |
"#;
    let mut errors = Vec::new();
    validate_cross_device_feature_matrix(md, &sample_feature_specs(), true, &mut errors);
    assert!(
        errors.iter().any(|e| {
            e.contains("browser-app")
                && e.contains("missing=[\"persistence\"]")
                && e.contains("extra=[\"stale-feat\"]")
        }),
        "expected default features drift error, got: {errors:?}"
    );
    assert!(
        errors.iter().any(|e| {
            e.contains("browser-app")
                && e.contains("missing Cargo feature(s)")
                && e.contains("gui-wgpu")
                && e.contains("net")
        }),
        "expected missing optional features error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("missing a row for `browser-app-ffi`")),
        "expected missing row error for browser-app-ffi, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("stale Android deferral claim")),
        "expected stale Android deferral error, got: {errors:?}"
    );
}

#[test]
fn capability_truth_invariants_pass_when_docs_align_with_manifests() {
    let security = "Opt-in `web-engine/net` HTTP/HTTPS and `epaint_default_fonts` scoped in `deny.toml`.\nSee `THIRD_PARTY_LICENSES.md` (`697` third-party crates).\n";
    let arch = "Opt-in `gui-wgpu` uses `egui 0.38` with `default_fonts`.\n";
    let llms = "Opt-in `net` HTTP/HTTPS and `gui-wgpu` desktop host are implemented on `main`.\n";
    let changelog = "Enforced `THIRD_PARTY_LICENSES.md` freshness checks in CI.\n";
    let readme = "Complete inventory in `THIRD_PARTY_LICENSES.md`.\n";

    let mut errors = Vec::new();
    validate_capability_truth_invariants(
        true,
        true,
        true,
        Some(697),
        security,
        arch,
        llms,
        changelog,
        readme,
        &mut errors,
    );
    assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
    assert_eq!(
        parse_third_party_licenses_crate_count("- **Total Third-Party Crates:** `697`\n"),
        Some(697)
    );
}

#[test]
fn capability_truth_invariants_catch_default_fonts_net_gui_and_third_party_count_drift() {
    let security = "No outbound network transport is implemented.\nRemoved egui `default_fonts`.\nAudited 653 third-party crates.\n";
    let arch = "`egui 0.38` runs without `default_fonts`.\n";
    let llms = "Concrete network transports and live GPU/GUI chrome remain planned.\n";
    let changelog = "Freshness checks (653 third-party crates) in CI.\n";
    let readme = "# README\n";

    let mut errors = Vec::new();
    validate_capability_truth_invariants(
        true,
        true,
        true,
        Some(697),
        security,
        arch,
        llms,
        changelog,
        readme,
        &mut errors,
    );
    assert!(
        errors.iter().any(|e| {
            e.contains("docs/security.md:1") && e.contains("no outbound network transport")
        }),
        "expected outbound HTTP drift error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("docs/security.md:2") && e.contains("default_fonts")),
        "expected security.md default_fonts error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("docs/architecture.md:1") && e.contains("default_fonts")),
        "expected architecture.md default_fonts error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("llms.txt:1") && e.contains("concrete network transports")),
        "expected llms.txt net error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("llms.txt:1") && e.contains("live gpu/gui chrome")),
        "expected llms.txt gui-wgpu error, got: {errors:?}"
    );
    assert!(
        errors.iter().any(|e| {
            e.contains("docs/security.md:3")
                && e.contains("653 third-party crates")
                && e.contains("697")
        }),
        "expected security.md third-party count error, got: {errors:?}"
    );
    assert!(
        errors.iter().any(|e| {
            e.contains("CHANGELOG.md:1")
                && e.contains("653 third-party crates")
                && e.contains("697")
        }),
        "expected CHANGELOG.md third-party count error, got: {errors:?}"
    );
}

#[test]
fn invalid_milestone_phase_sha_fails_in_non_shallow_repo_even_without_require_git_history() {
    let base = std::env::temp_dir().join(format!(
        "repo_tool_nonshallow_bad_sha_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&base).unwrap();

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&base)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);
    fs::write(base.join("a.txt"), "1\n").unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "initial"]);

    let mut errors = Vec::new();
    check_git_milestone_lag(
        &base,
        "`repo-state.json`",
        "540",
        "deadbeef",
        DocsSyncOptions {
            max_commit_lag: 15,
            require_git_history: false,
        },
        &mut errors,
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("deadbeef") && e.contains("not found in git history")),
        "expected invalid SHA in full clone to fail even when require_git_history=false, got: {errors:?}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr_0001_dependency_drift_against_cargo_metadata_fails() {
    let base = std::env::temp_dir().join(format!(
        "repo_tool_adr0001_meta_drift_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(base.join("docs/adr")).unwrap();
    fs::write(
        base.join("docs/adr/0001-pure-rust-workspace-boundaries.md"),
        r#"# ADR 0001

- `crates/browser-core` — Leaf crate.
- `crates/web-engine` (depends on `browser-core`) — Drifted dep edge!
"#,
    )
    .unwrap();

    let mut metadata_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    metadata_deps.insert("browser-core".to_string(), Vec::new());
    metadata_deps.insert("web-engine".to_string(), Vec::new());

    let errors =
        crate::audit::adr_sync::check_adr_0001_deps_against_metadata(&base, &metadata_deps);
    assert!(
        errors.iter().any(|e| {
            e.contains("ADR 0001 dependency drift")
                && e.contains("crates/web-engine")
                && e.contains("cargo metadata")
        }),
        "expected ADR 0001 dependency drift error, got: {errors:?}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn changelog_headings_validator_catches_missing_and_nonstandard_headings() {
    let valid =
        "# Changelog\n\n## [Unreleased]\n\n### Added\n\n- Feature.\n\n### Fixed\n\n- Bug.\n";
    let mut ok_errors = Vec::new();
    validate_changelog_headings(valid, &mut ok_errors);
    assert!(
        ok_errors.is_empty(),
        "expected valid headings to pass, got: {ok_errors:?}"
    );

    let invalid = "# Notes\n\n## Release 1\n\n### Miscellaneous\n\n- Stuff.\n";
    let mut bad_errors = Vec::new();
    validate_changelog_headings(invalid, &mut bad_errors);
    assert!(
        bad_errors
            .iter()
            .any(|e| e.contains("missing top-level `# Changelog`")),
        "expected missing title error, got: {bad_errors:?}"
    );
    assert!(
        bad_errors
            .iter()
            .any(|e| e.contains("missing required `## [Unreleased]`")),
        "expected missing Unreleased error, got: {bad_errors:?}"
    );
    assert!(
        bad_errors
            .iter()
            .any(|e| e.contains("non-standard Keep-a-Changelog subsection `### Miscellaneous`")),
        "expected non-standard subsection error, got: {bad_errors:?}"
    );
}

#[test]
fn workflow_doc_parity_passes_when_all_workflows_are_documented() {
    let automation_doc = "\
# GitHub Automation

### 1. `ci.yml` — Workspace CI
### 2. `devcontainer-ci.yml` — DevContainer CI
### 3. `pr-check-control.yml` — PR Check Control
";
    let workflows = vec![
        "ci.yml".to_string(),
        "devcontainer-ci.yml".to_string(),
        "pr-check-control.yml".to_string(),
    ];
    let mut errors = Vec::new();
    validate_workflow_doc_parity(automation_doc, &workflows, &mut errors);
    assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
}

#[test]
fn workflow_doc_parity_flags_missing_workflows_with_token_boundaries() {
    let automation_doc = "\
# GitHub Automation

### 1. `devcontainer-ci.yml` — DevContainer CI
";
    let workflows = vec![
        "ci.yml".to_string(),
        "devcontainer-ci.yml".to_string(),
        "pr-check-control.yml".to_string(),
    ];
    let mut errors = Vec::new();
    validate_workflow_doc_parity(automation_doc, &workflows, &mut errors);
    assert_eq!(errors.len(), 2, "expected 2 errors, got: {errors:?}");
    assert!(
        errors.iter().any(|e| {
            e.contains("docs/github-automation.md")
                && e.contains("`ci.yml`")
                && e.contains("does not document")
        }),
        "expected missing ci.yml error (must not match devcontainer-ci.yml), got: {errors:?}"
    );
    assert!(
        errors.iter().any(|e| {
            e.contains("docs/github-automation.md") && e.contains("`pr-check-control.yml`")
        }),
        "expected missing pr-check-control.yml error, got: {errors:?}"
    );
}

#[test]
fn llms_txt_automation_parity_catches_missing_doc_link_and_stale_workflow_counts() {
    let llms_bad = "\
# Rust-browser

Strict 2-crate workspace with 18 workflows, 15 GitHub Actions workflows, and a 19-workflow suite.

- [Web Compat](./docs/pure-rust-web-compatibility.md)
- [DevContainer](./.devcontainer/devcontainer.json)
- [ADR 0001](./docs/adr/0001-pure-rust-workspace-boundaries.md)
- Workflows: `ci.yml`, `devcontainer-ci.yml`, `docs.yml`.
- [browser-core](./crates/browser-core/README.md)
- [web-engine](./crates/web-engine/README.md)
";
    let crates = vec!["browser-core".to_string(), "web-engine".to_string()];
    let adrs = vec!["docs/adr/0001-pure-rust-workspace-boundaries.md".to_string()];
    let workflows = vec![
        "ci.yml".to_string(),
        "devcontainer-ci.yml".to_string(),
        "docs.yml".to_string(),
    ];
    let cli_flags = BTreeSet::new();
    let mut errors = Vec::new();
    validate_llms_txt_sync(
        llms_bad,
        crates.len(),
        &crates,
        &adrs,
        &workflows,
        &cli_flags,
        &mut errors,
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("docs/github-automation.md")
                && e.contains("missing a Markdown link")),
        "expected missing docs/github-automation.md link error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("stale workflow count") && e.contains("18 workflows")),
        "expected stale `18 workflows` error, got: {errors:?}"
    );
    assert!(
        errors.iter().any(|e| {
            e.contains("stale workflow count") && e.contains("15 GitHub Actions workflows")
        }),
        "expected stale `15 GitHub Actions workflows` error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("stale workflow count") && e.contains("19-workflow")),
        "expected stale `19-workflow` error, got: {errors:?}"
    );

    // Exact workflow count and fenced-code counts should pass cleanly.
    let llms_ok = "\
# Rust-browser

Strict 2-crate workspace with 3 active workflows.

```text
example 99 workflows inside fence ignored
```

- [Web Compat](./docs/pure-rust-web-compatibility.md)
- [GitHub Automation](./docs/github-automation.md): `ci.yml`, `devcontainer-ci.yml`, `docs.yml`.
- [DevContainer](./.devcontainer/devcontainer.json)
- [ADR 0001](./docs/adr/0001-pure-rust-workspace-boundaries.md)
- [browser-core](./crates/browser-core/README.md)
- [web-engine](./crates/web-engine/README.md)
";
    let mut ok_errors = Vec::new();
    validate_llms_txt_sync(
        llms_ok,
        crates.len(),
        &crates,
        &adrs,
        &workflows,
        &cli_flags,
        &mut ok_errors,
    );
    assert!(
        ok_errors.is_empty(),
        "expected exact workflow count and fenced counts to pass, got: {ok_errors:?}"
    );
}

#[test]
fn latest_merged_pr_field_validator_enforces_positive_integer_matching_milestone() {
    use crate::audit::watermarks::validate_latest_merged_pr_field;

    let ok_manifest = parse_json(r#"{"latest_merged_pr": 560}"#).unwrap();
    let mut ok_errors = Vec::new();
    let ok_val = validate_latest_merged_pr_field(&ok_manifest, "560", "62c034ae", &mut ok_errors);
    assert_eq!(ok_val, Some(560));
    assert!(
        ok_errors.is_empty(),
        "expected no errors, got: {ok_errors:?}"
    );

    let missing_manifest = parse_json(r#"{}"#).unwrap();
    let mut missing_errors = Vec::new();
    let missing_val =
        validate_latest_merged_pr_field(&missing_manifest, "560", "62c034ae", &mut missing_errors);
    assert_eq!(missing_val, None);
    assert!(
        missing_errors
            .iter()
            .any(|e| e.contains("latest_merged_pr") && e.contains("positive integer")),
        "expected missing latest_merged_pr error, got: {missing_errors:?}"
    );

    let zero_manifest = parse_json(r#"{"latest_merged_pr": 0}"#).unwrap();
    let mut zero_errors = Vec::new();
    let zero_val =
        validate_latest_merged_pr_field(&zero_manifest, "560", "62c034ae", &mut zero_errors);
    assert_eq!(zero_val, None);
    assert!(
        zero_errors
            .iter()
            .any(|e| e.contains("latest_merged_pr") && e.contains("positive integer")),
        "expected zero latest_merged_pr error, got: {zero_errors:?}"
    );

    let mismatch_manifest = parse_json(r#"{"latest_merged_pr": 548}"#).unwrap();
    let mut mismatch_errors = Vec::new();
    let mismatch_val = validate_latest_merged_pr_field(
        &mismatch_manifest,
        "560",
        "62c034ae",
        &mut mismatch_errors,
    );
    assert_eq!(mismatch_val, Some(548));
    assert!(
        mismatch_errors
            .iter()
            .any(|e| e.contains("548") && e.contains("PR #560")),
        "expected mismatch error, got: {mismatch_errors:?}"
    );
}

#[test]
fn readme_prerelease_tag_parity_accepts_aligned_manifest_tags() {
    let manifest = r#"{
  "version": "0.1.0-pre.2",
  "windows": { "enabled": true, "tag": "v0.1.0-pre.2-windows" },
  "android": { "enabled": true, "tag": "v0.1.0-pre.2-android" }
}"#;
    let readme = "> **Pre-Built Downloads:** [Windows](https://github.com/Gui100000/Rust-browser/releases/tag/v0.1.0-pre.2-windows) or [Android](https://github.com/Gui100000/Rust-browser/releases/tag/v0.1.0-pre.2-android) on [GitHub Releases](https://github.com/Gui100000/Rust-browser/releases).\n";

    let mut errors = Vec::new();
    validate_readme_prerelease_tags(readme, manifest, &mut errors);
    assert!(
        errors.is_empty(),
        "expected aligned prerelease tags to pass, got: {errors:?}"
    );
}

#[test]
fn readme_prerelease_tag_parity_rejects_stale_and_missing_tags() {
    let manifest = r#"{
  "version": "0.1.0-pre.2",
  "windows": { "enabled": true, "tag": "v0.1.0-pre.2-windows" },
  "android": { "enabled": true, "tag": "v0.1.0-pre.2-android" }
}"#;

    let stale_readme = "> [Windows](https://github.com/Gui100000/Rust-browser/releases/tag/v0.1.0-pre.3-windows) and [Android](https://github.com/Gui100000/Rust-browser/releases/tag/v0.1.0-pre.3-android)\n";
    let mut stale_errors = Vec::new();
    validate_readme_prerelease_tags(stale_readme, manifest, &mut stale_errors);
    assert!(
        stale_errors
            .iter()
            .any(|e| e.contains("stale prerelease tag") && e.contains("v0.1.0-pre.3-windows")),
        "expected stale Windows tag error, got: {stale_errors:?}"
    );
    assert!(
        stale_errors
            .iter()
            .any(|e| e.contains("stale prerelease tag") && e.contains("v0.1.0-pre.3-android")),
        "expected stale Android tag error, got: {stale_errors:?}"
    );
    assert!(
        stale_errors
            .iter()
            .any(|e| e.contains("missing a prerelease download link")
                && e.contains("v0.1.0-pre.2-windows")),
        "expected missing Windows tag error, got: {stale_errors:?}"
    );
    assert!(
        stale_errors
            .iter()
            .any(|e| e.contains("missing a prerelease download link")
                && e.contains("v0.1.0-pre.2-android")),
        "expected missing Android tag error, got: {stale_errors:?}"
    );

    let missing_android_readme = "> [Windows](https://github.com/Gui100000/Rust-browser/releases/tag/v0.1.0-pre.2-windows)\n";
    let mut missing_errors = Vec::new();
    validate_readme_prerelease_tags(missing_android_readme, manifest, &mut missing_errors);
    assert_eq!(
        missing_errors.len(),
        1,
        "expected exactly one missing Android tag error, got: {missing_errors:?}"
    );
    assert!(
        missing_errors[0].contains("v0.1.0-pre.2-android")
            && missing_errors[0].contains("`android`"),
        "unexpected error: {missing_errors:?}"
    );
}

#[test]
fn readme_prerelease_tag_parity_respects_disabled_platforms_and_fences() {
    let manifest = r#"{
  "version": "0.1.0-pre.2",
  "windows": { "enabled": true, "tag": "v0.1.0-pre.2-windows" },
  "android": { "enabled": false, "tag": "v0.1.0-pre.2-android" }
}"#;
    let readme = r#"
> [Windows](https://github.com/Gui100000/Rust-browser/releases/tag/v0.1.0-pre.2-windows)

```bash
curl -I https://github.com/Gui100000/Rust-browser/releases/tag/v0.1.0-pre.3-windows
```
~~~text
https://github.com/Gui100000/Rust-browser/releases/tag/v0.1.0-pre.2-android
~~~
"#;
    let mut errors = Vec::new();
    validate_readme_prerelease_tags(readme, manifest, &mut errors);
    assert!(
        errors.is_empty(),
        "expected disabled android platform and fenced examples to pass, got: {errors:?}"
    );

    let fenced_only_readme = r#"
```bash
curl -I https://github.com/Gui100000/Rust-browser/releases/tag/v0.1.0-pre.2-windows
```
"#;
    let mut fenced_only_errors = Vec::new();
    validate_readme_prerelease_tags(fenced_only_readme, manifest, &mut fenced_only_errors);
    assert!(
        fenced_only_errors
            .iter()
            .any(|e| e.contains("missing a prerelease download link")
                && e.contains("v0.1.0-pre.2-windows")),
        "expected tag only inside fenced code block to fail, got: {fenced_only_errors:?}"
    );
}

#[test]
fn readme_prerelease_tag_parity_reports_malformed_or_missing_manifest() {
    let mut malformed_errors = Vec::new();
    validate_readme_prerelease_tags("README", "{not-json", &mut malformed_errors);
    assert!(
        malformed_errors
            .iter()
            .any(|e| e.contains("Failed to parse `.github/prerelease-manifest.json`")),
        "expected malformed JSON error, got: {malformed_errors:?}"
    );

    let empty_tag_manifest = r#"{
  "version": "0.1.0-pre.2",
  "windows": { "enabled": true, "tag": "   " },
  "android": { "enabled": false, "tag": "" }
}"#;
    let mut empty_tag_errors = Vec::new();
    validate_readme_prerelease_tags("README", empty_tag_manifest, &mut empty_tag_errors);
    assert!(
        empty_tag_errors
            .iter()
            .any(|e| e.contains("missing a non-empty `windows.tag` string")),
        "expected empty windows.tag error, got: {empty_tag_errors:?}"
    );

    let mut missing_file_errors = Vec::new();
    check_readme_prerelease_tag_parity(
        Path::new("/nonexistent-repo-root-for-prerelease-check"),
        "README",
        &mut missing_file_errors,
    );
    assert!(
        missing_file_errors
            .iter()
            .any(|e| e.contains("Failed to read `.github/prerelease-manifest.json`")),
        "expected missing manifest file error, got: {missing_file_errors:?}"
    );
}

#[test]
fn llms_txt_sync_enforces_distinct_cli_flag_tokens_and_catches_missing_flags() {
    let crates = vec!["browser-core".to_string(), "web-engine".to_string()];
    let adrs = vec!["docs/adr/0001-pure-rust-workspace-boundaries.md".to_string()];
    let workflows = vec!["ci.yml".to_string()];
    let cli_flags: BTreeSet<String> = [
        "--gui",
        "--url",
        "--transport-trust-ceiling",
        "--experimental-pure-rust-tls",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    // `--url-foo` and `--my-url` must not satisfy `--url`, and omitted flags must fail.
    let llms_missing = "\
# Rust-browser

Strict 2-crate workspace on `main`.

- [Web Compat](./docs/pure-rust-web-compatibility.md)
- [GitHub Automation](./docs/github-automation.md): `ci.yml`.
- [DevContainer](./.devcontainer/devcontainer.json)
- [ADR 0001](./docs/adr/0001-pure-rust-workspace-boundaries.md)
- [browser-core](./crates/browser-core/README.md)
- [web-engine](./crates/web-engine/README.md)
- Flags: `--gui`, `--url-foo`, `--my-url`.
";
    let mut errors = Vec::new();
    validate_llms_txt_sync(
        llms_missing,
        crates.len(),
        &crates,
        &adrs,
        &workflows,
        &cli_flags,
        &mut errors,
    );
    assert!(
        errors.iter().any(|e| e.contains("missing desktop CLI flag")
            && e.contains("--url")
            && e.contains("--transport-trust-ceiling")
            && e.contains("--experimental-pure-rust-tls")),
        "expected missing CLI flags error (with distinct-token matching), got: {errors:?}"
    );
    assert!(
        !errors.iter().any(|e| e.contains("--gui")),
        "documented `--gui` flag must not be reported missing, got: {errors:?}"
    );

    let llms_ok = "\
# Rust-browser

Strict 2-crate workspace on `main`.

- [Web Compat](./docs/pure-rust-web-compatibility.md)
- [GitHub Automation](./docs/github-automation.md): `ci.yml`.
- [DevContainer](./.devcontainer/devcontainer.json)
- [ADR 0001](./docs/adr/0001-pure-rust-workspace-boundaries.md)
- [browser-core](./crates/browser-core/README.md)
- [web-engine](./crates/web-engine/README.md)
- Flags: `--gui`, `--url`, `--transport-trust-ceiling`, `--experimental-pure-rust-tls`.
";
    let mut ok_errors = Vec::new();
    validate_llms_txt_sync(
        llms_ok,
        crates.len(),
        &crates,
        &adrs,
        &workflows,
        &cli_flags,
        &mut ok_errors,
    );
    assert!(
        ok_errors.is_empty(),
        "expected all distinct CLI flags to pass, got: {ok_errors:?}"
    );
}

#[test]
fn llms_txt_sync_blocks_stale_rmcp_planned_phrasing_outside_code_fences() {
    let crates = vec!["browser-core".to_string(), "web-engine".to_string()];
    let adrs = vec!["docs/adr/0001-pure-rust-workspace-boundaries.md".to_string()];
    let workflows = vec!["ci.yml".to_string()];
    let cli_flags = BTreeSet::new();

    let llms_stale = "\
# Rust-browser

Strict 2-crate workspace on `main`.
**Planned:** Concrete `rmcp` transport (Phase 3).

- [Web Compat](./docs/pure-rust-web-compatibility.md)
- [GitHub Automation](./docs/github-automation.md): `ci.yml`.
- [DevContainer](./.devcontainer/devcontainer.json)
- [ADR 0001](./docs/adr/0001-pure-rust-workspace-boundaries.md)
- [browser-core](./crates/browser-core/README.md)
- [web-engine](./crates/web-engine/README.md)
";
    let mut stale_errors = Vec::new();
    validate_llms_txt_sync(
        llms_stale,
        crates.len(),
        &crates,
        &adrs,
        &workflows,
        &cli_flags,
        &mut stale_errors,
    );
    assert!(
        stale_errors
            .iter()
            .any(|e| e.contains("concrete `rmcp` transport")),
        "expected stale rmcp planned claim error, got: {stale_errors:?}"
    );

    let llms_fenced_and_merged = "\
# Rust-browser

Strict 2-crate workspace on `main` with opt-in `rmcp-transport` (`rmcp 3.16`).

```text
Historical example: Concrete `rmcp` transport (Phase 3) and rmcp planned
```

- [Web Compat](./docs/pure-rust-web-compatibility.md)
- [GitHub Automation](./docs/github-automation.md): `ci.yml`.
- [DevContainer](./.devcontainer/devcontainer.json)
- [ADR 0001](./docs/adr/0001-pure-rust-workspace-boundaries.md)
- [browser-core](./crates/browser-core/README.md)
- [web-engine](./crates/web-engine/README.md)
";
    let mut ok_errors = Vec::new();
    validate_llms_txt_sync(
        llms_fenced_and_merged,
        crates.len(),
        &crates,
        &adrs,
        &workflows,
        &cli_flags,
        &mut ok_errors,
    );
    assert!(
        ok_errors.is_empty(),
        "expected merged rmcp-transport phrasing and fenced stale examples to pass, got: {ok_errors:?}"
    );
}
