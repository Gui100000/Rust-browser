use super::self_test::TempDirGuard;
use super::*;
use crate::audit::check_issue_template_sync;

#[test]
fn audit_self_test_passes_against_live_repo() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("repo root")
        .to_path_buf();
    let manifest_path = repo_root.join("repo-state.json");
    assert_eq!(
        run_self_test(
            &repo_root,
            &manifest_path,
            crate::audit::DEFAULT_MAX_COMMIT_LAG,
            false
        ),
        0
    );
}

#[test]
fn spec_rules_flag_adr_0006_violations_and_allow_negations() {
    assert!(matches_policy_agent_mcp_default_runtime(
        "Enable tokio by default in crates/agent-mcp for Streamable-HTTP."
    ));
    assert!(matches_policy_agent_mcp_default_runtime(
        "Set `default = [\"rmcp-transport\"]` in crates/agent-mcp/Cargo.toml."
    ));
    assert!(!matches_policy_agent_mcp_default_runtime(
        "Keep `default = []` in crates/agent-mcp/Cargo.toml with opt-in `rmcp-transport`."
    ));
    assert!(matches_policy_conflicting_rmcp_version(
        "Use a conflicting rmcp version in crates/agent-mcp."
    ));
    assert!(matches_policy_conflicting_rmcp_version(
        "Pin `rmcp = \"0.8\"` in `crates/agent-mcp/Cargo.toml`."
    ));
    assert!(!matches_policy_conflicting_rmcp_version(
        "Inherit `rmcp = { workspace = true, optional = true }` in `crates/agent-mcp/Cargo.toml`."
    ));
}

fn make_temp_issue_dir(tag: &str) -> (PathBuf, TempDirGuard) {
    let dir = std::env::temp_dir().join(format!(
        "repo_tool_issue_tpl_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::create_dir_all(dir.join(".github/ISSUE_TEMPLATE"));
    let guard = TempDirGuard(dir.clone());
    (dir, guard)
}

fn write_valid_issue_templates(root: &Path, crates: &[&str]) {
    let tpl_dir = root.join(".github/ISSUE_TEMPLATE");
    let _ = fs::create_dir_all(&tpl_dir);
    let _ = fs::write(
        tpl_dir.join("config.yml"),
        "blank_issues_enabled: false\ncontact_links:\n  - name: Support\n    url: https://example.com\n    about: Help\n",
    );

    let mut options_block = String::new();
    for (idx, c) in crates.iter().enumerate() {
        if idx == 1 {
            options_block.push_str("\n        # comment inside options\n");
            options_block.push_str(&format!("        - \"{c}\" # inline comment\n"));
        } else if idx == 2 {
            options_block.push_str(&format!("        - '{c}'\n"));
        } else {
            options_block.push_str(&format!("        - {c}\n"));
        }
    }
    options_block.push_str("        - CI / Build / Tooling\n");
    options_block.push_str("        - Multiple / Unknown\n");

    let crate_form = format!(
        "name: Bug Report\ndescription: Report a bug\nbody:\n  - type: dropdown\n    id: crate\n    attributes:\n      label: Crate\n      options:\n{options_block}    validations:\n      required: true\n"
    );
    let _ = fs::write(tpl_dir.join("bug_report.yml"), &crate_form);
    let _ = fs::write(tpl_dir.join("feature_request.yml"), &crate_form);
    let _ = fs::write(
        tpl_dir.join("security_or_compat_regression.yml"),
        &crate_form,
    );
    let _ = fs::write(
        tpl_dir.join("platform_compatibility.yml"),
        "name: Platform Compat\ndescription: Platform issue\nbody:\n  - type: textarea\n    id: details\n    attributes:\n      label: Details\n",
    );
}

#[test]
fn issue_template_sync_accepts_quoted_options_blank_lines_and_fallbacks() {
    let (root, _guard) = make_temp_issue_dir("valid");
    let crates = ["alpha-core", "beta-engine", "gamma-app"];
    write_valid_issue_templates(&root, &crates);
    let crate_vec: Vec<String> = crates.iter().map(|s| (*s).to_string()).collect();

    let errors = check_issue_template_sync(&root, &crate_vec);
    assert!(errors.is_empty(), "expected no errors, got {errors:?}");
}

#[test]
fn issue_template_sync_detects_missing_and_malformed_files() {
    let (root, _guard) = make_temp_issue_dir("missing_malformed");
    let crates = ["alpha-core", "beta-engine"];
    write_valid_issue_templates(&root, &crates);
    let crate_vec: Vec<String> = crates.iter().map(|s| (*s).to_string()).collect();

    let _ = fs::remove_file(root.join(".github/ISSUE_TEMPLATE/feature_request.yml"));
    let _ = fs::write(
        root.join(".github/ISSUE_TEMPLATE/config.yml"),
        "contact_links:\n",
    );
    let _ = fs::write(
        root.join(".github/ISSUE_TEMPLATE/platform_compatibility.yml"),
        "name: Only Name\n",
    );

    let errors = check_issue_template_sync(&root, &crate_vec);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("missing required file") && e.contains("feature_request.yml")),
        "expected missing feature_request.yml error, got {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("config.yml") && e.contains("blank_issues_enabled")),
        "expected config.yml blank_issues_enabled error, got {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("config.yml") && e.contains("contact_links")),
        "expected config.yml contact_links error, got {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("platform_compatibility.yml") && e.contains("description:")),
        "expected platform_compatibility.yml description error, got {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("platform_compatibility.yml") && e.contains("body:")),
        "expected platform_compatibility.yml body error, got {errors:?}"
    );
}

#[test]
fn issue_template_sync_detects_crate_dropdown_drift() {
    let (root, _guard) = make_temp_issue_dir("dropdown_drift");
    let crates = ["alpha-core", "beta-engine"];
    write_valid_issue_templates(&root, &crates);
    let crate_vec: Vec<String> = crates.iter().map(|s| (*s).to_string()).collect();

    let _ = fs::write(
        root.join(".github/ISSUE_TEMPLATE/bug_report.yml"),
        "name: Bug Report\ndescription: Report a bug\nbody:\n  - type: dropdown\n    id: crate\n    attributes:\n      label: Crate\n      options:\n        - alpha-core\n        - stale-crate\n        - CI / Build / Tooling\n",
    );

    let errors = check_issue_template_sync(&root, &crate_vec);
    assert!(
        errors.iter().any(|e| {
            e.contains("bug_report.yml") && e.contains("beta-engine") && e.contains("stale-crate")
        }),
        "expected missing beta-engine and extra stale-crate error, got {errors:?}"
    );
}
