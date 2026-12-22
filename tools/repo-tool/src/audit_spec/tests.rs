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

#[test]
fn spec_rules_flag_adr_0005_tls_and_wayland_violations_and_allow_negations() {
    assert!(matches_policy_unaudited_tls_stable_release(
        "Promote rustls-rustcrypto to default stable release desktop features."
    ));
    assert!(matches_policy_unaudited_tls_stable_release(
        "Enable rustls-pq-rustcrypto in production release builds."
    ));
    assert!(has_negation_context(
        "Do not promote rustls-rustcrypto to production release builds; forbid rustls-pq-rustcrypto in offline bundles."
    ));
    assert!(matches_policy_unregistered_wayland_cc_wrapper(
        "Enable Wayland via wayland-sys without registering the cc wrapper."
    ));
    assert!(!matches_policy_unregistered_wayland_cc_wrapper(
        "Enable Wayland only with an ADR 0003 exception registry entry for the cc wrapper."
    ));
    assert!(has_negation_context(
        "Do not enable wayland-sys with a cc wrapper until audited."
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

fn make_temp_adr_repo(tag: &str) -> (PathBuf, TempDirGuard) {
    let dir = std::env::temp_dir().join(format!(
        "repo_tool_adr_sync_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::create_dir_all(dir.join("docs/adr"));
    let guard = TempDirGuard(dir.clone());
    (dir, guard)
}

#[test]
fn adr_index_registration_detects_unregistered_and_unlinked_adrs() {
    let (root, _guard) = make_temp_adr_repo("index");
    let _ = fs::write(root.join("docs/adr/0001-first.md"), "# ADR 0001\n");
    let _ = fs::write(root.join("docs/adr/0002-second.md"), "# ADR 0002\n");
    let _ = fs::write(
        root.join("README.md"),
        "- [ADR 0001](./docs/adr/0001-first.md)\n",
    );
    let _ = fs::write(
        root.join("docs/architecture.md"),
        "- [ADR 0001](./adr/0001-first.md)\n",
    );

    let gov_files = vec!["docs/adr/0001-first.md".to_string()];
    let errors = crate::audit::adr_sync::check_adr_index_registration(&root, &gov_files);

    assert!(
        errors
            .iter()
            .any(|e| e.contains("0002-second.md") && e.contains("repo-state.json")),
        "expected missing repo-state.json error for 0002-second.md, got {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("0002-second.md") && e.contains("README.md")),
        "expected missing README.md link error for 0002-second.md, got {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("0002-second.md") && e.contains("docs/architecture.md")),
        "expected missing docs/architecture.md link error for 0002-second.md, got {errors:?}"
    );
}

#[test]
fn adr_0001_sync_detects_stale_deps_missing_banned_crates_and_iced() {
    let (root, _guard) = make_temp_adr_repo("adr0001");
    let _ = fs::create_dir_all(root.join("crates/core-a"));
    let _ = fs::create_dir_all(root.join("crates/domain-b"));
    let _ = fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/core-a\", \"crates/domain-b\"]\n",
    );
    let _ = fs::write(
        root.join("crates/core-a/Cargo.toml"),
        "[package]\nname = \"core-a\"\n",
    );
    let _ = fs::write(
        root.join("crates/domain-b/Cargo.toml"),
        "[package]\nname = \"domain-b\"\n[dependencies]\ncore-a = { path = \"../core-a\" }\n",
    );
    // Misclassify domain-b as a leaf crate, omit most banned crates, and retain `iced`.
    let _ = fs::write(
        root.join(crate::audit::ADR_0001_REL_PATH),
        "# ADR 0001\n\
         - `crates/core-a` — leaf.\n\
         - `crates/domain-b` — wrongly listed as leaf.\n\
         Uses `iced` and bans `openssl-sys`.\n",
    );

    let errors = crate::audit::adr_sync::check_adr_0001_sync(&root);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("crates/domain-b") && e.contains("core-a")),
        "expected internal dependency drift for domain-b, got {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("missing required banned crate(s)") && e.contains("wasmtime")),
        "expected missing banned crates error, got {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("retired `iced` reference")),
        "expected retired iced error, got {errors:?}"
    );
}

#[test]
fn adr_0003_integrity_detects_duplicate_ids_stale_rows_and_prose_mismatch() {
    use std::collections::BTreeSet;

    let (root, _guard) = make_temp_adr_repo("adr0003");
    let _ = fs::write(
        root.join(crate::audit::ADR_0003_REL_PATH),
        "# ADR 0003\n\
         ## Decision\n\
         - `MPL-2.0`: `adblock` (`EXC-0001`) and `ghost` (`EXC-0099`).\n\
         ### 3. Formal ADR Exception Registry\n\
         | Exception ID | Crate(s) | Scope / Category | Feature Gate | Exit | Status |\n\
         | --- | --- | --- | --- | --- | --- |\n\
         | `EXC-0001` | `adblock` | Crate-scoped `MPL-2.0` (`deny.toml`) | opt-in | exit | Active (Pure Rust) |\n\
         | `EXC-0001` | `stale-crate` | Crate-scoped `MPL-2.0` (`deny.toml`) | opt-in | exit | Active (Pure Rust) |\n\
         | `EXC-0002` | `webpki-roots` | Crate-scoped `CDLA-Permissive-2.0` (`deny.toml`) | opt-in | exit | Active (Pure Rust) |\n",
    );

    let mut deny_lic = BTreeSet::new();
    deny_lic.insert(("MPL-2.0".to_string(), "adblock".to_string()));
    deny_lic.insert((
        "CDLA-Permissive-2.0".to_string(),
        "webpki-roots".to_string(),
    ));
    let deny_wrap = BTreeSet::new();

    let errors = crate::audit::adr_sync::check_adr_0003_integrity(&root, &deny_lic, &deny_wrap);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("duplicate exception ID `EXC-0001`")),
        "expected duplicate EXC-0001 error, got {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("stale-crate") && e.contains("not present in `deny.toml`")),
        "expected stale-crate error, got {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("EXC-0002") && e.contains("missing from Section 2 prose")),
        "expected missing EXC-0002 in Section 2 prose error, got {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("EXC-0099") && e.contains("unknown or inactive")),
        "expected unknown EXC-0099 in Section 2 prose error, got {errors:?}"
    );
}

#[test]
fn adr_0004_msrv_sync_detects_mismatched_rust_version() {
    let (root, _guard) = make_temp_adr_repo("adr0004");
    let _ = fs::write(
        root.join("Cargo.toml"),
        "[workspace.package]\nrust-version = \"1.100.1\"\n",
    );
    let _ = fs::write(
        root.join(crate::audit::ADR_0004_REL_PATH),
        "# ADR 0004\nRaise workspace `rust-version` to `1.96.0` in Phase 4.\n",
    );

    let errors = crate::audit::adr_sync::check_adr_0004_msrv_sync(&root);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("ADR 0004 MSRV drift") && e.contains("1.100.1")),
        "expected ADR 0004 MSRV drift error for 1.100.1, got {errors:?}"
    );
}
