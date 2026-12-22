//! Built-in self-test suite for `audit-repo-state --self-test`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::audit::{
    ADR_0001_REL_PATH, ADR_0003_REL_PATH, ADR_0005_REL_PATH, ADR_0006_REL_PATH,
    REQUIRED_ISSUE_TEMPLATE_FILES, ValidateOptions, validate_repo_state,
};
use crate::json::{JsonValue, parse_json};
use crate::toml_parser::{TomlValue, parse_toml};

use super::scan_spec_file;

fn copy_file_with_parents(src: &Path, dst: &Path) {
    if src.is_file() {
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::copy(src, dst);
    }
}

fn setup_temp_repo_copy(repo_root: &Path, dest: &Path) {
    let _ = fs::create_dir_all(dest);
    for rel in [
        "Cargo.toml",
        "deny.toml",
        "README.md",
        "AGENTS.md",
        "CONTRIBUTING.md",
        "docs/architecture.md",
        "repo-state.json",
        ".github/PULL_REQUEST_TEMPLATE.md",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        ".github/workflows/pr-automation.yml",
        "crates/browser-app/src/tls_policy.rs",
    ] {
        copy_file_with_parents(&repo_root.join(rel), &dest.join(rel));
    }

    for &rel in REQUIRED_ISSUE_TEMPLATE_FILES {
        copy_file_with_parents(&repo_root.join(rel), &dest.join(rel));
    }

    if let Ok(manifest_raw) = fs::read_to_string(repo_root.join("repo-state.json"))
        && let Ok(manifest) = parse_json(&manifest_raw)
        && let Some(gov) = manifest
            .get("governance_files")
            .and_then(JsonValue::as_array)
    {
        for item in gov {
            if let Some(rel) = item.as_str() {
                let dst = dest.join(rel);
                if !dst.exists() {
                    copy_file_with_parents(&repo_root.join(rel), &dst);
                }
            }
        }
    }

    if let Ok(cargo_raw) = fs::read_to_string(repo_root.join("Cargo.toml"))
        && let Ok(cargo_data) = parse_toml(&cargo_raw)
        && let Some(members) = cargo_data
            .get("workspace")
            .and_then(|w| w.get("members"))
            .and_then(TomlValue::as_array)
    {
        for member in members {
            if let Some(m) = member.as_str() {
                let src = repo_root.join(m).join("Cargo.toml");
                let dst = dest.join(m).join("Cargo.toml");
                copy_file_with_parents(&src, &dst);
            }
        }
    }
}

pub(super) struct TempDirGuard(pub(super) PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn extract_rule_tags(findings: &[String]) -> BTreeSet<String> {
    findings
        .iter()
        .filter_map(|f| {
            let start = f.find('[')? + 1;
            let end = f[start..].find(']')? + start;
            Some(f[start..end].to_string())
        })
        .collect()
}

pub fn run_self_test(
    repo_root: &Path,
    manifest_path: &Path,
    max_commit_lag: usize,
    require_git_history: bool,
) -> i32 {
    let mut failures: Vec<String> = Vec::new();

    // 1. Live repo-state.json & CI manifest parity validation must pass
    let live_errors = validate_repo_state(
        repo_root,
        manifest_path,
        ValidateOptions {
            max_commit_lag,
            require_git_history,
            check_milestone_lag: require_git_history,
        },
    );
    if !live_errors.is_empty() {
        failures.push(format!(
            "Live repo-state.json validation failed: {live_errors:?}"
        ));
    }

    let tmp_root = std::env::temp_dir().join(format!(
        "audit_repo_state_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::create_dir_all(&tmp_root);
    let _guard = TempDirGuard(tmp_root.clone());

    // 2. Drift detection on a mutated manifest
    if let Ok(raw) = fs::read_to_string(manifest_path)
        && let Ok(mut bad_manifest) = parse_json(&raw)
    {
        if let Some(arr) = bad_manifest
            .get_mut("workspace_crates")
            .and_then(JsonValue::as_array_mut)
        {
            arr.pop();
        }
        if let Some(arr) = bad_manifest
            .get_mut("governance_files")
            .and_then(JsonValue::as_array_mut)
        {
            arr.push(JsonValue::String("docs/does-not-exist.md".into()));
        }
        if let Some(policy) = bad_manifest
            .get_mut("pure_rust_policy")
            .and_then(JsonValue::as_object_mut)
        {
            policy.insert(
                "scoped_mpl2_crates".into(),
                JsonValue::Array(vec![JsonValue::String("adblock".into())]),
            );
        }
        if let Some(obj) = bad_manifest.as_object_mut() {
            obj.insert(
                "milestone_phase".into(),
                JsonValue::String("Stale milestone PR #79 (823f5aa7)".into()),
            );
        }
        let bad_manifest_path = tmp_root.join("bad-repo-state.json");
        let _ = fs::write(&bad_manifest_path, bad_manifest.to_json_string());
        let drift_errors = validate_repo_state(
            repo_root,
            &bad_manifest_path,
            ValidateOptions {
                max_commit_lag: crate::audit::DEFAULT_MAX_COMMIT_LAG,
                require_git_history: true,
                check_milestone_lag: true,
            },
        );
        if drift_errors.len() < 4 {
            failures.push(format!(
                    "Expected >= 4 drift diagnostics on mutated manifest (including stale milestone), got {drift_errors:?}"
                ));
        }
        if !drift_errors
            .iter()
            .any(|e| e.contains("Milestone metadata drift"))
        {
            failures.push(format!(
                    "Expected milestone freshness drift error for PR #79 (823f5aa7), got {drift_errors:?}"
                ));
        }
    }

    // 3. wasmtime / wasmtime-wasi ban enforcement check
    let ban_repo = tmp_root.join("ban_test_repo");
    setup_temp_repo_copy(repo_root, &ban_repo);
    if let Ok(deny_text) = fs::read_to_string(ban_repo.join("deny.toml")) {
        let mutated: String = deny_text
            .lines()
            .filter(|l| !l.contains("wasmtime"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let _ = fs::write(ban_repo.join("deny.toml"), mutated);
        let ban_errors = validate_repo_state(
            &ban_repo,
            &ban_repo.join("repo-state.json"),
            ValidateOptions::default(),
        );
        if !ban_errors
            .iter()
            .any(|e| e.contains("wasmtime") && e.contains("wasmtime-wasi"))
        {
            failures.push(format!(
                "Removing wasmtime/wasmtime-wasi from deny.toml did not trigger expected ban error: {ban_errors:?}"
            ));
        }
    }

    // 4. Stale doc crate-count drift check (AGENTS.md)
    let doc_repo = tmp_root.join("doc_count_repo");
    setup_temp_repo_copy(repo_root, &doc_repo);
    if let Ok(agents_text) = fs::read_to_string(doc_repo.join("AGENTS.md")) {
        let _ = fs::write(
            doc_repo.join("AGENTS.md"),
            agents_text.replacen("9-crate", "8-crate", 1),
        );
        let doc_errors = validate_repo_state(
            &doc_repo,
            &doc_repo.join("repo-state.json"),
            ValidateOptions::default(),
        );
        if !doc_errors
            .iter()
            .any(|e| e.contains("Crate count drift in AGENTS.md"))
        {
            failures.push(format!(
                "Expected stale crate count error for mutated AGENTS.md, got {doc_errors:?}"
            ));
        }
    }

    // 4b. ADR 0001 crate-count & workspace member-presence drift check
    let adr_repo = tmp_root.join("adr_0001_drift_repo");
    setup_temp_repo_copy(repo_root, &adr_repo);
    let adr_path = adr_repo.join(ADR_0001_REL_PATH);
    if let Ok(adr_text) = fs::read_to_string(&adr_path) {
        let mutated = adr_text
            .replacen("9-crate", "8-crate", 1)
            .replace("`crates/browser-app-ffi`", "`crates/removed-ffi`");
        let _ = fs::write(&adr_path, mutated);
        let adr_errors = validate_repo_state(
            &adr_repo,
            &adr_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !adr_errors
            .iter()
            .any(|e| e.contains(&format!("Crate count drift in {ADR_0001_REL_PATH}")))
        {
            failures.push(format!(
                "Expected stale crate count error for mutated {ADR_0001_REL_PATH}, got {adr_errors:?}"
            ));
        }
        if !adr_errors.iter().any(|e| {
            e.contains(&format!(
                "Workspace crate member drift in {ADR_0001_REL_PATH}"
            )) && e.contains("crates/browser-app-ffi")
        }) {
            failures.push(format!(
                "Expected missing crates/browser-app-ffi error for mutated {ADR_0001_REL_PATH}, got {adr_errors:?}"
            ));
        }
    }

    // 4c. CONTRIBUTING.md stale crate-count drift check
    let contrib_repo = tmp_root.join("contrib_drift_repo");
    setup_temp_repo_copy(repo_root, &contrib_repo);
    let contrib_path = contrib_repo.join("CONTRIBUTING.md");
    if let Ok(contrib_text) = fs::read_to_string(&contrib_path) {
        let _ = fs::write(
            &contrib_path,
            contrib_text.replacen("9-crate", "8-crate", 1),
        );
        let contrib_errors = validate_repo_state(
            &contrib_repo,
            &contrib_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !contrib_errors
            .iter()
            .any(|e| e.contains("Crate count drift in CONTRIBUTING.md"))
        {
            failures.push(format!(
                "Expected stale crate count error for mutated CONTRIBUTING.md, got {contrib_errors:?}"
            ));
        }
    }

    // 4d. Human-centric governance drift check on PR template
    let pr_tpl_repo = tmp_root.join("pr_tpl_drift_repo");
    setup_temp_repo_copy(repo_root, &pr_tpl_repo);
    let _ = fs::write(
        pr_tpl_repo.join(".github/PULL_REQUEST_TEMPLATE.md"),
        "## Summary\n\n## Checklist\n\n- [ ] Technical check only\n",
    );
    let pr_tpl_errors = validate_repo_state(
        &pr_tpl_repo,
        &pr_tpl_repo.join("repo-state.json"),
        ValidateOptions {
            check_milestone_lag: false,
            ..ValidateOptions::default()
        },
    );
    if !pr_tpl_errors
        .iter()
        .any(|e| e.contains("Human-centric governance drift in .github/PULL_REQUEST_TEMPLATE.md"))
    {
        failures.push(format!(
            "Expected human-centric governance error for mutated PR template, got {pr_tpl_errors:?}"
        ));
    }

    // 5. Stale pre-scaffold claim detection (Markdown)
    let stale_md = tmp_root.join("stale-spec.md");
    let _ = fs::write(
        &stale_md,
        "# Stale Proposal\nCurrently the repository contains only LICENSE and lacks Cargo.toml.\nThere is no crates/ directory yet.\n",
    );
    let stale_hits = extract_rule_tags(&scan_spec_file(&stale_md));
    for expected in [
        "stale-pre-scaffold/stale-license-only",
        "stale-pre-scaffold/stale-missing-cargo-toml",
        "stale-pre-scaffold/stale-missing-crates-dir",
    ] {
        if !stale_hits.contains(expected) {
            failures.push(format!(
                "Stale-claim detection missed expected rule `{expected}`: hit={stale_hits:?}"
            ));
        }
    }

    // 6. Policy contradiction detection (JSON, including wasmtime and ADR 0006 transport rules)
    let contradiction_json = tmp_root.join("contradiction.json");
    let _ = fs::write(
        &contradiction_json,
        r#"{
            "title": "Conflicting assessment",
            "recommendations": [
                "Add MPL-2.0 to [licenses].allow for global MPL-2.0 approval.",
                "Adopt an external C++ browser engine fallback via Chromium IPC.",
                "Use rusqlite as a default dependency for profile migration.",
                "Adopt wasmtime for Wasm execution.",
                "Enable tokio by default in crates/agent-mcp for MCP transport.",
                "Pin rmcp = \"0.8\" directly in crates/agent-mcp/Cargo.toml with a conflicting rmcp version.",
                "Promote rustls-rustcrypto and rustls-pq-rustcrypto to stable release builds in release.yml.",
                "Enable winit/wayland and egui-winit/wayland features in browser-ui."
            ]
        }"#,
    );
    let policy_findings = scan_spec_file(&contradiction_json);
    let policy_hits = extract_rule_tags(&policy_findings);
    for expected in [
        "policy-contradiction/policy-global-mpl2",
        "policy-contradiction/policy-external-cpp-engine",
        "policy-contradiction/policy-uncoordinated-c-ffi",
        "policy-contradiction/policy-agent-mcp-default-runtime",
        "policy-contradiction/policy-conflicting-rmcp-version",
        "policy-contradiction/policy-unaudited-tls-stable-release",
        "policy-contradiction/policy-unregistered-wayland-cc-wrapper",
    ] {
        if !policy_hits.contains(expected) {
            failures.push(format!(
                "Policy-contradiction detection missed expected rule `{expected}`: hit={policy_hits:?}"
            ));
        }
    }
    if !policy_findings.iter().any(|f| f.contains("wasmtime")) {
        failures.push(format!(
            "Expected wasmtime proposal to trigger policy-uncoordinated-c-ffi: {policy_findings:?}"
        ));
    }

    // 7. Compliant spec & governance rejection phrasing must not false-positive
    let clean_md = tmp_root.join("compliant-spec.md");
    let _ = fs::write(
        &clean_md,
        "# Compliant Architecture Spec\nTargets the 9-crate Pure-Rust workspace in Cargo.toml.\nDo not add MPL-2.0 to [licenses].allow and reject external C++ browser engine fallback proposals.\nProhibit rusqlite in default builds and ban wasmtime for Wasm.\nDo not enable tokio by default in crates/agent-mcp and forbid conflicting rmcp versions.\nDo not ship rustls-rustcrypto or rustls-pq-rustcrypto in stable releases, and require ADR 0003 before enabling winit/wayland.\n",
    );
    let clean_findings = scan_spec_file(&clean_md);
    if !clean_findings.is_empty() {
        failures.push(format!(
            "Compliant spec triggered unexpected false positives: {clean_findings:?}"
        ));
    }
    for live_adr in [ADR_0003_REL_PATH, ADR_0005_REL_PATH, ADR_0006_REL_PATH] {
        let adr_findings = scan_spec_file(&repo_root.join(live_adr));
        if !adr_findings.is_empty() {
            failures.push(format!(
                "Live {live_adr} triggered unexpected spec-scanner false positives: {adr_findings:?}"
            ));
        }
    }

    // 8. CI manifest parity drift detection
    let ci_repo = tmp_root.join("ci_parity_repo");
    setup_temp_repo_copy(repo_root, &ci_repo);
    let ci_file = ci_repo.join(".github/workflows/ci.yml");
    if let Ok(original_ci) = fs::read_to_string(&ci_file) {
        let normalized_ci = original_ci.replace("\r\n", "\n");
        // 8a. Missing opt-in feature
        let ci_missing_feat = normalized_ci.replacen("              web-engine net\n", "", 1);
        let _ = fs::write(&ci_file, ci_missing_feat);
        let feat_errors = validate_repo_state(
            &ci_repo,
            &ci_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !feat_errors
            .iter()
            .any(|e| e.contains("single-feature-matrix") && e.contains("web-engine/net"))
        {
            failures.push(format!(
                "Removing web-engine/net from ci.yml did not trigger expected CI parity error: {feat_errors:?}"
            ));
        }

        // 8b. Missing crate in minimal-dependency-graph loop
        let ci_missing_pkg = original_ci.replacen(
            "media-describer browser-ui browser-app",
            "media-describer browser-app",
            1,
        );
        let _ = fs::write(&ci_file, ci_missing_pkg);
        let pkg_errors = validate_repo_state(
            &ci_repo,
            &ci_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !pkg_errors
            .iter()
            .any(|e| e.contains("minimal-dependency-graph") && e.contains("browser-ui"))
        {
            failures.push(format!(
                "Removing browser-ui from minimal-dependency-graph loop did not trigger CI parity error: {pkg_errors:?}"
            ));
        }

        // 8c. Missing crate in banned regex
        let ci_missing_banned = original_ci.replacen("|rustls|", "|", 1);
        let _ = fs::write(&ci_file, ci_missing_banned);
        let banned_errors = validate_repo_state(
            &ci_repo,
            &ci_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !banned_errors
            .iter()
            .any(|e| e.contains("`banned` regex") && e.contains("rustls"))
        {
            failures.push(format!(
                "Removing rustls from minimal-dependency-graph banned regex did not trigger CI parity error: {banned_errors:?}"
            ));
        }
    }

    // 9. Workspace dependency inheritance drift detection
    let dep_repo = tmp_root.join("dep_inheritance_repo");
    setup_temp_repo_copy(repo_root, &dep_repo);
    let migrator_toml = dep_repo.join("crates/browser-migrator/Cargo.toml");
    if let Ok(original_migrator) = fs::read_to_string(&migrator_toml) {
        let normalized_migrator = original_migrator.replace("\r\n", "\n");
        let mutated = normalized_migrator.replacen(
            "[dependencies]\n",
            "[dependencies]\ninline-audit-probe = { version = \"0.1\", default-features = false }\n",
            1,
        );
        let _ = fs::write(&migrator_toml, mutated);
        let dep_errors = validate_repo_state(
            &dep_repo,
            &dep_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !dep_errors.iter().any(|e| {
            e.contains("Workspace dependency inheritance drift")
                && e.contains("crates/browser-migrator/Cargo.toml")
                && e.contains("inline-audit-probe")
        }) {
            failures.push(format!(
                "Injecting inline external dependency did not trigger expected workspace dependency inheritance error: {dep_errors:?}"
            ));
        }

        let mutated_target = format!(
            "{original_migrator}\n[target.'cfg(unix)'.dev-dependencies]\nrenamed-probe = {{ package = \"actual-probe\", version = \"0.2\" }}\n"
        );
        let _ = fs::write(&migrator_toml, mutated_target);
        let target_errors = validate_repo_state(
            &dep_repo,
            &dep_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !target_errors.iter().any(|e| {
            e.contains("Workspace dependency inheritance drift")
                && e.contains("renamed-probe (package=actual-probe)")
        }) {
            failures.push(format!(
                "Injecting target-specific renamed inline dependency did not trigger expected workspace dependency inheritance error: {target_errors:?}"
            ));
        }
    }

    // 10. Unregistered license exception, ban wrapper, and ADR 0003 registry drift checks
    let exc_repo = tmp_root.join("adr_0003_exception_drift_repo");
    setup_temp_repo_copy(repo_root, &exc_repo);
    let exc_deny_path = exc_repo.join("deny.toml");
    if let Ok(original_exc_deny) = fs::read_to_string(&exc_deny_path) {
        // 10a. Unregistered license exception
        let mutated_lic = original_exc_deny.replacen(
            "{ allow = [\"CDLA-Permissive-2.0\"], crate = \"webpki-roots\" },",
            "{ allow = [\"CDLA-Permissive-2.0\"], crate = \"webpki-roots\" },\n    { allow = [\"CDLA-Permissive-2.0\"], crate = \"unregistered-roots-probe\" },",
            1,
        );
        let _ = fs::write(&exc_deny_path, mutated_lic);
        let unreg_lic_errors = validate_repo_state(
            &exc_repo,
            &exc_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !unreg_lic_errors.iter().any(|e| {
            e.contains("scoped_license_exceptions") && e.contains("unregistered-roots-probe")
        }) {
            failures.push(format!(
                "Adding unregistered license exception did not trigger scoped_license_exceptions drift error: {unreg_lic_errors:?}"
            ));
        }
        if !unreg_lic_errors
            .iter()
            .any(|e| e.contains("ADR 0003 drift") && e.contains("unregistered-roots-probe"))
        {
            failures.push(format!(
                "Adding unregistered license exception did not trigger ADR 0003 drift error: {unreg_lic_errors:?}"
            ));
        }

        // 10b. Unregistered ban wrapper
        let mutated_wrap = original_exc_deny.replacen(
            "wrappers = [\"android-activity\"]",
            "wrappers = [\"android-activity\", \"unregistered-wrapper-probe\"]",
            1,
        );
        let _ = fs::write(&exc_deny_path, mutated_wrap);
        let unreg_wrap_errors = validate_repo_state(
            &exc_repo,
            &exc_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !unreg_wrap_errors
            .iter()
            .any(|e| e.contains("allowed_ban_wrappers") && e.contains("unregistered-wrapper-probe"))
        {
            failures.push(format!(
                "Adding unregistered ban wrapper did not trigger allowed_ban_wrappers drift error: {unreg_wrap_errors:?}"
            ));
        }
        if !unreg_wrap_errors
            .iter()
            .any(|e| e.contains("ADR 0003 drift") && e.contains("unregistered-wrapper-probe"))
        {
            failures.push(format!(
                "Adding unregistered ban wrapper did not trigger ADR 0003 drift error: {unreg_wrap_errors:?}"
            ));
        }

        // 10c. Missing active ADR 0003 row
        let _ = fs::write(&exc_deny_path, &original_exc_deny);
        let exc_adr_path = exc_repo.join(ADR_0003_REL_PATH);
        if let Ok(original_exc_adr) = fs::read_to_string(&exc_adr_path) {
            let mutated_adr = original_exc_adr
                .lines()
                .filter(|l| !l.contains("`EXC-0003`"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            let _ = fs::write(&exc_adr_path, mutated_adr);
            let missing_adr_errors = validate_repo_state(
                &exc_repo,
                &exc_repo.join("repo-state.json"),
                ValidateOptions {
                    check_milestone_lag: false,
                    ..ValidateOptions::default()
                },
            );
            if !missing_adr_errors
                .iter()
                .any(|e| e.contains("ADR 0003 drift") && e.contains("webpki-roots"))
            {
                failures.push(format!(
                    "Removing EXC-0003 from ADR 0003 did not trigger expected ADR 0003 drift error: {missing_adr_errors:?}"
                ));
            }
        }
    }

    // 11. ADR 0006 governance registration & agent-mcp / browser-app-ffi default-feature guard checks
    let adr6_repo = tmp_root.join("adr_0006_drift_repo");
    setup_temp_repo_copy(repo_root, &adr6_repo);

    // 11a. Removing ADR 0006 from repo-state.json governance_files
    let adr6_manifest_path = adr6_repo.join("repo-state.json");
    if let Ok(raw) = fs::read_to_string(&adr6_manifest_path)
        && let Ok(mut manifest) = parse_json(&raw)
    {
        if let Some(arr) = manifest
            .get_mut("governance_files")
            .and_then(JsonValue::as_array_mut)
        {
            arr.retain(|v| v.as_str() != Some(ADR_0006_REL_PATH));
        }
        let _ = fs::write(&adr6_manifest_path, manifest.to_json_string());
        let adr6_gov_errors = validate_repo_state(
            &adr6_repo,
            &adr6_manifest_path,
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !adr6_gov_errors
            .iter()
            .any(|e| e.contains("ADR 0006 drift") && e.contains(ADR_0006_REL_PATH))
        {
            failures.push(format!(
                "Removing ADR 0006 from governance_files did not trigger expected ADR 0006 drift error: {adr6_gov_errors:?}"
            ));
        }
        // Restore manifest
        let _ = fs::write(&adr6_manifest_path, raw);
    }

    // 11b. Non-empty default features in crates/agent-mcp/Cargo.toml
    let agent_mcp_toml = adr6_repo.join("crates/agent-mcp/Cargo.toml");
    if let Ok(original_agent_mcp) = fs::read_to_string(&agent_mcp_toml) {
        let mutated_default =
            original_agent_mcp.replacen("default = []", "default = [\"wasmi\"]", 1);
        let _ = fs::write(&agent_mcp_toml, mutated_default);
        let default_errors = validate_repo_state(
            &adr6_repo,
            &adr6_manifest_path,
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !default_errors.iter().any(|e| {
            e.contains("ADR 0006 drift")
                && e.contains("crates/agent-mcp/Cargo.toml")
                && e.contains("default = []")
        }) {
            failures.push(format!(
                "Setting non-empty default features in crates/agent-mcp/Cargo.toml did not trigger expected ADR 0006 drift error: {default_errors:?}"
            ));
        }

        // 11c. Non-optional runtime/transport crate in crates/agent-mcp/Cargo.toml
        // Remove any existing optional `tokio` entry in `[dependencies]` before injecting
        // `tokio.workspace = true` so a later `optional = true` line cannot overwrite it.
        let normalized_agent_mcp = original_agent_mcp.replace("\r\n", "\n");
        let mut in_dependencies = false;
        let mut stripped_lines = Vec::new();
        for line in normalized_agent_mcp.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                in_dependencies = trimmed == "[dependencies]";
            }
            if in_dependencies
                && (trimmed.starts_with("tokio ")
                    || trimmed.starts_with("tokio=")
                    || trimmed.starts_with("tokio."))
            {
                continue;
            }
            stripped_lines.push(line);
        }
        let mut stripped_agent_mcp = stripped_lines.join("\n");
        stripped_agent_mcp.push('\n');
        let mutated_dep = stripped_agent_mcp.replacen(
            "[dependencies]\n",
            "[dependencies]\ntokio.workspace = true\n",
            1,
        );
        let _ = fs::write(&agent_mcp_toml, mutated_dep);
        let dep_errors = validate_repo_state(
            &adr6_repo,
            &adr6_manifest_path,
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !dep_errors.iter().any(|e| {
            e.contains("ADR 0006 drift")
                && e.contains("crates/agent-mcp/Cargo.toml")
                && e.contains("tokio")
        }) {
            failures.push(format!(
                "Adding non-optional tokio to crates/agent-mcp/Cargo.toml did not trigger expected ADR 0006 drift error: {dep_errors:?}"
            ));
        }

        // Restore agent-mcp Cargo.toml
        let _ = fs::write(&agent_mcp_toml, original_agent_mcp);
    }

    // 11d. Non-empty default features in crates/browser-app-ffi/Cargo.toml
    let ffi_toml = adr6_repo.join("crates/browser-app-ffi/Cargo.toml");
    if let Ok(original_ffi) = fs::read_to_string(&ffi_toml) {
        let mutated_ffi = original_ffi.replacen("default = []", "default = [\"net\"]", 1);
        let _ = fs::write(&ffi_toml, mutated_ffi);
        let ffi_errors = validate_repo_state(
            &adr6_repo,
            &adr6_manifest_path,
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !ffi_errors.iter().any(|e| {
            e.contains("ADR 0006 drift")
                && e.contains("crates/browser-app-ffi/Cargo.toml")
                && e.contains("default = []")
        }) {
            failures.push(format!(
                "Setting non-empty default features in crates/browser-app-ffi/Cargo.toml did not trigger expected ADR 0006 drift error: {ffi_errors:?}"
            ));
        }
    }

    // 12. GitHub issue template governance & crate dropdown drift checks
    let issue_repo = tmp_root.join("issue_template_drift_repo");
    setup_temp_repo_copy(repo_root, &issue_repo);
    let issue_manifest_path = issue_repo.join("repo-state.json");

    // 12a. Missing crate option in bug_report.yml
    let bug_report_path = issue_repo.join(".github/ISSUE_TEMPLATE/bug_report.yml");
    if let Ok(original_bug) = fs::read_to_string(&bug_report_path) {
        let mutated_bug = original_bug
            .lines()
            .filter(|l| l.trim() != "- browser-app-ffi")
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let _ = fs::write(&bug_report_path, mutated_bug);
        let bug_errors = validate_repo_state(
            &issue_repo,
            &issue_manifest_path,
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !bug_errors.iter().any(|e| {
            e.contains("Issue template crate dropdown drift")
                && e.contains("bug_report.yml")
                && e.contains("browser-app-ffi")
        }) {
            failures.push(format!(
                "Removing browser-app-ffi from bug_report.yml did not trigger expected crate dropdown drift error: {bug_errors:?}"
            ));
        }
        let _ = fs::write(&bug_report_path, original_bug);
    }

    // 12b. Stale crate slug in feature_request.yml
    let feature_req_path = issue_repo.join(".github/ISSUE_TEMPLATE/feature_request.yml");
    if let Ok(original_feat) = fs::read_to_string(&feature_req_path) {
        let mutated_feat = original_feat.replacen(
            "- browser-app-ffi",
            "- browser-app-ffi\n        - obsolete-stale-crate",
            1,
        );
        let _ = fs::write(&feature_req_path, mutated_feat);
        let feat_errors = validate_repo_state(
            &issue_repo,
            &issue_manifest_path,
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !feat_errors.iter().any(|e| {
            e.contains("Issue template crate dropdown drift")
                && e.contains("feature_request.yml")
                && e.contains("obsolete-stale-crate")
        }) {
            failures.push(format!(
                "Adding stale crate slug to feature_request.yml did not trigger expected crate dropdown drift error: {feat_errors:?}"
            ));
        }
        let _ = fs::write(&feature_req_path, original_feat);
    }

    // 12c. Missing required form keys in platform_compatibility.yml
    let platform_path = issue_repo.join(".github/ISSUE_TEMPLATE/platform_compatibility.yml");
    if let Ok(original_platform) = fs::read_to_string(&platform_path) {
        let _ = fs::write(&platform_path, "title: \"[Compat]: \"\n");
        let platform_errors = validate_repo_state(
            &issue_repo,
            &issue_manifest_path,
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !platform_errors
            .iter()
            .any(|e| e.contains("platform_compatibility.yml") && e.contains("name:"))
            || !platform_errors
                .iter()
                .any(|e| e.contains("platform_compatibility.yml") && e.contains("description:"))
            || !platform_errors
                .iter()
                .any(|e| e.contains("platform_compatibility.yml") && e.contains("body:"))
        {
            failures.push(format!(
                "Removing required form keys from platform_compatibility.yml did not trigger expected errors: {platform_errors:?}"
            ));
        }
        let _ = fs::write(&platform_path, original_platform);
    }

    // 12d. Missing file (security_or_compat_regression.yml) & malformed config.yml
    let sec_form_path = issue_repo.join(".github/ISSUE_TEMPLATE/security_or_compat_regression.yml");
    let config_path = issue_repo.join(".github/ISSUE_TEMPLATE/config.yml");
    let original_sec = fs::read_to_string(&sec_form_path).ok();
    let original_cfg = fs::read_to_string(&config_path).ok();
    let _ = fs::remove_file(&sec_form_path);
    let _ = fs::write(&config_path, "blank_issues_enabled: maybe\n");
    let missing_and_cfg_errors = validate_repo_state(
        &issue_repo,
        &issue_manifest_path,
        ValidateOptions {
            check_milestone_lag: false,
            ..ValidateOptions::default()
        },
    );
    if !missing_and_cfg_errors.iter().any(|e| {
        e.contains("missing required file") && e.contains("security_or_compat_regression.yml")
    }) {
        failures.push(format!(
            "Deleting security_or_compat_regression.yml did not trigger expected missing-file error: {missing_and_cfg_errors:?}"
        ));
    }
    if !missing_and_cfg_errors
        .iter()
        .any(|e| e.contains("config.yml") && e.contains("blank_issues_enabled"))
    {
        failures.push(format!(
            "Malformed config.yml did not trigger expected blank_issues_enabled error: {missing_and_cfg_errors:?}"
        ));
    }
    if let Some(sec) = original_sec {
        let _ = fs::write(&sec_form_path, sec);
    }
    if let Some(cfg) = original_cfg {
        let _ = fs::write(&config_path, cfg);
    }

    // 13. ADR 0005 stable-tag release.yml `net` drift detection
    let release_wf_path = issue_repo.join(".github/workflows/release.yml");
    if let Ok(original_release) = fs::read_to_string(&release_wf_path) {
        let mutated_release = original_release.replacen(
            "DESKTOP_FEATURES: \"",
            "DESKTOP_FEATURES: \"net,",
            1,
        );
        let _ = fs::write(&release_wf_path, mutated_release);
        let release_errors = validate_repo_state(
            &issue_repo,
            &issue_manifest_path,
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !release_errors
            .iter()
            .any(|e| e.contains("ADR 0005") && e.contains("DESKTOP_FEATURES"))
        {
            failures.push(format!(
                "Injecting `net` into release.yml DESKTOP_FEATURES did not trigger ADR 0005 error: {release_errors:?}"
            ));
        }
        let _ = fs::write(&release_wf_path, original_release);
    }

    if !failures.is_empty() {
        eprintln!("Self-test FAILED:");
        for item in &failures {
            eprintln!("  - {item}");
        }
        return 1;
    }

    println!(
        "Self-test PASSED (live repo-state.json & CI manifest parity validation, wasmtime/wasmtime-wasi ban enforcement, deny.toml/ADR 0003 exception & ban-wrapper parity enforcement, ADR 0006 transport & default-feature enforcement, GitHub issue template & crate-dropdown parity enforcement, workspace dependency inheritance enforcement, manifest & doc crate-count drift detection, milestone freshness detection, CI parity drift detection, stale-claim detection, policy-contradiction detection, and clean-spec verification)."
    );
    0
}
