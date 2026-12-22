//! Documentation and compliance sync verification.
//!
//! Pure-Rust, zero-dependency replacement for `scripts/check_docs_sync.sh`.

mod governance;
mod parity;
mod truth_guards;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::audit::DEFAULT_MAX_COMMIT_LAG;
use crate::compliance_sync::check_compliance_docs;
use crate::json::{JsonValue, parse_json};
use crate::licenses;

use governance::{
    check_chrome_render_action_parity, check_cli_copy_hygiene, check_doc_readability,
    check_privacy_config_alignment, check_registry_metadata, check_repo_state_and_doc_counts,
};
use parity::{
    check_contributor_funnel_docs, check_crate_readmes_parity, check_llms_txt_sync,
    check_workflow_doc_parity,
};
use truth_guards::{
    check_capability_truth_invariants, check_cross_device_feature_matrix,
    check_readme_license_and_cli_hygiene, check_readme_prerelease_tag_parity,
};

#[derive(Debug, Clone, Copy)]
pub struct DocsSyncOptions {
    pub max_commit_lag: usize,
    pub require_git_history: bool,
}

impl Default for DocsSyncOptions {
    fn default() -> Self {
        Self {
            max_commit_lag: DEFAULT_MAX_COMMIT_LAG,
            require_git_history: false,
        }
    }
}

pub fn run_check_docs_sync(
    repo_root: &Path,
    readme_override: Option<&Path>,
    main_rs_override: Option<&Path>,
    opts: DocsSyncOptions,
) -> i32 {
    let readme_path = readme_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repo_root.join("README.md"));
    let main_rs_path = main_rs_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repo_root.join("crates/browser-app/src/main.rs"));

    if !readme_path.is_file() {
        eprintln!("ERROR: README not found at {}", readme_path.display());
        return 1;
    }
    if !main_rs_path.is_file() {
        eprintln!(
            "ERROR: browser-app main.rs not found at {}",
            main_rs_path.display()
        );
        return 1;
    }

    let manifest_path = repo_root.join("Cargo.toml");
    let meta_out = match Command::new("cargo")
        .args([
            "metadata",
            "--manifest-path",
            &manifest_path.to_string_lossy(),
            "--no-deps",
            "--format-version",
            "1",
        ])
        .current_dir(repo_root)
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ERROR: Failed to spawn `cargo metadata`: {e}");
            return 1;
        }
    };
    if !meta_out.status.success() {
        eprintln!(
            "ERROR: `cargo metadata --no-deps --format-version 1` failed:\n{}",
            String::from_utf8_lossy(&meta_out.stderr)
        );
        return 1;
    }

    let meta_str = match String::from_utf8(meta_out.stdout) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: Invalid UTF-8 from `cargo metadata`: {e}");
            return 1;
        }
    };
    let metadata = match parse_json(&meta_str) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: Failed to parse `cargo metadata` JSON: {e}");
            return 1;
        }
    };

    let readme = match fs::read_to_string(&readme_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: Failed to read {}: {e}", readme_path.display());
            return 1;
        }
    };
    let main_rs = match fs::read_to_string(&main_rs_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: Failed to read {}: {e}", main_rs_path.display());
            return 1;
        }
    };

    let mut errors: Vec<String> = Vec::new();

    // -----------------------------------------------------------------------
    // 1. Verify internal workspace crate dependencies in README.md table
    // -----------------------------------------------------------------------
    let mut workspace_packages: BTreeMap<String, &JsonValue> = BTreeMap::new();
    if let Some(pkgs) = metadata.get("packages").and_then(JsonValue::as_array) {
        for pkg in pkgs {
            if let Some(name) = pkg.get("name").and_then(JsonValue::as_str) {
                workspace_packages.insert(name.to_string(), pkg);
            }
        }
    }

    let mut actual_internal_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, pkg) in &workspace_packages {
        let mut deps = BTreeSet::new();
        if let Some(raw_deps) = pkg.get("dependencies").and_then(JsonValue::as_array) {
            for dep in raw_deps {
                if let Some(dep_name) = dep.get("name").and_then(JsonValue::as_str)
                    && workspace_packages.contains_key(dep_name)
                {
                    deps.insert(dep_name.to_string());
                }
            }
        }
        actual_internal_deps.insert(name.clone(), deps.into_iter().collect());
    }

    let documented_deps = parse_readme_crate_deps(&readme);
    for (crate_name, expected) in &actual_internal_deps {
        match documented_deps.get(crate_name) {
            None => errors.push(format!(
                "Crate `{crate_name}` is in workspace metadata but missing from README.md crate table."
            )),
            Some(found) if found != expected => errors.push(format!(
                "Dependency mismatch for `{crate_name}`: README.md lists {found:?}, but Cargo.toml metadata has {expected:?}."
            )),
            _ => {}
        }
    }
    for crate_name in documented_deps.keys() {
        if !actual_internal_deps.contains_key(crate_name) {
            errors.push(format!(
                "README.md documents crate `{crate_name}` which is not a workspace member."
            ));
        }
    }

    // -----------------------------------------------------------------------
    // 2. Verify browser-app CLI flags in README.md match crates/browser-app/src/main.rs (+ cli.rs)
    // -----------------------------------------------------------------------
    let main_rs_prod = main_rs.split("#[cfg(test)]").next().unwrap_or(&main_rs);
    let mut parsed_flags = extract_quoted_cli_flags(main_rs_prod);
    let cli_rs_path = main_rs_path.with_file_name("cli.rs");
    let cli_rs_content = if cli_rs_path.is_file() {
        fs::read_to_string(&cli_rs_path).ok()
    } else {
        None
    };
    if let Some(ref cli_rs) = cli_rs_content {
        let cli_rs_prod = cli_rs.split("#[cfg(test)]").next().unwrap_or(cli_rs);
        parsed_flags.extend(extract_quoted_cli_flags(cli_rs_prod));
    }
    let documented_flags = extract_readme_cli_flags(&readme);

    let unknown_doc_flags: Vec<&String> = documented_flags.difference(&parsed_flags).collect();
    if !unknown_doc_flags.is_empty() {
        errors.push(format!(
            "README.md documents unparsed browser-app CLI flag(s) {unknown_doc_flags:?}; \
             crates/browser-app/src/main.rs only parses {:?}.",
            parsed_flags.iter().collect::<Vec<_>>()
        ));
    }
    let undocumented_flags: Vec<&String> = parsed_flags.difference(&documented_flags).collect();
    if !undocumented_flags.is_empty() {
        errors.push(format!(
            "crates/browser-app/src/main.rs parses CLI flag(s) {undocumented_flags:?} \
             that are not documented in README.md `cargo run -p browser-app -- ...` examples."
        ));
    }

    // -----------------------------------------------------------------------
    // 3. Verify browser-migrator format claims match Cargo dependencies
    // -----------------------------------------------------------------------
    let mut has_toml_dep = false;
    match workspace_packages.get("browser-migrator") {
        None => errors
            .push("Workspace package `browser-migrator` not found in cargo metadata.".to_string()),
        Some(migrator_pkg) => {
            has_toml_dep = migrator_pkg
                .get("dependencies")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .any(|d| d.get("name").and_then(JsonValue::as_str) == Some("toml"))
                })
                .unwrap_or(false);
            let migrator_row = readme.lines().find(|line| {
                let trimmed = line.trim_start();
                trimmed.starts_with('|')
                    && trimmed[1..]
                        .trim_start()
                        .starts_with("`crates/browser-migrator`")
            });
            match migrator_row {
                None => errors.push(
                    "README.md is missing a `crates/browser-migrator` row in the crate table."
                        .to_string(),
                ),
                Some(row) if !has_toml_dep => {
                    if contains_json_slash_toml(row) {
                        errors.push(
                            "README.md claims `JSON/TOML` bundles for `browser-migrator`, \
                             but `crates/browser-migrator/Cargo.toml` has no `toml` dependency."
                                .to_string(),
                        );
                    }
                    if !row.contains("JsonPortableMigrator") {
                        errors.push(
                            "README.md `browser-migrator` row should reference `JsonPortableMigrator` \
                             for its implemented JSON portable bundle support."
                                .to_string(),
                        );
                    }
                }
                _ => {}
            }
        }
    }

    // -----------------------------------------------------------------------
    // 4. Verify required root compliance files exist and are linked in README.md
    // -----------------------------------------------------------------------
    let compliance_files = [
        "PRIVACY.md",
        "SECURITY.md",
        "ACCESSIBILITY.md",
        "THIRD_PARTY_LICENSES.md",
    ];
    for rel_path in compliance_files {
        if !repo_root.join(rel_path).is_file() {
            errors.push(format!(
                "Missing required root compliance document `{rel_path}`."
            ));
        }
        if !has_markdown_link_to(&readme, rel_path) {
            errors.push(format!(
                "README.md is missing an internal Markdown link to `{rel_path}`."
            ));
        }
    }

    // -----------------------------------------------------------------------
    // 5. Verify PrivacyConfig::default() aligns with implemented default features
    // -----------------------------------------------------------------------
    check_privacy_config_alignment(repo_root, &mut errors);

    // -----------------------------------------------------------------------
    // 6. Verify repo-state.json, AGENTS.md, README.md, and ADR 0001 crate counts & freshness
    // -----------------------------------------------------------------------
    let expected_crate_count = actual_internal_deps.len();
    let expected_crate_names: Vec<String> = actual_internal_deps.keys().cloned().collect();
    errors.extend(
        crate::audit::adr_sync::check_adr_0001_deps_against_metadata(
            repo_root,
            &actual_internal_deps,
        ),
    );
    check_compliance_docs(repo_root, &expected_crate_names, &mut errors);
    check_repo_state_and_doc_counts(
        repo_root,
        &readme,
        expected_crate_count,
        &expected_crate_names,
        opts,
        &mut errors,
    );

    // -----------------------------------------------------------------------
    // 7. Verify workspace crate registry discovery metadata
    // -----------------------------------------------------------------------
    check_registry_metadata(repo_root, &workspace_packages, &mut errors);

    // -----------------------------------------------------------------------
    // 9. Verify core doc readability (<= 500-char lines) & PR-citation density (<= 2)
    // -----------------------------------------------------------------------
    check_doc_readability(repo_root, &readme, &mut errors);

    // -----------------------------------------------------------------------
    // 10. Verify CLI copy hygiene in crates/browser-app/src/main.rs
    // -----------------------------------------------------------------------
    check_cli_copy_hygiene(main_rs_prod, &mut errors);

    // -----------------------------------------------------------------------
    // 11. Verify ChromeRenderAction wiring parity (browser-ui -> browser-app)
    // -----------------------------------------------------------------------
    check_chrome_render_action_parity(repo_root, main_rs_prod, &mut errors);

    // -----------------------------------------------------------------------
    // 12. Verify contributor-funnel docs (CONTRIBUTING.md, issue config, SUPPORT.md)
    // -----------------------------------------------------------------------
    check_contributor_funnel_docs(repo_root, &mut errors);

    // -----------------------------------------------------------------------
    // 13. Verify per-crate README parity (features, pub mods, CLI flags, C-ABI)
    // -----------------------------------------------------------------------
    check_crate_readmes_parity(repo_root, &workspace_packages, &parsed_flags, &mut errors);

    // -----------------------------------------------------------------------
    // 14. Verify docs/github-automation.md workflow parity & llms.txt sync
    // -----------------------------------------------------------------------
    check_workflow_doc_parity(repo_root, &mut errors);
    check_llms_txt_sync(
        repo_root,
        expected_crate_count,
        &expected_crate_names,
        &parsed_flags,
        &mut errors,
    );

    // -----------------------------------------------------------------------
    // 15. Verify README license badge & CLI deduplication, cross-device feature matrix,
    //     and capability-truth invariants against live manifests
    // -----------------------------------------------------------------------
    check_readme_license_and_cli_hygiene(repo_root, &readme, &mut errors);
    check_readme_prerelease_tag_parity(repo_root, &readme, &mut errors);
    check_cross_device_feature_matrix(repo_root, &mut errors);
    check_capability_truth_invariants(repo_root, &readme, &mut errors);

    if !errors.is_empty() {
        eprintln!("Documentation sync check FAILED:");
        for err in &errors {
            eprintln!("  - {err}");
        }
        return 1;
    }

    println!(
        "Documentation sync check PASSED ({} workspace crates, CLI flags={:?}, browser-migrator toml_dep={}, compliance_docs={}, registry_metadata=verified, readability_and_ux_guards=verified, crate_readmes=verified, llms_txt=verified).",
        actual_internal_deps.len(),
        parsed_flags.iter().collect::<Vec<_>>(),
        has_toml_dep,
        compliance_files.len(),
    );

    // -----------------------------------------------------------------------
    // 8. Verify THIRD_PARTY_LICENSES.md freshness against Cargo.lock / deny.toml
    // -----------------------------------------------------------------------
    licenses::run_generate_licenses(repo_root, true, None)
}

fn parse_readme_crate_deps(readme: &str) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for line in readme.lines() {
        if !line.starts_with('|') {
            continue;
        }
        let mut cells = line.split('|').skip(1);
        let Some(first) = cells.next() else {
            continue;
        };
        let Some(second) = cells.next() else {
            continue;
        };
        let first = first.trim();
        let Some(rest) = first.strip_prefix("`crates/") else {
            continue;
        };
        let Some(crate_name) = rest.strip_suffix('`') else {
            continue;
        };
        if crate_name.is_empty()
            || !crate_name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            continue;
        }
        let deps_cell = second.trim();
        let lower = deps_cell.to_lowercase();
        if matches!(lower.as_str(), "`none`" | "none" | "-" | "—") {
            out.insert(crate_name.to_string(), Vec::new());
        } else {
            let mut deps = extract_backtick_crate_names(deps_cell);
            deps.sort();
            out.insert(crate_name.to_string(), deps);
        }
    }
    out
}

fn extract_backtick_crate_names(cell: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = cell;
    while let Some(start) = rest.find('`') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('`') else {
            break;
        };
        let token = &rest[..end];
        if !token.is_empty()
            && token
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            out.push(token.to_string());
        }
        rest = &rest[end + 1..];
    }
    out
}

pub(super) fn extract_quoted_cli_flags(src: &str) -> BTreeSet<String> {
    let mut flags = BTreeSet::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    let s = &src[start..i];
                    if is_cli_flag(s) {
                        flags.insert(s.to_string());
                    }
                    break;
                }
                i += 1;
            }
        }
        i += 1;
    }
    flags
}

pub(super) fn is_cli_flag(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("--") else {
        return false;
    };
    let mut chars = rest.bytes();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    chars.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn extract_readme_cli_flags(readme: &str) -> BTreeSet<String> {
    let mut flags = BTreeSet::new();
    for line in readme.lines() {
        if let Some(idx) = line.find("cargo") {
            let sub = &line[idx..];
            let tokens: Vec<&str> = sub.split_whitespace().collect();
            if tokens.len() >= 5
                && tokens[0] == "cargo"
                && tokens[1] == "run"
                && tokens[2] == "-p"
                && tokens[3] == "browser-app"
            {
                let mut pos = 4;
                if tokens.get(pos) == Some(&"--features") && tokens.len() > pos + 1 {
                    pos += 2;
                }
                if tokens.get(pos) == Some(&"--") {
                    for tok in &tokens[pos + 1..] {
                        let cleaned =
                            tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
                        if is_cli_flag(cleaned) {
                            flags.insert(cleaned.to_string());
                        }
                    }
                }
            }
        }
    }
    flags
}

fn contains_json_slash_toml(row: &str) -> bool {
    let lower = row.to_lowercase();
    let mut rest = lower.as_str();
    while let Some(pos) = rest.find("json") {
        let after = rest[pos + 4..].trim_start();
        if let Some(after_slash) = after.strip_prefix('/')
            && after_slash.trim_start().starts_with("toml")
        {
            return true;
        }
        rest = &rest[pos + 4..];
    }
    false
}

pub(super) fn has_markdown_link_to(markdown: &str, rel_path: &str) -> bool {
    let mut rest = markdown;
    while let Some(idx) = rest.find("](") {
        rest = &rest[idx + 2..];
        let Some(end) = rest.find(')') else {
            break;
        };
        let target = &rest[..end];
        let without_dot = target.strip_prefix("./").unwrap_or(target);
        let path_part = without_dot.split('#').next().unwrap_or(without_dot);
        if path_part == rel_path {
            return true;
        }
        rest = &rest[end + 1..];
    }
    false
}
