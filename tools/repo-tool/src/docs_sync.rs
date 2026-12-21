//! Documentation and compliance sync verification.
//!
//! Pure-Rust, zero-dependency replacement for `scripts/check_docs_sync.sh`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::audit::{
    ADR_0001_REL_PATH, DEFAULT_MAX_COMMIT_LAG, check_issue_template_sync,
    extract_crate_count_mentions, extract_doc_crate_table_names, extract_milestone_pr_commit,
};
use crate::compliance_sync::{check_compliance_docs, check_markdown_readability};
#[cfg(test)]
use crate::compliance_sync::{count_pr_citations, is_badge_line};
use crate::json::{JsonValue, parse_json};
use crate::licenses;
use crate::toml_parser::{TomlValue, parse_toml};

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
    // 14. Verify llms.txt coverage, workflow/ADR links, and freshness
    // -----------------------------------------------------------------------
    check_llms_txt_sync(
        repo_root,
        expected_crate_count,
        &expected_crate_names,
        &mut errors,
    );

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

fn extract_quoted_cli_flags(src: &str) -> BTreeSet<String> {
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

fn is_cli_flag(s: &str) -> bool {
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

fn has_markdown_link_to(markdown: &str, rel_path: &str) -> bool {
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

fn check_privacy_config_alignment(repo_root: &Path, errors: &mut Vec<String>) {
    let config_rs_path = repo_root.join("crates/browser-core/src/config.rs");
    let web_engine_toml_path = repo_root.join("crates/web-engine/Cargo.toml");

    if !config_rs_path.is_file() {
        errors.push("Missing `crates/browser-core/src/config.rs` for PrivacyConfig check.".into());
        return;
    }
    if !web_engine_toml_path.is_file() {
        errors.push("Missing `crates/web-engine/Cargo.toml` for default feature check.".into());
        return;
    }

    let web_engine_toml = match fs::read_to_string(&web_engine_toml_path)
        .map_err(|e| e.to_string())
        .and_then(|s| parse_toml(&s).map_err(|e| e.to_string()))
    {
        Ok(t) => t,
        Err(e) => {
            errors.push(format!(
                "Failed to parse `crates/web-engine/Cargo.toml`: {e}"
            ));
            return;
        }
    };
    let adblock_in_default = web_engine_toml
        .get("features")
        .and_then(|f| f.get("default"))
        .and_then(TomlValue::as_array)
        .map(|arr| arr.iter().any(|v| v.as_str() == Some("adblock")))
        .unwrap_or(false);

    let config_rs = match fs::read_to_string(&config_rs_path) {
        Ok(s) => s,
        Err(e) => {
            errors.push(format!(
                "Failed to read `crates/browser-core/src/config.rs`: {e}"
            ));
            return;
        }
    };

    let Some(body) = extract_impl_default_body(&config_rs, "PrivacyConfig") else {
        errors.push(
            "Could not locate `impl Default for PrivacyConfig` in `crates/browser-core/src/config.rs`."
                .into(),
        );
        return;
    };

    let adblock_default = extract_bool_field(body, "adblock_enabled");
    let taint_default = extract_bool_field(body, "strict_taint_firewall");
    let dnt_default = extract_bool_field(body, "send_do_not_track");

    match adblock_default {
        None => errors.push("Could not parse `adblock_enabled` in `PrivacyConfig::default()`.".into()),
        Some(v) if v != adblock_in_default => errors.push(format!(
            "`PrivacyConfig::default().adblock_enabled` is `{v}`, \
             but `adblock` in `crates/web-engine/Cargo.toml` default features is `{adblock_in_default}`."
        )),
        _ => {}
    }

    if taint_default != Some(true) {
        errors.push(format!(
            "`PrivacyConfig::default().strict_taint_firewall` must be `true`, got `{taint_default:?}`."
        ));
    }

    if dnt_default != Some(false) {
        errors.push(format!(
            "`PrivacyConfig::default().send_do_not_track` must be `false` while `DNT: 1` header emission is not enabled by default (`net` is opt-in), got `{dnt_default:?}`."
        ));
    }
}

fn extract_impl_default_body<'a>(src: &'a str, type_name: &str) -> Option<&'a str> {
    let needle = format!("impl Default for {type_name}");
    let idx = src.find(&needle)?;
    let after = &src[idx + needle.len()..];
    let brace_pos = after.find('{')?;
    let body_start = idx + needle.len() + brace_pos + 1;
    let rest = &src[body_start..];
    let end = rest.find("\n}")?;
    Some(&rest[..end])
}

fn extract_bool_field(body: &str, field_name: &str) -> Option<bool> {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(after) = trimmed.strip_prefix(field_name) {
            let after = after.trim_start();
            if let Some(after_colon) = after.strip_prefix(':') {
                let val = after_colon.trim_start().trim_end_matches(',').trim();
                if val == "true" {
                    return Some(true);
                }
                if val == "false" {
                    return Some(false);
                }
            }
        }
    }
    None
}

fn check_repo_state_and_doc_counts(
    repo_root: &Path,
    readme: &str,
    expected_crate_count: usize,
    expected_crate_names: &[String],
    opts: DocsSyncOptions,
    errors: &mut Vec<String>,
) {
    let mut repo_state_pr: Option<u64> = None;
    let repo_state_path = repo_root.join("repo-state.json");
    if !repo_state_path.is_file() {
        errors.push("Missing `repo-state.json` manifest at repository root.".into());
    } else {
        match fs::read_to_string(&repo_state_path)
            .map_err(|e| e.to_string())
            .and_then(|s| parse_json(&s).map_err(|e| e.to_string()))
        {
            Err(e) => errors.push(format!("Invalid JSON in `repo-state.json`: {e}")),
            Ok(repo_state) => {
                repo_state_pr = repo_state
                    .get("latest_merged_pr")
                    .and_then(JsonValue::as_i64)
                    .and_then(|v| u64::try_from(v).ok());
                let manifest_crates: Option<Vec<String>> = repo_state
                    .get("workspace_crates")
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        let mut v: Vec<String> = arr
                            .iter()
                            .filter_map(JsonValue::as_str)
                            .map(str::to_string)
                            .collect();
                        v.sort();
                        v
                    });
                if manifest_crates.as_deref() != Some(expected_crate_names) {
                    errors.push(format!(
                        "`repo-state.json` workspace_crates does not match Cargo workspace ({expected_crate_count} crates: {expected_crate_names:?})."
                    ));
                }

                let milestone_phase = repo_state
                    .get("milestone_phase")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                match extract_milestone_pr_commit(milestone_phase) {
                    None => errors.push(
                        "`repo-state.json` `milestone_phase` must record a milestone PR and commit SHA (e.g. `PR #98 (46e585f6)`)."
                            .into(),
                    ),
                    Some((pr_num, commit_sha)) => {
                        if repo_state_pr.is_none() {
                            repo_state_pr = pr_num.parse::<u64>().ok();
                        }
                        check_git_milestone_lag(
                            repo_root,
                            "`repo-state.json`",
                            &pr_num,
                            &commit_sha,
                            opts,
                            errors,
                        );
                    }
                }
            }
        }
    }

    check_changelog_freshness(repo_root, repo_state_pr, opts, errors);

    let agents_text = fs::read_to_string(repo_root.join("AGENTS.md")).ok();
    let adr_text = fs::read_to_string(repo_root.join(ADR_0001_REL_PATH)).ok();

    let targets: [(&str, Option<&str>); 3] = [
        ("README.md", Some(readme)),
        ("AGENTS.md", agents_text.as_deref()),
        (ADR_0001_REL_PATH, adr_text.as_deref()),
    ];

    for (doc_name, doc_opt) in targets {
        let Some(doc_text) = doc_opt else {
            errors.push(format!("Missing `{doc_name}` in repository."));
            continue;
        };
        for (matched_text, count) in extract_crate_count_mentions(doc_text) {
            if count != expected_crate_count {
                errors.push(format!(
                    "`{doc_name}` references stale crate count `{matched_text}` (workspace has {expected_crate_count} crates)."
                ));
            }
        }
        if doc_name == "AGENTS.md" {
            let agents_crates: Vec<String> = extract_doc_crate_table_names(doc_text)
                .into_iter()
                .collect();
            if agents_crates != expected_crate_names {
                let expected_set: BTreeSet<&String> = expected_crate_names.iter().collect();
                let found_set: BTreeSet<&String> = agents_crates.iter().collect();
                let missing: Vec<&String> = expected_set.difference(&found_set).copied().collect();
                let extra: Vec<&String> = found_set.difference(&expected_set).copied().collect();
                errors.push(format!(
                    "`AGENTS.md` crate table ({} crates) does not match Cargo workspace ({expected_crate_count} crates): missing={missing:?}, extra={extra:?}.",
                    agents_crates.len()
                ));
            }
        } else if doc_name == ADR_0001_REL_PATH {
            let missing_adr: Vec<String> = expected_crate_names
                .iter()
                .filter(|c| !doc_text.contains(&format!("`crates/{c}`")))
                .map(|c| format!("crates/{c}"))
                .collect();
            if !missing_adr.is_empty() {
                errors.push(format!(
                    "`{doc_name}` is missing workspace crate path(s): {missing_adr:?}."
                ));
            }
        }
    }

    errors.extend(check_issue_template_sync(repo_root, expected_crate_names));
}

fn check_git_milestone_lag(
    repo_root: &Path,
    source_label: &str,
    pr_num: &str,
    commit_sha: &str,
    opts: DocsSyncOptions,
    errors: &mut Vec<String>,
) {
    if !repo_root.join(".git").exists() {
        if opts.require_git_history {
            errors.push(format!(
                "Git repository metadata not found under {} while verifying {source_label} milestone PR #{pr_num} ({commit_sha}).",
                repo_root.display()
            ));
        }
        return;
    }

    let repo_str = repo_root.to_string_lossy().to_string();
    let verify = Command::new("git")
        .args([
            "-C",
            &repo_str,
            "rev-parse",
            "--verify",
            &format!("{commit_sha}^{{commit}}"),
        ])
        .output();

    let verified = verify.as_ref().map(|o| o.status.success()).unwrap_or(false);
    if !verified {
        let is_shallow = Command::new("git")
            .args(["-C", &repo_str, "rev-parse", "--is-shallow-repository"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "true")
            .unwrap_or(false);
        if is_shallow && !opts.require_git_history {
            eprintln!(
                "WARNING: shallow git clone cannot resolve {source_label} milestone PR #{pr_num} ({commit_sha}); \
                 skipping commit-lag check (pass --require-git-history with full history to enforce)."
            );
            return;
        }
        if is_shallow {
            errors.push(format!(
                "{source_label} milestone PR #{pr_num} ({commit_sha}) cannot be verified in a shallow git clone; \
                 fetch full git history (`fetch-depth: 0`) when running with `--require-git-history`."
            ));
        } else {
            errors.push(format!(
                "{source_label} references milestone PR #{pr_num} commit `{commit_sha}`, which was not found in git history."
            ));
        }
        return;
    }

    let lag_out = match Command::new("git")
        .args([
            "-C",
            &repo_str,
            "rev-list",
            "--count",
            &format!("{commit_sha}..HEAD"),
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            errors.push(format!(
                "Failed to compute commit lag for {source_label} milestone `{commit_sha}`: {e}"
            ));
            return;
        }
    };

    if !lag_out.status.success() {
        errors.push(format!(
            "Failed to compute commit lag for {source_label} milestone `{commit_sha}`: {}",
            String::from_utf8_lossy(&lag_out.stderr).trim()
        ));
        return;
    }

    let lag = String::from_utf8_lossy(&lag_out.stdout)
        .trim()
        .parse::<usize>()
        .unwrap_or(0);
    if lag > opts.max_commit_lag {
        errors.push(format!(
            "{source_label} milestone PR #{pr_num} ({commit_sha}) lags HEAD by {lag} commits (max allowed: {}).",
            opts.max_commit_lag
        ));
    }
}

fn check_changelog_freshness(
    repo_root: &Path,
    repo_state_pr: Option<u64>,
    opts: DocsSyncOptions,
    errors: &mut Vec<String>,
) {
    let changelog_path = repo_root.join("CHANGELOG.md");
    let Ok(changelog_text) = fs::read_to_string(&changelog_path) else {
        errors.push("Missing `CHANGELOG.md` at repository root.".into());
        return;
    };
    validate_changelog_freshness(repo_root, &changelog_text, repo_state_pr, opts, errors);
}

fn extract_changelog_header(changelog_text: &str) -> &str {
    for (idx, line) in changelog_text.lines().enumerate() {
        if line.trim() == "## [Unreleased]" {
            // Find byte offset of this line
            let mut offset = 0usize;
            for prev in changelog_text.lines().take(idx) {
                offset += prev.len() + 1;
            }
            return &changelog_text[..offset.min(changelog_text.len())];
        }
    }
    changelog_text
}

fn validate_changelog_freshness(
    repo_root: &Path,
    changelog_text: &str,
    repo_state_pr: Option<u64>,
    opts: DocsSyncOptions,
    errors: &mut Vec<String>,
) {
    let header = extract_changelog_header(changelog_text);
    let Some((pr_num, commit_sha)) = extract_milestone_pr_commit(header) else {
        errors.push(
            "`CHANGELOG.md` pre-release header above `## [Unreleased]` must record a milestone PR and commit SHA (e.g. `PR #386 (`2ac0fcdd`)`)."
                .into(),
        );
        return;
    };

    if let (Some(repo_pr), Ok(changelog_pr)) = (repo_state_pr, pr_num.parse::<u64>())
        && repo_pr > changelog_pr
        && (repo_pr - changelog_pr) as usize > opts.max_commit_lag
    {
        errors.push(format!(
            "`CHANGELOG.md` milestone PR #{changelog_pr} lags `repo-state.json` PR #{repo_pr} by {} PRs (max allowed: {}).",
            repo_pr - changelog_pr,
            opts.max_commit_lag
        ));
    }

    check_git_milestone_lag(
        repo_root,
        "`CHANGELOG.md`",
        &pr_num,
        &commit_sha,
        opts,
        errors,
    );
}

fn check_registry_metadata(
    repo_root: &Path,
    workspace_packages: &BTreeMap<String, &JsonValue>,
    errors: &mut Vec<String>,
) {
    for (crate_name, pkg) in workspace_packages {
        let manifest_path_str = pkg
            .get("manifest_path")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let manifest_path = Path::new(manifest_path_str);
        let rel_manifest = manifest_path
            .strip_prefix(repo_root)
            .unwrap_or(manifest_path);
        let crate_dir = manifest_path.parent().unwrap_or(repo_root);

        let homepage = pkg
            .get("homepage")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        if homepage.trim().is_empty() {
            errors.push(format!(
                "Crate `{crate_name}` is missing a non-empty `homepage` in `{}`.",
                rel_manifest.display()
            ));
        }

        let documentation = pkg
            .get("documentation")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        if documentation.trim().is_empty() {
            errors.push(format!(
                "Crate `{crate_name}` is missing a non-empty `documentation` in `{}`.",
                rel_manifest.display()
            ));
        }

        let readme_rel = pkg.get("readme").and_then(JsonValue::as_str).unwrap_or("");
        if readme_rel.trim().is_empty() {
            errors.push(format!(
                "Crate `{crate_name}` is missing a non-empty `readme` in `{}`.",
                rel_manifest.display()
            ));
        } else {
            let readme_file = crate_dir.join(readme_rel);
            if !readme_file.is_file() {
                let rel_dir = crate_dir.strip_prefix(repo_root).unwrap_or(crate_dir);
                errors.push(format!(
                    "Crate `{crate_name}` sets `readme = \"{readme_rel}\"`, but `{}` does not exist.",
                    rel_dir.join(readme_rel).display()
                ));
            }
        }

        match pkg.get("keywords").and_then(JsonValue::as_array) {
            Some(kws) if (1..=5).contains(&kws.len()) => {
                let mut seen = BTreeSet::new();
                for kw_val in kws {
                    match kw_val.as_str() {
                        Some(kw) if is_valid_keyword(kw) => {
                            if !seen.insert(kw.to_lowercase()) {
                                errors.push(format!(
                                    "Crate `{crate_name}` has duplicate keyword `{kw}`."
                                ));
                            }
                        }
                        _ => errors.push(format!(
                            "Crate `{crate_name}` has invalid ASCII keyword `{kw_val:?}` (must be 1-20 ASCII characters matching `[A-Za-z0-9][A-Za-z0-9_-]*`)."
                        )),
                    }
                }
            }
            other => errors.push(format!(
                "Crate `{crate_name}` must declare 1 to 5 `keywords`, got {other:?}."
            )),
        }

        match pkg.get("categories").and_then(JsonValue::as_array) {
            Some(cats) if (1..=5).contains(&cats.len()) => {
                let mut seen = BTreeSet::new();
                for cat_val in cats {
                    match cat_val.as_str() {
                        Some(cat) if is_valid_category(cat) => {
                            if !seen.insert(cat.to_string()) {
                                errors.push(format!(
                                    "Crate `{crate_name}` has duplicate category slug `{cat}`."
                                ));
                            }
                        }
                        _ => errors.push(format!(
                            "Crate `{crate_name}` has invalid category slug `{cat_val:?}`."
                        )),
                    }
                }
            }
            other => errors.push(format!(
                "Crate `{crate_name}` must declare 1 to 5 `categories`, got {other:?}."
            )),
        }
    }
}

fn is_valid_keyword(kw: &str) -> bool {
    if !kw.is_ascii() || kw.is_empty() || kw.len() > 20 {
        return false;
    }
    let bytes = kw.as_bytes();
    bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

fn is_valid_category(cat: &str) -> bool {
    if !cat.is_ascii() || cat.is_empty() {
        return false;
    }
    cat.split("::").all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn collect_top_level_docs_md(repo_root: &Path) -> Vec<String> {
    let docs_dir = repo_root.join("docs");
    let Ok(entries) = fs::read_dir(&docs_dir) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.ends_with(".md") {
            paths.push(format!("docs/{name}"));
        }
    }
    paths.sort();
    paths
}

fn check_doc_readability(repo_root: &Path, readme: &str, errors: &mut Vec<String>) {
    let agents = fs::read_to_string(repo_root.join("AGENTS.md")).ok();
    let contributing = fs::read_to_string(repo_root.join("CONTRIBUTING.md")).ok();
    let changelog = fs::read_to_string(repo_root.join("CHANGELOG.md")).ok();
    let llms = fs::read_to_string(repo_root.join("llms.txt")).ok();

    let fixed_targets: [(&str, Option<&str>, bool); 5] = [
        ("README.md", Some(readme), true),
        ("AGENTS.md", agents.as_deref(), true),
        ("CONTRIBUTING.md", contributing.as_deref(), false),
        ("CHANGELOG.md", changelog.as_deref(), false),
        ("llms.txt", llms.as_deref(), true),
    ];

    for (doc_name, doc_opt, enforce_pr_limit) in fixed_targets {
        let Some(doc_text) = doc_opt else {
            errors.push(format!(
                "Missing `{doc_name}` for readability guardrail check."
            ));
            continue;
        };

        check_markdown_readability(doc_name, doc_text, enforce_pr_limit, errors);
    }

    let docs_md = collect_top_level_docs_md(repo_root);
    if !docs_md.iter().any(|p| p == "docs/roadmap.md") {
        errors.push("Missing `docs/roadmap.md` for readability guardrail check.".into());
    }
    for rel_path in docs_md {
        match fs::read_to_string(repo_root.join(&rel_path)) {
            Ok(doc_text) => {
                check_markdown_readability(&rel_path, &doc_text, true, errors);
            }
            Err(err) => {
                errors.push(format!(
                    "Failed to read `{rel_path}` for readability guardrail check: {err}"
                ));
            }
        }
    }
}

fn extract_macro_calls(source: &str, macro_name: &str) -> Vec<(usize, String)> {
    let mut calls = Vec::new();
    let needle = format!("{macro_name}!");
    let bytes = source.as_bytes();
    let mut search_from = 0;

    while let Some(rel_pos) = source[search_from..].find(&needle) {
        let pos = search_from + rel_pos;
        let prev_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let mut cursor = pos + needle.len();
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if prev_ok && cursor < bytes.len() && bytes[cursor] == b'(' {
            let start_idx = cursor + 1;
            let mut depth = 1usize;
            let mut in_str = false;
            let mut escaped = false;
            let mut idx = start_idx;
            while idx < bytes.len() && depth > 0 {
                let ch = bytes[idx];
                if in_str {
                    if escaped {
                        escaped = false;
                    } else if ch == b'\\' {
                        escaped = true;
                    } else if ch == b'"' {
                        in_str = false;
                    }
                } else if ch == b'"' {
                    in_str = true;
                } else if ch == b'(' {
                    depth += 1;
                } else if ch == b')' {
                    depth -= 1;
                }
                idx += 1;
            }
            let line_no = source[..pos].bytes().filter(|&b| b == b'\n').count() + 1;
            let end_idx = idx.saturating_sub(1).max(start_idx);
            calls.push((line_no, source[start_idx..end_idx].to_string()));
            search_from = idx;
        } else {
            search_from = pos + needle.len();
        }
    }
    calls
}

fn contains_phase_1(text: &str) -> bool {
    let lower = text.to_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i + 5 < bytes.len() {
        if lower[i..].starts_with("phase") {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if prev_ok {
                let mut j = i + 5;
                if j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'1' {
                        let next_ok = j + 1 == bytes.len()
                            || !(bytes[j + 1].is_ascii_alphanumeric() || bytes[j + 1] == b'_');
                        if next_ok {
                            return true;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn check_cli_copy_hygiene(main_rs_prod: &str, errors: &mut Vec<String>) {
    for (line_no, body) in extract_macro_calls(main_rs_prod, "println") {
        if body.contains("{:?}") || body.contains("{:#?}") {
            errors.push(format!(
                "CLI copy hygiene violation in `crates/browser-app/src/main.rs:{line_no}`: \
                 `println!` uses raw Debug formatting (`{{:?}}`); format user-facing labels cleanly."
            ));
        }
        if contains_phase_1(&body) {
            errors.push(format!(
                "CLI copy hygiene violation in `crates/browser-app/src/main.rs:{line_no}`: \
                 `println!` contains stale `Phase 1` banner text."
            ));
        }
    }

    for (line_no, body) in extract_macro_calls(main_rs_prod, "eprintln") {
        let has_debug_label = ["host", "mode", "layout"].iter().any(|label| {
            body.contains(&format!("{label}={{:?}}"))
                || body.contains(&format!("{label} = {{:?}}"))
                || body.contains(&format!("{label}={{:#?}}"))
                || body.contains(&format!("{label} = {{:#?}}"))
        });
        if has_debug_label {
            errors.push(format!(
                "CLI copy hygiene violation in `crates/browser-app/src/main.rs:{line_no}`: \
                 `eprintln!` uses raw Debug formatting for host/mode/layout."
            ));
        }
        if contains_phase_1(&body) {
            errors.push(format!(
                "CLI copy hygiene violation in `crates/browser-app/src/main.rs:{line_no}`: \
                 `eprintln!` contains stale `Phase 1` banner text."
            ));
        }
    }
}

fn check_chrome_render_action_parity(
    repo_root: &Path,
    main_rs_prod: &str,
    errors: &mut Vec<String>,
) {
    let chrome_rs_path = repo_root.join("crates/browser-ui/src/wgpu_host/chrome.rs");
    let desktop_host_rs_path = repo_root.join("crates/browser-app/src/desktop_host.rs");

    if !chrome_rs_path.is_file() {
        errors.push(
            "Missing `crates/browser-ui/src/wgpu_host/chrome.rs` for ChromeRenderAction parity check."
                .into(),
        );
        return;
    }

    let chrome_rs = match fs::read_to_string(&chrome_rs_path) {
        Ok(s) => s,
        Err(e) => {
            errors.push(format!(
                "Failed to read `crates/browser-ui/src/wgpu_host/chrome.rs`: {e}"
            ));
            return;
        }
    };

    let Some(enum_idx) = chrome_rs.find("pub enum ChromeRenderAction") else {
        errors.push(
            "Could not locate `pub enum ChromeRenderAction` in `crates/browser-ui/src/wgpu_host/chrome.rs`."
                .into(),
        );
        return;
    };
    let after_decl = &chrome_rs[enum_idx..];
    let Some(open_brace) = after_decl.find('{') else {
        errors.push("Malformed `pub enum ChromeRenderAction` declaration.".into());
        return;
    };
    let body_start = enum_idx + open_brace + 1;
    let bytes = chrome_rs.as_bytes();
    let mut pos = body_start;
    let mut depth = 1usize;
    while pos < bytes.len() && depth > 0 {
        if bytes[pos] == b'{' {
            depth += 1;
        } else if bytes[pos] == b'}' {
            depth -= 1;
        }
        pos += 1;
    }
    let enum_body = &chrome_rs[body_start..pos.saturating_sub(1)];

    let mut chrome_variants = Vec::new();
    let mut brace_depth: isize = 0;
    for raw_line in enum_body.lines() {
        let stripped = raw_line.split("//").next().unwrap_or("").trim();
        if brace_depth == 0
            && !stripped.is_empty()
            && !stripped.starts_with('#')
            && let Some(first_ch) = stripped.chars().next()
            && first_ch.is_ascii_uppercase()
        {
            let ident: String = stripped
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !ident.is_empty() {
                chrome_variants.push(ident);
            }
        }
        let opens = stripped.bytes().filter(|&b| b == b'{').count() as isize;
        let closes = stripped.bytes().filter(|&b| b == b'}').count() as isize;
        brace_depth += opens - closes;
    }

    if chrome_variants.is_empty() {
        errors.push("No variants parsed from `pub enum ChromeRenderAction`.".into());
        return;
    }

    let mut combined_handlers = main_rs_prod.to_string();
    if let Ok(desktop_host) = fs::read_to_string(&desktop_host_rs_path) {
        let prod = desktop_host
            .split("#[cfg(test)]")
            .next()
            .unwrap_or(&desktop_host);
        combined_handlers.push('\n');
        combined_handlers.push_str(prod);
    }

    let missing_variants: Vec<String> = chrome_variants
        .into_iter()
        .filter(|variant| {
            !contains_word(
                &combined_handlers,
                &format!("ChromeRenderAction::{variant}"),
            )
        })
        .collect();

    if !missing_variants.is_empty() {
        errors.push(format!(
            "Desktop GUI wiring parity violation: `ChromeRenderAction` variant(s) {missing_variants:?} \
             are not handled in `crates/browser-app/src/desktop_host.rs` or `main.rs`."
        ));
    }
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let end = pos + needle.len();
        let prev_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let next_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if prev_ok && next_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn check_contributor_funnel_docs(repo_root: &Path, errors: &mut Vec<String>) {
    let contributing_path = repo_root.join("CONTRIBUTING.md");
    let issue_config_path = repo_root.join(".github/ISSUE_TEMPLATE/config.yml");
    let support_path = repo_root.join("SUPPORT.md");

    let contributing = match fs::read_to_string(&contributing_path) {
        Ok(s) => Some(s),
        Err(e) => {
            errors.push(format!(
                "Missing or unreadable `CONTRIBUTING.md` for contributor-funnel check: {e}"
            ));
            None
        }
    };
    let issue_config = match fs::read_to_string(&issue_config_path) {
        Ok(s) => Some(s),
        Err(e) => {
            errors.push(format!(
                "Missing or unreadable `.github/ISSUE_TEMPLATE/config.yml` for contributor-funnel check: {e}"
            ));
            None
        }
    };
    let support = match fs::read_to_string(&support_path) {
        Ok(s) => Some(s),
        Err(e) => {
            errors.push(format!(
                "Missing or unreadable `SUPPORT.md` for contributor-funnel check: {e}"
            ));
            None
        }
    };

    if let (Some(contributing), Some(issue_config), Some(support)) = (
        contributing.as_deref(),
        issue_config.as_deref(),
        support.as_deref(),
    ) {
        validate_contributor_funnel_docs(contributing, issue_config, support, errors);
    }
}

fn validate_contributor_funnel_docs(
    contributing: &str,
    issue_config: &str,
    support: &str,
    errors: &mut Vec<String>,
) {
    for (idx, line) in contributing.lines().enumerate() {
        let line_no = idx + 1;
        let lower = line.to_lowercase();
        if lower.contains("rustup default stable")
            || lower.contains("rustup toolchain install stable")
        {
            errors.push(format!(
                "`CONTRIBUTING.md:{line_no}` instructs installing or defaulting to `stable` instead of honoring `rust-toolchain.toml`."
            ));
        }
        if lower.contains("iced-rs/iced") {
            errors.push(format!(
                "`CONTRIBUTING.md:{line_no}` references retired `iced-rs/iced`; use ADR 0004 `egui`/`wgpu`/`winit` guidance instead."
            ));
        }
    }

    let mut blank_issues_disabled = false;
    let mut in_contact_links = false;
    let mut has_discussions_contact_link = false;

    for raw_line in issue_config.lines() {
        let no_comment = raw_line.split('#').next().unwrap_or("");
        let trimmed = no_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_top_level = !no_comment.starts_with([' ', '\t']);
        if is_top_level {
            if let Some(val) = trimmed.strip_prefix("blank_issues_enabled:") {
                blank_issues_disabled = val.trim().eq_ignore_ascii_case("false");
                in_contact_links = false;
            } else {
                in_contact_links = trimmed.starts_with("contact_links:");
            }
            continue;
        }
        if in_contact_links {
            let candidate = trimmed.strip_prefix('-').unwrap_or(trimmed).trim();
            if let Some(raw_url) = candidate.strip_prefix("url:") {
                let url = raw_url
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_lowercase();
                if (url.starts_with("https://") || url.starts_with("http://"))
                    && url.contains("/discussions")
                {
                    has_discussions_contact_link = true;
                }
            }
        }
    }

    if blank_issues_disabled && !has_discussions_contact_link {
        errors.push(
            "`.github/ISSUE_TEMPLATE/config.yml` sets `blank_issues_enabled: false` without a GitHub Discussions contact link."
                .into(),
        );
    }

    for (idx, line) in support.lines().enumerate() {
        let line_no = idx + 1;
        let lower = line.to_lowercase();
        if lower.contains("discussions") && lower.contains("(if enabled)") {
            errors.push(format!(
                "`SUPPORT.md:{line_no}` qualifies GitHub Discussions with `(if enabled)` even though Discussions is active."
            ));
        }
    }
}

fn check_crate_readmes_parity(
    repo_root: &Path,
    workspace_packages: &BTreeMap<String, &JsonValue>,
    parsed_cli_flags: &BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    let empty_flags = BTreeSet::new();
    let empty_symbols = BTreeSet::new();

    for (crate_name, pkg) in workspace_packages {
        let manifest_path_str = pkg
            .get("manifest_path")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let manifest_path = Path::new(manifest_path_str);
        let crate_dir = manifest_path.parent().unwrap_or(repo_root);
        let readme_path = crate_dir.join("README.md");
        let rel_readme = readme_path
            .strip_prefix(repo_root)
            .unwrap_or(&readme_path)
            .to_string_lossy()
            .replace('\\', "/");

        let readme_text = match fs::read_to_string(&readme_path) {
            Ok(s) => s,
            Err(e) => {
                errors.push(format!(
                    "Crate `{crate_name}` is missing readable README at `{rel_readme}`: {e}"
                ));
                continue;
            }
        };

        let mut features = BTreeSet::new();
        if let Some(feat_map) = pkg.get("features").and_then(JsonValue::as_object) {
            for feat_name in feat_map.keys() {
                if feat_name != "default" {
                    features.insert(feat_name.clone());
                }
            }
        }

        let lib_rs_path = crate_dir.join("src/lib.rs");
        let pub_mods = if lib_rs_path.is_file() {
            match fs::read_to_string(&lib_rs_path) {
                Ok(src) => extract_pub_mod_names(&src),
                Err(e) => {
                    errors.push(format!(
                        "Failed to read `{}` for `{crate_name}` pub mod parity check: {e}",
                        lib_rs_path
                            .strip_prefix(repo_root)
                            .unwrap_or(&lib_rs_path)
                            .display()
                    ));
                    BTreeSet::new()
                }
            }
        } else {
            BTreeSet::new()
        };

        let cli_flags = if crate_name == "browser-app" {
            parsed_cli_flags
        } else {
            &empty_flags
        };

        let ffi_symbols = if crate_name == "browser-app-ffi" {
            let header_path = crate_dir.join("include/browser_app_ffi.h");
            match fs::read_to_string(&header_path) {
                Ok(header) => extract_c_abi_symbols(&header),
                Err(e) => {
                    errors.push(format!(
                        "Failed to read `{}` for `browser-app-ffi` C-ABI parity check: {e}",
                        header_path
                            .strip_prefix(repo_root)
                            .unwrap_or(&header_path)
                            .display()
                    ));
                    BTreeSet::new()
                }
            }
        } else {
            empty_symbols.clone()
        };

        validate_crate_readme_parity(
            crate_name,
            &rel_readme,
            &readme_text,
            &features,
            &pub_mods,
            cli_flags,
            &ffi_symbols,
            errors,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_crate_readme_parity(
    crate_name: &str,
    rel_readme: &str,
    readme_text: &str,
    features: &BTreeSet<String>,
    pub_mods: &BTreeSet<String>,
    cli_flags: &BTreeSet<String>,
    ffi_symbols: &BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    check_markdown_readability(rel_readme, readme_text, false, errors);

    let missing_features: Vec<&String> = features
        .iter()
        .filter(|feat| !readme_documents_code_token(readme_text, feat))
        .collect();
    if !missing_features.is_empty() {
        errors.push(format!(
            "Crate `{crate_name}` README (`{rel_readme}`) is missing Cargo feature(s): {missing_features:?}."
        ));
    }

    let missing_mods: Vec<&String> = pub_mods
        .iter()
        .filter(|m| !readme_documents_code_token(readme_text, m))
        .collect();
    if !missing_mods.is_empty() {
        errors.push(format!(
            "Crate `{crate_name}` README (`{rel_readme}`) is missing `pub mod` export(s): {missing_mods:?}."
        ));
    }

    let missing_flags: Vec<&String> = cli_flags
        .iter()
        .filter(|flag| !readme_documents_cli_flag(readme_text, flag))
        .collect();
    if !missing_flags.is_empty() {
        errors.push(format!(
            "Crate `{crate_name}` README (`{rel_readme}`) is missing CLI flag(s): {missing_flags:?}."
        ));
    }

    let missing_ffi: Vec<&String> = ffi_symbols
        .iter()
        .filter(|sym| !readme_documents_code_token(readme_text, sym))
        .collect();
    if !missing_ffi.is_empty() {
        errors.push(format!(
            "Crate `{crate_name}` README (`{rel_readme}`) is missing C-ABI symbol(s): {missing_ffi:?}."
        ));
    }
}

fn readme_documents_code_token(readme: &str, token: &str) -> bool {
    readme.contains(&format!("`{token}`"))
}

fn readme_documents_cli_flag(readme: &str, flag: &str) -> bool {
    if readme.contains(&format!("`{flag}`")) || readme.contains(&format!("`{flag} ")) {
        return true;
    }
    let bytes = readme.as_bytes();
    let mut start = 0;
    while let Some(rel) = readme[start..].find(flag) {
        let pos = start + rel;
        let end = pos + flag.len();
        let prev_ok = pos == 0
            || !(bytes[pos - 1].is_ascii_alphanumeric()
                || bytes[pos - 1] == b'_'
                || bytes[pos - 1] == b'-');
        let next_ok = end == bytes.len()
            || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-');
        if prev_ok && next_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn strip_rust_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut block_depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                out.push_str("  ");
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                out.push_str("  ");
                i += 2;
            } else if bytes[i] == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }

        if in_string {
            let ch = src[i..].chars().next().unwrap_or(' ');
            let len = ch.len_utf8();
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            out.push(ch);
            i += len;
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            out.push_str("  ");
            i += 2;
            continue;
        }

        if bytes[i] == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }

        let ch = src[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn is_cfg_test_attribute(attr: &str) -> bool {
    let compact: String = attr.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    compact.contains("cfg(test)") || compact.contains("cfg(all(") && compact.contains(",test")
}

fn extract_pub_mod_names(lib_rs: &str) -> BTreeSet<String> {
    let cleaned = strip_rust_comments(lib_rs);
    let mut mods = BTreeSet::new();
    let mut brace_depth = 0usize;
    let mut attr_bracket_depth = 0usize;
    let mut current_attr = String::new();
    let mut pending_cfg_test = false;

    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if brace_depth == 0 {
            if attr_bracket_depth > 0 {
                current_attr.push_str(trimmed);
                let opens = trimmed.bytes().filter(|&b| b == b'[').count();
                let closes = trimmed.bytes().filter(|&b| b == b']').count();
                attr_bracket_depth = attr_bracket_depth
                    .saturating_add(opens)
                    .saturating_sub(closes);
                if attr_bracket_depth == 0 {
                    if is_cfg_test_attribute(&current_attr) {
                        pending_cfg_test = true;
                    }
                    current_attr.clear();
                }
                continue;
            }

            if trimmed.starts_with("#![") {
                continue;
            }

            if trimmed.starts_with("#[") {
                let opens = trimmed.bytes().filter(|&b| b == b'[').count();
                let closes = trimmed.bytes().filter(|&b| b == b']').count();
                if opens > closes {
                    attr_bracket_depth = opens - closes;
                    current_attr.clear();
                    current_attr.push_str(trimmed);
                } else if is_cfg_test_attribute(trimmed) {
                    pending_cfg_test = true;
                }
                continue;
            }

            if !pending_cfg_test
                && let Some(after_pub) = trimmed.strip_prefix("pub")
                && after_pub.starts_with(char::is_whitespace)
                && let Some(after_mod) = after_pub.trim_start().strip_prefix("mod")
                && after_mod.starts_with(char::is_whitespace)
            {
                let ident: String = after_mod
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !ident.is_empty() {
                    mods.insert(ident);
                }
            }
        }

        let opens = trimmed.bytes().filter(|&b| b == b'{').count();
        let closes = trimmed.bytes().filter(|&b| b == b'}').count();
        let next_depth = brace_depth.saturating_add(opens).saturating_sub(closes);

        if (brace_depth == 0 && next_depth == 0 && trimmed.ends_with(';'))
            || (brace_depth > 0 && next_depth == 0)
            || (brace_depth == 0 && opens > 0 && next_depth == 0)
        {
            pending_cfg_test = false;
        }

        brace_depth = next_depth;
    }

    mods
}

fn strip_c_comments(header: &str) -> String {
    let bytes = header.as_bytes();
    let mut out = String::with_capacity(header.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            out.push_str("  ");
            i += 2;
            while i < bytes.len() {
                if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    out.push_str("  ");
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                i += 1;
            }
            continue;
        }
        let ch = header[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn extract_c_abi_symbols(header: &str) -> BTreeSet<String> {
    let cleaned = strip_c_comments(header);
    let bytes = cleaned.as_bytes();
    let prefix = "browser_app_";
    let mut symbols = BTreeSet::new();
    let mut search_from = 0;

    while let Some(rel) = cleaned[search_from..].find(prefix) {
        let pos = search_from + rel;
        let prev_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        if prev_ok {
            let mut end = pos + prefix.len();
            while end < bytes.len()
                && (bytes[end].is_ascii_lowercase()
                    || bytes[end].is_ascii_digit()
                    || bytes[end] == b'_')
            {
                end += 1;
            }
            let mut after = end;
            while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                after += 1;
            }
            if end > pos + prefix.len() && after < bytes.len() && bytes[after] == b'(' {
                symbols.insert(cleaned[pos..end].to_string());
            }
            search_from = end;
        } else {
            search_from = pos + prefix.len();
        }
    }

    symbols
}

const STALE_LLMS_PHRASES: &[&str] = &[
    "concrete network transports",
    "live gpu/gui chrome",
    "network transports remain planned",
    "gpu/gui chrome remain planned",
    "remain planned behind clean traits",
];

fn check_llms_txt_sync(
    repo_root: &Path,
    expected_crate_count: usize,
    expected_crate_names: &[String],
    errors: &mut Vec<String>,
) {
    let llms_path = repo_root.join("llms.txt");
    let llms_text = match fs::read_to_string(&llms_path) {
        Ok(s) => s,
        Err(e) => {
            errors.push(format!(
                "Missing or unreadable `llms.txt` at repository root: {e}"
            ));
            return;
        }
    };

    let expected_adrs = collect_adr_rel_paths(repo_root);
    let expected_workflows = collect_workflow_filenames(repo_root);

    validate_llms_txt_sync(
        &llms_text,
        expected_crate_count,
        expected_crate_names,
        &expected_adrs,
        &expected_workflows,
        errors,
    );
}

fn collect_adr_rel_paths(repo_root: &Path) -> Vec<String> {
    let adr_dir = repo_root.join("docs/adr");
    let Ok(entries) = fs::read_dir(&adr_dir) else {
        return Vec::new();
    };
    let mut adrs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.starts_with("000")
            && name.ends_with(".md")
        {
            adrs.push(format!("docs/adr/{name}"));
        }
    }
    adrs.sort();
    adrs
}

fn collect_workflow_filenames(repo_root: &Path) -> Vec<String> {
    let workflows_dir = repo_root.join(".github/workflows");
    let Ok(entries) = fs::read_dir(&workflows_dir) else {
        return Vec::new();
    };
    let mut workflows = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".yml") || lower.ends_with(".yaml") {
                workflows.push(name.to_string());
            }
        }
    }
    workflows.sort();
    workflows
}

fn contains_filename_token(haystack: &str, filename: &str) -> bool {
    let bytes = haystack.as_bytes();
    let is_token_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.';
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(filename) {
        let pos = start + rel;
        let end = pos + filename.len();
        let prev_ok = pos == 0 || !is_token_byte(bytes[pos - 1]);
        let next_ok = end == bytes.len() || !is_token_byte(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn validate_llms_txt_sync(
    llms_text: &str,
    expected_crate_count: usize,
    expected_crate_names: &[String],
    expected_adrs: &[String],
    expected_workflows: &[String],
    errors: &mut Vec<String>,
) {
    for (matched_text, count) in extract_crate_count_mentions(llms_text) {
        if count != expected_crate_count {
            errors.push(format!(
                "`llms.txt` references stale crate count `{matched_text}` (workspace has {expected_crate_count} crates)."
            ));
        }
    }

    for crate_name in expected_crate_names {
        let rel_path = format!("crates/{crate_name}/README.md");
        if !has_markdown_link_to(llms_text, &rel_path) {
            errors.push(format!(
                "`llms.txt` is missing a Markdown link to `{rel_path}`."
            ));
        }
    }

    for required_doc in [
        "docs/pure-rust-web-compatibility.md",
        ".devcontainer/devcontainer.json",
    ] {
        if !has_markdown_link_to(llms_text, required_doc) {
            errors.push(format!(
                "`llms.txt` is missing a Markdown link to `{required_doc}`."
            ));
        }
    }

    for adr_rel in expected_adrs {
        if !has_markdown_link_to(llms_text, adr_rel) {
            errors.push(format!(
                "`llms.txt` is missing a Markdown link to `{adr_rel}`."
            ));
        }
    }

    for workflow in expected_workflows {
        if !contains_filename_token(llms_text, workflow) {
            errors.push(format!(
                "`llms.txt` is missing active GitHub workflow `{workflow}` from `.github/workflows/`."
            ));
        }
    }

    let mut in_code_fence = false;
    for (idx, line) in llms_text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence {
            continue;
        }
        let lower = line.to_lowercase();
        for phrase in STALE_LLMS_PHRASES {
            if lower.contains(phrase) {
                errors.push(format!(
                    "`llms.txt:{line_no}` contains stale status claim `{phrase}`; update `llms.txt` to reflect implemented features on `main`."
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut errors = Vec::new();
        validate_llms_txt_sync(llms, crates.len(), &crates, &adrs, &workflows, &mut errors);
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
        let mut errors = Vec::new();
        validate_llms_txt_sync(llms, crates.len(), &crates, &adrs, &workflows, &mut errors);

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
            errors.iter().any(
                |e| e.contains("docs/new-guide.md") && e.contains("inline `PR #NNN` citations")
            ),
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
}
