//! Documentation and compliance sync verification.
//!
//! Pure-Rust, zero-dependency replacement for `scripts/check_docs_sync.sh`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::audit::{
    ADR_0001_REL_PATH, extract_crate_count_mentions, extract_doc_crate_table_names,
    extract_milestone_pr_commit,
};
use crate::json::{JsonValue, parse_json};
use crate::licenses;
use crate::toml_parser::{TomlValue, parse_toml};

const MAX_DOC_LINE_CHARS: usize = 500;
const MAX_CORE_GUIDE_PR_CITATIONS: usize = 2;

pub fn run_check_docs_sync(
    repo_root: &Path,
    readme_override: Option<&Path>,
    main_rs_override: Option<&Path>,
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
    // 2. Verify browser-app CLI flags in README.md match crates/browser-app/src/main.rs
    // -----------------------------------------------------------------------
    let main_rs_prod = main_rs.split("#[cfg(test)]").next().unwrap_or(&main_rs);
    let parsed_flags = extract_quoted_cli_flags(main_rs_prod);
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
    check_repo_state_and_doc_counts(
        repo_root,
        &readme,
        expected_crate_count,
        &expected_crate_names,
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

    if !errors.is_empty() {
        eprintln!("Documentation sync check FAILED:");
        for err in &errors {
            eprintln!("  - {err}");
        }
        return 1;
    }

    println!(
        "Documentation sync check PASSED ({} workspace crates, CLI flags={:?}, browser-migrator toml_dep={}, compliance_docs={}, registry_metadata=verified, readability_and_ux_guards=verified).",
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
            "`PrivacyConfig::default().send_do_not_track` must be `false` while outbound HTTP transport is not wired, got `{dnt_default:?}`."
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
    errors: &mut Vec<String>,
) {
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
                    Some((pr_num, commit_sha)) if repo_root.join(".git").exists() => {
                        let verify = Command::new("git")
                            .args([
                                "-C",
                                &repo_root.to_string_lossy(),
                                "rev-parse",
                                "--verify",
                                &format!("{commit_sha}^{{commit}}"),
                            ])
                            .output();
                        if let Ok(v) = verify
                            && v.status.success()
                                && let Ok(lag_out) = Command::new("git")
                                    .args([
                                        "-C",
                                        &repo_root.to_string_lossy(),
                                        "rev-list",
                                        "--count",
                                        &format!("{commit_sha}..HEAD"),
                                    ])
                                    .output()
                                    && lag_out.status.success()
                                        && let Ok(lag) = String::from_utf8_lossy(&lag_out.stdout)
                                            .trim()
                                            .parse::<usize>()
                                            && lag > 3 {
                                                errors.push(format!(
                                                    "`repo-state.json` milestone PR #{pr_num} ({commit_sha}) lags HEAD by {lag} commits (max allowed: 3)."
                                                ));
                                            }
                    }
                    _ => {}
                }
            }
        }
    }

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

fn check_doc_readability(repo_root: &Path, readme: &str, errors: &mut Vec<String>) {
    let agents = fs::read_to_string(repo_root.join("AGENTS.md")).ok();
    let roadmap = fs::read_to_string(repo_root.join("docs/roadmap.md")).ok();
    let contributing = fs::read_to_string(repo_root.join("CONTRIBUTING.md")).ok();

    let targets: [(&str, Option<&str>, bool); 4] = [
        ("README.md", Some(readme), true),
        ("AGENTS.md", agents.as_deref(), true),
        ("docs/roadmap.md", roadmap.as_deref(), true),
        ("CONTRIBUTING.md", contributing.as_deref(), false),
    ];

    for (doc_name, doc_opt, enforce_pr_limit) in targets {
        let Some(doc_text) = doc_opt else {
            errors.push(format!(
                "Missing `{doc_name}` for readability guardrail check."
            ));
            continue;
        };

        let mut in_code_fence = false;
        for (idx, line) in doc_text.lines().enumerate() {
            let line_no = idx + 1;
            let stripped = line.trim();
            if stripped.starts_with("```") || stripped.starts_with("~~~") {
                in_code_fence = !in_code_fence;
                continue;
            }
            if in_code_fence || is_badge_line(stripped) {
                continue;
            }
            let char_len = line.chars().count();
            if char_len > MAX_DOC_LINE_CHARS {
                errors.push(format!(
                    "`{doc_name}:{line_no}` exceeds max line length ({char_len} > {MAX_DOC_LINE_CHARS} chars); \
                     keep core guides concise and move granular PR history to CHANGELOG.md."
                ));
            }
        }

        if enforce_pr_limit {
            let pr_count = count_pr_citations(doc_text);
            if pr_count > MAX_CORE_GUIDE_PR_CITATIONS {
                errors.push(format!(
                    "`{doc_name}` contains {pr_count} inline `PR #NNN` citations \
                     (max allowed: {MAX_CORE_GUIDE_PR_CITATIONS}); move granular PR history to CHANGELOG.md."
                ));
            }
        }
    }
}

fn is_badge_line(stripped: &str) -> bool {
    let Some(rest) = stripped.strip_prefix("[![") else {
        return false;
    };
    let Some(mid) = rest.find("](") else {
        return false;
    };
    let after_img = &rest[mid + 2..];
    let Some(end_img) = after_img.find(")](") else {
        return false;
    };
    let after_link = &after_img[end_img + 3..];
    after_link.ends_with(')') && !after_link[..after_link.len() - 1].contains(')')
}

fn count_pr_citations(text: &str) -> usize {
    let lower = text.to_lowercase();
    let bytes = lower.as_bytes();
    let mut count = 0;
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b'p' && bytes[i + 1] == b'r' {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if prev_ok {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'#' {
                    j += 1;
                    let digit_start = j;
                    while j < bytes.len() && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                    let next_ok =
                        j == bytes.len() || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_');
                    if j > digit_start && next_ok {
                        count += 1;
                        i = j;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    count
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
}
