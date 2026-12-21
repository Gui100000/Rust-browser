//! PrivacyConfig alignment, repo-state doc counts, changelog freshness, registry metadata,
//! doc readability, CLI copy hygiene, and ChromeRenderAction parity checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::audit::adr_sync::{
    check_adr_0001_sync, check_adr_0004_msrv_sync, check_adr_index_registration,
};
use crate::audit::{
    ADR_0001_REL_PATH, check_issue_template_sync, extract_crate_count_mentions,
    extract_doc_crate_table_names, extract_milestone_pr_commit,
};
use crate::compliance_sync::check_markdown_readability;
use crate::json::{JsonValue, parse_json};
use crate::toml_parser::{TomlValue, parse_toml};

use super::DocsSyncOptions;

pub(super) fn check_privacy_config_alignment(repo_root: &Path, errors: &mut Vec<String>) {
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

pub(super) fn check_repo_state_and_doc_counts(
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
                        if let Some(latest_pr) = repo_state_pr
                            && latest_pr.to_string() != pr_num
                        {
                            errors.push(format!(
                                "`repo-state.json` `latest_merged_pr` is `{latest_pr}`, but `milestone_phase` references PR #{pr_num} (`{commit_sha}`)."
                            ));
                        }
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

                let gov_files: Vec<String> = repo_state
                    .get("governance_files")
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(JsonValue::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                errors.extend(check_adr_index_registration(repo_root, &gov_files));
            }
        }
    }

    errors.extend(check_adr_0001_sync(repo_root));
    errors.extend(check_adr_0004_msrv_sync(repo_root));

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

pub(super) fn check_git_milestone_lag(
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

pub(super) fn check_changelog_freshness(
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

pub(super) fn validate_changelog_freshness(
    repo_root: &Path,
    changelog_text: &str,
    repo_state_pr: Option<u64>,
    opts: DocsSyncOptions,
    errors: &mut Vec<String>,
) {
    validate_changelog_headings(changelog_text, errors);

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

const VALID_CHANGELOG_SUBSECTIONS: &[&str] = &[
    "Added",
    "Changed",
    "Deprecated",
    "Removed",
    "Fixed",
    "Security",
];

pub(super) fn validate_changelog_headings(changelog_text: &str, errors: &mut Vec<String>) {
    let mut in_fence = false;
    let mut has_title = false;
    let mut has_unreleased = false;
    let mut seen_subsections_in_section: BTreeSet<String> = BTreeSet::new();

    for (idx, raw_line) in changelog_text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some(h1) = trimmed.strip_prefix("# ") {
            if h1.trim().eq_ignore_ascii_case("changelog") {
                has_title = true;
            }
        } else if let Some(h2) = trimmed.strip_prefix("## ") {
            let h2_trimmed = h2.trim();
            seen_subsections_in_section.clear();
            if h2_trimmed == "[Unreleased]" {
                has_unreleased = true;
            } else if !h2_trimmed.starts_with('[') || !h2_trimmed.contains(']') {
                errors.push(format!(
                    "`CHANGELOG.md:{line_no}` has non-Keep-a-Changelog release heading `## {h2_trimmed}` (expected `## [Unreleased]` or `## [X.Y.Z] - YYYY-MM-DD`)."
                ));
            }
        } else if let Some(h3) = trimmed.strip_prefix("### ") {
            let sub = h3.trim();
            if !VALID_CHANGELOG_SUBSECTIONS.contains(&sub) {
                errors.push(format!(
                    "`CHANGELOG.md:{line_no}` uses non-standard Keep-a-Changelog subsection `### {sub}` (allowed: {VALID_CHANGELOG_SUBSECTIONS:?})."
                ));
            } else if !seen_subsections_in_section.insert(sub.to_string()) {
                errors.push(format!(
                    "`CHANGELOG.md:{line_no}` duplicates subsection heading `### {sub}` within the same release section."
                ));
            }
        }
    }

    if !has_title {
        errors.push("`CHANGELOG.md` is missing top-level `# Changelog` heading.".into());
    }
    if !has_unreleased {
        errors.push("`CHANGELOG.md` is missing required `## [Unreleased]` heading.".into());
    }
}

pub(super) fn check_registry_metadata(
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

pub(super) fn is_valid_keyword(kw: &str) -> bool {
    if !kw.is_ascii() || kw.is_empty() || kw.len() > 20 {
        return false;
    }
    let bytes = kw.as_bytes();
    bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

pub(super) fn is_valid_category(cat: &str) -> bool {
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

pub(super) fn collect_top_level_docs_md(repo_root: &Path) -> Vec<String> {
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

pub(super) fn check_doc_readability(repo_root: &Path, readme: &str, errors: &mut Vec<String>) {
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

pub(super) fn extract_macro_calls(source: &str, macro_name: &str) -> Vec<(usize, String)> {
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

pub(super) fn contains_phase_1(text: &str) -> bool {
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

pub(super) fn check_cli_copy_hygiene(main_rs_prod: &str, errors: &mut Vec<String>) {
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

pub(super) fn check_chrome_render_action_parity(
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
