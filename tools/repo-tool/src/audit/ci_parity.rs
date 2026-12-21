//! CI workflow manifest parity, cross-workflow check parity, workspace dependency
//! inheritance, and `agent-mcp` transport contract checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::toml_parser::{TomlValue, parse_toml};

use super::{DISALLOWED_DEFAULT_TRANSPORT_CRATES, MINIMAL_GRAPH_EXCLUDED_OPTIONAL_CRATES};

pub(super) fn extract_ci_job_block(ci_text: &str, job_id: &str) -> Option<String> {
    let lines: Vec<&str> = ci_text.lines().collect();
    let target_prefix = format!("  {job_id}:");
    let start_idx = lines.iter().position(|line| {
        *line == target_prefix || line.starts_with(&format!("{target_prefix} "))
    })?;

    let mut end_idx = lines.len();
    for (idx, line) in lines.iter().enumerate().skip(start_idx + 1) {
        if !line.is_empty() && !line.starts_with(' ') {
            end_idx = idx;
            break;
        }
        if is_top_level_job_header(line) {
            end_idx = idx;
            break;
        }
    }
    Some(lines[start_idx..end_idx].join("\n"))
}

fn is_top_level_job_header(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("  ") else {
        return false;
    };
    if rest.starts_with(' ') {
        return false;
    }
    let Some((name, after)) = rest.split_once(':') else {
        return false;
    };
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return false;
    }
    let trimmed = after.trim();
    trimmed.is_empty() || trimmed.starts_with('#')
}

fn collect_workspace_feature_and_optional_dep_metadata(
    repo_root: &Path,
) -> (
    BTreeSet<(String, String)>,
    BTreeSet<String>,
    BTreeSet<String>,
) {
    let mut opt_in_features = BTreeSet::new();
    let mut crates_with_optional_third_party = BTreeSet::new();
    let mut optional_third_party_crates = BTreeSet::new();

    let Ok(root_text) = fs::read_to_string(repo_root.join("Cargo.toml")) else {
        return (
            opt_in_features,
            crates_with_optional_third_party,
            optional_third_party_crates,
        );
    };
    let Ok(root_data) = parse_toml(&root_text) else {
        return (
            opt_in_features,
            crates_with_optional_third_party,
            optional_third_party_crates,
        );
    };
    let Some(members) = root_data
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(TomlValue::as_array)
    else {
        return (
            opt_in_features,
            crates_with_optional_third_party,
            optional_third_party_crates,
        );
    };

    let mut member_manifests = Vec::new();
    let mut workspace_crate_names = BTreeSet::new();
    for member in members {
        let Some(m) = member.as_str() else {
            continue;
        };
        let member_path = repo_root.join(m).join("Cargo.toml");
        let Ok(pkg_text) = fs::read_to_string(&member_path) else {
            continue;
        };
        let Ok(pkg_data) = parse_toml(&pkg_text) else {
            continue;
        };
        let pkg_name = pkg_data
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(TomlValue::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                Path::new(m)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(m)
                    .to_string()
            });
        workspace_crate_names.insert(pkg_name.clone());
        member_manifests.push((pkg_name, pkg_data));
    }

    for (pkg_name, pkg_data) in &member_manifests {
        if let Some(features) = pkg_data.get("features").and_then(TomlValue::as_table) {
            let default_feats: BTreeSet<&str> = features
                .get("default")
                .and_then(TomlValue::as_array)
                .map(|arr| arr.iter().filter_map(TomlValue::as_str).collect())
                .unwrap_or_default();
            for feat_name in features.keys() {
                if feat_name != "default" && !default_feats.contains(feat_name.as_str()) {
                    opt_in_features.insert((pkg_name.clone(), feat_name.clone()));
                }
            }
        }

        let mut dep_tables = Vec::new();
        if let Some(deps) = pkg_data.get("dependencies").and_then(TomlValue::as_table) {
            dep_tables.push(deps);
        }
        if let Some(targets) = pkg_data.get("target").and_then(TomlValue::as_table) {
            for target_cfg in targets.values() {
                if let Some(t_deps) = target_cfg.get("dependencies").and_then(TomlValue::as_table) {
                    dep_tables.push(t_deps);
                }
            }
        }

        for dep_table in dep_tables {
            for (dep_key, dep_spec) in dep_table {
                if dep_spec.get("optional").and_then(TomlValue::as_bool) != Some(true) {
                    continue;
                }
                let crate_name = dep_spec
                    .get("package")
                    .and_then(TomlValue::as_str)
                    .unwrap_or(dep_key.as_str());
                if workspace_crate_names.contains(crate_name)
                    || MINIMAL_GRAPH_EXCLUDED_OPTIONAL_CRATES.contains(&crate_name)
                {
                    continue;
                }
                crates_with_optional_third_party.insert(pkg_name.clone());
                optional_third_party_crates.insert(crate_name.to_string());
            }
        }
    }

    (
        opt_in_features,
        crates_with_optional_third_party,
        optional_third_party_crates,
    )
}

pub(super) fn check_ci_manifest_parity(repo_root: &Path) -> Vec<String> {
    let ci_path = repo_root.join(".github/workflows/ci.yml");
    let Ok(ci_text) = fs::read_to_string(&ci_path) else {
        return vec![format!(
            "CI workflow not found for manifest parity check: {}",
            ci_path.display()
        )];
    };

    let mut errors = Vec::new();
    let docs_wf_path = repo_root.join(".github/workflows/docs.yml");
    if !docs_wf_path.is_file() {
        errors.push(format!(
            "Docs CI workflow not found alongside ci.yml: {}",
            docs_wf_path.display()
        ));
    }
    let (opt_in_features, crates_with_optional_third_party, optional_third_party_crates) =
        collect_workspace_feature_and_optional_dep_metadata(repo_root);

    // 1. single-feature-matrix parity (supports both batched `pairs: |` and legacy `- crate:`/`feature:` entries)
    match extract_ci_job_block(&ci_text, "single-feature-matrix") {
        None => errors.push(
            "CI parity drift: `.github/workflows/ci.yml` is missing job `single-feature-matrix`"
                .into(),
        ),
        Some(matrix_block) => {
            let mut ci_matrix_pairs = BTreeSet::new();
            let lines: Vec<&str> = matrix_block.lines().collect();
            for pair in lines.windows(2) {
                let l1 = pair[0].trim();
                let l2 = pair[1].trim();
                if let Some(crate_val) = l1.strip_prefix("- crate:")
                    && let Some(feat_val) = l2.strip_prefix("feature:")
                {
                    let c = crate_val.trim();
                    let f = feat_val.trim();
                    if !c.is_empty() && !f.is_empty() {
                        ci_matrix_pairs.insert((c.to_string(), f.to_string()));
                    }
                }
            }
            let mut idx = 0;
            while idx < lines.len() {
                let raw_line = lines[idx].trim_end_matches('\r');
                let trimmed = raw_line.trim();
                if trimmed.starts_with("pairs:") && trimmed.contains('|') {
                    let base_indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
                    idx += 1;
                    while idx < lines.len() {
                        let sub = lines[idx].trim_end_matches('\r');
                        let sub_trimmed = sub.trim();
                        if sub_trimmed.is_empty() {
                            idx += 1;
                            continue;
                        }
                        let sub_indent = sub.len() - sub.trim_start_matches(' ').len();
                        if sub_indent <= base_indent {
                            break;
                        }
                        let mut parts = sub_trimmed.split_whitespace();
                        if let (Some(c), Some(f), None) = (parts.next(), parts.next(), parts.next())
                        {
                            ci_matrix_pairs.insert((c.to_string(), f.to_string()));
                        }
                        idx += 1;
                    }
                    continue;
                }
                idx += 1;
            }
            let missing_features: Vec<String> = opt_in_features
                .difference(&ci_matrix_pairs)
                .map(|(c, f)| format!("{c}/{f}"))
                .collect();
            if !missing_features.is_empty() {
                errors.push(format!(
                    "CI parity drift: `.github/workflows/ci.yml` `single-feature-matrix` is missing opt-in workspace feature(s): {missing_features:?}"
                ));
            }
        }
    }

    // 2. minimal-dependency-graph package loop & banned regex parity
    match extract_ci_job_block(&ci_text, "minimal-dependency-graph") {
        None => errors.push(
            "CI parity drift: `.github/workflows/ci.yml` is missing job `minimal-dependency-graph`"
                .into(),
        ),
        Some(minimal_block) => {
            let loop_pkgs = minimal_block.lines().find_map(|line| {
                let start = line.find("for pkg in ")?;
                let rest = &line[start + "for pkg in ".len()..];
                let end = rest.find("; do")?;
                Some(
                    rest[..end]
                        .split_whitespace()
                        .map(str::to_string)
                        .collect::<BTreeSet<_>>(),
                )
            });
            match loop_pkgs {
                None => errors.push(
                    "CI parity drift: could not parse `for pkg in ...; do` loop in `minimal-dependency-graph` job of `.github/workflows/ci.yml`"
                        .into(),
                ),
                Some(ci_minimal_pkgs) => {
                    let missing_pkgs: Vec<&String> = crates_with_optional_third_party
                        .difference(&ci_minimal_pkgs)
                        .collect();
                    if !missing_pkgs.is_empty() {
                        errors.push(format!(
                            "CI parity drift: `.github/workflows/ci.yml` `minimal-dependency-graph` package loop is missing crate(s) with optional third-party deps: {missing_pkgs:?}"
                        ));
                    }
                }
            }

            let banned_crates = minimal_block.lines().find_map(|line| {
                let start = line.find("banned='^(")?;
                let rest = &line[start + "banned='^(".len()..];
                let end = rest.find(")")?;
                Some(
                    rest[..end]
                        .split('|')
                        .map(str::to_string)
                        .collect::<BTreeSet<_>>(),
                )
            });
            match banned_crates {
                None => errors.push(
                    "CI parity drift: could not parse `banned='^(...) '` regex in `minimal-dependency-graph` job of `.github/workflows/ci.yml`"
                        .into(),
                ),
                Some(ci_banned_crates) => {
                    let missing_banned: Vec<&String> = optional_third_party_crates
                        .difference(&ci_banned_crates)
                        .collect();
                    if !missing_banned.is_empty() {
                        errors.push(format!(
                            "CI parity drift: `.github/workflows/ci.yml` `minimal-dependency-graph` `banned` regex is missing optional third-party crate(s): {missing_banned:?}"
                        ));
                    }
                }
            }
        }
    }

    // 3. Cross-workflow CI gate & required status check parity
    let pr_auto_path = repo_root.join(".github/workflows/pr-automation.yml");
    let docs_path = repo_root.join("docs/github-automation.md");
    let pr_auto_text = match fs::read_to_string(&pr_auto_path) {
        Ok(text) => Some(text),
        Err(_) => {
            errors.push(format!(
                "CI parity drift: PR automation workflow not found at {}",
                pr_auto_path.display()
            ));
            None
        }
    };
    let docs_text = match fs::read_to_string(&docs_path) {
        Ok(text) => Some(text),
        Err(_) => {
            errors.push(format!(
                "CI parity drift: GitHub automation guide not found at {}",
                docs_path.display()
            ));
            None
        }
    };
    errors.extend(check_ci_cross_workflow_parity(
        &ci_text,
        pr_auto_text.as_deref(),
        docs_text.as_deref(),
    ));

    errors
}

pub(super) fn strip_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    let without_comment = match trimmed.find(" #") {
        Some(idx) => trimmed[..idx].trim_end(),
        None => trimmed,
    };
    without_comment.to_string()
}

fn parse_ci_jobs(ci_text: &str) -> BTreeMap<String, String> {
    let mut jobs = BTreeMap::new();
    let mut in_jobs = false;
    let mut current_job: Option<String> = None;

    for raw_line in ci_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if !in_jobs {
            if line == "jobs:" || line.starts_with("jobs: ") || line.starts_with("jobs:#") {
                in_jobs = true;
            }
            continue;
        }
        if !line.is_empty() && !line.starts_with(' ') && !line.starts_with('#') {
            break;
        }
        if is_top_level_job_header(line) {
            if let Some((job_id, _)) = line["  ".len()..].split_once(':') {
                let id = job_id.to_string();
                jobs.entry(id.clone()).or_insert_with(|| id.clone());
                current_job = Some(id);
            }
            continue;
        }
        if let Some(ref job_id) = current_job
            && let Some(raw_name) = line.strip_prefix("    name:")
        {
            let display_name = strip_yaml_scalar(raw_name);
            if !display_name.is_empty() {
                jobs.insert(job_id.clone(), display_name);
            }
        }
    }

    jobs
}

fn extract_job_needs(job_block: &str) -> BTreeSet<String> {
    let mut needs = BTreeSet::new();
    let lines: Vec<&str> = job_block.lines().collect();
    let mut idx = 0;

    while idx < lines.len() {
        let line = lines[idx].trim_end_matches('\r');
        if let Some(after_needs) = line.strip_prefix("    needs:") {
            let inline = after_needs.trim();
            if inline.starts_with('[') {
                let inner = inline.trim_start_matches('[').trim_end_matches(']');
                for part in inner.split(',') {
                    let id = strip_yaml_scalar(part);
                    if !id.is_empty() {
                        needs.insert(id);
                    }
                }
            } else if !inline.is_empty() && !inline.starts_with('#') {
                let id = strip_yaml_scalar(inline);
                if !id.is_empty() {
                    needs.insert(id);
                }
            } else {
                let mut sub = idx + 1;
                while sub < lines.len() {
                    let sub_line = lines[sub].trim_end_matches('\r');
                    let trimmed = sub_line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        sub += 1;
                        continue;
                    }
                    let indent = sub_line.len() - sub_line.trim_start_matches(' ').len();
                    if indent <= 4 {
                        break;
                    }
                    if let Some(item) = trimmed.strip_prefix("- ") {
                        let id = strip_yaml_scalar(item);
                        if !id.is_empty() {
                            needs.insert(id);
                        }
                    }
                    sub += 1;
                }
                idx = sub;
                continue;
            }
        }
        idx += 1;
    }

    needs
}

fn extract_pr_automation_required_checks(pr_auto_text: &str) -> Option<Vec<String>> {
    let start_pos = pr_auto_text.find("def required_checks:")?;
    let after_def = &pr_auto_text[start_pos + "def required_checks:".len()..];
    let bracket_start = after_def.find('[')?;
    let after_open = &after_def[bracket_start + 1..];
    let bracket_end = after_open.find(']')?;
    let list_body = &after_open[..bracket_end];

    let mut checks = Vec::new();
    let mut chars = list_body.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            let mut val = String::new();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(escaped) = chars.next() {
                        val.push(escaped);
                    }
                } else if c == '"' {
                    break;
                } else {
                    val.push(c);
                }
            }
            if !val.is_empty() {
                checks.push(val);
            }
        }
    }
    Some(checks)
}

fn extract_docs_recommended_checks(docs_text: &str) -> Option<Vec<String>> {
    let mut in_section = false;
    let mut collecting = false;
    let mut checks = Vec::new();

    for raw_line in docs_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if !in_section {
            if trimmed.starts_with("## Recommended Branch Protection") {
                in_section = true;
            }
            continue;
        }
        if trimmed.starts_with("## ") {
            break;
        }
        if !collecting {
            if trimmed.to_lowercase().contains("required status check") {
                collecting = true;
            }
            continue;
        }
        if trimmed.is_empty() {
            if !checks.is_empty() {
                break;
            }
            continue;
        }
        if !line.starts_with("  ") {
            break;
        }
        let bullet_body = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
            .unwrap_or(trimmed);
        if let Some(first_tick) = bullet_body.find('`')
            && let Some(end_offset) = bullet_body[first_tick + 1..].find('`')
        {
            let name = bullet_body[first_tick + 1..first_tick + 1 + end_offset].trim();
            if !name.is_empty() {
                checks.push(name.to_string());
            }
        }
    }

    if in_section && collecting {
        Some(checks)
    } else {
        None
    }
}

fn job_has_continue_on_error_true(job_block: &str) -> bool {
    job_block.lines().any(|raw| {
        let line = raw.trim_end_matches('\r');
        if let Some(after) = line.strip_prefix("    continue-on-error:") {
            strip_yaml_scalar(after).eq_ignore_ascii_case("true")
        } else {
            false
        }
    })
}

fn job_non_comment_lines_contain(job_block: &str, needle: &str) -> bool {
    job_block.lines().any(|raw| {
        let trimmed = raw.trim();
        !trimmed.is_empty() && !trimmed.starts_with('#') && trimmed.contains(needle)
    })
}

pub(super) fn check_ci_cross_workflow_parity(
    ci_text: &str,
    pr_auto_text: Option<&str>,
    docs_text: Option<&str>,
) -> Vec<String> {
    let mut errors = Vec::new();
    let ci_jobs = parse_ci_jobs(ci_text);
    let active_display_names: BTreeSet<String> = ci_jobs.values().cloned().collect();

    let mut blocking_jobs = BTreeSet::new();
    let mut advisory_jobs = BTreeSet::new();
    for id in ci_jobs.keys() {
        if id.as_str() == "ci-required-gate" {
            continue;
        }
        let is_advisory = extract_ci_job_block(ci_text, id)
            .map(|block| job_has_continue_on_error_true(&block))
            .unwrap_or(false);
        if is_advisory {
            advisory_jobs.insert(id.clone());
        } else {
            blocking_jobs.insert(id.clone());
        }
    }

    // 3a. ci-required-gate job must cover every blocking job ID in ci.yml under `needs`
    //     and must exclude non-blocking advisory jobs (`continue-on-error: true`).
    match extract_ci_job_block(ci_text, "ci-required-gate") {
        None => errors.push(
            "CI parity drift: `.github/workflows/ci.yml` is missing aggregator job `ci-required-gate`"
                .into(),
        ),
        Some(gate_block) => {
            let gate_needs = extract_job_needs(&gate_block);
            let missing_needs: Vec<&String> = blocking_jobs.difference(&gate_needs).collect();
            if !missing_needs.is_empty() {
                errors.push(format!(
                    "CI parity drift: `.github/workflows/ci.yml` `ci-required-gate` `needs` is missing job(s): {missing_needs:?}"
                ));
            }
            let gated_advisory: Vec<&String> = gate_needs.intersection(&advisory_jobs).collect();
            if !gated_advisory.is_empty() {
                errors.push(format!(
                    "CI parity drift: `.github/workflows/ci.yml` `ci-required-gate` `needs` must not gate non-blocking advisory job(s): {gated_advisory:?}"
                ));
            }
            let all_non_gate_jobs: BTreeSet<String> = ci_jobs
                .keys()
                .filter(|id| id.as_str() != "ci-required-gate")
                .cloned()
                .collect();
            let unknown_needs: Vec<&String> = gate_needs.difference(&all_non_gate_jobs).collect();
            if !unknown_needs.is_empty() {
                errors.push(format!(
                    "CI parity drift: `.github/workflows/ci.yml` `ci-required-gate` `needs` references unknown job(s): {unknown_needs:?}"
                ));
            }
        }
    }

    // 3a-platform. Priority platforms (Linux, Windows, Android) stay blocking;
    //              deferred platforms (macOS, iOS) must not run inside blocking jobs.
    if blocking_jobs.contains("workspace-matrix")
        && let Some(ws_block) = extract_ci_job_block(ci_text, "workspace-matrix")
    {
        if job_non_comment_lines_contain(&ws_block, "macos-latest") {
            errors.push(
                "CI parity drift: `.github/workflows/ci.yml` blocking job `workspace-matrix` must not include `macos-latest` (move macOS to a non-blocking `continue-on-error: true` advisory job)."
                    .into(),
            );
        }
        if ws_block.lines().any(|raw| raw.trim() == "matrix:") {
            for required_os in ["ubuntu-latest", "windows-latest"] {
                if !job_non_comment_lines_contain(&ws_block, required_os) {
                    errors.push(format!(
                        "CI parity drift: `.github/workflows/ci.yml` blocking job `workspace-matrix` must include priority runner `{required_os}`."
                    ));
                }
            }
        }
    }
    if blocking_jobs.contains("mobile-and-arm64-check")
        && let Some(mobile_block) = extract_ci_job_block(ci_text, "mobile-and-arm64-check")
    {
        for deferred_target in ["apple-ios", "apple-darwin"] {
            if job_non_comment_lines_contain(&mobile_block, deferred_target) {
                errors.push(format!(
                    "CI parity drift: `.github/workflows/ci.yml` blocking job `mobile-and-arm64-check` must not include deferred Apple target `{deferred_target}` (move Apple targets to a non-blocking `continue-on-error: true` advisory job)."
                ));
            }
        }
        if !job_non_comment_lines_contain(&mobile_block, "aarch64-linux-android") {
            errors.push(
                "CI parity drift: `.github/workflows/ci.yml` blocking job `mobile-and-arm64-check` must include priority target `aarch64-linux-android`."
                    .into(),
            );
        }
    }

    // 3b. pr-automation.yml `required_checks` must match active display names in ci.yml
    if let Some(pr_text) = pr_auto_text {
        match extract_pr_automation_required_checks(pr_text) {
            None => errors.push(
                "CI parity drift: could not parse `def required_checks` in `.github/workflows/pr-automation.yml`"
                    .into(),
            ),
            Some(checks) if checks.is_empty() => errors.push(
                "CI parity drift: `.github/workflows/pr-automation.yml` `required_checks` must not be empty"
                    .into(),
            ),
            Some(checks) => {
                let stale: Vec<String> = checks
                    .into_iter()
                    .filter(|c| !active_display_names.contains(c))
                    .collect();
                if !stale.is_empty() {
                    errors.push(format!(
                        "CI parity drift: `.github/workflows/pr-automation.yml` `required_checks` references check(s) not emitted by `.github/workflows/ci.yml`: {stale:?}"
                    ));
                }
            }
        }
    }

    // 3c. docs/github-automation.md recommended branch protection checks must match active display names in ci.yml
    if let Some(doc_text) = docs_text {
        match extract_docs_recommended_checks(doc_text) {
            None => errors.push(
                "CI parity drift: could not parse recommended required status checks in `docs/github-automation.md`"
                    .into(),
            ),
            Some(checks) if checks.is_empty() => errors.push(
                "CI parity drift: `docs/github-automation.md` recommended branch protection check list must not be empty"
                    .into(),
            ),
            Some(checks) => {
                let stale: Vec<String> = checks
                    .into_iter()
                    .filter(|c| !active_display_names.contains(c))
                    .collect();
                if !stale.is_empty() {
                    errors.push(format!(
                        "CI parity drift: `docs/github-automation.md` recommended branch protection checks reference check(s) not emitted by `.github/workflows/ci.yml`: {stale:?}"
                    ));
                }
            }
        }
    }

    errors
}

pub(super) fn check_workspace_dependency_inheritance(repo_root: &Path) -> Vec<String> {
    let Ok(root_text) = fs::read_to_string(repo_root.join("Cargo.toml")) else {
        return Vec::new();
    };
    let Ok(root_data) = parse_toml(&root_text) else {
        return Vec::new();
    };
    let Some(members) = root_data
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(TomlValue::as_array)
    else {
        return Vec::new();
    };

    let mut errors = Vec::new();
    let dep_sections = ["dependencies", "dev-dependencies", "build-dependencies"];

    for member in members {
        let Some(member_str) = member.as_str() else {
            continue;
        };
        let member_path = repo_root.join(member_str).join("Cargo.toml");
        if !member_path.is_file() {
            continue;
        }
        let pkg_data = match fs::read_to_string(&member_path)
            .map_err(|e| e.to_string())
            .and_then(|s| parse_toml(&s).map_err(|e| e.to_string()))
        {
            Ok(d) => d,
            Err(exc) => {
                errors.push(format!(
                    "Failed to parse member manifest `{member_str}/Cargo.toml`: {exc}"
                ));
                continue;
            }
        };

        let mut tables: Vec<(String, &BTreeMap<String, TomlValue>)> = Vec::new();
        for section in dep_sections {
            if let Some(t) = pkg_data.get(section).and_then(TomlValue::as_table) {
                tables.push((section.to_string(), t));
            }
        }
        if let Some(targets) = pkg_data.get("target").and_then(TomlValue::as_table) {
            for (target_cfg_key, target_cfg) in targets {
                for section in dep_sections {
                    if let Some(t) = target_cfg.get(section).and_then(TomlValue::as_table) {
                        tables.push((format!("target.{target_cfg_key}.{section}"), t));
                    }
                }
            }
        }

        for (section_name, dep_table) in tables {
            for (dep_key, dep_spec) in dep_table {
                if let Some(spec_table) = dep_spec.as_table() {
                    if spec_table.get("workspace").and_then(TomlValue::as_bool) == Some(true) {
                        continue;
                    }
                    if spec_table.get("path").and_then(TomlValue::as_str).is_some()
                        && !spec_table.contains_key("version")
                        && !spec_table.contains_key("git")
                    {
                        continue;
                    }
                    let dep_label = match spec_table.get("package").and_then(TomlValue::as_str) {
                        Some(alias) if alias != dep_key => format!("{dep_key} (package={alias})"),
                        _ => dep_key.clone(),
                    };
                    errors.push(format!(
                        "Workspace dependency inheritance drift in `{member_str}/Cargo.toml` [{section_name}]: external crate `{dep_label}` must inherit from `[workspace.dependencies]` via `workspace = true`"
                    ));
                } else {
                    errors.push(format!(
                        "Workspace dependency inheritance drift in `{member_str}/Cargo.toml` [{section_name}]: external crate `{dep_key}` must inherit from `[workspace.dependencies]` via `workspace = true`"
                    ));
                }
            }
        }
    }

    errors
}

pub(super) fn check_agent_mcp_transport_contract(repo_root: &Path) -> Vec<String> {
    let mut errors = Vec::new();

    // 1. crates/agent-mcp/Cargo.toml must keep `default = []` and zero non-optional runtime/transport deps
    let agent_mcp_rel = "crates/agent-mcp/Cargo.toml";
    let agent_mcp_path = repo_root.join(agent_mcp_rel);
    if !agent_mcp_path.is_file() {
        errors.push(format!(
            "ADR 0006 drift: required manifest `{agent_mcp_rel}` not found"
        ));
    } else {
        match fs::read_to_string(&agent_mcp_path)
            .map_err(|e| e.to_string())
            .and_then(|s| parse_toml(&s).map_err(|e| e.to_string()))
        {
            Err(exc) => errors.push(format!("Failed to parse `{agent_mcp_rel}`: {exc}")),
            Ok(pkg_data) => {
                match pkg_data
                    .get("features")
                    .and_then(|f| f.get("default"))
                    .and_then(TomlValue::as_array)
                {
                    Some([]) => {}
                    Some(defaults) => {
                        let feat_names: Vec<&str> =
                            defaults.iter().filter_map(TomlValue::as_str).collect();
                        errors.push(format!(
                            "ADR 0006 drift: `{agent_mcp_rel}` must keep `default = []` free of async runtimes and live transport features (found `default = {feat_names:?}`)"
                        ));
                    }
                    None => {
                        errors.push(format!(
                            "ADR 0006 drift: `{agent_mcp_rel}` must explicitly declare `[features] default = []`"
                        ));
                    }
                }

                let mut dep_tables: Vec<(String, &BTreeMap<String, TomlValue>)> = Vec::new();
                if let Some(deps) = pkg_data.get("dependencies").and_then(TomlValue::as_table) {
                    dep_tables.push(("dependencies".to_string(), deps));
                }
                if let Some(targets) = pkg_data.get("target").and_then(TomlValue::as_table) {
                    for (target_cfg_key, target_cfg) in targets {
                        if let Some(t_deps) =
                            target_cfg.get("dependencies").and_then(TomlValue::as_table)
                        {
                            dep_tables
                                .push((format!("target.{target_cfg_key}.dependencies"), t_deps));
                        }
                    }
                }

                for (section_name, dep_table) in dep_tables {
                    for (dep_key, dep_spec) in dep_table {
                        let is_optional =
                            dep_spec.get("optional").and_then(TomlValue::as_bool) == Some(true);
                        if is_optional {
                            continue;
                        }
                        let pkg_name = dep_spec
                            .get("package")
                            .and_then(TomlValue::as_str)
                            .unwrap_or(dep_key.as_str());
                        if DISALLOWED_DEFAULT_TRANSPORT_CRATES.contains(&pkg_name)
                            || DISALLOWED_DEFAULT_TRANSPORT_CRATES.contains(&dep_key.as_str())
                        {
                            errors.push(format!(
                                "ADR 0006 drift: `{agent_mcp_rel}` [{section_name}] must not declare non-optional async runtime or transport crate `{pkg_name}`; gate it behind an opt-in feature (e.g. `rmcp-transport` or `cdp-tungstenite`) with `optional = true`"
                            ));
                        }
                    }
                }
            }
        }
    }

    // 2. crates/browser-app-ffi/Cargo.toml must keep `default = []` runtime-free for mobile builds
    let ffi_rel = "crates/browser-app-ffi/Cargo.toml";
    let ffi_path = repo_root.join(ffi_rel);
    if ffi_path.is_file() {
        match fs::read_to_string(&ffi_path)
            .map_err(|e| e.to_string())
            .and_then(|s| parse_toml(&s).map_err(|e| e.to_string()))
        {
            Err(exc) => errors.push(format!("Failed to parse `{ffi_rel}`: {exc}")),
            Ok(pkg_data) => {
                match pkg_data
                    .get("features")
                    .and_then(|f| f.get("default"))
                    .and_then(TomlValue::as_array)
                {
                    Some([]) => {}
                    Some(defaults) => {
                        let feat_names: Vec<&str> =
                            defaults.iter().filter_map(TomlValue::as_str).collect();
                        errors.push(format!(
                            "ADR 0006 drift: `{ffi_rel}` must keep `default = []` runtime-free for mobile builds (found `default = {feat_names:?}`)"
                        ));
                    }
                    None => {
                        errors.push(format!(
                            "ADR 0006 drift: `{ffi_rel}` must explicitly declare `[features] default = []`"
                        ));
                    }
                }
            }
        }
    }

    errors
}
