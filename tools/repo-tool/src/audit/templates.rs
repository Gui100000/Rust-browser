//! Issue template YAML parity, human-centric governance, and milestone freshness checks.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{
    CRATE_DROPDOWN_ISSUE_FORMS, REQUIRED_ISSUE_TEMPLATE_FILES, extract_milestone_pr_commit,
};

pub(super) fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

pub(super) fn strip_yaml_inline_comment_and_unquote(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            } else if ch == '"' {
                return out;
            } else {
                out.push(ch);
            }
        }
        return out;
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let mut out = String::new();
        let mut chars = rest.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    let _ = chars.next();
                    out.push('\'');
                } else {
                    return out;
                }
            } else {
                out.push(ch);
            }
        }
        return out;
    }

    let bytes = trimmed.as_bytes();
    let mut end = bytes.len();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            end = i;
            break;
        }
    }
    trimmed[..end].trim().to_string()
}

pub(super) fn parse_yaml_kv(line: &str) -> Option<(&str, &str)> {
    let (key, val) = line.split_once(':')?;
    let key = key.trim();
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some((key, val))
}

fn is_crate_slug_option(opt: &str) -> bool {
    !opt.is_empty()
        && !opt.contains(' ')
        && !opt.contains('/')
        && opt
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn extract_issue_form_body_items(text: &str) -> Option<Vec<Vec<&str>>> {
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    let body_idx = lines.iter().position(|line| {
        leading_spaces(line) == 0
            && parse_yaml_kv(line)
                .map(|(k, v)| k == "body" && strip_yaml_inline_comment_and_unquote(v).is_empty())
                .unwrap_or(false)
    })?;

    let mut body_lines = Vec::new();
    for &line in &lines[body_idx + 1..] {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && leading_spaces(line) == 0 {
            break;
        }
        body_lines.push(line);
    }

    let item_indent = body_lines
        .iter()
        .filter_map(|line| {
            let trimmed = line.trim_start();
            trimmed.starts_with("- ").then(|| leading_spaces(line))
        })
        .min()?;

    let mut items: Vec<Vec<&str>> = Vec::new();
    for line in body_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            if let Some(cur) = items.last_mut() {
                cur.push(line);
            }
            continue;
        }
        let indent = leading_spaces(line);
        if indent == item_indent && line[indent..].starts_with("- ") {
            items.push(vec![line]);
        } else if let Some(cur) = items.last_mut() {
            cur.push(line);
        }
    }
    Some(items)
}

fn extract_crate_dropdown_options(item_lines: &[&str]) -> Option<Option<Vec<String>>> {
    let first_line = *item_lines.first()?;
    let item_indent = leading_spaces(first_line);
    let mut prop_indent: Option<usize> = None;
    let mut is_crate_id = false;

    if let Some(after_dash) = first_line[item_indent..].strip_prefix("- ")
        && let Some((k, v)) = parse_yaml_kv(after_dash)
        && k == "id"
        && strip_yaml_inline_comment_and_unquote(v) == "crate"
    {
        is_crate_id = true;
    }

    for &line in &item_lines[1..] {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= item_indent {
            continue;
        }
        let target_indent = *prop_indent.get_or_insert(indent);
        if indent == target_indent
            && let Some((k, v)) = parse_yaml_kv(trimmed)
            && k == "id"
            && strip_yaml_inline_comment_and_unquote(v) == "crate"
        {
            is_crate_id = true;
        }
    }

    if !is_crate_id {
        return None;
    }

    let mut idx = 0;
    while idx < item_lines.len() {
        let line = item_lines[idx];
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && let Some((k, v)) = parse_yaml_kv(trimmed)
            && k == "options"
            && strip_yaml_inline_comment_and_unquote(v).is_empty()
        {
            let options_indent = leading_spaces(line);
            let mut options = Vec::new();
            idx += 1;
            while idx < item_lines.len() {
                let opt_line = item_lines[idx];
                let opt_trimmed = opt_line.trim();
                if opt_trimmed.is_empty() || opt_trimmed.starts_with('#') {
                    idx += 1;
                    continue;
                }
                let opt_indent = leading_spaces(opt_line);
                if opt_indent < options_indent {
                    break;
                }
                if let Some(after_dash) = opt_trimmed.strip_prefix("- ") {
                    let val = strip_yaml_inline_comment_and_unquote(after_dash);
                    if !val.is_empty() {
                        options.push(val);
                    }
                    idx += 1;
                } else {
                    break;
                }
            }
            return Some(Some(options));
        }
        idx += 1;
    }

    Some(None)
}

pub fn check_issue_template_sync(repo_root: &Path, actual_crates: &[String]) -> Vec<String> {
    let mut errors = Vec::new();
    let expected_crates: BTreeSet<String> = actual_crates.iter().cloned().collect();

    for &rel_path in REQUIRED_ISSUE_TEMPLATE_FILES {
        let full_path = repo_root.join(rel_path);
        if !full_path.is_file() {
            errors.push(format!(
                "Issue template drift: missing required file `{rel_path}`."
            ));
            continue;
        }
        let text = match fs::read_to_string(&full_path) {
            Ok(s) => s,
            Err(e) => {
                errors.push(format!(
                    "Issue template drift: failed to read `{rel_path}`: {e}"
                ));
                continue;
            }
        };

        if rel_path.ends_with("/config.yml") {
            let mut blank_issues_val: Option<String> = None;
            let mut has_contact_links = false;
            let mut has_contact_entry = false;
            let mut in_contact_links = false;

            for raw_line in text.lines() {
                let line = raw_line.trim_end_matches('\r');
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let indent = leading_spaces(line);
                if indent == 0 {
                    in_contact_links = false;
                    if let Some((k, v)) = parse_yaml_kv(line) {
                        if k == "blank_issues_enabled" {
                            blank_issues_val = Some(strip_yaml_inline_comment_and_unquote(v));
                        } else if k == "contact_links" {
                            has_contact_links = true;
                            in_contact_links = true;
                        }
                    }
                } else if in_contact_links && trimmed.starts_with("- ") {
                    has_contact_entry = true;
                }
            }

            match blank_issues_val.as_deref() {
                Some("true") | Some("false") => {}
                Some(other) => errors.push(format!(
                    "Issue template drift in `{rel_path}`: `blank_issues_enabled` must be a boolean (`true` or `false`), found `{other}`."
                )),
                None => errors.push(format!(
                    "Issue template drift in `{rel_path}`: missing required top-level key `blank_issues_enabled`."
                )),
            }
            if !has_contact_links || !has_contact_entry {
                errors.push(format!(
                    "Issue template drift in `{rel_path}`: missing `contact_links` with at least one contact entry."
                ));
            }
        } else {
            let mut has_name = false;
            let mut has_description = false;
            for raw_line in text.lines() {
                let line = raw_line.trim_end_matches('\r');
                if leading_spaces(line) != 0 {
                    continue;
                }
                if let Some((k, v)) = parse_yaml_kv(line) {
                    let val = strip_yaml_inline_comment_and_unquote(v);
                    if k == "name" && !val.is_empty() {
                        has_name = true;
                    } else if k == "description" && !val.is_empty() {
                        has_description = true;
                    }
                }
            }
            if !has_name {
                errors.push(format!(
                    "Issue template drift in `{rel_path}`: missing required non-empty top-level `name:` key."
                ));
            }
            if !has_description {
                errors.push(format!(
                    "Issue template drift in `{rel_path}`: missing required non-empty top-level `description:` key."
                ));
            }
            match extract_issue_form_body_items(&text) {
                None => errors.push(format!(
                    "Issue template drift in `{rel_path}`: missing required top-level `body:` list with at least one form item."
                )),
                Some(items) => {
                    let has_typed_item = items.iter().any(|item| {
                        item.iter().any(|line| {
                            let stripped = line.trim().strip_prefix("- ").unwrap_or(line.trim());
                            parse_yaml_kv(stripped)
                                .map(|(k, v)| {
                                    k == "type" && !strip_yaml_inline_comment_and_unquote(v).is_empty()
                                })
                                .unwrap_or(false)
                        })
                    });
                    if !has_typed_item {
                        errors.push(format!(
                            "Issue template drift in `{rel_path}`: `body:` must include at least one item with a non-empty `type:` field."
                        ));
                    }
                }
            }
        }
    }

    // Verify `id: crate` dropdown options across all `.github/ISSUE_TEMPLATE/*.y*ml` forms
    let template_dir = repo_root.join(".github/ISSUE_TEMPLATE");
    let mut form_paths: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = fs::read_dir(&template_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let is_yaml = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"))
                .unwrap_or(false);
            let is_config = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| {
                    n.eq_ignore_ascii_case("config.yml") || n.eq_ignore_ascii_case("config.yaml")
                })
                .unwrap_or(false);
            if is_yaml && !is_config {
                form_paths.push(path);
            }
        }
    }
    form_paths.sort();

    for path in form_paths {
        let rel_path = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Some(items) = extract_issue_form_body_items(&text) else {
            continue;
        };

        let mut saw_crate_dropdown = false;
        for item in &items {
            let Some(maybe_options) = extract_crate_dropdown_options(item) else {
                continue;
            };
            saw_crate_dropdown = true;
            let Some(options) = maybe_options else {
                errors.push(format!(
                    "Issue template crate dropdown drift in `{rel_path}`: `id: crate` dropdown is missing an `options:` list."
                ));
                continue;
            };

            let mut found_crates = BTreeSet::new();
            let mut duplicates = Vec::new();
            for opt in options {
                if is_crate_slug_option(&opt) && !found_crates.insert(opt.clone()) {
                    duplicates.push(opt);
                }
            }
            if !duplicates.is_empty() {
                errors.push(format!(
                    "Issue template crate dropdown drift in `{rel_path}`: duplicate crate option(s) {duplicates:?}."
                ));
            }
            if found_crates != expected_crates {
                let missing: Vec<&String> = expected_crates.difference(&found_crates).collect();
                let extra: Vec<&String> = found_crates.difference(&expected_crates).collect();
                errors.push(format!(
                    "Issue template crate dropdown drift in `{rel_path}`: found {} crate(s) (expected {}), missing={missing:?}, extra={extra:?}.",
                    found_crates.len(),
                    expected_crates.len()
                ));
            }
        }

        if !saw_crate_dropdown && CRATE_DROPDOWN_ISSUE_FORMS.contains(&rel_path.as_str()) {
            errors.push(format!(
                "Issue template crate dropdown drift in `{rel_path}`: missing required `id: crate` dropdown."
            ));
        }
    }

    errors
}

pub(super) fn check_human_centric_governance(repo_root: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    for doc_name in ["AGENTS.md", "CONTRIBUTING.md"] {
        let doc_path = repo_root.join(doc_name);
        let Ok(text) = fs::read_to_string(&doc_path) else {
            errors.push(format!(
                "Missing `{doc_name}` for human-centric governance check."
            ));
            continue;
        };
        if !text.contains("Human-Centric Quality") {
            errors.push(format!(
                "Human-centric governance drift in {doc_name}: missing `Human-Centric Quality` section."
            ));
        }
        if !text.contains("CHANGELOG.md") || !text.contains("ChromeRenderAction") {
            errors.push(format!(
                "Human-centric governance drift in {doc_name}: must reference `CHANGELOG.md` doc hygiene and `ChromeRenderAction` end-to-end wiring."
            ));
        }
    }

    let pr_template_path = repo_root.join(".github/PULL_REQUEST_TEMPLATE.md");
    match fs::read_to_string(&pr_template_path) {
        Err(_) => errors.push(
            "Missing `.github/PULL_REQUEST_TEMPLATE.md` for human-centric governance check."
                .to_string(),
        ),
        Ok(pr_text) => {
            let checkbox_count = pr_text
                .lines()
                .filter(|l| l.trim().starts_with("- [ ]"))
                .count();
            if checkbox_count < 7 {
                errors.push(format!(
                    "Human-centric governance drift in .github/PULL_REQUEST_TEMPLATE.md: expected >= 7 checklist items (4 technical + 3 human-centric), found {checkbox_count}."
                ));
            }
            let missing_markers: Vec<&str> =
                ["Doc Readability", "Plain-Language", "End-to-End UX Wiring"]
                    .into_iter()
                    .filter(|m| !pr_text.contains(m))
                    .collect();
            if !missing_markers.is_empty() {
                errors.push(format!(
                    "Human-centric governance drift in .github/PULL_REQUEST_TEMPLATE.md: missing human-centric checklist item(s): {missing_markers:?}."
                ));
            }
        }
    }
    errors
}

pub(super) fn check_milestone_freshness(
    repo_root: &Path,
    milestone_phase: &str,
    max_commit_lag: usize,
    require_git_history: bool,
) -> Vec<String> {
    let Some((pr_num, commit_sha)) = extract_milestone_pr_commit(milestone_phase) else {
        return vec![
            "Milestone metadata drift: manifest.milestone_phase must include a milestone PR number and commit SHA (e.g. 'PR #98 (46e585f6)')".to_string(),
        ];
    };

    if !repo_root.join(".git").exists() {
        if require_git_history {
            return vec![format!(
                "Git repository metadata not found under {}",
                repo_root.display()
            )];
        }
        return Vec::new();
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
        if is_shallow && !require_git_history {
            return Vec::new();
        }
        return vec![format!(
            "Milestone metadata drift: repo-state.json references PR #{pr_num} commit `{commit_sha}`, which was not found in git history"
        )];
    }

    let lag_proc = match Command::new("git")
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
            return vec![format!(
                "Failed to compute commit lag from `{commit_sha}` to HEAD: {e}"
            )];
        }
    };
    if !lag_proc.status.success() {
        return vec![format!(
            "Failed to compute commit lag from `{commit_sha}` to HEAD: {}",
            String::from_utf8_lossy(&lag_proc.stderr).trim()
        )];
    }

    let lag = String::from_utf8_lossy(&lag_proc.stdout)
        .trim()
        .parse::<usize>()
        .unwrap_or(0);
    if lag > max_commit_lag {
        return vec![format!(
            "Milestone metadata drift: repo-state.json references PR #{pr_num} ({commit_sha}), which lags HEAD by {lag} commits (max allowed: {max_commit_lag}). Refresh repo-state.json and docs."
        )];
    }
    Vec::new()
}
