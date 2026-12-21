//! Repository-state and specification governance audit engine.
//!
//! Pure-Rust, zero-dependency replacement for `scripts/audit_repo_state.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::audit_spec::{run_self_test, scan_spec_file};
use crate::io_cancel_lint::check_cancellable_io_interrupted;
use crate::json::{JsonValue, parse_json};
use crate::toml_parser::{TomlValue, parse_toml};

pub const DEFAULT_MAX_COMMIT_LAG: usize = 3;
pub const ADR_0001_REL_PATH: &str = "docs/adr/0001-pure-rust-workspace-boundaries.md";
pub const ADR_0003_REL_PATH: &str = "docs/adr/0003-pure-rust-policy-and-exception-registry.md";
pub const ADR_0006_REL_PATH: &str = "docs/adr/0006-live-transport-and-orchestrator-contract.md";
pub const SECURITY_MD_REL_PATH: &str = "SECURITY.md";
pub const CODEQL_WORKFLOW_REL_PATH: &str = ".github/workflows/codeql.yml";
pub const CODEQL_CONFIG_REL_PATH: &str = ".github/codeql/codeql-config.yml";
pub const REQUIRED_SECURITY_GOVERNANCE_FILES: &[&str] = &[
    SECURITY_MD_REL_PATH,
    CODEQL_WORKFLOW_REL_PATH,
    CODEQL_CONFIG_REL_PATH,
];
pub const REQUIRED_ISSUE_TEMPLATE_FILES: &[&str] = &[
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/ISSUE_TEMPLATE/feature_request.yml",
    ".github/ISSUE_TEMPLATE/platform_compatibility.yml",
    ".github/ISSUE_TEMPLATE/security_or_compat_regression.yml",
];
const CRATE_DROPDOWN_ISSUE_FORMS: &[&str] = &[
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/ISSUE_TEMPLATE/feature_request.yml",
    ".github/ISSUE_TEMPLATE/security_or_compat_regression.yml",
];

const DISALLOWED_DEFAULT_TRANSPORT_CRATES: &[&str] = &[
    "tokio",
    "async-std",
    "smol",
    "rmcp",
    "tungstenite",
    "tokio-tungstenite",
    "hyper",
    "axum",
    "reqwest",
    "tower",
];

pub const REQUIRED_BANNED_CRATES: &[&str] = &[
    "openssl-sys",
    "native-tls",
    "zstd-sys",
    "deno_core",
    "v8",
    "tesseract-sys",
    "cc",
    "cmake",
    "bindgen",
    "aws-lc-sys",
    "ring",
    "libsqlite3-sys",
    "yeslogic-fontconfig-sys",
    "wasmtime",
    "wasmtime-wasi",
];

// Optional in one workspace crate but already an unconditional (direct or transitive)
// dependency of another workspace crate's `--no-default-features` graph (e.g. `url` via
// `file-normalizer -> ammonia`). Per-crate exclusion for `web-engine` is still enforced
// separately in `.github/workflows/ci.yml`.
const MINIMAL_GRAPH_EXCLUDED_OPTIONAL_CRATES: &[&str] = &["serde_json", "url"];

#[derive(Debug, Clone)]
pub struct AuditOptions {
    pub repo_root: PathBuf,
    pub manifest: Option<PathBuf>,
    pub check_specs: Vec<PathBuf>,
    pub max_commit_lag: usize,
    pub require_git_history: bool,
    pub self_test: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ValidateOptions {
    pub max_commit_lag: usize,
    pub require_git_history: bool,
    pub check_milestone_lag: bool,
}

impl Default for ValidateOptions {
    fn default() -> Self {
        Self {
            max_commit_lag: DEFAULT_MAX_COMMIT_LAG,
            require_git_history: false,
            check_milestone_lag: true,
        }
    }
}

pub fn run_audit_repo_state(opts: AuditOptions) -> i32 {
    let repo_root = fs::canonicalize(&opts.repo_root).unwrap_or(opts.repo_root);
    let manifest_path = opts
        .manifest
        .map(|p| fs::canonicalize(&p).unwrap_or(p))
        .unwrap_or_else(|| repo_root.join("repo-state.json"));

    if opts.self_test {
        let code = run_self_test(
            &repo_root,
            &manifest_path,
            opts.max_commit_lag,
            opts.require_git_history,
        );
        if code != 0 {
            return code;
        }
        if let Err(err) = run_workflow_policy_self_test() {
            eprintln!("Workflow policy self-test FAILED: {err}");
            return 1;
        }
        return 0;
    }

    let mut all_issues = validate_repo_state(
        &repo_root,
        &manifest_path,
        ValidateOptions {
            max_commit_lag: opts.max_commit_lag,
            require_git_history: opts.require_git_history,
            check_milestone_lag: true,
        },
    );

    for spec in &opts.check_specs {
        all_issues.extend(scan_spec_file(spec));
    }

    if !all_issues.is_empty() {
        eprintln!("Repository state audit FAILED:");
        for issue in &all_issues {
            eprintln!("  - {issue}");
        }
        return 1;
    }

    let manifest_text = fs::read_to_string(&manifest_path).unwrap_or_default();
    let manifest = parse_json(&manifest_text).ok();
    let schema_version = manifest
        .as_ref()
        .and_then(|m| m.get("schema_version"))
        .and_then(JsonValue::as_i64)
        .unwrap_or(1);
    let crates_len = manifest
        .as_ref()
        .and_then(|m| m.get("workspace_crates"))
        .and_then(JsonValue::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    let gov_len = manifest
        .as_ref()
        .and_then(|m| m.get("governance_files"))
        .and_then(JsonValue::as_array)
        .map(|a| a.len())
        .unwrap_or(0);

    println!(
        "Repository state audit PASSED (schema_version={schema_version}, crates={crates_len}, governance_files={gov_len}, specs_checked={}).",
        opts.check_specs.len()
    );
    0
}

pub fn parse_workspace_crates(cargo_toml_path: &Path) -> Result<Vec<String>, String> {
    let text = fs::read_to_string(cargo_toml_path)
        .map_err(|e| format!("failed to read {}: {e}", cargo_toml_path.display()))?;
    let data = parse_toml(&text).map_err(|e| e.to_string())?;
    let members = data
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(TomlValue::as_array)
        .ok_or_else(|| "Cargo.toml [workspace].members is not a list".to_string())?;

    let root_dir = cargo_toml_path.parent().unwrap_or_else(|| Path::new("."));
    let mut crates = Vec::new();
    for member in members {
        let Some(member_str) = member.as_str() else {
            continue;
        };
        let member_path = root_dir.join(member_str).join("Cargo.toml");
        if member_path.is_file()
            && let Ok(pkg_text) = fs::read_to_string(&member_path)
            && let Ok(pkg_data) = parse_toml(&pkg_text)
            && let Some(pkg_name) = pkg_data
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(TomlValue::as_str)
            && !pkg_name.is_empty()
        {
            crates.push(pkg_name.to_string());
            continue;
        }
        let fallback = Path::new(member_str)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(member_str);
        crates.push(fallback.to_string());
    }
    Ok(crates)
}

pub fn extract_milestone_pr_commit(text: &str) -> Option<(String, String)> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Form 1: `PR #123 (abcdef01)`, `PR #123 (`abcdef01`)`, `PR `#123` (`abcdef01`)`
        if i + 2 < bytes.len() && bytes[i] == b'P' && bytes[i + 1] == b'R' {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let pr_backticked = j < bytes.len() && bytes[j] == b'`';
            if pr_backticked {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'#' {
                j += 1;
                let pr_start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j > pr_start {
                    let pr_num = &text[pr_start..j];
                    if pr_backticked {
                        if j < bytes.len() && bytes[j] == b'`' {
                            j += 1;
                        } else {
                            i += 1;
                            continue;
                        }
                    }
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'(' {
                        j += 1;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if let Some(sha) = parse_commit_sha_token(text, j) {
                            return Some((pr_num.to_string(), sha.to_string()));
                        }
                    }
                }
            }
        }

        // Form 2: `(`#123` / `abcdef01`)` or `(#123 / abcdef01)`
        if bytes[i] == b'(' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let pr_backticked = j < bytes.len() && bytes[j] == b'`';
            if pr_backticked {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'#' {
                j += 1;
                let pr_start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j > pr_start {
                    let pr_num = &text[pr_start..j];
                    if pr_backticked {
                        if j < bytes.len() && bytes[j] == b'`' {
                            j += 1;
                        } else {
                            i += 1;
                            continue;
                        }
                    }
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'/' {
                        j += 1;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if let Some(sha) = parse_commit_sha_token(text, j) {
                            return Some((pr_num.to_string(), sha.to_string()));
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn parse_commit_sha_token(text: &str, start: usize) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut j = start;
    let backticked = j < bytes.len() && bytes[j] == b'`';
    if backticked {
        j += 1;
    }
    let sha_start = j;
    while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
        j += 1;
    }
    let sha_end = j;
    let sha_len = sha_end - sha_start;
    if !(7..=64).contains(&sha_len) {
        return None;
    }
    if backticked {
        if j < bytes.len() && bytes[j] == b'`' {
            j += 1;
        } else {
            return None;
        }
    }
    let boundary_ok = j == bytes.len() || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_');
    boundary_ok.then_some(&text[sha_start..sha_end])
}

pub fn extract_crate_count_mentions(text: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let lower = text.to_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let num_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if !prev_ok {
                continue;
            }
            let Ok(count) = lower[num_start..i].parse::<usize>() else {
                continue;
            };
            // Pattern 1: `<N>-crate\b`
            if lower[i..].starts_with("-crate") {
                let end = i + "-crate".len();
                let next_ok = end == bytes.len()
                    || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
                if next_ok {
                    out.push((text[num_start..end].to_string(), count));
                    continue;
                }
            }
            // Pattern 2: `<N>\s+workspace\s+crates?\b`
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j > i && lower[j..].starts_with("workspace") {
                let k = j + "workspace".len();
                let mut m = k;
                while m < bytes.len() && bytes[m].is_ascii_whitespace() {
                    m += 1;
                }
                if m > k && lower[m..].starts_with("crate") {
                    let mut end = m + "crate".len();
                    if end < bytes.len() && bytes[end] == b's' {
                        end += 1;
                    }
                    let next_ok = end == bytes.len()
                        || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
                    if next_ok {
                        out.push((text[num_start..end].to_string(), count));
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

pub fn extract_doc_crate_table_names(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        if !line.starts_with('|') {
            continue;
        }
        let Some(first_cell) = line.split('|').nth(1) else {
            continue;
        };
        let cell = first_cell.trim();
        let inner = if let Some(rest) = cell.strip_prefix('[') {
            match rest.find("](") {
                Some(idx) if rest.ends_with(')') => &rest[..idx],
                _ => continue,
            }
        } else {
            cell
        };
        if let Some(rest) = inner.strip_prefix("`crates/")
            && let Some(crate_name) = rest.strip_suffix('`')
            && !crate_name.is_empty()
            && crate_name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            out.insert(crate_name.to_string());
        }
    }
    out
}

fn check_doc_crate_counts(repo_root: &Path, actual_crates: &[String]) -> Vec<String> {
    let mut errors = Vec::new();
    let expected_count = actual_crates.len();
    let expected_sorted: BTreeSet<String> = actual_crates.iter().cloned().collect();

    for doc_name in [
        "README.md",
        "AGENTS.md",
        "CONTRIBUTING.md",
        ADR_0001_REL_PATH,
    ] {
        let doc_path = repo_root.join(doc_name);
        if !doc_path.is_file() {
            errors.push(format!(
                "Required documentation file not found at {}",
                doc_path.display()
            ));
            continue;
        }
        let text = match fs::read_to_string(&doc_path) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("Failed to read {}: {e}", doc_path.display()));
                continue;
            }
        };

        for (matched, found_count) in extract_crate_count_mentions(&text) {
            if found_count != expected_count {
                errors.push(format!(
                    "Crate count drift in {doc_name}: found `{matched}`, but Cargo.toml has {expected_count} workspace crates"
                ));
            }
        }

        if doc_name == "README.md" || doc_name == "AGENTS.md" {
            let table_crates = extract_doc_crate_table_names(&text);
            if table_crates != expected_sorted {
                let missing: Vec<&String> = expected_sorted.difference(&table_crates).collect();
                let extra: Vec<&String> = table_crates.difference(&expected_sorted).collect();
                errors.push(format!(
                    "Workspace crate table drift in {doc_name}: found {} crates (expected {expected_count}), missing={missing:?}, extra={extra:?}",
                    table_crates.len()
                ));
            }
        } else if doc_name == ADR_0001_REL_PATH {
            let missing_paths: Vec<String> = expected_sorted
                .iter()
                .filter(|c| !text.contains(&format!("`crates/{c}`")))
                .map(|c| format!("crates/{c}"))
                .collect();
            if !missing_paths.is_empty() {
                errors.push(format!(
                    "Workspace crate member drift in {doc_name}: missing crate path(s) {missing_paths:?}"
                ));
            }
        }
    }

    errors
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn strip_yaml_inline_comment_and_unquote(raw: &str) -> String {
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

fn parse_yaml_kv(line: &str) -> Option<(&str, &str)> {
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

fn check_human_centric_governance(repo_root: &Path) -> Vec<String> {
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

fn check_milestone_freshness(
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

fn extract_ci_job_block(ci_text: &str, job_id: &str) -> Option<String> {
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

fn check_ci_manifest_parity(repo_root: &Path) -> Vec<String> {
    let ci_path = repo_root.join(".github/workflows/ci.yml");
    let Ok(ci_text) = fs::read_to_string(&ci_path) else {
        return vec![format!(
            "CI workflow not found for manifest parity check: {}",
            ci_path.display()
        )];
    };

    let mut errors = Vec::new();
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

fn strip_yaml_scalar(raw: &str) -> String {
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

fn check_ci_cross_workflow_parity(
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

fn check_workspace_dependency_inheritance(repo_root: &Path) -> Vec<String> {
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

fn check_agent_mcp_transport_contract(repo_root: &Path) -> Vec<String> {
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

struct Adr0003Exceptions {
    license_pairs: BTreeSet<(String, String)>,
    wrapper_pairs: BTreeSet<(String, String)>,
    errors: Vec<String>,
}

fn parse_adr_0003_active_exceptions(adr_path: &Path) -> Adr0003Exceptions {
    let Ok(text) = fs::read_to_string(adr_path) else {
        return Adr0003Exceptions {
            license_pairs: BTreeSet::new(),
            wrapper_pairs: BTreeSet::new(),
            errors: vec![format!(
                "Required ADR 0003 exception registry not found at {}",
                adr_path.display()
            )],
        };
    };

    let mut active_license_pairs = BTreeSet::new();
    let mut active_ban_wrapper_pairs = BTreeSet::new();

    for raw_line in text.lines() {
        let stripped = raw_line.trim();
        if !stripped.starts_with('|') || !stripped.ends_with('|') {
            continue;
        }
        let cells: Vec<&str> = stripped
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        if cells.len() < 6 {
            continue;
        }
        let exc_id_cell = cells[0];
        let crates_cell = cells[1];
        let scope_cell = cells[2];
        let status_cell = cells[5];

        if !is_exc_id_cell(exc_id_cell) {
            continue;
        }
        if !status_cell.to_lowercase().starts_with("active") {
            continue;
        }

        let crates = extract_backtick_tokens(crates_cell);
        if crates.is_empty() {
            continue;
        }

        if let Some(banned_crate) = extract_ban_wrapper_scope(scope_cell) {
            for wrapper_crate in crates {
                active_ban_wrapper_pairs.insert((banned_crate.clone(), wrapper_crate));
            }
            continue;
        }

        if let Some(spdx_license) = extract_crate_scoped_license(scope_cell) {
            for crate_name in crates {
                active_license_pairs.insert((spdx_license.clone(), crate_name));
            }
        }
    }

    Adr0003Exceptions {
        license_pairs: active_license_pairs,
        wrapper_pairs: active_ban_wrapper_pairs,
        errors: Vec::new(),
    }
}

fn is_exc_id_cell(cell: &str) -> bool {
    let Some(rest) = cell.strip_prefix("`EXC-") else {
        return false;
    };
    let Some(digits) = rest.strip_suffix('`') else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn extract_backtick_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find('`') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('`') else {
            break;
        };
        let token = &rest[..end];
        if !token.is_empty()
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            out.push(token.to_string());
        }
        rest = &rest[end + 1..];
    }
    out
}

fn extract_ban_wrapper_scope(scope_cell: &str) -> Option<String> {
    let lower = scope_cell.to_lowercase();
    for needle in [
        "`wrappers` on `",
        "`wrapper` on `",
        "wrappers on `",
        "wrapper on `",
    ] {
        if let Some(pos) = lower.find(needle) {
            let start = pos + needle.len();
            if let Some(end) = scope_cell[start..].find('`') {
                let tok = &scope_cell[start..start + end];
                if !tok.is_empty() {
                    return Some(tok.to_string());
                }
            }
        }
    }
    None
}

fn extract_crate_scoped_license(scope_cell: &str) -> Option<String> {
    let lower = scope_cell.to_lowercase();
    let needle = "crate-scoped ";
    let pos = lower.find(needle)?;
    let rest = scope_cell[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix('`')?;
    let end = rest.find('`')?;
    let tok = &rest[..end];
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_string())
    }
}

pub fn validate_repo_state(
    repo_root: &Path,
    manifest_path: &Path,
    opts: ValidateOptions,
) -> Vec<String> {
    let mut errors = Vec::new();

    if !manifest_path.is_file() {
        return vec![format!(
            "Repository state manifest not found at {}",
            manifest_path.display()
        )];
    }

    let manifest_raw = match fs::read_to_string(manifest_path) {
        Ok(s) => s,
        Err(e) => {
            return vec![format!("Failed to read {}: {e}", manifest_path.display())];
        }
    };

    let manifest = match parse_json(&manifest_raw) {
        Ok(v) => v,
        Err(exc) => {
            return vec![format!(
                "Invalid JSON in {}: {exc}",
                manifest_path.display()
            )];
        }
    };

    if manifest.as_object().is_none() {
        return vec![format!(
            "{} must contain a top-level JSON object",
            manifest_path.display()
        )];
    }

    let manifest_name = manifest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("repo-state.json");

    // 1. Schema version and milestone_phase freshness
    if manifest.get("schema_version").and_then(JsonValue::as_i64) != Some(1) {
        errors.push(format!(
            "Expected schema_version == 1 in {manifest_name}, found {:?}",
            manifest.get("schema_version")
        ));
    }

    match manifest.get("milestone_phase").and_then(JsonValue::as_str) {
        Some(mp) if !mp.trim().is_empty() => {
            if opts.check_milestone_lag {
                errors.extend(check_milestone_freshness(
                    repo_root,
                    mp,
                    opts.max_commit_lag,
                    opts.require_git_history,
                ));
            } else if extract_milestone_pr_commit(mp).is_none() {
                errors.push(
                    "Milestone metadata drift: manifest.milestone_phase must include a milestone PR number and commit SHA (e.g. 'PR #98 (46e585f6)')".into(),
                );
            }
        }
        _ => errors.push("manifest.milestone_phase must be a non-empty string".into()),
    }

    // 2. Workspace crates vs Cargo.toml, README.md, and AGENTS.md
    let cargo_toml_path = repo_root.join("Cargo.toml");
    let mut actual_crates = Vec::new();
    if !cargo_toml_path.is_file() {
        errors.push(format!(
            "Root Cargo.toml not found at {}",
            cargo_toml_path.display()
        ));
    } else {
        match parse_workspace_crates(&cargo_toml_path) {
            Ok(c) => actual_crates = c,
            Err(exc) => errors.push(format!(
                "Failed to parse {}: {exc}",
                cargo_toml_path.display()
            )),
        }

        let manifest_crates: Option<Vec<String>> = manifest
            .get("workspace_crates")
            .and_then(JsonValue::as_array)
            .and_then(|arr| {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(item.as_str()?.to_string());
                }
                Some(out)
            });

        match manifest_crates {
            None => errors.push("manifest.workspace_crates must be a list of strings".into()),
            Some(mc) => {
                let mut mc_sorted = mc.clone();
                mc_sorted.sort();
                let mut ac_sorted = actual_crates.clone();
                ac_sorted.sort();
                if mc_sorted != ac_sorted {
                    let ac_set: BTreeSet<&String> = actual_crates.iter().collect();
                    let mc_set: BTreeSet<&String> = mc.iter().collect();
                    let missing: Vec<&String> = ac_set.difference(&mc_set).copied().collect();
                    let extra: Vec<&String> = mc_set.difference(&ac_set).copied().collect();
                    errors.push(format!(
                        "manifest.workspace_crates drifted from Cargo.toml: missing={missing:?}, extra={extra:?}"
                    ));
                } else if mc != actual_crates {
                    errors.push(format!(
                        "manifest.workspace_crates order drifted from Cargo.toml: manifest={mc:?}, Cargo.toml={actual_crates:?}"
                    ));
                }
            }
        }

        if !actual_crates.is_empty() {
            errors.extend(check_doc_crate_counts(repo_root, &actual_crates));
            errors.extend(check_issue_template_sync(repo_root, &actual_crates));
            errors.extend(check_human_centric_governance(repo_root));
            errors.extend(check_ci_manifest_parity(repo_root));
            errors.extend(audit_workflows(repo_root).errors);
            errors.extend(check_workspace_dependency_inheritance(repo_root));
            errors.extend(check_agent_mcp_transport_contract(repo_root));
            errors.extend(check_cancellable_io_interrupted(repo_root));
        }
    }

    // 3. Governance files exist on disk
    let gov_files: Option<Vec<String>> = manifest
        .get("governance_files")
        .and_then(JsonValue::as_array)
        .and_then(|arr| {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str()?;
                if s.trim().is_empty() {
                    return None;
                }
                out.push(s.to_string());
            }
            Some(out)
        });
    match gov_files {
        None => {
            errors.push("manifest.governance_files must be a non-empty list of file paths".into())
        }
        Some(files) => {
            if !files.iter().any(|p| p == ADR_0006_REL_PATH) {
                errors.push(format!(
                    "ADR 0006 drift: {manifest_name} governance_files must include `{ADR_0006_REL_PATH}`"
                ));
            }
            for &required_path in REQUIRED_SECURITY_GOVERNANCE_FILES {
                if !files.iter().any(|p| p == required_path) {
                    errors.push(format!(
                        "Security governance drift: {manifest_name} governance_files must include `{required_path}`"
                    ));
                }
            }
            let canonical_root =
                fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
            for rel_path in files {
                let candidate = repo_root.join(&rel_path);
                if candidate.is_file() {
                    if let Ok(resolved) = fs::canonicalize(&candidate)
                        && !resolved.starts_with(&canonical_root)
                    {
                        errors.push(format!(
                            "governance_files entry `{rel_path}` escapes repository root"
                        ));
                    }
                } else if rel_path.contains("..") {
                    errors.push(format!(
                        "governance_files entry `{rel_path}` escapes repository root"
                    ));
                } else {
                    errors.push(format!(
                        "Missing governance file declared in {manifest_name}: `{rel_path}`"
                    ));
                }
            }
        }
    }

    // 4. Pure-Rust policy vs deny.toml
    let Some(policy) = manifest
        .get("pure_rust_policy")
        .and_then(JsonValue::as_object)
    else {
        errors.push("manifest.pure_rust_policy must be an object".into());
        return errors;
    };

    for key in [
        "zero_sys_crates_default",
        "global_mpl2_allowed",
        "external_cpp_engine_fallback_allowed",
    ] {
        if policy.get(key).and_then(JsonValue::as_bool).is_none() {
            errors.push(format!("manifest.pure_rust_policy.{key} must be a boolean"));
        }
    }

    let scoped_mpl2: Vec<String> = match policy
        .get("scoped_mpl2_crates")
        .and_then(JsonValue::as_array)
        .and_then(|arr| {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(item.as_str()?.to_string());
            }
            Some(out)
        }) {
        Some(v) => v,
        None => {
            errors.push(
                "manifest.pure_rust_policy.scoped_mpl2_crates must be a list of strings".into(),
            );
            Vec::new()
        }
    };

    let manifest_license_exceptions: Option<BTreeMap<String, Vec<String>>> = policy
        .get("scoped_license_exceptions")
        .and_then(JsonValue::as_object)
        .and_then(|obj| {
            let mut out = BTreeMap::new();
            for (lic, crates_val) in obj {
                if lic.trim().is_empty() {
                    return None;
                }
                let arr = crates_val.as_array()?;
                let mut set = BTreeSet::new();
                for c in arr {
                    let cs = c.as_str()?;
                    if cs.trim().is_empty() {
                        return None;
                    }
                    set.insert(cs.to_string());
                }
                out.insert(lic.clone(), set.into_iter().collect());
            }
            Some(out)
        });
    if manifest_license_exceptions.is_none() {
        errors.push(
            "manifest.pure_rust_policy.scoped_license_exceptions must be an object mapping SPDX license IDs to lists of crate names".into(),
        );
    }

    let manifest_ban_wrappers: Option<BTreeMap<String, Vec<String>>> = policy
        .get("allowed_ban_wrappers")
        .and_then(JsonValue::as_object)
        .and_then(|obj| {
            let mut out = BTreeMap::new();
            for (crate_name, wrappers_val) in obj {
                if crate_name.trim().is_empty() {
                    return None;
                }
                let arr = wrappers_val.as_array()?;
                let mut set = BTreeSet::new();
                for w in arr {
                    let ws = w.as_str()?;
                    if ws.trim().is_empty() {
                        return None;
                    }
                    set.insert(ws.to_string());
                }
                if !set.is_empty() {
                    out.insert(crate_name.clone(), set.into_iter().collect());
                }
            }
            Some(out)
        });
    if manifest_ban_wrappers.is_none() {
        errors.push(
            "manifest.pure_rust_policy.allowed_ban_wrappers must be an object mapping banned crate names to lists of allowed wrapper crate names".into(),
        );
    }

    let deny_toml_path = repo_root.join("deny.toml");
    if !deny_toml_path.is_file() {
        errors.push(format!(
            "deny.toml not found at {}",
            deny_toml_path.display()
        ));
    } else {
        let deny_data = match fs::read_to_string(&deny_toml_path)
            .map_err(|e| e.to_string())
            .and_then(|s| parse_toml(&s).map_err(|e| e.to_string()))
        {
            Ok(d) => d,
            Err(exc) => {
                errors.push(format!(
                    "Failed to parse {}: {exc}",
                    deny_toml_path.display()
                ));
                return errors;
            }
        };

        let allowed_licenses: Vec<&str> = deny_data
            .get("licenses")
            .and_then(|l| l.get("allow"))
            .and_then(TomlValue::as_array)
            .map(|arr| arr.iter().filter_map(TomlValue::as_str).collect())
            .unwrap_or_default();

        if policy
            .get("global_mpl2_allowed")
            .and_then(JsonValue::as_bool)
            == Some(false)
            && allowed_licenses.contains(&"MPL-2.0")
        {
            errors.push(
                "Policy drift: repo-state.json sets global_mpl2_allowed=false, but deny.toml [licenses].allow contains MPL-2.0".into(),
            );
        }

        let mut deny_license_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if let Some(excs) = deny_data
            .get("licenses")
            .and_then(|l| l.get("exceptions"))
            .and_then(TomlValue::as_array)
        {
            for entry in excs {
                let Some(crate_name) = entry.get("crate").and_then(TomlValue::as_str) else {
                    continue;
                };
                if let Some(allows) = entry.get("allow").and_then(TomlValue::as_array) {
                    for lic in allows.iter().filter_map(TomlValue::as_str) {
                        if !lic.trim().is_empty() {
                            deny_license_map
                                .entry(lic.to_string())
                                .or_default()
                                .insert(crate_name.to_string());
                        }
                    }
                }
            }
        }
        let deny_license_exceptions: BTreeMap<String, Vec<String>> = deny_license_map
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();

        let deny_mpl2_crates = deny_license_exceptions
            .get("MPL-2.0")
            .cloned()
            .unwrap_or_default();
        let mut sorted_scoped_mpl2 = scoped_mpl2;
        sorted_scoped_mpl2.sort();
        if sorted_scoped_mpl2 != deny_mpl2_crates {
            errors.push(format!(
                "Policy drift: manifest.pure_rust_policy.scoped_mpl2_crates {sorted_scoped_mpl2:?} does not match deny.toml [licenses].exceptions MPL-2.0 crates {deny_mpl2_crates:?}"
            ));
        }

        if let Some(ref mle) = manifest_license_exceptions
            && mle != &deny_license_exceptions
        {
            errors.push(format!(
                    "Policy drift: manifest.pure_rust_policy.scoped_license_exceptions {mle:?} does not match deny.toml [licenses].exceptions {deny_license_exceptions:?}"
                ));
        }

        let mut deny_ban_wrapper_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut denied_crates: BTreeSet<String> = BTreeSet::new();
        if let Some(denies) = deny_data
            .get("bans")
            .and_then(|b| b.get("deny"))
            .and_then(TomlValue::as_array)
        {
            for entry in denies {
                let Some(crate_name) = entry.get("crate").and_then(TomlValue::as_str) else {
                    continue;
                };
                denied_crates.insert(crate_name.to_string());
                if let Some(wrappers) = entry.get("wrappers").and_then(TomlValue::as_array) {
                    for w in wrappers.iter().filter_map(TomlValue::as_str) {
                        if !w.trim().is_empty() {
                            deny_ban_wrapper_map
                                .entry(crate_name.to_string())
                                .or_default()
                                .insert(w.to_string());
                        }
                    }
                }
            }
        }
        let deny_ban_wrappers: BTreeMap<String, Vec<String>> = deny_ban_wrapper_map
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();

        if let Some(ref mbw) = manifest_ban_wrappers
            && mbw != &deny_ban_wrappers
        {
            errors.push(format!(
                    "Policy drift: manifest.pure_rust_policy.allowed_ban_wrappers {mbw:?} does not match deny.toml [bans].deny wrappers {deny_ban_wrappers:?}"
                ));
        }

        let adr_exc = parse_adr_0003_active_exceptions(&repo_root.join(ADR_0003_REL_PATH));
        let adr_license_pairs = adr_exc.license_pairs;
        let adr_wrapper_pairs = adr_exc.wrapper_pairs;
        let adr_errors = adr_exc.errors;
        if !adr_errors.is_empty() {
            errors.extend(adr_errors);
        } else {
            let mut deny_license_pairs = BTreeSet::new();
            for (lic, crates) in &deny_license_exceptions {
                for c in crates {
                    deny_license_pairs.insert((lic.clone(), c.clone()));
                }
            }
            let unregistered_lic: Vec<String> = deny_license_pairs
                .difference(&adr_license_pairs)
                .map(|(lic, c)| format!("{c} ({lic})"))
                .collect();
            if !unregistered_lic.is_empty() {
                errors.push(format!(
                    "ADR 0003 drift: deny.toml [licenses].exceptions entry(s) {unregistered_lic:?} lack a matching active row in {ADR_0003_REL_PATH}"
                ));
            }

            let mut deny_wrapper_pairs = BTreeSet::new();
            for (banned, wrappers) in &deny_ban_wrappers {
                for w in wrappers {
                    deny_wrapper_pairs.insert((banned.clone(), w.clone()));
                }
            }
            let unregistered_wrap: Vec<String> = deny_wrapper_pairs
                .difference(&adr_wrapper_pairs)
                .map(|(banned, w)| format!("{w} (wrapper on {banned})"))
                .collect();
            if !unregistered_wrap.is_empty() {
                errors.push(format!(
                    "ADR 0003 drift: deny.toml [bans].deny wrapper(s) {unregistered_wrap:?} lack a matching active row in {ADR_0003_REL_PATH}"
                ));
            }
        }

        if policy
            .get("zero_sys_crates_default")
            .and_then(JsonValue::as_bool)
            == Some(true)
        {
            let missing_bans: Vec<&str> = REQUIRED_BANNED_CRATES
                .iter()
                .copied()
                .filter(|c| !denied_crates.contains(*c))
                .collect();
            if !missing_bans.is_empty() {
                errors.push(format!(
                    "Policy drift: deny.toml [bans].deny is missing required C/C++ FFI bans: {missing_bans:?}"
                ));
            }
        }
    }

    errors
}

const APPROVED_THIRD_PARTY_ACTIONS: &[&str] = &[
    "taiki-e/install-action",
    "rustsec/audit-check",
    "gradle/actions/setup-gradle",
    "dtolnay/rust-toolchain",
    "Swatinem/rust-cache",
];

const NO_CACHE_RELEASE_WORKFLOWS: &[&str] = &["release.yml", "prerelease-windows-android.yml"];

const MIN_ACTION_MAJOR_VERSIONS: &[(&str, u32, &str)] = &[
    ("actions/setup-java", 6, "actions/setup-java@v6"),
    (
        "gradle/actions/setup-gradle",
        6,
        "gradle/actions/setup-gradle@v6",
    ),
    (
        "actions/upload-pages-artifact",
        5,
        "actions/upload-pages-artifact@v5",
    ),
    ("actions/deploy-pages", 5, "actions/deploy-pages@v5"),
    ("actions/checkout", 7, "actions/checkout@v7"),
    ("actions/upload-artifact", 7, "actions/upload-artifact@v7"),
    (
        "actions/download-artifact",
        8,
        "actions/download-artifact@v8",
    ),
    ("actions/labeler", 7, "actions/labeler@v7"),
    ("actions/github-script", 9, "actions/github-script@v9"),
];

#[derive(Debug, Clone, Default)]
pub struct WorkflowHygieneReport {
    pub workflow_files_checked: usize,
    pub action_files_checked: usize,
    pub errors: Vec<String>,
}

pub fn run_audit_workflows(repo_root: PathBuf) -> i32 {
    let repo_root = fs::canonicalize(&repo_root).unwrap_or(repo_root);
    let report = audit_workflows(&repo_root);
    if !report.errors.is_empty() {
        eprintln!("ERROR: Workflow hygiene audit FAILED:");
        for err in &report.errors {
            eprintln!("  - {err}");
        }
        return 1;
    }

    println!(
        "Workflow hygiene audit PASSED ({} workflow files and {} composite actions verified).",
        report.workflow_files_checked, report.action_files_checked
    );
    0
}

fn display_rel_path(repo_root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(repo_root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

fn collect_workflow_files(workflows_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(workflows_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && matches!(
                    path.extension().and_then(|ext| ext.to_str()),
                    Some("yml" | "yaml")
                )
        })
        .collect();
    files.sort();
    files
}

fn collect_composite_action_files(actions_dir: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.is_file()
                && matches!(
                    path.file_name().and_then(|name| name.to_str()),
                    Some("action.yml" | "action.yaml")
                )
            {
                out.push(path);
            }
        }
    }

    let mut files = Vec::new();
    if actions_dir.is_dir() {
        walk(actions_dir, &mut files);
    }
    files.sort();
    files
}

fn strip_list_item_prefix(line: &str) -> &str {
    if let Some(after_dash) = line.strip_prefix('-')
        && let Some(first) = after_dash.chars().next()
        && first.is_ascii_whitespace()
    {
        return after_dash.trim_start();
    }
    line
}

fn strip_yaml_key<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = strip_list_item_prefix(line).strip_prefix(key)?;
    let after_ws = rest.trim_start_matches([' ', '\t']);
    after_ws.strip_prefix(':')
}

fn is_run_block_start(stripped: &str) -> bool {
    let Some(after_colon) = strip_yaml_key(stripped, "run") else {
        return false;
    };
    let val = after_colon.trim_start();
    let Some(rest) = val.strip_prefix('|').or_else(|| val.strip_prefix('>')) else {
        return false;
    };
    let rest = rest
        .strip_prefix('+')
        .or_else(|| rest.strip_prefix('-'))
        .unwrap_or(rest);
    let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    let rest = rest.trim_start();
    rest.is_empty() || rest.starts_with('#')
}

fn iter_non_block_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut in_run_block = false;
    let mut run_indent = 0usize;

    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let raw_line = raw.trim_end_matches('\r');
        let stripped = raw_line.trim();
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();

        if in_run_block {
            if stripped.is_empty() || indent > run_indent {
                continue;
            }
            in_run_block = false;
        }

        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }

        if is_run_block_start(stripped) {
            in_run_block = true;
            run_indent = indent;
            continue;
        }

        out.push((lineno, stripped.to_string()));
    }

    out
}

fn extract_uses_ref(stripped: &str) -> Option<String> {
    let after_colon = strip_yaml_key(stripped, "uses")?;
    let val = after_colon.trim_start();
    let val = val
        .strip_prefix('"')
        .or_else(|| val.strip_prefix('\''))
        .unwrap_or(val);
    let end = val
        .find(|c: char| c.is_ascii_whitespace() || matches!(c, '#' | '"' | '\''))
        .unwrap_or(val.len());
    let action_ref = &val[..end];
    if action_ref.is_empty() {
        None
    } else {
        Some(action_ref.to_string())
    }
}

fn extract_toolchain_input(stripped: &str) -> Option<String> {
    let after_colon = strip_yaml_key(stripped, "toolchain")?;
    let val = after_colon.trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn is_full_lower_hex_sha(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_major_version(ref_str: &str) -> Option<u32> {
    let rest = ref_str.strip_prefix('v')?;
    let digits_end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if digits_end == 0 {
        return None;
    }
    let trailing = &rest[digits_end..];
    if !trailing.is_empty() && !trailing.starts_with('.') {
        return None;
    }
    rest[..digits_end].parse::<u32>().ok()
}

fn validate_action_ref(rel_path: &str, lineno: usize, action_ref: &str, errors: &mut Vec<String>) {
    if action_ref.starts_with("./") {
        return;
    }

    let (slug, git_ref) = match action_ref.rsplit_once('@') {
        Some((s, r)) => (s, Some(r)),
        None => (action_ref, None),
    };

    if let Some(ref_val) = git_ref {
        if matches!(ref_val, "master" | "main" | "HEAD") {
            errors.push(format!(
                "{rel_path}:{lineno}: action `{action_ref}` references mutable branch `@{ref_val}`; pin to a 40-character lowercase commit SHA or approved release tag instead."
            ));
        }

        if let Some(major) = parse_major_version(ref_val) {
            if let Some(subaction) = slug.strip_prefix("github/codeql-action/") {
                if major < 4 {
                    errors.push(format!(
                        "{rel_path}:{lineno}: deprecated Node 20 action `{action_ref}`; upgrade to `github/codeql-action/{subaction}@v4`."
                    ));
                }
            } else {
                for &(prefix, min_major, replacement) in MIN_ACTION_MAJOR_VERSIONS {
                    if slug == prefix && major < min_major {
                        errors.push(format!(
                            "{rel_path}:{lineno}: deprecated Node 20 action `{action_ref}`; upgrade to `{replacement}`."
                        ));
                    }
                }
            }
        }
    }

    if action_ref.starts_with("actions/") || action_ref.starts_with("github/") {
        if git_ref.is_none() {
            errors.push(format!(
                "{rel_path}:{lineno}: GitHub action `{action_ref}` must specify an explicit version ref (e.g. `@v4` or commit SHA)."
            ));
        }
        return;
    }

    if !APPROVED_THIRD_PARTY_ACTIONS.contains(&slug) {
        errors.push(format!(
            "{rel_path}:{lineno}: unlisted third-party action `{action_ref}`; register approved third-party actions in `tools/repo-tool/src/audit.rs` and pin to a 40-character lowercase commit SHA."
        ));
    }

    match git_ref {
        None => {
            errors.push(format!(
                "{rel_path}:{lineno}: third-party action `{action_ref}` must be pinned to a 40-character lowercase commit SHA (e.g. `owner/repo@<40-char-sha> # vX.Y.Z`)."
            ));
        }
        Some("master" | "main" | "HEAD") => {
            // Already reported above as a mutable branch reference.
        }
        Some(ref_val) if !is_full_lower_hex_sha(ref_val) => {
            errors.push(format!(
                "{rel_path}:{lineno}: third-party action `{action_ref}` is not pinned to a 40-character lowercase commit SHA (add a trailing `# vX.Y.Z` comment for Dependabot)."
            ));
        }
        Some(_) => {}
    }
}

fn parse_top_level_env(text: &str) -> BTreeMap<String, String> {
    let mut env_map = BTreeMap::new();
    let mut in_env = false;

    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        if !in_env {
            if line.starts_with("env:") {
                in_env = true;
            }
            continue;
        }
        if !line.is_empty() && !line.starts_with(' ') {
            break;
        }
        if let Some(rest) = line.strip_prefix("  ")
            && !rest.starts_with(' ')
            && let Some((key_raw, val_raw)) = rest.split_once(':')
        {
            let key = key_raw.trim();
            if !key.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                let val = strip_yaml_scalar(val_raw);
                env_map.insert(key.to_string(), val);
            }
        }
    }

    env_map
}

fn parse_feature_set(raw: &str) -> BTreeSet<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_job_header_key(raw_line: &str) -> Option<&str> {
    let rest = raw_line.strip_prefix("  ")?;
    if rest.starts_with(' ') {
        return None;
    }
    let (key, after_colon) = rest.split_once(':')?;
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    let trailing = after_colon.trim();
    if trailing.is_empty() || trailing.starts_with('#') {
        Some(key)
    } else {
        None
    }
}

fn parse_positive_timeout_minutes(raw_line: &str) -> Option<u32> {
    let rest = raw_line.strip_prefix("    timeout-minutes:")?;
    let val_part = rest.split('#').next().unwrap_or("").trim();
    if val_part.is_empty() || !val_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    val_part.parse::<u32>().ok().filter(|&n| n > 0)
}

fn check_workflow_job_timeouts(rel_path: &str, text: &str, errors: &mut Vec<String>) {
    let mut in_jobs = false;
    let mut current_job: Option<&str> = None;
    let mut current_has_timeout = false;
    let mut current_is_reusable_caller = false;

    for raw in text.lines() {
        let raw_line = raw.trim_end_matches('\r');
        if !in_jobs {
            if raw_line == "jobs:"
                || raw_line.starts_with("jobs: ")
                || raw_line.starts_with("jobs:#")
            {
                in_jobs = true;
            }
            continue;
        }
        if !raw_line.is_empty() && !raw_line.starts_with(' ') && !raw_line.starts_with('#') {
            break;
        }
        if let Some(job_name) = parse_job_header_key(raw_line) {
            if let Some(prev_job) = current_job
                && !current_has_timeout
                && !current_is_reusable_caller
            {
                errors.push(format!(
                    "{rel_path}: job `{prev_job}` is missing an explicit `timeout-minutes` bound."
                ));
            }
            current_job = Some(job_name);
            current_has_timeout = false;
            current_is_reusable_caller = false;
            continue;
        }
        if current_job.is_some() {
            if parse_positive_timeout_minutes(raw_line).is_some() {
                current_has_timeout = true;
            } else if raw_line.starts_with("    uses:") {
                current_is_reusable_caller = true;
            }
        }
    }

    if let Some(prev_job) = current_job
        && !current_has_timeout
        && !current_is_reusable_caller
    {
        errors.push(format!(
            "{rel_path}: job `{prev_job}` is missing an explicit `timeout-minutes` bound."
        ));
    }
}

fn iter_non_block_raw_lines(text: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut in_run_block = false;
    let mut run_indent = 0usize;

    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let raw_line = raw.trim_end_matches('\r');
        let stripped = raw_line.trim();
        let indent = leading_spaces(raw_line);

        if in_run_block {
            if stripped.is_empty() || indent > run_indent {
                continue;
            }
            in_run_block = false;
        }

        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }

        if is_run_block_start(stripped) {
            in_run_block = true;
            run_indent = indent;
            continue;
        }

        out.push((lineno, raw_line));
    }

    out
}

fn check_workflow_top_level_read_only_permissions(
    rel_path: &str,
    text: &str,
    errors: &mut Vec<String>,
) {
    let mut found_permissions = false;
    let mut in_permissions = false;

    for (lineno, raw_line) in iter_non_block_raw_lines(text) {
        let indent = leading_spaces(raw_line);
        let trimmed = raw_line.trim();

        if indent == 0 {
            in_permissions = false;
            if let Some((key, val)) = parse_yaml_kv(raw_line)
                && key == "permissions"
            {
                found_permissions = true;
                let inline_val = strip_yaml_inline_comment_and_unquote(val);
                if inline_val.is_empty() {
                    in_permissions = true;
                } else if inline_val.eq_ignore_ascii_case("write-all") {
                    errors.push(format!(
                        "{rel_path}:{lineno}: top-level `permissions: {inline_val}` grants broad write access; declare `contents: read` at workflow root and scope writes per job."
                    ));
                } else if inline_val != "{}" && !inline_val.eq_ignore_ascii_case("read-all") {
                    errors.push(format!(
                        "{rel_path}:{lineno}: unexpected top-level `permissions: {inline_val}`; declare `contents: read` at workflow root."
                    ));
                }
            }
            continue;
        }

        if in_permissions && let Some((scope, val)) = parse_yaml_kv(trimmed) {
            let level = strip_yaml_inline_comment_and_unquote(val);
            if level.eq_ignore_ascii_case("write") {
                errors.push(format!(
                    "{rel_path}:{lineno}: top-level permission `{scope}: {level}` grants write access across all jobs; keep top-level permissions read-only and scope writes to individual jobs."
                ));
            }
        }
    }

    if !found_permissions {
        errors.push(format!(
            "{rel_path}: missing explicit top-level `permissions:` block; declare `contents: read` at workflow root."
        ));
    }
}

fn check_release_publish_only_contents_write(rel_path: &str, text: &str, errors: &mut Vec<String>) {
    let mut in_jobs = false;
    let mut current_job: Option<&str> = None;
    let mut in_job_permissions = false;
    let mut job_permissions_indent = 0usize;

    for (lineno, raw_line) in iter_non_block_raw_lines(text) {
        let indent = leading_spaces(raw_line);
        let trimmed = raw_line.trim();

        if !in_jobs {
            if indent == 0
                && let Some((key, val)) = parse_yaml_kv(raw_line)
                && key == "jobs"
                && strip_yaml_inline_comment_and_unquote(val).is_empty()
            {
                in_jobs = true;
            }
            continue;
        }

        if indent == 0 {
            break;
        }

        if let Some(job_name) = parse_job_header_key(raw_line) {
            current_job = Some(job_name);
            in_job_permissions = false;
            continue;
        }

        let Some(job_name) = current_job else {
            continue;
        };

        if in_job_permissions && indent <= job_permissions_indent {
            in_job_permissions = false;
        }

        if indent == 4
            && let Some((key, val)) = parse_yaml_kv(trimmed)
            && key == "permissions"
        {
            let inline_val = strip_yaml_inline_comment_and_unquote(val);
            if inline_val.is_empty() {
                in_job_permissions = true;
                job_permissions_indent = indent;
            } else if job_name != "release" && inline_val.eq_ignore_ascii_case("write-all") {
                errors.push(format!(
                    "{rel_path}:{lineno}: non-publish job `{job_name}` grants `permissions: {inline_val}`; restrict `contents: write` to the `release` job."
                ));
            }
            continue;
        }

        if in_job_permissions
            && job_name != "release"
            && let Some((scope, val)) = parse_yaml_kv(trimmed)
            && scope == "contents"
            && strip_yaml_inline_comment_and_unquote(val).eq_ignore_ascii_case("write")
        {
            errors.push(format!(
                "{rel_path}:{lineno}: non-publish job `{job_name}` grants `contents: write`; restrict `contents: write` to the `release` job."
            ));
        }
    }
}

fn parse_step_uses_and_with(
    step_lines: &[(usize, &str)],
) -> (Option<(usize, String)>, BTreeMap<String, String>) {
    let mut uses_entry: Option<(usize, String)> = None;
    let mut with_map: BTreeMap<String, String> = BTreeMap::new();
    let mut in_with = false;
    let mut with_indent = 0usize;

    for &(lineno, raw_line) in step_lines {
        let indent = leading_spaces(raw_line);
        let trimmed = raw_line.trim();
        let effective_indent = if trimmed.starts_with("- ") {
            indent + 2
        } else {
            indent
        };

        if in_with && effective_indent <= with_indent {
            in_with = false;
        }

        if in_with {
            if let Some((key, val)) = parse_yaml_kv(trimmed) {
                with_map.insert(
                    key.to_ascii_lowercase(),
                    strip_yaml_inline_comment_and_unquote(val),
                );
            }
            continue;
        }

        if let Some(action_ref) = extract_uses_ref(trimmed) {
            uses_entry = Some((lineno, action_ref));
            continue;
        }

        let stripped_item = strip_list_item_prefix(trimmed);
        if let Some((key, val)) = parse_yaml_kv(stripped_item)
            && key == "with"
            && strip_yaml_inline_comment_and_unquote(val).is_empty()
        {
            in_with = true;
            with_indent = effective_indent;
        }
    }

    (uses_entry, with_map)
}

fn validate_release_step_caching(
    rel_path: &str,
    step_lines: &[(usize, &str)],
    errors: &mut Vec<String>,
) {
    let (uses_entry, with_map) = parse_step_uses_and_with(step_lines);

    let Some((lineno, action_ref)) = uses_entry else {
        return;
    };

    if action_ref == "./.github/actions/setup-rust" {
        let cache_disabled = with_map
            .get("cache")
            .is_some_and(|v| v.eq_ignore_ascii_case("false"));
        if !cache_disabled {
            errors.push(format!(
                "{rel_path}:{lineno}: release workflow invokes `./.github/actions/setup-rust` without `cache: \"false\"`; disable Cargo caching in release builds to prevent cache poisoning."
            ));
        }
    } else if action_ref == "gradle/actions/setup-gradle"
        || action_ref.starts_with("gradle/actions/setup-gradle@")
    {
        let cache_disabled = with_map
            .get("cache-disabled")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if !cache_disabled {
            errors.push(format!(
                "{rel_path}:{lineno}: release workflow invokes `gradle/actions/setup-gradle` without `cache-disabled: true`; disable Gradle caching in release builds to prevent cache poisoning."
            ));
        }
    } else if action_ref == "Swatinem/rust-cache"
        || action_ref.starts_with("Swatinem/rust-cache@")
        || action_ref == "actions/cache"
        || action_ref.starts_with("actions/cache@")
        || action_ref.starts_with("actions/cache/")
    {
        errors.push(format!(
            "{rel_path}:{lineno}: release workflow directly invokes caching action `{action_ref}`; caching is disallowed in release builds to prevent cache poisoning."
        ));
    }
}

fn check_release_workflow_caches_disabled(rel_path: &str, text: &str, errors: &mut Vec<String>) {
    let mut in_steps = false;
    let mut steps_indent = 0usize;
    let mut step_dash_indent: Option<usize> = None;
    let mut current_step: Vec<(usize, &str)> = Vec::new();

    for (lineno, raw_line) in iter_non_block_raw_lines(text) {
        let indent = leading_spaces(raw_line);
        let trimmed = raw_line.trim();

        if in_steps && indent <= steps_indent {
            if !current_step.is_empty() {
                validate_release_step_caching(rel_path, &current_step, errors);
                current_step.clear();
            }
            in_steps = false;
            step_dash_indent = None;
        }

        if !in_steps {
            if let Some((key, val)) = parse_yaml_kv(trimmed)
                && key == "steps"
                && strip_yaml_inline_comment_and_unquote(val).is_empty()
            {
                in_steps = true;
                steps_indent = indent;
                step_dash_indent = None;
            }
            continue;
        }

        if trimmed.starts_with("- ") {
            let target_dash_indent = *step_dash_indent.get_or_insert(indent);
            if indent == target_dash_indent {
                if !current_step.is_empty() {
                    validate_release_step_caching(rel_path, &current_step, errors);
                    current_step.clear();
                }
                current_step.push((lineno, raw_line));
                continue;
            }
        }

        if !current_step.is_empty() {
            current_step.push((lineno, raw_line));
        }
    }

    if !current_step.is_empty() {
        validate_release_step_caching(rel_path, &current_step, errors);
    }
}

const PREVIEW_NET_FORBIDDEN_TLS_CRATES: &[&str] =
    &["aws-lc-sys", "ring", "openssl-sys", "native-tls"];

fn check_release_dual_ffi_sboms(rel_path: &str, text: &str, errors: &mut Vec<String>) {
    let mut in_steps = false;
    let mut steps_indent = 0usize;
    let mut step_dash_indent: Option<usize> = None;
    let mut current_step: Vec<(usize, &str)> = Vec::new();
    let mut offline_sbom_count = 0usize;
    let mut preview_net_sbom_count = 0usize;

    let mut inspect_step = |step: &[(usize, &str)]| {
        let (Some((lineno, action_ref)), with_map) = parse_step_uses_and_with(step) else {
            return;
        };
        if action_ref != "./.github/actions/generate-compliance-bundle" {
            return;
        }
        let sbom_path = with_map.get("sbom-path").map(String::as_str).unwrap_or("");
        let expected = parse_feature_set(
            with_map
                .get("expected-crates")
                .map(String::as_str)
                .unwrap_or(""),
        );
        let forbidden = parse_feature_set(
            with_map
                .get("forbidden-crates")
                .map(String::as_str)
                .unwrap_or(""),
        );

        if sbom_path.ends_with("-preview-net.cdx.json") {
            preview_net_sbom_count += 1;
            if !expected.contains("rustls") {
                errors.push(format!(
                    "{rel_path}:{lineno}: preview-net SBOM `{sbom_path}` must require `rustls` in `expected-crates`."
                ));
            }
            for banned in PREVIEW_NET_FORBIDDEN_TLS_CRATES {
                if !forbidden.contains(*banned) {
                    errors.push(format!(
                        "{rel_path}:{lineno}: preview-net SBOM `{sbom_path}` must forbid `{banned}` in `forbidden-crates`."
                    ));
                }
            }
        } else {
            if sbom_path.ends_with("-offline.cdx.json") {
                offline_sbom_count += 1;
            }
            if !forbidden.contains("rustls-rustcrypto") {
                errors.push(format!(
                    "{rel_path}:{lineno}: offline/production SBOM `{sbom_path}` must forbid `rustls-rustcrypto` in `forbidden-crates` (ADR 0005)."
                ));
            }
        }
    };

    for (lineno, raw_line) in iter_non_block_raw_lines(text) {
        let indent = leading_spaces(raw_line);
        let trimmed = raw_line.trim();

        if in_steps && indent <= steps_indent {
            if !current_step.is_empty() {
                inspect_step(&current_step);
                current_step.clear();
            }
            in_steps = false;
            step_dash_indent = None;
        }

        if !in_steps {
            if let Some((key, val)) = parse_yaml_kv(trimmed)
                && key == "steps"
                && strip_yaml_inline_comment_and_unquote(val).is_empty()
            {
                in_steps = true;
                steps_indent = indent;
                step_dash_indent = None;
            }
            continue;
        }

        if trimmed.starts_with("- ") {
            let target_dash_indent = *step_dash_indent.get_or_insert(indent);
            if indent == target_dash_indent {
                if !current_step.is_empty() {
                    inspect_step(&current_step);
                    current_step.clear();
                }
                current_step.push((lineno, raw_line));
                continue;
            }
        }

        if !current_step.is_empty() {
            current_step.push((lineno, raw_line));
        }
    }

    if !current_step.is_empty() {
        inspect_step(&current_step);
    }

    if offline_sbom_count == 0 {
        errors.push(format!(
            "{rel_path}: missing `-offline.cdx.json` compliance bundle step for ADR-0005-strict offline FFI lane."
        ));
    }
    if preview_net_sbom_count == 0 {
        errors.push(format!(
            "{rel_path}: missing `-preview-net.cdx.json` compliance bundle step for live-networking preview-net FFI lane."
        ));
    }
    for required_apk_lane in ["android-arm64-apk-offline", "android-arm64-apk-preview-net"] {
        if !text.contains(required_apk_lane) {
            errors.push(format!(
                "{rel_path}: missing `{required_apk_lane}` Android APK release lane packaging."
            ));
        }
    }
}

const REQUIRED_CODEQL_LANGUAGES: &[(&str, &str)] = &[
    ("rust", "none"),
    ("actions", "none"),
    ("c-cpp", "manual"),
    ("java-kotlin", "manual"),
];
const REQUIRED_CODEQL_PERMISSIONS: &[(&str, &str)] = &[
    ("contents", "read"),
    ("actions", "read"),
    ("security-events", "write"),
];
const EXPECTED_CODEQL_CONFIG_INPUT: &str = "./.github/codeql/codeql-config.yml";
const REQUIRED_CODEQL_TEST_PATHS_IGNORE: &[&str] = &[
    "**/tests/**",
    "**/src/tests.rs",
    "**/src/**/tests.rs",
    "**/src/*_tests.rs",
    "**/src/**/*_tests.rs",
    "**/benches/**",
];
const FORBIDDEN_CODEQL_PRODUCTION_PREFIXES: &[&str] =
    &["crates", "tools", "android", ".github/workflows"];

fn validate_codeql_step(
    rel_path: &str,
    step_lines: &[(usize, &str)],
    found_init: &mut bool,
    found_analyze: &mut bool,
    errors: &mut Vec<String>,
) {
    let mut uses_entry: Option<(usize, String)> = None;
    let mut with_map: BTreeMap<String, String> = BTreeMap::new();
    let mut in_with = false;
    let mut with_indent = 0usize;

    for &(lineno, raw_line) in step_lines {
        let indent = leading_spaces(raw_line);
        let trimmed = raw_line.trim();
        let effective_indent = if trimmed.starts_with("- ") {
            indent + 2
        } else {
            indent
        };

        if in_with && effective_indent <= with_indent {
            in_with = false;
        }

        if in_with {
            if let Some((key, val)) = parse_yaml_kv(trimmed) {
                with_map.insert(
                    key.to_ascii_lowercase(),
                    strip_yaml_inline_comment_and_unquote(val),
                );
            }
            continue;
        }

        if let Some(action_ref) = extract_uses_ref(trimmed) {
            uses_entry = Some((lineno, action_ref));
            continue;
        }

        let stripped_item = strip_list_item_prefix(trimmed);
        if let Some((key, val)) = parse_yaml_kv(stripped_item)
            && key == "with"
            && strip_yaml_inline_comment_and_unquote(val).is_empty()
        {
            in_with = true;
            with_indent = effective_indent;
        }
    }

    let Some((lineno, action_ref)) = uses_entry else {
        return;
    };

    if action_ref == "github/codeql-action/init"
        || action_ref.starts_with("github/codeql-action/init@")
    {
        *found_init = true;
        let config_file = with_map.get("config-file").map(String::as_str);
        if config_file != Some(EXPECTED_CODEQL_CONFIG_INPUT) {
            errors.push(format!(
                "{rel_path}:{lineno}: `github/codeql-action/init` step must set `config-file: {EXPECTED_CODEQL_CONFIG_INPUT}` (found `{}`).",
                config_file.unwrap_or("<missing>")
            ));
        }
    } else if action_ref == "github/codeql-action/analyze"
        || action_ref.starts_with("github/codeql-action/analyze@")
    {
        *found_analyze = true;
    }
}

fn check_codeql_workflow(rel_path: &str, text: &str, errors: &mut Vec<String>) {
    let mut in_jobs = false;
    let mut in_analyze = false;
    let mut found_analyze_job = false;

    let mut in_job_permissions = false;
    let mut job_permissions_indent = 0usize;
    let mut job_permissions: BTreeMap<String, String> = BTreeMap::new();

    let mut in_matrix_include = false;
    let mut include_indent = 0usize;
    let mut include_item_dash_indent: Option<usize> = None;
    let mut matrix_entries: Vec<(usize, BTreeMap<String, String>)> = Vec::new();

    let mut in_steps = false;
    let mut steps_indent = 0usize;
    let mut step_dash_indent: Option<usize> = None;
    let mut current_step: Vec<(usize, &str)> = Vec::new();
    let mut found_init_step = false;
    let mut found_analyze_step = false;

    for (lineno, raw_line) in iter_non_block_raw_lines(text) {
        let indent = leading_spaces(raw_line);
        let trimmed = raw_line.trim();

        if !in_jobs {
            if indent == 0
                && let Some((key, val)) = parse_yaml_kv(raw_line)
                && key == "jobs"
                && strip_yaml_inline_comment_and_unquote(val).is_empty()
            {
                in_jobs = true;
            }
            continue;
        }

        if indent == 0 {
            break;
        }

        if let Some(job_name) = parse_job_header_key(raw_line) {
            if in_analyze && !current_step.is_empty() {
                validate_codeql_step(
                    rel_path,
                    &current_step,
                    &mut found_init_step,
                    &mut found_analyze_step,
                    errors,
                );
                current_step.clear();
            }
            in_analyze = job_name == "analyze";
            if in_analyze {
                found_analyze_job = true;
            }
            in_job_permissions = false;
            in_matrix_include = false;
            include_item_dash_indent = None;
            in_steps = false;
            step_dash_indent = None;
            continue;
        }

        if !in_analyze {
            continue;
        }

        if in_job_permissions && indent <= job_permissions_indent {
            in_job_permissions = false;
        }
        if in_matrix_include && indent <= include_indent {
            in_matrix_include = false;
            include_item_dash_indent = None;
        }
        if in_steps && indent <= steps_indent {
            if !current_step.is_empty() {
                validate_codeql_step(
                    rel_path,
                    &current_step,
                    &mut found_init_step,
                    &mut found_analyze_step,
                    errors,
                );
                current_step.clear();
            }
            in_steps = false;
            step_dash_indent = None;
        }

        if in_job_permissions {
            if let Some((scope, val)) = parse_yaml_kv(trimmed) {
                job_permissions.insert(
                    scope.to_ascii_lowercase(),
                    strip_yaml_inline_comment_and_unquote(val),
                );
            }
            continue;
        }

        if in_matrix_include {
            if trimmed.starts_with("- ") {
                let target_dash_indent = *include_item_dash_indent.get_or_insert(indent);
                if indent == target_dash_indent {
                    let mut entry = BTreeMap::new();
                    let stripped = strip_list_item_prefix(trimmed);
                    if let Some((k, v)) = parse_yaml_kv(stripped) {
                        entry.insert(
                            k.to_ascii_lowercase(),
                            strip_yaml_inline_comment_and_unquote(v),
                        );
                    }
                    matrix_entries.push((lineno, entry));
                    continue;
                }
            }
            if let Some((_, entry)) = matrix_entries.last_mut()
                && let Some((k, v)) = parse_yaml_kv(trimmed)
            {
                entry.insert(
                    k.to_ascii_lowercase(),
                    strip_yaml_inline_comment_and_unquote(v),
                );
            }
            continue;
        }

        if in_steps {
            if trimmed.starts_with("- ") {
                let target_dash_indent = *step_dash_indent.get_or_insert(indent);
                if indent == target_dash_indent {
                    if !current_step.is_empty() {
                        validate_codeql_step(
                            rel_path,
                            &current_step,
                            &mut found_init_step,
                            &mut found_analyze_step,
                            errors,
                        );
                        current_step.clear();
                    }
                    current_step.push((lineno, raw_line));
                    continue;
                }
            }
            if !current_step.is_empty() {
                current_step.push((lineno, raw_line));
            }
            continue;
        }

        if indent == 4
            && let Some((key, val)) = parse_yaml_kv(trimmed)
        {
            if key == "permissions" && strip_yaml_inline_comment_and_unquote(val).is_empty() {
                in_job_permissions = true;
                job_permissions_indent = indent;
                continue;
            }
            if key == "steps" && strip_yaml_inline_comment_and_unquote(val).is_empty() {
                in_steps = true;
                steps_indent = indent;
                step_dash_indent = None;
                continue;
            }
        }

        if let Some((key, val)) = parse_yaml_kv(trimmed)
            && key == "include"
            && strip_yaml_inline_comment_and_unquote(val).is_empty()
        {
            in_matrix_include = true;
            include_indent = indent;
            include_item_dash_indent = None;
        }
    }

    if in_analyze && !current_step.is_empty() {
        validate_codeql_step(
            rel_path,
            &current_step,
            &mut found_init_step,
            &mut found_analyze_step,
            errors,
        );
    }

    if !found_analyze_job {
        errors.push(format!("{rel_path}: missing required `analyze` job."));
        return;
    }

    for &(scope, expected_level) in REQUIRED_CODEQL_PERMISSIONS {
        let actual = job_permissions.get(scope).map(String::as_str);
        if !actual.is_some_and(|v| v.eq_ignore_ascii_case(expected_level)) {
            errors.push(format!(
                "{rel_path}: `analyze` job permissions must declare `{scope}: {expected_level}` (found `{}`).",
                actual.unwrap_or("<missing>")
            ));
        }
    }

    let mut found_languages: BTreeMap<String, (usize, Option<String>)> = BTreeMap::new();
    for (lineno, entry) in matrix_entries {
        if let Some(lang) = entry.get("language") {
            let build_mode = entry.get("build-mode").cloned();
            found_languages.insert(lang.to_ascii_lowercase(), (lineno, build_mode));
        }
    }

    for &(required_lang, expected_build_mode) in REQUIRED_CODEQL_LANGUAGES {
        match found_languages.get(required_lang) {
            None => {
                errors.push(format!(
                    "{rel_path}: CodeQL matrix `include` is missing required language `{required_lang}` with `build-mode: {expected_build_mode}`."
                ));
            }
            Some((lineno, build_mode)) => {
                if !build_mode
                    .as_deref()
                    .is_some_and(|m| m.eq_ignore_ascii_case(expected_build_mode))
                {
                    errors.push(format!(
                        "{rel_path}:{lineno}: CodeQL matrix language `{required_lang}` must set `build-mode: {expected_build_mode}` (found `{}`).",
                        build_mode.as_deref().unwrap_or("<missing>")
                    ));
                }
            }
        }
    }

    if !found_init_step {
        errors.push(format!(
            "{rel_path}: `analyze` job is missing `github/codeql-action/init@v4` step with `config-file: {EXPECTED_CODEQL_CONFIG_INPUT}`."
        ));
    }
    if !found_analyze_step {
        errors.push(format!(
            "{rel_path}: `analyze` job is missing `github/codeql-action/analyze@v4` step."
        ));
    }
}

fn is_forbidden_codeql_production_ignore(pattern: &str) -> bool {
    let normalized = pattern.trim().replace('\\', "/");
    let mut norm = normalized.as_str();
    loop {
        if let Some(rest) = norm.strip_prefix("./") {
            norm = rest;
        } else if let Some(rest) = norm.strip_prefix('/') {
            norm = rest;
        } else {
            break;
        }
    }
    let norm = norm.trim_end_matches('/');

    if matches!(
        norm,
        "*" | "**" | "**/*" | "." | ".github" | ".github/*" | ".github/**"
    ) {
        return true;
    }

    for &prefix in FORBIDDEN_CODEQL_PRODUCTION_PREFIXES {
        if norm == prefix
            || norm.starts_with(&format!("{prefix}/"))
            || norm.contains(&format!("/{prefix}/"))
            || norm.ends_with(&format!("/{prefix}"))
        {
            return true;
        }
    }

    false
}

fn check_codeql_config(rel_path: &str, text: &str, errors: &mut Vec<String>) {
    let mut in_paths_ignore = false;
    let mut paths_ignore_indent = 0usize;
    let mut entries: Vec<(usize, String)> = Vec::new();

    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let raw_line = raw.trim_end_matches('\r');
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = leading_spaces(raw_line);

        if in_paths_ignore && indent <= paths_ignore_indent {
            in_paths_ignore = false;
        }

        if !in_paths_ignore {
            if indent == 0
                && let Some((key, val)) = parse_yaml_kv(raw_line)
                && key == "paths-ignore"
            {
                let inline = strip_yaml_inline_comment_and_unquote(val);
                if inline.is_empty() {
                    in_paths_ignore = true;
                    paths_ignore_indent = indent;
                } else if let Some(inner) =
                    inline.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
                {
                    for part in inner.split(',') {
                        let item = strip_yaml_inline_comment_and_unquote(part);
                        if !item.is_empty() {
                            entries.push((lineno, item));
                        }
                    }
                }
            }
            continue;
        }

        if let Some(after_dash) = trimmed.strip_prefix('-')
            && after_dash
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_whitespace())
        {
            let pattern = strip_yaml_inline_comment_and_unquote(after_dash.trim_start());
            if !pattern.is_empty() {
                entries.push((lineno, pattern));
            }
        }
    }

    let entry_set: BTreeSet<&str> = entries.iter().map(|(_, p)| p.as_str()).collect();
    for &required_ignore in REQUIRED_CODEQL_TEST_PATHS_IGNORE {
        if !entry_set.contains(required_ignore) {
            errors.push(format!(
                "{rel_path}: `paths-ignore` is missing required test/benchmark exclusion `{required_ignore}`."
            ));
        }
    }

    for (lineno, pattern) in &entries {
        if is_forbidden_codeql_production_ignore(pattern) {
            errors.push(format!(
                "{rel_path}:{lineno}: `paths-ignore` entry `{pattern}` excludes production code; production paths (`crates/`, `tools/`, `android/`, `.github/workflows/`) must remain scanned by CodeQL."
            ));
        }
    }
}

fn run_workflow_policy_self_test() -> Result<(), String> {
    let mut top_level_write_errors = Vec::new();
    check_workflow_top_level_read_only_permissions(
        ".github/workflows/release.yml",
        "name: Release\npermissions:\n  contents: write\njobs:\n  build:\n    timeout-minutes: 30\n",
        &mut top_level_write_errors,
    );
    if top_level_write_errors.is_empty() {
        return Err("failed to catch simulated top-level `contents: write` in release.yml".into());
    }

    let mut top_level_write_all_errors = Vec::new();
    check_workflow_top_level_read_only_permissions(
        ".github/workflows/codeql.yml",
        "name: CodeQL\npermissions: write-all\njobs:\n  analyze:\n    timeout-minutes: 30\n",
        &mut top_level_write_all_errors,
    );
    if top_level_write_all_errors.is_empty() {
        return Err("failed to catch simulated top-level `permissions: write-all`".into());
    }

    let mut build_job_write_errors = Vec::new();
    check_release_publish_only_contents_write(
        ".github/workflows/release.yml",
        "name: Release\npermissions:\n  contents: read\njobs:\n  build:\n    permissions:\n      contents: write\n    steps:\n      - uses: actions/checkout@v7\n",
        &mut build_job_write_errors,
    );
    if build_job_write_errors.is_empty() {
        return Err(
            "failed to catch simulated non-publish job `contents: write` in release.yml".into(),
        );
    }

    let mut rust_cache_errors = Vec::new();
    check_release_workflow_caches_disabled(
        ".github/workflows/release.yml",
        "name: Release\njobs:\n  build:\n    steps:\n      - uses: ./.github/actions/setup-rust\n        with:\n          targets: x86_64-unknown-linux-gnu\n",
        &mut rust_cache_errors,
    );
    if rust_cache_errors.is_empty() {
        return Err("failed to catch simulated unguarded setup-rust cache in release.yml".into());
    }

    let mut gradle_cache_errors = Vec::new();
    check_release_workflow_caches_disabled(
        ".github/workflows/release.yml",
        "name: Release\njobs:\n  android-apk:\n    steps:\n      - uses: gradle/actions/setup-gradle@e8fca55a592a1b6a1217db26eec54c8faaf5aceb\n        with:\n          validate-wrappers: true\n",
        &mut gradle_cache_errors,
    );
    if gradle_cache_errors.is_empty() {
        return Err("failed to catch simulated unguarded setup-gradle cache in release.yml".into());
    }

    let mut codeql_missing_lang_errors = Vec::new();
    check_codeql_workflow(
        CODEQL_WORKFLOW_REL_PATH,
        "name: CodeQL\npermissions:\n  contents: read\njobs:\n  analyze:\n    timeout-minutes: 30\n    permissions:\n      contents: read\n      actions: read\n      security-events: write\n    strategy:\n      matrix:\n        include:\n          - language: rust\n            build-mode: none\n          - language: actions\n            build-mode: none\n    steps:\n      - uses: actions/checkout@v7\n      - uses: github/codeql-action/init@v4\n        with:\n          config-file: ./.github/codeql/codeql-config.yml\n      - uses: github/codeql-action/analyze@v4\n",
        &mut codeql_missing_lang_errors,
    );
    if !codeql_missing_lang_errors
        .iter()
        .any(|e| e.contains("c-cpp"))
    {
        return Err("failed to catch simulated missing `c-cpp` language in codeql.yml".into());
    }
    if !codeql_missing_lang_errors
        .iter()
        .any(|e| e.contains("java-kotlin"))
    {
        return Err(
            "failed to catch simulated missing `java-kotlin` language in codeql.yml".into(),
        );
    }

    let mut codeql_missing_config_errors = Vec::new();
    check_codeql_workflow(
        CODEQL_WORKFLOW_REL_PATH,
        "name: CodeQL\npermissions:\n  contents: read\njobs:\n  analyze:\n    timeout-minutes: 30\n    permissions:\n      contents: read\n      actions: read\n      security-events: write\n    strategy:\n      matrix:\n        include:\n          - language: rust\n            build-mode: none\n          - language: actions\n            build-mode: none\n          - language: c-cpp\n            build-mode: manual\n          - language: java-kotlin\n            build-mode: manual\n    steps:\n      - uses: actions/checkout@v7\n      - uses: github/codeql-action/init@v4\n        with:\n          languages: ${{ matrix.language }}\n      - uses: github/codeql-action/analyze@v4\n",
        &mut codeql_missing_config_errors,
    );
    if !codeql_missing_config_errors
        .iter()
        .any(|e| e.contains("config-file"))
    {
        return Err("failed to catch simulated missing `config-file` in codeql.yml".into());
    }

    let mut codeql_missing_perm_errors = Vec::new();
    check_codeql_workflow(
        CODEQL_WORKFLOW_REL_PATH,
        "name: CodeQL\npermissions:\n  contents: read\njobs:\n  analyze:\n    timeout-minutes: 30\n    permissions:\n      contents: read\n      actions: read\n    strategy:\n      matrix:\n        include:\n          - language: rust\n            build-mode: none\n          - language: actions\n            build-mode: none\n          - language: c-cpp\n            build-mode: manual\n          - language: java-kotlin\n            build-mode: manual\n    steps:\n      - uses: actions/checkout@v7\n      - uses: github/codeql-action/init@v4\n        with:\n          config-file: ./.github/codeql/codeql-config.yml\n      - uses: github/codeql-action/analyze@v4\n",
        &mut codeql_missing_perm_errors,
    );
    if !codeql_missing_perm_errors
        .iter()
        .any(|e| e.contains("security-events: write"))
    {
        return Err(
            "failed to catch simulated missing `security-events: write` in codeql.yml".into(),
        );
    }

    let mut codeql_prod_ignore_errors = Vec::new();
    check_codeql_config(
        CODEQL_CONFIG_REL_PATH,
        "name: \"Test\"\npaths-ignore:\n  - \"**/tests/**\"\n  - \"**/src/tests.rs\"\n  - \"**/src/**/tests.rs\"\n  - \"**/src/*_tests.rs\"\n  - \"**/src/**/*_tests.rs\"\n  - \"**/benches/**\"\n  - \"crates/**\"\n",
        &mut codeql_prod_ignore_errors,
    );
    if !codeql_prod_ignore_errors
        .iter()
        .any(|e| e.contains("crates/**"))
    {
        return Err(
            "failed to catch simulated production `paths-ignore` pattern in codeql-config.yml"
                .into(),
        );
    }

    Ok(())
}

pub fn audit_workflows(repo_root: &Path) -> WorkflowHygieneReport {
    let workflows_dir = repo_root.join(".github/workflows");
    let actions_dir = repo_root.join(".github/actions");
    let workflow_files = collect_workflow_files(&workflows_dir);
    let action_files = collect_composite_action_files(&actions_dir);

    let mut errors = Vec::new();

    let setup_rust_action = repo_root.join(".github/actions/setup-rust/action.yml");
    let smoke_test_action = repo_root.join(".github/actions/smoke-test-desktop/action.yml");
    let stage_wiki_action = repo_root.join(".github/actions/stage-wiki/action.yml");

    for required_action in [&setup_rust_action, &smoke_test_action, &stage_wiki_action] {
        if !required_action.is_file() {
            errors.push(format!(
                "Missing centralized composite action: {}",
                display_rel_path(repo_root, required_action)
            ));
        }
    }

    let mut workflow_uses: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut workflow_texts: BTreeMap<String, String> = BTreeMap::new();

    for wf in &workflow_files {
        let rel_path = display_rel_path(repo_root, wf);
        let wf_name = wf
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let text = match fs::read_to_string(wf) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("Failed to read {rel_path}: {e}"));
                continue;
            }
        };

        let mut uses_list = Vec::new();
        for (lineno, line) in iter_non_block_lines(&text) {
            if let Some(action_ref) = extract_uses_ref(&line) {
                uses_list.push(action_ref.clone());
                if action_ref.starts_with("dtolnay/rust-toolchain@")
                    || action_ref == "dtolnay/rust-toolchain"
                {
                    errors.push(format!(
                        "{rel_path}:{lineno}: direct `{action_ref}` is disallowed in workflows; use `./.github/actions/setup-rust` instead."
                    ));
                }
                validate_action_ref(&rel_path, lineno, &action_ref, &mut errors);
            }
            if let Some(tc_val) = extract_toolchain_input(&line) {
                errors.push(format!(
                    "{rel_path}:{lineno}: hardcoded `toolchain:` input (`{tc_val}`) is disallowed in workflows; use `./.github/actions/setup-rust`."
                ));
            }
        }

        check_workflow_job_timeouts(&rel_path, &text, &mut errors);
        check_workflow_top_level_read_only_permissions(&rel_path, &text, &mut errors);

        if wf_name == "release.yml" {
            check_release_publish_only_contents_write(&rel_path, &text, &mut errors);
        }
        if wf_name == "codeql.yml" {
            check_codeql_workflow(&rel_path, &text, &mut errors);
        }
        if NO_CACHE_RELEASE_WORKFLOWS.contains(&wf_name.as_str()) {
            check_release_workflow_caches_disabled(&rel_path, &text, &mut errors);
        }

        workflow_uses.insert(wf_name.clone(), uses_list);
        workflow_texts.insert(wf_name, text);
    }

    for action_file in &action_files {
        let rel_path = display_rel_path(repo_root, action_file);
        let text = match fs::read_to_string(action_file) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("Failed to read {rel_path}: {e}"));
                continue;
            }
        };
        for (lineno, line) in iter_non_block_lines(&text) {
            if let Some(action_ref) = extract_uses_ref(&line) {
                validate_action_ref(&rel_path, lineno, &action_ref, &mut errors);
            }
        }
    }

    if setup_rust_action.is_file()
        && let Ok(text) = fs::read_to_string(&setup_rust_action)
    {
        let rel_path = display_rel_path(repo_root, &setup_rust_action);
        for (lineno, line) in iter_non_block_lines(&text) {
            if let Some(tc_raw) = extract_toolchain_input(&line) {
                let val = tc_raw.trim().trim_matches(['"', '\'']);
                if !val.starts_with("${{") {
                    errors.push(format!(
                        "{rel_path}:{lineno}: `toolchain:` must be dynamically resolved from rust-toolchain.toml, not hardcoded (`{val}`)."
                    ));
                }
            }
        }
    }

    // Composite action adoption checks
    for wf_name in [
        "release.yml",
        "build-artifacts.yml",
        "prerelease-windows-android.yml",
    ] {
        let rel_path = format!(".github/workflows/{wf_name}");
        let Some(uses_list) = workflow_uses.get(wf_name) else {
            errors.push(format!("Missing expected delivery workflow: {rel_path}"));
            continue;
        };
        if !uses_list
            .iter()
            .any(|u| u == "./.github/actions/smoke-test-desktop")
        {
            errors.push(format!(
                "{rel_path}: must invoke `./.github/actions/smoke-test-desktop` instead of inline smoke checks."
            ));
        }
        if let Some(wf_text) = workflow_texts.get(wf_name)
            && (wf_text.contains("\"/json/version\"")
                || wf_text.contains("\"Rust-browser initialized\""))
        {
            errors.push(format!(
                "{rel_path}: contains inline desktop smoke-test script; delegate to `./.github/actions/smoke-test-desktop`."
            ));
        }
    }

    if let Some(wiki_text) = workflow_texts.get("wiki-sync.yml") {
        let wiki_uses = workflow_uses
            .get("wiki-sync.yml")
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let wiki_rel = ".github/workflows/wiki-sync.yml";
        if !wiki_uses
            .iter()
            .any(|u| u == "./.github/actions/setup-rust" || u == "./.github/actions/stage-wiki")
        {
            errors.push(format!(
                "{wiki_rel}: expected `./.github/actions/setup-rust` (or `./.github/actions/stage-wiki`) in validate job."
            ));
        }
        if !wiki_uses.iter().any(|u| u == "actions/upload-artifact@v7")
            || !wiki_uses
                .iter()
                .any(|u| u == "actions/download-artifact@v8")
        {
            errors.push(format!(
                "{wiki_rel}: expected artifact handoff (`actions/upload-artifact@v7` -> `actions/download-artifact@v8`) between validate and sync jobs."
            ));
        }
        if !wiki_text.contains("stage-wiki") {
            errors.push(format!(
                "{wiki_rel}: expected `repo-tool` `stage-wiki` invocation in validate job."
            ));
        }
        if wiki_text.contains("_Sidebar.md") {
            errors.push(format!(
                "{wiki_rel}: contains inline `_Sidebar.md` staging logic; delegate to `repo-tool stage-wiki`."
            ));
        }
    }

    // Feature parity & ADR 0005 checks across delivery and CI workflows
    let release_env = workflow_texts
        .get("release.yml")
        .map(|t| parse_top_level_env(t))
        .unwrap_or_default();
    let build_env = workflow_texts
        .get("build-artifacts.yml")
        .map(|t| parse_top_level_env(t))
        .unwrap_or_default();
    let prerelease_env = workflow_texts
        .get("prerelease-windows-android.yml")
        .map(|t| parse_top_level_env(t))
        .unwrap_or_default();
    let ci_env = workflow_texts
        .get("ci.yml")
        .map(|t| parse_top_level_env(t))
        .unwrap_or_default();

    let mut desktop_sets: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for (label, env_map) in [
        ("release.yml", &release_env),
        ("build-artifacts.yml", &build_env),
        ("prerelease-windows-android.yml", &prerelease_env),
    ] {
        let raw = env_map
            .get("DESKTOP_FEATURES")
            .map(String::as_str)
            .unwrap_or("");
        if raw.is_empty() {
            errors.push(format!(
                ".github/workflows/{label}: missing top-level env `DESKTOP_FEATURES`."
            ));
            continue;
        }
        let fset = parse_feature_set(raw);
        for required_feat in ["updater", "vector-render"] {
            if !fset.contains(required_feat) {
                errors.push(format!(
                    ".github/workflows/{label}: DESKTOP_FEATURES must include `{required_feat}`."
                ));
            }
        }
        desktop_sets.insert(label, fset);
    }

    if let Some(release_desktop) = desktop_sets.get("release.yml") {
        if release_desktop.contains("net") {
            errors.push(
                ".github/workflows/release.yml: ADR 0005 violation — `net` must not be enabled in tagged production DESKTOP_FEATURES."
                    .to_string(),
            );
        }
        if let Some(build_desktop) = desktop_sets.get("build-artifacts.yml") {
            let mut expected_release_desktop = build_desktop.clone();
            expected_release_desktop.remove("net");
            if release_desktop != &expected_release_desktop {
                let got: Vec<&String> = release_desktop.iter().collect();
                let expected: Vec<&String> = expected_release_desktop.iter().collect();
                errors.push(format!(
                    ".github/workflows/release.yml: DESKTOP_FEATURES ({got:?}) must match non-production DESKTOP_FEATURES without `net` ({expected:?})."
                ));
            }
        }
    }
    if let (Some(build_desktop), Some(prerelease_desktop)) = (
        desktop_sets.get("build-artifacts.yml"),
        desktop_sets.get("prerelease-windows-android.yml"),
    ) && prerelease_desktop != build_desktop
    {
        let got: Vec<&String> = prerelease_desktop.iter().collect();
        let expected: Vec<&String> = build_desktop.iter().collect();
        errors.push(format!(
            ".github/workflows/prerelease-windows-android.yml: DESKTOP_FEATURES ({got:?}) diverges from build-artifacts.yml ({expected:?})."
        ));
    }

    let mut nonprod_mobile_sets: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for (label, env_map) in [
        ("build-artifacts.yml", &build_env),
        ("prerelease-windows-android.yml", &prerelease_env),
        ("ci.yml", &ci_env),
    ] {
        let raw = env_map
            .get("MOBILE_FFI_FEATURES")
            .map(String::as_str)
            .unwrap_or("");
        if raw.is_empty() {
            errors.push(format!(
                ".github/workflows/{label}: missing top-level env `MOBILE_FFI_FEATURES`."
            ));
            continue;
        }
        let fset = parse_feature_set(raw);
        for required_feat in ["net", "vector-render", "layout"] {
            if !fset.contains(required_feat) {
                errors.push(format!(
                    ".github/workflows/{label}: MOBILE_FFI_FEATURES must include `{required_feat}`."
                ));
            }
        }
        nonprod_mobile_sets.insert(label, fset);
    }

    if nonprod_mobile_sets.len() == 3
        && let Some(ref_mobile) = nonprod_mobile_sets.get("build-artifacts.yml")
    {
        for (label, fset) in &nonprod_mobile_sets {
            if fset != ref_mobile {
                let got: Vec<&String> = fset.iter().collect();
                let expected: Vec<&String> = ref_mobile.iter().collect();
                errors.push(format!(
                    ".github/workflows/{label}: MOBILE_FFI_FEATURES ({got:?}) diverges from build-artifacts.yml ({expected:?})."
                ));
            }
        }
    }

    let release_mobile_ffi = parse_feature_set(
        release_env
            .get("MOBILE_FFI_FEATURES")
            .map(String::as_str)
            .unwrap_or(""),
    );
    let release_desktop_ffi = parse_feature_set(
        release_env
            .get("DESKTOP_FFI_FEATURES")
            .map(String::as_str)
            .unwrap_or(""),
    );
    if release_mobile_ffi.contains("net") || release_desktop_ffi.contains("net") {
        errors.push(
            ".github/workflows/release.yml: ADR 0005 violation — `net` must not be enabled in tagged offline FFI feature lists (`MOBILE_FFI_FEATURES` / `DESKTOP_FFI_FEATURES`)."
                .to_string(),
        );
    }
    if let Some(build_mobile) = nonprod_mobile_sets.get("build-artifacts.yml") {
        let mut expected_release_mobile = build_mobile.clone();
        expected_release_mobile.remove("net");
        if release_mobile_ffi != expected_release_mobile {
            let got: Vec<&String> = release_mobile_ffi.iter().collect();
            let expected: Vec<&String> = expected_release_mobile.iter().collect();
            errors.push(format!(
                ".github/workflows/release.yml: MOBILE_FFI_FEATURES ({got:?}) must match non-production MOBILE_FFI_FEATURES without `net` ({expected:?})."
            ));
        }
    }

    let release_mobile_preview_net = parse_feature_set(
        release_env
            .get("MOBILE_FFI_PREVIEW_NET_FEATURES")
            .map(String::as_str)
            .unwrap_or(""),
    );
    let release_desktop_preview_net = parse_feature_set(
        release_env
            .get("DESKTOP_FFI_PREVIEW_NET_FEATURES")
            .map(String::as_str)
            .unwrap_or(""),
    );
    if release_mobile_preview_net.is_empty() {
        errors.push(
            ".github/workflows/release.yml: missing top-level env `MOBILE_FFI_PREVIEW_NET_FEATURES`."
                .to_string(),
        );
    } else if !release_mobile_preview_net.contains("net") {
        errors.push(
            ".github/workflows/release.yml: MOBILE_FFI_PREVIEW_NET_FEATURES must include `net`."
                .to_string(),
        );
    } else if let Some(build_mobile) = nonprod_mobile_sets.get("build-artifacts.yml")
        && &release_mobile_preview_net != build_mobile
    {
        let got: Vec<&String> = release_mobile_preview_net.iter().collect();
        let expected: Vec<&String> = build_mobile.iter().collect();
        errors.push(format!(
            ".github/workflows/release.yml: MOBILE_FFI_PREVIEW_NET_FEATURES ({got:?}) must match non-production MOBILE_FFI_FEATURES ({expected:?})."
        ));
    }

    if release_desktop_preview_net.is_empty() {
        errors.push(
            ".github/workflows/release.yml: missing top-level env `DESKTOP_FFI_PREVIEW_NET_FEATURES`."
                .to_string(),
        );
    } else if !release_desktop_preview_net.contains("net") {
        errors.push(
            ".github/workflows/release.yml: DESKTOP_FFI_PREVIEW_NET_FEATURES must include `net`."
                .to_string(),
        );
    } else if !release_desktop_ffi.is_empty() {
        let mut expected_desktop_preview_net = release_desktop_ffi.clone();
        expected_desktop_preview_net.insert("net".to_string());
        if release_desktop_preview_net != expected_desktop_preview_net {
            let got: Vec<&String> = release_desktop_preview_net.iter().collect();
            let expected: Vec<&String> = expected_desktop_preview_net.iter().collect();
            errors.push(format!(
                ".github/workflows/release.yml: DESKTOP_FFI_PREVIEW_NET_FEATURES ({got:?}) must match DESKTOP_FFI_FEATURES plus `net` ({expected:?})."
            ));
        }
    }

    if let Some(release_text) = workflow_texts.get("release.yml") {
        check_release_dual_ffi_sboms(".github/workflows/release.yml", release_text, &mut errors);
    }

    // Combined-feature CI coverage checks
    if let Some(ci_text) = workflow_texts.get("ci.yml") {
        for required_snippet in [
            "browser-app updater,net",
            "browser-app-ffi net,vector-render,layout",
            "--features net,vector-render,layout --target \"$TARGET\"",
        ] {
            if !ci_text.contains(required_snippet) {
                errors.push(format!(
                    ".github/workflows/ci.yml: missing required combined-feature check `{required_snippet}`."
                ));
            }
        }
    }

    // Prerelease explicit-ref cache poisoning guardrail
    if let Some(prerelease_text) = workflow_texts.get("prerelease-windows-android.yml")
        && prerelease_text.matches("cache: \"false\"").count() < 2
    {
        errors.push(
            ".github/workflows/prerelease-windows-android.yml: must preserve `cache: \"false\"` on both setup-rust publishing jobs."
                .to_string(),
        );
    }

    // CodeQL workflow and config guardrails
    if !workflow_texts.contains_key("codeql.yml") {
        errors.push(format!(
            "Missing expected security workflow: {CODEQL_WORKFLOW_REL_PATH}"
        ));
    }
    let codeql_config_path = repo_root.join(CODEQL_CONFIG_REL_PATH);
    if !codeql_config_path.is_file() {
        errors.push(format!(
            "Missing CodeQL config file: {CODEQL_CONFIG_REL_PATH}"
        ));
    } else {
        match fs::read_to_string(&codeql_config_path) {
            Ok(config_text) => {
                check_codeql_config(CODEQL_CONFIG_REL_PATH, &config_text, &mut errors);
            }
            Err(e) => {
                errors.push(format!("Failed to read {CODEQL_CONFIG_REL_PATH}: {e}"));
            }
        }
    }

    WorkflowHygieneReport {
        workflow_files_checked: workflow_files.len(),
        action_files_checked: action_files.len(),
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CI_YML: &str = r#"name: CI

on:
  push:
    branches:
      - main

jobs:
  workspace-matrix:
    name: Workspace Check & Test (${{ matrix.os }})
    runs-on: ubuntu-latest
    steps:
      - name: Check workspace
        run: cargo check --workspace

  cargo-deny:
    name: Cargo Deny (Licenses & Pure-Rust Bans)
    runs-on: ubuntu-latest
    steps:
      - name: Run cargo-deny
        run: cargo deny check

  ci-required-gate:
    name: CI Required Gate
    runs-on: ubuntu-latest
    if: always()
    needs:
      - workspace-matrix
      - cargo-deny
    steps:
      - name: Verify all CI jobs succeeded
        run: echo ok
"#;

    const SAMPLE_PR_AUTOMATION_YML: &str = r#"name: PR Automation
jobs:
  auto-merge:
    name: Auto-Merge Readiness
    runs-on: ubuntu-latest
    steps:
      - name: Enable auto-merge
        run: |
          ci_ready="$(printf '%s' "$check_runs_json" | jq -r '
            def required_checks: [
              "CI Required Gate"
            ];
            "true"
          ')"
"#;

    const SAMPLE_DOCS_MD: &str = r#"# GitHub Actions Guide

## Recommended Branch Protection (`main`)

Under **Settings -> Branches -> Add branch protection rule** for `main`:

- Enable **Require status checks to pass before merging**.
- Select the following required status check from `ci.yml`:
  - `CI Required Gate`
"#;

    #[test]
    fn ci_cross_workflow_parity_passes_when_aligned() {
        let errors = check_ci_cross_workflow_parity(
            SAMPLE_CI_YML,
            Some(SAMPLE_PR_AUTOMATION_YML),
            Some(SAMPLE_DOCS_MD),
        );
        assert!(
            errors.is_empty(),
            "expected valid parity without errors, got: {errors:?}"
        );
    }

    #[test]
    fn ci_cross_workflow_parity_detects_missing_gate_needs() {
        let missing_needs_ci = SAMPLE_CI_YML.replace("      - cargo-deny\n", "");
        let errors = check_ci_cross_workflow_parity(
            &missing_needs_ci,
            Some(SAMPLE_PR_AUTOMATION_YML),
            Some(SAMPLE_DOCS_MD),
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("ci-required-gate") && e.contains("cargo-deny")),
            "expected missing `needs` error for cargo-deny, got: {errors:?}"
        );
    }

    #[test]
    fn ci_cross_workflow_parity_detects_stale_pr_automation_check() {
        let stale_pr_auto =
            SAMPLE_PR_AUTOMATION_YML.replace("\"CI Required Gate\"", "\"Clippy Lint\"");
        let errors = check_ci_cross_workflow_parity(
            SAMPLE_CI_YML,
            Some(&stale_pr_auto),
            Some(SAMPLE_DOCS_MD),
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("pr-automation.yml") && e.contains("Clippy Lint")),
            "expected stale pr-automation.yml check error, got: {errors:?}"
        );
    }

    #[test]
    fn ci_cross_workflow_parity_detects_stale_docs_check() {
        let stale_docs =
            SAMPLE_DOCS_MD.replace("`CI Required Gate`", "`Cross-Device Portable Checks`");
        let errors = check_ci_cross_workflow_parity(
            SAMPLE_CI_YML,
            Some(SAMPLE_PR_AUTOMATION_YML),
            Some(&stale_docs),
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("docs/github-automation.md")
                    && e.contains("Cross-Device Portable Checks")),
            "expected stale docs/github-automation.md check error, got: {errors:?}"
        );
    }

    #[test]
    fn ci_cross_workflow_parity_allows_non_blocking_advisory_jobs_outside_gate() {
        let ci_with_advisory = r#"name: CI
jobs:
  workspace-matrix:
    name: Workspace Check & Test (${{ matrix.os }})
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os:
          - ubuntu-latest
          - windows-latest
    steps:
      - run: cargo test --workspace

  workspace-macos-advisory:
    name: Workspace Check & Test (macos-latest)
    runs-on: macos-latest
    continue-on-error: true
    steps:
      - run: cargo test --workspace

  mobile-and-arm64-check:
    name: Mobile & ARM64 Cross-Check (Android, Linux & Windows ARM64)
    runs-on: ubuntu-latest
    steps:
      - run: echo aarch64-linux-android

  mobile-ios-advisory:
    name: Mobile & ARM64 Cross-Check (aarch64-apple-ios)
    runs-on: ubuntu-latest
    continue-on-error: true
    steps:
      - run: echo aarch64-apple-ios

  ci-required-gate:
    name: CI Required Gate
    runs-on: ubuntu-latest
    if: always()
    needs:
      - workspace-matrix
      - mobile-and-arm64-check
    steps:
      - run: echo ok
"#;
        let errors = check_ci_cross_workflow_parity(
            ci_with_advisory,
            Some(SAMPLE_PR_AUTOMATION_YML),
            Some(SAMPLE_DOCS_MD),
        );
        assert!(
            errors.is_empty(),
            "expected non-blocking macOS/iOS advisory jobs outside gate to pass, got: {errors:?}"
        );
    }

    #[test]
    fn ci_cross_workflow_parity_rejects_advisory_job_in_gate_and_apple_in_blocking_jobs() {
        let bad_ci = r#"name: CI
jobs:
  workspace-matrix:
    name: Workspace Check & Test (${{ matrix.os }})
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os:
          - ubuntu-latest
          - macos-latest
          - windows-latest
    steps:
      - run: cargo test --workspace

  workspace-macos-advisory:
    name: Workspace Check & Test (macos-latest)
    runs-on: macos-latest
    continue-on-error: true
    steps:
      - run: cargo test --workspace

  mobile-and-arm64-check:
    name: Mobile & ARM64 Cross-Check
    runs-on: ubuntu-latest
    steps:
      - run: echo aarch64-linux-android aarch64-apple-ios

  ci-required-gate:
    name: CI Required Gate
    runs-on: ubuntu-latest
    if: always()
    needs:
      - workspace-matrix
      - workspace-macos-advisory
      - mobile-and-arm64-check
    steps:
      - run: echo ok
"#;
        let errors = check_ci_cross_workflow_parity(
            bad_ci,
            Some(SAMPLE_PR_AUTOMATION_YML),
            Some(SAMPLE_DOCS_MD),
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("must not gate non-blocking advisory")
                    && e.contains("workspace-macos-advisory")),
            "expected gated advisory job error, got: {errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("workspace-matrix") && e.contains("macos-latest")),
            "expected macos-latest in blocking workspace-matrix error, got: {errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("mobile-and-arm64-check") && e.contains("apple-ios")),
            "expected apple-ios in blocking mobile-and-arm64-check error, got: {errors:?}"
        );
    }

    struct TempDirCleanup(PathBuf);

    impl Drop for TempDirCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_synthetic_workflow_repo(label: &str) -> (PathBuf, TempDirCleanup) {
        let root = std::env::temp_dir().join(format!(
            "repo_tool_wf_hygiene_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::create_dir_all(root.join(".github/workflows"));
        let _ = fs::create_dir_all(root.join(".github/actions/setup-rust"));
        let _ = fs::create_dir_all(root.join(".github/actions/smoke-test-desktop"));
        let _ = fs::create_dir_all(root.join(".github/actions/stage-wiki"));

        let _ = fs::write(
            root.join(".github/actions/setup-rust/action.yml"),
            "name: Setup Rust\nruns:\n  using: composite\n  steps:\n    - uses: dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31 # master\n      with:\n        toolchain: ${{ steps.read-toolchain.outputs.channel }}\n    - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3\n",
        );
        let _ = fs::write(
            root.join(".github/actions/smoke-test-desktop/action.yml"),
            "name: Smoke Test\nruns:\n  using: composite\n  steps:\n    - run: echo ok\n",
        );
        let _ = fs::write(
            root.join(".github/actions/stage-wiki/action.yml"),
            "name: Stage Wiki\nruns:\n  using: composite\n  steps:\n    - uses: ./.github/actions/setup-rust\n",
        );

        let _ = fs::write(
            root.join(".github/workflows/ci.yml"),
            "name: CI\npermissions:\n  contents: read\nenv:\n  MOBILE_FFI_FEATURES: net,vector-render,layout\njobs:\n  test:\n    timeout-minutes: 15\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./.github/actions/setup-rust\n      - uses: taiki-e/install-action@501bf3595e5fdb7b77ce4ef5d2296dfecfe6602c # v2.91.3\n      - uses: rustsec/audit-check@69366f33c96575abad1ee0dba8212993eecbe998 # v2.0.0\n      - run: |\n          # browser-app updater,net\n          # browser-app-ffi net,vector-render,layout\n          echo --features net,vector-render,layout --target \"$TARGET\"\n          uses: actions/checkout@v3\n",
        );
        let _ = fs::write(
            root.join(".github/workflows/release.yml"),
            "name: Release\npermissions:\n  contents: read\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: vector-render,layout\n  MOBILE_FFI_PREVIEW_NET_FEATURES: net,vector-render,layout\n  DESKTOP_FFI_FEATURES: vector-render\n  DESKTOP_FFI_PREVIEW_NET_FEATURES: net,vector-render\njobs:\n  build:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./.github/actions/setup-rust\n        with:\n          cache: \"false\"\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-offline.cdx.json\n          expected-crates: vello_cpu\n          forbidden-crates: rustls-rustcrypto\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-preview-net.cdx.json\n          expected-crates: rustls,vello_cpu\n          forbidden-crates: aws-lc-sys,ring,openssl-sys,native-tls\n      - uses: ./.github/actions/smoke-test-desktop\n      - run: echo android-arm64-apk-offline android-arm64-apk-preview-net\n  release:\n    timeout-minutes: 15\n    permissions:\n      contents: write\n    steps:\n      - uses: actions/checkout@v7\n",
        );
        let _ = fs::write(
            root.join(".github/workflows/build-artifacts.yml"),
            "name: Build\npermissions:\n  contents: read\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: net,vector-render,layout\njobs:\n  build:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./.github/actions/setup-rust\n      - uses: ./.github/actions/smoke-test-desktop\n",
        );
        let _ = fs::write(
            root.join(".github/workflows/prerelease-windows-android.yml"),
            "name: Prerelease\npermissions:\n  contents: read\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: net,vector-render,layout\njobs:\n  build:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./.github/actions/setup-rust\n        with:\n          cache: \"false\"\n      - uses: ./.github/actions/setup-rust\n        with:\n          cache: \"false\"\n      - uses: ./.github/actions/smoke-test-desktop\n",
        );
        let _ = fs::create_dir_all(root.join(".github/codeql"));
        let _ = fs::write(
            root.join(".github/workflows/codeql.yml"),
            "name: CodeQL\npermissions:\n  contents: read\njobs:\n  analyze:\n    timeout-minutes: 30\n    permissions:\n      contents: read\n      actions: read\n      security-events: write\n    strategy:\n      fail-fast: false\n      matrix:\n        include:\n          - language: rust\n            build-mode: none\n          - language: actions\n            build-mode: none\n          - language: c-cpp\n            build-mode: manual\n          - language: java-kotlin\n            build-mode: manual\n    steps:\n      - uses: actions/checkout@v7\n      - uses: github/codeql-action/init@v4\n        with:\n          languages: ${{ matrix.language }}\n          build-mode: ${{ matrix.build-mode }}\n          config-file: ./.github/codeql/codeql-config.yml\n      - uses: github/codeql-action/analyze@v4\n",
        );
        let _ = fs::write(
            root.join(".github/codeql/codeql-config.yml"),
            "name: \"Rust-browser CodeQL Config\"\npaths-ignore:\n  - \"**/tests/**\"\n  - \"**/src/tests.rs\"\n  - \"**/src/**/tests.rs\"\n  - \"**/src/*_tests.rs\"\n  - \"**/src/**/*_tests.rs\"\n  - \"**/benches/**\"\n",
        );

        let guard = TempDirCleanup(root.clone());
        (root, guard)
    }

    #[test]
    fn workflow_hygiene_passes_on_clean_repo_and_ignores_run_blocks() {
        let (root, _guard) = make_synthetic_workflow_repo("clean");
        let report = audit_workflows(&root);
        assert!(
            report.errors.is_empty(),
            "expected clean synthetic workflow repo to pass, got: {:?}",
            report.errors
        );
        assert_eq!(report.workflow_files_checked, 5);
        assert_eq!(report.action_files_checked, 3);
    }

    #[test]
    fn workflow_hygiene_rejects_codeql_v3_actions() {
        let (root, _guard) = make_synthetic_workflow_repo("codeql_v3");
        let _ = fs::write(
            root.join(".github/workflows/codeql.yml"),
            "name: CodeQL\njobs:\n  analyze:\n    steps:\n      - uses: actions/checkout@v7\n      - uses: github/codeql-action/init@v3\n      - uses: github/codeql-action/analyze@v3\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/codeql.yml:6:")
                    && e.contains("github/codeql-action/init@v3")
                    && e.contains("github/codeql-action/init@v4")),
            "expected codeql init@v3 error, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/codeql.yml:7:")
                    && e.contains("github/codeql-action/analyze@v3")
                    && e.contains("github/codeql-action/analyze@v4")),
            "expected codeql analyze@v3 error, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_rejects_deprecated_github_script_v7() {
        let (root, _guard) = make_synthetic_workflow_repo("github_script_v7");
        let _ = fs::write(
            root.join(".github/workflows/issue-triage.yml"),
            "name: Triage\njobs:\n  triage:\n    steps:\n      - uses: actions/github-script@v7\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/issue-triage.yml:5:")
                    && e.contains("actions/github-script@v7")
                    && e.contains("actions/github-script@v9")),
            "expected github-script@v7 error, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_rejects_unpinned_master_ref_in_composite_action() {
        let (root, _guard) = make_synthetic_workflow_repo("unpinned_master");
        let _ = fs::write(
            root.join(".github/actions/setup-rust/action.yml"),
            "name: Setup Rust\nruns:\n  using: composite\n  steps:\n    - uses: dtolnay/rust-toolchain@master\n      with:\n        toolchain: ${{ steps.read-toolchain.outputs.channel }}\n    - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/actions/setup-rust/action.yml:5:")
                    && e.contains("dtolnay/rust-toolchain@master")
                    && e.contains("mutable branch")),
            "expected mutable branch error in composite action, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_rejects_unlisted_third_party_action() {
        let (root, _guard) = make_synthetic_workflow_repo("unlisted_third_party");
        let _ = fs::write(
            root.join(".github/workflows/extra.yml"),
            "name: Extra\njobs:\n  extra:\n    steps:\n      - uses: unknown-org/unapproved-action@0123456789abcdef0123456789abcdef01234567 # v1.0.0\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/extra.yml:5:")
                    && e.contains("unlisted third-party action")
                    && e.contains("unknown-org/unapproved-action")),
            "expected unlisted third-party action error, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_rejects_job_missing_timeout_minutes() {
        let (root, _guard) = make_synthetic_workflow_repo("missing_timeout");
        let _ = fs::write(
            root.join(".github/workflows/extra.yml"),
            "name: Extra\njobs:\n  unbounded-job:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v7\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/extra.yml")
                    && e.contains("unbounded-job")
                    && e.contains("timeout-minutes")),
            "expected missing timeout-minutes error, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_allows_reusable_workflow_caller_without_job_timeout() {
        let (root, _guard) = make_synthetic_workflow_repo("reusable_caller");
        let _ = fs::write(
            root.join(".github/workflows/orchestrator.yml"),
            "name: Orchestrator\npermissions:\n  contents: read\njobs:\n  detect:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v7\n  call-ci:\n    needs: detect\n    uses: ./.github/workflows/ci.yml\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report.errors.is_empty(),
            "expected reusable workflow caller job to pass hygiene audit without job-level timeout-minutes, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_rejects_top_level_write_permissions_in_core_workflows() {
        let (root, _guard) = make_synthetic_workflow_repo("top_level_write_perms");
        let _ = fs::write(
            root.join(".github/workflows/ci.yml"),
            "name: CI\npermissions:\n  contents: read\n  pull-requests: write\nenv:\n  MOBILE_FFI_FEATURES: net,vector-render,layout\njobs:\n  test:\n    timeout-minutes: 15\n    steps:\n      - uses: actions/checkout@v7\n      - run: |\n          # browser-app updater,net\n          # browser-app-ffi net,vector-render,layout\n          echo --features net,vector-render,layout --target \"$TARGET\"\n",
        );
        let _ = fs::write(
            root.join(".github/workflows/pr-automation.yml"),
            "name: PR Automation\npermissions:\n  contents: write\njobs:\n  label:\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v7\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/ci.yml")
                    && e.contains("pull-requests: write")),
            "expected top-level write permission error for ci.yml, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/pr-automation.yml")
                    && e.contains("contents: write")),
            "expected top-level write permission error for pr-automation.yml, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_rejects_top_level_write_all_and_write_grants_in_any_workflow() {
        let (root, _guard) = make_synthetic_workflow_repo("all_workflows_top_level_perms");
        let _ = fs::write(
            root.join(".github/workflows/codeql.yml"),
            "name: CodeQL\npermissions:\n  contents: read\n  security-events: write\njobs:\n  analyze:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - uses: github/codeql-action/init@v4\n      - uses: github/codeql-action/analyze@v4\n",
        );
        let _ = fs::write(
            root.join(".github/workflows/pr-recovery.yml"),
            "name: PR Recovery\npermissions: write-all\njobs:\n  recover:\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v7\n",
        );
        let _ = fs::write(
            root.join(".github/workflows/custom.yml"),
            "name: Custom\njobs:\n  run:\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v7\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/codeql.yml")
                    && e.contains("security-events: write")),
            "expected top-level security-events: write error for codeql.yml, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/pr-recovery.yml")
                    && e.contains("permissions: write-all")),
            "expected top-level write-all error for pr-recovery.yml, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/custom.yml")
                    && e.contains("missing explicit top-level `permissions:`")),
            "expected missing top-level permissions error for custom.yml, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_allows_read_only_top_level_shorthands_with_job_writes() {
        let (root, _guard) = make_synthetic_workflow_repo("readonly_top_level_shorthands");
        let _ = fs::write(
            root.join(".github/workflows/empty-root.yml"),
            "name: Empty Root\npermissions: {}\njobs:\n  cancel:\n    timeout-minutes: 10\n    permissions:\n      actions: write\n    steps:\n      - uses: actions/checkout@v7\n",
        );
        let _ = fs::write(
            root.join(".github/workflows/read-all-root.yml"),
            "name: Read All Root\npermissions: read-all\njobs:\n  triage:\n    timeout-minutes: 10\n    permissions:\n      issues: write\n    steps:\n      - uses: actions/checkout@v7\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report.errors.is_empty(),
            "expected read-only top-level permissions shorthands to pass, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_rejects_missing_permissions_and_non_publish_release_write() {
        let (root, _guard) = make_synthetic_workflow_repo("release_write_scope");
        let _ = fs::write(
            root.join(".github/workflows/release.yml"),
            "name: Release\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: vector-render,layout\n  DESKTOP_FFI_FEATURES: vector-render\njobs:\n  build:\n    timeout-minutes: 30\n    permissions:\n      contents: write\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./.github/actions/setup-rust\n        with:\n          cache: \"false\"\n      - uses: ./.github/actions/smoke-test-desktop\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/release.yml")
                    && e.contains("missing explicit top-level `permissions:`")),
            "expected missing top-level permissions error, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/release.yml")
                    && e.contains("non-publish job `build`")
                    && e.contains("contents: write")),
            "expected non-publish job contents: write error, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_rejects_cached_release_setup_rust_and_setup_gradle() {
        let (root, _guard) = make_synthetic_workflow_repo("release_cached_steps");
        let _ = fs::write(
            root.join(".github/workflows/release.yml"),
            "name: Release\npermissions:\n  contents: read\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: vector-render,layout\n  DESKTOP_FFI_FEATURES: vector-render\njobs:\n  build:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - name: Setup Rust without cache false\n        uses: ./.github/actions/setup-rust\n        with:\n          targets: x86_64-unknown-linux-gnu\n      - name: Setup Gradle without cache-disabled\n        uses: gradle/actions/setup-gradle@e8fca55a592a1b6a1217db26eec54c8faaf5aceb # v6.5.0\n        with:\n          validate-wrappers: true\n      - uses: ./.github/actions/smoke-test-desktop\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/release.yml")
                    && e.contains("./.github/actions/setup-rust")
                    && e.contains("cache: \"false\"")),
            "expected setup-rust cache error in release.yml, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/release.yml")
                    && e.contains("gradle/actions/setup-gradle")
                    && e.contains("cache-disabled: true")),
            "expected setup-gradle cache-disabled error in release.yml, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_allows_release_with_disabled_caches_and_ignores_run_blocks() {
        let (root, _guard) = make_synthetic_workflow_repo("release_clean_caches");
        let _ = fs::write(
            root.join(".github/workflows/release.yml"),
            "name: Release\npermissions:\n  contents: read\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: vector-render,layout\n  MOBILE_FFI_PREVIEW_NET_FEATURES: net,vector-render,layout\n  DESKTOP_FFI_FEATURES: vector-render\n  DESKTOP_FFI_PREVIEW_NET_FEATURES: net,vector-render\njobs:\n  build:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - name: Setup Rust\n        uses: ./.github/actions/setup-rust\n        with:\n          targets: x86_64-unknown-linux-gnu\n          cache: \"false\"\n      - name: Setup Gradle\n        uses: gradle/actions/setup-gradle@e8fca55a592a1b6a1217db26eec54c8faaf5aceb # v6.5.0\n        with:\n          validate-wrappers: true\n          cache-disabled: true\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-offline.cdx.json\n          expected-crates: vello_cpu\n          forbidden-crates: rustls-rustcrypto\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-preview-net.cdx.json\n          expected-crates: rustls,vello_cpu\n          forbidden-crates: aws-lc-sys,ring,openssl-sys,native-tls\n      - name: Script mentioning setup-rust\n        run: |\n          echo \"uses: ./.github/actions/setup-rust\"\n          echo \"uses: actions/cache@v4\"\n          echo android-arm64-apk-offline android-arm64-apk-preview-net\n      - uses: ./.github/actions/smoke-test-desktop\n  release:\n    timeout-minutes: 15\n    permissions:\n      contents: write\n    steps:\n      - uses: actions/checkout@v7\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report.errors.is_empty(),
            "expected hardened release.yml to pass, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_rejects_codeql_missing_language_or_wrong_build_mode() {
        let (root, _guard) = make_synthetic_workflow_repo("codeql_missing_lang");
        let _ = fs::write(
            root.join(".github/workflows/codeql.yml"),
            "name: CodeQL\npermissions:\n  contents: read\njobs:\n  analyze:\n    timeout-minutes: 30\n    permissions:\n      contents: read\n      actions: read\n      security-events: write\n    strategy:\n      matrix:\n        include:\n          - language: rust\n            build-mode: autobuild\n          - language: actions\n            build-mode: none\n          - language: c-cpp\n            build-mode: none\n    steps:\n      - uses: actions/checkout@v7\n      - uses: github/codeql-action/init@v4\n        with:\n          config-file: ./.github/codeql/codeql-config.yml\n      - uses: github/codeql-action/analyze@v4\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/codeql.yml")
                    && e.contains("rust")
                    && e.contains("build-mode: none")),
            "expected wrong build-mode error for rust, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/codeql.yml")
                    && e.contains("c-cpp")
                    && e.contains("build-mode: manual")),
            "expected wrong build-mode error for c-cpp, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/codeql.yml")
                    && e.contains("java-kotlin")
                    && e.contains("missing required language")),
            "expected missing java-kotlin language error, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_rejects_codeql_missing_config_file_and_permissions() {
        let (root, _guard) = make_synthetic_workflow_repo("codeql_missing_config_perm");
        let _ = fs::write(
            root.join(".github/workflows/codeql.yml"),
            "name: CodeQL\npermissions:\n  contents: read\njobs:\n  analyze:\n    timeout-minutes: 30\n    permissions:\n      contents: read\n    strategy:\n      matrix:\n        include:\n          - language: rust\n            build-mode: none\n          - language: actions\n            build-mode: none\n          - language: c-cpp\n            build-mode: manual\n          - language: java-kotlin\n            build-mode: manual\n    steps:\n      - uses: actions/checkout@v7\n      - uses: github/codeql-action/init@v4\n        with:\n          languages: ${{ matrix.language }}\n      - uses: github/codeql-action/analyze@v4\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/codeql.yml")
                    && e.contains("security-events: write")),
            "expected missing security-events: write error, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/codeql.yml") && e.contains("actions: read")),
            "expected missing actions: read error, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains(".github/workflows/codeql.yml") && e.contains("config-file")),
            "expected missing config-file error, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_hygiene_rejects_codeql_config_production_paths_ignore_and_missing_test_ignores() {
        let (root, _guard) = make_synthetic_workflow_repo("codeql_config_prod_ignore");
        let _ = fs::write(
            root.join(".github/codeql/codeql-config.yml"),
            "name: \"Broken\"\npaths-ignore:\n  - \"**/src/tests.rs\"\n  - \"**/src/**/tests.rs\"\n  - \"**/src/*_tests.rs\"\n  - \"**/src/**/*_tests.rs\"\n  - \"**/benches/**\"\n  - \"crates/**\"\n  - \"./tools/repo-tool/**\"\n  - \"**/android/**\"\n  - \".github/workflows/**\"\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report.errors.iter().any(
                |e| e.contains(".github/codeql/codeql-config.yml") && e.contains("**/tests/**")
            ),
            "expected missing **/tests/** exclusion error, got: {:?}",
            report.errors
        );
        for forbidden in [
            "crates/**",
            "./tools/repo-tool/**",
            "**/android/**",
            ".github/workflows/**",
        ] {
            assert!(
                report
                    .errors
                    .iter()
                    .any(|e| e.contains(".github/codeql/codeql-config.yml")
                        && e.contains(forbidden)
                        && e.contains("excludes production code")),
                "expected forbidden production paths-ignore error for `{forbidden}`, got: {:?}",
                report.errors
            );
        }
    }

    #[test]
    fn validate_repo_state_rejects_missing_codeql_and_security_governance_files() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .unwrap_or_else(|| Path::new("."));
        let manifest_raw = fs::read_to_string(repo_root.join("repo-state.json"))
            .expect("live repo-state.json must be readable");
        let tmp_dir = std::env::temp_dir().join(format!(
            "repo_tool_sec_gov_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::create_dir_all(&tmp_dir);
        let _guard = TempDirCleanup(tmp_dir.clone());

        for &required_path in REQUIRED_SECURITY_GOVERNANCE_FILES {
            let mut parsed = parse_json(&manifest_raw).expect("valid repo-state.json");
            if let Some(arr) = parsed
                .get_mut("governance_files")
                .and_then(JsonValue::as_array_mut)
            {
                arr.retain(|v| v.as_str() != Some(required_path));
            }
            let manifest_path = tmp_dir.join(format!(
                "missing_{}.json",
                required_path.replace(['/', '.'], "_")
            ));
            fs::write(&manifest_path, parsed.to_json_string()).expect("write mutated manifest");

            let errors = validate_repo_state(
                repo_root,
                &manifest_path,
                ValidateOptions {
                    check_milestone_lag: false,
                    ..ValidateOptions::default()
                },
            );
            assert!(
                errors
                    .iter()
                    .any(|e| e.contains("Security governance drift") && e.contains(required_path)),
                "expected security governance drift error when `{required_path}` is omitted, got: {errors:?}"
            );
        }
    }

    #[test]
    fn workflow_hygiene_enforces_dual_offline_and_preview_net_release_lanes() {
        let (root, _guard) = make_synthetic_workflow_repo("release_dual_lanes_bad");
        let _ = fs::write(
            root.join(".github/workflows/release.yml"),
            "name: Release\npermissions:\n  contents: read\nenv:\n  DESKTOP_FEATURES: updater,vector-render\n  MOBILE_FFI_FEATURES: net,vector-render,layout\n  MOBILE_FFI_PREVIEW_NET_FEATURES: vector-render,layout\n  DESKTOP_FFI_FEATURES: vector-render\n  DESKTOP_FFI_PREVIEW_NET_FEATURES: vector-render\njobs:\n  build:\n    timeout-minutes: 30\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./.github/actions/setup-rust\n        with:\n          cache: \"false\"\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-offline.cdx.json\n          expected-crates: vello_cpu\n          forbidden-crates: ring\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-preview-net.cdx.json\n          expected-crates: vello_cpu\n          forbidden-crates: openssl-sys\n      - uses: ./.github/actions/smoke-test-desktop\n  release:\n    timeout-minutes: 15\n    permissions:\n      contents: write\n    steps:\n      - uses: actions/checkout@v7\n",
        );
        let report = audit_workflows(&root);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("ADR 0005 violation")),
            "expected ADR 0005 offline net error, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("MOBILE_FFI_PREVIEW_NET_FEATURES must include `net`")),
            "expected preview-net mobile net error, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("DESKTOP_FFI_PREVIEW_NET_FEATURES must include `net`")),
            "expected preview-net desktop net error, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("must forbid `rustls-rustcrypto`")),
            "expected offline rustls-rustcrypto ban error, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("must require `rustls`")),
            "expected preview-net rustls requirement error, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("must forbid `aws-lc-sys`")),
            "expected preview-net aws-lc-sys ban error, got: {:?}",
            report.errors
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("android-arm64-apk-preview-net")),
            "expected missing preview-net APK lane error, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn workflow_policy_self_test_passes() {
        assert!(
            run_workflow_policy_self_test().is_ok(),
            "expected workflow policy self-test to pass"
        );
    }

    #[test]
    fn workflow_hygiene_passes_on_live_repository() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .unwrap_or_else(|| Path::new("."));
        let report = audit_workflows(repo_root);
        assert!(
            report.errors.is_empty(),
            "expected live repository workflows to pass hygiene audit, got: {:?}",
            report.errors
        );
        assert!(report.workflow_files_checked > 0);
        assert!(report.action_files_checked >= 3);
    }

    #[test]
    fn extract_milestone_pr_commit_supports_plain_and_backticked_tokens() {
        assert_eq!(
            extract_milestone_pr_commit("Merged through PR #386 (2ac0fcdd, covering Wave 2)"),
            Some(("386".into(), "2ac0fcdd".into()))
        );
        assert_eq!(
            extract_milestone_pr_commit("Entries through PR #386 (`2ac0fcdd`, covering PRs)."),
            Some(("386".into(), "2ac0fcdd".into()))
        );
        assert_eq!(
            extract_milestone_pr_commit("Entries through PR `#386` (`2ac0fcdd`)."),
            Some(("386".into(), "2ac0fcdd".into()))
        );
        assert_eq!(
            extract_milestone_pr_commit("Current baseline (`#386` / `2ac0fcdd`) on main."),
            Some(("386".into(), "2ac0fcdd".into()))
        );
        assert_eq!(
            extract_milestone_pr_commit("Current baseline (#386 / 2ac0fcdd) on main."),
            Some(("386".into(), "2ac0fcdd".into()))
        );
        assert_eq!(
            extract_milestone_pr_commit(
                "Too short PR #386 (abc123) or unclosed PR #386 (`2ac0fcdd)"
            ),
            None
        );
    }
}
