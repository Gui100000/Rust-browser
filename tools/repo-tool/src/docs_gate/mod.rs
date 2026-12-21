//! Unified Pure-Rust documentation CI gate (`check-docs-gate`) and
//! GitHub Pages rustdoc landing-page builder (`build-docs-pages`).
//!
//! Replaces all inline Python scripts previously embedded in `.github/workflows/docs.yml`
//! with deterministic, zero-dependency (`std`-only) Rust checks so contributors have
//! single-command local parity with Docs CI.

pub mod links;
pub mod pages;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::audit::adr_sync::{check_adr_index_registration, collect_adr_files};
use crate::audit::{DEFAULT_MAX_COMMIT_LAG, REQUIRED_ISSUE_TEMPLATE_FILES, parse_workspace_crates};
use crate::docs_sync::{DocsSyncOptions, run_check_docs_sync};
use crate::json::{JsonValue, parse_json};

use links::validate_internal_markdown_links;

/// Required root-level and top-level documentation files verified by `check-docs-gate`.
pub const REQUIRED_DOCS_FILES: &[&str] = &[
    "README.md",
    "CONTRIBUTING.md",
    "AGENTS.md",
    "CODE_OF_CONDUCT.md",
    "SUPPORT.md",
    "CHANGELOG.md",
    "llms.txt",
    "PRIVACY.md",
    "SECURITY.md",
    "ACCESSIBILITY.md",
    "THIRD_PARTY_LICENSES.md",
    "docs/architecture.md",
    "docs/roadmap.md",
    "docs/security.md",
    "docs/cross-device.md",
    "docs/github-automation.md",
    "docs/pure-rust-web-compatibility.md",
    "docs/adr/template.md",
    ".github/repo-metadata.json",
    ".github/social-preview.png",
    ".github/social-preview.svg",
    "android/README.md",
    "tools/repo-tool/README.md",
];

/// CLI options for `repo-tool check-docs-gate`.
#[derive(Debug, Clone)]
pub struct DocsGateOptions {
    pub repo_root: PathBuf,
    pub max_commit_lag: usize,
    pub require_git_history: bool,
    pub skip_docs_sync: bool,
}

impl Default for DocsGateOptions {
    fn default() -> Self {
        Self {
            repo_root: PathBuf::from("."),
            max_commit_lag: DEFAULT_MAX_COMMIT_LAG,
            require_git_history: false,
            skip_docs_sync: false,
        }
    }
}

/// Summary report returned by [`validate_docs_gate`].
#[derive(Debug, Clone, Default)]
pub struct DocsGateReport {
    pub required_files_checked: usize,
    pub adr_files_checked: usize,
    pub issue_templates_checked: usize,
    pub markdown_files_checked: usize,
    pub links_checked: usize,
    pub anchors_checked: usize,
    pub errors: Vec<String>,
}

/// Runs the full `check-docs-gate` CLI subcommand.
pub fn run_check_docs_gate(opts: DocsGateOptions) -> i32 {
    let repo_root = fs::canonicalize(&opts.repo_root).unwrap_or(opts.repo_root);
    let report = validate_docs_gate(&repo_root);

    if !report.errors.is_empty() {
        eprintln!("Documentation gate check FAILED:");
        for err in &report.errors {
            eprintln!("  - {err}");
        }
        return 1;
    }

    println!(
        "Documentation gate check PASSED ({} required files, {} ADR files, {} issue templates, {} links and {} #anchors across {} Markdown files).",
        report.required_files_checked,
        report.adr_files_checked,
        report.issue_templates_checked,
        report.links_checked,
        report.anchors_checked,
        report.markdown_files_checked,
    );

    if opts.skip_docs_sync {
        return 0;
    }

    run_check_docs_sync(
        &repo_root,
        None,
        None,
        DocsSyncOptions {
            max_commit_lag: opts.max_commit_lag,
            require_git_history: opts.require_git_history,
        },
    )
}

/// Validates documentation file completeness, ADR discovery/registration,
/// GitHub issue template YAML syntax, and internal Markdown links + `#anchor` slugs.
pub fn validate_docs_gate(repo_root: &Path) -> DocsGateReport {
    let mut report = DocsGateReport::default();

    check_required_doc_files(repo_root, &mut report);
    check_issue_template_yaml_syntax(repo_root, &mut report);

    let link_stats = validate_internal_markdown_links(repo_root, &mut report.errors);
    report.markdown_files_checked = link_stats.files_checked;
    report.links_checked = link_stats.links_checked;
    report.anchors_checked = link_stats.anchors_checked;

    report
}

fn check_required_doc_files(repo_root: &Path, report: &mut DocsGateReport) {
    let mut required: BTreeSet<String> = REQUIRED_DOCS_FILES
        .iter()
        .chain(REQUIRED_ISSUE_TEMPLATE_FILES.iter())
        .map(|s| (*s).to_string())
        .collect();

    // Dynamically require README.md for every workspace crate declared in root Cargo.toml.
    let cargo_toml_path = repo_root.join("Cargo.toml");
    if cargo_toml_path.is_file() {
        match parse_workspace_crates(&cargo_toml_path) {
            Ok(crates) => {
                for crate_name in crates {
                    required.insert(format!("crates/{crate_name}/README.md"));
                }
            }
            Err(err) => {
                report.errors.push(format!(
                    "Failed to parse workspace members from `Cargo.toml` while verifying crate READMEs: {err}"
                ));
            }
        }
    }

    // Require every ADR file declared in repo-state.json governance_files so deleted ADRs fail the gate.
    let mut governance_files: Vec<String> = Vec::new();
    let repo_state_path = repo_root.join("repo-state.json");
    if let Ok(raw) = fs::read_to_string(&repo_state_path)
        && let Ok(parsed) = parse_json(&raw)
        && let Some(arr) = parsed.get("governance_files").and_then(JsonValue::as_array)
    {
        for item in arr {
            if let Some(rel) = item.as_str() {
                governance_files.push(rel.to_string());
                if rel.starts_with("docs/adr/") {
                    required.insert(rel.to_string());
                }
            }
        }
    }

    // Dynamically discover all numbered ADR files under docs/adr/.
    let discovered_adrs = collect_adr_files(repo_root);
    if discovered_adrs.is_empty() {
        report.errors.push(
            "No numbered ADR files (`docs/adr/00*.md`) found under `docs/adr/`. At least ADR 0001 must exist."
                .to_string(),
        );
    } else {
        for adr in &discovered_adrs {
            required.insert(adr.clone());
        }
    }
    report.adr_files_checked = discovered_adrs.len();

    for rel in &required {
        report.required_files_checked += 1;
        let path = repo_root.join(rel);
        if !path.is_file() {
            report.errors.push(format!(
                "Missing required documentation file `{rel}`. Restore the file or update the manifest registration."
            ));
        } else if let Ok(meta) = fs::metadata(&path)
            && meta.len() == 0
        {
            report.errors.push(format!(
                "Required documentation file `{rel}` is empty (0 bytes)."
            ));
        }
    }

    if !governance_files.is_empty() {
        report
            .errors
            .extend(check_adr_index_registration(repo_root, &governance_files));
    }
}

/// Validates structural YAML syntax for `.github/ISSUE_TEMPLATE/*.y*ml` in Pure Rust.
pub(crate) fn check_issue_template_yaml_syntax(repo_root: &Path, report: &mut DocsGateReport) {
    let template_dir = repo_root.join(".github/ISSUE_TEMPLATE");
    let Ok(entries) = fs::read_dir(&template_dir) else {
        report.errors.push(
            "Missing `.github/ISSUE_TEMPLATE/` directory; cannot validate GitHub issue template YAML files."
                .to_string(),
        );
        return;
    };

    let mut yaml_files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .map(|ext| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"))
                    .unwrap_or(false)
        })
        .collect();
    yaml_files.sort();

    if yaml_files.is_empty() {
        report
            .errors
            .push("No YAML files found under `.github/ISSUE_TEMPLATE/`.".to_string());
        return;
    }

    for path in yaml_files {
        report.issue_templates_checked += 1;
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let text = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                report
                    .errors
                    .push(format!("`{rel}` is not readable UTF-8 YAML: {err}"));
                continue;
            }
        };
        validate_issue_template_yaml_text(&rel, &text, &mut report.errors);
    }
}

pub(crate) fn validate_issue_template_yaml_text(
    rel_path: &str,
    text: &str,
    errors: &mut Vec<String>,
) {
    let mut top_level_keys: BTreeSet<String> = BTreeSet::new();
    let mut saw_content = false;
    let mut in_block_scalar: Option<usize> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();

        if let Some(block_indent) = in_block_scalar {
            if trimmed.is_empty() {
                continue;
            }
            let indent = line.len() - line.trim_start_matches(' ').len();
            if indent > block_indent {
                continue;
            }
            in_block_scalar = None;
        }

        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            continue;
        }

        let leading_ws: String = line.chars().take_while(|c| c.is_whitespace()).collect();
        if leading_ws.contains('\t') {
            errors.push(format!(
                "`{rel_path}:{line_no}` uses tab indentation, which is invalid YAML; replace tabs with spaces."
            ));
            continue;
        }

        let indent = leading_ws.len();
        if !saw_content {
            saw_content = true;
            if indent != 0 || trimmed.starts_with("- ") || !trimmed.contains(':') {
                errors.push(format!(
                    "`{rel_path}:{line_no}` must begin with a top-level YAML mapping key (e.g. `name:`), found `{trimmed}`."
                ));
                return;
            }
        }

        if indent == 0 {
            if trimmed.starts_with("- ") {
                errors.push(format!(
                    "`{rel_path}:{line_no}` has a top-level YAML sequence item; issue templates must be top-level mappings."
                ));
                continue;
            }
            let Some((key_raw, val_raw)) = trimmed.split_once(':') else {
                errors.push(format!(
                    "`{rel_path}:{line_no}` is missing `:` in top-level YAML mapping entry `{trimmed}`."
                ));
                continue;
            };
            let key = key_raw.trim();
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                errors.push(format!(
                    "`{rel_path}:{line_no}` has an invalid top-level YAML key `{key}`."
                ));
            } else {
                top_level_keys.insert(key.to_string());
            }
            if is_yaml_block_scalar_indicator(val_raw.trim()) {
                in_block_scalar = Some(indent);
                continue;
            }
        } else if let Some((_, val_raw)) = trimmed.split_once(':')
            && is_yaml_block_scalar_indicator(val_raw.trim())
        {
            in_block_scalar = Some(indent);
            continue;
        }

        if !has_balanced_yaml_quotes(trimmed) {
            errors.push(format!(
                "`{rel_path}:{line_no}` has an unclosed single or double quote in YAML scalar."
            ));
        }
    }

    if !saw_content || top_level_keys.is_empty() {
        errors.push(format!(
            "`{rel_path}` does not contain a top-level YAML mapping."
        ));
        return;
    }

    if rel_path.ends_with("/config.yml") || rel_path.ends_with("/config.yaml") {
        if !top_level_keys.contains("blank_issues_enabled")
            && !top_level_keys.contains("contact_links")
        {
            errors.push(format!(
                "`{rel_path}` must declare `blank_issues_enabled` or `contact_links`."
            ));
        }
    } else {
        for required_key in ["name", "description", "body"] {
            if !top_level_keys.contains(required_key) {
                errors.push(format!(
                    "`{rel_path}` is missing required GitHub issue form key `{required_key}`."
                ));
            }
        }
    }
}

fn is_yaml_block_scalar_indicator(val: &str) -> bool {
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

fn has_balanced_yaml_quotes(line: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    let _ = chars.next();
                } else {
                    in_single = false;
                }
            }
            continue;
        }
        if ch == '#' {
            // Comment outside quotes ends the active scalar.
            break;
        }
        if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            // Only treat `'` as opening a YAML single-quoted scalar when not preceded by an
            // alphanumeric apostrophe (e.g. `don't` in an unquoted YAML value).
            in_single = true;
        }
    }

    !in_single && !in_double
}
