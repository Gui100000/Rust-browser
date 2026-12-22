//! Repository-state and specification governance audit engine.
//!
//! Pure-Rust, zero-dependency replacement for `scripts/audit_repo_state.py`.

pub mod adr_sync;
mod ci_parity;
mod codeql;
mod repo_state;
mod templates;
pub(crate) mod watermarks;
mod workflow_policies;
mod workflows;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::audit_spec::{run_self_test, scan_spec_file};
use crate::json::{JsonValue, parse_json};
use crate::toml_parser::{TomlValue, parse_toml};

use codeql::run_workflow_policy_self_test;
pub use repo_state::validate_repo_state;
pub use templates::check_issue_template_sync;
#[allow(unused_imports)]
pub use workflows::{WorkflowHygieneReport, audit_workflows, run_audit_workflows};

pub const DEFAULT_MAX_COMMIT_LAG: usize = 3;
pub const ADR_0001_REL_PATH: &str = "docs/adr/0001-pure-rust-workspace-boundaries.md";
pub const ADR_0003_REL_PATH: &str = "docs/adr/0003-pure-rust-policy-and-exception-registry.md";
pub const ADR_0004_REL_PATH: &str = "docs/adr/0004-gui-gpu-stack-alignment.md";
pub const ADR_0005_REL_PATH: &str = "docs/adr/0005-tls-crypto-provider-policy.md";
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
pub(super) const CRATE_DROPDOWN_ISSUE_FORMS: &[&str] = &[
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/ISSUE_TEMPLATE/feature_request.yml",
    ".github/ISSUE_TEMPLATE/security_or_compat_regression.yml",
];

pub(super) const DISALLOWED_DEFAULT_TRANSPORT_CRATES: &[&str] = &[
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
// `file-normalizer -> ammonia`, `base64` and `chacha20poly1305` via `browser-migrator`,
// `getrandom` and `zeroize` via `file-normalizer -> zip`). Per-crate exclusions for
// `web-engine` and `browser-core` are still enforced separately in `.github/workflows/ci.yml`.
pub(super) const MINIMAL_GRAPH_EXCLUDED_OPTIONAL_CRATES: &[&str] = &[
    "serde_json",
    "url",
    "base64",
    "chacha20poly1305",
    "getrandom",
    "zeroize",
];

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

pub(super) fn check_doc_crate_counts(repo_root: &Path, actual_crates: &[String]) -> Vec<String> {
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
