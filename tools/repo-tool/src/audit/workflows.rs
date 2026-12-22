//! GitHub Actions workflow & composite action hygiene auditing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::ci_parity::strip_yaml_scalar;
use super::codeql::{check_codeql_config, check_codeql_workflow};
use super::workflow_policies::{
    check_pr_automation_cargo_serialization_gate, check_release_dual_ffi_sboms,
    check_release_publish_only_contents_write, check_release_workflow_caches_disabled,
    check_reusable_workflow_permission_parity, check_workflow_job_timeouts,
    check_workflow_top_level_read_only_permissions,
};
use super::{CODEQL_CONFIG_REL_PATH, CODEQL_WORKFLOW_REL_PATH};

const APPROVED_THIRD_PARTY_ACTIONS: &[&str] = &[
    "taiki-e/install-action",
    "rustsec/audit-check",
    "gradle/actions/setup-gradle",
    "dtolnay/rust-toolchain",
    "Swatinem/rust-cache",
];

pub(super) const NO_CACHE_RELEASE_WORKFLOWS: &[&str] =
    &["release.yml", "prerelease-windows-android.yml"];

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

pub(super) fn strip_list_item_prefix(line: &str) -> &str {
    if let Some(after_dash) = line.strip_prefix('-')
        && let Some(first) = after_dash.chars().next()
        && first.is_ascii_whitespace()
    {
        return after_dash.trim_start();
    }
    line
}

pub(super) fn strip_yaml_key<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = strip_list_item_prefix(line).strip_prefix(key)?;
    let after_ws = rest.trim_start_matches([' ', '\t']);
    after_ws.strip_prefix(':')
}

pub(super) fn is_run_block_start(stripped: &str) -> bool {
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

pub(super) fn iter_non_block_lines(text: &str) -> Vec<(usize, String)> {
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

pub(super) fn extract_uses_ref(stripped: &str) -> Option<String> {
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

pub(super) fn is_full_lower_hex_sha(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn parse_major_version(ref_str: &str) -> Option<u32> {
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

pub(super) fn validate_action_ref(
    rel_path: &str,
    lineno: usize,
    action_ref: &str,
    errors: &mut Vec<String>,
) {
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

pub(super) fn parse_feature_set(raw: &str) -> BTreeSet<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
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
        if wf_name == "pr-automation.yml" {
            check_pr_automation_cargo_serialization_gate(&rel_path, &text, &mut errors);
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

    // Docs CI workflow parity checks (Pure-Rust repo-tool gate, zero inline Python, full rustdoc matrix)
    if let Some(docs_text) = workflow_texts.get("docs.yml") {
        let docs_uses = workflow_uses
            .get("docs.yml")
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        check_docs_workflow_parity(
            ".github/workflows/docs.yml",
            docs_text,
            docs_uses,
            &mut errors,
        );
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

    // Reusable workflow caller-to-callee permission parity check
    check_reusable_workflow_permission_parity(&workflow_texts, &mut errors);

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

pub(super) fn check_docs_workflow_parity(
    rel_path: &str,
    docs_text: &str,
    docs_uses: &[String],
    errors: &mut Vec<String>,
) {
    if !docs_uses
        .iter()
        .any(|u| u == "./.github/actions/setup-rust")
    {
        errors.push(format!(
            "{rel_path}: must use `./.github/actions/setup-rust` for toolchain setup."
        ));
    }

    for (idx, raw_line) in docs_text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.contains("python3")
            || trimmed.contains("python -")
            || trimmed.contains("<<'PY'")
            || trimmed.contains("<<\"PY\"")
            || trimmed.contains("<<PY")
        {
            errors.push(format!(
                "{rel_path}:{line_no}: inline Python is disallowed in Docs CI; delegate documentation checks and Pages generation to Pure-Rust `tools/repo-tool`."
            ));
        }
    }

    for (snippet, desc) in [
        ("check-docs-gate", "`repo-tool check-docs-gate` invocation"),
        (
            "build-docs-pages",
            "`repo-tool build-docs-pages` invocation",
        ),
        ("RUSTDOCFLAGS: -D warnings", "`RUSTDOCFLAGS: -D warnings`"),
        (
            "cargo doc --workspace --no-default-features --no-deps",
            "minimal `--no-default-features` rustdoc check",
        ),
        (
            "cargo doc --workspace --all-features --no-deps",
            "optional `--all-features` rustdoc check",
        ),
        (
            "cargo doc --manifest-path tools/repo-tool/Cargo.toml --no-deps",
            "standalone `tools/repo-tool` rustdoc check",
        ),
        (
            "cargo doc --workspace --no-deps",
            "default-feature workspace rustdoc check",
        ),
        (
            "cancel-in-progress:",
            "PR concurrency cancellation guardrail",
        ),
    ] {
        if !docs_text.contains(snippet) {
            errors.push(format!(
                "{rel_path}: missing required Docs CI gate element ({desc}: `{snippet}`)."
            ));
        }
    }
}
