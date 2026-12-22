//! Contributor funnel docs, per-crate README parity, Rust/C-ABI symbol extraction,
//! and `llms.txt` synchronization checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::audit::extract_crate_count_mentions;
use crate::compliance_sync::check_markdown_readability;
use crate::json::JsonValue;

use super::has_markdown_link_to;

pub(super) fn check_contributor_funnel_docs(repo_root: &Path, errors: &mut Vec<String>) {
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

pub(super) fn validate_contributor_funnel_docs(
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

pub(super) fn check_crate_readmes_parity(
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
pub(super) fn validate_crate_readme_parity(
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

pub(super) fn extract_pub_mod_names(lib_rs: &str) -> BTreeSet<String> {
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

pub(super) fn extract_c_abi_symbols(header: &str) -> BTreeSet<String> {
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
    "concrete `rmcp` transport",
    "concrete rmcp transport",
    "`rmcp` transport (phase 3)",
    "rmcp transport (phase 3)",
    "`rmcp` planned",
    "rmcp planned",
    "`rmcp` transport remains planned",
    "rmcp transport remains planned",
];

pub(super) fn check_llms_txt_sync(
    repo_root: &Path,
    expected_crate_count: usize,
    expected_crate_names: &[String],
    parsed_cli_flags: &BTreeSet<String>,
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
        parsed_cli_flags,
        errors,
    );
}

pub(super) fn collect_adr_rel_paths(repo_root: &Path) -> Vec<String> {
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

pub(super) fn collect_workflow_filenames(repo_root: &Path) -> Vec<String> {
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

pub(super) fn check_workflow_doc_parity(repo_root: &Path, errors: &mut Vec<String>) {
    let automation_path = repo_root.join("docs/github-automation.md");
    let automation_doc = match fs::read_to_string(&automation_path) {
        Ok(s) => s,
        Err(e) => {
            errors.push(format!(
                "Workflow documentation drift: missing or unreadable `docs/github-automation.md`: {e}"
            ));
            return;
        }
    };

    let expected_workflows = collect_workflow_filenames(repo_root);
    if expected_workflows.is_empty() {
        errors.push(
            "Workflow documentation drift: no active workflow files found under `.github/workflows/`."
                .into(),
        );
        return;
    }

    validate_workflow_doc_parity(&automation_doc, &expected_workflows, errors);
}

pub(super) fn validate_workflow_doc_parity(
    automation_doc: &str,
    expected_workflows: &[String],
    errors: &mut Vec<String>,
) {
    for workflow in expected_workflows {
        if !contains_filename_token(automation_doc, workflow) {
            errors.push(format!(
                "Workflow documentation drift: `docs/github-automation.md` does not document active workflow `{workflow}` from `.github/workflows/`."
            ));
        }
    }
}

pub(super) fn extract_workflow_count_mentions(text: &str) -> Vec<(String, usize)> {
    const ALLOWED_MODIFIERS: &[&str] = &[
        "active",
        "github",
        "actions",
        "ci",
        "ci/cd",
        "automation",
        "repository",
        "repo",
        "workflow",
    ];

    let mut out = Vec::new();
    let mut in_code_fence = false;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence {
            continue;
        }

        let lower = raw_line.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_digit() {
                let prev_ok = i == 0
                    || !(bytes[i - 1].is_ascii_alphanumeric()
                        || matches!(bytes[i - 1], b'_' | b'#' | b'-' | b'.'));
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

                // Pattern 1: `<N>-workflow\b`
                if lower[i..].starts_with("-workflow") {
                    let end = i + "-workflow".len();
                    let next_ok = end == bytes.len()
                        || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
                    if next_ok {
                        out.push((raw_line[num_start..end].to_string(), count));
                        continue;
                    }
                }

                // Pattern 2: `<N> [0..=3 modifier words] workflow(s)\b`
                let mut cursor = i;
                let mut modifiers_seen = 0usize;
                loop {
                    let ws_start = cursor;
                    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                        cursor += 1;
                    }
                    if cursor == ws_start || cursor >= bytes.len() {
                        break;
                    }
                    let word_start = cursor;
                    while cursor < bytes.len()
                        && (bytes[cursor].is_ascii_alphabetic() || bytes[cursor] == b'/')
                    {
                        cursor += 1;
                    }
                    if cursor == word_start {
                        break;
                    }
                    let word = &lower[word_start..cursor];
                    if word == "workflow" || word == "workflows" {
                        let next_ok = cursor == bytes.len()
                            || !(bytes[cursor].is_ascii_alphanumeric() || bytes[cursor] == b'_');
                        if next_ok {
                            out.push((raw_line[num_start..cursor].to_string(), count));
                        }
                        break;
                    }
                    if modifiers_seen < 3 && ALLOWED_MODIFIERS.contains(&word) {
                        modifiers_seen += 1;
                    } else {
                        break;
                    }
                }
            } else {
                i += 1;
            }
        }
    }

    out
}

pub(super) fn validate_llms_txt_sync(
    llms_text: &str,
    expected_crate_count: usize,
    expected_crate_names: &[String],
    expected_adrs: &[String],
    expected_workflows: &[String],
    parsed_cli_flags: &BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    for (matched_text, count) in extract_crate_count_mentions(llms_text) {
        if count != expected_crate_count {
            errors.push(format!(
                "`llms.txt` references stale crate count `{matched_text}` (workspace has {expected_crate_count} crates)."
            ));
        }
    }

    for (matched_text, count) in extract_workflow_count_mentions(llms_text) {
        if count != expected_workflows.len() {
            errors.push(format!(
                "`llms.txt` references stale workflow count `{matched_text}` (`.github/workflows/` has {} active workflow(s)).",
                expected_workflows.len()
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
        "docs/github-automation.md",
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

    let missing_flags: Vec<&String> = parsed_cli_flags
        .iter()
        .filter(|flag| !readme_documents_cli_flag(llms_text, flag))
        .collect();
    if !missing_flags.is_empty() {
        errors.push(format!(
            "`llms.txt` is missing desktop CLI flag(s) parsed by `crates/browser-app`: {missing_flags:?}."
        ));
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
