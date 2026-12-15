//! Specification stale-claim / policy-contradiction scanner and built-in self-test suite.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::audit::{ADR_0001_REL_PATH, ADR_0003_REL_PATH, ValidateOptions, validate_repo_state};
use crate::json::{JsonValue, parse_json};
use crate::toml_parser::{TomlValue, parse_toml};

struct SpecRule {
    rule_id: &'static str,
    category: &'static str,
    description: &'static str,
    matcher: fn(&str) -> bool,
    respect_negation: bool,
}

const SPEC_RULES: &[SpecRule] = &[
    SpecRule {
        rule_id: "stale-license-only",
        category: "stale-pre-scaffold",
        description: "Claims the repository contains only LICENSE or is pre-scaffold",
        matcher: matches_stale_license_only,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "stale-missing-cargo-toml",
        category: "stale-pre-scaffold",
        description: "Claims the repository lacks Cargo.toml or workspace scaffolding",
        matcher: matches_stale_missing_cargo_toml,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "stale-missing-crates-dir",
        category: "stale-pre-scaffold",
        description: "Claims the repository lacks crates/ or workspace members",
        matcher: matches_stale_missing_crates_dir,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "policy-global-mpl2",
        category: "policy-contradiction",
        description: "Proposes global MPL-2.0 approval in deny.toml [licenses].allow",
        matcher: matches_policy_global_mpl2,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "policy-external-cpp-engine",
        category: "policy-contradiction",
        description: "Proposes an external C++ browser engine fallback (Blink/Chromium/V8/Gecko IPC)",
        matcher: matches_policy_external_cpp_engine,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "policy-uncoordinated-c-ffi",
        category: "policy-contradiction",
        description: "Proposes adding banned C/C++ FFI or wasmtime crates without ADR opt-in gating",
        matcher: matches_policy_uncoordinated_c_ffi,
        respect_negation: true,
    },
];

fn normalize_ws_lower(line: &str) -> String {
    line.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn strip_backticks(s: &str) -> String {
    s.replace('`', "")
}

fn contains_word_ci(haystack_lower: &str, phrase_lower: &str) -> bool {
    let bytes = haystack_lower.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack_lower[start..].find(phrase_lower) {
        let pos = start + rel;
        let end = pos + phrase_lower.len();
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

fn has_negation_context(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const NEGATION_PHRASES: &[&str] = &[
        "do not",
        "don't",
        "never",
        "forbid",
        "forbids",
        "forbidden",
        "forbidding",
        "prohibit",
        "prohibits",
        "prohibited",
        "prohibiting",
        "reject",
        "rejects",
        "rejected",
        "rejecting",
        "ban",
        "bans",
        "banned",
        "banning",
        "disallow",
        "disallows",
        "disallowed",
        "disallowing",
        "out of scope",
        "not allowed",
        "must not",
        "cannot",
        "strictly prohibited",
        "explicitly denied",
        "no global",
        "keep mpl-2.0 out",
        "without global",
        "zero c/c++",
        "zero active assessments",
    ];
    NEGATION_PHRASES.iter().any(|p| contains_word_ci(&norm, p))
}

fn matches_stale_license_only(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const PATTERNS: &[&str] = &[
        "contains only license",
        "contains only a license",
        "only contains license",
        "only contains a license",
        "only has license",
        "only has a license",
        "license-only repo",
        "license-only repository",
        "empty except for license",
        "empty pre-scaffold repo",
        "empty pre-scaffold repository",
    ];
    PATTERNS.iter().any(|p| norm.contains(p))
}

fn matches_stale_missing_cargo_toml(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const PATTERNS: &[&str] = &[
        "lacks cargo.toml",
        "lacks a cargo.toml",
        "missing cargo.toml",
        "missing a cargo.toml",
        "has no cargo.toml",
        "has no a cargo.toml",
        "does not have cargo.toml",
        "does not have a cargo.toml",
        "does not contain cargo.toml",
        "does not contain a cargo.toml",
        "no cargo.toml exists",
        "no cargo.toml yet",
        "no cargo.toml in the repo",
    ];
    PATTERNS.iter().any(|p| norm.contains(p))
}

fn matches_stale_missing_crates_dir(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const PREFIXES: &[&str] = &[
        "lacks crates",
        "lacks a crates",
        "missing crates",
        "missing a crates",
        "has no crates",
        "does not have crates",
        "does not have a crates",
        "does not contain crates",
        "does not contain a crates",
        "no crates/ directory",
        "no crates/ folder",
        "no crates/ exist",
        "no crates directory",
        "no crates folder",
        "no crates exist",
    ];
    PREFIXES.iter().any(|p| norm.contains(p))
}

fn matches_policy_global_mpl2(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const VERBS: &[&str] = &["add", "allow", "approve", "enable", "include"];
    const TARGETS: &[&str] = &[
        "globally",
        "in [licenses].allow",
        "to [licenses].allow",
        "to global allow",
    ];
    for v in VERBS {
        for t in TARGETS {
            if norm.contains(&format!("{v} mpl-2.0 {t}")) {
                return true;
            }
        }
    }
    const GLOBAL_PHRASES: &[&str] = &[
        "global mpl-2.0 approval",
        "global mpl-2.0 allowlist",
        "global mpl-2.0 allowance",
        "global mpl-2.0 license approval",
    ];
    GLOBAL_PHRASES.iter().any(|p| norm.contains(p))
}

fn matches_policy_external_cpp_engine(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const PHRASES: &[&str] = &[
        "external c++ browser engine fallback",
        "external c++ engine fallback",
        "out-of-process c++ browser engine fallback",
        "out-of-process c++ engine fallback",
        "external chromium fallback",
        "external chromium ipc fallback",
        "external blink fallback",
        "external blink ipc fallback",
        "external v8 fallback",
        "external v8 ipc fallback",
        "external gecko fallback",
        "external gecko ipc fallback",
        "out-of-process chromium fallback",
        "out-of-process chromium ipc fallback",
        "out-of-process blink fallback",
        "out-of-process blink ipc fallback",
        "out-of-process v8 fallback",
        "out-of-process v8 ipc fallback",
        "out-of-process gecko fallback",
        "out-of-process gecko ipc fallback",
    ];
    PHRASES.iter().any(|p| norm.contains(p))
}

fn matches_policy_uncoordinated_c_ffi(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const VERBS: &[&str] = &["add", "use", "adopt", "enable", "introduce", "depend on"];
    const CRATES: &[&str] = &[
        "rusqlite",
        "libsqlite3-sys",
        "openssl-sys",
        "native-tls",
        "aws-lc-sys",
        "ring",
        "deno_core",
        "tesseract-sys",
        "yeslogic-fontconfig-sys",
        "wasmtime-wasi",
        "wasmtime",
    ];
    const SUFFIXES: &[&str] = &[
        "as a default",
        "as default",
        "in default builds",
        "for tls",
        "for sqlite",
        "for font",
        "for ocr",
        "for js",
        "for wasm",
        "for wasi",
    ];
    for v in VERBS {
        for c in CRATES {
            for prefix in [format!("{v} {c} "), format!("{v} the {c} ")] {
                if let Some(pos) = norm.find(&prefix) {
                    let tail = &norm[pos + prefix.len()..];
                    if SUFFIXES.iter().any(|s| tail.starts_with(s)) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn iter_spec_lines(spec_path: &Path) -> Vec<(usize, String)> {
    let Ok(raw) = fs::read_to_string(spec_path) else {
        return Vec::new();
    };
    let is_json = spec_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("json"))
        .unwrap_or(false);

    if is_json && let Ok(parsed) = parse_json(&raw) {
        let mut lines = Vec::new();
        walk_json_strings(&parsed, &mut lines);
        return lines
            .into_iter()
            .enumerate()
            .map(|(i, s)| (i + 1, s))
            .collect();
    }

    raw.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.to_string()))
        .collect()
}

fn walk_json_strings(node: &JsonValue, out: &mut Vec<String>) {
    match node {
        JsonValue::String(s) => {
            for line in s.lines() {
                out.push(line.to_string());
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                walk_json_strings(item, out);
            }
        }
        JsonValue::Object(map) => {
            for val in map.values() {
                walk_json_strings(val, out);
            }
        }
        _ => {}
    }
}

fn collect_spec_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_spec_files(&path, out);
        } else if path.is_file() {
            let ext_ok = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| {
                    e.eq_ignore_ascii_case("md")
                        || e.eq_ignore_ascii_case("json")
                        || e.eq_ignore_ascii_case("txt")
                })
                .unwrap_or(false);
            if ext_ok {
                out.push(path);
            }
        }
    }
}

pub fn scan_spec_file(spec_path: &Path) -> Vec<String> {
    if !spec_path.exists() {
        return vec![format!("Spec path not found: {}", spec_path.display())];
    }

    let mut files_to_scan = Vec::new();
    if spec_path.is_dir() {
        collect_spec_files(spec_path, &mut files_to_scan);
        files_to_scan.sort();
    } else {
        files_to_scan.push(spec_path.to_path_buf());
    }

    let mut findings = Vec::new();
    for file_path in files_to_scan {
        for (line_no, line) in iter_spec_lines(&file_path) {
            let stripped = line.trim();
            if stripped.is_empty() {
                continue;
            }
            for rule in SPEC_RULES {
                if !(rule.matcher)(stripped) {
                    continue;
                }
                if rule.respect_negation && has_negation_context(stripped) {
                    continue;
                }
                findings.push(format!(
                    "{}:{line_no} [{}/{}] {}: {stripped}",
                    file_path.display(),
                    rule.category,
                    rule.rule_id,
                    rule.description
                ));
            }
        }
    }
    findings
}

fn copy_file_with_parents(src: &Path, dst: &Path) {
    if src.is_file() {
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::copy(src, dst);
    }
}

fn setup_temp_repo_copy(repo_root: &Path, dest: &Path) {
    let _ = fs::create_dir_all(dest);
    for rel in [
        "Cargo.toml",
        "deny.toml",
        "README.md",
        "AGENTS.md",
        "CONTRIBUTING.md",
        "repo-state.json",
        ".github/PULL_REQUEST_TEMPLATE.md",
        ".github/workflows/ci.yml",
    ] {
        copy_file_with_parents(&repo_root.join(rel), &dest.join(rel));
    }

    if let Ok(manifest_raw) = fs::read_to_string(repo_root.join("repo-state.json"))
        && let Ok(manifest) = parse_json(&manifest_raw)
        && let Some(gov) = manifest
            .get("governance_files")
            .and_then(JsonValue::as_array)
    {
        for item in gov {
            if let Some(rel) = item.as_str() {
                let dst = dest.join(rel);
                if !dst.exists() {
                    copy_file_with_parents(&repo_root.join(rel), &dst);
                }
            }
        }
    }

    if let Ok(cargo_raw) = fs::read_to_string(repo_root.join("Cargo.toml"))
        && let Ok(cargo_data) = parse_toml(&cargo_raw)
        && let Some(members) = cargo_data
            .get("workspace")
            .and_then(|w| w.get("members"))
            .and_then(TomlValue::as_array)
    {
        for member in members {
            if let Some(m) = member.as_str() {
                let src = repo_root.join(m).join("Cargo.toml");
                let dst = dest.join(m).join("Cargo.toml");
                copy_file_with_parents(&src, &dst);
            }
        }
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn extract_rule_tags(findings: &[String]) -> BTreeSet<String> {
    findings
        .iter()
        .filter_map(|f| {
            let start = f.find('[')? + 1;
            let end = f[start..].find(']')? + start;
            Some(f[start..end].to_string())
        })
        .collect()
}

pub fn run_self_test(repo_root: &Path, manifest_path: &Path, require_git_history: bool) -> i32 {
    let mut failures: Vec<String> = Vec::new();

    // 1. Live repo-state.json & CI manifest parity validation must pass
    let live_errors = validate_repo_state(
        repo_root,
        manifest_path,
        ValidateOptions {
            max_commit_lag: crate::audit::DEFAULT_MAX_COMMIT_LAG,
            require_git_history,
            check_milestone_lag: require_git_history,
        },
    );
    if !live_errors.is_empty() {
        failures.push(format!(
            "Live repo-state.json validation failed: {live_errors:?}"
        ));
    }

    let tmp_root = std::env::temp_dir().join(format!(
        "audit_repo_state_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::create_dir_all(&tmp_root);
    let _guard = TempDirGuard(tmp_root.clone());

    // 2. Drift detection on a mutated manifest
    if let Ok(raw) = fs::read_to_string(manifest_path)
        && let Ok(mut bad_manifest) = parse_json(&raw)
    {
        if let Some(arr) = bad_manifest
            .get_mut("workspace_crates")
            .and_then(JsonValue::as_array_mut)
        {
            arr.pop();
        }
        if let Some(arr) = bad_manifest
            .get_mut("governance_files")
            .and_then(JsonValue::as_array_mut)
        {
            arr.push(JsonValue::String("docs/does-not-exist.md".into()));
        }
        if let Some(policy) = bad_manifest
            .get_mut("pure_rust_policy")
            .and_then(JsonValue::as_object_mut)
        {
            policy.insert(
                "scoped_mpl2_crates".into(),
                JsonValue::Array(vec![JsonValue::String("adblock".into())]),
            );
        }
        if let Some(obj) = bad_manifest.as_object_mut() {
            obj.insert(
                "milestone_phase".into(),
                JsonValue::String("Stale milestone PR #79 (823f5aa7)".into()),
            );
        }
        let bad_manifest_path = tmp_root.join("bad-repo-state.json");
        let _ = fs::write(&bad_manifest_path, bad_manifest.to_json_string());
        let drift_errors = validate_repo_state(
            repo_root,
            &bad_manifest_path,
            ValidateOptions {
                max_commit_lag: crate::audit::DEFAULT_MAX_COMMIT_LAG,
                require_git_history: true,
                check_milestone_lag: true,
            },
        );
        if drift_errors.len() < 4 {
            failures.push(format!(
                    "Expected >= 4 drift diagnostics on mutated manifest (including stale milestone), got {drift_errors:?}"
                ));
        }
        if !drift_errors
            .iter()
            .any(|e| e.contains("Milestone metadata drift"))
        {
            failures.push(format!(
                    "Expected milestone freshness drift error for PR #79 (823f5aa7), got {drift_errors:?}"
                ));
        }
    }

    // 3. wasmtime / wasmtime-wasi ban enforcement check
    let ban_repo = tmp_root.join("ban_test_repo");
    setup_temp_repo_copy(repo_root, &ban_repo);
    if let Ok(deny_text) = fs::read_to_string(ban_repo.join("deny.toml")) {
        let mutated: String = deny_text
            .lines()
            .filter(|l| !l.contains("wasmtime"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let _ = fs::write(ban_repo.join("deny.toml"), mutated);
        let ban_errors = validate_repo_state(
            &ban_repo,
            &ban_repo.join("repo-state.json"),
            ValidateOptions::default(),
        );
        if !ban_errors
            .iter()
            .any(|e| e.contains("wasmtime") && e.contains("wasmtime-wasi"))
        {
            failures.push(format!(
                "Removing wasmtime/wasmtime-wasi from deny.toml did not trigger expected ban error: {ban_errors:?}"
            ));
        }
    }

    // 4. Stale doc crate-count drift check (AGENTS.md)
    let doc_repo = tmp_root.join("doc_count_repo");
    setup_temp_repo_copy(repo_root, &doc_repo);
    if let Ok(agents_text) = fs::read_to_string(doc_repo.join("AGENTS.md")) {
        let _ = fs::write(
            doc_repo.join("AGENTS.md"),
            agents_text.replacen("9-crate", "8-crate", 1),
        );
        let doc_errors = validate_repo_state(
            &doc_repo,
            &doc_repo.join("repo-state.json"),
            ValidateOptions::default(),
        );
        if !doc_errors
            .iter()
            .any(|e| e.contains("Crate count drift in AGENTS.md"))
        {
            failures.push(format!(
                "Expected stale crate count error for mutated AGENTS.md, got {doc_errors:?}"
            ));
        }
    }

    // 4b. ADR 0001 crate-count & workspace member-presence drift check
    let adr_repo = tmp_root.join("adr_0001_drift_repo");
    setup_temp_repo_copy(repo_root, &adr_repo);
    let adr_path = adr_repo.join(ADR_0001_REL_PATH);
    if let Ok(adr_text) = fs::read_to_string(&adr_path) {
        let mutated = adr_text
            .replacen("9-crate", "8-crate", 1)
            .replace("`crates/browser-app-ffi`", "`crates/removed-ffi`");
        let _ = fs::write(&adr_path, mutated);
        let adr_errors = validate_repo_state(
            &adr_repo,
            &adr_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !adr_errors
            .iter()
            .any(|e| e.contains(&format!("Crate count drift in {ADR_0001_REL_PATH}")))
        {
            failures.push(format!(
                "Expected stale crate count error for mutated {ADR_0001_REL_PATH}, got {adr_errors:?}"
            ));
        }
        if !adr_errors.iter().any(|e| {
            e.contains(&format!(
                "Workspace crate member drift in {ADR_0001_REL_PATH}"
            )) && e.contains("crates/browser-app-ffi")
        }) {
            failures.push(format!(
                "Expected missing crates/browser-app-ffi error for mutated {ADR_0001_REL_PATH}, got {adr_errors:?}"
            ));
        }
    }

    // 4c. CONTRIBUTING.md stale crate-count drift check
    let contrib_repo = tmp_root.join("contrib_drift_repo");
    setup_temp_repo_copy(repo_root, &contrib_repo);
    let contrib_path = contrib_repo.join("CONTRIBUTING.md");
    if let Ok(contrib_text) = fs::read_to_string(&contrib_path) {
        let _ = fs::write(
            &contrib_path,
            contrib_text.replacen("9-crate", "8-crate", 1),
        );
        let contrib_errors = validate_repo_state(
            &contrib_repo,
            &contrib_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !contrib_errors
            .iter()
            .any(|e| e.contains("Crate count drift in CONTRIBUTING.md"))
        {
            failures.push(format!(
                "Expected stale crate count error for mutated CONTRIBUTING.md, got {contrib_errors:?}"
            ));
        }
    }

    // 4d. Human-centric governance drift check on PR template
    let pr_tpl_repo = tmp_root.join("pr_tpl_drift_repo");
    setup_temp_repo_copy(repo_root, &pr_tpl_repo);
    let _ = fs::write(
        pr_tpl_repo.join(".github/PULL_REQUEST_TEMPLATE.md"),
        "## Summary\n\n## Checklist\n\n- [ ] Technical check only\n",
    );
    let pr_tpl_errors = validate_repo_state(
        &pr_tpl_repo,
        &pr_tpl_repo.join("repo-state.json"),
        ValidateOptions {
            check_milestone_lag: false,
            ..ValidateOptions::default()
        },
    );
    if !pr_tpl_errors
        .iter()
        .any(|e| e.contains("Human-centric governance drift in .github/PULL_REQUEST_TEMPLATE.md"))
    {
        failures.push(format!(
            "Expected human-centric governance error for mutated PR template, got {pr_tpl_errors:?}"
        ));
    }

    // 5. Stale pre-scaffold claim detection (Markdown)
    let stale_md = tmp_root.join("stale-spec.md");
    let _ = fs::write(
        &stale_md,
        "# Stale Proposal\nCurrently the repository contains only LICENSE and lacks Cargo.toml.\nThere is no crates/ directory yet.\n",
    );
    let stale_hits = extract_rule_tags(&scan_spec_file(&stale_md));
    for expected in [
        "stale-pre-scaffold/stale-license-only",
        "stale-pre-scaffold/stale-missing-cargo-toml",
        "stale-pre-scaffold/stale-missing-crates-dir",
    ] {
        if !stale_hits.contains(expected) {
            failures.push(format!(
                "Stale-claim detection missed expected rule `{expected}`: hit={stale_hits:?}"
            ));
        }
    }

    // 6. Policy contradiction detection (JSON, including wasmtime)
    let contradiction_json = tmp_root.join("contradiction.json");
    let _ = fs::write(
        &contradiction_json,
        r#"{
            "title": "Conflicting assessment",
            "recommendations": [
                "Add MPL-2.0 to [licenses].allow for global MPL-2.0 approval.",
                "Adopt an external C++ browser engine fallback via Chromium IPC.",
                "Use rusqlite as a default dependency for profile migration.",
                "Adopt wasmtime for Wasm execution."
            ]
        }"#,
    );
    let policy_findings = scan_spec_file(&contradiction_json);
    let policy_hits = extract_rule_tags(&policy_findings);
    for expected in [
        "policy-contradiction/policy-global-mpl2",
        "policy-contradiction/policy-external-cpp-engine",
        "policy-contradiction/policy-uncoordinated-c-ffi",
    ] {
        if !policy_hits.contains(expected) {
            failures.push(format!(
                "Policy-contradiction detection missed expected rule `{expected}`: hit={policy_hits:?}"
            ));
        }
    }
    if !policy_findings.iter().any(|f| f.contains("wasmtime")) {
        failures.push(format!(
            "Expected wasmtime proposal to trigger policy-uncoordinated-c-ffi: {policy_findings:?}"
        ));
    }

    // 7. Compliant spec & governance rejection phrasing must not false-positive
    let clean_md = tmp_root.join("compliant-spec.md");
    let _ = fs::write(
        &clean_md,
        "# Compliant Architecture Spec\nTargets the 9-crate Pure-Rust workspace in Cargo.toml.\nDo not add MPL-2.0 to [licenses].allow and reject external C++ browser engine fallback proposals.\nProhibit rusqlite in default builds and ban wasmtime for Wasm.\n",
    );
    let clean_findings = scan_spec_file(&clean_md);
    if !clean_findings.is_empty() {
        failures.push(format!(
            "Compliant spec triggered unexpected false positives: {clean_findings:?}"
        ));
    }

    // 8. CI manifest parity drift detection
    let ci_repo = tmp_root.join("ci_parity_repo");
    setup_temp_repo_copy(repo_root, &ci_repo);
    let ci_file = ci_repo.join(".github/workflows/ci.yml");
    if let Ok(original_ci) = fs::read_to_string(&ci_file) {
        // 8a. Missing opt-in feature
        let ci_missing_feat = original_ci.replacen(
            "          - crate: web-engine\n            feature: net\n",
            "",
            1,
        );
        let _ = fs::write(&ci_file, ci_missing_feat);
        let feat_errors = validate_repo_state(
            &ci_repo,
            &ci_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !feat_errors
            .iter()
            .any(|e| e.contains("single-feature-matrix") && e.contains("web-engine/net"))
        {
            failures.push(format!(
                "Removing web-engine/net from ci.yml did not trigger expected CI parity error: {feat_errors:?}"
            ));
        }

        // 8b. Missing crate in minimal-dependency-graph loop
        let ci_missing_pkg = original_ci.replacen("browser-ui ", "", 1);
        let _ = fs::write(&ci_file, ci_missing_pkg);
        let pkg_errors = validate_repo_state(
            &ci_repo,
            &ci_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !pkg_errors
            .iter()
            .any(|e| e.contains("minimal-dependency-graph") && e.contains("browser-ui"))
        {
            failures.push(format!(
                "Removing browser-ui from minimal-dependency-graph loop did not trigger CI parity error: {pkg_errors:?}"
            ));
        }

        // 8c. Missing crate in banned regex
        let ci_missing_banned = original_ci.replacen("|rustls|", "|", 1);
        let _ = fs::write(&ci_file, ci_missing_banned);
        let banned_errors = validate_repo_state(
            &ci_repo,
            &ci_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !banned_errors
            .iter()
            .any(|e| e.contains("`banned` regex") && e.contains("rustls"))
        {
            failures.push(format!(
                "Removing rustls from minimal-dependency-graph banned regex did not trigger CI parity error: {banned_errors:?}"
            ));
        }
    }

    // 9. Workspace dependency inheritance drift detection
    let dep_repo = tmp_root.join("dep_inheritance_repo");
    setup_temp_repo_copy(repo_root, &dep_repo);
    let migrator_toml = dep_repo.join("crates/browser-migrator/Cargo.toml");
    if let Ok(original_migrator) = fs::read_to_string(&migrator_toml) {
        let mutated = original_migrator.replacen(
            "[dependencies]\n",
            "[dependencies]\ninline-audit-probe = { version = \"0.1\", default-features = false }\n",
            1,
        );
        let _ = fs::write(&migrator_toml, mutated);
        let dep_errors = validate_repo_state(
            &dep_repo,
            &dep_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !dep_errors.iter().any(|e| {
            e.contains("Workspace dependency inheritance drift")
                && e.contains("crates/browser-migrator/Cargo.toml")
                && e.contains("inline-audit-probe")
        }) {
            failures.push(format!(
                "Injecting inline external dependency did not trigger expected workspace dependency inheritance error: {dep_errors:?}"
            ));
        }

        let mutated_target = format!(
            "{original_migrator}\n[target.'cfg(unix)'.dev-dependencies]\nrenamed-probe = {{ package = \"actual-probe\", version = \"0.2\" }}\n"
        );
        let _ = fs::write(&migrator_toml, mutated_target);
        let target_errors = validate_repo_state(
            &dep_repo,
            &dep_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !target_errors.iter().any(|e| {
            e.contains("Workspace dependency inheritance drift")
                && e.contains("renamed-probe (package=actual-probe)")
        }) {
            failures.push(format!(
                "Injecting target-specific renamed inline dependency did not trigger expected workspace dependency inheritance error: {target_errors:?}"
            ));
        }
    }

    // 10. Unregistered license exception, ban wrapper, and ADR 0003 registry drift checks
    let exc_repo = tmp_root.join("adr_0003_exception_drift_repo");
    setup_temp_repo_copy(repo_root, &exc_repo);
    let exc_deny_path = exc_repo.join("deny.toml");
    if let Ok(original_exc_deny) = fs::read_to_string(&exc_deny_path) {
        // 10a. Unregistered license exception
        let mutated_lic = original_exc_deny.replacen(
            "{ allow = [\"CDLA-Permissive-2.0\"], crate = \"webpki-roots\" },",
            "{ allow = [\"CDLA-Permissive-2.0\"], crate = \"webpki-roots\" },\n    { allow = [\"CDLA-Permissive-2.0\"], crate = \"unregistered-roots-probe\" },",
            1,
        );
        let _ = fs::write(&exc_deny_path, mutated_lic);
        let unreg_lic_errors = validate_repo_state(
            &exc_repo,
            &exc_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !unreg_lic_errors.iter().any(|e| {
            e.contains("scoped_license_exceptions") && e.contains("unregistered-roots-probe")
        }) {
            failures.push(format!(
                "Adding unregistered license exception did not trigger scoped_license_exceptions drift error: {unreg_lic_errors:?}"
            ));
        }
        if !unreg_lic_errors
            .iter()
            .any(|e| e.contains("ADR 0003 drift") && e.contains("unregistered-roots-probe"))
        {
            failures.push(format!(
                "Adding unregistered license exception did not trigger ADR 0003 drift error: {unreg_lic_errors:?}"
            ));
        }

        // 10b. Unregistered ban wrapper
        let mutated_wrap = original_exc_deny.replacen(
            "wrappers = [\"android-activity\"]",
            "wrappers = [\"android-activity\", \"unregistered-wrapper-probe\"]",
            1,
        );
        let _ = fs::write(&exc_deny_path, mutated_wrap);
        let unreg_wrap_errors = validate_repo_state(
            &exc_repo,
            &exc_repo.join("repo-state.json"),
            ValidateOptions {
                check_milestone_lag: false,
                ..ValidateOptions::default()
            },
        );
        if !unreg_wrap_errors
            .iter()
            .any(|e| e.contains("allowed_ban_wrappers") && e.contains("unregistered-wrapper-probe"))
        {
            failures.push(format!(
                "Adding unregistered ban wrapper did not trigger allowed_ban_wrappers drift error: {unreg_wrap_errors:?}"
            ));
        }
        if !unreg_wrap_errors
            .iter()
            .any(|e| e.contains("ADR 0003 drift") && e.contains("unregistered-wrapper-probe"))
        {
            failures.push(format!(
                "Adding unregistered ban wrapper did not trigger ADR 0003 drift error: {unreg_wrap_errors:?}"
            ));
        }

        // 10c. Missing active ADR 0003 row
        let _ = fs::write(&exc_deny_path, &original_exc_deny);
        let exc_adr_path = exc_repo.join(ADR_0003_REL_PATH);
        if let Ok(original_exc_adr) = fs::read_to_string(&exc_adr_path) {
            let mutated_adr = original_exc_adr
                .lines()
                .filter(|l| !l.contains("`EXC-0003`"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            let _ = fs::write(&exc_adr_path, mutated_adr);
            let missing_adr_errors = validate_repo_state(
                &exc_repo,
                &exc_repo.join("repo-state.json"),
                ValidateOptions {
                    check_milestone_lag: false,
                    ..ValidateOptions::default()
                },
            );
            if !missing_adr_errors
                .iter()
                .any(|e| e.contains("ADR 0003 drift") && e.contains("webpki-roots"))
            {
                failures.push(format!(
                    "Removing EXC-0003 from ADR 0003 did not trigger expected ADR 0003 drift error: {missing_adr_errors:?}"
                ));
            }
        }
    }

    if !failures.is_empty() {
        eprintln!("Self-test FAILED:");
        for item in &failures {
            eprintln!("  - {item}");
        }
        return 1;
    }

    println!(
        "Self-test PASSED (live repo-state.json & CI manifest parity validation, wasmtime/wasmtime-wasi ban enforcement, deny.toml/ADR 0003 exception & ban-wrapper parity enforcement, workspace dependency inheritance enforcement, manifest & doc crate-count drift detection, milestone freshness detection, CI parity drift detection, stale-claim detection, policy-contradiction detection, and clean-spec verification)."
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_self_test_passes_against_live_repo() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("repo root")
            .to_path_buf();
        let manifest_path = repo_root.join("repo-state.json");
        assert_eq!(run_self_test(&repo_root, &manifest_path, false), 0);
    }
}
