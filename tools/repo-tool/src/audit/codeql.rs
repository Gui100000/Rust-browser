//! CodeQL workflow and `codeql-config.yml` SAST policy checks plus workflow policy self-tests.

use std::collections::{BTreeMap, BTreeSet};

use super::templates::{leading_spaces, parse_yaml_kv, strip_yaml_inline_comment_and_unquote};
use super::workflow_policies::{
    check_pr_automation_cargo_serialization_gate, check_release_dual_ffi_sboms,
    check_release_publish_only_contents_write, check_release_workflow_caches_disabled,
    check_workflow_top_level_read_only_permissions, iter_non_block_raw_lines, parse_job_header_key,
};
use super::workflows::{extract_uses_ref, strip_list_item_prefix};
use super::{CODEQL_CONFIG_REL_PATH, CODEQL_WORKFLOW_REL_PATH};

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

pub(super) fn check_codeql_workflow(rel_path: &str, text: &str, errors: &mut Vec<String>) {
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

pub(super) fn check_codeql_config(rel_path: &str, text: &str, errors: &mut Vec<String>) {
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

pub(super) fn run_workflow_policy_self_test() -> Result<(), String> {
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

    let mut release_pq_sbom_errors = Vec::new();
    check_release_dual_ffi_sboms(
        ".github/workflows/release.yml",
        "name: Release\njobs:\n  build:\n    steps:\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-offline.cdx.json\n          forbidden-crates: rustls-rustcrypto\n      - uses: ./.github/actions/generate-compliance-bundle\n        with:\n          sbom-path: dist/rust-browser-v1-ffi-preview-net.cdx.json\n          expected-crates: rustls\n          forbidden-crates: aws-lc-sys,ring,openssl-sys,native-tls\n      - run: echo android-arm64-apk-offline android-arm64-apk-preview-net\n",
        &mut release_pq_sbom_errors,
    );
    if !release_pq_sbom_errors
        .iter()
        .any(|e| e.contains("rustls-pq-rustcrypto"))
    {
        return Err(
            "failed to catch simulated missing `rustls-pq-rustcrypto` in release.yml offline SBOM forbidden-crates"
                .into(),
        );
    }

    let mut cargo_gate_errors = Vec::new();
    check_pr_automation_cargo_serialization_gate(
        ".github/workflows/pr-automation.yml",
        "name: PR Automation\njobs:\n  auto-merge:\n    steps:\n      - run: echo unserialized\n",
        &mut cargo_gate_errors,
    );
    if !cargo_gate_errors
        .iter()
        .any(|e| e.contains("cargo-lock-queue"))
    {
        return Err(
            "failed to catch simulated missing `cargo-lock-queue` Cargo PR serialization gate in pr-automation.yml"
                .into(),
        );
    }

    Ok(())
}
