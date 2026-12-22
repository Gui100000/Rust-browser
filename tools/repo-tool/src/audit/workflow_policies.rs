//! Workflow job timeout, least-privilege permission, release cache-isolation,
//! and dual offline/preview-net FFI SBOM release lane policies.

use std::collections::BTreeMap;

use super::templates::{leading_spaces, parse_yaml_kv, strip_yaml_inline_comment_and_unquote};
use super::workflows::{
    extract_uses_ref, is_run_block_start, parse_feature_set, strip_list_item_prefix,
};

pub(super) fn parse_job_header_key(raw_line: &str) -> Option<&str> {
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

pub(super) fn check_workflow_job_timeouts(rel_path: &str, text: &str, errors: &mut Vec<String>) {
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

pub(super) fn iter_non_block_raw_lines(text: &str) -> Vec<(usize, &str)> {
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

pub(super) fn check_workflow_top_level_read_only_permissions(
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

pub(super) fn check_release_publish_only_contents_write(
    rel_path: &str,
    text: &str,
    errors: &mut Vec<String>,
) {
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

pub(super) fn parse_step_uses_and_with(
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

pub(super) fn check_release_workflow_caches_disabled(
    rel_path: &str,
    text: &str,
    errors: &mut Vec<String>,
) {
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
const OFFLINE_FORBIDDEN_UNAUDITED_TLS_CRATES: &[&str] =
    &["rustls-rustcrypto", "rustls-pq-rustcrypto"];

pub(super) fn check_release_dual_ffi_sboms(rel_path: &str, text: &str, errors: &mut Vec<String>) {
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
            for banned in OFFLINE_FORBIDDEN_UNAUDITED_TLS_CRATES {
                if !forbidden.contains(*banned) {
                    errors.push(format!(
                        "{rel_path}:{lineno}: offline/production SBOM `{sbom_path}` must forbid `{banned}` in `forbidden-crates` (ADR 0005)."
                    ));
                }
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

pub(super) fn check_pr_automation_cargo_serialization_gate(
    rel_path: &str,
    text: &str,
    errors: &mut Vec<String>,
) {
    if !text.lines().any(|line| line.trim_end_matches('\r') == "concurrency:") {
        errors.push(format!(
            "{rel_path}: missing top-level `concurrency:` guardrail (PR #367)."
        ));
    }

    for (needle, desc) in [
        ("Cargo\\.toml", "Cargo.toml manifest detection"),
        ("Cargo\\.lock", "Cargo.lock detection"),
        ("deny\\.toml", "deny.toml detection"),
        ("cargo-lock-queue", "`cargo-lock-queue` queue label"),
        ("hot-surface:cargo-manifests", "`hot-surface:cargo-manifests` surface gate"),
        ("autoMergeRequest", "single active auto-merge holder check"),
        ("auto-merge-sweep:", "`auto-merge-sweep` closed/merged queue re-evaluation job"),
    ] {
        if !text.contains(needle) {
            errors.push(format!(
                "{rel_path}: Cargo PR serialization gate is missing {desc} (`{needle}`)."
            ));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PermissionLevel {
    None,
    Read,
    Write,
}

impl PermissionLevel {
    fn parse(raw: &str) -> Option<Self> {
        if raw.eq_ignore_ascii_case("none") {
            Some(Self::None)
        } else if raw.eq_ignore_ascii_case("read") {
            Some(Self::Read)
        } else if raw.eq_ignore_ascii_case("write") {
            Some(Self::Write)
        } else {
            None
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WorkflowPermissions {
    ReadAll,
    WriteAll,
    Scoped(BTreeMap<String, PermissionLevel>),
}

impl WorkflowPermissions {
    fn empty() -> Self {
        Self::Scoped(BTreeMap::new())
    }

    fn level_for(&self, scope: &str) -> PermissionLevel {
        match self {
            Self::WriteAll => PermissionLevel::Write,
            Self::ReadAll => PermissionLevel::Read,
            Self::Scoped(map) => map.get(scope).copied().unwrap_or(PermissionLevel::None),
        }
    }
}

#[derive(Debug, Default)]
struct RequiredPermissions {
    all_min_level: Option<PermissionLevel>,
    scopes: BTreeMap<String, PermissionLevel>,
}

impl RequiredPermissions {
    fn merge(&mut self, perms: &WorkflowPermissions) {
        match perms {
            WorkflowPermissions::ReadAll => {
                self.all_min_level = Some(
                    self.all_min_level
                        .map_or(PermissionLevel::Read, |cur| cur.max(PermissionLevel::Read)),
                );
            }
            WorkflowPermissions::WriteAll => {
                self.all_min_level = Some(PermissionLevel::Write);
            }
            WorkflowPermissions::Scoped(map) => {
                for (scope, &level) in map {
                    if level > PermissionLevel::None {
                        self.scopes
                            .entry(scope.clone())
                            .and_modify(|cur| *cur = (*cur).max(level))
                            .or_insert(level);
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedJobPermissions {
    name: String,
    permissions: Option<WorkflowPermissions>,
    local_workflow_call: Option<(usize, String)>,
}

#[derive(Debug, Default)]
struct ParsedWorkflowPermissions {
    top_level: Option<WorkflowPermissions>,
    jobs: Vec<ParsedJobPermissions>,
}

fn parse_inline_permissions(inline_val: &str) -> Option<WorkflowPermissions> {
    if inline_val.eq_ignore_ascii_case("read-all") {
        return Some(WorkflowPermissions::ReadAll);
    }
    if inline_val.eq_ignore_ascii_case("write-all") {
        return Some(WorkflowPermissions::WriteAll);
    }
    if let Some(inner) = inline_val
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
    {
        let mut map = BTreeMap::new();
        for entry in inner.split(',') {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((scope, val)) = parse_yaml_kv(trimmed) {
                let level_raw = strip_yaml_inline_comment_and_unquote(val);
                if let Some(level) = PermissionLevel::parse(&level_raw) {
                    map.insert(scope.to_ascii_lowercase(), level);
                }
            }
        }
        return Some(WorkflowPermissions::Scoped(map));
    }
    None
}

fn parse_workflow_permissions_summary(text: &str) -> ParsedWorkflowPermissions {
    let mut summary = ParsedWorkflowPermissions::default();
    let mut in_top_permissions = false;
    let mut in_jobs = false;
    let mut in_job_permissions = false;
    let mut job_permissions_indent = 0usize;

    for (lineno, raw_line) in iter_non_block_raw_lines(text) {
        let indent = leading_spaces(raw_line);
        let trimmed = raw_line.trim();

        if indent == 0 {
            in_top_permissions = false;
            in_job_permissions = false;
            if let Some((key, val)) = parse_yaml_kv(raw_line) {
                let inline_val = strip_yaml_inline_comment_and_unquote(val);
                if key == "permissions" {
                    if inline_val.is_empty() {
                        summary.top_level = Some(WorkflowPermissions::empty());
                        in_top_permissions = true;
                    } else if let Some(parsed) = parse_inline_permissions(&inline_val) {
                        summary.top_level = Some(parsed);
                    }
                    in_jobs = false;
                } else {
                    in_jobs = key == "jobs" && inline_val.is_empty();
                }
            } else {
                in_jobs = false;
            }
            continue;
        }

        if in_top_permissions {
            if let Some((scope, val)) = parse_yaml_kv(trimmed) {
                let level_raw = strip_yaml_inline_comment_and_unquote(val);
                if let Some(level) = PermissionLevel::parse(&level_raw)
                    && let Some(WorkflowPermissions::Scoped(map)) = summary.top_level.as_mut()
                {
                    map.insert(scope.to_ascii_lowercase(), level);
                }
            }
            continue;
        }

        if !in_jobs {
            continue;
        }

        if let Some(job_name) = parse_job_header_key(raw_line) {
            in_job_permissions = false;
            summary.jobs.push(ParsedJobPermissions {
                name: job_name.to_string(),
                permissions: None,
                local_workflow_call: None,
            });
            continue;
        }

        let Some(current_job) = summary.jobs.last_mut() else {
            continue;
        };

        if in_job_permissions && indent <= job_permissions_indent {
            in_job_permissions = false;
        }

        if in_job_permissions {
            if let Some((scope, val)) = parse_yaml_kv(trimmed) {
                let level_raw = strip_yaml_inline_comment_and_unquote(val);
                if let Some(level) = PermissionLevel::parse(&level_raw)
                    && let Some(WorkflowPermissions::Scoped(map)) = current_job.permissions.as_mut()
                {
                    map.insert(scope.to_ascii_lowercase(), level);
                }
            }
            continue;
        }

        if indent == 4 {
            if let Some((key, val)) = parse_yaml_kv(trimmed)
                && key == "permissions"
            {
                let inline_val = strip_yaml_inline_comment_and_unquote(val);
                if inline_val.is_empty() {
                    current_job.permissions = Some(WorkflowPermissions::empty());
                    in_job_permissions = true;
                    job_permissions_indent = indent;
                } else if let Some(parsed) = parse_inline_permissions(&inline_val) {
                    current_job.permissions = Some(parsed);
                }
                continue;
            }

            if let Some(uses_ref) = extract_uses_ref(trimmed)
                && let Some(rest) = uses_ref.strip_prefix("./.github/workflows/")
            {
                let callee_name = rest.split('@').next().unwrap_or(rest);
                if !callee_name.is_empty() {
                    current_job.local_workflow_call = Some((lineno, callee_name.to_string()));
                }
            }
        }
    }

    summary
}

pub(super) fn check_reusable_workflow_permission_parity(
    workflow_texts: &BTreeMap<String, String>,
    errors: &mut Vec<String>,
) {
    let parsed: BTreeMap<&str, ParsedWorkflowPermissions> = workflow_texts
        .iter()
        .map(|(name, text)| (name.as_str(), parse_workflow_permissions_summary(text)))
        .collect();

    for (caller_name, caller_wf) in &parsed {
        let caller_rel = format!(".github/workflows/{caller_name}");
        let caller_top = caller_wf
            .top_level
            .clone()
            .unwrap_or_else(WorkflowPermissions::empty);

        for job in &caller_wf.jobs {
            let Some((lineno, callee_name)) = &job.local_workflow_call else {
                continue;
            };
            let callee_rel = format!(".github/workflows/{callee_name}");
            let Some(callee_wf) = parsed.get(callee_name.as_str()) else {
                errors.push(format!(
                    "{caller_rel}:{lineno}: caller job `{}` references missing local reusable workflow `{callee_rel}`.",
                    job.name
                ));
                continue;
            };

            let caller_effective = job.permissions.as_ref().unwrap_or(&caller_top);
            let mut required = RequiredPermissions::default();
            if let Some(callee_top) = &callee_wf.top_level {
                required.merge(callee_top);
            }
            for callee_job in &callee_wf.jobs {
                if let Some(callee_job_perms) = &callee_job.permissions {
                    required.merge(callee_job_perms);
                }
            }

            if let Some(all_min) = required.all_min_level {
                let satisfied = match all_min {
                    PermissionLevel::None => true,
                    PermissionLevel::Read => matches!(
                        caller_effective,
                        WorkflowPermissions::ReadAll | WorkflowPermissions::WriteAll
                    ),
                    PermissionLevel::Write => {
                        matches!(caller_effective, WorkflowPermissions::WriteAll)
                    }
                };
                if !satisfied {
                    let needed = if all_min == PermissionLevel::Write {
                        "write-all"
                    } else {
                        "read-all"
                    };
                    errors.push(format!(
                        "{caller_rel}:{lineno}: caller job `{}` invokes `{callee_rel}`, which requires `permissions: {needed}`, but the caller does not grant `{needed}`.",
                        job.name
                    ));
                }
            }

            for (scope, &req_level) in &required.scopes {
                let granted = caller_effective.level_for(scope);
                if granted < req_level {
                    errors.push(format!(
                        "{caller_rel}:{lineno}: caller job `{}` invokes `{callee_rel}`, which requires `{scope}: {}`, but caller only grants `{scope}: {}`.",
                        job.name,
                        req_level.as_str(),
                        granted.as_str()
                    ));
                }
            }
        }
    }
}
