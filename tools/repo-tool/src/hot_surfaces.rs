//! Pure-Rust (`std`-only) hot-surface lease registry validator, glob matcher,
//! `.github/labeler.yml` parity checker, and C-ABI symbol uniqueness gate.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use crate::json::{JsonValue, parse_json};

const EXPECTED_SCHEMA_VERSION: i64 = 1;
const DEFAULT_REGISTRY_REL: &str = "hot-surfaces.json";
const DEFAULT_HEADER_REL: &str = "crates/browser-app-ffi/include/browser_app_ffi.h";
const DEFAULT_LABELER_REL: &str = ".github/labeler.yml";

#[derive(Debug, Clone)]
pub struct CheckHotSurfaceOptions {
    pub repo_root: PathBuf,
    pub registry: Option<PathBuf>,
    pub header: Option<PathBuf>,
    pub changed_files: Vec<String>,
    pub changed_files_from: Option<PathBuf>,
    pub pr_number: Option<u64>,
    pub loop_id: Option<String>,
    pub check_labeler: bool,
    pub json_output: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseStatus {
    Available,
    Active,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceLease {
    pub status: LeaseStatus,
    pub owner_loop: Option<String>,
    pub pr_number: Option<u64>,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotSurfaceEntry {
    pub id: String,
    pub label: String,
    pub description: String,
    pub globs: Vec<String>,
    pub lease: SurfaceLease,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotSurfaceRegistry {
    pub schema_version: i64,
    pub supervisors: Vec<String>,
    pub surfaces: Vec<HotSurfaceEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedSurface {
    pub id: String,
    pub label: String,
    pub matched_files: Vec<String>,
    pub lease: SurfaceLease,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseConflict {
    pub surface_id: String,
    pub label: String,
    pub owner_loop: Option<String>,
    pub pr_number: Option<u64>,
    pub matched_files: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotSurfaceEvaluation {
    pub matched_surfaces: Vec<MatchedSurface>,
    pub conflicts: Vec<LeaseConflict>,
}

pub fn run_check_hotsurface(opts: CheckHotSurfaceOptions) -> i32 {
    let repo_root = fs::canonicalize(&opts.repo_root).unwrap_or(opts.repo_root);
    let registry_path = opts
        .registry
        .unwrap_or_else(|| repo_root.join(DEFAULT_REGISTRY_REL));
    let header_path = opts
        .header
        .unwrap_or_else(|| repo_root.join(DEFAULT_HEADER_REL));

    let mut errors = Vec::new();

    let registry_text = match fs::read_to_string(&registry_path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!(
                "ERROR: Unable to read hot-surface registry `{}`: {err}",
                registry_path.display()
            );
            return 1;
        }
    };

    let registry = match parse_registry(&registry_text) {
        Ok(reg) => reg,
        Err(reg_errors) => {
            for err in reg_errors {
                errors.push(err);
            }
            return report_failure(&errors, None, opts.json_output);
        }
    };

    if opts.check_labeler {
        let labeler_path = repo_root.join(DEFAULT_LABELER_REL);
        match fs::read_to_string(&labeler_path) {
            Ok(labeler_text) => {
                errors.extend(check_labeler_parity(&registry, &labeler_text));
            }
            Err(err) => {
                errors.push(format!(
                    "Unable to read `{}` for hot-surface label parity check: {err}",
                    labeler_path.display()
                ));
            }
        }
    }

    let c_abi_count = match fs::read_to_string(&header_path) {
        Ok(header_text) => match check_c_abi_header_uniqueness(&header_text) {
            Ok(count) => count,
            Err(header_errors) => {
                errors.extend(header_errors);
                0
            }
        },
        Err(err) => {
            errors.push(format!(
                "Unable to read C-ABI header `{}`: {err}",
                header_path.display()
            ));
            0
        }
    };

    let mut changed_files = opts.changed_files;
    if let Some(list_path) = opts.changed_files_from {
        match fs::read_to_string(&list_path) {
            Ok(content) => {
                for line in content.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        changed_files.push(trimmed.to_string());
                    }
                }
            }
            Err(err) => {
                errors.push(format!(
                    "Unable to read changed-files list `{}`: {err}",
                    list_path.display()
                ));
            }
        }
    }

    let evaluation = evaluate_changed_files(
        &registry,
        &changed_files,
        opts.pr_number,
        opts.loop_id.as_deref(),
    );
    for conflict in &evaluation.conflicts {
        errors.push(conflict.message.clone());
    }

    if !errors.is_empty() {
        return report_failure(&errors, Some(&evaluation), opts.json_output);
    }

    if opts.json_output {
        let payload = build_json_report(true, &registry, c_abi_count, &evaluation, &[]);
        println!("{}", payload.to_json_string_pretty());
    } else {
        println!(
            "Hot-surface check PASSED ({} registered surfaces, {} unique C-ABI functions, {} matched surface(s)).",
            registry.surfaces.len(),
            c_abi_count,
            evaluation.matched_surfaces.len()
        );
        for matched in &evaluation.matched_surfaces {
            println!(
                "  - {} ({}): {}",
                matched.id,
                matched.label,
                matched.matched_files.join(", ")
            );
        }
    }

    0
}

fn report_failure(
    errors: &[String],
    evaluation: Option<&HotSurfaceEvaluation>,
    json_output: bool,
) -> i32 {
    if json_output {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(false));
        root.insert(
            "errors".to_string(),
            JsonValue::Array(
                errors
                    .iter()
                    .map(|e| JsonValue::String(e.clone()))
                    .collect(),
            ),
        );
        if let Some(eval) = evaluation {
            root.insert(
                "conflicts".to_string(),
                JsonValue::Array(eval.conflicts.iter().map(conflict_to_json).collect()),
            );
        }
        println!("{}", JsonValue::Object(root).to_json_string_pretty());
    } else {
        eprintln!("ERROR: Hot-surface check FAILED:");
        for err in errors {
            eprintln!("  - {err}");
        }
    }
    1
}

fn build_json_report(
    ok: bool,
    registry: &HotSurfaceRegistry,
    c_abi_count: usize,
    evaluation: &HotSurfaceEvaluation,
    errors: &[String],
) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert("ok".to_string(), JsonValue::Bool(ok));
    root.insert(
        "surface_count".to_string(),
        JsonValue::Int(i64::try_from(registry.surfaces.len()).unwrap_or(0)),
    );
    root.insert(
        "c_abi_function_count".to_string(),
        JsonValue::Int(i64::try_from(c_abi_count).unwrap_or(0)),
    );
    root.insert(
        "matched_surfaces".to_string(),
        JsonValue::Array(
            evaluation
                .matched_surfaces
                .iter()
                .map(|m| {
                    let mut obj = BTreeMap::new();
                    obj.insert("id".to_string(), JsonValue::String(m.id.clone()));
                    obj.insert("label".to_string(), JsonValue::String(m.label.clone()));
                    obj.insert(
                        "matched_files".to_string(),
                        JsonValue::Array(
                            m.matched_files
                                .iter()
                                .map(|f| JsonValue::String(f.clone()))
                                .collect(),
                        ),
                    );
                    JsonValue::Object(obj)
                })
                .collect(),
        ),
    );
    root.insert(
        "conflicts".to_string(),
        JsonValue::Array(evaluation.conflicts.iter().map(conflict_to_json).collect()),
    );
    root.insert(
        "errors".to_string(),
        JsonValue::Array(
            errors
                .iter()
                .map(|e| JsonValue::String(e.clone()))
                .collect(),
        ),
    );
    JsonValue::Object(root)
}

fn conflict_to_json(conflict: &LeaseConflict) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        "surface_id".to_string(),
        JsonValue::String(conflict.surface_id.clone()),
    );
    obj.insert(
        "label".to_string(),
        JsonValue::String(conflict.label.clone()),
    );
    obj.insert(
        "owner_loop".to_string(),
        match &conflict.owner_loop {
            Some(owner) => JsonValue::String(owner.clone()),
            None => JsonValue::Null,
        },
    );
    obj.insert(
        "pr_number".to_string(),
        match conflict.pr_number {
            Some(num) => JsonValue::Int(i64::try_from(num).unwrap_or(0)),
            None => JsonValue::Null,
        },
    );
    obj.insert(
        "matched_files".to_string(),
        JsonValue::Array(
            conflict
                .matched_files
                .iter()
                .map(|f| JsonValue::String(f.clone()))
                .collect(),
        ),
    );
    obj.insert(
        "message".to_string(),
        JsonValue::String(conflict.message.clone()),
    );
    JsonValue::Object(obj)
}

pub fn parse_registry(input: &str) -> Result<HotSurfaceRegistry, Vec<String>> {
    let parsed = match parse_json(input) {
        Ok(val) => val,
        Err(err) => return Err(vec![format!("Invalid hot-surfaces.json syntax: {err}")]),
    };

    let Some(root) = parsed.as_object() else {
        return Err(vec![
            "hot-surfaces.json root must be a JSON object.".to_string(),
        ]);
    };

    let mut errors = Vec::new();

    let schema_version = match root.get("schema_version").and_then(JsonValue::as_i64) {
        Some(v) if v == EXPECTED_SCHEMA_VERSION => v,
        Some(v) => {
            errors.push(format!(
                "hot-surfaces.json has unsupported schema_version {v}; expected {EXPECTED_SCHEMA_VERSION}."
            ));
            v
        }
        None => {
            errors.push("hot-surfaces.json is missing integer field `schema_version`.".to_string());
            0
        }
    };

    let mut supervisors = Vec::new();
    match root.get("supervisors").and_then(JsonValue::as_array) {
        Some(arr) if !arr.is_empty() => {
            for (idx, item) in arr.iter().enumerate() {
                match item.as_str().map(str::trim) {
                    Some(s) if !s.is_empty() => supervisors.push(s.to_string()),
                    _ => errors.push(format!(
                        "hot-surfaces.json `supervisors[{idx}]` must be a non-empty string."
                    )),
                }
            }
        }
        _ => errors
            .push("hot-surfaces.json must declare a non-empty `supervisors` array.".to_string()),
    }

    let mut surfaces = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut seen_labels = BTreeSet::new();

    match root.get("surfaces").and_then(JsonValue::as_array) {
        Some(arr) if !arr.is_empty() => {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(entry) =
                    parse_surface_entry(idx, item, &mut seen_ids, &mut seen_labels, &mut errors)
                {
                    surfaces.push(entry);
                }
            }
        }
        _ => {
            errors.push("hot-surfaces.json must declare a non-empty `surfaces` array.".to_string())
        }
    }

    if errors.is_empty() {
        Ok(HotSurfaceRegistry {
            schema_version,
            supervisors,
            surfaces,
        })
    } else {
        Err(errors)
    }
}

fn parse_surface_entry(
    idx: usize,
    item: &JsonValue,
    seen_ids: &mut BTreeSet<String>,
    seen_labels: &mut BTreeSet<String>,
    errors: &mut Vec<String>,
) -> Option<HotSurfaceEntry> {
    let Some(obj) = item.as_object() else {
        errors.push(format!(
            "hot-surfaces.json `surfaces[{idx}]` must be a JSON object."
        ));
        return None;
    };

    let id = match obj.get("id").and_then(JsonValue::as_str).map(str::trim) {
        Some(s) if is_valid_surface_id(s) => {
            if !seen_ids.insert(s.to_string()) {
                errors.push(format!(
                    "hot-surfaces.json contains duplicate surface id `{s}`."
                ));
            }
            s.to_string()
        }
        _ => {
            errors.push(format!(
                "hot-surfaces.json `surfaces[{idx}].id` must be a non-empty lowercase slug (a-z, 0-9, '-', '_')."
            ));
            String::new()
        }
    };

    let label = match obj.get("label").and_then(JsonValue::as_str).map(str::trim) {
        Some(s) if s.starts_with("hot-surface:") && s.len() > "hot-surface:".len() => {
            if !seen_labels.insert(s.to_string()) {
                errors.push(format!(
                    "hot-surfaces.json contains duplicate surface label `{s}`."
                ));
            }
            s.to_string()
        }
        _ => {
            errors.push(format!(
                "hot-surfaces.json `surfaces[{idx}].label` must be a non-empty string starting with `hot-surface:`."
            ));
            String::new()
        }
    };

    let description = match obj
        .get("description")
        .and_then(JsonValue::as_str)
        .map(str::trim)
    {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => {
            errors.push(format!(
                "hot-surfaces.json `surfaces[{idx}].description` must be a non-empty string."
            ));
            String::new()
        }
    };

    let mut globs = Vec::new();
    match obj.get("globs").and_then(JsonValue::as_array) {
        Some(arr) if !arr.is_empty() => {
            for (g_idx, g_val) in arr.iter().enumerate() {
                match g_val.as_str().map(str::trim) {
                    Some(g) if is_safe_relative_glob(g) => globs.push(g.to_string()),
                    _ => errors.push(format!(
                        "hot-surfaces.json `surfaces[{idx}].globs[{g_idx}]` must be a safe relative POSIX glob without leading `/` or `..`."
                    )),
                }
            }
        }
        _ => errors.push(format!(
            "hot-surfaces.json `surfaces[{idx}].globs` must be a non-empty array of glob patterns."
        )),
    }

    let lease = parse_lease(idx, obj.get("lease"), errors)?;

    Some(HotSurfaceEntry {
        id,
        label,
        description,
        globs,
        lease,
    })
}

fn parse_lease(
    idx: usize,
    val: Option<&JsonValue>,
    errors: &mut Vec<String>,
) -> Option<SurfaceLease> {
    let Some(obj) = val.and_then(JsonValue::as_object) else {
        errors.push(format!(
            "hot-surfaces.json `surfaces[{idx}].lease` must be a JSON object."
        ));
        return None;
    };

    let status = match obj.get("status").and_then(JsonValue::as_str) {
        Some("available") => LeaseStatus::Available,
        Some("active") => LeaseStatus::Active,
        _ => {
            errors.push(format!(
                "hot-surfaces.json `surfaces[{idx}].lease.status` must be `available` or `active`."
            ));
            return None;
        }
    };

    let owner_loop = match obj.get("owner_loop") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => {
            errors.push(format!(
                "hot-surfaces.json `surfaces[{idx}].lease.owner_loop` must be null or a non-empty string."
            ));
            None
        }
    };

    let pr_number = match obj.get("pr_number") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::Int(n)) if *n > 0 => u64::try_from(*n).ok(),
        _ => {
            errors.push(format!(
                "hot-surfaces.json `surfaces[{idx}].lease.pr_number` must be null or a positive integer."
            ));
            None
        }
    };

    let notes = match obj.get("notes") {
        Some(JsonValue::String(s)) => s.clone(),
        None => String::new(),
        _ => {
            errors.push(format!(
                "hot-surfaces.json `surfaces[{idx}].lease.notes` must be a string."
            ));
            String::new()
        }
    };

    match status {
        LeaseStatus::Available => {
            if owner_loop.is_some() || pr_number.is_some() {
                errors.push(format!(
                    "hot-surfaces.json `surfaces[{idx}].lease` has status `available` but still sets `owner_loop` or `pr_number`."
                ));
            }
        }
        LeaseStatus::Active => {
            if owner_loop.is_none() {
                errors.push(format!(
                    "hot-surfaces.json `surfaces[{idx}].lease` has status `active` but is missing `owner_loop`."
                ));
            }
        }
    }

    Some(SurfaceLease {
        status,
        owner_loop,
        pr_number,
        notes,
    })
}

fn is_valid_surface_id(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn is_safe_relative_glob(glob: &str) -> bool {
    if glob.is_empty() || glob.starts_with('/') || glob.contains('\\') {
        return false;
    }
    !glob.split('/').any(|seg| seg.is_empty() || seg == "..")
}

pub fn glob_matches(pattern: &str, path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let trimmed = normalized
        .strip_prefix("./")
        .unwrap_or(&normalized)
        .trim_start_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    let pat_segs: Vec<&str> = pattern.split('/').collect();
    let path_segs: Vec<&str> = trimmed.split('/').collect();
    match_segments(&pat_segs, &path_segs)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    match (pat.first(), path.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            match_segments(&pat[1..], path) || (!path.is_empty() && match_segments(pat, &path[1..]))
        }
        (Some(&p), Some(&s)) => segment_matches(p, s) && match_segments(&pat[1..], &path[1..]),
        _ => false,
    }
}

fn segment_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            dp[i][j] = match p[i - 1] {
                '*' => dp[i - 1][j] || dp[i][j - 1],
                '?' => dp[i - 1][j - 1],
                c => dp[i - 1][j - 1] && c == t[j - 1],
            };
        }
    }
    dp[p.len()][t.len()]
}

pub fn check_labeler_parity(registry: &HotSurfaceRegistry, labeler_text: &str) -> Vec<String> {
    let mut declared_labels = BTreeSet::new();
    for raw_line in labeler_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(' ')
            || line.starts_with('\t')
        {
            continue;
        }
        let without_comment = line.split(" #").next().unwrap_or(line).trim_end();
        if let Some(key_raw) = without_comment.strip_suffix(':') {
            let key = key_raw.trim().trim_matches('"').trim_matches('\'');
            if !key.is_empty() {
                declared_labels.insert(key.to_string());
            }
        }
    }

    let mut errors = Vec::new();
    for surface in &registry.surfaces {
        if !declared_labels.contains(&surface.label) {
            errors.push(format!(
                "Hot surface `{}` label `{}` is missing from `.github/labeler.yml`.",
                surface.id, surface.label
            ));
        }
    }
    errors
}

pub fn check_c_abi_header_uniqueness(header_text: &str) -> Result<usize, Vec<String>> {
    let cleaned = strip_c_comments_and_preprocessor(header_text);
    let mut declarations: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut browser_app_count = 0usize;

    for raw_stmt in cleaned.split(';') {
        let stmt = normalize_c_statement(raw_stmt);
        if stmt.is_empty() || stmt.starts_with("typedef ") {
            continue;
        }
        let Some(open_paren) = stmt.find('(') else {
            continue;
        };
        if !stmt[open_paren..].contains(')') {
            continue;
        }
        let Some(fn_name) = extract_c_function_name(&stmt[..open_paren]) else {
            continue;
        };
        if fn_name.starts_with("browser_app_") {
            browser_app_count += 1;
        }
        declarations.entry(fn_name).or_default().push(stmt);
    }

    let mut errors = Vec::new();
    if browser_app_count == 0 {
        errors.push(
            "No `browser_app_*` C-ABI function declarations were found in the FFI header."
                .to_string(),
        );
    }

    for (name, sigs) in &declarations {
        if sigs.len() > 1 {
            let unique_sigs: BTreeSet<&String> = sigs.iter().collect();
            if unique_sigs.len() > 1 {
                errors.push(format!(
                    "Conflicting C-ABI declarations for `{name}` ({} declarations with differing signatures).",
                    sigs.len()
                ));
            } else {
                errors.push(format!(
                    "Duplicate C-ABI declaration for `{name}` (declared {} times).",
                    sigs.len()
                ));
            }
        }
    }

    if errors.is_empty() {
        Ok(declarations.len())
    } else {
        Err(errors)
    }
}

fn strip_c_comments_and_preprocessor(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut no_comments = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else {
            no_comments.push(bytes[i] as char);
            i += 1;
        }
    }

    let mut out = String::with_capacity(no_comments.len());
    let mut continuation = false;
    for raw_line in no_comments.lines() {
        let trimmed = raw_line.trim();
        if continuation {
            continuation = trimmed.ends_with('\\');
            continue;
        }
        if trimmed.starts_with('#') {
            continuation = trimmed.ends_with('\\');
            continue;
        }
        out.push_str(raw_line);
        out.push('\n');
    }
    out
}

fn normalize_c_statement(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        if let Some(rest) = s.strip_prefix("extern \"C\"") {
            s = rest.trim_start();
            if let Some(after_brace) = s.strip_prefix('{') {
                s = after_brace.trim_start();
            }
            continue;
        }
        if let Some(rest) = s.strip_prefix('}') {
            s = rest.trim_start();
            continue;
        }
        break;
    }
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_c_function_name(before_paren: &str) -> Option<String> {
    let trimmed = before_paren.trim_end();
    let end = trimmed.len();
    let bytes = trimmed.as_bytes();
    let mut start = end;
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    if start == end {
        return None;
    }
    let ident = &trimmed[start..end];
    if ident
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
    {
        Some(ident.to_string())
    } else {
        None
    }
}

pub fn evaluate_changed_files(
    registry: &HotSurfaceRegistry,
    changed_files: &[String],
    pr_number: Option<u64>,
    loop_id: Option<&str>,
) -> HotSurfaceEvaluation {
    let mut matched_surfaces = Vec::new();
    let mut conflicts = Vec::new();

    for surface in &registry.surfaces {
        let mut files = BTreeSet::new();
        for file in changed_files {
            if surface.globs.iter().any(|g| glob_matches(g, file)) {
                files.insert(file.replace('\\', "/"));
            }
        }
        if files.is_empty() {
            continue;
        }
        let matched_files: Vec<String> = files.into_iter().collect();
        matched_surfaces.push(MatchedSurface {
            id: surface.id.clone(),
            label: surface.label.clone(),
            matched_files: matched_files.clone(),
            lease: surface.lease.clone(),
        });

        if surface.lease.status == LeaseStatus::Active {
            let pr_matches = pr_number.is_some() && pr_number == surface.lease.pr_number;
            let loop_matches = loop_id.is_some()
                && loop_id == surface.lease.owner_loop.as_deref()
                && (surface.lease.pr_number.is_none() || surface.lease.pr_number == pr_number);

            if !pr_matches && !loop_matches {
                let owner_desc = match (&surface.lease.owner_loop, surface.lease.pr_number) {
                    (Some(owner), Some(num)) => format!("loop `{owner}` (PR #{num})"),
                    (Some(owner), None) => format!("loop `{owner}`"),
                    (None, Some(num)) => format!("PR #{num}"),
                    (None, None) => "an active lease holder".to_string(),
                };
                let message = format!(
                    "Hot surface `{}` ({}) is currently leased by {}; conflicting paths: {}. Wait for the active PR to merge or release the lease in hot-surfaces.json.",
                    surface.id,
                    surface.label,
                    owner_desc,
                    matched_files.join(", ")
                );
                conflicts.push(LeaseConflict {
                    surface_id: surface.id.clone(),
                    label: surface.label.clone(),
                    owner_loop: surface.lease.owner_loop.clone(),
                    pr_number: surface.lease.pr_number,
                    matched_files,
                    message,
                });
            }
        }
    }

    HotSurfaceEvaluation {
        matched_surfaces,
        conflicts,
    }
}

#[cfg(test)]
#[path = "hot_surfaces_tests.rs"]
mod tests;
