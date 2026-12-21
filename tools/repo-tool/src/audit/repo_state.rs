//! Repository-state manifest validation and ADR 0003 exception registry parsing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::io_cancel_lint::check_cancellable_io_interrupted;
use crate::json::{JsonValue, parse_json};
use crate::toml_parser::{TomlValue, parse_toml};

use super::adr_sync::{
    check_adr_0001_sync, check_adr_0003_integrity, check_adr_0004_msrv_sync,
    check_adr_index_registration,
};
use super::ci_parity::{
    check_agent_mcp_transport_contract, check_ci_manifest_parity,
    check_workspace_dependency_inheritance,
};
use super::templates::{
    check_human_centric_governance, check_issue_template_sync, check_milestone_freshness,
};
use super::workflows::audit_workflows;
use super::{
    ADR_0003_REL_PATH, ADR_0006_REL_PATH, REQUIRED_BANNED_CRATES,
    REQUIRED_SECURITY_GOVERNANCE_FILES, ValidateOptions, check_doc_crate_counts,
    extract_milestone_pr_commit, parse_workspace_crates,
};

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
            errors.extend(check_adr_0001_sync(repo_root));
            errors.extend(check_adr_0004_msrv_sync(repo_root));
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
            errors.extend(check_adr_index_registration(repo_root, &files));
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
            errors.extend(check_adr_0003_integrity(
                repo_root,
                &deny_license_pairs,
                &deny_wrapper_pairs,
            ));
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
