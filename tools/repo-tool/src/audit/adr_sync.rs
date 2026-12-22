//! Automated ADR-vs-manifest and governance index synchronization checks.
//!
//! Verifies:
//! 1. Every `docs/adr/00*.md` file is registered in `repo-state.json`, `README.md`,
//!    and `docs/architecture.md`.
//! 2. ADR 0001 matches live workspace internal crate dependencies from `Cargo.toml`,
//!    cites all `REQUIRED_BANNED_CRATES`, and omits retired `iced` references.
//! 3. ADR 0003 has no duplicate `EXC-NNNN` IDs, matches `deny.toml` bidirectionally,
//!    and keeps Section 2 prose `EXC-NNNN` citations aligned with active table rows.
//! 4. ADR 0004 cites the live workspace `rust-version` MSRV from root `Cargo.toml`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::toml_parser::{TomlValue, parse_toml};

use super::{
    ADR_0001_REL_PATH, ADR_0003_REL_PATH, ADR_0004_REL_PATH, ADR_0005_REL_PATH,
    REQUIRED_BANNED_CRATES,
};

/// Collects all numbered ADR markdown files (`docs/adr/00*.md`) sorted lexicographically.
pub fn collect_adr_files(repo_root: &Path) -> Vec<String> {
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
            && name.starts_with("00")
            && name.ends_with(".md")
        {
            adrs.push(format!("docs/adr/{name}"));
        }
    }
    adrs.sort();
    adrs
}

/// Verifies every `docs/adr/00*.md` file is registered in `repo-state.json`,
/// `README.md`, and `docs/architecture.md`.
pub fn check_adr_index_registration(repo_root: &Path, governance_files: &[String]) -> Vec<String> {
    let mut errors = Vec::new();
    let adr_files = collect_adr_files(repo_root);
    if adr_files.is_empty() {
        return errors;
    }

    let gov_set: BTreeSet<&str> = governance_files.iter().map(String::as_str).collect();
    for adr_rel in &adr_files {
        if !gov_set.contains(adr_rel.as_str()) {
            errors.push(format!(
                "ADR index drift: `{adr_rel}` exists on disk but is missing from `repo-state.json` `governance_files`."
            ));
        }
    }

    let readme_path = repo_root.join("README.md");
    match fs::read_to_string(&readme_path) {
        Ok(readme_text) => {
            for adr_rel in &adr_files {
                if !has_markdown_link_ending_with(&readme_text, adr_rel) {
                    errors.push(format!(
                        "ADR index drift: `{adr_rel}` is missing a Markdown link in `README.md`."
                    ));
                }
            }
        }
        Err(err) => errors.push(format!(
            "ADR index drift: failed to read `README.md` while checking ADR links: {err}"
        )),
    }

    let arch_path = repo_root.join("docs/architecture.md");
    match fs::read_to_string(&arch_path) {
        Ok(arch_text) => {
            for adr_rel in &adr_files {
                let short_rel = adr_rel.strip_prefix("docs/").unwrap_or(adr_rel);
                if !has_markdown_link_ending_with(&arch_text, short_rel)
                    && !has_markdown_link_ending_with(&arch_text, adr_rel)
                {
                    errors.push(format!(
                        "ADR index drift: `{adr_rel}` is missing a Markdown link in `docs/architecture.md`."
                    ));
                }
            }
        }
        Err(err) => errors.push(format!(
            "ADR index drift: failed to read `docs/architecture.md` while checking ADR links: {err}"
        )),
    }

    errors
}

/// Verifies ADR 0001's documented internal crate dependency DAG directly against
/// `cargo metadata` internal workspace dependencies (detecting missing crates,
/// extra documented crates, and dependency edge mismatches).
pub fn check_adr_0001_deps_against_metadata(
    repo_root: &Path,
    metadata_deps: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut errors = Vec::new();
    let adr_path = repo_root.join(ADR_0001_REL_PATH);
    let Ok(adr_text) = fs::read_to_string(&adr_path) else {
        errors.push(format!(
            "ADR 0001 sync drift: required file `{ADR_0001_REL_PATH}` not found."
        ));
        return errors;
    };

    let documented = parse_adr_0001_crate_deps(&adr_text);
    for (crate_name, expected) in metadata_deps {
        match documented.get(crate_name) {
            None => errors.push(format!(
                "ADR 0001 dependency drift in `{ADR_0001_REL_PATH}`: workspace crate `crates/{crate_name}` from `cargo metadata` is missing a crate bullet `- `crates/{crate_name}``."
            )),
            Some(found) if found != expected => errors.push(format!(
                "ADR 0001 dependency drift in `{ADR_0001_REL_PATH}`: `crates/{crate_name}` documents internal deps {found:?}, but `cargo metadata` reports {expected:?}."
            )),
            _ => {}
        }
    }
    for crate_name in documented.keys() {
        if !metadata_deps.contains_key(crate_name) {
            errors.push(format!(
                "ADR 0001 dependency drift in `{ADR_0001_REL_PATH}`: documents `crates/{crate_name}`, which is not a workspace member in `cargo metadata`."
            ));
        }
    }

    errors
}

/// Verifies ADR 0001 matches live internal workspace dependencies from `Cargo.toml`,
/// lists all `REQUIRED_BANNED_CRATES`, and contains no retired `` `iced` `` references.
pub fn check_adr_0001_sync(repo_root: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    let adr_path = repo_root.join(ADR_0001_REL_PATH);
    let Ok(adr_text) = fs::read_to_string(&adr_path) else {
        errors.push(format!(
            "ADR 0001 sync drift: required file `{ADR_0001_REL_PATH}` not found."
        ));
        return errors;
    };

    match parse_workspace_internal_deps(repo_root) {
        Ok(actual_deps) => {
            let documented = parse_adr_0001_crate_deps(&adr_text);
            for (crate_name, expected) in &actual_deps {
                match documented.get(crate_name) {
                    None => errors.push(format!(
                        "ADR 0001 dependency drift in `{ADR_0001_REL_PATH}`: missing crate bullet `- `crates/{crate_name}``."
                    )),
                    Some(found) if found != expected => errors.push(format!(
                        "ADR 0001 dependency drift in `{ADR_0001_REL_PATH}`: `crates/{crate_name}` documents internal deps {found:?}, but `crates/{crate_name}/Cargo.toml` depends on {expected:?}."
                    )),
                    _ => {}
                }
            }
        }
        Err(err) => errors.push(format!(
            "ADR 0001 sync drift: failed to parse workspace internal dependencies: {err}"
        )),
    }

    let missing_bans: Vec<&str> = REQUIRED_BANNED_CRATES
        .iter()
        .copied()
        .filter(|crate_name| !adr_text.contains(&format!("`{crate_name}`")))
        .collect();
    if !missing_bans.is_empty() {
        errors.push(format!(
            "ADR 0001 policy drift in `{ADR_0001_REL_PATH}`: missing required banned crate(s) from `deny.toml`: {missing_bans:?}."
        ));
    }

    if adr_text.contains("`iced`") {
        errors.push(format!(
            "ADR 0001 drift in `{ADR_0001_REL_PATH}`: contains retired `iced` reference; align with ADR 0004 (`egui`/`wgpu`/`winit`)."
        ));
    }

    errors
}

/// Verifies ADR 0003 has no duplicate `EXC-NNNN` IDs, matches `deny.toml` bidirectionally
/// (no stale active rows), and aligns Section 2 prose `EXC-NNNN` citations with active rows.
pub fn check_adr_0003_integrity(
    repo_root: &Path,
    deny_license_pairs: &BTreeSet<(String, String)>,
    deny_wrapper_pairs: &BTreeSet<(String, String)>,
) -> Vec<String> {
    let mut errors = Vec::new();
    let adr_path = repo_root.join(ADR_0003_REL_PATH);
    let Ok(text) = fs::read_to_string(&adr_path) else {
        return errors;
    };

    let mut seen_ids = BTreeSet::new();
    let mut active_ids = BTreeSet::new();
    let mut adr_license_pairs = BTreeSet::new();
    let mut adr_wrapper_pairs = BTreeSet::new();
    let mut adr_license_ids: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut adr_wrapper_ids: BTreeMap<(String, String), String> = BTreeMap::new();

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
        let Some(exc_id) = parse_exc_id_token(cells[0]) else {
            continue;
        };
        if !seen_ids.insert(exc_id.clone()) {
            errors.push(format!(
                "ADR 0003 drift in `{ADR_0003_REL_PATH}`: duplicate exception ID `{exc_id}` in registry table."
            ));
        }
        if !cells[5].to_lowercase().starts_with("active") {
            continue;
        }
        active_ids.insert(exc_id.clone());

        let crates = extract_backtick_identifiers(cells[1]);
        if let Some(banned) = extract_ban_wrapper_target(cells[2]) {
            for wrapper in crates {
                let pair = (banned.clone(), wrapper);
                adr_wrapper_ids.insert(pair.clone(), exc_id.clone());
                adr_wrapper_pairs.insert(pair);
            }
        } else if let Some(spdx) = extract_scoped_license(cells[2]) {
            for crate_name in crates {
                let pair = (spdx.clone(), crate_name);
                adr_license_ids.insert(pair.clone(), exc_id.clone());
                adr_license_pairs.insert(pair);
            }
        }
    }

    let stale_lic: Vec<String> = adr_license_pairs
        .difference(deny_license_pairs)
        .map(|pair @ (lic, c)| match adr_license_ids.get(pair) {
            Some(exc_id) => format!("{exc_id}: {c} ({lic})"),
            None => format!("{c} ({lic})"),
        })
        .collect();
    if !stale_lic.is_empty() {
        errors.push(format!(
            "ADR 0003 drift in `{ADR_0003_REL_PATH}`: stale active license exception(s) {stale_lic:?} are not present in `deny.toml` [licenses].exceptions."
        ));
    }

    let stale_wrap: Vec<String> = adr_wrapper_pairs
        .difference(deny_wrapper_pairs)
        .map(|pair @ (banned, w)| match adr_wrapper_ids.get(pair) {
            Some(exc_id) => format!("{exc_id}: {w} (wrapper on {banned})"),
            None => format!("{w} (wrapper on {banned})"),
        })
        .collect();
    if !stale_wrap.is_empty() {
        errors.push(format!(
            "ADR 0003 drift in `{ADR_0003_REL_PATH}`: stale active ban wrapper(s) {stale_wrap:?} are not present in `deny.toml` [bans].deny."
        ));
    }

    // Prose-vs-table EXC-NNNN alignment in Section 2 (before Section 3 registry heading).
    let section_2 = text
        .split("### 3. Formal ADR Exception Registry")
        .next()
        .unwrap_or(&text);
    let prose_ids = extract_prose_exc_ids(section_2);
    let missing_in_prose: Vec<&String> = active_ids.difference(&prose_ids).collect();
    if !missing_in_prose.is_empty() {
        errors.push(format!(
            "ADR 0003 drift in `{ADR_0003_REL_PATH}`: active registry exception ID(s) {missing_in_prose:?} are missing from Section 2 prose."
        ));
    }
    let unknown_in_prose: Vec<&String> = prose_ids.difference(&active_ids).collect();
    if !unknown_in_prose.is_empty() {
        errors.push(format!(
            "ADR 0003 drift in `{ADR_0003_REL_PATH}`: Section 2 prose cites unknown or inactive exception ID(s) {unknown_in_prose:?}."
        ));
    }

    errors
}

/// Verifies ADR 0004 cites the live workspace MSRV (`[workspace.package].rust-version`)
/// from root `Cargo.toml`.
pub fn check_adr_0004_msrv_sync(repo_root: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    let cargo_path = repo_root.join("Cargo.toml");
    let Ok(cargo_raw) = fs::read_to_string(&cargo_path) else {
        return errors;
    };
    let Ok(cargo_data) = parse_toml(&cargo_raw) else {
        return errors;
    };
    let Some(msrv) = cargo_data
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("rust-version"))
        .and_then(TomlValue::as_str)
    else {
        return errors;
    };

    let adr_path = repo_root.join(ADR_0004_REL_PATH);
    match fs::read_to_string(&adr_path) {
        Ok(adr_text) => {
            let quoted = format!("rust-version = \"{msrv}\"");
            let backticked = format!("`{msrv}`");
            if !adr_text.contains(&quoted) && !adr_text.contains(&backticked) {
                errors.push(format!(
                    "ADR 0004 MSRV drift in `{ADR_0004_REL_PATH}`: expected live workspace MSRV `{msrv}` from `Cargo.toml` [workspace.package].rust-version."
                ));
            }
        }
        Err(err) => errors.push(format!(
            "ADR 0004 MSRV drift: failed to read `{ADR_0004_REL_PATH}`: {err}"
        )),
    }

    errors
}

/// Returns `true` if `crates/browser-app/src/tls_policy.rs` disallows
/// `TlsProviderProfile::PureRustRustCryptoExperimental` in production releases
/// (fail-closed to `true` when the expected `false` arm is present or the body
/// cannot be proven to allow production use).
pub fn experimental_tls_production_disallowed(tls_policy_text: &str) -> bool {
    let Some(fn_start) = tls_policy_text.find("fn is_production_release_allowed") else {
        return true;
    };
    let tail = &tls_policy_text[fn_start..];
    let body_end = tail
        .find("\n    pub ")
        .or_else(|| tail.find("\n    fn "))
        .unwrap_or(tail.len());
    let fn_body = &tail[..body_end];
    for line in fn_body.lines() {
        let trimmed = line.trim();
        if trimmed.contains("PureRustRustCryptoExperimental") && trimmed.contains("=> true") {
            return false;
        }
    }
    true
}

/// Verifies ADR 0005 Pure-Rust TLS crypto-provider release invariants:
/// when `TlsProviderProfile::PureRustRustCryptoExperimental.is_production_release_allowed()`
/// is `false` in `crates/browser-app/src/tls_policy.rs`, `.github/workflows/release.yml`
/// must keep `RUST_BROWSER_BUILD_CHANNEL: "production"`, omit `net` from stable offline
/// desktop/FFI feature sets, and forbid both `rustls-rustcrypto` and `rustls-pq-rustcrypto`
/// in offline/production SBOM steps; `ADR 0005` must stay synchronized.
pub fn check_adr_0005_tls_release_policy(repo_root: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    let tls_policy_path = repo_root.join("crates/browser-app/src/tls_policy.rs");
    let release_wf_path = repo_root.join(".github/workflows/release.yml");
    let adr_0005_path = repo_root.join(ADR_0005_REL_PATH);

    if let Ok(adr_text) = fs::read_to_string(&adr_0005_path) {
        for (needle, desc) in [
            ("is_production_release_allowed()", "runtime production guard contract"),
            ("rustls-rustcrypto", "unaudited `rustls-rustcrypto` tracking"),
            ("rustls-pq-rustcrypto", "unaudited `rustls-pq-rustcrypto` SBOM rejection"),
            ("cargo-lock-queue", "serialized Cargo PR gate documentation"),
        ] {
            if !adr_text.contains(needle) {
                errors.push(format!(
                    "ADR 0005 policy drift in `{ADR_0005_REL_PATH}`: missing {desc} (`{needle}`)."
                ));
            }
        }
    }

    let Ok(tls_policy_text) = fs::read_to_string(&tls_policy_path) else {
        return errors;
    };
    if !experimental_tls_production_disallowed(&tls_policy_text) {
        return errors;
    }

    let Ok(release_text) = fs::read_to_string(&release_wf_path) else {
        return errors;
    };

    if !release_text.contains("RUST_BROWSER_BUILD_CHANNEL: \"production\"")
        && !release_text.contains("RUST_BROWSER_BUILD_CHANNEL: production")
    {
        errors.push(
            "ADR 0005 release drift in `.github/workflows/release.yml`: missing top-level `RUST_BROWSER_BUILD_CHANNEL: \"production\"` while `PureRustRustCryptoExperimental.is_production_release_allowed()` is `false`.".to_string(),
        );
    }

    for env_key in ["DESKTOP_FEATURES", "DESKTOP_FFI_FEATURES", "MOBILE_FFI_FEATURES"] {
        for raw_line in release_text.lines() {
            let trimmed = raw_line.trim();
            if let Some(rest) = trimmed.strip_prefix(&format!("{env_key}:")) {
                let val = rest.trim().trim_matches(['"', '\'']);
                if val.split(',').any(|f| f.trim() == "net") {
                    errors.push(format!(
                        "ADR 0005 release drift in `.github/workflows/release.yml`: `{env_key}` enables `net` on stable tags while `PureRustRustCryptoExperimental.is_production_release_allowed()` is `false`."
                    ));
                }
            }
        }
    }

    for banned_tls in ["rustls-rustcrypto", "rustls-pq-rustcrypto"] {
        if !release_text.contains(banned_tls) {
            errors.push(format!(
                "ADR 0005 release drift in `.github/workflows/release.yml`: stable release SBOM checks must reject `{banned_tls}` while `PureRustRustCryptoExperimental.is_production_release_allowed()` is `false`."
            ));
        }
    }

    errors
}

fn parse_workspace_internal_deps(
    repo_root: &Path,
) -> Result<BTreeMap<String, Vec<String>>, String> {
    let cargo_raw = fs::read_to_string(repo_root.join("Cargo.toml"))
        .map_err(|e| format!("failed to read root Cargo.toml: {e}"))?;
    let cargo_data = parse_toml(&cargo_raw).map_err(|e| e.to_string())?;
    let members = cargo_data
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(TomlValue::as_array)
        .ok_or_else(|| "Cargo.toml [workspace].members is not a list".to_string())?;

    let mut member_manifests: Vec<(String, TomlValue)> = Vec::new();
    let mut member_names: BTreeSet<String> = BTreeSet::new();

    for member in members {
        let Some(member_rel) = member.as_str() else {
            continue;
        };
        let manifest_path = repo_root.join(member_rel).join("Cargo.toml");
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
        let parsed = parse_toml(&raw)
            .map_err(|e| format!("failed to parse {}: {e}", manifest_path.display()))?;
        let pkg_name = parsed
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(TomlValue::as_str)
            .ok_or_else(|| format!("missing [package].name in {}", manifest_path.display()))?
            .to_string();
        member_names.insert(pkg_name.clone());
        member_manifests.push((pkg_name, parsed));
    }

    let mut out = BTreeMap::new();
    for (pkg_name, parsed) in member_manifests {
        let mut deps = BTreeSet::new();
        if let Some(dep_table) = parsed.get("dependencies").and_then(TomlValue::as_table) {
            for dep_key in dep_table.keys() {
                if member_names.contains(dep_key) {
                    deps.insert(dep_key.clone());
                }
            }
        }
        out.insert(pkg_name, deps.into_iter().collect());
    }
    Ok(out)
}

fn parse_adr_0001_crate_deps(adr_text: &str) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for raw_line in adr_text.lines() {
        let trimmed = raw_line.trim_start();
        let Some(after_bullet) = trimmed.strip_prefix("- `crates/") else {
            continue;
        };
        let Some(name_end) = after_bullet.find('`') else {
            continue;
        };
        let crate_name = &after_bullet[..name_end];
        if crate_name.is_empty()
            || !crate_name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            continue;
        }
        let rest = &after_bullet[name_end + 1..];
        let mut deps = BTreeSet::new();
        if let Some(dep_idx) = rest.find("(depends on ") {
            let after_dep = &rest[dep_idx + "(depends on ".len()..];
            if let Some(close_idx) = after_dep.find(')') {
                let dep_clause = &after_dep[..close_idx];
                for tok in extract_backtick_identifiers(dep_clause) {
                    deps.insert(tok);
                }
            }
        }
        out.insert(crate_name.to_string(), deps.into_iter().collect());
    }
    out
}

fn has_markdown_link_ending_with(markdown: &str, expected_rel: &str) -> bool {
    let mut rest = markdown;
    while let Some(idx) = rest.find("](") {
        rest = &rest[idx + 2..];
        let Some(end) = rest.find(')') else {
            break;
        };
        let target = rest[..end].trim();
        let path_part = target.split('#').next().unwrap_or(target);
        let cleaned = path_part.strip_prefix("./").unwrap_or(path_part);
        if cleaned == expected_rel {
            return true;
        }
        rest = &rest[end + 1..];
    }
    false
}

fn parse_exc_id_token(cell: &str) -> Option<String> {
    let inner = cell.strip_prefix('`')?.strip_suffix('`')?;
    let digits = inner.strip_prefix("EXC-")?;
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        Some(inner.to_string())
    } else {
        None
    }
}

fn extract_prose_exc_ids(prose: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for line in prose.lines() {
        if line.trim_start().starts_with('|') {
            continue;
        }
        let mut rest = line;
        while let Some(start) = rest.find("`EXC-") {
            rest = &rest[start + 1..];
            let Some(end) = rest.find('`') else {
                break;
            };
            let candidate = &rest[..end];
            if let Some(digits) = candidate.strip_prefix("EXC-")
                && !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
            {
                ids.insert(candidate.to_string());
            }
            rest = &rest[end + 1..];
        }
    }
    ids
}

fn extract_backtick_identifiers(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find('`') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('`') else {
            break;
        };
        let tok = &rest[..end];
        if !tok.is_empty()
            && tok
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            out.push(tok.to_string());
        }
        rest = &rest[end + 1..];
    }
    out
}

fn extract_ban_wrapper_target(scope_cell: &str) -> Option<String> {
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

fn extract_scoped_license(scope_cell: &str) -> Option<String> {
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
