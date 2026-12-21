//! Single-source-of-truth drift guards for README license badges, duplicate CLI examples,
//! `docs/cross-device.md` Cargo feature matrix, and capability-truth invariants.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::json::{JsonValue, parse_json};
use crate::toml_parser::{TomlValue, parse_toml};

pub(super) const CROSS_DEVICE_FEATURE_CRATES: &[&str] = &[
    "browser-migrator",
    "browser-app",
    "browser-app-ffi",
    "web-engine",
    "file-normalizer",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CrateFeatureSpec {
    pub default_features: BTreeSet<String>,
    pub all_features: BTreeSet<String>,
}

pub(super) fn check_readme_license_and_cli_hygiene(
    repo_root: &Path,
    readme: &str,
    errors: &mut Vec<String>,
) {
    let root_toml_path = repo_root.join("Cargo.toml");
    match fs::read_to_string(&root_toml_path)
        .map_err(|e| e.to_string())
        .and_then(|s| parse_toml(&s).map_err(|e| e.to_string()))
    {
        Ok(root_toml) => {
            if let Some(license) = root_toml
                .get("workspace")
                .and_then(|w| w.get("package"))
                .and_then(|p| p.get("license"))
                .and_then(TomlValue::as_str)
            {
                validate_readme_license_badge(readme, license, errors);
            } else {
                errors.push(
                    "Root `Cargo.toml` is missing `[workspace.package].license` for README license badge check."
                        .into(),
                );
            }
        }
        Err(e) => errors.push(format!(
            "Failed to parse root `Cargo.toml` for README license badge check: {e}"
        )),
    }

    validate_readme_no_duplicate_cli_examples(readme, errors);
}

pub(super) fn check_readme_prerelease_tag_parity(
    repo_root: &Path,
    readme: &str,
    errors: &mut Vec<String>,
) {
    let manifest_path = repo_root.join(".github/prerelease-manifest.json");
    match fs::read_to_string(&manifest_path) {
        Ok(manifest_json) => validate_readme_prerelease_tags(readme, &manifest_json, errors),
        Err(e) => errors.push(format!(
            "Failed to read `.github/prerelease-manifest.json` for README prerelease download link check: {e}"
        )),
    }
}

pub(super) fn validate_readme_prerelease_tags(
    readme: &str,
    manifest_json: &str,
    errors: &mut Vec<String>,
) {
    let manifest = match parse_json(manifest_json) {
        Ok(val) => val,
        Err(e) => {
            errors.push(format!(
                "Failed to parse `.github/prerelease-manifest.json` for README prerelease download link check: {e}"
            ));
            return;
        }
    };

    if manifest.as_object().is_none() {
        errors.push(
            "`.github/prerelease-manifest.json` must contain a top-level JSON object for README prerelease link validation."
                .into(),
        );
        return;
    }

    let mut enabled_tags: Vec<(&str, String)> = Vec::new();
    let mut active_tags: BTreeSet<String> = BTreeSet::new();

    for platform in ["windows", "android"] {
        let Some(entry) = manifest.get(platform).filter(|v| v.as_object().is_some()) else {
            errors.push(format!(
                "`.github/prerelease-manifest.json` is missing the `{platform}` object required for README prerelease link validation."
            ));
            continue;
        };

        let Some(enabled) = entry.get("enabled").and_then(JsonValue::as_bool) else {
            errors.push(format!(
                "`.github/prerelease-manifest.json` `{platform}.enabled` must be a boolean."
            ));
            continue;
        };

        if !enabled {
            continue;
        }

        let Some(tag) = entry
            .get("tag")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|t| !t.is_empty())
        else {
            errors.push(format!(
                "`.github/prerelease-manifest.json` enables `{platform}` but is missing a non-empty `{platform}.tag` string."
            ));
            continue;
        };

        enabled_tags.push((platform, tag.to_string()));
        active_tags.insert(tag.to_string());
    }

    let active_display = if active_tags.is_empty() {
        "none".to_string()
    } else {
        active_tags.iter().cloned().collect::<Vec<_>>().join(", ")
    };

    let mut found_tags: BTreeSet<String> = BTreeSet::new();
    let mut in_fence = false;

    for (idx, line) in readme.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }

        for tag in extract_release_tags_from_line(line) {
            found_tags.insert(tag.to_string());
            if is_prerelease_tag(tag) && !active_tags.contains(tag) {
                errors.push(format!(
                    "`README.md:{line_no}` links to stale prerelease tag `releases/tag/{tag}`, which does not match any enabled tag in `.github/prerelease-manifest.json` (active: {active_display})."
                ));
            }
        }
    }

    for (platform, expected_tag) in &enabled_tags {
        if !found_tags.contains(expected_tag) {
            errors.push(format!(
                "`README.md` is missing a prerelease download link to `releases/tag/{expected_tag}` for enabled `{platform}` platform in `.github/prerelease-manifest.json`."
            ));
        }
    }
}

fn extract_release_tags_from_line(line: &str) -> Vec<&str> {
    const MARKER: &str = "releases/tag/";
    let mut tags = Vec::new();
    let mut rest = line;
    while let Some(pos) = rest.find(MARKER) {
        let after = &rest[pos + MARKER.len()..];
        let end = after
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        ')' | ']' | '>' | '"' | '\'' | '`' | ',' | ';' | '#' | '?' | '/'
                    )
            })
            .unwrap_or(after.len());
        let tag = after[..end].trim_end_matches('.');
        if !tag.is_empty() {
            tags.push(tag);
        }
        rest = &after[end..];
    }
    tags
}

fn is_prerelease_tag(tag: &str) -> bool {
    tag.starts_with('v') && tag.contains("-pre.")
}

pub(super) fn validate_readme_license_badge(
    readme: &str,
    expected_license: &str,
    errors: &mut Vec<String>,
) {
    let expected = expected_license.trim();
    let mut found_badge = false;

    for (idx, line) in readme.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        let is_license_badge = trimmed.starts_with("[![License:")
            || (trimmed.starts_with("[![") && trimmed.contains("img.shields.io/badge/License-"));
        if !is_license_badge {
            continue;
        }
        found_badge = true;

        let Some(after_prefix) = trimmed.strip_prefix("[![License:") else {
            errors.push(format!(
                "`README.md:{line_no}` license badge alt text must start with `[![License: {expected}]` matching `Cargo.toml` `[workspace.package].license = \"{expected}\"`."
            ));
            continue;
        };
        let Some(close_bracket) = after_prefix.find(']') else {
            errors.push(format!(
                "`README.md:{line_no}` contains a malformed License badge."
            ));
            continue;
        };
        let badge_label = after_prefix[..close_bracket].trim();
        if badge_label != expected {
            errors.push(format!(
                "`README.md:{line_no}` license badge displays `License: {badge_label}`, but `Cargo.toml` `[workspace.package].license` is `{expected}`."
            ));
        }

        let rest = &after_prefix[close_bracket + 1..];
        let rest_lower = rest.to_ascii_lowercase();
        if !expected.to_ascii_lowercase().contains("apache") && rest_lower.contains("apache") {
            errors.push(format!(
                "`README.md:{line_no}` license badge URL references Apache, but `Cargo.toml` `[workspace.package].license` is `{expected}`."
            ));
        }
    }

    if !found_badge {
        errors.push(format!(
            "`README.md` is missing a License badge matching `Cargo.toml` `[workspace.package].license = \"{expected}\"`."
        ));
    }
}

fn normalize_browser_app_cli_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() < 4
        || tokens[0] != "cargo"
        || tokens[1] != "run"
        || tokens[2] != "-p"
        || tokens[3] != "browser-app"
    {
        return None;
    }

    let mut normalized: Vec<String> = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "--features" && i + 1 < tokens.len() {
            normalized.push("--features".to_string());
            let mut feats: Vec<&str> = tokens[i + 1].split(',').filter(|f| !f.is_empty()).collect();
            feats.sort();
            normalized.push(feats.join(","));
            i += 2;
        } else {
            normalized.push(tokens[i].to_string());
            i += 1;
        }
    }
    Some(normalized.join(" "))
}

pub(super) fn validate_readme_no_duplicate_cli_examples(readme: &str, errors: &mut Vec<String>) {
    let mut in_fence = false;
    let mut seen_in_block: BTreeMap<String, usize> = BTreeMap::new();

    for (idx, line) in readme.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            seen_in_block.clear();
            continue;
        }
        if !in_fence {
            continue;
        }
        if let Some(norm) = normalize_browser_app_cli_line(trimmed) {
            if let Some(first_line) = seen_in_block.get(&norm) {
                errors.push(format!(
                    "`README.md:{line_no}` duplicates `cargo run -p browser-app` example already listed at line {first_line}: `{trimmed}`."
                ));
            } else {
                seen_in_block.insert(norm, line_no);
            }
        }
    }
}

pub(super) fn check_cross_device_feature_matrix(repo_root: &Path, errors: &mut Vec<String>) {
    let cross_device_path = repo_root.join("docs/cross-device.md");
    let cross_device_md = match fs::read_to_string(&cross_device_path) {
        Ok(s) => s,
        Err(e) => {
            errors.push(format!(
                "Missing or unreadable `docs/cross-device.md` for Cargo feature matrix check: {e}"
            ));
            return;
        }
    };

    let mut manifest_features: BTreeMap<String, CrateFeatureSpec> = BTreeMap::new();
    for &crate_name in CROSS_DEVICE_FEATURE_CRATES {
        let manifest_rel = format!("crates/{crate_name}/Cargo.toml");
        let manifest_path = repo_root.join(&manifest_rel);
        let parsed = match fs::read_to_string(&manifest_path)
            .map_err(|e| e.to_string())
            .and_then(|s| parse_toml(&s).map_err(|e| e.to_string()))
        {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!(
                    "Failed to parse `{manifest_rel}` for `docs/cross-device.md` feature matrix check: {e}"
                ));
                continue;
            }
        };

        let mut default_features = BTreeSet::new();
        let mut all_features = BTreeSet::new();
        if let Some(feat_table) = parsed.get("features").and_then(TomlValue::as_table) {
            if let Some(defaults) = feat_table.get("default").and_then(TomlValue::as_array) {
                for item in defaults {
                    if let Some(s) = item.as_str() {
                        default_features.insert(s.to_string());
                    }
                }
            }
            for key in feat_table.keys() {
                if key != "default" {
                    all_features.insert(key.clone());
                }
            }
        }

        manifest_features.insert(
            crate_name.to_string(),
            CrateFeatureSpec {
                default_features,
                all_features,
            },
        );
    }

    let android_apk_present = repo_root.join("android/app/build.gradle.kts").is_file();
    validate_cross_device_feature_matrix(
        &cross_device_md,
        &manifest_features,
        android_apk_present,
        errors,
    );
}

fn extract_crate_name_from_cell(cell: &str) -> Option<String> {
    let trimmed = cell.trim();
    let inner = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split("](").next().unwrap_or(rest)
    } else {
        trimmed
    };
    let name = inner.trim().trim_matches('`');
    if !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        Some(name.to_string())
    } else {
        None
    }
}

fn parse_quoted_feature_list(cell: &str) -> Option<BTreeSet<String>> {
    let start = cell.find('[')?;
    let end = cell[start + 1..].find(']')? + start + 1;
    let inner = cell[start + 1..end].trim();
    let mut out = BTreeSet::new();
    if inner.is_empty() {
        return Some(out);
    }
    let mut rest = inner;
    while let Some(q1) = rest.find('"') {
        rest = &rest[q1 + 1..];
        let q2 = rest.find('"')?;
        let feat = rest[..q2].trim();
        if !feat.is_empty() {
            out.insert(feat.to_string());
        }
        rest = &rest[q2 + 1..];
    }
    Some(out)
}

pub(super) fn validate_cross_device_feature_matrix(
    cross_device_md: &str,
    manifest_features: &BTreeMap<String, CrateFeatureSpec>,
    android_apk_present: bool,
    errors: &mut Vec<String>,
) {
    let mut rows: BTreeMap<String, (usize, String, String)> = BTreeMap::new();
    for (idx, line) in cross_device_md.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if !trimmed.starts_with('|') {
            continue;
        }
        let cells: Vec<&str> = trimmed.split('|').skip(1).collect();
        if cells.len() < 4 {
            continue;
        }
        if let Some(crate_name) = extract_crate_name_from_cell(cells[0])
            && manifest_features.contains_key(&crate_name)
        {
            rows.insert(
                crate_name,
                (
                    line_no,
                    cells[1].trim().to_string(),
                    cells[2].trim().to_string(),
                ),
            );
        }
    }

    for (crate_name, spec) in manifest_features {
        let Some((line_no, default_cell, gates_cell)) = rows.get(crate_name) else {
            errors.push(format!(
                "`docs/cross-device.md` feature table is missing a row for `{crate_name}` (defined in `crates/{crate_name}/Cargo.toml`)."
            ));
            continue;
        };

        match parse_quoted_feature_list(default_cell) {
            None => errors.push(format!(
                "`docs/cross-device.md:{line_no}` Default Features cell for `{crate_name}` must list a bracketed array (expected `{:?}`).",
                spec.default_features.iter().collect::<Vec<_>>()
            )),
            Some(doc_defaults) if doc_defaults != spec.default_features => {
                let missing: Vec<&String> = spec.default_features.difference(&doc_defaults).collect();
                let extra: Vec<&String> = doc_defaults.difference(&spec.default_features).collect();
                errors.push(format!(
                    "`docs/cross-device.md:{line_no}` Default Features for `{crate_name}` drifted from `crates/{crate_name}/Cargo.toml`: missing={missing:?}, extra={extra:?}."
                ));
            }
            _ => {}
        }

        let missing_gates: Vec<&String> = spec
            .all_features
            .iter()
            .filter(|feat| !gates_cell.contains(&format!("`{feat}`")))
            .collect();
        if !missing_gates.is_empty() {
            errors.push(format!(
                "`docs/cross-device.md:{line_no}` Feature Gate(s) for `{crate_name}` is missing Cargo feature(s) from `crates/{crate_name}/Cargo.toml`: {missing_gates:?}."
            ));
        }
    }

    if android_apk_present {
        let lower = cross_device_md.to_ascii_lowercase();
        for stale in [
            "full android (kotlin/jni aar) and ios (swift/xcframework) host shell packaging remains deferred",
            "android host shell remains deferred",
            "android apk remains deferred",
        ] {
            if lower.contains(stale) {
                errors.push(format!(
                    "`docs/cross-device.md` contains stale Android deferral claim `{stale}`, but `android/app/build.gradle.kts` ships an installable Android APK shell on `main`."
                ));
            }
        }
    }
}

pub(super) fn check_capability_truth_invariants(
    repo_root: &Path,
    readme: &str,
    errors: &mut Vec<String>,
) {
    let egui_default_fonts_enabled = fs::read_to_string(repo_root.join("Cargo.toml"))
        .ok()
        .and_then(|s| parse_toml(&s).ok())
        .and_then(|t| {
            t.get("workspace")
                .and_then(|w| w.get("dependencies"))
                .and_then(|d| d.get("egui"))
                .and_then(|e| e.get("features"))
                .and_then(TomlValue::as_array)
                .map(|arr| arr.iter().any(|v| v.as_str() == Some("default_fonts")))
        })
        .unwrap_or(false);

    let browser_app_toml = fs::read_to_string(repo_root.join("crates/browser-app/Cargo.toml"))
        .ok()
        .and_then(|s| parse_toml(&s).ok());
    let browser_app_has_net = browser_app_toml
        .as_ref()
        .and_then(|t| t.get("features"))
        .and_then(|f| f.get("net"))
        .is_some();
    let browser_app_has_gui_wgpu = browser_app_toml
        .as_ref()
        .and_then(|t| t.get("features"))
        .and_then(|f| f.get("gui-wgpu"))
        .is_some();

    let third_party_crate_count = fs::read_to_string(repo_root.join("THIRD_PARTY_LICENSES.md"))
        .ok()
        .and_then(|s| parse_third_party_licenses_crate_count(&s));

    let security_md = fs::read_to_string(repo_root.join("docs/security.md")).unwrap_or_default();
    let architecture_md =
        fs::read_to_string(repo_root.join("docs/architecture.md")).unwrap_or_default();
    let llms_txt = fs::read_to_string(repo_root.join("llms.txt")).unwrap_or_default();
    let changelog_md = fs::read_to_string(repo_root.join("CHANGELOG.md")).unwrap_or_default();

    validate_capability_truth_invariants(
        egui_default_fonts_enabled,
        browser_app_has_net,
        browser_app_has_gui_wgpu,
        third_party_crate_count,
        &security_md,
        &architecture_md,
        &llms_txt,
        &changelog_md,
        readme,
        errors,
    );
}

pub(super) fn parse_third_party_licenses_crate_count(content: &str) -> Option<usize> {
    for line in content.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("total third-party crates") {
            let digits: String = line.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<usize>() {
                return Some(n);
            }
        }
    }
    None
}

pub(super) fn extract_third_party_crate_count_mentions(text: &str) -> Vec<(usize, String, usize)> {
    let mut out = Vec::new();
    let mut in_fence = false;
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_digit() {
                let prev_ok = i == 0
                    || !(bytes[i - 1].is_ascii_alphanumeric()
                        || bytes[i - 1] == b'_'
                        || bytes[i - 1] == b'#');
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b',') {
                    i += 1;
                }
                if !prev_ok {
                    continue;
                }
                let raw_num = &lower[start..i];
                let clean_num: String = raw_num.chars().filter(|c| c.is_ascii_digit()).collect();
                let Ok(count) = clean_num.parse::<usize>() else {
                    continue;
                };
                let mut j = i;
                while j < bytes.len()
                    && (bytes[j].is_ascii_whitespace() || bytes[j] == b'`' || bytes[j] == b'*')
                {
                    j += 1;
                }
                for phrase in [
                    "third-party crates",
                    "third-party crate",
                    "third party crates",
                    "third party crate",
                ] {
                    if lower[j..].starts_with(phrase) {
                        let end = j + phrase.len();
                        let next_ok = end == bytes.len()
                            || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
                        if next_ok {
                            out.push((line_no, line[start..end].to_string(), count));
                            break;
                        }
                    }
                }
            } else {
                i += 1;
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_capability_truth_invariants(
    egui_default_fonts_enabled: bool,
    browser_app_has_net: bool,
    browser_app_has_gui_wgpu: bool,
    third_party_crate_count: Option<usize>,
    security_md: &str,
    architecture_md: &str,
    llms_txt: &str,
    changelog_md: &str,
    readme_md: &str,
    errors: &mut Vec<String>,
) {
    if egui_default_fonts_enabled {
        for (doc_name, content) in [
            ("docs/security.md", security_md),
            ("docs/architecture.md", architecture_md),
        ] {
            check_no_stale_default_fonts_claim(doc_name, content, errors);
        }
    }

    if browser_app_has_net {
        let stale_net_phrases = [
            "no outbound network transport",
            "no outbound http",
            "no live http transport",
            "concrete network transports",
            "network transports remain planned",
        ];
        for (doc_name, content) in [("docs/security.md", security_md), ("llms.txt", llms_txt)] {
            check_no_stale_phrases(
                doc_name,
                content,
                &stale_net_phrases,
                "`crates/browser-app/Cargo.toml` enables the opt-in `net` feature",
                errors,
            );
        }
    }

    if browser_app_has_gui_wgpu {
        let stale_gui_phrases = [
            "live gpu/gui chrome",
            "gpu/gui chrome remain planned",
            "no gui-wgpu",
            "gui-wgpu is absent",
            "gui-wgpu remains planned",
        ];
        for (doc_name, content) in [("docs/security.md", security_md), ("llms.txt", llms_txt)] {
            check_no_stale_phrases(
                doc_name,
                content,
                &stale_gui_phrases,
                "`crates/browser-app/Cargo.toml` enables the opt-in `gui-wgpu` feature",
                errors,
            );
        }
    }

    if let Some(expected_count) = third_party_crate_count {
        for (doc_name, content) in [
            ("docs/security.md", security_md),
            ("docs/architecture.md", architecture_md),
            ("CHANGELOG.md", changelog_md),
            ("README.md", readme_md),
            ("llms.txt", llms_txt),
        ] {
            for (line_no, matched, found_count) in extract_third_party_crate_count_mentions(content)
            {
                if found_count != expected_count {
                    errors.push(format!(
                        "`{doc_name}:{line_no}` cites `{matched}`, but `THIRD_PARTY_LICENSES.md` lists `{expected_count}` total third-party crates (update the count or defer to `THIRD_PARTY_LICENSES.md`)."
                    ));
                }
            }
        }
    }
}

fn check_no_stale_default_fonts_claim(doc_name: &str, content: &str, errors: &mut Vec<String>) {
    let mut in_fence = false;
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if !lower.contains("default_fonts") {
            continue;
        }
        let stale_negation = [
            "removed",
            "without `default_fonts`",
            "without default_fonts",
            "disabled",
            "omitted",
            "no `default_fonts`",
            "no default_fonts",
            "no egui `default_fonts`",
            "no egui default_fonts",
            "eliminated",
        ]
        .iter()
        .any(|marker| lower.contains(marker));
        if stale_negation {
            errors.push(format!(
                "`{doc_name}:{line_no}` claims `egui` `default_fonts` is removed/disabled, but root `Cargo.toml` enables `egui` `features = [\"default_fonts\"]`."
            ));
        }
    }
}

fn check_no_stale_phrases(
    doc_name: &str,
    content: &str,
    phrases: &[&str],
    reason: &str,
    errors: &mut Vec<String>,
) {
    let mut in_fence = false;
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        for phrase in phrases {
            if lower.contains(phrase) {
                errors.push(format!(
                    "`{doc_name}:{line_no}` contains stale capability claim `{phrase}`, but {reason}."
                ));
            }
        }
    }
}
