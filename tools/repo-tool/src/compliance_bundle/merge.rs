//! License-output and CycloneDX 1.5 SBOM merging and validation helpers.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::JsonValue;

use super::{SECTION_RULE, SUB_RULE};

/// Merges one or more `cargo about generate` outputs rendered with `about.hbs`
/// into a single deduplicated `THIRD_PARTY_LICENSES.txt`.
///
/// License blocks are keyed by `(license_header, normalized_license_text)` so
/// distinct copyright holders under the same SPDX identifier are preserved,
/// while identical blocks appearing in multiple manifests have their crate
/// lists deduplicated and merged.
pub fn merge_about_outputs(outputs: &[String], label: &str) -> String {
    if outputs.is_empty() {
        return String::new();
    }

    let mut parsed_blocks: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut parsed_any = false;

    for output in outputs {
        let normalized = output.replace("\r\n", "\n");
        let blocks = parse_about_hbs_blocks(&normalized);
        if blocks.is_empty() {
            parsed_any = false;
            break;
        }
        parsed_any = true;
        for (license_header, text, crates) in blocks {
            parsed_blocks
                .entry((license_header, text))
                .or_default()
                .extend(crates);
        }
    }

    if !parsed_any {
        return outputs
            .iter()
            .map(|s| s.trim_end())
            .collect::<Vec<_>>()
            .join(&format!("\n\n{SECTION_RULE}\n\n"))
            + "\n";
    }

    let mut overview_crates: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for ((license_header, _), crates) in &parsed_blocks {
        let entry = overview_crates.entry(license_header.as_str()).or_default();
        for c in crates {
            entry.insert(c.as_str());
        }
    }

    let mut out = String::new();
    out.push_str("THIRD-PARTY SOFTWARE LICENSES\n");
    out.push_str("=============================\n\n");
    out.push_str(&format!(
        "This distribution of {label} incorporates third-party\n\
         open-source Rust crates. The licenses for those components are summarized\n\
         and reproduced below.\n\n"
    ));
    out.push_str("License Overview\n");
    out.push_str("----------------\n");
    for (license_header, crates) in &overview_crates {
        out.push_str(&format!("- {license_header}: {} crate(s)\n", crates.len()));
    }
    out.push('\n');
    out.push_str(SECTION_RULE);
    out.push('\n');

    for ((license_header, text), crates) in &parsed_blocks {
        out.push('\n');
        out.push_str(&format!("License: {license_header}\n"));
        out.push_str("Crates:\n");
        for crate_line in crates {
            out.push_str(&format!("  - {crate_line}\n"));
        }
        out.push('\n');
        out.push_str(SUB_RULE);
        out.push('\n');
        out.push_str(text);
        if !text.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(SECTION_RULE);
        out.push('\n');
    }

    out
}

fn parse_about_hbs_blocks(input: &str) -> Vec<(String, String, Vec<String>)> {
    let mut blocks = Vec::new();
    let segments: Vec<&str> = input.split(SECTION_RULE).collect();
    for seg in segments.into_iter().skip(1) {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((header_part, text_part)) = trimmed.split_once(SUB_RULE) else {
            continue;
        };
        let mut license_header = None;
        let mut crates = Vec::new();
        for line in header_part.lines() {
            let l = line.trim();
            if let Some(rest) = l.strip_prefix("License:") {
                let h = rest.trim();
                if !h.is_empty() {
                    license_header = Some(h.to_string());
                }
            } else if let Some(rest) = l.strip_prefix("- ") {
                let c = rest.trim();
                if !c.is_empty() {
                    crates.push(c.to_string());
                }
            }
        }
        if let Some(header) = license_header {
            let text = text_part.trim_matches('\n').to_string();
            blocks.push((header, text, crates));
        }
    }
    blocks
}

/// Merges and deduplicates one or more CycloneDX 1.5 JSON SBOM documents.
pub fn merge_cyclonedx_sboms(sboms: &[JsonValue]) -> Result<JsonValue, String> {
    if sboms.is_empty() {
        return Err("cannot merge zero CycloneDX SBOM documents".to_string());
    }

    let mut base_map = sboms[0]
        .as_object()
        .cloned()
        .ok_or_else(|| "CycloneDX SBOM root must be a JSON object".to_string())?;

    let mut components_by_key: BTreeMap<String, JsonValue> = BTreeMap::new();
    let mut deps_by_ref: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut has_dependencies_field = false;

    for (idx, sbom) in sboms.iter().enumerate() {
        let bom_format = sbom.get("bomFormat").and_then(JsonValue::as_str);
        if bom_format != Some("CycloneDX") {
            return Err(format!(
                "SBOM #{idx} has invalid bomFormat (expected `CycloneDX`, got {bom_format:?})"
            ));
        }
        let spec_version = sbom.get("specVersion").and_then(JsonValue::as_str);
        if spec_version != Some("1.5") {
            return Err(format!(
                "SBOM #{idx} has unsupported specVersion (expected `1.5`, got {spec_version:?})"
            ));
        }
        let components = sbom
            .get("components")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| format!("SBOM #{idx} is missing `components` array"))?;
        if components.is_empty() {
            return Err(format!("SBOM #{idx} has an empty `components` array"));
        }

        for comp in components {
            if comp.as_object().is_none() {
                continue;
            }
            let key = component_dedup_key(comp);
            components_by_key.entry(key).or_insert_with(|| comp.clone());
        }

        if let Some(deps) = sbom.get("dependencies").and_then(JsonValue::as_array) {
            has_dependencies_field = true;
            for dep in deps {
                let Some(dep_ref) = dep.get("ref").and_then(JsonValue::as_str) else {
                    continue;
                };
                let entry = deps_by_ref.entry(dep_ref.to_string()).or_default();
                if let Some(depends_on) = dep.get("dependsOn").and_then(JsonValue::as_array) {
                    for target_ref in depends_on.iter().filter_map(JsonValue::as_str) {
                        entry.insert(target_ref.to_string());
                    }
                }
            }
        }
    }

    let mut merged_components: Vec<JsonValue> = components_by_key.into_values().collect();
    merged_components.sort_by_key(component_sort_key);
    base_map.insert(
        "components".to_string(),
        JsonValue::Array(merged_components),
    );

    if has_dependencies_field {
        let merged_deps: Vec<JsonValue> = deps_by_ref
            .into_iter()
            .map(|(dep_ref, targets)| {
                let mut obj = BTreeMap::new();
                obj.insert("ref".to_string(), JsonValue::String(dep_ref));
                obj.insert(
                    "dependsOn".to_string(),
                    JsonValue::Array(targets.into_iter().map(JsonValue::String).collect()),
                );
                JsonValue::Object(obj)
            })
            .collect();
        base_map.insert("dependencies".to_string(), JsonValue::Array(merged_deps));
    }

    Ok(JsonValue::Object(base_map))
}

fn component_dedup_key(comp: &JsonValue) -> String {
    if let Some(bom_ref) = comp.get("bom-ref").and_then(JsonValue::as_str)
        && !bom_ref.trim().is_empty()
    {
        return format!("ref:{}", bom_ref.trim());
    }
    if let Some(purl) = comp.get("purl").and_then(JsonValue::as_str)
        && !purl.trim().is_empty()
    {
        return format!("purl:{}", purl.trim());
    }
    let name = comp
        .get("name")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim();
    let version = comp
        .get("version")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim();
    format!("nv:{name}@{version}")
}

fn component_sort_key(comp: &JsonValue) -> (String, String, String, String) {
    let name = comp
        .get("name")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let version = comp
        .get("version")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let bom_ref = comp
        .get("bom-ref")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    (name.to_lowercase(), name, version, bom_ref)
}

/// Validates that a CycloneDX SBOM contains every expected crate and omits every
/// forbidden crate.
pub fn validate_sbom_crates(
    sbom: &JsonValue,
    expected_crates: &[String],
    forbidden_crates: &[String],
) -> Result<(), String> {
    let components = sbom
        .get("components")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "CycloneDX SBOM is missing `components` array".to_string())?;
    if components.is_empty() {
        return Err("CycloneDX SBOM has no components".to_string());
    }

    let present: BTreeSet<&str> = components
        .iter()
        .filter_map(|c| c.get("name").and_then(JsonValue::as_str))
        .collect();

    let missing: Vec<&str> = expected_crates
        .iter()
        .map(String::as_str)
        .filter(|name| !name.is_empty() && !present.contains(*name))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "CycloneDX SBOM is missing expected crate(s): {}",
            missing.join(", ")
        ));
    }

    let found_forbidden: Vec<&str> = forbidden_crates
        .iter()
        .map(String::as_str)
        .filter(|name| !name.is_empty() && present.contains(*name))
        .collect();
    if !found_forbidden.is_empty() {
        return Err(format!(
            "CycloneDX SBOM contains forbidden crate(s): {}",
            found_forbidden.join(", ")
        ));
    }

    Ok(())
}
