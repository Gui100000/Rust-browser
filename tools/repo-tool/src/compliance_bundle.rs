//! Unified Pure-Rust compliance bundle generator (`generate-compliance-bundle`).
//!
//! Coordinates pinned `cargo-about` (`0.9.3`), pinned `cargo-cyclonedx` (`0.5.10`),
//! and `cargo metadata --filter-platform <target> --locked` across one or more
//! `(manifest, features)` pairs to produce:
//! - Unified, deduplicated `THIRD_PARTY_LICENSES.txt`
//! - Deduplicated upstream `NOTICE`
//! - Merged, deduplicated CycloneDX 1.5 `.cdx.json` SBOM with expected and
//!   forbidden crate validation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::json::{JsonValue, parse_json};
use crate::toml_parser::{TomlValue, parse_toml};

const SECTION_RULE: &str =
    "================================================================================";
const SUB_RULE: &str =
    "--------------------------------------------------------------------------------";

/// Single Cargo manifest + feature selection participating in a compliance bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSpec {
    pub manifest_path: PathBuf,
    pub features: Option<String>,
    pub no_default_features: bool,
    pub describe: String,
}

/// CLI options for `repo-tool generate-compliance-bundle`.
#[derive(Debug, Clone)]
pub struct ComplianceBundleOptions {
    pub repo_root: PathBuf,
    pub target: Option<String>,
    pub manifests: Vec<ManifestSpec>,
    pub output_dir: PathBuf,
    pub licenses_out: Option<PathBuf>,
    pub notice_out: Option<PathBuf>,
    pub sbom_out: PathBuf,
    pub about_config: Option<PathBuf>,
    pub about_template: Option<PathBuf>,
    pub label: String,
    pub expected_crates: Vec<String>,
    pub forbidden_crates: Vec<String>,
}

/// A single collected upstream `NOTICE*` file for a third-party crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeEntry {
    pub package_name: String,
    pub package_version: String,
    pub file_name: String,
    pub content: String,
}

/// Entrypoint for `repo-tool generate-compliance-bundle`.
pub fn run_generate_compliance_bundle(opts: ComplianceBundleOptions) -> i32 {
    match execute_compliance_bundle(opts) {
        Ok(summary) => {
            println!("{summary}");
            0
        }
        Err(err) => {
            eprintln!("ERROR: {err}");
            1
        }
    }
}

fn execute_compliance_bundle(opts: ComplianceBundleOptions) -> Result<String, String> {
    if opts.manifests.is_empty() {
        return Err("at least one --manifest must be specified".to_string());
    }

    let repo_root = fs::canonicalize(&opts.repo_root).unwrap_or(opts.repo_root);
    let target = match opts.target {
        Some(t) if !t.trim().is_empty() => t.trim().to_string(),
        _ => detect_host_target(&repo_root)?,
    };

    let output_dir = resolve_path(&repo_root, &opts.output_dir);
    fs::create_dir_all(&output_dir).map_err(|e| {
        format!(
            "failed to create output directory {}: {e}",
            output_dir.display()
        )
    })?;

    let licenses_out = opts
        .licenses_out
        .map(|p| resolve_path(&repo_root, &p))
        .unwrap_or_else(|| output_dir.join("THIRD_PARTY_LICENSES.txt"));
    let notice_out = opts
        .notice_out
        .map(|p| resolve_path(&repo_root, &p))
        .unwrap_or_else(|| output_dir.join("NOTICE"));
    let sbom_out = resolve_path(&repo_root, &opts.sbom_out);

    for path in [&licenses_out, &notice_out, &sbom_out] {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
    }

    let about_config = opts
        .about_config
        .map(|p| resolve_path(&repo_root, &p))
        .unwrap_or_else(|| repo_root.join("about.toml"));
    let about_template = opts
        .about_template
        .map(|p| resolve_path(&repo_root, &p))
        .unwrap_or_else(|| repo_root.join("about.hbs"));

    let mut about_outputs = Vec::with_capacity(opts.manifests.len());
    let mut sbom_docs = Vec::with_capacity(opts.manifests.len());
    let mut metadata_pairs: Vec<(JsonValue, PathBuf)> = Vec::with_capacity(opts.manifests.len());

    for (idx, spec) in opts.manifests.iter().enumerate() {
        let resolved_manifest = resolve_path(&repo_root, &spec.manifest_path);
        if !resolved_manifest.is_file() {
            return Err(format!(
                "manifest not found: {}",
                resolved_manifest.display()
            ));
        }

        let about_text = run_cargo_about(
            &repo_root,
            spec,
            &resolved_manifest,
            &target,
            &about_config,
            &about_template,
            idx,
        )?;
        about_outputs.push(about_text);

        let sbom = run_cargo_cyclonedx(&repo_root, spec, &resolved_manifest, &target)?;
        sbom_docs.push(sbom);

        let meta = run_cargo_metadata(&repo_root, spec, &resolved_manifest, &target)?;
        metadata_pairs.push((meta, resolved_manifest));
    }

    let unified_licenses = merge_about_outputs(&about_outputs, &opts.label);
    if unified_licenses.trim().is_empty() {
        return Err("generated THIRD_PARTY_LICENSES.txt is empty".to_string());
    }
    fs::write(&licenses_out, &unified_licenses)
        .map_err(|e| format!("failed to write {}: {e}", licenses_out.display()))?;

    let merged_sbom = merge_cyclonedx_sboms(&sbom_docs)?;
    validate_sbom_crates(&merged_sbom, &opts.expected_crates, &opts.forbidden_crates)?;
    let sbom_json = merged_sbom.to_json_string_pretty();
    fs::write(&sbom_out, &sbom_json)
        .map_err(|e| format!("failed to write {}: {e}", sbom_out.display()))?;

    let meta_refs: Vec<(&JsonValue, &Path)> = metadata_pairs
        .iter()
        .map(|(m, p)| (m, p.as_path()))
        .collect();
    let notice_entries = collect_notices_from_metadata(&meta_refs)?;
    let rendered_notice = render_notice_file(&notice_entries, &opts.label);
    fs::write(&notice_out, &rendered_notice)
        .map_err(|e| format!("failed to write {}: {e}", notice_out.display()))?;

    let component_count = merged_sbom
        .get("components")
        .and_then(JsonValue::as_array)
        .map(<[JsonValue]>::len)
        .unwrap_or(0);

    Ok(format!(
        "Generated compliance bundle for target `{target}` ({} manifest(s), {component_count} SBOM component(s), {} upstream NOTICE section(s)):\n  - {}\n  - {}\n  - {}",
        opts.manifests.len(),
        notice_entries.len(),
        licenses_out.display(),
        notice_out.display(),
        sbom_out.display(),
    ))
}

fn resolve_path(repo_root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        repo_root.join(path)
    }
}

fn detect_host_target(repo_root: &Path) -> Result<String, String> {
    let output = Command::new("rustc")
        .arg("-vV")
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("failed to spawn `rustc -vV`: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`rustc -vV` failed with exit code {:?}",
            output.status.code()
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if let Some(host) = line.strip_prefix("host:") {
            let trimmed = host.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }
    Err("could not determine host target triple from `rustc -vV`".to_string())
}

fn run_cargo_about(
    repo_root: &Path,
    spec: &ManifestSpec,
    manifest_path: &Path,
    target: &str,
    about_config: &Path,
    about_template: &Path,
    index: usize,
) -> Result<String, String> {
    let tmp_out = std::env::temp_dir().join(format!(
        "repo_tool_about_{}_{index}.txt",
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp_out);

    let mut cmd = Command::new("cargo");
    cmd.args(["about", "generate", "--locked", "--fail", "--config"])
        .arg(about_config)
        .arg("--manifest-path")
        .arg(manifest_path);
    if spec.no_default_features {
        cmd.arg("--no-default-features");
    }
    if let Some(features) = spec.features.as_deref()
        && !features.trim().is_empty()
    {
        cmd.arg("--features").arg(features.trim());
    }
    cmd.arg("--target")
        .arg(target)
        .arg("-o")
        .arg(&tmp_out)
        .arg(about_template)
        .current_dir(repo_root);

    let output = cmd
        .output()
        .map_err(|e| format!("failed to spawn `cargo about generate`: {e}"))?;
    if !output.status.success() {
        let _ = fs::remove_file(&tmp_out);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "`cargo about generate` failed for {} (exit {:?}):\n{}\n{}",
            manifest_path.display(),
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        ));
    }

    let text = fs::read_to_string(&tmp_out).map_err(|e| {
        format!(
            "failed to read cargo-about output {}: {e}",
            tmp_out.display()
        )
    })?;
    let _ = fs::remove_file(&tmp_out);
    if text.trim().is_empty() {
        return Err(format!(
            "`cargo about generate` produced empty output for {}",
            manifest_path.display()
        ));
    }
    Ok(text)
}

fn run_cargo_cyclonedx(
    repo_root: &Path,
    spec: &ManifestSpec,
    manifest_path: &Path,
    target: &str,
) -> Result<JsonValue, String> {
    let manifest_dir = manifest_path.parent().ok_or_else(|| {
        format!(
            "manifest has no parent directory: {}",
            manifest_path.display()
        )
    })?;
    let pkg_name = read_package_name(manifest_path)?;

    let preferred_name = if spec.describe == "binaries" {
        format!("{pkg_name}_bin.cdx.json")
    } else {
        format!("{pkg_name}.cdx.json")
    };
    let preferred_path = manifest_dir.join(&preferred_name);

    let existing_cdx: BTreeSet<PathBuf> = list_cdx_json_files(manifest_dir);
    let _ = fs::remove_file(&preferred_path);

    let mut cmd = Command::new("cargo");
    cmd.args(["cyclonedx", "--manifest-path"])
        .arg(manifest_path);
    if spec.no_default_features {
        cmd.arg("--no-default-features");
    }
    if let Some(features) = spec.features.as_deref()
        && !features.trim().is_empty()
    {
        cmd.arg("--features").arg(features.trim());
    }
    cmd.args([
        "--format",
        "json",
        "--spec-version",
        "1.5",
        "--describe",
        &spec.describe,
        "--target",
        target,
    ])
    .current_dir(repo_root);

    let output = cmd
        .output()
        .map_err(|e| format!("failed to spawn `cargo cyclonedx`: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "`cargo cyclonedx` failed for {} (exit {:?}):\n{}\n{}",
            manifest_path.display(),
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        ));
    }

    let generated_path = if preferred_path.is_file() {
        preferred_path
    } else {
        let after_cdx = list_cdx_json_files(manifest_dir);
        after_cdx
            .difference(&existing_cdx)
            .next()
            .cloned()
            .ok_or_else(|| {
                format!(
                    "expected CycloneDX SBOM file `{preferred_name}` not found in {}",
                    manifest_dir.display()
                )
            })?
    };

    let raw = fs::read_to_string(&generated_path).map_err(|e| {
        format!(
            "failed to read generated SBOM {}: {e}",
            generated_path.display()
        )
    })?;
    let _ = fs::remove_file(&generated_path);

    parse_json(&raw).map_err(|e| {
        format!(
            "failed to parse generated CycloneDX JSON {}: {e}",
            generated_path.display()
        )
    })
}

fn list_cdx_json_files(dir: &Path) -> BTreeSet<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return BTreeSet::new();
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name.ends_with(".cdx.json"))
        })
        .collect()
}

fn run_cargo_metadata(
    repo_root: &Path,
    spec: &ManifestSpec,
    manifest_path: &Path,
    target: &str,
) -> Result<JsonValue, String> {
    let mut cmd = Command::new("cargo");
    cmd.args(["metadata", "--manifest-path"]).arg(manifest_path);
    if spec.no_default_features {
        cmd.arg("--no-default-features");
    }
    if let Some(features) = spec.features.as_deref()
        && !features.trim().is_empty()
    {
        cmd.arg("--features").arg(features.trim());
    }
    cmd.args([
        "--format-version",
        "1",
        "--locked",
        "--filter-platform",
        target,
    ])
    .current_dir(repo_root);

    let output = cmd
        .output()
        .map_err(|e| format!("failed to spawn `cargo metadata`: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`cargo metadata` failed for {} (target {target}, exit {:?}):\n{}",
            manifest_path.display(),
            output.status.code(),
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8(output.stdout)
        .map_err(|e| format!("invalid UTF-8 from `cargo metadata`: {e}"))?;
    parse_json(&stdout).map_err(|e| format!("failed to parse `cargo metadata` JSON: {e}"))
}

fn read_package_name(manifest_path: &Path) -> Result<String, String> {
    let text = fs::read_to_string(manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    let parsed = parse_toml(&text)
        .map_err(|e| format!("failed to parse {}: {e}", manifest_path.display()))?;
    parsed
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(TomlValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            format!(
                "missing `[package].name` in manifest {}",
                manifest_path.display()
            )
        })
}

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
            if !comp.as_object().is_some() {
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

/// Collects and deduplicates non-dev third-party `NOTICE*` files across one or
/// more `cargo metadata` JSON documents.
pub fn collect_notices_from_metadata(
    metadata_docs: &[(&JsonValue, &Path)],
) -> Result<Vec<NoticeEntry>, String> {
    let mut notices_by_key: BTreeMap<(String, String, String), String> = BTreeMap::new();

    for (metadata, manifest_path) in metadata_docs {
        let packages = metadata
            .get("packages")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "cargo metadata is missing `packages` array".to_string())?;
        let nodes = metadata
            .get("resolve")
            .and_then(|r| r.get("nodes"))
            .and_then(JsonValue::as_array)
            .ok_or_else(|| "cargo metadata is missing `resolve.nodes` array".to_string())?;

        let mut pkg_by_id: BTreeMap<&str, &JsonValue> = BTreeMap::new();
        for pkg in packages {
            if let Some(id) = pkg.get("id").and_then(JsonValue::as_str) {
                pkg_by_id.insert(id, pkg);
            }
        }

        let mut node_by_id: BTreeMap<&str, &JsonValue> = BTreeMap::new();
        for node in nodes {
            if let Some(id) = node.get("id").and_then(JsonValue::as_str) {
                node_by_id.insert(id, node);
            }
        }

        let root_ids = find_root_package_ids(metadata, packages, manifest_path)?;
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut stack: Vec<String> = root_ids;

        while let Some(pid) = stack.pop() {
            if !visited.insert(pid.clone()) {
                continue;
            }
            let Some(node) = node_by_id.get(pid.as_str()) else {
                continue;
            };
            let Some(deps) = node.get("deps").and_then(JsonValue::as_array) else {
                continue;
            };
            for dep in deps {
                if is_dev_only_dep(dep) {
                    continue;
                }
                if let Some(dep_pkg) = dep.get("pkg").and_then(JsonValue::as_str) {
                    stack.push(dep_pkg.to_string());
                }
            }
        }

        for pid in visited {
            let Some(pkg) = pkg_by_id.get(pid.as_str()) else {
                continue;
            };
            // Skip workspace / path-only packages (`source: null`).
            if matches!(pkg.get("source"), None | Some(JsonValue::Null)) {
                continue;
            }
            let pkg_name = pkg
                .get("name")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            let pkg_version = pkg
                .get("version")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            let Some(pkg_manifest) = pkg.get("manifest_path").and_then(JsonValue::as_str) else {
                continue;
            };
            let Some(pkg_dir) = Path::new(pkg_manifest).parent() else {
                continue;
            };
            if !pkg_dir.is_dir() {
                continue;
            }

            let Ok(entries) = fs::read_dir(pkg_dir) else {
                continue;
            };
            let mut notice_paths: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|name| name.to_ascii_uppercase().starts_with("NOTICE"))
                })
                .collect();
            notice_paths.sort();

            for notice_path in notice_paths {
                let Some(file_name) = notice_path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let Ok(bytes) = fs::read(&notice_path) else {
                    continue;
                };
                let text = String::from_utf8_lossy(&bytes).trim().to_string();
                if text.is_empty() {
                    continue;
                }
                notices_by_key
                    .entry((
                        pkg_name.to_string(),
                        pkg_version.to_string(),
                        file_name.to_string(),
                    ))
                    .or_insert(text);
            }
        }
    }

    Ok(notices_by_key
        .into_iter()
        .map(
            |((package_name, package_version, file_name), content)| NoticeEntry {
                package_name,
                package_version,
                file_name,
                content,
            },
        )
        .collect())
}

fn find_root_package_ids(
    metadata: &JsonValue,
    packages: &[JsonValue],
    manifest_path: &Path,
) -> Result<Vec<String>, String> {
    if let Some(root) = metadata
        .get("resolve")
        .and_then(|r| r.get("root"))
        .and_then(JsonValue::as_str)
        && !root.is_empty()
    {
        return Ok(vec![root.to_string()]);
    }

    let canon_target = fs::canonicalize(manifest_path).ok();
    let normalized_target = normalize_path_str(manifest_path);

    let mut matched = Vec::new();
    for pkg in packages {
        let Some(id) = pkg.get("id").and_then(JsonValue::as_str) else {
            continue;
        };
        let Some(pkg_manifest) = pkg.get("manifest_path").and_then(JsonValue::as_str) else {
            continue;
        };
        let pkg_path = Path::new(pkg_manifest);
        let is_match = if let (Some(ct), Ok(cp)) = (&canon_target, fs::canonicalize(pkg_path)) {
            *ct == cp
        } else {
            normalize_path_str(pkg_path) == normalized_target
        };
        if is_match {
            matched.push(id.to_string());
        }
    }

    if !matched.is_empty() {
        return Ok(matched);
    }

    if let Ok(pkg_name) = read_package_name(manifest_path) {
        let by_name: Vec<String> = packages
            .iter()
            .filter(|p| p.get("name").and_then(JsonValue::as_str) == Some(pkg_name.as_str()))
            .filter_map(|p| p.get("id").and_then(JsonValue::as_str).map(str::to_string))
            .collect();
        if !by_name.is_empty() {
            return Ok(by_name);
        }
    }

    Err(format!(
        "could not resolve root package for manifest {} in cargo metadata",
        manifest_path.display()
    ))
}

fn normalize_path_str(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn is_dev_only_dep(dep: &JsonValue) -> bool {
    let Some(kinds) = dep.get("dep_kinds").and_then(JsonValue::as_array) else {
        return false;
    };
    !kinds.is_empty()
        && kinds
            .iter()
            .all(|k| k.get("kind").and_then(JsonValue::as_str) == Some("dev"))
}

/// Renders collected upstream `NOTICE` entries into a deterministic `NOTICE` file.
pub fn render_notice_file(entries: &[NoticeEntry], label: &str) -> String {
    let mut out = format!(
        "THIRD-PARTY NOTICES\n\
         ===================\n\n\
         This file collects upstream NOTICE files from third-party dependencies\n\
         included in {label}.\n\n"
    );

    if entries.is_empty() {
        out.push_str("No upstream NOTICE files were found in third-party dependencies.\n");
        return out;
    }

    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(SECTION_RULE);
        out.push('\n');
        out.push_str(&format!(
            "Package: {} {} ({})\n",
            entry.package_name, entry.package_version, entry.file_name
        ));
        out.push_str(SUB_RULE);
        out.push('\n');
        out.push_str(&entry.content);
        out.push('\n');
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "repo_tool_compliance_bundle_{name}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn merges_and_deduplicates_notices_across_multiple_manifests_and_excludes_dev_deps() {
        let root = temp_dir("multi_manifest_notice");
        let app_manifest = root.join("crates/browser-app/Cargo.toml");
        let ffi_manifest = root.join("crates/browser-app-ffi/Cargo.toml");
        let shared_dir = root.join("vendor/shared-crate-1.0.0");
        let adblock_dir = root.join("vendor/adblock-0.13.7");
        let dev_dir = root.join("vendor/dev-only-0.1.0");

        for dir in [
            app_manifest.parent().expect("app dir"),
            ffi_manifest.parent().expect("ffi dir"),
            &shared_dir,
            &adblock_dir,
            &dev_dir,
        ] {
            fs::create_dir_all(dir).expect("create dir");
        }

        fs::write(&app_manifest, "[package]\nname = \"browser-app\"\n").expect("write app");
        fs::write(&ffi_manifest, "[package]\nname = \"browser-app-ffi\"\n").expect("write ffi");
        fs::write(
            shared_dir.join("Cargo.toml"),
            "[package]\nname = \"shared-crate\"\n",
        )
        .expect("write shared");
        fs::write(
            shared_dir.join("NOTICE"),
            "Copyright Shared Crate Authors\n",
        )
        .expect("write shared notice");
        fs::write(
            adblock_dir.join("Cargo.toml"),
            "[package]\nname = \"adblock\"\n",
        )
        .expect("write adblock");
        fs::write(adblock_dir.join("NOTICE.txt"), "Brave Adblock Notice\n")
            .expect("write adblock notice");
        fs::write(
            dev_dir.join("Cargo.toml"),
            "[package]\nname = \"dev-only\"\n",
        )
        .expect("write dev");
        fs::write(dev_dir.join("NOTICE"), "Should Not Appear\n").expect("write dev notice");

        let app_meta = parse_json(&format!(
            r#"{{
                "packages": [
                    {{
                        "id": "path+browser-app",
                        "name": "browser-app",
                        "version": "0.1.0",
                        "source": null,
                        "manifest_path": "{app}"
                    }},
                    {{
                        "id": "reg+shared-crate@1.0.0",
                        "name": "shared-crate",
                        "version": "1.0.0",
                        "source": "registry+https://github.com/rust-lang/crates.io-index",
                        "manifest_path": "{shared}"
                    }},
                    {{
                        "id": "reg+dev-only@0.1.0",
                        "name": "dev-only",
                        "version": "0.1.0",
                        "source": "registry+https://github.com/rust-lang/crates.io-index",
                        "manifest_path": "{dev}"
                    }}
                ],
                "resolve": {{
                    "root": null,
                    "nodes": [
                        {{
                            "id": "path+browser-app",
                            "deps": [
                                {{ "pkg": "reg+shared-crate@1.0.0", "dep_kinds": [{{ "kind": null }}] }},
                                {{ "pkg": "reg+dev-only@0.1.0", "dep_kinds": [{{ "kind": "dev" }}] }}
                            ]
                        }},
                        {{ "id": "reg+shared-crate@1.0.0", "deps": [] }},
                        {{ "id": "reg+dev-only@0.1.0", "deps": [] }}
                    ]
                }}
            }}"#,
            app = normalize_path_str(&app_manifest),
            shared = normalize_path_str(&shared_dir.join("Cargo.toml")),
            dev = normalize_path_str(&dev_dir.join("Cargo.toml")),
        ))
        .expect("valid app metadata");

        let ffi_meta = parse_json(&format!(
            r#"{{
                "packages": [
                    {{
                        "id": "path+browser-app-ffi",
                        "name": "browser-app-ffi",
                        "version": "0.1.0",
                        "source": null,
                        "manifest_path": "{ffi}"
                    }},
                    {{
                        "id": "reg+shared-crate@1.0.0",
                        "name": "shared-crate",
                        "version": "1.0.0",
                        "source": "registry+https://github.com/rust-lang/crates.io-index",
                        "manifest_path": "{shared}"
                    }},
                    {{
                        "id": "reg+adblock@0.13.7",
                        "name": "adblock",
                        "version": "0.13.7",
                        "source": "registry+https://github.com/rust-lang/crates.io-index",
                        "manifest_path": "{adblock}"
                    }}
                ],
                "resolve": {{
                    "root": null,
                    "nodes": [
                        {{
                            "id": "path+browser-app-ffi",
                            "deps": [
                                {{ "pkg": "reg+shared-crate@1.0.0", "dep_kinds": [{{ "kind": null }}] }},
                                {{ "pkg": "reg+adblock@0.13.7", "dep_kinds": [{{ "kind": null }}] }}
                            ]
                        }},
                        {{ "id": "reg+shared-crate@1.0.0", "deps": [] }},
                        {{ "id": "reg+adblock@0.13.7", "deps": [] }}
                    ]
                }}
            }}"#,
            ffi = normalize_path_str(&ffi_manifest),
            shared = normalize_path_str(&shared_dir.join("Cargo.toml")),
            adblock = normalize_path_str(&adblock_dir.join("Cargo.toml")),
        ))
        .expect("valid ffi metadata");

        let entries = collect_notices_from_metadata(&[
            (&app_meta, app_manifest.as_path()),
            (&ffi_meta, ffi_manifest.as_path()),
        ])
        .expect("collect notices");

        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].package_name, "adblock");
        assert_eq!(entries[0].file_name, "NOTICE.txt");
        assert_eq!(entries[1].package_name, "shared-crate");
        assert_eq!(entries[1].file_name, "NOTICE");

        let rendered = render_notice_file(&entries, "Rust-browser (browser-app + browser-app-ffi)");
        assert!(rendered.contains("Brave Adblock Notice"));
        assert!(rendered.contains("Copyright Shared Crate Authors"));
        assert!(!rendered.contains("Should Not Appear"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn merges_cyclonedx_1_5_sboms_deduplicating_components_and_dependencies() {
        let app_sbom = parse_json(
            r#"{
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [
                    { "bom-ref": "wgpu@30.0.0", "name": "wgpu", "version": "30.0.0" },
                    { "bom-ref": "wasmi@2.0.0", "name": "wasmi", "version": "2.0.0" }
                ],
                "dependencies": [
                    { "ref": "browser-app@0.1.0", "dependsOn": ["wgpu@30.0.0", "wasmi@2.0.0"] },
                    { "ref": "wasmi@2.0.0", "dependsOn": ["dep-a@1.0.0"] }
                ]
            }"#,
        )
        .expect("valid app sbom");

        let ffi_sbom = parse_json(
            r#"{
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [
                    { "bom-ref": "wasmi@2.0.0", "name": "wasmi", "version": "2.0.0" },
                    { "bom-ref": "adblock@0.13.7", "name": "adblock", "version": "0.13.7" }
                ],
                "dependencies": [
                    { "ref": "browser-app-ffi@0.1.0", "dependsOn": ["adblock@0.13.7", "wasmi@2.0.0"] },
                    { "ref": "wasmi@2.0.0", "dependsOn": ["dep-a@1.0.0", "dep-b@1.0.0"] }
                ]
            }"#,
        )
        .expect("valid ffi sbom");

        let merged = merge_cyclonedx_sboms(&[app_sbom, ffi_sbom]).expect("merge sboms");
        let components = merged
            .get("components")
            .and_then(JsonValue::as_array)
            .expect("components");
        let names: Vec<&str> = components
            .iter()
            .filter_map(|c| c.get("name").and_then(JsonValue::as_str))
            .collect();
        assert_eq!(names, vec!["adblock", "wasmi", "wgpu"]);

        let deps = merged
            .get("dependencies")
            .and_then(JsonValue::as_array)
            .expect("dependencies");
        let wasmi_dep = deps
            .iter()
            .find(|d| d.get("ref").and_then(JsonValue::as_str) == Some("wasmi@2.0.0"))
            .expect("wasmi dep");
        let wasmi_targets: Vec<&str> = wasmi_dep
            .get("dependsOn")
            .and_then(JsonValue::as_array)
            .expect("dependsOn")
            .iter()
            .filter_map(JsonValue::as_str)
            .collect();
        assert_eq!(wasmi_targets, vec!["dep-a@1.0.0", "dep-b@1.0.0"]);

        // Pretty JSON roundtrips cleanly.
        let pretty = merged.to_json_string_pretty();
        let reparsed = parse_json(&pretty).expect("reparsed pretty sbom");
        assert_eq!(merged, reparsed);
    }

    #[test]
    fn validates_expected_and_forbidden_sbom_crates() {
        let sbom = parse_json(
            r#"{
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    { "name": "adblock", "version": "0.13.7" },
                    { "name": "vello_cpu", "version": "0.0.4" },
                    { "name": "wasmi", "version": "2.0.0" }
                ]
            }"#,
        )
        .expect("valid sbom");

        assert!(
            validate_sbom_crates(
                &sbom,
                &["adblock".into(), "wasmi".into()],
                &["rustls-rustcrypto".into()],
            )
            .is_ok()
        );

        let missing_err = validate_sbom_crates(
            &sbom,
            &["adblock".into(), "redb".into()],
            &["rustls-rustcrypto".into()],
        )
        .expect_err("missing expected crate must fail");
        assert!(missing_err.contains("redb"));

        let forbidden_sbom = parse_json(
            r#"{
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    { "name": "adblock", "version": "0.13.7" },
                    { "name": "rustls-rustcrypto", "version": "0.1.0-pre.0" }
                ]
            }"#,
        )
        .expect("valid sbom");
        let forbidden_err = validate_sbom_crates(
            &forbidden_sbom,
            &["adblock".into()],
            &["rustls-rustcrypto".into()],
        )
        .expect_err("forbidden crate must fail");
        assert!(forbidden_err.contains("rustls-rustcrypto"));
    }

    #[test]
    fn merges_multiple_about_hbs_outputs_and_recomputes_overview() {
        let out_a = format!(
            "THIRD-PARTY SOFTWARE LICENSES\n=============================\n\n\
             License Overview\n----------------\n- MIT License (MIT): 1 crate(s)\n\n\
             {SECTION_RULE}\n\n\
             License: MIT License (MIT)\nCrates:\n  - shared 1.0.0\n  - wgpu 30.0.0\n\n\
             {SUB_RULE}\nMIT TEXT\n{SECTION_RULE}\n"
        );
        let out_b = format!(
            "THIRD-PARTY SOFTWARE LICENSES\n=============================\n\n\
             License Overview\n----------------\n- MIT License (MIT): 1 crate(s)\n- Mozilla Public License 2.0 (MPL-2.0): 1 crate(s)\n\n\
             {SECTION_RULE}\n\n\
             License: MIT License (MIT)\nCrates:\n  - shared 1.0.0\n\n\
             {SUB_RULE}\nMIT TEXT\n{SECTION_RULE}\n\n\
             License: Mozilla Public License 2.0 (MPL-2.0)\nCrates:\n  - adblock 0.13.7\n\n\
             {SUB_RULE}\nMPL-2.0 TEXT\n{SECTION_RULE}\n"
        );

        let merged = merge_about_outputs(
            &[out_a, out_b],
            "Rust-browser (browser-app + browser-app-ffi)",
        );
        assert!(merged.contains("- MIT License (MIT): 2 crate(s)"));
        assert!(merged.contains("- Mozilla Public License 2.0 (MPL-2.0): 1 crate(s)"));
        assert_eq!(merged.matches("  - shared 1.0.0").count(), 1);
        assert!(merged.contains("  - wgpu 30.0.0"));
        assert!(merged.contains("  - adblock 0.13.7"));
        assert!(merged.contains("MPL-2.0 TEXT"));
    }
}
