//! Upstream third-party `NOTICE*` collection and deterministic rendering helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::json::JsonValue;

use super::{NoticeEntry, SECTION_RULE, SUB_RULE, read_package_name};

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

pub(super) fn normalize_path_str(path: &Path) -> String {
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
