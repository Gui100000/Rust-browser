//! On-disk glob existence verification and `.github/labeler.yml` glob parity
//! checks for `hot-surfaces.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use super::{HotSurfaceRegistry, glob_matches};

pub fn check_glob_existence(registry: &HotSurfaceRegistry, repo_root: &Path) -> Vec<String> {
    let mut repo_files = Vec::new();
    let mut errors = Vec::new();
    collect_repo_files(repo_root, repo_root, &mut repo_files, &mut errors);
    if !errors.is_empty() {
        return errors;
    }

    for surface in &registry.surfaces {
        for glob in &surface.globs {
            if !repo_files.iter().any(|path| glob_matches(glob, path)) {
                errors.push(format!(
                    "Hot surface `{}` glob `{}` matches no files on disk under `{}`. Update the stale glob in `hot-surfaces.json` (and keep `.github/labeler.yml` in sync) if the file was moved or modularized.",
                    surface.id,
                    glob,
                    repo_root.display()
                ));
            }
        }
    }
    errors
}

fn collect_repo_files(
    repo_root: &Path,
    dir: &Path,
    files: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            errors.push(format!(
                "Unable to walk repository directory `{}` to verify hot-surface globs: {err}",
                dir.display()
            ));
            return;
        }
    };

    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if ft.is_dir() {
            let name = entry.file_name();
            if name == ".git" || name == "target" {
                continue;
            }
            collect_repo_files(repo_root, &path, files, errors);
        } else if (ft.is_file() || (ft.is_symlink() && path.is_file()))
            && let Ok(rel) = path.strip_prefix(repo_root)
        {
            files.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
}

pub fn check_labeler_parity(registry: &HotSurfaceRegistry, labeler_text: &str) -> Vec<String> {
    let declared_labels = parse_labeler_globs(labeler_text);
    let mut errors = Vec::new();
    let mut registry_labels = BTreeSet::new();

    for surface in &registry.surfaces {
        registry_labels.insert(surface.label.as_str());
        let Some(labeler_globs) = declared_labels.get(&surface.label) else {
            errors.push(format!(
                "Hot surface `{}` label `{}` is missing from `.github/labeler.yml`. Add a `{}` section with matching `any-glob-to-any-file` globs.",
                surface.id, surface.label, surface.label
            ));
            continue;
        };

        let registry_globs: BTreeSet<&str> = surface.globs.iter().map(String::as_str).collect();
        let labeler_set: BTreeSet<&str> = labeler_globs.iter().map(String::as_str).collect();

        let missing_in_labeler: Vec<&str> =
            registry_globs.difference(&labeler_set).copied().collect();
        if !missing_in_labeler.is_empty() {
            errors.push(format!(
                "Hot surface `{}` (`{}`) glob drift: `hot-surfaces.json` declares {} missing from `.github/labeler.yml` `any-glob-to-any-file`. Update `.github/labeler.yml` or `hot-surfaces.json` so both match.",
                surface.id,
                surface.label,
                missing_in_labeler.join(", ")
            ));
        }

        let extra_in_labeler: Vec<&str> =
            labeler_set.difference(&registry_globs).copied().collect();
        if !extra_in_labeler.is_empty() {
            errors.push(format!(
                "Hot surface `{}` (`{}`) glob drift: `.github/labeler.yml` `any-glob-to-any-file` declares {} missing from `hot-surfaces.json`. Update `hot-surfaces.json` or `.github/labeler.yml` so both match.",
                surface.id,
                surface.label,
                extra_in_labeler.join(", ")
            ));
        }
    }

    for label in declared_labels.keys() {
        if label.starts_with("hot-surface:") && !registry_labels.contains(label.as_str()) {
            errors.push(format!(
                "Label `{label}` is declared in `.github/labeler.yml` but missing from `hot-surfaces.json`. Add it to `hot-surfaces.json` or remove the stale section from `.github/labeler.yml`."
            ));
        }
    }
    errors
}

fn parse_labeler_globs(labeler_text: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut labels: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut current_label: Option<String> = None;
    let mut glob_block: Option<(usize, bool)> = None;

    for raw_line in labeler_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        if indent == 0 {
            glob_block = None;
            current_label = None;
            let without_comment = line.split(" #").next().unwrap_or(line).trim_end();
            if let Some(key_raw) = without_comment.strip_suffix(':') {
                let key = parse_yaml_scalar(key_raw);
                if !key.is_empty() {
                    labels.entry(key.clone()).or_default();
                    current_label = Some(key);
                }
            }
            continue;
        }

        let Some(ref label) = current_label else {
            continue;
        };

        if let Some((key_indent, allow_same_indent)) = glob_block {
            let in_block = if allow_same_indent {
                indent >= key_indent && trimmed.starts_with('-') && !trimmed.ends_with(':')
            } else {
                indent > key_indent
            };
            if in_block {
                if let Some(item_raw) = trimmed.strip_prefix('-') {
                    let glob = parse_yaml_scalar(item_raw);
                    if !glob.is_empty() {
                        labels.entry(label.clone()).or_default().insert(glob);
                    }
                }
                continue;
            }
            glob_block = None;
        }

        let (had_dash, key_part) = match trimmed.strip_prefix("- ") {
            Some(rest) => (true, rest.trim_start()),
            None => (false, trimmed),
        };
        if let Some(after_key) = key_part.strip_prefix("any-glob-to-any-file:") {
            let val = after_key.trim();
            if val.is_empty() || val.starts_with('#') {
                glob_block = Some((indent, !had_dash));
            } else if val.starts_with('[') && val.ends_with(']') {
                for item in val[1..val.len() - 1].split(',') {
                    let glob = parse_yaml_scalar(item);
                    if !glob.is_empty() {
                        labels.entry(label.clone()).or_default().insert(glob);
                    }
                }
            } else {
                let glob = parse_yaml_scalar(val);
                if !glob.is_empty() {
                    labels.entry(label.clone()).or_default().insert(glob);
                }
            }
        }
    }
    labels
}

fn parse_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    for quote in ['"', '\''] {
        if let Some(rest) = trimmed.strip_prefix(quote)
            && let Some(end) = rest.find(quote)
        {
            return rest[..end].trim().to_string();
        }
    }
    trimmed
        .split(" #")
        .next()
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}
