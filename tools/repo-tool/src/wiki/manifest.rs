//! Wiki manifest JSON parsing, page discovery, slug formatting, and sidebar rendering.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::json::{JsonValue, parse_json};

use super::links::normalize_posix_path;
use super::{CrateDiscoveryRule, FlatDiscoveryRule, PageMapping, SidebarSection, WikiManifest};

pub fn parse_wiki_manifest(raw: &str) -> Result<WikiManifest, String> {
    let root = parse_json(raw).map_err(|e| format!("Invalid wiki-manifest JSON: {e}"))?;
    let repository = required_str(&root, "repository")?;
    let default_branch = required_str(&root, "default_branch")?;
    let sidebar_title = required_str(&root, "sidebar_title")?;

    let sidebar_sections_val = root
        .get("sidebar_sections")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "Manifest missing array `sidebar_sections`".to_string())?;
    let mut sidebar_sections = Vec::with_capacity(sidebar_sections_val.len());
    for (idx, item) in sidebar_sections_val.iter().enumerate() {
        let id = required_str(item, "id").map_err(|e| format!("sidebar_sections[{idx}]: {e}"))?;
        let heading =
            required_str(item, "heading").map_err(|e| format!("sidebar_sections[{idx}]: {e}"))?;
        sidebar_sections.push(SidebarSection { id, heading });
    }

    let core_pages_val = root
        .get("core_pages")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "Manifest missing array `core_pages`".to_string())?;
    let mut core_pages = Vec::with_capacity(core_pages_val.len());
    for (idx, item) in core_pages_val.iter().enumerate() {
        let source = required_str(item, "source").map_err(|e| format!("core_pages[{idx}]: {e}"))?;
        let slug = required_str(item, "slug").map_err(|e| format!("core_pages[{idx}]: {e}"))?;
        let label = required_str(item, "label").map_err(|e| format!("core_pages[{idx}]: {e}"))?;
        let section =
            required_str(item, "section").map_err(|e| format!("core_pages[{idx}]: {e}"))?;
        core_pages.push(PageMapping {
            source,
            slug,
            label,
            section,
        });
    }

    let discovery = root.get("discovery");
    let extra_docs = discovery
        .and_then(|d| d.get("extra_docs"))
        .map(parse_flat_discovery_rule)
        .transpose()?;
    let adrs = discovery
        .and_then(|d| d.get("adrs"))
        .map(parse_flat_discovery_rule)
        .transpose()?;
    let crates = discovery
        .and_then(|d| d.get("crates"))
        .map(parse_crate_discovery_rule)
        .transpose()?;

    Ok(WikiManifest {
        repository,
        default_branch,
        sidebar_title,
        sidebar_sections,
        core_pages,
        extra_docs,
        adrs,
        crates,
    })
}

fn parse_flat_discovery_rule(val: &JsonValue) -> Result<FlatDiscoveryRule, String> {
    Ok(FlatDiscoveryRule {
        dir: required_str(val, "dir")?,
        extension: required_str(val, "extension")?,
        exclude: optional_str_array(val, "exclude")?,
        slug_prefix: optional_str(val, "slug_prefix").unwrap_or_default(),
        section: required_str(val, "section")?,
    })
}

fn parse_crate_discovery_rule(val: &JsonValue) -> Result<CrateDiscoveryRule, String> {
    Ok(CrateDiscoveryRule {
        dir: required_str(val, "dir")?,
        filename: required_str(val, "filename")?,
        exclude: optional_str_array(val, "exclude")?,
        slug_prefix: optional_str(val, "slug_prefix").unwrap_or_default(),
        section: required_str(val, "section")?,
    })
}

fn required_str(obj: &JsonValue, key: &str) -> Result<String, String> {
    let s = obj
        .get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| format!("missing string field `{key}`"))?;
    if s.trim().is_empty() {
        return Err(format!("string field `{key}` must not be empty"));
    }
    Ok(s.to_string())
}

fn optional_str(obj: &JsonValue, key: &str) -> Option<String> {
    obj.get(key).and_then(JsonValue::as_str).map(String::from)
}

fn optional_str_array(obj: &JsonValue, key: &str) -> Result<Vec<String>, String> {
    let Some(val) = obj.get(key) else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| format!("field `{key}` must be an array of strings"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| format!("field `{key}` must contain only strings"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

pub fn resolve_all_pages(
    repo_root: &Path,
    manifest: &WikiManifest,
) -> Result<Vec<PageMapping>, Vec<String>> {
    let mut pages = manifest.core_pages.clone();
    let mapped_sources: BTreeSet<String> = pages
        .iter()
        .map(|p| normalize_posix_path(&p.source).unwrap_or_else(|| p.source.clone()))
        .collect();
    let mut errors = Vec::new();

    if let Some(rule) = &manifest.extra_docs {
        match discover_flat_pages(repo_root, rule, &mapped_sources, false) {
            Ok(mut discovered) => pages.append(&mut discovered),
            Err(err) => errors.push(err),
        }
    }

    if let Some(rule) = &manifest.adrs {
        match discover_flat_pages(repo_root, rule, &mapped_sources, true) {
            Ok(mut discovered) => pages.append(&mut discovered),
            Err(err) => errors.push(err),
        }
    }

    if let Some(rule) = &manifest.crates {
        match discover_crate_pages(repo_root, rule, &mapped_sources) {
            Ok(mut discovered) => pages.append(&mut discovered),
            Err(err) => errors.push(err),
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(pages)
}

fn discover_flat_pages(
    repo_root: &Path,
    rule: &FlatDiscoveryRule,
    mapped_sources: &BTreeSet<String>,
    is_adr: bool,
) -> Result<Vec<PageMapping>, String> {
    let dir_path = repo_root.join(&rule.dir);
    let entries = fs::read_dir(&dir_path)
        .map_err(|e| format!("Failed to read discovery directory `{}`: {e}", rule.dir))?;
    let exclude_set: BTreeSet<&str> = rule.exclude.iter().map(String::as_str).collect();

    let mut file_names: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("Failed to inspect `{}`: {e}", rule.dir))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(&rule.extension) || exclude_set.contains(name) {
            continue;
        }
        file_names.push(name.to_string());
    }
    file_names.sort();

    let mut out = Vec::new();
    for name in file_names {
        let rel = format!("{}/{name}", rule.dir.trim_end_matches('/'));
        let canonical = normalize_posix_path(&rel).unwrap_or(rel);
        if mapped_sources.contains(&canonical) {
            continue;
        }
        let stem = name.strip_suffix(&rule.extension).unwrap_or(&name);
        let slug = format!("{}{}", rule.slug_prefix, title_case_slug(stem));
        let label = if is_adr {
            format_adr_label(stem)
        } else {
            title_case_label(stem)
        };
        out.push(PageMapping {
            source: canonical,
            slug,
            label,
            section: rule.section.clone(),
        });
    }
    Ok(out)
}

fn discover_crate_pages(
    repo_root: &Path,
    rule: &CrateDiscoveryRule,
    mapped_sources: &BTreeSet<String>,
) -> Result<Vec<PageMapping>, String> {
    let dir_path = repo_root.join(&rule.dir);
    let entries = fs::read_dir(&dir_path).map_err(|e| {
        format!(
            "Failed to read crate discovery directory `{}`: {e}",
            rule.dir
        )
    })?;
    let exclude_set: BTreeSet<&str> = rule.exclude.iter().map(String::as_str).collect();

    let mut crate_names: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("Failed to inspect `{}`: {e}", rule.dir))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if exclude_set.contains(name) {
            continue;
        }
        if path.join(&rule.filename).is_file() {
            crate_names.push(name.to_string());
        }
    }
    crate_names.sort();

    let mut out = Vec::new();
    for crate_name in crate_names {
        let rel = format!(
            "{}/{crate_name}/{}",
            rule.dir.trim_end_matches('/'),
            rule.filename
        );
        let canonical = normalize_posix_path(&rel).unwrap_or(rel);
        if mapped_sources.contains(&canonical) {
            continue;
        }
        let slug = format!("{}{crate_name}", rule.slug_prefix);
        out.push(PageMapping {
            source: canonical,
            slug,
            label: crate_name,
            section: rule.section.clone(),
        });
    }
    Ok(out)
}

pub fn title_case_slug(stem: &str) -> String {
    stem.split('-')
        .filter(|part| !part.is_empty())
        .map(capitalize_token)
        .collect::<Vec<_>>()
        .join("-")
}

fn title_case_label(stem: &str) -> String {
    stem.split('-')
        .filter(|part| !part.is_empty())
        .map(capitalize_token)
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_adr_label(stem: &str) -> String {
    let mut parts = stem.split('-').filter(|p| !p.is_empty());
    if let Some(first) = parts.next()
        && first.chars().all(|c| c.is_ascii_digit())
    {
        let rest: String = parts.map(capitalize_token).collect::<Vec<_>>().join(" ");
        if !rest.is_empty() {
            return format!("ADR {first}: {rest}");
        }
        return format!("ADR {first}");
    }
    title_case_label(stem)
}

fn capitalize_token(token: &str) -> String {
    let mut chars = token.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::new();
    for ch in first.to_uppercase() {
        out.push(ch);
    }
    out.push_str(chars.as_str());
    out
}

pub fn render_sidebar(manifest: &WikiManifest, pages: &[PageMapping]) -> String {
    let mut lines = Vec::new();
    lines.push(format!("### {}", manifest.sidebar_title));
    lines.push(String::new());

    for page in pages.iter().filter(|p| p.section == "top") {
        lines.push(format_wiki_sidebar_item(page));
    }

    for section in &manifest.sidebar_sections {
        let section_pages: Vec<&PageMapping> =
            pages.iter().filter(|p| p.section == section.id).collect();
        if section_pages.is_empty() {
            continue;
        }
        lines.push(String::new());
        lines.push(format!("#### {}", section.heading));
        for page in section_pages {
            lines.push(format_wiki_sidebar_item(page));
        }
    }

    lines.push(String::new());
    lines.join("\n")
}

fn format_wiki_sidebar_item(page: &PageMapping) -> String {
    if page.label == page.slug {
        format!("- [[{}]]", page.slug)
    } else {
        format!("- [[{}|{}]]", page.label, page.slug)
    }
}
