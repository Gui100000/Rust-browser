//! Pure-Rust (`std`-only) GitHub Wiki staging, Markdown link rewriting,
//! `_Sidebar.md` generation, and post-stage validation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::json::{JsonValue, parse_json};

pub const DEFAULT_MANIFEST_REL_PATH: &str = ".github/wiki-manifest.json";

#[derive(Debug, Clone)]
pub struct StageWikiOptions {
    pub repo_root: PathBuf,
    pub manifest: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub repo_override: Option<String>,
    pub branch_override: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidebarSection {
    pub id: String,
    pub heading: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageMapping {
    pub source: String,
    pub slug: String,
    pub label: String,
    pub section: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatDiscoveryRule {
    pub dir: String,
    pub extension: String,
    pub exclude: Vec<String>,
    pub slug_prefix: String,
    pub section: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateDiscoveryRule {
    pub dir: String,
    pub filename: String,
    pub exclude: Vec<String>,
    pub slug_prefix: String,
    pub section: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WikiManifest {
    pub repository: String,
    pub default_branch: String,
    pub sidebar_title: String,
    pub sidebar_sections: Vec<SidebarSection>,
    pub core_pages: Vec<PageMapping>,
    pub extra_docs: Option<FlatDiscoveryRule>,
    pub adrs: Option<FlatDiscoveryRule>,
    pub crates: Option<CrateDiscoveryRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageSummary {
    pub content_pages: usize,
    pub total_staged_files: usize,
    pub rewritten_links: usize,
    pub output_dir: PathBuf,
}

pub fn run_stage_wiki(opts: StageWikiOptions) -> i32 {
    let manifest_path = opts
        .manifest
        .unwrap_or_else(|| opts.repo_root.join(DEFAULT_MANIFEST_REL_PATH));
    let output_dir = opts
        .output
        .unwrap_or_else(|| std::env::temp_dir().join("rust-browser-wiki-stage"));

    match stage_wiki(
        &opts.repo_root,
        &manifest_path,
        &output_dir,
        opts.repo_override.as_deref(),
        opts.branch_override.as_deref(),
    ) {
        Ok(summary) => {
            println!(
                "Wiki staging PASSED: staged {} files ({} content pages + _Sidebar.md) into {}, rewrote {} relative links, 0 unrewritten relative links.",
                summary.total_staged_files,
                summary.content_pages,
                summary.output_dir.display(),
                summary.rewritten_links
            );
            0
        }
        Err(errors) => {
            eprintln!("ERROR: Wiki staging failed:");
            for err in errors {
                eprintln!("  - {err}");
            }
            1
        }
    }
}

pub fn stage_wiki(
    repo_root: &Path,
    manifest_path: &Path,
    output_dir: &Path,
    repo_override: Option<&str>,
    branch_override: Option<&str>,
) -> Result<StageSummary, Vec<String>> {
    let manifest_raw = fs::read_to_string(manifest_path).map_err(|e| {
        vec![format!(
            "Failed to read Wiki manifest `{}`: {e}",
            manifest_path.display()
        )]
    })?;
    let mut manifest = parse_wiki_manifest(&manifest_raw).map_err(|e| vec![e])?;
    if let Some(repo) = repo_override {
        manifest.repository = repo.to_string();
    }
    if let Some(branch) = branch_override {
        manifest.default_branch = branch.to_string();
    }

    let pages = resolve_all_pages(repo_root, &manifest)?;

    // Verify source files exist and are non-empty, and build canonical source -> slug map.
    let mut errors = Vec::new();
    let mut source_to_slug: BTreeMap<String, String> = BTreeMap::new();
    let mut staged_slugs: BTreeSet<String> = BTreeSet::new();
    let mut slug_ci_seen: BTreeMap<String, String> = BTreeMap::new();
    let mut page_contents: Vec<(PageMapping, String)> = Vec::with_capacity(pages.len());

    for page in pages {
        let canonical_src =
            normalize_posix_path(&page.source).unwrap_or_else(|| page.source.clone());
        if page.slug.is_empty() || page.slug.contains('/') || page.slug.contains('\\') {
            errors.push(format!(
                "Invalid Wiki slug `{}` for `{}`",
                page.slug, canonical_src
            ));
            continue;
        }
        let lower_slug = page.slug.to_ascii_lowercase();
        if let Some(prev) = slug_ci_seen.insert(lower_slug, canonical_src.clone()) {
            errors.push(format!(
                "Wiki slug collision on `{}` between `{prev}` and `{canonical_src}`",
                page.slug
            ));
            continue;
        }
        if source_to_slug
            .insert(canonical_src.clone(), page.slug.clone())
            .is_some()
        {
            errors.push(format!("Duplicate source mapping for `{canonical_src}`"));
            continue;
        }
        staged_slugs.insert(page.slug.clone());

        let full_src = repo_root.join(&canonical_src);
        match fs::read_to_string(&full_src) {
            Ok(content) if content.trim().is_empty() => {
                errors.push(format!("Empty mapped source document: `{canonical_src}`"));
            }
            Ok(content) => {
                page_contents.push((
                    PageMapping {
                        source: canonical_src,
                        ..page
                    },
                    content,
                ));
            }
            Err(e) => {
                errors.push(format!(
                    "Missing required mapped source document `{canonical_src}`: {e}"
                ));
            }
        }
    }

    if !staged_slugs.contains("Home") {
        errors.push("Wiki manifest must map a `Home` page (for `Home.md`).".to_string());
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    // Rewrite relative links in all content pages.
    let mut rewritten_pages: Vec<(PageMapping, String)> = Vec::with_capacity(page_contents.len());
    let mut total_rewritten = 0usize;
    for (page, content) in page_contents {
        match rewrite_markdown_links(
            &content,
            &page.source,
            repo_root,
            &source_to_slug,
            &manifest.repository,
            &manifest.default_branch,
        ) {
            Ok((rewritten, count)) => {
                total_rewritten += count;
                rewritten_pages.push((page, rewritten));
            }
            Err(mut link_errs) => errors.append(&mut link_errs),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    // Generate _Sidebar.md.
    let page_list: Vec<PageMapping> = rewritten_pages.iter().map(|(p, _)| p.clone()).collect();
    let sidebar = render_sidebar(&manifest, &page_list);

    // Clean and populate output directory.
    if output_dir.exists() {
        fs::remove_dir_all(output_dir).map_err(|e| {
            vec![format!(
                "Failed to clear staging directory `{}`: {e}",
                output_dir.display()
            )]
        })?;
    }
    fs::create_dir_all(output_dir).map_err(|e| {
        vec![format!(
            "Failed to create staging directory `{}`: {e}",
            output_dir.display()
        )]
    })?;

    for (page, content) in &rewritten_pages {
        let dst = output_dir.join(format!("{}.md", page.slug));
        fs::write(&dst, content).map_err(|e| {
            vec![format!(
                "Failed to write staged page `{}`: {e}",
                dst.display()
            )]
        })?;
    }
    let sidebar_path = output_dir.join("_Sidebar.md");
    fs::write(&sidebar_path, &sidebar)
        .map_err(|e| vec![format!("Failed to write `{}`: {e}", sidebar_path.display())])?;

    // Post-stage validation pass.
    validate_staged_directory(output_dir, &staged_slugs)?;

    Ok(StageSummary {
        content_pages: rewritten_pages.len(),
        total_staged_files: rewritten_pages.len() + 1,
        rewritten_links: total_rewritten,
        output_dir: output_dir.to_path_buf(),
    })
}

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

/// Rewrites all relative Markdown links outside fenced code blocks and inline code spans.
pub fn rewrite_markdown_links(
    content: &str,
    source_rel_path: &str,
    repo_root: &Path,
    source_to_slug: &BTreeMap<String, String>,
    repository: &str,
    branch: &str,
) -> Result<(String, usize), Vec<String>> {
    let mut out = String::with_capacity(content.len() + 256);
    let mut errors = Vec::new();
    let mut rewritten_count = 0usize;
    let mut fence: Option<(char, usize)> = None;

    for (line_idx, segment) in content.split_inclusive('\n').enumerate() {
        let line_no = line_idx + 1;
        let (line_body, line_ending) = strip_line_ending(segment);

        if let Some((fence_char, fence_len)) = fence {
            out.push_str(segment);
            if is_closing_fence(line_body, fence_char, fence_len) {
                fence = None;
            }
            continue;
        }

        if let Some(opened) = detect_opening_fence(line_body) {
            fence = Some(opened);
            out.push_str(segment);
            continue;
        }

        // Check for reference-style link definition: `[label]: target`
        if let Some(rewritten_ref) = try_rewrite_ref_definition(
            line_body,
            source_rel_path,
            line_no,
            repo_root,
            source_to_slug,
            repository,
            branch,
            &mut errors,
            &mut rewritten_count,
        ) {
            out.push_str(&rewritten_ref);
            out.push_str(line_ending);
            continue;
        }

        let rewritten_line = rewrite_inline_links_in_line(
            line_body,
            source_rel_path,
            line_no,
            repo_root,
            source_to_slug,
            repository,
            branch,
            &mut errors,
            &mut rewritten_count,
        );
        out.push_str(&rewritten_line);
        out.push_str(line_ending);
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    Ok((out, rewritten_count))
}

#[allow(clippy::too_many_arguments)]
fn rewrite_inline_links_in_line(
    line: &str,
    source_rel_path: &str,
    line_no: usize,
    repo_root: &Path,
    source_to_slug: &BTreeMap<String, String>,
    repository: &str,
    branch: &str,
    errors: &mut Vec<String>,
    rewritten_count: &mut usize,
) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;

    while i < bytes.len() {
        // Inline code span: preserve exact backtick run verbatim if closed on this line.
        if bytes[i] == b'`' {
            let run_start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let tick_len = i - run_start;
            if let Some(close_end) = find_closing_backticks(bytes, i, tick_len) {
                out.push_str(&line[run_start..close_end]);
                i = close_end;
            } else {
                out.push_str(&line[run_start..i]);
            }
            continue;
        }

        // Inline link or image destination following `](`.
        if bytes[i] == b']'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'('
            && let Some(close_paren) = find_link_dest_close(bytes, i + 2)
        {
            let raw_inner = &line[i + 2..close_paren];
            match rewrite_destination(
                raw_inner,
                source_rel_path,
                line_no,
                repo_root,
                source_to_slug,
                repository,
                branch,
            ) {
                Ok(Some(new_inner)) => {
                    *rewritten_count += 1;
                    out.push_str("](");
                    out.push_str(&new_inner);
                    out.push(')');
                }
                Ok(None) => {
                    out.push_str(&line[i..=close_paren]);
                }
                Err(err) => {
                    errors.push(err);
                    out.push_str(&line[i..=close_paren]);
                }
            }
            i = close_paren + 1;
            continue;
        }

        // Advance by one UTF-8 char.
        let ch_len = line[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        out.push_str(&line[i..i + ch_len]);
        i += ch_len;
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn try_rewrite_ref_definition(
    line: &str,
    source_rel_path: &str,
    line_no: usize,
    repo_root: &Path,
    source_to_slug: &BTreeMap<String, String>,
    repository: &str,
    branch: &str,
    errors: &mut Vec<String>,
    rewritten_count: &mut usize,
) -> Option<String> {
    let trimmed_start = line.trim_start_matches(' ');
    let leading_spaces = line.len() - trimmed_start.len();
    if leading_spaces > 3 || !trimmed_start.starts_with('[') {
        return None;
    }
    let close_bracket = trimmed_start.find("]:")?;
    if close_bracket <= 1 {
        return None;
    }
    let prefix = &line[..leading_spaces + close_bracket + 2];
    let after_colon = &trimmed_start[close_bracket + 2..];
    let ws_len = after_colon
        .bytes()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .count();
    let dest_and_rest = &after_colon[ws_len..];
    if dest_and_rest.is_empty() {
        return None;
    }

    match rewrite_destination(
        dest_and_rest,
        source_rel_path,
        line_no,
        repo_root,
        source_to_slug,
        repository,
        branch,
    ) {
        Ok(Some(new_dest)) => {
            *rewritten_count += 1;
            Some(format!("{prefix}{}{new_dest}", &after_colon[..ws_len]))
        }
        Ok(None) => None,
        Err(err) => {
            errors.push(err);
            None
        }
    }
}

fn rewrite_destination(
    raw_inner: &str,
    source_rel_path: &str,
    line_no: usize,
    repo_root: &Path,
    source_to_slug: &BTreeMap<String, String>,
    repository: &str,
    branch: &str,
) -> Result<Option<String>, String> {
    let trimmed = raw_inner.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let (target_raw, wrapped_angles, trailing_rest) = split_target_and_title(trimmed);
    if target_raw.is_empty() || is_non_relative_target(target_raw) {
        return Ok(None);
    }

    let (path_and_query, fragment) = match target_raw.find('#') {
        Some(idx) => (&target_raw[..idx], Some(&target_raw[idx..])),
        None => (target_raw, None),
    };
    let (path_part, query) = match path_and_query.find('?') {
        Some(idx) => (&path_and_query[..idx], Some(&path_and_query[idx..])),
        None => (path_and_query, None),
    };
    if path_part.is_empty() {
        return Ok(None);
    }

    let parent_dir = Path::new(source_rel_path)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let joined = parent_dir.join(path_part);
    let Some(normalized_rel) = normalize_posix_path(&joined.to_string_lossy()) else {
        return Err(format!(
            "{source_rel_path}:{line_no}: relative link `{target_raw}` escapes repository root"
        ));
    };

    let full_target = repo_root.join(&normalized_rel);
    if !full_target.exists() {
        return Err(format!(
            "{source_rel_path}:{line_no}: broken relative link `{target_raw}` (resolved to `{normalized_rel}`)"
        ));
    }

    let rewritten_url = if let Some(target_slug) = source_to_slug.get(&normalized_rel) {
        let mut s = target_slug.clone();
        if let Some(frag) = fragment {
            s.push_str(frag);
        }
        s
    } else {
        let kind = if full_target.is_dir() { "tree" } else { "blob" };
        let mut s = format!("https://github.com/{repository}/{kind}/{branch}/{normalized_rel}");
        if let Some(q) = query {
            s.push_str(q);
        }
        if let Some(frag) = fragment {
            s.push_str(frag);
        }
        s
    };

    let formatted = if wrapped_angles {
        format!("<{rewritten_url}>{trailing_rest}")
    } else {
        format!("{rewritten_url}{trailing_rest}")
    };
    Ok(Some(formatted))
}

fn validate_staged_directory(
    output_dir: &Path,
    staged_slugs: &BTreeSet<String>,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();

    for required in ["Home.md", "_Sidebar.md"] {
        let p = output_dir.join(required);
        match fs::read_to_string(&p) {
            Ok(text) if text.trim().is_empty() => {
                errors.push(format!("Staged Wiki file `{required}` is empty"));
            }
            Ok(_) => {}
            Err(e) => {
                errors.push(format!("Staged Wiki is missing `{required}`: {e}"));
            }
        }
    }

    let entries = match fs::read_dir(output_dir) {
        Ok(entries) => entries,
        Err(e) => {
            errors.push(format!(
                "Failed to read staged directory `{}`: {e}",
                output_dir.display()
            ));
            return Err(errors);
        }
    };

    let mut md_files: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("md") {
            md_files.push(path);
        }
    }
    md_files.sort();

    for md_path in md_files {
        let file_name = md_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("<unknown>");
        let Ok(content) = fs::read_to_string(&md_path) else {
            errors.push(format!("Failed to read staged file `{file_name}`"));
            continue;
        };

        if file_name == "_Sidebar.md" {
            validate_sidebar_links(&content, staged_slugs, &mut errors);
            continue;
        }

        validate_staged_markdown_links(file_name, &content, staged_slugs, &mut errors);
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(())
}

fn validate_sidebar_links(
    content: &str,
    staged_slugs: &BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let mut rest = line;
        while let Some(start) = rest.find("[[") {
            let after_open = &rest[start + 2..];
            let Some(end) = after_open.find("]]") else {
                break;
            };
            let inner = &after_open[..end];
            let slug = inner.rsplit_once('|').map(|(_, s)| s).unwrap_or(inner);
            if !staged_slugs.contains(slug) {
                errors.push(format!(
                    "_Sidebar.md:{line_no}: Wiki link target `{slug}` is not a staged page"
                ));
            }
            rest = &after_open[end + 2..];
        }
    }
}

fn validate_staged_markdown_links(
    file_name: &str,
    content: &str,
    staged_slugs: &BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    let mut fence: Option<(char, usize)> = None;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');

        if let Some((fence_char, fence_len)) = fence {
            if is_closing_fence(line, fence_char, fence_len) {
                fence = None;
            }
            continue;
        }
        if let Some(opened) = detect_opening_fence(line) {
            fence = Some(opened);
            continue;
        }

        // Check reference-style link definitions.
        let trimmed_start = line.trim_start_matches(' ');
        if line.len() - trimmed_start.len() <= 3
            && trimmed_start.starts_with('[')
            && let Some(close_bracket) = trimmed_start.find("]:")
            && close_bracket > 1
        {
            let after_colon = trimmed_start[close_bracket + 2..].trim_start();
            if !after_colon.is_empty() {
                let (target, _, _) = split_target_and_title(after_colon);
                validate_staged_target(file_name, line_no, target, staged_slugs, errors);
                continue;
            }
        }

        // Scan inline links outside inline code spans.
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                let run_start = i;
                while i < bytes.len() && bytes[i] == b'`' {
                    i += 1;
                }
                let tick_len = i - run_start;
                if let Some(close_end) = find_closing_backticks(bytes, i, tick_len) {
                    i = close_end;
                }
                continue;
            }
            if bytes[i] == b']'
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'('
                && let Some(close_paren) = find_link_dest_close(bytes, i + 2)
            {
                let raw_inner = line[i + 2..close_paren].trim();
                let (target, _, _) = split_target_and_title(raw_inner);
                validate_staged_target(file_name, line_no, target, staged_slugs, errors);
                i = close_paren + 1;
                continue;
            }
            i += 1;
        }
    }
}

fn validate_staged_target(
    file_name: &str,
    line_no: usize,
    target: &str,
    staged_slugs: &BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    if target.is_empty() || is_non_relative_target(target) {
        return;
    }
    let slug_part = target.split('#').next().unwrap_or("");
    if slug_part.contains('/')
        || slug_part.contains('\\')
        || slug_part.starts_with('.')
        || slug_part.ends_with(".md")
    {
        errors.push(format!(
            "{file_name}:{line_no}: unrewritten relative Markdown link `{target}`"
        ));
        return;
    }
    if !staged_slugs.contains(slug_part) {
        errors.push(format!(
            "{file_name}:{line_no}: Wiki link target `{target}` does not match any staged page slug"
        ));
    }
}

/// Returns relative paths of `.md` files in `wiki_dir` that are absent from `staged_md_files`,
/// never descending into `.git/` and ignoring non-Markdown assets.
#[cfg_attr(not(test), allow(dead_code))]
pub fn find_orphaned_wiki_pages(
    wiki_dir: &Path,
    staged_md_files: &BTreeSet<String>,
) -> Result<Vec<PathBuf>, String> {
    let entries = fs::read_dir(wiki_dir).map_err(|e| {
        format!(
            "Failed to read Wiki directory `{}`: {e}",
            wiki_dir.display()
        )
    })?;
    let mut orphans = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("Failed to inspect Wiki entry: {e}"))?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == ".git" || !path.is_file() {
            continue;
        }
        if !name.ends_with(".md") {
            continue;
        }
        if !staged_md_files.contains(name) {
            orphans.push(path);
        }
    }
    orphans.sort();
    Ok(orphans)
}

fn split_target_and_title(trimmed: &str) -> (&str, bool, &str) {
    if let Some(after_open) = trimmed.strip_prefix('<')
        && let Some(close_angle) = after_open.find('>')
    {
        let target = &after_open[..close_angle];
        let rest = &after_open[close_angle + 1..];
        return (target, true, rest);
    }
    match trimmed.find(|c: char| c.is_ascii_whitespace()) {
        Some(ws_idx) => (&trimmed[..ws_idx], false, &trimmed[ws_idx..]),
        None => (trimmed, false, ""),
    }
}

fn is_non_relative_target(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    target.starts_with('#')
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("mailto:")
        || lower.starts_with("tel:")
        || lower.starts_with("data:")
        || lower.starts_with("javascript:")
}

fn normalize_posix_path(raw: &str) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::Normal(os) => {
                parts.push(os.to_string_lossy().into_owned());
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn strip_line_ending(segment: &str) -> (&str, &str) {
    if let Some(body) = segment.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = segment.strip_suffix('\n') {
        (body, "\n")
    } else {
        (segment, "")
    }
}

fn detect_opening_fence(line: &str) -> Option<(char, usize)> {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return None;
    }
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    // CommonMark: backtick fence info strings cannot contain backticks.
    if first == '`' && trimmed[count..].contains('`') {
        return None;
    }
    Some((first, count))
}

fn is_closing_fence(line: &str, fence_char: char, min_len: usize) -> bool {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return false;
    }
    let count = trimmed.chars().take_while(|&c| c == fence_char).count();
    count >= min_len && trimmed[count..].trim().is_empty()
}

fn find_closing_backticks(bytes: &[u8], start: usize, tick_len: usize) -> Option<usize> {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run_start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            if i - run_start == tick_len {
                return Some(i);
            }
        } else {
            i += 1;
        }
    }
    None
}

fn find_link_dest_close(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut paren_depth = 0usize;
    let mut in_angles = false;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if in_angles {
            if b == b'>' {
                in_angles = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'<' if i == start => in_angles = true,
            b'"' | b'\'' => quote = Some(b),
            b'(' => paren_depth += 1,
            b')' => {
                if paren_depth == 0 {
                    return Some(i);
                }
                paren_depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "repo-tool-wiki-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn parses_manifest_and_generates_deterministic_slugs() {
        let manifest_json = r#"{
            "repository": "Gui100000/Rust-browser",
            "default_branch": "main",
            "sidebar_title": "Test Wiki",
            "sidebar_sections": [
                {"id": "guides", "heading": "Guides"},
                {"id": "adrs", "heading": "ADRs"},
                {"id": "crates", "heading": "Crates"}
            ],
            "core_pages": [
                {"source": "README.md", "slug": "Home", "label": "Home", "section": "top"}
            ],
            "discovery": {
                "adrs": {
                    "dir": "docs/adr",
                    "extension": ".md",
                    "exclude": ["template.md"],
                    "slug_prefix": "ADR-",
                    "section": "adrs"
                },
                "crates": {
                    "dir": "crates",
                    "filename": "README.md",
                    "exclude": [],
                    "slug_prefix": "Crate-",
                    "section": "crates"
                }
            }
        }"#;

        let manifest = parse_wiki_manifest(manifest_json).expect("valid manifest");
        assert_eq!(manifest.repository, "Gui100000/Rust-browser");
        assert_eq!(manifest.sidebar_sections.len(), 3);

        let root = unique_temp_dir("slugs");
        fs::create_dir_all(root.join("docs/adr")).unwrap();
        fs::create_dir_all(root.join("crates/browser-core")).unwrap();
        fs::write(root.join("README.md"), "# Home\n").unwrap();
        fs::write(
            root.join("docs/adr/0001-pure-rust-workspace-boundaries.md"),
            "# ADR 0001\n",
        )
        .unwrap();
        fs::write(root.join("docs/adr/template.md"), "# Template\n").unwrap();
        fs::write(root.join("crates/browser-core/README.md"), "# Core\n").unwrap();

        let pages = resolve_all_pages(&root, &manifest).expect("resolve pages");
        assert_eq!(pages.len(), 3);
        assert_eq!(pages[0].slug, "Home");
        assert_eq!(pages[1].slug, "ADR-0001-Pure-Rust-Workspace-Boundaries");
        assert_eq!(pages[1].label, "ADR 0001: Pure Rust Workspace Boundaries");
        assert_eq!(pages[2].slug, "Crate-browser-core");
        assert_eq!(pages[2].label, "browser-core");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_slug_collisions_case_insensitively() {
        let root = unique_temp_dir("collision");
        fs::write(root.join("README.md"), "# Home\n").unwrap();
        fs::write(root.join("a.md"), "# A\n").unwrap();
        fs::write(root.join("b.md"), "# B\n").unwrap();

        let manifest_path = root.join("wiki-manifest.json");
        fs::write(
            &manifest_path,
            r#"{
                "repository": "Gui100000/Rust-browser",
                "default_branch": "main",
                "sidebar_title": "Test",
                "sidebar_sections": [],
                "core_pages": [
                    {"source": "README.md", "slug": "Home", "label": "Home", "section": "top"},
                    {"source": "a.md", "slug": "Guide", "label": "Guide", "section": "top"},
                    {"source": "b.md", "slug": "guide", "label": "Guide 2", "section": "top"}
                ]
            }"#,
        )
        .unwrap();

        let out = root.join("stage");
        let errs =
            stage_wiki(&root, &manifest_path, &out, None, None).expect_err("collision should fail");
        assert!(
            errs.iter().any(|e| e.contains("collision")),
            "expected collision error, got: {errs:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rewrites_links_preserving_fragments_and_ignoring_code_blocks_and_spans() {
        let root = unique_temp_dir("rewrite");
        fs::create_dir_all(root.join("docs/adr")).unwrap();
        fs::create_dir_all(root.join("crates/browser-core")).unwrap();
        fs::write(root.join("LICENSE"), "MIT\n").unwrap();
        fs::write(root.join("docs/roadmap.md"), "# Roadmap\n").unwrap();
        fs::write(
            root.join("docs/adr/0001-pure-rust-workspace-boundaries.md"),
            "# ADR 0001\n",
        )
        .unwrap();
        fs::write(root.join("crates/browser-core/README.md"), "# Core\n").unwrap();

        let mut map = BTreeMap::new();
        map.insert("docs/roadmap.md".to_string(), "Roadmap".to_string());
        map.insert(
            "docs/adr/0001-pure-rust-workspace-boundaries.md".to_string(),
            "ADR-0001-Pure-Rust-Workspace-Boundaries".to_string(),
        );
        map.insert(
            "crates/browser-core/README.md".to_string(),
            "Crate-browser-core".to_string(),
        );

        let input = "\
[![License](https://img.shields.io/badge/MIT-blue.svg)](./LICENSE)
See [Roadmap](./docs/roadmap.md#phase-3) and [`browser-core`](./crates/browser-core/README.md).
Inline code `[skip](./LICENSE)` and ``[also-skip](./docs/roadmap.md)`` stay untouched.
External [site](https://example.com) and anchor [top](#intro) stay untouched.

```markdown
[fenced](./docs/roadmap.md)
```

~~~text
[tilde-fenced](./LICENSE)
~~~

[ref-adr]: ./docs/adr/0001-pure-rust-workspace-boundaries.md#decision
";

        let (rewritten, count) = rewrite_markdown_links(
            input,
            "README.md",
            &root,
            &map,
            "Gui100000/Rust-browser",
            "main",
        )
        .expect("rewrite succeeds");

        assert_eq!(count, 4);
        assert!(rewritten.contains(
            "[![License](https://img.shields.io/badge/MIT-blue.svg)](https://github.com/Gui100000/Rust-browser/blob/main/LICENSE)"
        ));
        assert!(
            rewritten.contains(
                "See [Roadmap](Roadmap#phase-3) and [`browser-core`](Crate-browser-core)."
            )
        );
        assert!(rewritten.contains(
            "Inline code `[skip](./LICENSE)` and ``[also-skip](./docs/roadmap.md)`` stay untouched."
        ));
        assert!(rewritten.contains("[fenced](./docs/roadmap.md)"));
        assert!(rewritten.contains("[tilde-fenced](./LICENSE)"));
        assert!(rewritten.contains("[ref-adr]: ADR-0001-Pure-Rust-Workspace-Boundaries#decision"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn post_stage_validation_rejects_unrewritten_relative_links() {
        let dir = unique_temp_dir("post-validate");
        fs::write(dir.join("Home.md"), "Broken [link](./docs/foo.md)\n").unwrap();
        fs::write(dir.join("_Sidebar.md"), "- [[Home]]\n").unwrap();

        let slugs = BTreeSet::from(["Home".to_string()]);
        let errs = validate_staged_directory(&dir, &slugs).expect_err("should catch relative link");
        assert!(
            errs.iter().any(|e| e.contains("unrewritten relative")),
            "expected unrewritten relative link error, got: {errs:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_orphaned_markdown_pages_without_touching_git_or_assets() {
        let wiki_dir = unique_temp_dir("orphans");
        fs::create_dir_all(wiki_dir.join(".git")).unwrap();
        fs::write(wiki_dir.join(".git/HEAD"), "ref: refs/heads/master\n").unwrap();
        fs::write(wiki_dir.join("Home.md"), "# Home\n").unwrap();
        fs::write(wiki_dir.join("_Sidebar.md"), "- [[Home]]\n").unwrap();
        fs::write(wiki_dir.join("Obsolete-Guide.md"), "# Old\n").unwrap();
        fs::write(wiki_dir.join("diagram.png"), "PNG").unwrap();

        let staged = BTreeSet::from(["Home.md".to_string(), "_Sidebar.md".to_string()]);
        let orphans = find_orphaned_wiki_pages(&wiki_dir, &staged).expect("scan orphans");
        assert_eq!(orphans, vec![wiki_dir.join("Obsolete-Guide.md")]);

        let _ = fs::remove_dir_all(&wiki_dir);
    }
}
