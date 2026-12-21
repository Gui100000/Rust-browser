//! Pure-Rust (`std`-only) GitHub Wiki staging, Markdown link rewriting,
//! `_Sidebar.md` generation, and post-stage validation.

mod links;
mod manifest;
mod validate;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[allow(unused_imports)]
pub use links::rewrite_markdown_links;
#[allow(unused_imports)]
pub use manifest::{parse_wiki_manifest, render_sidebar, resolve_all_pages, title_case_slug};
#[allow(unused_imports)]
pub use validate::find_orphaned_wiki_pages;

use links::normalize_posix_path;
use validate::validate_staged_directory;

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
