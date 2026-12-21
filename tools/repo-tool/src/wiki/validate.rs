//! Post-stage Wiki directory validation and orphan page detection.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::links::{
    detect_opening_fence, find_closing_backticks, find_link_dest_close, is_closing_fence,
    is_non_relative_target, split_target_and_title,
};

pub(super) fn validate_staged_directory(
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
