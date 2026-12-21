//! Internal Markdown link, reference-style link, and GitHub `#anchor` heading-slug validation.
//!
//! Scans all tracked `*.md` files and `llms.txt` without performing external HTTP liveness checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Aggregate counters returned by [`validate_internal_markdown_links`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkCheckStats {
    pub files_checked: usize,
    pub links_checked: usize,
    pub anchors_checked: usize,
}

#[derive(Debug, Clone)]
struct ExtractedLink {
    line_no: usize,
    raw_target: String,
    kind: &'static str,
}

const SKIPPED_WALK_DIRS: &[&str] = &[
    ".git",
    "target",
    "vendor_reference",
    "node_modules",
    ".gradle",
    "build",
    "dist",
];

const EXTERNAL_SCHEMES: &[&str] = &[
    "http://",
    "https://",
    "mailto:",
    "tel:",
    "data:",
    "javascript:",
];

/// Validates all internal inline links, reference-style links, and `#anchor` heading slugs
/// across every tracked Markdown file and `llms.txt` under `repo_root`.
pub fn validate_internal_markdown_links(
    repo_root: &Path,
    errors: &mut Vec<String>,
) -> LinkCheckStats {
    let canonical_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let doc_files = collect_markdown_doc_files(&canonical_root);
    let mut stats = LinkCheckStats {
        files_checked: doc_files.len(),
        ..LinkCheckStats::default()
    };

    let mut anchor_cache: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();

    for doc_path in &doc_files {
        let rel_doc = display_rel(&canonical_root, doc_path);
        let text = match fs::read_to_string(doc_path) {
            Ok(s) => s,
            Err(err) => {
                errors.push(format!("Failed to read `{rel_doc}` for link check: {err}"));
                continue;
            }
        };

        let links = extract_markdown_links(&text);
        for link in links {
            let target = normalize_link_target(&link.raw_target);
            if target.is_empty() || is_external_target(&target) {
                continue;
            }

            let (path_and_query, anchor_opt) = match target.split_once('#') {
                Some((before, after)) => (before, Some(after)),
                None => (target.as_str(), None),
            };
            let path_part = path_and_query.split('?').next().unwrap_or(path_and_query);
            let decoded_path = percent_decode(path_part);

            let resolved = if decoded_path.is_empty() {
                doc_path.clone()
            } else {
                let candidate = if let Some(from_root) = decoded_path.strip_prefix('/') {
                    canonical_root.join(from_root)
                } else {
                    doc_path
                        .parent()
                        .unwrap_or(&canonical_root)
                        .join(&decoded_path)
                };
                lexical_normalize(&candidate)
            };

            if !resolved.starts_with(&canonical_root) {
                errors.push(format!(
                    "`{rel_doc}:{}`: {} `{}` escapes the repository root.",
                    link.line_no, link.kind, link.raw_target
                ));
                continue;
            }

            stats.links_checked += 1;

            if !resolved.exists() {
                errors.push(format!(
                    "`{rel_doc}:{}`: broken {} `{}` (target `{}` does not exist).",
                    link.line_no,
                    link.kind,
                    link.raw_target,
                    display_rel(&canonical_root, &resolved)
                ));
                continue;
            }

            if let Ok(canon_target) = fs::canonicalize(&resolved)
                && !canon_target.starts_with(&canonical_root)
            {
                errors.push(format!(
                    "`{rel_doc}:{}`: {} `{}` resolves outside the repository root.",
                    link.line_no, link.kind, link.raw_target
                ));
                continue;
            }

            if let Some(raw_anchor) = anchor_opt {
                let anchor = percent_decode(raw_anchor).trim().to_lowercase();
                if anchor.is_empty() {
                    continue;
                }
                if is_markdown_or_llms_file(&resolved) {
                    stats.anchors_checked += 1;
                    let anchors = anchor_cache
                        .entry(resolved.clone())
                        .or_insert_with(|| load_file_anchors(&resolved));
                    if !anchors.contains(&anchor) {
                        errors.push(format!(
                            "`{rel_doc}:{}`: broken `#anchor` in {} `{}` — heading slug `#{anchor}` was not found in `{}`.",
                            link.line_no,
                            link.kind,
                            link.raw_target,
                            display_rel(&canonical_root, &resolved)
                        ));
                    }
                }
            }
        }
    }

    stats
}

/// Collects all tracked `*.md` files and `llms.txt` via `git ls-files` when inside a git
/// repository, falling back to a deterministic filesystem walk for non-git test fixtures.
pub fn collect_markdown_doc_files(repo_root: &Path) -> Vec<PathBuf> {
    if repo_root.join(".git").exists()
        && let Ok(output) = Command::new("git")
            .args([
                "-C",
                &repo_root.to_string_lossy(),
                "ls-files",
                "-z",
                "--",
                "*.md",
                "llms.txt",
            ])
            .output()
        && output.status.success()
    {
        let mut files: Vec<PathBuf> = output
            .stdout
            .split(|&b| b == 0)
            .filter(|slice| !slice.is_empty())
            .filter_map(|slice| std::str::from_utf8(slice).ok())
            .map(|rel| repo_root.join(rel))
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        files.dedup();
        if !files.is_empty() {
            return files;
        }
    }

    let mut files = Vec::new();
    walk_markdown_files(repo_root, repo_root, &mut files);
    files.sort();
    files.dedup();
    files
}

fn walk_markdown_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if SKIPPED_WALK_DIRS.contains(&name) {
                continue;
            }
            walk_markdown_files(root, &path, out);
        } else if path.is_file() {
            let is_md = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("md"))
                .unwrap_or(false);
            let is_root_llms = dir == root && name == "llms.txt";
            if is_md || is_root_llms {
                out.push(path);
            }
        }
    }
}

fn is_markdown_or_llms_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    if path.file_name().and_then(|n| n.to_str()) == Some("llms.txt") {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("md"))
        .unwrap_or(false)
}

fn load_file_anchors(path: &Path) -> BTreeSet<String> {
    match fs::read_to_string(path) {
        Ok(text) => extract_markdown_anchors(&text),
        Err(_) => BTreeSet::new(),
    }
}

/// Computes a GitHub-compatible heading slug from raw Markdown heading text.
pub fn github_heading_slug(raw_heading: &str) -> String {
    let plain = strip_inline_markdown_for_slug(raw_heading);
    let mut slug = String::with_capacity(plain.len());
    for ch in plain.trim().chars() {
        if ch == ' ' {
            slug.push('-');
        } else if ch == '-' || ch == '_' || ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                slug.push(lower);
            }
        }
    }
    slug
}

/// Extracts all GitHub heading slugs (including `-1`, `-2` duplicate suffixes) and
/// explicit HTML `id="..."` / `name="..."` anchors from a Markdown document.
pub fn extract_markdown_anchors(markdown: &str) -> BTreeSet<String> {
    let mut anchors = BTreeSet::new();
    let mut slug_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut fence: Option<(char, usize)> = None;
    let lines: Vec<&str> = markdown.lines().collect();

    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim_end_matches('\r');
        if let Some(updated) = update_fence_state(line, fence) {
            fence = updated;
            i += 1;
            continue;
        }
        if fence.is_some() {
            i += 1;
            continue;
        }

        collect_html_anchors(line, &mut anchors);

        // ATX heading: up to 3 leading spaces, 1..=6 `#`, followed by space/tab or end of line.
        if let Some(heading_text) = parse_atx_heading(line) {
            register_heading_slug(heading_text, &mut slug_counts, &mut anchors);
            i += 1;
            continue;
        }

        // Setext heading: non-empty line followed by `===` or `---` underline.
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with('>')
            && !trimmed.starts_with('-')
            && !trimmed.starts_with('*')
            && !trimmed.starts_with('|')
            && i + 1 < lines.len()
            && is_setext_underline(lines[i + 1].trim_end_matches('\r'))
        {
            register_heading_slug(trimmed, &mut slug_counts, &mut anchors);
            i += 2;
            continue;
        }

        i += 1;
    }

    anchors
}

fn register_heading_slug(
    heading_text: &str,
    slug_counts: &mut BTreeMap<String, usize>,
    anchors: &mut BTreeSet<String>,
) {
    let base = github_heading_slug(heading_text);
    if base.is_empty() {
        return;
    }
    let count = slug_counts.entry(base.clone()).or_insert(0);
    if *count == 0 {
        anchors.insert(base);
    } else {
        anchors.insert(format!("{base}-{}", *count));
    }
    *count += 1;
}

fn parse_atx_heading(line: &str) -> Option<&str> {
    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }
    let rest = &line[leading_spaces..];
    let hashes = rest.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let after_hashes = &rest[hashes..];
    if !after_hashes.is_empty() && !after_hashes.starts_with([' ', '\t']) {
        return None;
    }
    let mut heading = after_hashes.trim();
    // Strip optional closing `#` sequence preceded by whitespace.
    let trimmed_end = heading.trim_end_matches('#');
    if trimmed_end.len() < heading.len()
        && (trimmed_end.is_empty() || trimmed_end.ends_with([' ', '\t']))
    {
        heading = trimmed_end.trim_end();
    }
    Some(heading)
}

fn is_setext_underline(line: &str) -> bool {
    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 {
        return false;
    }
    let trimmed = line[leading_spaces..].trim_end();
    if trimmed.len() < 3 {
        return false;
    }
    trimmed.bytes().all(|b| b == b'=') || trimmed.bytes().all(|b| b == b'-')
}

fn strip_inline_markdown_for_slug(heading: &str) -> String {
    // 1. Replace Markdown images/links `![alt](url)` and `[text](url)` with their visible text.
    let mut step1 = String::with_capacity(heading.len());
    let chars: Vec<char> = heading.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            step1.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if chars[i] == '<'
            && let Some(close_rel) = chars[i + 1..].iter().position(|&c| c == '>')
        {
            i += close_rel + 2;
            continue;
        }
        let is_img = chars[i] == '!' && i + 1 < chars.len() && chars[i + 1] == '[';
        if is_img || chars[i] == '[' {
            let bracket_start = if is_img { i + 1 } else { i };
            if let Some(bracket_end) = find_matching_bracket(&chars, bracket_start) {
                let next = bracket_end + 1;
                if next < chars.len() && chars[next] == '(' {
                    if let Some(paren_end) = find_matching_paren(&chars, next) {
                        for &c in &chars[bracket_start + 1..bracket_end] {
                            step1.push(c);
                        }
                        i = paren_end + 1;
                        continue;
                    }
                } else if next < chars.len()
                    && chars[next] == '['
                    && let Some(ref_end) = find_matching_bracket(&chars, next)
                {
                    for &c in &chars[bracket_start + 1..bracket_end] {
                        step1.push(c);
                    }
                    i = ref_end + 1;
                    continue;
                }
            }
        }
        step1.push(chars[i]);
        i += 1;
    }

    // 2. Strip inline code backticks and emphasis markers (`*`, `~`).
    //    Keep `_` because snake_case identifiers retain underscores in GitHub slugs.
    let mut out = String::with_capacity(step1.len());
    for ch in step1.chars() {
        if !matches!(ch, '`' | '*' | '~') {
            out.push(ch);
        }
    }
    out
}

fn collect_html_anchors(line: &str, anchors: &mut BTreeSet<String>) {
    let lower = line.to_ascii_lowercase();
    for attr in ["id=\"", "id='", "name=\"", "name='"] {
        let quote = if attr.ends_with('"') { '"' } else { '\'' };
        let mut search = 0;
        while let Some(rel) = lower[search..].find(attr) {
            let pos = search + rel;
            let val_start = pos + attr.len();
            if let Some(end_rel) = lower[val_start..].find(quote) {
                let val = lower[val_start..val_start + end_rel].trim();
                if !val.is_empty() {
                    anchors.insert(val.to_string());
                }
                search = val_start + end_rel + 1;
            } else {
                break;
            }
        }
    }
}

fn extract_markdown_links(markdown: &str) -> Vec<ExtractedLink> {
    let mut links = Vec::new();
    let mut ref_defs: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut fence: Option<(char, usize)> = None;

    // Pass 1: collect reference-style link definitions `[label]: target` and inline links.
    let mut active_lines: Vec<(usize, String)> = Vec::new();
    for (idx, raw_line) in markdown.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        if let Some(updated) = update_fence_state(line, fence) {
            fence = updated;
            continue;
        }
        if fence.is_some() {
            continue;
        }

        if let Some((label, target)) = parse_reference_link_definition(line) {
            links.push(ExtractedLink {
                line_no,
                raw_target: target.clone(),
                kind: "reference link definition",
            });
            ref_defs.entry(label).or_insert((line_no, target));
            continue;
        }

        let stripped = strip_inline_code_spans(line);
        extract_inline_links_from_line(line_no, &stripped, &mut links);
        active_lines.push((line_no, stripped));
    }

    // Pass 2: validate reference-style link usages `[text][label]` / `[label][]` against ref_defs.
    if !ref_defs.is_empty() {
        for (line_no, stripped) in active_lines {
            extract_reference_usages_from_line(line_no, &stripped, &ref_defs, &mut links);
        }
    }

    links
}

fn parse_reference_link_definition(line: &str) -> Option<(String, String)> {
    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }
    let rest = &line[leading_spaces..];
    if !rest.starts_with('[') || rest.starts_with("[^") {
        return None;
    }
    let close_idx = rest.find("]:")?;
    let label_raw = &rest[1..close_idx];
    if label_raw.trim().is_empty() || label_raw.contains('[') || label_raw.contains(']') {
        return None;
    }
    let after = rest[close_idx + 2..].trim();
    if after.is_empty() {
        return None;
    }
    let label = normalize_ref_label(label_raw);
    Some((label, after.to_string()))
}

fn normalize_ref_label(raw: &str) -> String {
    raw.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn strip_inline_code_spans(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'`' {
            let ticks_start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            let tick_len = i - ticks_start;
            let mut found_close = None;
            let mut j = i;
            while j < bytes.len() {
                if bytes[j] == b'`' {
                    let close_start = j;
                    while j < bytes.len() && bytes[j] == b'`' {
                        j += 1;
                    }
                    if j - close_start == tick_len {
                        found_close = Some(j);
                        break;
                    }
                } else {
                    j += 1;
                }
            }
            if let Some(close_end) = found_close {
                i = close_end;
                continue;
            }
            out.push_str(&line[ticks_start..i]);
            continue;
        }
        let ch = line[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn extract_inline_links_from_line(line_no: usize, line: &str, out: &mut Vec<ExtractedLink>) {
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            i += 2;
            continue;
        }
        if chars[i] == '['
            && let Some(bracket_end) = find_matching_bracket(&chars, i)
        {
            // Also scan nested image/link syntax inside `[...]` (e.g. `[![badge](img)](url)`).
            if bracket_end > i + 1 {
                let inner: String = chars[i + 1..bracket_end].iter().collect();
                if inner.contains("](") {
                    extract_inline_links_from_line(line_no, &inner, out);
                }
            }
            let next = bracket_end + 1;
            if next < chars.len()
                && chars[next] == '('
                && let Some(paren_end) = find_matching_paren(&chars, next)
            {
                let raw_target: String = chars[next + 1..paren_end].iter().collect();
                out.push(ExtractedLink {
                    line_no,
                    raw_target: raw_target.trim().to_string(),
                    kind: "internal Markdown link",
                });
                i = paren_end + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn extract_reference_usages_from_line(
    line_no: usize,
    line: &str,
    ref_defs: &BTreeMap<String, (usize, String)>,
    out: &mut Vec<ExtractedLink>,
) {
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            i += 2;
            continue;
        }
        if chars[i] == '['
            && let Some(first_end) = find_matching_bracket(&chars, i)
        {
            let next = first_end + 1;
            if next < chars.len()
                && chars[next] == '['
                && let Some(second_end) = find_matching_bracket(&chars, next)
            {
                let label_slice = if second_end == next + 1 {
                    &chars[i + 1..first_end]
                } else {
                    &chars[next + 1..second_end]
                };
                let label_raw: String = label_slice.iter().collect();
                if !label_raw.starts_with('^') {
                    let norm = normalize_ref_label(&label_raw);
                    if let Some((_, target)) = ref_defs.get(&norm) {
                        out.push(ExtractedLink {
                            line_no,
                            raw_target: target.clone(),
                            kind: "reference-style Markdown link",
                        });
                    }
                }
                i = second_end + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn find_matching_bracket(chars: &[char], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            i += 2;
            continue;
        }
        if chars[i] == '[' {
            depth += 1;
        } else if chars[i] == ']' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn find_matching_paren(chars: &[char], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            i += 2;
            continue;
        }
        if chars[i] == '(' {
            depth += 1;
        } else if chars[i] == ')' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn update_fence_state(line: &str, current: Option<(char, usize)>) -> Option<Option<(char, usize)>> {
    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }
    let rest = &line[leading_spaces..];
    let first = rest.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = rest.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    match current {
        None => {
            if first == '`' && rest[count..].contains('`') {
                return None;
            }
            Some(Some((first, count)))
        }
        Some((open_ch, open_len)) => {
            if first == open_ch && count >= open_len && rest[count..].trim().is_empty() {
                Some(None)
            } else {
                None
            }
        }
    }
}

fn normalize_link_target(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(after_lt) = trimmed.strip_prefix('<')
        && let Some(gt_idx) = after_lt.find('>')
    {
        return after_lt[..gt_idx].trim().to_string();
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(['<', '>'])
        .to_string()
}

fn is_external_target(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    EXTERNAL_SCHEMES
        .iter()
        .any(|scheme| lower.starts_with(scheme))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn display_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
