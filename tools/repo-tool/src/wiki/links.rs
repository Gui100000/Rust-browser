//! Markdown link rewriting and low-level fenced-code / link-destination helpers.

use std::collections::BTreeMap;
use std::path::{Component, Path};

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

pub(super) fn split_target_and_title(trimmed: &str) -> (&str, bool, &str) {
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

pub(super) fn is_non_relative_target(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    target.starts_with('#')
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("mailto:")
        || lower.starts_with("tel:")
        || lower.starts_with("data:")
        || lower.starts_with("javascript:")
}

pub(super) fn normalize_posix_path(raw: &str) -> Option<String> {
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

pub(super) fn strip_line_ending(segment: &str) -> (&str, &str) {
    if let Some(body) = segment.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = segment.strip_suffix('\n') {
        (body, "\n")
    } else {
        (segment, "")
    }
}

pub(super) fn detect_opening_fence(line: &str) -> Option<(char, usize)> {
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

pub(super) fn is_closing_fence(line: &str, fence_char: char, min_len: usize) -> bool {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return false;
    }
    let count = trimmed.chars().take_while(|&c| c == fence_char).count();
    count >= min_len && trimmed[count..].trim().is_empty()
}

pub(super) fn find_closing_backticks(bytes: &[u8], start: usize, tick_len: usize) -> Option<usize> {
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

pub(super) fn find_link_dest_close(bytes: &[u8], start: usize) -> Option<usize> {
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
