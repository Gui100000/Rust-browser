//! Pure-Rust portable Netscape HTML bookmark and RFC 4180 CSV import/export.
//!
//! This module provides standard browser-interoperable outbound export and inbound
//! import formats using only the Rust standard library (`#![forbid(unsafe_code)]`,
//! zero additional dependencies). It is always available on Desktop, Tablet, and
//! Phone builds (`--no-default-features`).
//!
//! All inbound parsers and outbound exporters enforce [`MAX_PORTABLE_BUNDLE_BYTES`]
//! and validate every URL via `browser_core::config::validate_safe_url` without ever
//! leaking raw URLs or titles in error messages. Outbound exporters also scrub
//! sensitive query and fragment parameters with `browser_core::redact_url_query_secrets`.

use std::collections::{HashMap, HashSet};

use browser_core::config::validate_safe_url;
use browser_core::redact_url_query_secrets;

use crate::bookmark_budget::ExtractedBookmarkBudget;
use crate::portable::{
    MAX_PORTABLE_BUNDLE_BYTES, MigrationError, PortableBookmark, PortableHistoryEntry,
};

const MAX_HTML_FOLDER_DEPTH: usize = 64;
const MAX_HTML_ENTITY_BYTES: usize = 12;

/// Exports bookmarks to the standard Netscape Bookmark HTML format
/// (`<!DOCTYPE NETSCAPE-Bookmark-file-1>`).
///
/// Bookmarks with `folder: None` are emitted at the root level, while bookmarks
/// with `folder: Some(name)` are grouped under `<DT><H3>name</H3><DL><p>...</DL><p>`.
/// All HTML special characters in titles, folder names, and URLs are escaped.
///
/// # Examples
///
/// ```
/// use browser_migrator::{
///     PortableBookmark, export_bookmarks_html, import_bookmarks_html,
/// };
///
/// let bookmarks = vec![PortableBookmark {
///     title: "Rust & Cargo".to_owned(),
///     url: "https://www.rust-lang.org/".to_owned(),
///     folder: Some("Dev".to_owned()),
/// }];
/// let html = export_bookmarks_html(&bookmarks).expect("HTML export should succeed");
/// let parsed = import_bookmarks_html(&html).expect("HTML import should succeed");
/// assert_eq!(parsed, bookmarks);
/// ```
pub fn export_bookmarks_html(bookmarks: &[PortableBookmark]) -> Result<String, MigrationError> {
    let mut sanitized_urls = Vec::with_capacity(bookmarks.len());
    for (index, bm) in bookmarks.iter().enumerate() {
        validate_safe_url(&bm.url).map_err(|err| {
            MigrationError::Validation(format!(
                "disallowed HTML bookmark URL at index {index}: {err}"
            ))
        })?;
        sanitized_urls.push(redact_url_query_secrets(&bm.url));
    }

    let mut out = String::new();
    out.push_str("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n");
    out.push_str("<!-- This is an automatically generated file. -->\n");
    out.push_str("<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n");
    out.push_str("<TITLE>Bookmarks</TITLE>\n");
    out.push_str("<H1>Bookmarks</H1>\n");
    out.push_str("<DL><p>\n");

    // Preserve encounter order of folders while grouping entries in O(B) time.
    let mut folder_order: Vec<&str> = Vec::new();
    let mut seen_folders: HashSet<&str> = HashSet::new();
    let mut root_indices: Vec<usize> = Vec::new();
    let mut by_folder: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, bm) in bookmarks.iter().enumerate() {
        match bm.folder.as_deref() {
            Some(folder) if !folder.is_empty() => {
                if seen_folders.insert(folder) {
                    folder_order.push(folder);
                }
                by_folder.entry(folder).or_default().push(index);
            }
            _ => root_indices.push(index),
        }
    }

    // Emit root-level bookmarks first.
    for index in root_indices {
        let bm = &bookmarks[index];
        out.push_str("    <DT><A HREF=\"");
        push_html_escaped(&mut out, &sanitized_urls[index]);
        out.push_str("\">");
        push_html_escaped(&mut out, &bm.title);
        out.push_str("</A>\n");
        check_html_export_len(&out)?;
    }

    // Emit each folder group.
    for folder in folder_order {
        out.push_str("    <DT><H3>");
        push_html_escaped(&mut out, folder);
        out.push_str("</H3>\n");
        out.push_str("    <DL><p>\n");
        check_html_export_len(&out)?;
        if let Some(indices) = by_folder.get(folder) {
            for &index in indices {
                let bm = &bookmarks[index];
                out.push_str("        <DT><A HREF=\"");
                push_html_escaped(&mut out, &sanitized_urls[index]);
                out.push_str("\">");
                push_html_escaped(&mut out, &bm.title);
                out.push_str("</A>\n");
                check_html_export_len(&out)?;
            }
        }
        out.push_str("    </DL><p>\n");
        check_html_export_len(&out)?;
    }

    out.push_str("</DL><p>\n");
    check_html_export_len(&out)?;

    Ok(out)
}

/// Imports bookmarks from a Netscape Bookmark HTML document
/// (`<!DOCTYPE NETSCAPE-Bookmark-file-1>`).
///
/// Enforces [`MAX_PORTABLE_BUNDLE_BYTES`], tracks `<H3>` / `<DL>` folder nesting,
/// unescapes HTML entities, and validates every URL with `validate_safe_url`.
pub fn import_bookmarks_html(html: &str) -> Result<Vec<PortableBookmark>, MigrationError> {
    if html.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: html.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let mut bookmarks = Vec::new();
    let mut budget = ExtractedBookmarkBudget::new();
    let mut folder_stack: Vec<Option<String>> = Vec::new();
    let mut pending_folder: Option<String> = None;
    let mut no_closing_h3 = false;
    let mut no_closing_a = false;

    let bytes = html.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        let Some(rel_lt) = html[pos..].find('<') else {
            break;
        };
        let tag_start = pos + rel_lt;
        let Some(rel_gt) = html[tag_start..].find('>') else {
            break;
        };
        let tag_end = tag_start + rel_gt;
        let tag_inner = html[tag_start + 1..tag_end].trim();
        pos = tag_end + 1;

        if tag_inner.is_empty() || tag_inner.starts_with('!') || tag_inner.starts_with('?') {
            continue;
        }

        if let Some(closing) = tag_inner.strip_prefix('/') {
            let tag_name = closing.split_whitespace().next().unwrap_or_default();
            if tag_name.eq_ignore_ascii_case("dl") {
                folder_stack.pop();
                pending_folder = None;
            }
            continue;
        }

        let (tag_name, attr_str) = split_tag_name_and_attrs(tag_inner);

        if tag_name.eq_ignore_ascii_case("dl") {
            if folder_stack.len() >= MAX_HTML_FOLDER_DEPTH {
                return Err(MigrationError::Validation(format!(
                    "HTML bookmark folder nesting exceeds maximum depth of {MAX_HTML_FOLDER_DEPTH}"
                )));
            }
            folder_stack.push(pending_folder.take());
        } else if tag_name.eq_ignore_ascii_case("h3") {
            if !no_closing_h3 {
                if let Some((text, next_pos)) = read_until_closing_tag(html, pos, "h3") {
                    let decoded = unescape_html_entities(text.trim());
                    budget.check_folder_len("HTML bookmarks", decoded.len())?;
                    pending_folder = if decoded.is_empty() {
                        None
                    } else {
                        Some(decoded)
                    };
                    pos = next_pos;
                } else {
                    no_closing_h3 = true;
                }
            }
        } else if tag_name.eq_ignore_ascii_case("a") {
            let Some(raw_href) = extract_html_attr(attr_str, "href") else {
                continue;
            };
            let url = unescape_html_entities(raw_href.trim());
            let title = if no_closing_a {
                String::new()
            } else if let Some((text, next_pos)) = read_until_closing_tag(html, pos, "a") {
                pos = next_pos;
                unescape_html_entities(text.trim())
            } else {
                no_closing_a = true;
                String::new()
            };

            let index = bookmarks.len();
            validate_safe_url(&url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed HTML bookmark URL at index {index}: {err}"
                ))
            })?;

            let mut folder_len = 0usize;
            let mut folder_parts_count = 0usize;
            for part in folder_stack
                .iter()
                .filter_map(|opt| opt.as_deref())
                .filter(|s| !s.is_empty())
            {
                if folder_parts_count > 0 {
                    folder_len = folder_len.saturating_add(1);
                }
                folder_len = folder_len.saturating_add(part.len());
                folder_parts_count += 1;
            }

            budget.reserve("HTML bookmarks", title.len(), url.len(), folder_len)?;

            let folder = if folder_parts_count == 0 {
                None
            } else {
                let mut joined = String::with_capacity(folder_len);
                for (part_idx, part) in folder_stack
                    .iter()
                    .filter_map(|opt| opt.as_deref())
                    .filter(|s| !s.is_empty())
                    .enumerate()
                {
                    if part_idx > 0 {
                        joined.push('/');
                    }
                    joined.push_str(part);
                }
                Some(joined)
            };

            bookmarks.push(PortableBookmark { title, url, folder });
        }
    }

    Ok(bookmarks)
}

/// Exports bookmarks to RFC 4180 CSV format with header `title,url,folder`.
///
/// # Examples
///
/// ```
/// use browser_migrator::{
///     PortableBookmark, export_bookmarks_csv, import_bookmarks_csv,
/// };
///
/// let bookmarks = vec![PortableBookmark {
///     title: "Rust, Systems \"Language\"".to_owned(),
///     url: "https://www.rust-lang.org/".to_owned(),
///     folder: Some("Dev".to_owned()),
/// }];
/// let csv = export_bookmarks_csv(&bookmarks).expect("CSV export should succeed");
/// let parsed = import_bookmarks_csv(&csv).expect("CSV import should succeed");
/// assert_eq!(parsed, bookmarks);
/// ```
pub fn export_bookmarks_csv(bookmarks: &[PortableBookmark]) -> Result<String, MigrationError> {
    let mut out = String::from("title,url,folder\r\n");
    for (index, bm) in bookmarks.iter().enumerate() {
        validate_safe_url(&bm.url).map_err(|err| {
            MigrationError::Validation(format!(
                "disallowed CSV bookmark URL at index {index}: {err}"
            ))
        })?;
        let safe_url = redact_url_query_secrets(&bm.url);
        push_csv_field(&mut out, &bm.title);
        out.push(',');
        push_csv_field(&mut out, &safe_url);
        out.push(',');
        push_csv_field(&mut out, bm.folder.as_deref().unwrap_or_default());
        out.push_str("\r\n");
    }

    if out.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: out.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    Ok(out)
}

/// Imports bookmarks from an RFC 4180 CSV document with header `title,url,folder`.
///
/// Enforces [`MAX_PORTABLE_BUNDLE_BYTES`] and validates every URL with
/// `validate_safe_url`.
pub fn import_bookmarks_csv(csv: &str) -> Result<Vec<PortableBookmark>, MigrationError> {
    let rows = parse_rfc4180_csv(csv)?;
    let Some((header, data_rows)) = rows.split_first() else {
        return Err(MigrationError::Validation(
            "bookmarks CSV is empty (missing header row)".to_owned(),
        ));
    };

    if header.len() != 3
        || !header[0].trim().eq_ignore_ascii_case("title")
        || !header[1].trim().eq_ignore_ascii_case("url")
        || !header[2].trim().eq_ignore_ascii_case("folder")
    {
        return Err(MigrationError::Validation(
            "bookmarks CSV header must be 'title,url,folder'".to_owned(),
        ));
    }

    let mut bookmarks = Vec::with_capacity(data_rows.len());
    for (index, row) in data_rows.iter().enumerate() {
        if row.len() != 3 {
            return Err(MigrationError::Validation(format!(
                "bookmarks CSV row {index} has {} columns (expected 3)",
                row.len()
            )));
        }

        let title = row[0].clone();
        let url = row[1].clone();
        let folder = if row[2].is_empty() {
            None
        } else {
            Some(row[2].clone())
        };

        validate_safe_url(&url).map_err(|err| {
            MigrationError::Validation(format!("disallowed CSV bookmark URL at row {index}: {err}"))
        })?;

        bookmarks.push(PortableBookmark { title, url, folder });
    }

    Ok(bookmarks)
}

/// Exports browsing history entries to RFC 4180 CSV format with header
/// `url,title,visit_count`.
///
/// # Examples
///
/// ```
/// use browser_migrator::{
///     PortableHistoryEntry, export_history_csv, import_history_csv,
/// };
///
/// let history = vec![PortableHistoryEntry {
///     url: "https://docs.rs/".to_owned(),
///     title: "Docs.rs".to_owned(),
///     visit_count: 12,
/// }];
/// let csv = export_history_csv(&history).expect("CSV export should succeed");
/// let parsed = import_history_csv(&csv).expect("CSV import should succeed");
/// assert_eq!(parsed, history);
/// ```
pub fn export_history_csv(history: &[PortableHistoryEntry]) -> Result<String, MigrationError> {
    let mut out = String::from("url,title,visit_count\r\n");
    for (index, entry) in history.iter().enumerate() {
        validate_safe_url(&entry.url).map_err(|err| {
            MigrationError::Validation(format!(
                "disallowed CSV history URL at index {index}: {err}"
            ))
        })?;
        let safe_url = redact_url_query_secrets(&entry.url);
        push_csv_field(&mut out, &safe_url);
        out.push(',');
        push_csv_field(&mut out, &entry.title);
        out.push(',');
        out.push_str(&entry.visit_count.to_string());
        out.push_str("\r\n");
    }

    if out.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: out.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    Ok(out)
}

/// Imports browsing history entries from an RFC 4180 CSV document with header
/// `url,title,visit_count`.
///
/// Enforces [`MAX_PORTABLE_BUNDLE_BYTES`] and validates every URL with
/// `validate_safe_url`.
pub fn import_history_csv(csv: &str) -> Result<Vec<PortableHistoryEntry>, MigrationError> {
    let rows = parse_rfc4180_csv(csv)?;
    let Some((header, data_rows)) = rows.split_first() else {
        return Err(MigrationError::Validation(
            "history CSV is empty (missing header row)".to_owned(),
        ));
    };

    if header.len() != 3
        || !header[0].trim().eq_ignore_ascii_case("url")
        || !header[1].trim().eq_ignore_ascii_case("title")
        || !header[2].trim().eq_ignore_ascii_case("visit_count")
    {
        return Err(MigrationError::Validation(
            "history CSV header must be 'url,title,visit_count'".to_owned(),
        ));
    }

    let mut history = Vec::with_capacity(data_rows.len());
    for (index, row) in data_rows.iter().enumerate() {
        if row.len() != 3 {
            return Err(MigrationError::Validation(format!(
                "history CSV row {index} has {} columns (expected 3)",
                row.len()
            )));
        }

        let url = row[0].clone();
        let title = row[1].clone();
        let visit_count = row[2].trim().parse::<u64>().map_err(|_| {
            MigrationError::Validation(format!(
                "invalid visit_count integer in history CSV at row {index}"
            ))
        })?;

        validate_safe_url(&url).map_err(|err| {
            MigrationError::Validation(format!("disallowed CSV history URL at row {index}: {err}"))
        })?;

        history.push(PortableHistoryEntry {
            url,
            title,
            visit_count,
        });
    }

    Ok(history)
}

fn check_html_export_len(out: &str) -> Result<(), MigrationError> {
    if out.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: out.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }
    Ok(())
}

fn push_html_escaped(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
}

fn unescape_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        let lookahead_len = after_amp.len().min(MAX_HTML_ENTITY_BYTES);
        if let Some(semi_idx) = after_amp.as_bytes()[..lookahead_len]
            .iter()
            .position(|&b| b == b';')
        {
            let entity = &after_amp[..semi_idx];
            if let Some(decoded) = decode_html_entity(entity) {
                out.push(decoded);
                rest = &after_amp[semi_idx + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after_amp;
    }

    out.push_str(rest);
    out
}

fn decode_html_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let num = entity.strip_prefix('#')?;
            let code = if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                num.parse::<u32>().ok()?
            };
            char::from_u32(code)
        }
    }
}

fn split_tag_name_and_attrs(tag_inner: &str) -> (&str, &str) {
    match tag_inner.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (&tag_inner[..idx], tag_inner[idx..].trim()),
        None => (tag_inner, ""),
    }
}

fn extract_html_attr<'a>(attrs: &'a str, target_name: &str) -> Option<&'a str> {
    let bytes = attrs.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let name = &attrs[name_start..i];

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let value = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let val = &attrs[val_start..i];
            if i < bytes.len() {
                i += 1; // skip closing quote
            }
            val
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            &attrs[val_start..i]
        };

        if name.eq_ignore_ascii_case(target_name) {
            return Some(value);
        }
    }

    None
}

fn read_until_closing_tag<'a>(
    html: &'a str,
    start: usize,
    tag_name: &str,
) -> Option<(&'a str, usize)> {
    let mut cursor = start;
    while let Some(rel_lt) = html[cursor..].find('<') {
        let lt_pos = cursor + rel_lt;
        let Some(rel_gt) = html[lt_pos..].find('>') else {
            break;
        };
        let gt_pos = lt_pos + rel_gt;
        let inner = html[lt_pos + 1..gt_pos].trim();
        if let Some(closing) = inner.strip_prefix('/') {
            let name = closing.split_whitespace().next().unwrap_or_default();
            if name.eq_ignore_ascii_case(tag_name) {
                return Some((&html[start..lt_pos], gt_pos + 1));
            }
        }
        cursor = gt_pos + 1;
    }
    None
}

fn push_csv_field(out: &mut String, field: &str) {
    let needs_quotes = field.contains([',', '"', '\r', '\n']);
    if needs_quotes {
        out.push('"');
        for ch in field.chars() {
            if ch == '"' {
                out.push_str("\"\"");
            } else {
                out.push(ch);
            }
        }
        out.push('"');
    } else {
        out.push_str(field);
    }
}

fn parse_rfc4180_csv(input: &str) -> Result<Vec<Vec<String>>, MigrationError> {
    if input.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: input.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let input = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    if input.is_empty() {
        return Ok(Vec::new());
    }

    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = input.chars().peekable();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut just_closed_quote = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                    just_closed_quote = true;
                }
            } else {
                field.push(ch);
            }
        } else if just_closed_quote {
            match ch {
                ',' => {
                    current_row.push(std::mem::take(&mut field));
                    field_started = false;
                    just_closed_quote = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    current_row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut current_row));
                    field_started = false;
                    just_closed_quote = false;
                }
                '\n' => {
                    current_row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut current_row));
                    field_started = false;
                    just_closed_quote = false;
                }
                _ => {
                    return Err(MigrationError::Validation(
                        "unexpected character after closing quote in CSV field".to_owned(),
                    ));
                }
            }
        } else {
            match ch {
                '"' => {
                    if field_started {
                        return Err(MigrationError::Validation(
                            "unexpected quote inside unquoted CSV field".to_owned(),
                        ));
                    }
                    in_quotes = true;
                    field_started = true;
                }
                ',' => {
                    current_row.push(std::mem::take(&mut field));
                    field_started = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    current_row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut current_row));
                    field_started = false;
                }
                '\n' => {
                    current_row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut current_row));
                    field_started = false;
                }
                other => {
                    field.push(other);
                    field_started = true;
                }
            }
        }
    }

    if in_quotes {
        return Err(MigrationError::Validation(
            "unterminated quoted field in CSV input".to_owned(),
        ));
    }

    if field_started || just_closed_quote || !current_row.is_empty() {
        current_row.push(field);
        rows.push(current_row);
    }

    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_entities_round_trip() {
        let raw = "Rust <2026> & \"Cargo\" 'Tools'";
        let mut escaped = String::new();
        push_html_escaped(&mut escaped, raw);
        assert_eq!(
            escaped,
            "Rust &lt;2026&gt; &amp; &quot;Cargo&quot; &#39;Tools&#39;"
        );
        assert_eq!(unescape_html_entities(&escaped), raw);
        assert_eq!(unescape_html_entities("&#x41;&#66;&apos;"), "AB'");
    }

    #[test]
    fn csv_handles_embedded_commas_quotes_and_newlines() {
        let bookmarks = vec![
            PortableBookmark {
                title: "Line1\nLine2, \"Quoted\"".to_owned(),
                url: "https://example.com/a?x=1&y=2".to_owned(),
                folder: Some("Work, Personal".to_owned()),
            },
            PortableBookmark {
                title: "Simple".to_owned(),
                url: "https://www.rust-lang.org/".to_owned(),
                folder: None,
            },
        ];

        let csv = export_bookmarks_csv(&bookmarks).expect("CSV export");
        let parsed = import_bookmarks_csv(&csv).expect("CSV import");
        assert_eq!(parsed, bookmarks);
    }

    #[test]
    fn csv_rejects_malformed_quotes() {
        let unclosed = "title,url,folder\r\n\"unclosed,https://example.com/,";
        assert!(matches!(
            import_bookmarks_csv(unclosed),
            Err(MigrationError::Validation(_))
        ));

        let stray = "title,url,folder\r\nabc\"def,https://example.com/,";
        assert!(matches!(
            import_bookmarks_csv(stray),
            Err(MigrationError::Validation(_))
        ));
    }

    #[test]
    fn export_html_and_csv_redact_query_and_fragment_secrets() {
        let bookmarks = vec![
            PortableBookmark {
                title: "Root Callback".to_owned(),
                url: "https://example.org/cb?access_token=gho_root999&page=2#id_token=jwt_root888"
                    .to_owned(),
                folder: None,
            },
            PortableBookmark {
                title: "Folder API".to_owned(),
                url: "https://example.org/api?api_key=key_folder777&lang=en#section".to_owned(),
                folder: Some("Work".to_owned()),
            },
        ];

        let html = export_bookmarks_html(&bookmarks).expect("HTML export should succeed");
        assert!(!html.contains("gho_root999"));
        assert!(!html.contains("jwt_root888"));
        assert!(!html.contains("key_folder777"));
        assert!(html.contains("access_token=[REDACTED]"));
        assert!(html.contains("id_token=[REDACTED]"));
        assert!(html.contains("api_key=[REDACTED]"));
        assert!(html.contains("page=2"));
        assert!(html.contains("lang=en#section"));

        let csv_bm = export_bookmarks_csv(&bookmarks).expect("bookmarks CSV export should succeed");
        assert!(!csv_bm.contains("gho_root999"));
        assert!(!csv_bm.contains("jwt_root888"));
        assert!(!csv_bm.contains("key_folder777"));
        assert!(csv_bm.contains("access_token=[REDACTED]"));
        assert!(csv_bm.contains("id_token=[REDACTED]"));
        assert!(csv_bm.contains("api_key=[REDACTED]"));
        assert!(csv_bm.contains("page=2"));

        let history = vec![PortableHistoryEntry {
            url: "https://example.org/login?session_id=sess_hist555&tab=1#token=frag_hist444"
                .to_owned(),
            title: "Login".to_owned(),
            visit_count: 4,
        }];
        let csv_hist = export_history_csv(&history).expect("history CSV export should succeed");
        assert!(!csv_hist.contains("sess_hist555"));
        assert!(!csv_hist.contains("frag_hist444"));
        assert!(csv_hist.contains("session_id=[REDACTED]"));
        assert!(csv_hist.contains("token=[REDACTED]"));
        assert!(csv_hist.contains("tab=1"));
    }

    #[test]
    fn export_html_and_csv_reject_unsafe_and_userinfo_urls_without_leaking() {
        let disallowed = [
            ("javascript:alert('leak_js_91')", "leak_js_91"),
            (
                "data:text/html,<script>leak_data_92</script>",
                "leak_data_92",
            ),
            (
                "https://alice:pw_leak_93@example.org/private?token=tok_leak_94",
                "pw_leak_93",
            ),
            (
                "http://169.254.169.254/latest/meta-data/",
                "169.254.169.254",
            ),
        ];

        for (bad_url, forbidden_substr) in disallowed {
            let bookmarks = vec![
                PortableBookmark {
                    title: "Safe".to_owned(),
                    url: "https://www.rust-lang.org/".to_owned(),
                    folder: None,
                },
                PortableBookmark {
                    title: "Unsafe".to_owned(),
                    url: bad_url.to_owned(),
                    folder: Some("Bad".to_owned()),
                },
            ];

            let html_err = export_bookmarks_html(&bookmarks)
                .expect_err("HTML export must reject unsafe bookmark URL");
            assert!(matches!(html_err, MigrationError::Validation(_)));
            let html_msg = html_err.to_string();
            assert!(html_msg.contains("index 1"));
            assert!(!html_msg.contains(forbidden_substr));
            assert!(!html_msg.contains("tok_leak_94"));

            let csv_bm_err = export_bookmarks_csv(&bookmarks)
                .expect_err("CSV bookmark export must reject unsafe bookmark URL");
            assert!(matches!(csv_bm_err, MigrationError::Validation(_)));
            let csv_bm_msg = csv_bm_err.to_string();
            assert!(csv_bm_msg.contains("index 1"));
            assert!(!csv_bm_msg.contains(forbidden_substr));
            assert!(!csv_bm_msg.contains("tok_leak_94"));

            let history = vec![PortableHistoryEntry {
                url: bad_url.to_owned(),
                title: "Unsafe".to_owned(),
                visit_count: 1,
            }];
            let csv_hist_err = export_history_csv(&history)
                .expect_err("CSV history export must reject unsafe history URL");
            assert!(matches!(csv_hist_err, MigrationError::Validation(_)));
            let csv_hist_msg = csv_hist_err.to_string();
            assert!(csv_hist_msg.contains("index 0"));
            assert!(!csv_hist_msg.contains(forbidden_substr));
            assert!(!csv_hist_msg.contains("tok_leak_94"));
        }
    }

    #[test]
    fn import_html_handles_unclosed_h3_and_a_tags_in_linear_time() {
        let mut html = String::from("<DL><p>\n");
        for _ in 0..4_000 {
            html.push_str("<DT><H3>UnclosedFolder");
        }
        for _ in 0..1_000 {
            html.push_str("<DT><A HREF=\"https://example.org/\">UnclosedLink");
        }
        html.push_str("</DL><p>\n");

        let start = std::time::Instant::now();
        let parsed = import_bookmarks_html(&html).expect("unclosed tags should parse cleanly");
        let elapsed = start.elapsed();

        assert_eq!(parsed.len(), 1_000);
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "expected linear-time parse for 4,000 unclosed <H3> tags, took {elapsed:?}"
        );
    }

    #[test]
    fn unescape_html_entities_handles_unmatched_ampersands_and_multibyte_utf8_in_linear_time() {
        let mut raw = "&".repeat(40_000);
        raw.push_str("&éééééééé;&amp;&#x1F600;");

        let start = std::time::Instant::now();
        let decoded = unescape_html_entities(&raw);
        let elapsed = start.elapsed();

        assert!(decoded.starts_with(&"&".repeat(40_000)));
        assert!(decoded.ends_with("&éééééééé;&😀"));
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "expected linear-time entity decode for 40,000 ampersands, took {elapsed:?}"
        );
    }

    #[test]
    fn import_html_rejects_folder_stack_and_cumulative_byte_amplification() {
        use crate::bookmark_budget::{MAX_EXTRACTED_BOOKMARK_BYTES, MAX_FOLDER_NAME_BYTES};

        // 1. Single folder name exceeding MAX_FOLDER_NAME_BYTES is rejected immediately.
        let oversized_folder = "F".repeat(MAX_FOLDER_NAME_BYTES + 64);
        let oversized_html = format!(
            "<DL><p><DT><H3>{oversized_folder}</H3><DL><p><DT><A HREF=\"https://example.org/\">A</A></DL></DL>"
        );
        let err = import_bookmarks_html(&oversized_html)
            .expect_err("oversized HTML folder name must be rejected");
        assert!(matches!(err, MigrationError::Validation(_)));
        assert!(!err.to_string().contains("FFFFFFFF"));

        // 2. Folder amplification within per-folder limit that exceeds MAX_EXTRACTED_BOOKMARK_BYTES
        // fails fast with PayloadTooLarge before allocating 64+ MiB.
        let folder = "A".repeat(MAX_FOLDER_NAME_BYTES);
        let bookmarks_needed = (MAX_EXTRACTED_BOOKMARK_BYTES / MAX_FOLDER_NAME_BYTES) + 50;
        let mut amp_html = format!("<DL><p><DT><H3>{folder}</H3><DL><p>\n");
        for _ in 0..bookmarks_needed {
            amp_html.push_str("<DT><A HREF=\"https://e.co/\">t</A>\n");
        }
        amp_html.push_str("</DL><p></DL><p>\n");

        let amp_err = import_bookmarks_html(&amp_html)
            .expect_err("amplified HTML folder copies must fail fast");
        assert!(matches!(amp_err, MigrationError::PayloadTooLarge { .. }));
    }

    #[test]
    fn export_html_handles_many_distinct_folders_in_linear_time_and_caps_size() {
        let bookmarks: Vec<PortableBookmark> = (0..5_000)
            .map(|i| PortableBookmark {
                title: format!("Item {i}"),
                url: format!("https://example.org/{i}"),
                folder: Some(format!("Folder-{i}")),
            })
            .collect();

        let start = std::time::Instant::now();
        let html = export_bookmarks_html(&bookmarks).expect("5,000 folders export should succeed");
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "expected O(B) HTML export for 5,000 distinct folders, took {elapsed:?}"
        );
        let first_idx = html.find("Folder-0").expect("Folder-0 present");
        let last_idx = html.find("Folder-4999").expect("Folder-4999 present");
        assert!(first_idx < last_idx, "encounter order must be preserved");

        // Oversized export fails fast with PayloadTooLarge.
        let big_title = "T".repeat(16 * 1024);
        let oversized: Vec<PortableBookmark> = (0..800)
            .map(|i| PortableBookmark {
                title: big_title.clone(),
                url: format!("https://example.org/{i}"),
                folder: Some("Big".to_owned()),
            })
            .collect();
        assert!(matches!(
            export_bookmarks_html(&oversized),
            Err(MigrationError::PayloadTooLarge { .. })
        ));
    }
}
