//! Bounded Pure-Rust HTML `<meta>` charset prescanner (WHATWG HTML §13.2.2.2).
//!
//! Scans at most the first [`MAX_PRESCAN_BYTES`] (1,024) bytes of an HTML response body when no
//! BOM and no HTTP `Content-Type` `charset=` parameter were provided.

use encoding_rs::Encoding;

use super::HttpResponseMetadata;

/// Maximum number of leading body bytes inspected for HTML `<meta>` charset declarations
/// per WHATWG HTML encoding sniffing rules.
const MAX_PRESCAN_BYTES: usize = 1024;

/// Returns `true` when the response's effective MIME type permits HTML `<meta>` charset
/// prescanning (`text/html`, `application/xhtml+xml`, or absent `Content-Type`).
///
/// Inspects unfolded `Content-Type` headers from last to first (and comma-folded segments from
/// last to first as a fallback) per Fetch MIME sniffing rules so non-HTML subresources such as
/// CSS, JavaScript, and plain text skip HTML prescanning.
pub(super) fn should_prescan_html_meta(metadata: &HttpResponseMetadata) -> bool {
    let values = metadata.header_values("content-type");
    if !values.is_empty() {
        for raw in values.into_iter().rev() {
            if let Some(is_html) = classify_content_type_html(raw) {
                return is_html;
            }
        }
        return true;
    }

    if let Some(ct) = metadata.content_type.as_deref()
        && let Some(is_html) = classify_content_type_html(ct)
    {
        return is_html;
    }

    true
}

fn classify_content_type_html(raw: &str) -> Option<bool> {
    for part in raw.rsplit(',') {
        let essence = part.split(';').next().unwrap_or("").trim();
        if essence.is_empty() {
            continue;
        }
        return Some(
            essence.eq_ignore_ascii_case("text/html")
                || essence.eq_ignore_ascii_case("application/xhtml+xml"),
        );
    }
    None
}

/// Prescans at most the first 1,024 bytes of `body` for an HTML `<meta charset="...">` or
/// `<meta http-equiv="Content-Type" content="...; charset=...">` declaration.
///
/// Per WHATWG HTML encoding sniffing rules:
/// - HTML comments (`<!-- ... -->`) are skipped.
/// - Tag and attribute names are matched ASCII case-insensitively with double-quoted,
///   single-quoted, or unquoted attribute values.
/// - UTF-16 labels discovered in `<meta>` tags are mapped to UTF-8 because an ASCII `<meta>`
///   tag cannot appear in raw UTF-16 without a BOM.
pub(super) fn prescan_html_meta_charset(body: &[u8]) -> Option<&'static Encoding> {
    let bytes = &body[..body.len().min(MAX_PRESCAN_BYTES)];
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }

        // Skip HTML comments (`<!-- ... -->`, including `<!-->` and `<!--->`).
        if bytes[i..].starts_with(b"<!--") {
            let search_start = i + 2;
            if let Some(rel_end) = find_bytes(&bytes[search_start..], b"-->") {
                i = search_start + rel_end + 3;
                continue;
            }
            break;
        }

        // Check for `<meta` followed by ASCII whitespace or `/`.
        if let Some(after_meta) = match_meta_start_tag(bytes, i) {
            let (next_pos, found) = parse_meta_tag(bytes, after_meta);
            if let Some(encoding) = found {
                return Some(normalize_meta_encoding(encoding));
            }
            i = next_pos;
            continue;
        }

        // Skip end tags (`</...>`), declarations (`<!...>`), and processing instructions (`<?...>`).
        if matches!(bytes.get(i + 1), Some(b'/' | b'!' | b'?')) {
            if let Some(rel_gt) = bytes[i + 1..].iter().position(|&b| b == b'>') {
                i = i + 1 + rel_gt + 1;
                continue;
            }
            break;
        }

        // Skip any other start tag while respecting quoted attribute values so `<meta ...>`
        // inside another element's attribute cannot trigger a false match.
        if bytes.get(i + 1).is_some_and(u8::is_ascii_alphabetic) {
            i = skip_other_start_tag(bytes, i + 1);
            continue;
        }

        i += 1;
    }

    None
}

fn normalize_meta_encoding(encoding: &'static Encoding) -> &'static Encoding {
    if encoding == encoding_rs::UTF_16LE || encoding == encoding_rs::UTF_16BE {
        encoding_rs::UTF_8
    } else {
        encoding
    }
}

fn is_html_whitespace(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | 0x0C | b'\r' | b' ')
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn match_meta_start_tag(bytes: &[u8], pos: usize) -> Option<usize> {
    let tail = bytes.get(pos..)?;
    if tail.len() < 6 {
        return None;
    }
    if tail[0] == b'<'
        && tail[1..5].eq_ignore_ascii_case(b"meta")
        && (is_html_whitespace(tail[5]) || tail[5] == b'/')
    {
        Some(pos + 5)
    } else {
        None
    }
}

fn skip_other_start_tag(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && !is_html_whitespace(bytes[i]) && bytes[i] != b'>' && bytes[i] != b'/' {
        i += 1;
    }
    while i < bytes.len() {
        let (next_pos, attr) = parse_attribute(bytes, i);
        i = next_pos;
        if attr.is_none() {
            if bytes.get(i) == Some(&b'>') {
                i += 1;
            }
            break;
        }
    }
    i
}

struct HtmlAttr<'a> {
    name: &'a [u8],
    value: &'a [u8],
}

fn parse_meta_tag(bytes: &[u8], mut i: usize) -> (usize, Option<&'static Encoding>) {
    let mut got_pragma = false;
    let mut need_pragma: Option<bool> = None;
    let mut charset: Option<&'static Encoding> = None;
    let mut seen_http_equiv = false;
    let mut seen_content = false;
    let mut seen_charset = false;
    let mut closed_with_gt = false;

    while i < bytes.len() {
        let (next_pos, attr) = parse_attribute(bytes, i);
        i = next_pos;
        let Some(HtmlAttr { name, value }) = attr else {
            if bytes.get(i) == Some(&b'>') {
                closed_with_gt = true;
                i += 1;
            }
            break;
        };

        if name.eq_ignore_ascii_case(b"http-equiv") {
            if !seen_http_equiv {
                seen_http_equiv = true;
                if trim_html_whitespace(value).eq_ignore_ascii_case(b"content-type") {
                    got_pragma = true;
                }
            }
        } else if name.eq_ignore_ascii_case(b"content") {
            if !seen_content {
                seen_content = true;
                if charset.is_none()
                    && let Some(enc) = extract_encoding_from_meta_content(value)
                {
                    charset = Some(enc);
                    need_pragma = Some(true);
                }
            }
        } else if name.eq_ignore_ascii_case(b"charset") && !seen_charset {
            seen_charset = true;
            if let Some(enc) = Encoding::for_label(trim_html_whitespace(value)) {
                charset = Some(enc);
                need_pragma = Some(false);
            }
        }
    }

    if !closed_with_gt {
        return (i, None);
    }

    let resolved = match need_pragma {
        Some(false) => charset,
        Some(true) if got_pragma => charset,
        _ => None,
    };
    (i, resolved)
}

fn parse_attribute(bytes: &[u8], mut i: usize) -> (usize, Option<HtmlAttr<'_>>) {
    while i < bytes.len() && (is_html_whitespace(bytes[i]) || bytes[i] == b'/') {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] == b'>' {
        return (i, None);
    }

    let name_start = i;
    while i < bytes.len()
        && !is_html_whitespace(bytes[i])
        && bytes[i] != b'='
        && bytes[i] != b'/'
        && bytes[i] != b'>'
    {
        i += 1;
    }
    let name = &bytes[name_start..i];

    while i < bytes.len() && is_html_whitespace(bytes[i]) {
        i += 1;
    }

    if bytes.get(i) != Some(&b'=') {
        return (i, Some(HtmlAttr { name, value: b"" }));
    }

    // Consume `=` and any whitespace before the attribute value.
    i += 1;
    while i < bytes.len() && is_html_whitespace(bytes[i]) {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] == b'>' {
        return (i, Some(HtmlAttr { name, value: b"" }));
    }

    if bytes[i] == b'"' || bytes[i] == b'\'' {
        let quote = bytes[i];
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            // Unclosed quote within the 1,024-byte prescan window.
            return (i, None);
        }
        let value = &bytes[val_start..i];
        i += 1; // Consume closing quote.
        (i, Some(HtmlAttr { name, value }))
    } else {
        let val_start = i;
        while i < bytes.len() && !is_html_whitespace(bytes[i]) && bytes[i] != b'>' {
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'>') {
                break;
            }
            i += 1;
        }
        (
            i,
            Some(HtmlAttr {
                name,
                value: &bytes[val_start..i],
            }),
        )
    }
}

fn trim_html_whitespace(mut slice: &[u8]) -> &[u8] {
    while let Some(&first) = slice.first() {
        if is_html_whitespace(first) {
            slice = &slice[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = slice.last() {
        if is_html_whitespace(last) {
            slice = &slice[..slice.len() - 1];
        } else {
            break;
        }
    }
    slice
}

/// Extracts a character encoding from a `<meta http-equiv="Content-Type" content="...">` value
/// following WHATWG HTML §4.2.5.4 ("extract an encoding from a meta element").
fn extract_encoding_from_meta_content(value: &[u8]) -> Option<&'static Encoding> {
    let mut i = 0usize;
    while i + 7 <= value.len() {
        if !value[i..i + 7].eq_ignore_ascii_case(b"charset") {
            i += 1;
            continue;
        }
        let mut pos = i + 7;
        while pos < value.len() && is_html_whitespace(value[pos]) {
            pos += 1;
        }
        if value.get(pos) != Some(&b'=') {
            i = pos;
            continue;
        }
        pos += 1;
        while pos < value.len() && is_html_whitespace(value[pos]) {
            pos += 1;
        }
        if pos >= value.len() {
            return None;
        }
        let label = if value[pos] == b'"' || value[pos] == b'\'' {
            let quote = value[pos];
            pos += 1;
            let start = pos;
            let rel_end = value[start..].iter().position(|&b| b == quote)?;
            &value[start..start + rel_end]
        } else {
            let start = pos;
            while pos < value.len() && !is_html_whitespace(value[pos]) && value[pos] != b';' {
                pos += 1;
            }
            &value[start..pos]
        };
        return Encoding::for_label(trim_html_whitespace(label));
    }
    None
}
