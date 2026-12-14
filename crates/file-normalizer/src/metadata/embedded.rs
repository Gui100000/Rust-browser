use browser_core::{redact_sensitive_text, redact_url_query_secrets};

use crate::converter::MediaFormat;

use super::{EmbeddedMetadataEntry, MetadataInspectionConfig};

/// Sensitive metadata key substrings whose values are unconditionally redacted when secret
/// redaction is enabled.
const SENSITIVE_METADATA_KEYS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "private_key",
    "bearer",
    "jwt",
    "session_id",
    "session_token",
    "access_key",
];

/// Returns `true` if `ch` is a Unicode bidirectional control character or invisible zero-width
/// format character that must be stripped from untrusted metadata fields.
const fn is_bidi_or_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{00AD}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

/// Sanitizes a metadata key or value by stripping control, bidi, and zero-width characters (when
/// enabled) and truncating to `max_chars` Unicode scalar values.
pub(super) fn sanitize_and_truncate(raw: &str, max_chars: usize, strip_bidi: bool) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    for ch in raw.chars() {
        if strip_bidi && (ch.is_control() || is_bidi_or_zero_width(ch)) {
            continue;
        }
        if count >= max_chars {
            break;
        }
        out.push(ch);
        count += 1;
    }
    out.trim().to_owned()
}

/// Applies key-based and value-based secret redaction to a sanitized metadata entry.
fn redact_entry(
    key: String,
    value: String,
    source: &str,
    config: MetadataInspectionConfig,
) -> Option<EmbeddedMetadataEntry> {
    if key.is_empty() {
        return None;
    }

    if !config.redact_secrets {
        return Some(EmbeddedMetadataEntry {
            key,
            value,
            source: source.to_owned(),
            redacted: false,
        });
    }

    let key_lower = key.to_ascii_lowercase();
    if SENSITIVE_METADATA_KEYS
        .iter()
        .any(|needle| key_lower.contains(needle))
        && !value.is_empty()
    {
        return Some(EmbeddedMetadataEntry {
            key,
            value: "[REDACTED]".to_owned(),
            source: source.to_owned(),
            redacted: true,
        });
    }

    let url_redacted = if value.contains("://") && (value.contains('?') || value.contains('#')) {
        redact_url_query_secrets(&value)
    } else {
        value.clone()
    };
    let final_value = redact_sensitive_text(&url_redacted);
    let redacted = final_value != value;

    Some(EmbeddedMetadataEntry {
        key,
        value: final_value,
        source: source.to_owned(),
        redacted,
    })
}

fn push_entry(
    entries: &mut Vec<EmbeddedMetadataEntry>,
    truncated: &mut bool,
    raw_key: &str,
    raw_value: &str,
    source: &str,
    config: MetadataInspectionConfig,
) -> bool {
    if entries.len() >= config.max_embedded_entries {
        *truncated = true;
        return false;
    }
    let key = sanitize_and_truncate(
        raw_key,
        config.max_key_len,
        config.sanitize_bidi_and_control,
    );
    let value = sanitize_and_truncate(
        raw_value,
        config.max_value_len,
        config.sanitize_bidi_and_control,
    );
    if let Some(entry) = redact_entry(key, value, source, config) {
        entries.push(entry);
    }
    true
}

/// Extracts bounded, sanitized, and redacted embedded metadata entries for `format`.
pub(super) fn extract_embedded_metadata(
    bytes: &[u8],
    format: Option<&MediaFormat>,
    config: MetadataInspectionConfig,
) -> (Vec<EmbeddedMetadataEntry>, bool) {
    let mut entries = Vec::new();
    let mut truncated = false;

    if config.max_embedded_entries == 0 || config.max_embedded_scan_bytes == 0 {
        return (entries, false);
    }

    match format {
        Some(MediaFormat::Png) => {
            extract_png_text_chunks(bytes, config, &mut entries, &mut truncated);
        }
        Some(MediaFormat::Html) => {
            extract_html_meta(bytes, config, &mut entries, &mut truncated);
        }
        Some(MediaFormat::ExternalMedia(ext)) if ext.eq_ignore_ascii_case("pdf") => {
            extract_pdf_info(bytes, config, &mut entries, &mut truncated);
        }
        _ => {}
    }

    (entries, truncated)
}

/// Scans PNG `tEXt` and `iTXt` chunks within strict byte and entry caps.
fn extract_png_text_chunks(
    bytes: &[u8],
    config: MetadataInspectionConfig,
    entries: &mut Vec<EmbeddedMetadataEntry>,
    truncated: &mut bool,
) {
    const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    if bytes.len() < 8 || !bytes.starts_with(&PNG_SIG) {
        return;
    }

    let scan_limit = bytes.len().min(config.max_embedded_scan_bytes);
    if bytes.len() > scan_limit {
        *truncated = true;
    }

    let mut pos = 8usize;
    while pos.saturating_add(12) <= scan_limit {
        let len_bytes: [u8; 4] = match bytes.get(pos..pos + 4).and_then(|s| s.try_into().ok()) {
            Some(arr) => arr,
            None => break,
        };
        let chunk_len = u32::from_be_bytes(len_bytes) as usize;
        let chunk_type = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(chunk_len) else {
            break;
        };
        let Some(crc_end) = data_end.checked_add(4) else {
            break;
        };
        if crc_end > bytes.len() {
            break;
        }
        if data_end > scan_limit {
            *truncated = true;
            break;
        }

        let data = &bytes[data_start..data_end];
        if chunk_type == b"tEXt" {
            if let Some(nul) = data.iter().position(|&b| b == 0) {
                let raw_key = String::from_utf8_lossy(&data[..nul]);
                let raw_val = String::from_utf8_lossy(&data[nul + 1..]);
                if !push_entry(entries, truncated, &raw_key, &raw_val, "png:tEXt", config) {
                    return;
                }
            }
        } else if chunk_type == b"iTXt" {
            if let Some((raw_key, raw_val)) = parse_png_itxt(data, config.max_value_len)
                && !push_entry(entries, truncated, &raw_key, &raw_val, "png:iTXt", config)
            {
                return;
            }
        } else if chunk_type == b"IEND" {
            break;
        }

        pos = crc_end;
    }
}

fn parse_png_itxt(data: &[u8], max_value_len: usize) -> Option<(String, String)> {
    let kw_end = data.iter().position(|&b| b == 0)?;
    let keyword = String::from_utf8_lossy(&data[..kw_end]).into_owned();
    let rest = data.get(kw_end + 1..)?;
    let compression_flag = *rest.first()?;
    let _compression_method = *rest.get(1)?;
    let after_flags = rest.get(2..)?;
    let lang_end = after_flags.iter().position(|&b| b == 0)?;
    let after_lang = after_flags.get(lang_end + 1..)?;
    let trans_end = after_lang.iter().position(|&b| b == 0)?;
    let text_bytes = after_lang.get(trans_end + 1..)?;

    let text = if compression_flag == 0 {
        String::from_utf8_lossy(text_bytes).into_owned()
    } else if compression_flag == 1 {
        let inflate_cap = max_value_len.saturating_mul(4).clamp(64, 16 * 1024);
        let inflated =
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(text_bytes, inflate_cap)
                .ok()?;
        String::from_utf8_lossy(&inflated).into_owned()
    } else {
        return None;
    };

    Some((keyword, text))
}

/// Scans bounded HTML prefix for `<title>` and `<meta>` tags.
fn extract_html_meta(
    bytes: &[u8],
    config: MetadataInspectionConfig,
    entries: &mut Vec<EmbeddedMetadataEntry>,
    truncated: &mut bool,
) {
    let scan_len = bytes.len().min(config.max_embedded_scan_bytes);
    if bytes.len() > scan_len {
        *truncated = true;
    }
    let slice = &bytes[..scan_len];
    let text = String::from_utf8_lossy(slice);
    let lower = text.to_ascii_lowercase();

    // Extract <title>...</title>
    if let Some(title_open) = lower.find("<title")
        && let Some(tag_close_rel) = lower[title_open..].find('>')
    {
        let content_start = title_open + tag_close_rel + 1;
        if let Some(title_end_rel) = lower[content_start..].find("</title>") {
            let raw_title = &text[content_start..content_start + title_end_rel];
            if !push_entry(entries, truncated, "title", raw_title, "html:title", config) {
                return;
            }
        }
    }

    // Extract <meta ...> tags
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find("<meta") {
        let start = cursor + rel;
        let Some(end_rel) = lower[start..].find('>') else {
            break;
        };
        let tag_end = start + end_rel + 1;
        let tag = &text[start..tag_end];
        let tag_lower = &lower[start..tag_end];

        let key = extract_html_attr(tag, tag_lower, "name")
            .or_else(|| extract_html_attr(tag, tag_lower, "property"))
            .or_else(|| extract_html_attr(tag, tag_lower, "http-equiv"));
        let val = extract_html_attr(tag, tag_lower, "content");

        if let (Some(k), Some(v)) = (key, val)
            && !push_entry(entries, truncated, &k, &v, "html:meta", config)
        {
            return;
        }
        cursor = tag_end;
    }
}

fn extract_html_attr(tag: &str, tag_lower: &str, attr_name: &str) -> Option<String> {
    let pattern = format!("{attr_name}=");
    let mut search_from = 0usize;
    while let Some(rel) = tag_lower[search_from..].find(&pattern) {
        let pos = search_from + rel;
        let prev_ok = pos == 0
            || tag_lower
                .as_bytes()
                .get(pos.saturating_sub(1))
                .is_some_and(|b| b.is_ascii_whitespace());
        if !prev_ok {
            search_from = pos + pattern.len();
            continue;
        }
        let val_start = pos + pattern.len();
        let rest = tag.get(val_start..)?;
        let bytes = rest.as_bytes();
        let first = *bytes.first()?;
        if first == b'"' || first == b'\'' {
            let quote = char::from(first);
            let inner = rest.get(1..)?;
            let end = inner.find(quote)?;
            return Some(inner[..end].to_owned());
        }
        let end = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
            .unwrap_or(rest.len());
        return Some(rest[..end].to_owned());
    }
    None
}

/// Scans bounded PDF bytes for `/Info` dictionary string keys (`/Title`, `/Author`, etc.).
fn extract_pdf_info(
    bytes: &[u8],
    config: MetadataInspectionConfig,
    entries: &mut Vec<EmbeddedMetadataEntry>,
    truncated: &mut bool,
) {
    const PDF_INFO_KEYS: &[&str] = &[
        "Title",
        "Author",
        "Subject",
        "Keywords",
        "Creator",
        "Producer",
        "CreationDate",
        "ModDate",
    ];

    let scan_len = bytes.len().min(config.max_embedded_scan_bytes);
    if bytes.len() > scan_len {
        *truncated = true;
    }
    let slice = &bytes[..scan_len];

    for key in PDF_INFO_KEYS {
        let needle = format!("/{key}");
        let needle_bytes = needle.as_bytes();
        let Some(pos) = find_subslice(slice, needle_bytes) else {
            continue;
        };
        let mut idx = pos + needle_bytes.len();
        while idx < slice.len() && slice[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if slice.get(idx) == Some(&b'(')
            && let Some(raw_val) = parse_pdf_literal_string(&slice[idx..], config.max_value_len * 2)
            && !push_entry(entries, truncated, key, &raw_val, "pdf:Info", config)
        {
            return;
        }
    }
}

fn parse_pdf_literal_string(bytes: &[u8], max_bytes: usize) -> Option<String> {
    if bytes.first() != Some(&b'(') {
        return None;
    }
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut i = 1usize;
    while i < bytes.len() && out.len() < max_bytes {
        let b = bytes[i];
        if b == b'\\' {
            i += 1;
            if let Some(&escaped) = bytes.get(i) {
                match escaped {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    other => out.push(other),
                }
            }
        } else if b == b'(' {
            depth += 1;
            out.push(b);
        } else if b == b')' {
            if depth == 0 {
                break;
            }
            depth -= 1;
            out.push(b);
        } else {
            out.push(b);
        }
        i += 1;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

pub(super) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
