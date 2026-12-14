use crate::html::HtmlNormalizer;

use super::types::{ConversionError, MediaMetadata};

/// Safe synthetic fallback provenance URI for internal normalizer calls when a caller omits one.
pub(super) const INTERNAL_CONVERTER_URI: &str = "https://example.org/file-normalizer/converter";

// ---------------------------------------------------------------------------
// Text & Document Conversions: Markdown <-> Html <-> PlainText
// ---------------------------------------------------------------------------

pub(super) fn require_utf8(bytes: &[u8]) -> Result<&str, ConversionError> {
    std::str::from_utf8(bytes).map_err(|e| ConversionError::InvalidUtf8(e.to_string()))
}

pub(super) fn normalize_line_endings(input: &str) -> String {
    input.replace("\r\n", "\n").replace('\r', "\n")
}

pub(super) fn non_empty_provenance(provenance: &str, metadata: &MediaMetadata) -> String {
    if !provenance.is_empty() {
        provenance.to_owned()
    } else if let Some(uri) = &metadata.source_uri {
        uri.clone()
    } else {
        INTERNAL_CONVERTER_URI.to_owned()
    }
}

pub(super) fn html_to_markdown(
    html: &str,
    provenance: &str,
    preserve_code_indentation: bool,
) -> Result<String, ConversionError> {
    let prov = if provenance.is_empty() {
        INTERNAL_CONVERTER_URI.to_owned()
    } else {
        provenance.to_owned()
    };
    let four_channel = HtmlNormalizer
        .normalize_four_channel_with_provenance(prov, "text/html", html)
        .map_err(|e| ConversionError::MalformedInput(e.to_string()))?;
    let md = normalize_line_endings(&four_channel.bundle.markdown);
    if preserve_code_indentation {
        Ok(md)
    } else {
        Ok(strip_fenced_code_indentation(&md))
    }
}

pub(super) fn strip_fenced_code_indentation(md: &str) -> String {
    let mut out = String::with_capacity(md.len());
    let mut in_fence: Option<(char, usize)> = None;
    for (idx, line) in md.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Some((delim, len)) = in_fence {
            if is_closing_fence_line(line, delim, len) {
                in_fence = None;
                out.push_str(line);
            } else {
                out.push_str(line.trim_start());
            }
        } else if let Some((delim, len, _lang)) = parse_opening_fence_line(line) {
            in_fence = Some((delim, len));
            out.push_str(line);
        } else {
            out.push_str(line);
        }
    }
    out
}

fn parse_opening_fence_line(line: &str) -> Option<(char, usize, &str)> {
    let trimmed = line.trim_start_matches(' ');
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    let rest = trimmed[count..].trim();
    if first == '`' && rest.contains('`') {
        return None;
    }
    Some((first, count, rest))
}

fn is_closing_fence_line(line: &str, delim: char, min_len: usize) -> bool {
    let trimmed = line.trim_start_matches(' ');
    let count = trimmed.chars().take_while(|&c| c == delim).count();
    count >= min_len && trimmed[count..].trim().is_empty()
}

fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

fn is_safe_markdown_href(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    !(lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("data:"))
}

fn render_inline_markdown_to_html(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < bytes.len() {
        // Inline code span `...`
        if bytes[i] == b'`'
            && let Some(end_rel) = line[i + 1..].find('`')
        {
            let code = &line[i + 1..i + 1 + end_rel];
            out.push_str("<code>");
            out.push_str(&escape_html(code));
            out.push_str("</code>");
            i += end_rel + 2;
            continue;
        }
        // Bold **...**
        if line[i..].starts_with("**")
            && let Some(end_rel) = line[i + 2..].find("**")
        {
            let inner = &line[i + 2..i + 2 + end_rel];
            out.push_str("<strong>");
            out.push_str(&escape_html(inner));
            out.push_str("</strong>");
            i += end_rel + 4;
            continue;
        }
        // Link [label](url)
        if bytes[i] == b'['
            && let Some(close_bracket) = line[i + 1..].find("](")
        {
            let label = &line[i + 1..i + 1 + close_bracket];
            let url_start = i + 1 + close_bracket + 2;
            if let Some(close_paren) = line[url_start..].find(')') {
                let url = &line[url_start..url_start + close_paren];
                if is_safe_markdown_href(url) {
                    out.push_str("<a href=\"");
                    out.push_str(&escape_html(url));
                    out.push_str("\">");
                    out.push_str(&escape_html(label));
                    out.push_str("</a>");
                } else {
                    out.push_str(&escape_html(label));
                }
                i = url_start + close_paren + 1;
                continue;
            }
        }
        // Single UTF-8 char
        let ch = line[i..].chars().next().unwrap_or('\0');
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
        i += ch.len_utf8();
    }
    out
}

pub(super) fn markdown_to_html(md: &str, preserve_code_indentation: bool) -> String {
    let normalized = normalize_line_endings(md);
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut out = String::from("<!DOCTYPE html><html><body>");
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];

        // Fenced code block.
        if let Some((delim, len, lang)) = parse_opening_fence_line(line) {
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() && !is_closing_fence_line(lines[i], delim, len) {
                if preserve_code_indentation {
                    code_lines.push(lines[i]);
                } else {
                    code_lines.push(lines[i].trim_start());
                }
                i += 1;
            }
            if i < lines.len() {
                i += 1; // consume closing fence
            }
            let safe_lang: String = lang
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '+')
                .collect();
            if safe_lang.is_empty() {
                out.push_str("<pre><code>");
            } else {
                out.push_str("<pre><code class=\"language-");
                out.push_str(&safe_lang);
                out.push_str("\">");
            }
            out.push_str(&escape_html(&code_lines.join("\n")));
            out.push_str("</code></pre>");
            continue;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // ATX Heading (# .. ######).
        if let Some((hash_count, text)) = parse_atx_heading(trimmed) {
            out.push_str(&format!(
                "<h{hash_count}>{}</h{hash_count}>",
                render_inline_markdown_to_html(text)
            ));
            i += 1;
            continue;
        }

        // Horizontal rule.
        if trimmed == "---" || trimmed == "***" || trimmed == "___" {
            out.push_str("<hr>");
            i += 1;
            continue;
        }

        // Blockquote.
        if let Some(rest) = trimmed.strip_prefix("> ") {
            out.push_str("<blockquote><p>");
            out.push_str(&render_inline_markdown_to_html(rest));
            out.push_str("</p></blockquote>");
            i += 1;
            continue;
        }

        // Unordered list.
        if trimmed.starts_with("- ") || trimmed.starts_with("* ") {
            out.push_str("<ul>");
            while i < lines.len() {
                let t = lines[i].trim();
                if let Some(item) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) {
                    out.push_str("<li>");
                    out.push_str(&render_inline_markdown_to_html(item));
                    out.push_str("</li>");
                    i += 1;
                } else {
                    break;
                }
            }
            out.push_str("</ul>");
            continue;
        }

        // Paragraph.
        let mut para = Vec::new();
        while i < lines.len() {
            let t = lines[i].trim();
            if !para.is_empty()
                && (t.is_empty()
                    || parse_opening_fence_line(lines[i]).is_some()
                    || parse_atx_heading(t).is_some()
                    || t.starts_with("- ")
                    || t.starts_with("* ")
                    || t.starts_with("> "))
            {
                break;
            }
            para.push(render_inline_markdown_to_html(t));
            i += 1;
        }
        out.push_str("<p>");
        out.push_str(&para.join(" "));
        out.push_str("</p>");
    }

    out.push_str("</body></html>");
    out
}

pub(super) fn markdown_to_plain_text(md: &str, preserve_code_indentation: bool) -> String {
    let normalized = normalize_line_endings(md);
    let mut out_lines = Vec::new();
    let mut in_fence: Option<(char, usize)> = None;

    for line in normalized.split('\n') {
        if let Some((delim, len)) = in_fence {
            if is_closing_fence_line(line, delim, len) {
                in_fence = None;
            } else if preserve_code_indentation {
                out_lines.push(line.to_owned());
            } else {
                out_lines.push(line.trim_start().to_owned());
            }
            continue;
        }
        if let Some((delim, len, _lang)) = parse_opening_fence_line(line) {
            in_fence = Some((delim, len));
            continue;
        }
        let trimmed = line.trim_start();
        let stripped = if let Some(rest) = strip_atx_heading(trimmed) {
            rest
        } else if let Some(rest) = trimmed.strip_prefix("> ") {
            rest
        } else {
            line
        };
        out_lines.push(strip_inline_markdown(stripped));
    }

    out_lines.join("\n")
}

fn parse_atx_heading(trimmed: &str) -> Option<(usize, &str)> {
    let count = trimmed.bytes().take_while(|&b| b == b'#').count();
    if (1..=6).contains(&count) && trimmed[count..].starts_with(' ') {
        Some((count, trimmed[count + 1..].trim()))
    } else {
        None
    }
}

fn strip_atx_heading(trimmed: &str) -> Option<&str> {
    parse_atx_heading(trimmed).map(|(_, text)| text)
}

fn strip_inline_markdown(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`'
            && let Some(end_rel) = line[i + 1..].find('`')
        {
            out.push_str(&line[i + 1..i + 1 + end_rel]);
            i += end_rel + 2;
            continue;
        }
        if line[i..].starts_with("**")
            && let Some(end_rel) = line[i + 2..].find("**")
        {
            out.push_str(&line[i + 2..i + 2 + end_rel]);
            i += end_rel + 4;
            continue;
        }
        if bytes[i] == b'['
            && let Some(close_bracket) = line[i + 1..].find("](")
        {
            let label = &line[i + 1..i + 1 + close_bracket];
            let url_start = i + 1 + close_bracket + 2;
            if let Some(close_paren) = line[url_start..].find(')') {
                out.push_str(label);
                i = url_start + close_paren + 1;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(super) fn plain_text_to_html(text: &str, preserve_code_indentation: bool) -> String {
    let normalized = normalize_line_endings(text);
    let mut out = String::from("<!DOCTYPE html><html><body>");
    for block in normalized.split("\n\n") {
        if block.is_empty() {
            continue;
        }
        let has_indentation = block
            .lines()
            .any(|l| l.starts_with("  ") || l.starts_with('\t'));
        if preserve_code_indentation && has_indentation {
            out.push_str("<pre><code>");
            out.push_str(&escape_html(block));
            out.push_str("</code></pre>");
        } else {
            out.push_str("<p>");
            out.push_str(&escape_html(block));
            out.push_str("</p>");
        }
    }
    out.push_str("</body></html>");
    out
}
