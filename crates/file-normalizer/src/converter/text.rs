use std::collections::{HashMap, HashSet};

use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};

use crate::bundle::ChannelSelection;
use crate::html::HtmlNormalizer;
use crate::normalizer::{DocumentNormalizer, NormalizationInput};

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

/// Sanitizes untrusted HTML using `ammonia 4.2`, stripping `<script>`, event handlers, and
/// `javascript:` / `vbscript:` / `data:` URLs while preserving `<pre><code class="language-*">`
/// and safe GFM table/task-list markup.
pub(super) fn sanitize_html(html: &str) -> String {
    let mut allowed_classes: HashMap<&str, HashSet<&str>> = HashMap::new();
    // Allow standard `language-*` classes on `<code>` via attribute filter instead of a fixed list,
    // and permit task-list checkboxes (`<input type="checkbox" disabled checked>`).
    let mut builder = ammonia::Builder::default();
    builder.add_tags(["input"]);
    builder.add_tag_attributes("input", ["type", "disabled", "checked"]);
    builder.add_tag_attributes("code", ["class"]);
    builder.attribute_filter(|element, attribute, value| {
        if element == "code" && attribute == "class" {
            let safe: Vec<&str> = value
                .split_whitespace()
                .filter(|tok| {
                    tok.starts_with("language-")
                        && tok
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+'))
                })
                .collect();
            if safe.is_empty() {
                None
            } else {
                Some(safe.join(" ").into())
            }
        } else if element == "input" && attribute == "type" {
            if value.eq_ignore_ascii_case("checkbox") {
                Some("checkbox".into())
            } else {
                None
            }
        } else {
            Some(value.into())
        }
    });
    // Ensure `allowed_classes` does not override our `attribute_filter` for `code`.
    allowed_classes.clear();
    builder.clean(html).to_string()
}

pub(super) fn html_to_markdown(
    html: &str,
    _provenance: &str,
    preserve_code_indentation: bool,
) -> Result<String, ConversionError> {
    let input = NormalizationInput {
        source_uri: INTERNAL_CONVERTER_URI.to_owned(),
        mime_type: "text/html".to_owned(),
        content: html.to_owned(),
    };
    let projected = HtmlNormalizer
        .normalize_projected(&input, ChannelSelection::llm_compact())
        .map_err(|e| ConversionError::MalformedInput(e.to_string()))?;
    let md = normalize_line_endings(projected.markdown.as_deref().unwrap_or_default());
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

/// Converts CommonMark/GFM Markdown to sanitized HTML using `pulldown-cmark 0.13` + `ammonia 4.2`.
///
/// Preserves 100% indentation inside fenced code blocks when `preserve_code_indentation` is `true`,
/// and strips leading indentation inside fenced code blocks when `false`.
pub(super) fn markdown_to_html(md: &str, preserve_code_indentation: bool) -> String {
    let normalized = normalize_line_endings(md);
    let prepared = if preserve_code_indentation {
        normalized
    } else {
        strip_fenced_code_indentation(&normalized)
    };

    let options =
        Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    let parser = Parser::new_ext(&prepared, options);

    let mut raw_body = String::with_capacity(prepared.len().saturating_mul(2));
    pulldown_cmark::html::push_html(&mut raw_body, parser);
    let clean_body = sanitize_html(&raw_body);

    let mut out = String::with_capacity(clean_body.len() + 48);
    out.push_str("<!DOCTYPE html><html><body>");
    out.push_str(&clean_body);
    out.push_str("</body></html>");
    out
}

/// Converts CommonMark/GFM Markdown to plain text using `pulldown-cmark 0.13` while preserving
/// fenced code block indentation when `preserve_code_indentation` is `true`.
pub(super) fn markdown_to_plain_text(md: &str, preserve_code_indentation: bool) -> String {
    let normalized = normalize_line_endings(md);
    let prepared = if preserve_code_indentation {
        normalized
    } else {
        strip_fenced_code_indentation(&normalized)
    };

    let options =
        Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    let parser = Parser::new_ext(&prepared, options);

    let mut out = String::with_capacity(prepared.len());
    let mut in_code_block = false;
    let mut in_table_cell = false;

    for event in parser {
        match event {
            Event::Start(Tag::CodeBlock(_)) => {
                in_code_block = true;
            }
            Event::End(TagEnd::CodeBlock) => {
                in_code_block = false;
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            Event::Start(Tag::TableCell) => {
                if in_table_cell {
                    out.push('\t');
                }
                in_table_cell = true;
            }
            Event::End(TagEnd::TableRow | TagEnd::TableHead) => {
                in_table_cell = false;
                out.push('\n');
            }
            Event::End(
                TagEnd::Paragraph | TagEnd::Heading(_) | TagEnd::Item | TagEnd::BlockQuote(_),
            ) => {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            Event::Text(text) => {
                if in_code_block && !preserve_code_indentation {
                    for (idx, line) in text.split('\n').enumerate() {
                        if idx > 0 {
                            out.push('\n');
                        }
                        out.push_str(line.trim_start());
                    }
                } else {
                    out.push_str(&text);
                }
            }
            Event::Code(code) => {
                out.push_str(&code);
            }
            Event::SoftBreak | Event::HardBreak => {
                out.push('\n');
            }
            Event::Rule => {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str("---\n");
            }
            Event::TaskListMarker(checked) => {
                out.push_str(if checked { "[x] " } else { "[ ] " });
            }
            _ => {}
        }
    }

    if out.ends_with('\n') && !prepared.ends_with('\n') {
        out.pop();
    }
    out
}

pub(super) fn plain_text_to_html(text: &str, preserve_code_indentation: bool) -> String {
    let normalized = normalize_line_endings(text);
    let mut body = String::with_capacity(normalized.len() + 32);
    for block in normalized.split("\n\n") {
        if block.is_empty() {
            continue;
        }
        let has_indentation = block
            .lines()
            .any(|l| l.starts_with("  ") || l.starts_with('\t'));
        if preserve_code_indentation && has_indentation {
            body.push_str("<pre><code>");
            body.push_str(&escape_html(block));
            body.push_str("</code></pre>");
        } else {
            body.push_str("<p>");
            body.push_str(&escape_html(block));
            body.push_str("</p>");
        }
    }
    let clean_body = sanitize_html(&body);
    let mut out = String::with_capacity(clean_body.len() + 48);
    out.push_str("<!DOCTYPE html><html><body>");
    out.push_str(&clean_body);
    out.push_str("</body></html>");
    out
}
