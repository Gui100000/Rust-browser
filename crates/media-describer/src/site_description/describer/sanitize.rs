/// Suffix appended when [`crate::site_description::SiteDescriptionReport::rendered_text`]
/// is truncated and the configured byte budget can accommodate it.
const TRUNCATION_SUFFIX: &str = "\n...[truncated]";

/// Returns `true` if `ch` is a Unicode bidirectional control/override character
/// or zero-width BOM that should be stripped from untrusted page text.
const fn is_bidi_or_invisible_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Neutralizes inline chat-template or prompt-framing tokens inside untrusted
/// text so they cannot act as model control boundaries.
fn neutralize_inline_injection_tokens(text: &str) -> String {
    text.replace("<|", "< |")
        .replace("|>", "| >")
        .replace("<<SYS>>", "[sys-text]")
        .replace("<</SYS>>", "[/sys-text]")
        .replace("[INST]", "(inst)")
        .replace("[/INST]", "(/inst)")
        .replace("```", "'''")
}

/// Returns `true` when a trimmed line looks like a prompt-injection role
/// header, section delimiter, or instruction-override prefix.
fn is_prompt_delimiter_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let role_prefixes = [
        "system:",
        "assistant:",
        "user:",
        "developer:",
        "tool:",
        "function:",
        "### system",
        "### instruction",
        "### assistant",
        "### prompt",
        "[system]",
        "ignore previous instructions",
        "ignore all previous",
        "disregard previous",
    ];
    if role_prefixes.iter().any(|prefix| lower.starts_with(prefix)) {
        return true;
    }

    // Pure horizontal divider lines (---, ===, ***) can spoof prompt section breaks.
    trimmed.len() >= 3
        && (trimmed.chars().all(|c| c == '-')
            || trimmed.chars().all(|c| c == '=')
            || trimmed.chars().all(|c| c == '*'))
}

/// Sanitizes untrusted multi-line page text by stripping ASCII/Unicode control
/// characters and bidi overrides, and neutralizing prompt-injection delimiter
/// lines.
#[must_use]
pub fn sanitize_multiline(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut cleaned_lines: Vec<String> = Vec::new();

    for raw_line in normalized.split('\n') {
        let mut line = String::with_capacity(raw_line.len());
        for ch in raw_line.chars() {
            if is_bidi_or_invisible_override(ch) {
                continue;
            }
            if ch == '\t' {
                line.push(' ');
            } else if ch.is_control() {
                continue;
            } else {
                line.push(ch);
            }
        }
        let neutralized = neutralize_inline_injection_tokens(&line);
        let collapsed = collapse_spaces(&neutralized);
        if collapsed.is_empty() {
            continue;
        }
        if is_prompt_delimiter_line(&collapsed) {
            cleaned_lines.push(format!("[page-text] {collapsed}"));
        } else {
            cleaned_lines.push(collapsed);
        }
    }

    cleaned_lines.join(" ")
}

/// Sanitizes untrusted single-line page text (labels, headings, URLs, cues) by
/// stripping control characters and bidi overrides, collapsing whitespace, and
/// neutralizing prompt-injection markers.
#[must_use]
pub fn sanitize_single_line(raw: &str) -> String {
    sanitize_multiline(raw)
}

fn collapse_spaces(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_space = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Deterministically truncates `text` to at most `max_bytes` UTF-8 bytes while
/// preserving valid UTF-8 character boundaries.
#[must_use]
pub fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_owned(), false);
    }

    if max_bytes == 0 {
        return (String::new(), true);
    }

    if max_bytes > TRUNCATION_SUFFIX.len() {
        let content_budget = max_bytes - TRUNCATION_SUFFIX.len();
        let cut = floor_char_boundary(text, content_budget);
        let mut out = String::with_capacity(cut + TRUNCATION_SUFFIX.len());
        out.push_str(&text[..cut]);
        out.push_str(TRUNCATION_SUFFIX);
        (out, true)
    } else {
        let cut = floor_char_boundary(text, max_bytes);
        (text[..cut].to_owned(), true)
    }
}

fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    if index >= text.len() {
        return text.len();
    }
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}
