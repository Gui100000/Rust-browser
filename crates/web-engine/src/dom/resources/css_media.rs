//! CSS `media` attribute sanitization, brace balancing, and `@media` wrapping helpers.

use std::borrow::Cow;

use super::super::ElementData;

/// Extracts and trims an element's non-empty `media` attribute value.
pub(super) fn extract_media_attr(el: &ElementData) -> Option<String> {
    el.attr("media")
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_owned)
}

/// Sanitizes an untrusted HTML `media` attribute value before interpolating it into an
/// `@media <query> { ... }` prelude.
///
/// Normalizes ASCII whitespace to spaces, strips control characters, and fails closed to
/// `"not all"` when unsafe CSS delimiters (`{`, `}`, `;`, `@`, `\`, `"`, `'`, `[`, `]`, `*`)
/// or unbalanced parentheses are present, or when nothing remains after sanitization.
fn sanitize_media_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut paren_depth = 0usize;

    for ch in raw.chars() {
        match ch {
            ' ' | '\t' | '\n' | '\r' | '\x0C' => out.push(' '),
            c if c.is_control() => {}
            '{' | '}' | ';' | '@' | '\\' | '"' | '\'' | '[' | ']' | '*' => {
                return "not all".to_owned();
            }
            '(' => {
                paren_depth = paren_depth.saturating_add(1);
                out.push('(');
            }
            ')' => {
                if paren_depth == 0 {
                    return "not all".to_owned();
                }
                paren_depth -= 1;
                out.push(')');
            }
            c => out.push(c),
        }
    }

    if paren_depth != 0 {
        return "not all".to_owned();
    }

    let trimmed = out.trim();
    if trimmed.is_empty() {
        "not all".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Balances curly braces in a stylesheet body before wrapping it inside an `@media` block.
///
/// Iteratively scans `css` while tracking `/* ... */` comments, single/double-quoted strings,
/// and backslash escapes without recursion or panics:
/// - Drops any unmatched closing brace `}` encountered at brace depth `0` so untrusted CSS
///   cannot close the synthetic outer `@media` wrapper early.
/// - Preserves `{` and `}` inside quoted strings (e.g. `content: "}"`) and `/* ... */` comments.
/// - Closes unterminated comments (`*/`) and unterminated strings at EOF so they cannot swallow
///   the synthetic `@media` closing brace.
/// - Appends any missing closing braces `}` when the body ends with open brace depth `> 0` so
///   `has_unclosed_brace` does not misclassify valid wrapped rules as truncated.
pub(super) fn balance_stylesheet_braces(css: &str) -> Cow<'_, str> {
    let bytes = css.as_bytes();
    let mut brace_depth = 0usize;
    let mut out: Option<String> = None;
    let mut chunk_start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            // CSS comment: `/* ... */`
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                let mut closed = false;
                while i + 1 < bytes.len() {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    i = bytes.len();
                    let buf = out
                        .get_or_insert_with(|| String::with_capacity(css.len().saturating_add(4)));
                    buf.push_str(&css[chunk_start..]);
                    buf.push_str("*/");
                    chunk_start = bytes.len();
                }
            }
            // CSS quoted string: `"..."` or `'...'`
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
                let mut terminated = false;
                let mut trailing_escape = false;
                while i < bytes.len() {
                    let sb = bytes[i];
                    if sb == b'\\' {
                        i += 1;
                        if i < bytes.len() {
                            if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                                i += 2;
                            } else if bytes[i] < 0x80 {
                                i += 1;
                            }
                        } else {
                            trailing_escape = true;
                        }
                    } else if sb == quote || matches!(sb, b'\n' | b'\r' | 0x0C) {
                        i += 1;
                        terminated = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !terminated {
                    let buf = out
                        .get_or_insert_with(|| String::with_capacity(css.len().saturating_add(4)));
                    buf.push_str(&css[chunk_start..]);
                    if trailing_escape {
                        buf.push('\\');
                    }
                    buf.push(char::from(quote));
                    chunk_start = bytes.len();
                }
            }
            // CSS backslash escape outside strings/comments (e.g. `\{` or `\}`).
            b'\\' => {
                i += 1;
                if i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r' | 0x0C) && bytes[i] < 0x80 {
                    i += 1;
                }
            }
            b'{' => {
                brace_depth = brace_depth.saturating_add(1);
                i += 1;
            }
            b'}' => {
                if brace_depth == 0 {
                    let buf = out.get_or_insert_with(|| String::with_capacity(css.len()));
                    buf.push_str(&css[chunk_start..i]);
                    chunk_start = i + 1;
                } else {
                    brace_depth -= 1;
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    if brace_depth > 0 {
        let mut buf = match out {
            Some(mut existing) => {
                existing.push_str(&css[chunk_start..]);
                existing
            }
            None => {
                let mut fresh =
                    String::with_capacity(css.len().saturating_add(brace_depth).saturating_add(1));
                fresh.push_str(css);
                fresh
            }
        };
        if !buf.ends_with('\n') {
            buf.push('\n');
        }
        for _ in 0..brace_depth {
            buf.push('}');
        }
        return Cow::Owned(buf);
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&css[chunk_start..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(css),
    }
}

/// Wraps `css` in an `@media <query> { ... }` block when `media` specifies a non-empty,
/// non-`"all"` media query.
///
/// Empty, whitespace-only, and case-insensitive `"all"` media attributes return `css`
/// unwrapped. Untrusted `media` values are sanitized via [`sanitize_media_query`] and the
/// stylesheet body is brace-balanced via [`balance_stylesheet_braces`] so malformed attributes
/// or unmatched closing braces cannot break out of the generated `@media` block.
pub(super) fn wrap_stylesheet_with_media(css: &str, media: Option<&str>) -> String {
    let Some(raw_media) = media.map(str::trim).filter(|m| !m.is_empty()) else {
        return css.to_owned();
    };
    if raw_media.eq_ignore_ascii_case("all") {
        return css.to_owned();
    }
    let sanitized = sanitize_media_query(raw_media);
    let balanced = balance_stylesheet_braces(css);
    format!("@media {sanitized} {{\n{balanced}\n}}")
}
