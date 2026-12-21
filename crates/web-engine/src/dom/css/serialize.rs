use std::borrow::Cow;
use std::fmt::Write as _;

use muskitty_css_parser::{BlockKind, ComponentValue, Declaration, Token};

use super::super::media::truncate_utf8;
use super::{
    MAX_CSS_PARSER_NESTING_DEPTH, MAX_CSS_SERIALIZED_VALUE_BYTES, MAX_CSS_VALUE_NESTING_DEPTH,
};

/// Converts parsed `muskitty-css-parser` declarations into normalized `(property, value)` pairs,
/// preserving `!important` markers for cascade precedence.
pub(in crate::dom) fn declarations_to_pairs(decls: &[Declaration]) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(decls.len());
    for decl in decls {
        let prop = decl.name.trim().to_ascii_lowercase();
        if prop.is_empty() {
            continue;
        }
        let mut val = serialize_component_values(&decl.value);
        if val.is_empty() {
            continue;
        }
        if decl.important {
            val.push_str(" !important");
        }
        out.push((prop, val));
    }
    out
}

enum SerializeFrame<'a> {
    Value(&'a ComponentValue, usize),
    Close(char),
}

/// Serializes a slice of CSS [`ComponentValue`] items back into canonical CSS source text,
/// skipping comment tokens and preserving quoted strings, `data:` URLs, and escapes.
///
/// Uses an explicit heap-allocated traversal stack bounded by [`MAX_CSS_VALUE_NESTING_DEPTH`]
/// and [`MAX_CSS_SERIALIZED_VALUE_BYTES`] so deeply nested or oversized CSS values cannot
/// overflow the native thread stack or amplify memory.
pub(in crate::dom) fn serialize_component_values(values: &[ComponentValue]) -> String {
    let mut out = String::new();
    let mut stack: Vec<SerializeFrame<'_>> = Vec::with_capacity(values.len());
    for cv in values.iter().rev() {
        stack.push(SerializeFrame::Value(cv, 0));
    }

    while let Some(frame) = stack.pop() {
        match frame {
            SerializeFrame::Close(close) => {
                push_bounded_char(&mut out, close);
            }
            SerializeFrame::Value(cv, depth) => {
                if out.len() >= MAX_CSS_SERIALIZED_VALUE_BYTES {
                    continue;
                }
                match cv {
                    ComponentValue::PreservedToken(token) => serialize_token(token, &mut out),
                    ComponentValue::Function(func) => {
                        push_bounded_str(&mut out, &func.name);
                        push_bounded_char(&mut out, '(');
                        stack.push(SerializeFrame::Close(')'));
                        if depth < MAX_CSS_VALUE_NESTING_DEPTH
                            && out.len() < MAX_CSS_SERIALIZED_VALUE_BYTES
                        {
                            let next_depth = depth + 1;
                            for arg in func.value.iter().rev() {
                                stack.push(SerializeFrame::Value(arg, next_depth));
                            }
                        }
                    }
                    ComponentValue::SimpleBlock(block) => {
                        let (open, close) = match block.kind {
                            BlockKind::Curly => ('{', '}'),
                            BlockKind::Square => ('[', ']'),
                            BlockKind::Paren => ('(', ')'),
                        };
                        push_bounded_char(&mut out, open);
                        stack.push(SerializeFrame::Close(close));
                        if depth < MAX_CSS_VALUE_NESTING_DEPTH
                            && out.len() < MAX_CSS_SERIALIZED_VALUE_BYTES
                        {
                            let next_depth = depth + 1;
                            for item in block.value.iter().rev() {
                                stack.push(SerializeFrame::Value(item, next_depth));
                            }
                        }
                    }
                }
            }
        }
    }

    out.trim().to_owned()
}

fn push_bounded_str(out: &mut String, text: &str) -> bool {
    let remaining = MAX_CSS_SERIALIZED_VALUE_BYTES.saturating_sub(out.len());
    if remaining == 0 {
        return text.is_empty();
    }
    if text.len() <= remaining {
        out.push_str(text);
        true
    } else {
        out.push_str(truncate_utf8(text, remaining));
        false
    }
}

fn push_bounded_char(out: &mut String, ch: char) -> bool {
    if out.len().saturating_add(ch.len_utf8()) <= MAX_CSS_SERIALIZED_VALUE_BYTES {
        out.push(ch);
        true
    } else {
        false
    }
}

fn push_bounded_fmt(out: &mut String, args: std::fmt::Arguments<'_>) {
    if out.len() >= MAX_CSS_SERIALIZED_VALUE_BYTES {
        return;
    }
    let prev_len = out.len();
    let _ = out.write_fmt(args);
    if out.len() > MAX_CSS_SERIALIZED_VALUE_BYTES {
        let mut end = MAX_CSS_SERIALIZED_VALUE_BYTES;
        while end > prev_len && !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
}

pub(super) fn serialize_token(token: &Token, out: &mut String) {
    match token {
        Token::Ident(s) => {
            push_bounded_str(out, s);
        }
        Token::Function(name) => {
            if push_bounded_str(out, name) {
                push_bounded_char(out, '(');
            }
        }
        Token::AtKeyword(name) => {
            if push_bounded_char(out, '@') {
                push_bounded_str(out, name);
            }
        }
        Token::Hash(name, _) => {
            if push_bounded_char(out, '#') {
                push_bounded_str(out, name);
            }
        }
        Token::String(s) => {
            push_css_quoted_string(s, out);
        }
        Token::Url(u) => {
            if !push_bounded_str(out, "url(") {
                return;
            }
            if u.chars()
                .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')'))
            {
                push_css_quoted_string(u, out);
            } else {
                push_bounded_str(out, u);
            }
            push_bounded_char(out, ')');
        }
        Token::Delim(c) => {
            push_bounded_char(out, *c);
        }
        Token::Number(n) => {
            push_bounded_fmt(out, format_args!("{n}"));
        }
        Token::Percentage(n) => {
            push_bounded_fmt(out, format_args!("{n}%"));
        }
        Token::Dimension(n, unit) => {
            push_bounded_fmt(out, format_args!("{n}"));
            push_bounded_str(out, unit);
        }
        Token::UnicodeRange(start, end) => match (start, end) {
            (Some(s), Some(e)) if s != e => {
                push_bounded_fmt(out, format_args!("U+{s:X}-{e:X}"));
            }
            (Some(s), _) => {
                push_bounded_fmt(out, format_args!("U+{s:X}"));
            }
            _ => {}
        },
        Token::Whitespace => {
            if !out.ends_with(' ') {
                push_bounded_char(out, ' ');
            }
        }
        Token::Colon => {
            push_bounded_char(out, ':');
        }
        Token::Semicolon => {
            push_bounded_char(out, ';');
        }
        Token::Comma => {
            push_bounded_char(out, ',');
        }
        Token::OpenBracket => {
            push_bounded_char(out, '[');
        }
        Token::CloseBracket => {
            push_bounded_char(out, ']');
        }
        Token::OpenParen => {
            push_bounded_char(out, '(');
        }
        Token::CloseParen => {
            push_bounded_char(out, ')');
        }
        Token::OpenBrace => {
            push_bounded_char(out, '{');
        }
        Token::CloseBrace => {
            push_bounded_char(out, '}');
        }
        Token::Comment(_)
        | Token::BadString
        | Token::BadUrl
        | Token::Cdo
        | Token::Cdc
        | Token::Eof => {}
    }
}

fn push_css_quoted_string(s: &str, out: &mut String) {
    if !push_bounded_char(out, '"') {
        return;
    }
    for ch in s.chars() {
        let ok = match ch {
            '"' => push_bounded_str(out, "\\\""),
            '\\' => push_bounded_str(out, "\\\\"),
            '\n' => push_bounded_str(out, "\\a "),
            _ => push_bounded_char(out, ch),
        };
        if !ok {
            return;
        }
    }
    push_bounded_char(out, '"');
}

/// Serializes a qualified-rule prelude into a selector string, trimming any stray leading
/// `}` recovery tokens left over from malformed preceding CSS blocks.
pub(in crate::dom) fn serialize_selector_prelude(prelude: &[ComponentValue]) -> String {
    let mut start = 0usize;
    while let Some(cv) = prelude.get(start) {
        if matches!(
            cv,
            ComponentValue::PreservedToken(
                Token::Whitespace | Token::Comment(_) | Token::CloseBrace
            )
        ) {
            start += 1;
        } else {
            break;
        }
    }
    serialize_component_values(&prelude[start..])
}

/// Clamps nested CSS delimiter depth (`(...)`, `[...]`, `{...}`) to
/// [`MAX_CSS_PARSER_NESTING_DEPTH`] before invoking `muskitty-css-parser`.
///
/// Returns [`Cow::Borrowed`] with zero allocations when the input never exceeds
/// [`MAX_CSS_PARSER_NESTING_DEPTH`]. When excessive nesting is encountered outside CSS strings,
/// comments, and backslash escapes, deeper opening/closing delimiters are replaced with ASCII
/// spaces so `muskitty-css-parser` cannot recurse deeply on the native stack while remaining
/// declarations and rules continue parsing cleanly.
pub(in crate::dom) fn clamp_css_delimiter_nesting(css: &str) -> Cow<'_, str> {
    let bytes = css.as_bytes();
    let mut stack: Vec<u8> = Vec::new();
    let mut out: Option<String> = None;
    let mut chunk_start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            // CSS comment: `/* ... */`
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = if i + 1 < bytes.len() {
                    i + 2
                } else {
                    bytes.len()
                };
            }
            // CSS quoted string: `"..."` or `'...'`
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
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
                        }
                    } else if sb == quote || matches!(sb, b'\n' | b'\r' | 0x0C) {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            // CSS backslash escape outside strings/comments (e.g. `\(` or `\{`).
            b'\\' => {
                i += 1;
                if i < bytes.len() && bytes[i] < 0x80 {
                    i += 1;
                }
            }
            b'(' | b'[' | b'{' => {
                let expected_close = match b {
                    b'(' => b')',
                    b'[' => b']',
                    _ => b'}',
                };
                if stack.len() >= MAX_CSS_PARSER_NESTING_DEPTH {
                    let buf = out.get_or_insert_with(|| String::with_capacity(css.len()));
                    buf.push_str(&css[chunk_start..i]);
                    buf.push(' ');
                    chunk_start = i + 1;
                }
                stack.push(expected_close);
                i += 1;
            }
            b')' | b']' | b'}' => {
                if stack.last() == Some(&b) {
                    let was_clamped = stack.len() > MAX_CSS_PARSER_NESTING_DEPTH;
                    stack.pop();
                    if was_clamped {
                        let buf = out.get_or_insert_with(|| String::with_capacity(css.len()));
                        buf.push_str(&css[chunk_start..i]);
                        buf.push(' ');
                        chunk_start = i + 1;
                    }
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&css[chunk_start..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(css),
    }
}
