//! Unified secret and credential redaction for compliance audit records and action logs.
//!
//! Scrubs URL userinfo credentials, sensitive key-value assignments (including OAuth,
//! AWS, session, and CSRF keys), bearer/basic authorization values, well-known API key
//! prefixes (`sk-`, `sk-ant-`, `sk-proj-`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`,
//! `xoxb-`, `xoxp-`, `xoxa-`, `AIza`), and 3-part `eyJ` JWTs without allocating when the
//! input contains no secrets.

use std::borrow::Cow;

/// Redaction placeholder inserted whenever a secret or credential is scrubbed.
const REDACTED_MARKER: &str = "[REDACTED]";

const SENSITIVE_KEYS: &[&str] = &[
    "aws_secret_access_key",
    "aws_access_key_id",
    "session_secret",
    "session_token",
    "refresh_token",
    "oauth_verifier",
    "client_secret",
    "authorization",
    "access_token",
    "oauth_secret",
    "oauth_token",
    "private_key",
    "signing_key",
    "csrf_token",
    "xsrf_token",
    "auth_token",
    "set-cookie",
    "jsessionid",
    "phpsessid",
    "x-api-key",
    "x_api_key",
    "auth_code",
    "id_token",
    "password",
    "api_key",
    "apikey",
    "passwd",
    "secret",
    "cookie",
    "token",
    "pwd",
    "jwt",
];

const BEARER_PREFIXES: &[&str] = &["bearer ", "basic "];

const SECRET_PREFIXES: &[&str] = &[
    "github_pat_",
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "AIza",
];

/// Redacts sensitive credential values (tokens, passwords, cookies, authorization headers,
/// URL userinfo credentials, OAuth/API-key assignments, known secret prefixes, and 3-part
/// `eyJ` JWTs) from free-form text without allocating when the input contains no secrets.
///
/// Returns [`Cow::Borrowed`] when `input` requires no redaction, and [`Cow::Owned`] when
/// one or more sensitive values were scrubbed.
///
/// # Examples
///
/// ```
/// use std::borrow::Cow;
/// use browser_core::audit::redact_sensitive_text_cow;
///
/// assert!(matches!(redact_sensitive_text_cow("plain text"), Cow::Borrowed("plain text")));
/// let safe = redact_sensitive_text_cow("GET https://alice:s3cr3t@example.com?token=abc123&page=1");
/// assert!(matches!(safe, Cow::Owned(_)));
/// assert!(!safe.contains("s3cr3t"));
/// assert!(!safe.contains("abc123"));
/// assert!(safe.contains("[REDACTED]"));
/// assert!(safe.contains("page=1"));
/// ```
#[must_use]
pub fn redact_sensitive_text_cow(input: &str) -> Cow<'_, str> {
    let step1 = redact_url_userinfo_cow(input);
    let step2 = match step1 {
        Cow::Borrowed(s) => redact_sensitive_assignments_cow(s),
        Cow::Owned(owned) => match redact_sensitive_assignments_cow(&owned) {
            Cow::Borrowed(_) => Cow::Owned(owned),
            Cow::Owned(updated) => Cow::Owned(updated),
        },
    };
    match step2 {
        Cow::Borrowed(s) => redact_known_secret_prefixes_cow(s),
        Cow::Owned(owned) => match redact_known_secret_prefixes_cow(&owned) {
            Cow::Borrowed(_) => Cow::Owned(owned),
            Cow::Owned(updated) => Cow::Owned(updated),
        },
    }
}

/// Redacts sensitive credential values (tokens, passwords, cookies, authorization headers,
/// URL userinfo credentials, OAuth/API-key assignments, known secret prefixes, and 3-part
/// `eyJ` JWTs) from free-form text.
///
/// # Examples
///
/// ```
/// use browser_core::redact_sensitive_text;
///
/// let safe = redact_sensitive_text("GET https://alice:s3cr3t@example.com?token=abc123&page=1");
/// assert!(!safe.contains("s3cr3t"));
/// assert!(!safe.contains("abc123"));
/// assert!(safe.contains("[REDACTED]"));
/// assert!(safe.contains("page=1"));
/// ```
#[must_use]
pub fn redact_sensitive_text(input: &str) -> String {
    redact_sensitive_text_cow(input).into_owned()
}

fn redact_url_userinfo_cow(input: &str) -> Cow<'_, str> {
    let mut output: Option<String> = None;
    let mut copied_up_to = 0;
    let mut cursor = 0;

    while let Some(rel_scheme) = input[cursor..].find("://") {
        let authority_start = cursor + rel_scheme + 3;
        let remainder = &input[authority_start..];
        let authority_end_rel = remainder
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(remainder.len());
        let authority = &remainder[..authority_end_rel];

        if let Some(at_pos) = authority.rfind('@')
            && &authority[..at_pos] != REDACTED_MARKER
        {
            let out = output.get_or_insert_with(|| String::with_capacity(input.len()));
            out.push_str(&input[copied_up_to..authority_start]);
            out.push_str("[REDACTED]@");
            copied_up_to = authority_start + at_pos + 1;
        }
        cursor = authority_start + authority_end_rel;
    }

    match output {
        None => Cow::Borrowed(input),
        Some(mut out) => {
            out.push_str(&input[copied_up_to..]);
            Cow::Owned(out)
        }
    }
}

fn redact_sensitive_assignments_cow(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut output: Option<String> = None;
    let mut copied_up_to = 0;
    let mut i = 0;

    while i < bytes.len() {
        let rest = &input[i..];
        let at_word_boundary = i == 0 || !is_key_char(bytes[i - 1]);

        if at_word_boundary
            && let Some((prefix_len, value_end)) = match_bearer_secret(rest, BEARER_PREFIXES)
                .or_else(|| match_sensitive_key_value(rest, SENSITIVE_KEYS))
        {
            if &rest[prefix_len..value_end] != REDACTED_MARKER {
                let out = output.get_or_insert_with(|| String::with_capacity(input.len()));
                out.push_str(&input[copied_up_to..i + prefix_len]);
                out.push_str(REDACTED_MARKER);
                copied_up_to = i + value_end;
            }
            i += value_end;
            continue;
        }

        let ch = rest.chars().next().unwrap_or('\0');
        i += ch.len_utf8();
    }

    match output {
        None => Cow::Borrowed(input),
        Some(mut out) => {
            out.push_str(&input[copied_up_to..]);
            Cow::Owned(out)
        }
    }
}

fn redact_known_secret_prefixes_cow(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut output: Option<String> = None;
    let mut copied_up_to = 0;
    let mut i = 0;

    while i < bytes.len() {
        let rest = &input[i..];
        let at_boundary = i == 0 || !is_token_body_char(bytes[i - 1]);

        if at_boundary {
            if let Some(token_len) = match_jwt_token(rest) {
                let out = output.get_or_insert_with(|| String::with_capacity(input.len()));
                out.push_str(&input[copied_up_to..i]);
                out.push_str(REDACTED_MARKER);
                i += token_len;
                copied_up_to = i;
                continue;
            }
            if let Some(token_len) = match_prefixed_secret(rest, SECRET_PREFIXES) {
                let out = output.get_or_insert_with(|| String::with_capacity(input.len()));
                out.push_str(&input[copied_up_to..i]);
                out.push_str(REDACTED_MARKER);
                i += token_len;
                copied_up_to = i;
                continue;
            }
        }

        let ch = rest.chars().next().unwrap_or('\0');
        i += ch.len_utf8();
    }

    match output {
        None => Cow::Borrowed(input),
        Some(mut out) => {
            out.push_str(&input[copied_up_to..]);
            Cow::Owned(out)
        }
    }
}

fn is_key_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn is_token_body_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

fn starts_with_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    haystack
        .get(..needle.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle))
}

fn match_bearer_secret(rest: &str, prefixes: &[&str]) -> Option<(usize, usize)> {
    for prefix in prefixes {
        if starts_with_ascii_ignore_case(rest, prefix) {
            let after_prefix = &rest[prefix.len()..];
            let trimmed_ws = after_prefix.len() - after_prefix.trim_start_matches(' ').len();
            let value_start = prefix.len() + trimmed_ws;
            let value_slice = &rest[value_start..];
            if value_slice.is_empty() {
                return None;
            }
            let value_len = find_token_value_end(value_slice, false);
            if value_len > 0 {
                return Some((value_start, value_start + value_len));
            }
        }
    }
    None
}

fn match_sensitive_key_value(rest: &str, keys: &[&str]) -> Option<(usize, usize)> {
    for key in keys {
        if !starts_with_ascii_ignore_case(rest, key) {
            continue;
        }
        let after_key = &rest[key.len()..];
        let mut sep_len = 0;
        for ch in after_key.chars() {
            if ch == ' ' || ch == '\t' {
                sep_len += ch.len_utf8();
            } else {
                break;
            }
        }
        let after_ws = &after_key[sep_len..];
        let sep = after_ws.chars().next()?;
        if sep != '=' && sep != ':' {
            continue;
        }
        let mut value_start = key.len() + sep_len + sep.len_utf8();
        while let Some(ch) = rest[value_start..].chars().next() {
            if ch == ' ' || ch == '\t' {
                value_start += ch.len_utf8();
            } else {
                break;
            }
        }

        let is_header_line =
            matches!(*key, "cookie" | "set-cookie" | "authorization") && sep == ':';
        let value_slice = &rest[value_start..];
        let value_len = find_token_value_end(value_slice, is_header_line);
        if value_len == 0 {
            return None;
        }
        return Some((value_start, value_start + value_len));
    }
    None
}

fn match_prefixed_secret(rest: &str, prefixes: &[&str]) -> Option<usize> {
    for prefix in prefixes {
        if rest.starts_with(prefix) {
            let token_len = rest
                .as_bytes()
                .iter()
                .take_while(|&&b| is_token_body_char(b))
                .count();
            if token_len >= prefix.len() + 6 {
                return Some(token_len);
            }
        }
    }
    None
}

fn match_jwt_token(rest: &str) -> Option<usize> {
    if !rest.starts_with("eyJ") {
        return None;
    }
    let token_len = rest
        .as_bytes()
        .iter()
        .take_while(|&&b| is_token_body_char(b))
        .count();
    let candidate = &rest[..token_len];
    let mut parts = candidate.split('.');
    let header = parts.next()?;
    let payload = parts.next()?;
    let signature = parts.next()?;
    if parts.next().is_none() && header.len() >= 4 && payload.len() >= 4 && !signature.is_empty() {
        Some(token_len)
    } else {
        None
    }
}

fn is_token_delimiter(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '&' | ';' | ',' | '"' | '\'' | ')' | ']' | '}')
}

fn find_token_value_end(slice: &str, until_line_end: bool) -> usize {
    if until_line_end {
        return slice.find(['\r', '\n']).unwrap_or(slice.len());
    }

    if let Some(first) = slice.chars().next()
        && (first == '"' || first == '\'')
    {
        let mut idx = first.len_utf8();
        let mut escaped = false;
        for ch in slice[idx..].chars() {
            idx += ch.len_utf8();
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == first {
                break;
            }
        }
        return idx;
    }

    if let Some(quote_byte) = match slice.as_bytes() {
        [b'\\', b'"', ..] => Some(b'"'),
        [b'\\', b'\'', ..] => Some(b'\''),
        _ => None,
    } {
        let bytes = slice.as_bytes();
        let mut idx = 2;
        while idx < bytes.len() {
            if bytes[idx] == b'\\' {
                let mut bs_count = 0;
                while bytes.get(idx + bs_count) == Some(&b'\\') {
                    bs_count += 1;
                }
                if bytes.get(idx + bs_count) == Some(&quote_byte) {
                    if bs_count % 2 == 0 {
                        // Even backslashes escape each other; the following quote is an
                        // unescaped outer delimiter and must not be consumed.
                        idx += bs_count;
                        break;
                    }
                    idx += bs_count + 1;
                    if bs_count % 4 == 1 {
                        // Closing escaped quote (`\"`, `\\\\\"`, ...).
                        break;
                    }
                    // Inner escaped quote (`\\\"`, ...); keep scanning.
                    continue;
                }
                idx += bs_count;
                continue;
            }
            if bytes[idx] == quote_byte || bytes[idx] == b'\r' || bytes[idx] == b'\n' {
                break;
            }
            let ch = slice[idx..].chars().next().unwrap_or('\0');
            idx += ch.len_utf8();
        }
        return idx;
    }

    if let Some(rest_after_marker) = slice.strip_prefix(REDACTED_MARKER) {
        let marker_len = REDACTED_MARKER.len();
        if rest_after_marker.is_empty()
            || rest_after_marker
                .chars()
                .next()
                .is_some_and(is_token_delimiter)
        {
            return marker_len;
        }
        return marker_len
            + rest_after_marker
                .find(is_token_delimiter)
                .unwrap_or(rest_after_marker.len());
    }

    slice.find(is_token_delimiter).unwrap_or(slice.len())
}
