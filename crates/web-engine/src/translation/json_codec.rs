//! Zero-dependency, bounded-depth Pure-Rust RFC 8259 JSON encoder & parser for live translation
//! providers (`crates/web-engine/src/translation`).
//!
//! Kept strictly dependency-free so [`super::ByokLlmPageTranslator`] and
//! [`super::HttpTranslationApiProvider`] compile and run identically under
//! `--no-default-features`, default features, and `--all-features`.

use std::collections::BTreeMap;

use crate::backend::{EngineError, WebEngineError};

/// Maximum JSON nesting depth allowed during parsing to prevent stack overflow on untrusted
/// responses.
const MAX_JSON_DEPTH: usize = 32;

/// Minimal RFC 8259 JSON value representation.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) if *n >= 0.0 && n.is_finite() && n.fract() == 0.0 => Some(*n as u64),
            Self::String(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub(crate) fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(obj) => Some(obj),
            _ => None,
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object().and_then(|obj| obj.get(key))
    }
}

/// Appends a JSON-escaped quoted string literal to `out`.
pub(crate) fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parses an RFC 8259 JSON document with bounded recursion depth.
pub(crate) fn parse_json(input: &str) -> Result<JsonValue, WebEngineError> {
    parse_json_bytes(input.as_bytes())
}

/// Parses an RFC 8259 JSON document from raw UTF-8 bytes with bounded recursion depth.
pub(crate) fn parse_json_bytes(input: &[u8]) -> Result<JsonValue, WebEngineError> {
    let source = std::str::from_utf8(input)
        .map_err(|_| EngineError::TranslationError("invalid UTF-8 in JSON response".to_owned()))?;
    let mut parser = JsonParser {
        source,
        bytes: source.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(EngineError::TranslationError(
            "unexpected trailing characters in JSON response".to_owned(),
        ));
    }
    Ok(value)
}

struct JsonParser<'a> {
    source: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, WebEngineError> {
        if depth > MAX_JSON_DEPTH {
            return Err(EngineError::TranslationError(
                "JSON response exceeded maximum nesting depth".to_owned(),
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err(EngineError::TranslationError(
                "malformed JSON value in translation provider response".to_owned(),
            )),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: JsonValue,
    ) -> Result<JsonValue, WebEngineError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(EngineError::TranslationError(
                "malformed JSON literal in translation provider response".to_owned(),
            ))
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, WebEngineError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = self.source.get(start..self.pos).ok_or_else(|| {
            EngineError::TranslationError("invalid UTF-8 in JSON number".to_owned())
        })?;
        let parsed = slice.parse::<f64>().map_err(|_| {
            EngineError::TranslationError("invalid JSON number in provider response".to_owned())
        })?;
        Ok(JsonValue::Number(parsed))
    }

    fn parse_string(&mut self) -> Result<String, WebEngineError> {
        if self.peek() != Some(b'"') {
            return Err(EngineError::TranslationError(
                "expected '\"' at start of JSON string".to_owned(),
            ));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| {
                        EngineError::TranslationError("unterminated JSON escape".to_owned())
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code_unit = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code_unit) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(EngineError::TranslationError(
                                        "unpaired UTF-16 high surrogate in JSON string".to_owned(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(EngineError::TranslationError(
                                        "invalid UTF-16 low surrogate in JSON string".to_owned(),
                                    ));
                                }
                                let combined = 0x10000
                                    + ((u32::from(code_unit - 0xD800) << 10)
                                        | u32::from(low - 0xDC00));
                                let ch = char::from_u32(combined).ok_or_else(|| {
                                    EngineError::TranslationError(
                                        "invalid Unicode scalar in JSON surrogate pair".to_owned(),
                                    )
                                })?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code_unit)).ok_or_else(|| {
                                    EngineError::TranslationError(
                                        "invalid Unicode code point in JSON string".to_owned(),
                                    )
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(EngineError::TranslationError(
                                "unsupported JSON escape sequence".to_owned(),
                            ));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(EngineError::TranslationError(
                        "unescaped control character in JSON string".to_owned(),
                    ));
                }
                _ => {
                    let chunk_start = self.pos;
                    while self.pos < self.bytes.len() {
                        let byte = self.bytes[self.pos];
                        if byte == b'"' || byte == b'\\' || byte < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let chunk = self.source.get(chunk_start..self.pos).ok_or_else(|| {
                        EngineError::TranslationError("invalid UTF-8 in JSON string".to_owned())
                    })?;
                    out.push_str(chunk);
                }
            }
        }
        Err(EngineError::TranslationError(
            "unterminated JSON string in provider response".to_owned(),
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, WebEngineError> {
        let slice = self.bytes.get(self.pos..self.pos + 4).ok_or_else(|| {
            EngineError::TranslationError("truncated \\uXXXX escape in JSON string".to_owned())
        })?;
        self.pos += 4;
        let hex = std::str::from_utf8(slice).map_err(|_| {
            EngineError::TranslationError("invalid \\uXXXX escape in JSON string".to_owned())
        })?;
        u16::from_str_radix(hex, 16).map_err(|_| {
            EngineError::TranslationError("invalid hex digits in \\uXXXX escape".to_owned())
        })
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, WebEngineError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(EngineError::TranslationError(
                        "expected ',' or ']' in JSON array".to_owned(),
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, WebEngineError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(EngineError::TranslationError(
                    "expected ':' after JSON object key".to_owned(),
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(EngineError::TranslationError(
                        "expected ',' or '}' in JSON object".to_owned(),
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{JsonValue, parse_json, parse_json_bytes};

    #[test]
    fn parses_256kib_json_string_in_linear_time() {
        const PAYLOAD_BYTES: usize = 256 * 1024;
        let body = "a".repeat(PAYLOAD_BYTES);
        let json = format!("\"{body}\"");

        let start = Instant::now();
        let parsed = parse_json(&json).expect("256 KiB JSON string should parse");
        let elapsed = start.elapsed();

        assert_eq!(parsed, JsonValue::String(body));
        assert!(
            elapsed < Duration::from_millis(50),
            "256 KiB JSON string took {elapsed:?}, expected linear-time parsing well under 50 ms"
        );
    }

    #[test]
    fn handles_multibyte_utf8_adjacent_to_escapes_and_surrogate_pairs() {
        let input = r#"{"msg":"café\n日本語\"🚀\\テスト\uD83D\uDE00fin"}"#;
        let parsed = parse_json(input).expect("valid UTF-8 + escapes + surrogate pair");
        assert_eq!(
            parsed.get("msg").and_then(JsonValue::as_str),
            Some("café\n日本語\"🚀\\テスト😀fin")
        );
    }

    #[test]
    fn rejects_unescaped_control_bytes_invalid_utf8_and_bad_escapes() {
        // Unescaped control character after a contiguous unescaped run.
        let control_err = parse_json("\"hello\x07world\"").expect_err("must reject control char");
        assert!(
            control_err
                .to_string()
                .contains("unescaped control character"),
            "unexpected error: {control_err}"
        );

        // Invalid UTF-8 inside a JSON string.
        let bad_utf8_in_str =
            parse_json_bytes(b"\"abc\xffdef\"").expect_err("must reject invalid UTF-8 in string");
        assert!(
            bad_utf8_in_str.to_string().contains("invalid UTF-8"),
            "unexpected error: {bad_utf8_in_str}"
        );

        // Invalid UTF-8 outside a JSON string.
        let bad_utf8_outside = parse_json_bytes(b" \xff \"ok\"")
            .expect_err("must reject invalid UTF-8 outside string");
        assert!(
            bad_utf8_outside.to_string().contains("invalid UTF-8"),
            "unexpected error: {bad_utf8_outside}"
        );

        // Unpaired high surrogate and invalid \uXXXX escape.
        assert!(parse_json(r#""\uD83D""#).is_err());
        assert!(parse_json(r#""\uD83D\u0041""#).is_err());
        assert!(parse_json(r#""\u12""#).is_err());
        assert!(parse_json(r#""\uZZZZ""#).is_err());
    }
}
