//! Bounded-depth Pure-Rust RFC 8259 JSON parser wrapper backed by `serde_json` for live
//! translation providers (`crates/web-engine/src/translation`).
//!
//! Enforces an explicit nesting depth cap ([`MAX_JSON_DEPTH`] = 32) on top of `serde_json`'s
//! strict RFC 8259 parser so [`super::ByokLlmPageTranslator`] and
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

/// Parses an RFC 8259 JSON document with bounded recursion depth.
pub(crate) fn parse_json(input: &str) -> Result<JsonValue, WebEngineError> {
    parse_json_bytes(input.as_bytes())
}

/// Parses an RFC 8259 JSON document from raw UTF-8 bytes with bounded recursion depth.
pub(crate) fn parse_json_bytes(input: &[u8]) -> Result<JsonValue, WebEngineError> {
    let source = std::str::from_utf8(input)
        .map_err(|_| EngineError::TranslationError("invalid UTF-8 in JSON response".to_owned()))?;
    let parsed: serde_json::Value = serde_json::from_str(source).map_err(map_serde_json_error)?;
    convert_value(parsed, 0)
}

fn map_serde_json_error(err: serde_json::Error) -> WebEngineError {
    let message = err.to_string();
    if message.contains("recursion limit exceeded") {
        EngineError::TranslationError("JSON response exceeded maximum nesting depth".to_owned())
    } else if message.contains("control character") {
        EngineError::TranslationError(format!(
            "unescaped control character in JSON response: {message}"
        ))
    } else {
        EngineError::TranslationError(format!(
            "invalid JSON in translation provider response: {message}"
        ))
    }
}

fn convert_value(value: serde_json::Value, depth: usize) -> Result<JsonValue, WebEngineError> {
    if depth > MAX_JSON_DEPTH {
        return Err(EngineError::TranslationError(
            "JSON response exceeded maximum nesting depth".to_owned(),
        ));
    }
    match value {
        serde_json::Value::Null => Ok(JsonValue::Null),
        serde_json::Value::Bool(b) => Ok(JsonValue::Bool(b)),
        serde_json::Value::Number(n) => {
            let f = n.as_f64().ok_or_else(|| {
                EngineError::TranslationError("invalid JSON number in provider response".to_owned())
            })?;
            if !f.is_finite() {
                return Err(EngineError::TranslationError(
                    "invalid JSON number in provider response".to_owned(),
                ));
            }
            Ok(JsonValue::Number(f))
        }
        serde_json::Value::String(s) => Ok(JsonValue::String(s)),
        serde_json::Value::Array(items) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(EngineError::TranslationError(
                    "JSON response exceeded maximum nesting depth".to_owned(),
                ));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(convert_value(item, depth + 1)?);
            }
            Ok(JsonValue::Array(out))
        }
        serde_json::Value::Object(map) => {
            if depth >= MAX_JSON_DEPTH {
                return Err(EngineError::TranslationError(
                    "JSON response exceeded maximum nesting depth".to_owned(),
                ));
            }
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k, convert_value(v, depth + 1)?);
            }
            Ok(JsonValue::Object(out))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{JsonValue, MAX_JSON_DEPTH, parse_json, parse_json_bytes};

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

    #[test]
    fn rejects_invalid_rfc8259_numbers() {
        for invalid in ["01", "-01", ".5", "1.", "1e999", "+1", "1e", "1e+"] {
            assert!(
                parse_json(invalid).is_err(),
                "expected invalid RFC 8259 number `{invalid}` to be rejected"
            );
            let wrapped = format!(r#"{{"id":{invalid}}}"#);
            assert!(
                parse_json(&wrapped).is_err(),
                "expected invalid RFC 8259 number in object `{wrapped}` to be rejected"
            );
        }
        // Valid RFC 8259 numbers still parse.
        assert_eq!(parse_json("0").expect("0"), JsonValue::Number(0.0));
        assert_eq!(parse_json("-0.5").expect("-0.5"), JsonValue::Number(-0.5));
        assert_eq!(parse_json("42").expect("42").as_u64(), Some(42));
    }

    #[test]
    fn enforces_explicit_max_json_depth_cap() {
        let ok_payload = format!(
            "{}1{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert!(
            parse_json(&ok_payload).is_ok(),
            "nesting at MAX_JSON_DEPTH ({MAX_JSON_DEPTH}) should succeed"
        );

        let too_deep = format!(
            "{}1{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        let err = parse_json(&too_deep).expect_err("nesting above MAX_JSON_DEPTH must fail");
        assert!(
            err.to_string().contains("maximum nesting depth"),
            "unexpected depth error: {err}"
        );

        // Also reject empty arrays exceeding MAX_JSON_DEPTH and payloads exceeding serde_json's 128 cap.
        let too_deep_empty = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        assert!(parse_json(&too_deep_empty).is_err());

        let very_deep = format!("{}1{}", "[".repeat(160), "]".repeat(160));
        let deep_err = parse_json(&very_deep).expect_err("160-deep nesting must fail");
        assert!(
            deep_err.to_string().contains("maximum nesting depth"),
            "unexpected very-deep error: {deep_err}"
        );
    }
}
