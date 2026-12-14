use std::time::Duration;

use super::{BridgeError, MAX_BRIDGE_CHAT_MESSAGE_CHARS, MIN_AGENT_MESSAGE_INTERVAL_MS};

/// Strict minimum interval between consecutive messages from the same non-human agent
/// (`1` message per second).
pub(super) const MIN_AGENT_MESSAGE_INTERVAL: Duration =
    Duration::from_millis(MIN_AGENT_MESSAGE_INTERVAL_MS);

/// Disallowed non-text/binary/media `data:` URI prefixes (matched case-insensitively).
const FORBIDDEN_MEDIA_DATA_URI_PREFIXES: &[&str] = &[
    "data:image/",
    "data:audio/",
    "data:video/",
    "data:application/",
    "data:font/",
    "data:model/",
];

/// Raw binary/media file header signatures rejected at the start of plain-text payloads.
const FORBIDDEN_BINARY_MAGIC_PREFIXES: &[&str] = &["%PDF-", "GIF87a", "GIF89a"];

/// Validates that `text` is strictly plain UTF-8 text without NUL/unsafe control characters,
/// Unicode replacement artifacts (`U+FFFD`), binary magic headers, or embedded media/binary
/// `data:` URIs.
///
/// Legitimate UTF-8 prose, symbols, emojis, newlines (`\n`, `\r`), and tabs (`\t`) are allowed.
pub(super) fn validate_plain_text_payload(field: &str, text: &str) -> Result<(), BridgeError> {
    for ch in text.chars() {
        if ch == '\0' {
            return Err(BridgeError::NonTextPayload(format!(
                "{field} contains forbidden NUL byte"
            )));
        }
        if ch == '\u{FFFD}' {
            return Err(BridgeError::NonTextPayload(format!(
                "{field} contains invalid UTF-8 replacement character (U+FFFD)"
            )));
        }
        if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
            return Err(BridgeError::NonTextPayload(format!(
                "{field} contains forbidden control character U+{:04X}",
                u32::from(ch)
            )));
        }
    }

    let trimmed = text.trim_start();
    for magic in FORBIDDEN_BINARY_MAGIC_PREFIXES {
        if trimmed.starts_with(magic) {
            return Err(BridgeError::NonTextPayload(format!(
                "{field} contains binary/media payload signature `{magic}`"
            )));
        }
    }

    let lower = text.to_ascii_lowercase();
    for prefix in FORBIDDEN_MEDIA_DATA_URI_PREFIXES {
        if lower.contains(prefix) {
            return Err(BridgeError::NonTextPayload(format!(
                "{field} contains forbidden non-text media/binary data URI (`{prefix}`)"
            )));
        }
    }
    if contains_base64_data_uri(&lower) {
        return Err(BridgeError::NonTextPayload(format!(
            "{field} contains forbidden base64-encoded data URI payload"
        )));
    }

    Ok(())
}

/// Returns `true` if `lower` contains a `data:...;base64,` URI token (without whitespace
/// between `data:` and `;base64,`).
fn contains_base64_data_uri(lower: &str) -> bool {
    let mut rest = lower;
    while let Some(idx) = rest.find("data:") {
        let after = &rest[idx + "data:".len()..];
        let token_end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | '>' | ']'))
            .unwrap_or(after.len());
        if after[..token_end].contains(";base64,") {
            return true;
        }
        rest = after;
    }
    false
}

/// Validates that `text` does not exceed [`MAX_BRIDGE_CHAT_MESSAGE_CHARS`] Unicode scalar values.
pub(super) fn validate_message_char_length(text: &str) -> Result<(), BridgeError> {
    let chars = text.chars().count();
    if chars > MAX_BRIDGE_CHAT_MESSAGE_CHARS {
        return Err(BridgeError::MessageTooLong {
            chars,
            max: MAX_BRIDGE_CHAT_MESSAGE_CHARS,
        });
    }
    Ok(())
}

/// Checks whether a non-human participant's message at `now_ms` respects the strict
/// 1 message/second rate limit relative to `prev_ms`.
///
/// Returns `Ok(())` when `now_ms >= prev_ms + MIN_AGENT_MESSAGE_INTERVAL_MS`, or
/// `Err(elapsed_ms)` when the rate limit is violated (including backwards clock skew).
pub(super) fn check_rate_limit_interval(prev_ms: u64, now_ms: u64) -> Result<(), u64> {
    let elapsed_ms = now_ms.saturating_sub(prev_ms);
    let min_ms = u64::try_from(MIN_AGENT_MESSAGE_INTERVAL.as_millis())
        .unwrap_or(MIN_AGENT_MESSAGE_INTERVAL_MS);
    if elapsed_ms < min_ms {
        Err(elapsed_ms)
    } else {
        Ok(())
    }
}
