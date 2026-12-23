//! Input validation helpers for WebAuthn Relying Party identifiers, origins, and binary fields.

use super::super::messages::is_bidi_or_zero_width;
use super::types::{
    MAX_WEBAUTHN_CHALLENGE_BYTES, MAX_WEBAUTHN_RP_ID_LEN, MIN_WEBAUTHN_CHALLENGE_BYTES,
    WebAuthnError,
};
use crate::config::validate_safe_url;

/// Validates and normalizes a WebAuthn Relying Party identifier (`rp_id`) as a lowercase ASCII
/// hostname without whitespace, control characters, or path separators.
pub(super) fn validate_rp_id(raw: &str) -> Result<String, WebAuthnError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_WEBAUTHN_RP_ID_LEN {
        return Err(WebAuthnError::InvalidRequest {
            reason: format!(
                "relying party ID must be between 1 and {MAX_WEBAUTHN_RP_ID_LEN} ASCII bytes"
            ),
        });
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_bidi_or_zero_width(c))
    {
        return Err(WebAuthnError::InvalidRequest {
            reason:
                "relying party ID must not contain whitespace, control, or invisible characters"
                    .to_owned(),
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with('.') || lower.ends_with('.') || lower.contains("..") {
        return Err(WebAuthnError::InvalidRequest {
            reason: "relying party ID must be a valid domain hostname".to_owned(),
        });
    }
    for label in lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(WebAuthnError::InvalidRequest {
                reason: "relying party ID contains an invalid hostname label".to_owned(),
            });
        }
    }
    Ok(lower)
}

/// Validates that a WebAuthn `origin` passes SSRF validation and strictly uses `https://`.
pub(super) fn validate_webauthn_origin(raw: &str) -> Result<String, WebAuthnError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WebAuthnError::InvalidRequest {
            reason: "WebAuthn origin must not be empty".to_owned(),
        });
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_bidi_or_zero_width(c))
    {
        return Err(WebAuthnError::InvalidRequest {
            reason: "WebAuthn origin must not contain whitespace, control, or invisible characters"
                .to_owned(),
        });
    }
    validate_safe_url(trimmed).map_err(|err| WebAuthnError::InvalidRequest {
        reason: format!("WebAuthn origin failed URL safety checks: {err}"),
    })?;
    let is_https = trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    if !is_https {
        return Err(WebAuthnError::InvalidRequest {
            reason: "WebAuthn origin must use the https:// scheme".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

/// Validates a cryptographic challenge buffer length.
pub(super) fn validate_challenge(challenge: &[u8]) -> Result<(), WebAuthnError> {
    if challenge.len() < MIN_WEBAUTHN_CHALLENGE_BYTES
        || challenge.len() > MAX_WEBAUTHN_CHALLENGE_BYTES
    {
        return Err(WebAuthnError::InvalidRequest {
            reason: format!(
                "WebAuthn challenge must be between {MIN_WEBAUTHN_CHALLENGE_BYTES} and {MAX_WEBAUTHN_CHALLENGE_BYTES} bytes"
            ),
        });
    }
    Ok(())
}

/// Validates a non-empty bounded binary field without echoing its contents.
pub(super) fn validate_bounded_bytes(
    field_name: &str,
    bytes: &[u8],
    max_len: usize,
) -> Result<(), WebAuthnError> {
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(WebAuthnError::InvalidRequest {
            reason: format!("WebAuthn {field_name} must be between 1 and {max_len} bytes"),
        });
    }
    Ok(())
}
