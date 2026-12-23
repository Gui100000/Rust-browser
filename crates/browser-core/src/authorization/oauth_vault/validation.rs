use crate::config::validate_safe_url;
use crate::error::CoreError;

/// Maximum permitted byte length for an OAuth provider identifier slug.
pub const MAX_OAUTH_PROVIDER_ID_LEN: usize = 64;

/// Maximum permitted byte length for an OAuth client identifier.
pub const MAX_OAUTH_CLIENT_ID_LEN: usize = 256;

/// Maximum permitted byte length for an authorized cookie identifier or name.
pub const MAX_COOKIE_IDENTIFIER_LEN: usize = 128;

/// Validates that `raw` is a non-empty lowercase ASCII slug (matching `LlmProviderId` rules).
pub(super) fn validate_oauth_provider_id(raw: &str) -> Result<(), CoreError> {
    if raw.is_empty() || raw.len() > MAX_OAUTH_PROVIDER_ID_LEN {
        return Err(CoreError::ConfigError(format!(
            "OAuth provider_id must be between 1 and {MAX_OAUTH_PROVIDER_ID_LEN} ASCII bytes"
        )));
    }
    let bytes = raw.as_bytes();
    let is_alnum_lower = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum_lower(bytes[0]) || !is_alnum_lower(bytes[bytes.len() - 1]) {
        return Err(CoreError::ConfigError(
            "OAuth provider_id must start and end with an ASCII lowercase letter or digit"
                .to_owned(),
        ));
    }
    if !bytes
        .iter()
        .all(|&b| is_alnum_lower(b) || b == b'-' || b == b'_')
    {
        return Err(CoreError::ConfigError(
            "OAuth provider_id may only contain ASCII lowercase letters, digits, '-' or '_'"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Validates that an OAuth endpoint URL (`auth_url` or `token_url`) passes SSRF validation and
/// strictly uses `https://`.
pub(super) fn validate_oauth_https_url(field_name: &str, raw: &str) -> Result<String, CoreError> {
    validate_safe_url(raw)?;
    let trimmed = raw.trim();
    let is_https = trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    if !is_https {
        return Err(CoreError::ConfigError(format!(
            "OAuth {field_name} must use the https:// scheme"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates an OAuth `redirect_uri`:
///
/// - Permits SSRF-safe `https://` URLs.
/// - Permits RFC 8252 native-app loopback redirect URIs using `http://localhost`,
///   `http://127.0.0.1`, or `http://[::1]` (with optional valid port and path/query).
/// - Rejects all other `http://` hosts, private/metadata IPs, embedded userinfo (`@`),
///   backslashes, control characters, whitespace, and non-HTTP(S) schemes.
pub fn validate_oauth_redirect_uri(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ConfigError(
            "OAuth redirect_uri must not be empty".to_owned(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CoreError::ConfigError(
            "OAuth redirect_uri must not contain control characters or whitespace".to_owned(),
        ));
    }

    if trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        return validate_oauth_https_url("redirect_uri", trimmed);
    }

    let is_http = trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"));
    if !is_http {
        return Err(CoreError::ConfigError(
            "OAuth redirect_uri must use https:// or an RFC 8252 http:// loopback URI".to_owned(),
        ));
    }

    let rest = &trimmed[7..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err(CoreError::ConfigError(
            "OAuth loopback redirect_uri has an invalid authority".to_owned(),
        ));
    }

    let (host, port_opt) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6_host, tail)) = after_bracket.split_once(']') else {
            return Err(CoreError::ConfigError(
                "OAuth loopback redirect_uri has an unclosed IPv6 literal".to_owned(),
            ));
        };
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err(CoreError::ConfigError(
                "OAuth loopback redirect_uri has invalid trailing characters after IPv6 literal"
                    .to_owned(),
            ));
        };
        (format!("[{ipv6_host}]"), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_owned(), Some(p))
    } else {
        (authority.to_owned(), None)
    };

    if let Some(port_str) = port_opt
        && (port_str.is_empty() || port_str.parse::<u16>().is_err())
    {
        return Err(CoreError::ConfigError(
            "OAuth loopback redirect_uri has an invalid port".to_owned(),
        ));
    }

    let is_loopback_host = host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host.eq_ignore_ascii_case("[::1]");
    if !is_loopback_host {
        return Err(CoreError::ConfigError(
            "HTTP OAuth redirect_uri is only permitted for RFC 8252 loopback hosts (localhost, 127.0.0.1, [::1])"
                .to_owned(),
        ));
    }

    Ok(trimmed.to_owned())
}
