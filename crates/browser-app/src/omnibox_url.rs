//! Omnibox and CLI startup URL normalization helpers.

/// Returns `true` when `prefix` is a well-known explicit URI scheme that must never be
/// rewritten as a `host:port` bare domain.
fn is_known_uri_scheme(prefix: &str) -> bool {
    matches!(
        prefix.to_ascii_lowercase().as_str(),
        "http"
            | "https"
            | "about"
            | "file"
            | "javascript"
            | "data"
            | "ftp"
            | "mailto"
            | "blob"
            | "vbscript"
            | "tel"
            | "ws"
            | "wss"
    )
}

/// Default search query URL prefix used when the user enters a non-URL search term in the omnibox.
pub(crate) const DEFAULT_OMNIBOX_SEARCH_PREFIX: &str = "https://www.google.com/search?q=";

/// Percent-encodes UTF-8 bytes for an RFC 3986 query parameter value.
fn percent_encode_query_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// Splits an authority token (`host`, `host:port`, `[ipv6]`, or `[ipv6]:port`) into `(host, port)`,
/// returning `None` if a colon is followed by an invalid port or bracketed IPv6 syntax is malformed.
fn split_authority_host_and_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty() {
        return None;
    }
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let host = &authority[..=close];
        let rest = &authority[close + 1..];
        if rest.is_empty() {
            return Some((host, None));
        }
        let port_str = rest.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some((host, Some(port_str.parse::<u16>().ok()?)));
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() || port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some((host, Some(port_str.parse::<u16>().ok()?)));
    }
    Some((authority, None))
}

/// Returns `true` when `host` is a syntactically valid explicit `domain.tld` hostname.
fn is_explicit_domain_with_tld(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    let is_alpha_tld = tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic());
    let is_punycode_tld = tld.len() >= 6 && tld[..4].eq_ignore_ascii_case("xn--");
    is_alpha_tld || is_punycode_tld
}

/// Classifies a whitespace-free authority (before `/`, `?`, `#`) as a direct navigation target,
/// returning the default scheme (`"http"` for `localhost`/IPs, `"https"` for `domain.tld`) or
/// `None` when the input should be treated as a search query.
fn classify_direct_authority_scheme(authority: &str) -> Option<&'static str> {
    let (host, _port) = split_authority_host_and_port(authority)?;
    if host.eq_ignore_ascii_case("localhost") {
        return Some("http");
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some("http");
    }
    if host.starts_with('[')
        && host.ends_with(']')
        && host[1..host.len() - 1]
            .parse::<std::net::Ipv6Addr>()
            .is_ok()
    {
        return Some("http");
    }
    if is_explicit_domain_with_tld(host) {
        return Some("https");
    }
    None
}

/// Returns `true` when `ch` is a Unicode control or bidirectional override character.
const fn is_bidi_or_control_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Attempts to normalize a trimmed, control-char-free input as either an explicit URI scheme
/// or a direct navigation authority (`domain.tld`, `localhost`, IPv4, or bracketed IPv6).
fn try_normalize_direct_url(trimmed: &str) -> Option<String> {
    // Preserve dangerous/known explicit schemes even when followed by whitespace (e.g. "javascript: alert(1)").
    if let Some((before_colon, _)) = trimmed.split_once(':')
        && !before_colon.chars().any(char::is_whitespace)
        && is_known_uri_scheme(before_colon)
    {
        return Some(trimmed.to_owned());
    }

    if trimmed.chars().any(char::is_whitespace) {
        return None;
    }

    let authority_end = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
    let prefix = &trimmed[..authority_end];
    if !prefix.starts_with('[')
        && let Some((before_colon, after_colon)) = prefix.split_once(':')
    {
        let rest_after_colon = &trimmed[before_colon.len() + 1..];
        if rest_after_colon.starts_with("//") || is_known_uri_scheme(before_colon) {
            return Some(trimmed.to_owned());
        }
        let valid_scheme_chars = !before_colon.is_empty()
            && before_colon
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
            && before_colon
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-'));
        let is_port = !after_colon.is_empty()
            && after_colon.bytes().all(|b| b.is_ascii_digit())
            && after_colon.parse::<u16>().is_ok();
        if valid_scheme_chars && !is_port {
            return Some(trimmed.to_owned());
        }
    }

    classify_direct_authority_scheme(prefix).map(|scheme| format!("{scheme}://{trimmed}"))
}

/// Normalizes a CLI startup URL strictly without search-query fallback.
///
/// Rejects empty strings, control/bidi characters, and bare non-URL words; preserves explicit
/// schemes for [`browser_core::NavigationPolicy`] validation; prepends `http://` to `localhost`/IPs
/// and `https://` to bare `domain.tld` hosts.
///
/// # Errors
/// Returns a plain-language error when `raw` is empty, contains control/bidi characters, or is not
/// a valid explicit URL, domain, `localhost`, or IP literal.
pub fn normalize_cli_startup_url(raw: &str) -> Result<String, String> {
    if raw.chars().any(is_bidi_or_control_char) {
        return Err(
            "startup URL must not contain control or bidirectional override characters".to_owned(),
        );
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("startup URL must not be empty".to_owned());
    }
    try_normalize_direct_url(trimmed).ok_or_else(|| {
        "not a valid startup URL; expected an explicit URL (for example https://example.com) or a domain, localhost, or IP address"
            .to_owned()
    })
}

/// Normalizes omnibox input: preserves explicit schemes and empty/control inputs for
/// [`browser_core::NavigationPolicy`], prepends `http://` or `https://` to direct hosts, and
/// routes non-URL queries to a percent-encoded search URL.
pub(crate) fn normalize_omnibox_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return trimmed.to_owned();
    }

    try_normalize_direct_url(trimmed).unwrap_or_else(|| {
        format!(
            "{DEFAULT_OMNIBOX_SEARCH_PREFIX}{}",
            percent_encode_query_component(trimmed)
        )
    })
}
