//! Fail-closed loopback `Origin` and `Host` DNS-rebinding and port-pinning validation.

#![forbid(unsafe_code)]

/// Fail-closed DNS-rebinding defense for `Origin` headers on loopback endpoints.
///
/// - Missing `Origin` (`None`) is allowed (non-browser CLI/MCP/CDP clients omit `Origin`).
/// - Present `Origin` MUST strictly match `http(s)://127.0.0.1[:port]`,
///   `http(s)://localhost[:port]`, or `http(s)://[::1][:port]`.
/// - All other origins (including `null`, `file://`, `http://localhost.evil.com`,
///   userinfo `@`, or paths) are rejected fail-closed (`false`).
#[must_use]
pub fn validate_loopback_origin(origin: Option<&str>) -> bool {
    parse_loopback_origin_port(origin).is_some()
}

/// Fail-closed DNS-rebinding and cross-port loopback defense for `Origin` headers.
///
/// - Missing `Origin` (`None`) is allowed (non-browser CLI/MCP/CDP clients omit `Origin`).
/// - Present `Origin` MUST strictly match `http(s)://127.0.0.1[:port]`,
///   `http(s)://localhost[:port]`, or `http(s)://[::1][:port]` AND resolve to `expected_port`
///   (using implicit default ports `80` for `http://` and `443` for `https://` when omitted).
/// - Cross-port loopback origins and all non-loopback origins are rejected fail-closed (`false`).
#[must_use]
pub fn validate_loopback_origin_for_port(origin: Option<&str>, expected_port: u16) -> bool {
    origin.is_none() || parse_loopback_origin_port(origin) == Some(Some(expected_port))
}

/// Parses a loopback `Origin` header, returning:
/// - `Some(None)` when `origin` is `None` (omitted `Origin` header).
/// - `Some(Some(port))` when `origin` is a valid loopback origin with effective `port`.
/// - `None` when `origin` is invalid or non-loopback.
fn parse_loopback_origin_port(origin: Option<&str>) -> Option<Option<u16>> {
    let Some(raw) = origin else {
        return Some(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let (rest, default_port) = if let Some(after) = trimmed.strip_prefix("http://") {
        (after, 80u16)
    } else {
        let after = trimmed.strip_prefix("https://")?;
        (after, 443u16)
    };
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return None;
    }
    parse_loopback_authority_port(rest)
        .map(|explicit_port| Some(explicit_port.unwrap_or(default_port)))
}

/// Fail-closed DNS-rebinding defense for `Host` headers on loopback endpoints.
///
/// When a `Host` header is present, it MUST strictly match `127.0.0.1[:port]`,
/// `localhost[:port]`, or `[::1][:port]`.
#[must_use]
pub fn validate_loopback_host_header(host: Option<&str>) -> bool {
    let Some(raw) = host else {
        return true;
    };
    parse_trimmed_loopback_host(raw).is_some()
}

/// Fail-closed DNS-rebinding and bound-port pinning defense for `Host` headers on loopback
/// endpoints.
///
/// When a `Host` header is present, it MUST strictly match `127.0.0.1[:port]`,
/// `localhost[:port]`, or `[::1][:port]` AND resolve to `expected_port` (default port `80` when
/// omitted).
#[must_use]
pub fn validate_loopback_host_header_for_port(host: Option<&str>, expected_port: u16) -> bool {
    let Some(raw) = host else {
        return true;
    };
    match parse_trimmed_loopback_host(raw) {
        Some(Some(port)) => port == expected_port,
        Some(None) => expected_port == 80,
        None => false,
    }
}

fn parse_trimmed_loopback_host(raw: &str) -> Option<Option<u16>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    parse_loopback_authority_port(trimmed)
}

fn parse_loopback_authority_port(authority: &str) -> Option<Option<u16>> {
    if let Some(rest) = authority.strip_prefix("[::1]") {
        if rest.is_empty() {
            return Some(None);
        }
        return parse_port_suffix(rest).map(Some);
    }
    let (host, port_suffix) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    let host_ok = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1";
    if !host_ok {
        return None;
    }
    match port_suffix {
        None => Some(None),
        Some(port_str) if !port_str.is_empty() => port_str.parse::<u16>().ok().map(Some),
        Some(_) => None,
    }
}

fn parse_port_suffix(rest: &str) -> Option<u16> {
    rest.strip_prefix(':')
        .filter(|s| !s.is_empty())?
        .parse::<u16>()
        .ok()
}
