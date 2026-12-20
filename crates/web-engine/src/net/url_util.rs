//! Strict HTTP/HTTPS URL parsing, redirect resolution, and credential/secret redaction.

#[cfg(not(feature = "net"))]
use std::net::Ipv6Addr;

use super::HttpFetchError;

/// Supported network schemes for the Pure-Rust HTTP transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum HttpScheme {
    /// Plaintext HTTP/1.1 (`http://`).
    Http,
    /// TLS-encrypted HTTPS (`https://`).
    Https,
}

impl HttpScheme {
    /// Returns the canonical lowercase scheme name.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    /// Returns the default TCP port for this scheme (`80` for HTTP, `443` for HTTPS).
    pub(crate) const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// Strictly parsed HTTP/HTTPS URL decomposed into wire-safe components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedHttpUrl {
    /// Allowed scheme (`http` or `https`).
    pub(crate) scheme: HttpScheme,
    /// Hostname or IP address without surrounding `[...]` brackets.
    pub(crate) host: String,
    /// Whether `host` is an IPv6 literal (requires brackets in `Host:` header and URLs).
    pub(crate) is_ipv6_literal: bool,
    /// Target TCP port (explicit or scheme default).
    pub(crate) port: u16,
    /// Explicit non-default port flag for canonical `Host:` header formatting.
    pub(crate) has_explicit_port: bool,
    /// Request target path + optional `?query` (always starts with `/`, fragment stripped).
    pub(crate) request_target: String,
    /// Canonical URL string without fragment.
    pub(crate) canonical_url: String,
}

impl ParsedHttpUrl {
    /// Parses `raw` as a strict `http://` or `https://` URL.
    ///
    /// Rejects empty inputs, whitespace/control characters, disallowed schemes, userinfo (`@`),
    /// invalid IPv6 literals, zone-scoped IPv6 addresses, and invalid ports.
    pub(crate) fn parse(raw: &str) -> Result<Self, HttpFetchError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(HttpFetchError::InvalidUrl {
                redacted_url: "<redacted>".to_owned(),
                reason: "URL cannot be empty".to_owned(),
            });
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(HttpFetchError::InvalidUrl {
                redacted_url: "<redacted>".to_owned(),
                reason: "URL must not contain control characters or whitespace".to_owned(),
            });
        }

        let Some((scheme_raw, after_scheme)) = trimmed.split_once(':') else {
            return Err(HttpFetchError::InvalidUrl {
                redacted_url: "<redacted>".to_owned(),
                reason: "URL is missing a scheme".to_owned(),
            });
        };

        let scheme = match scheme_raw.to_ascii_lowercase().as_str() {
            "http" => HttpScheme::Http,
            "https" => HttpScheme::Https,
            _ => {
                return Err(HttpFetchError::DisallowedScheme {
                    redacted_url: redact_url_for_error(trimmed),
                });
            }
        };

        let Some(rest) = after_scheme.strip_prefix("//") else {
            return Err(HttpFetchError::InvalidUrl {
                redacted_url: "<redacted>".to_owned(),
                reason: "URL is missing authority separator".to_owned(),
            });
        };

        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let tail = &rest[authority_end..];

        if authority.is_empty() {
            return Err(HttpFetchError::InvalidUrl {
                redacted_url: "<redacted>".to_owned(),
                reason: "URL is missing a host".to_owned(),
            });
        }
        if authority.contains('\\') {
            return Err(HttpFetchError::InvalidUrl {
                redacted_url: "<redacted>".to_owned(),
                reason: "URL authority contains invalid backslash".to_owned(),
            });
        }
        if authority.contains('@') {
            return Err(HttpFetchError::InvalidUrl {
                redacted_url: "<redacted>".to_owned(),
                reason: "URL authority must not contain credentials/userinfo".to_owned(),
            });
        }

        let (host, is_ipv6_literal, port, has_explicit_port, request_target) = {
            #[cfg(feature = "net")]
            {
                let _ = tail;
                parse_with_whatwg_url(trimmed, scheme)?
            }
            #[cfg(not(feature = "net"))]
            {
                let (host, is_ipv6_literal, port, has_explicit_port) =
                    parse_authority(authority, scheme.default_port())?;

                // Strip any `#fragment` from the request target.
                let without_fragment = match tail.find('#') {
                    Some(idx) => &tail[..idx],
                    None => tail,
                };
                let request_target = if without_fragment.is_empty() {
                    "/".to_owned()
                } else if without_fragment.starts_with('?') {
                    format!("/{without_fragment}")
                } else if without_fragment.starts_with('/') {
                    without_fragment.to_owned()
                } else {
                    format!("/{without_fragment}")
                };
                (
                    host,
                    is_ipv6_literal,
                    port,
                    has_explicit_port,
                    request_target,
                )
            }
        };

        let authority_formatted = format_authority(&host, is_ipv6_literal, port, scheme);
        let canonical_url = format!(
            "{}://{}{}",
            scheme.as_str(),
            authority_formatted,
            request_target
        );

        Ok(Self {
            scheme,
            host,
            is_ipv6_literal,
            port,
            has_explicit_port,
            request_target,
            canonical_url,
        })
    }

    /// Returns the HTTP `Host` header value (`host` or `host:port`, with brackets for IPv6).
    pub(crate) fn host_header(&self) -> String {
        if self.has_explicit_port && self.port != self.scheme.default_port() {
            if self.is_ipv6_literal {
                format!("[{}]:{}", self.host, self.port)
            } else {
                format!("{}:{}", self.host, self.port)
            }
        } else if self.is_ipv6_literal {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    /// Returns a redacted origin+path representation with query strings and fragments removed.
    pub(crate) fn redacted(&self) -> String {
        let path_only = match self.request_target.find('?') {
            Some(idx) => &self.request_target[..idx],
            None => self.request_target.as_str(),
        };
        format!(
            "{}://{}{}",
            self.scheme.as_str(),
            format_authority(&self.host, self.is_ipv6_literal, self.port, self.scheme),
            path_only
        )
    }

    /// Returns `true` when `other` shares the exact same scheme, host, and effective port.
    pub(crate) fn same_origin(&self, other: &Self) -> bool {
        self.scheme == other.scheme && self.host == other.host && self.port == other.port
    }

    /// Returns `true` when transitioning from `self` to `other` remains schemefully same-site.
    ///
    /// Two URLs are same-site when they share the same registrable domain (or identical IP-literal
    /// host) and either keep the same scheme or upgrade from `http` to `https`. Cross-registrable-
    /// domain hops, IP-literal host changes, and `https` to `http` downgrades return `false`.
    pub(crate) fn same_site(&self, other: &Self) -> bool {
        let scheme_compatible = self.scheme == other.scheme
            || (self.scheme == HttpScheme::Http && other.scheme == HttpScheme::Https);
        if !scheme_compatible {
            return false;
        }

        let self_host = self.host.to_ascii_lowercase();
        let other_host = other.host.to_ascii_lowercase();
        let self_is_ip = self.is_ipv6_literal || self_host.parse::<std::net::IpAddr>().is_ok();
        let other_is_ip = other.is_ipv6_literal || other_host.parse::<std::net::IpAddr>().is_ok();

        if self_is_ip || other_is_ip {
            return self_is_ip && other_is_ip && self_host == other_host;
        }

        super::cookies::site_registrable_domain(&self_host, false)
            == super::cookies::site_registrable_domain(&other_host, false)
    }

    /// Returns the canonical origin `robots.txt` URL (`scheme://host[:port]/robots.txt`).
    pub(crate) fn origin_robots_txt_url(&self) -> String {
        format!(
            "{}://{}/robots.txt",
            self.scheme.as_str(),
            format_authority(&self.host, self.is_ipv6_literal, self.port, self.scheme)
        )
    }

    /// Resolves an HTTP `Location` redirect header value against `self`.
    pub(crate) fn resolve_redirect(&self, location: &str) -> Result<Self, HttpFetchError> {
        let loc = location.trim();
        if loc.is_empty() {
            return Err(HttpFetchError::InvalidRedirect {
                redacted_url: self.redacted(),
                reason: "redirect response contains an empty Location header".to_owned(),
            });
        }
        if loc.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(HttpFetchError::InvalidRedirect {
                redacted_url: self.redacted(),
                reason: "redirect Location contains control characters or whitespace".to_owned(),
            });
        }

        // Absolute URL with explicit scheme (e.g. `https://...`, `http://...`, `file://...`).
        if let Some((candidate_scheme, _)) = loc.split_once(':')
            && !candidate_scheme.is_empty()
            && candidate_scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            && !loc.starts_with('/')
        {
            return Self::parse(loc);
        }

        // Protocol-relative URL (`//host/path`).
        if loc.starts_with("//") {
            let combined = format!("{}:{}", self.scheme.as_str(), loc);
            return Self::parse(&combined);
        }

        #[cfg(feature = "net")]
        {
            let base =
                url::Url::parse(&self.canonical_url).map_err(|err| HttpFetchError::InvalidUrl {
                    redacted_url: self.redacted(),
                    reason: format!("invalid base URL: {err}"),
                })?;
            let joined = base
                .join(loc)
                .map_err(|err| HttpFetchError::InvalidRedirect {
                    redacted_url: self.redacted(),
                    reason: format!("invalid redirect Location: {err}"),
                })?;
            Self::parse(joined.as_str())
        }

        #[cfg(not(feature = "net"))]
        {
            let origin = format!(
                "{}://{}",
                self.scheme.as_str(),
                format_authority(&self.host, self.is_ipv6_literal, self.port, self.scheme)
            );

            // Root-relative path (`/new/path`).
            if loc.starts_with('/') {
                let normalized = normalize_target_dot_segments(loc);
                return Self::parse(&format!("{origin}{normalized}"));
            }

            // Query-only relative reference (`?foo=bar`).
            if loc.starts_with('?') {
                let base_path = match self.request_target.find('?') {
                    Some(idx) => &self.request_target[..idx],
                    None => self.request_target.as_str(),
                };
                return Self::parse(&format!("{origin}{base_path}{loc}"));
            }

            // Directory-relative reference (`next.html`, `./a`, `../b`).
            let base_path = match self.request_target.find('?') {
                Some(idx) => &self.request_target[..idx],
                None => self.request_target.as_str(),
            };
            let dir = match base_path.rfind('/') {
                Some(idx) => &base_path[..=idx],
                None => "/",
            };
            let merged = format!("{dir}{loc}");
            let normalized = normalize_target_dot_segments(&merged);
            Self::parse(&format!("{origin}{normalized}"))
        }
    }
}

#[cfg(feature = "net")]
fn parse_with_whatwg_url(
    raw: &str,
    scheme: HttpScheme,
) -> Result<(String, bool, u16, bool, String), HttpFetchError> {
    let parsed = url::Url::parse(raw).map_err(|err| HttpFetchError::InvalidUrl {
        redacted_url: "<redacted>".to_owned(),
        reason: format!("invalid URL: {err}"),
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(HttpFetchError::InvalidUrl {
            redacted_url: "<redacted>".to_owned(),
            reason: "URL authority must not contain credentials/userinfo".to_owned(),
        });
    }

    let (host, is_ipv6_literal) = match parsed.host() {
        Some(url::Host::Domain(domain)) => {
            if domain.is_empty() || domain.trim_end_matches('.').is_empty() {
                return Err(HttpFetchError::InvalidUrl {
                    redacted_url: "<redacted>".to_owned(),
                    reason: "URL has an empty host".to_owned(),
                });
            }
            (domain.to_owned(), false)
        }
        Some(url::Host::Ipv4(ipv4)) => (ipv4.to_string(), false),
        Some(url::Host::Ipv6(ipv6)) => (ipv6.to_string(), true),
        None => {
            return Err(HttpFetchError::InvalidUrl {
                redacted_url: "<redacted>".to_owned(),
                reason: "URL is missing a host".to_owned(),
            });
        }
    };

    let has_explicit_port = parsed.port().is_some();
    let port = parsed
        .port_or_known_default()
        .unwrap_or_else(|| scheme.default_port());
    if port == 0 {
        return Err(HttpFetchError::InvalidUrl {
            redacted_url: "<redacted>".to_owned(),
            reason: "URL port must be non-zero".to_owned(),
        });
    }

    let mut request_target = parsed.path().to_owned();
    if request_target.is_empty() {
        request_target.push('/');
    }
    if let Some(query) = parsed.query() {
        request_target.push('?');
        request_target.push_str(query);
    }

    Ok((
        host,
        is_ipv6_literal,
        port,
        has_explicit_port,
        request_target,
    ))
}

/// Normalizes `.` and `..` path segments in a request target while preserving any `?query` and
/// `#fragment` suffix per RFC 3986 §5.2.4.
#[cfg(not(feature = "net"))]
fn normalize_target_dot_segments(target: &str) -> String {
    let split_idx = target.find(['?', '#']).unwrap_or(target.len());
    let path = &target[..split_idx];
    let suffix = &target[split_idx..];

    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }

    let mut out = String::with_capacity(target.len());
    out.push('/');
    out.push_str(&segments.join("/"));
    if trailing_slash && !segments.is_empty() && !out.ends_with('/') {
        out.push('/');
    }
    out.push_str(suffix);
    out
}

#[cfg(not(feature = "net"))]
fn parse_authority(
    authority: &str,
    default_port: u16,
) -> Result<(String, bool, u16, bool), HttpFetchError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_str, remainder)) = after_open.split_once(']') else {
            return Err(HttpFetchError::InvalidUrl {
                redacted_url: "<redacted>".to_owned(),
                reason: "URL has an unterminated IPv6 literal".to_owned(),
            });
        };
        if ipv6_str.contains('%') {
            return Err(HttpFetchError::InvalidUrl {
                redacted_url: "<redacted>".to_owned(),
                reason: "URL uses a zone-scoped IPv6 address".to_owned(),
            });
        }
        let parsed_ip = ipv6_str
            .parse::<Ipv6Addr>()
            .map_err(|_| HttpFetchError::InvalidUrl {
                redacted_url: "<redacted>".to_owned(),
                reason: "URL has an invalid IPv6 address".to_owned(),
            })?;
        let (port, has_explicit_port) = if remainder.is_empty() {
            (default_port, false)
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            (parse_port(port_str)?, true)
        } else {
            return Err(HttpFetchError::InvalidUrl {
                redacted_url: "<redacted>".to_owned(),
                reason: "URL has an invalid IPv6 host/port separator".to_owned(),
            });
        };
        return Ok((parsed_ip.to_string(), true, port, has_explicit_port));
    }

    let (host_raw, port, has_explicit_port) = match authority.rsplit_once(':') {
        Some((h, port_str)) => (h, parse_port(port_str)?, true),
        None => (authority, default_port, false),
    };

    if host_raw.is_empty() || host_raw.contains([':', '[', ']', '%']) {
        return Err(HttpFetchError::InvalidUrl {
            redacted_url: "<redacted>".to_owned(),
            reason: "URL has an invalid host".to_owned(),
        });
    }

    let host = host_raw.to_ascii_lowercase();
    if host.trim_end_matches('.').is_empty() {
        return Err(HttpFetchError::InvalidUrl {
            redacted_url: "<redacted>".to_owned(),
            reason: "URL has an empty host".to_owned(),
        });
    }

    Ok((host, false, port, has_explicit_port))
}

#[cfg(not(feature = "net"))]
fn parse_port(port_str: &str) -> Result<u16, HttpFetchError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HttpFetchError::InvalidUrl {
            redacted_url: "<redacted>".to_owned(),
            reason: "URL has an invalid port".to_owned(),
        });
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| HttpFetchError::InvalidUrl {
            redacted_url: "<redacted>".to_owned(),
            reason: "URL port is out of range".to_owned(),
        })?;
    if port == 0 {
        return Err(HttpFetchError::InvalidUrl {
            redacted_url: "<redacted>".to_owned(),
            reason: "URL port must be non-zero".to_owned(),
        });
    }
    Ok(port)
}

fn format_authority(host: &str, is_ipv6_literal: bool, port: u16, scheme: HttpScheme) -> String {
    let host_part = if is_ipv6_literal {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == scheme.default_port() {
        host_part
    } else {
        format!("{host_part}:{port}")
    }
}

/// Redacts credentials, query parameters, and fragments from a URL before including it in errors.
///
/// Guarantees that userinfo (`user:pass@`), query strings (`?token=...`), and fragments (`#...`)
/// are never leaked in error messages or logs.
#[must_use]
pub fn redact_url_for_error(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((scheme_raw, after_scheme)) = trimmed.split_once(':') else {
        return "<redacted>".to_owned();
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return format!("{scheme}:<redacted>");
    }
    let Some(rest) = after_scheme.strip_prefix("//") else {
        return format!("{scheme}:<redacted>");
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    // Strip any userinfo before `@`.
    let safe_authority = match authority.rsplit_once('@') {
        Some((_, host_part)) => host_part,
        None => authority,
    };
    if safe_authority.is_empty() || safe_authority.chars().any(char::is_control) {
        return format!("{scheme}://<redacted>");
    }
    let tail = &rest[authority_end..];
    let path_only = if tail.starts_with('/') {
        let end = tail.find(['?', '#']).unwrap_or(tail.len());
        let p = &tail[..end];
        if p.chars().any(char::is_control) {
            "/<redacted>"
        } else {
            p
        }
    } else {
        "/"
    };
    format!("{scheme}://{safe_authority}{path_only}")
}
