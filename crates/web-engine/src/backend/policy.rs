use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::EngineError;

fn default_allowed_schemes() -> Vec<String> {
    vec!["https".to_owned(), "http".to_owned()]
}

const fn default_true() -> bool {
    true
}

/// Self-contained Pure-Rust engine-level URL and SSRF navigation policy.
///
/// Enforces scheme allowlists (`http://`, `https://`, and exact `about:blank` by default),
/// blocks private/loopback/metadata/CGNAT/ULA/IPv4-mapped-IPv6 targets, and optionally allows
/// canonicalized `file://` paths contained within explicitly allowlisted directories.
///
/// # Examples
///
/// ```rust
/// use std::net::{IpAddr, Ipv4Addr};
/// use web_engine::{EngineNavigationPolicy, PureRustWebEngine, WebEngineBackend};
///
/// let policy = EngineNavigationPolicy::default();
/// assert!(policy.validate_resolved_ip(&IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))).is_ok());
/// assert!(policy.validate_resolved_ip(&IpAddr::V4(Ipv4Addr::LOCALHOST)).is_err());
/// assert!(policy.validate_resolved_ip(&IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))).is_err());
///
/// let mut engine = PureRustWebEngine::new().with_navigation_policy(policy);
/// assert!(engine.navigate("http://127.0.0.1/admin").is_err());
/// assert!(engine.navigate("https://example.org").is_ok());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineNavigationPolicy {
    /// Allowed external URL schemes (defaults to `["https", "http"]`).
    #[serde(default = "default_allowed_schemes")]
    pub allowed_schemes: Vec<String>,
    /// Whether exact `about:blank` navigation is permitted.
    #[serde(default = "default_true")]
    pub allow_about_blank: bool,
    /// Blocks loopback, RFC1918, link-local/metadata, CGNAT, ULA, and IPv4-mapped IPv6 targets.
    #[serde(default = "default_true")]
    pub block_private_networks: bool,
    /// Blocks `https://` to `http://` downgrade redirects fail-closed (default: `true`).
    #[serde(default = "default_true")]
    pub block_https_downgrades: bool,
    /// Enforces strict HTTPS-only network URLs and redirects when `true` (default: `false`).
    #[serde(default)]
    pub https_only: bool,
    /// Optional explicit allowlisted local directories for `file://` navigation (empty by default).
    #[serde(default)]
    pub allowed_file_roots: Vec<PathBuf>,
}

impl Default for EngineNavigationPolicy {
    fn default() -> Self {
        Self {
            allowed_schemes: default_allowed_schemes(),
            allow_about_blank: true,
            block_private_networks: true,
            block_https_downgrades: true,
            https_only: false,
            allowed_file_roots: Vec::new(),
        }
    }
}

pub(crate) enum ValidatedTarget {
    AboutBlank,
    Network(String),
    LocalFile {
        url: String,
        canonical_path: PathBuf,
    },
}

impl EngineNavigationPolicy {
    /// Configures explicit allowlisted local directories for `file://` navigation.
    #[must_use]
    pub fn with_allowed_file_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.allowed_file_roots = roots;
        self
    }

    /// Configures strict HTTPS-only navigation and redirect enforcement (default: `false`).
    #[must_use]
    pub const fn with_https_only(mut self, https_only: bool) -> Self {
        self.https_only = https_only;
        self
    }

    /// Returns `true` if `scheme` is an external network scheme (`http` or `https`) permitted by
    /// [`Self::allowed_schemes`] and [`Self::https_only`].
    #[must_use]
    pub fn is_scheme_allowed(&self, scheme: &str) -> bool {
        let lower = scheme.to_ascii_lowercase();
        if self.https_only && lower != "https" {
            return false;
        }
        (lower == "http" || lower == "https")
            && self
                .allowed_schemes
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&lower))
    }

    /// Validates a resolved socket [`IpAddr`] against private/loopback/link-local/metadata ranges.
    pub fn validate_resolved_ip(&self, ip: &IpAddr) -> Result<(), EngineError> {
        if !self.block_private_networks {
            return Ok(());
        }
        let forbidden = match ip {
            IpAddr::V4(v4) => is_forbidden_ipv4(*v4),
            IpAddr::V6(v6) => is_forbidden_ipv6(*v6),
        };
        if forbidden {
            return Err(EngineError::NavigationFailed {
                url: "<redacted>".to_owned(),
                reason: "URL targets a forbidden private, loopback, or link-local IP address"
                    .to_owned(),
            });
        }
        Ok(())
    }

    fn blocked(reason: &str) -> EngineError {
        EngineError::NavigationFailed {
            url: "<redacted>".to_owned(),
            reason: reason.to_owned(),
        }
    }

    pub(crate) fn validate_url(&self, raw: &str) -> Result<ValidatedTarget, EngineError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(Self::blocked("URL cannot be empty"));
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(Self::blocked(
                "URL must not contain control characters or whitespace",
            ));
        }

        if trimmed.eq_ignore_ascii_case("about:blank") {
            if self.allow_about_blank {
                return Ok(ValidatedTarget::AboutBlank);
            }
            return Err(Self::blocked(
                "about:blank navigation is disabled by policy",
            ));
        }

        let Some((scheme_raw, after_scheme)) = trimmed.split_once(':') else {
            return Err(Self::blocked("URL is missing a scheme"));
        };
        let scheme = scheme_raw.to_ascii_lowercase();

        if scheme == "file" {
            return self.validate_file_url(after_scheme);
        }

        if self.https_only && scheme == "http" {
            return Err(Self::blocked("HTTP URLs are blocked by HTTPS-only policy"));
        }

        if !self.is_scheme_allowed(&scheme) {
            return Err(Self::blocked("URL uses a disallowed scheme"));
        }

        let Some(rest) = after_scheme.strip_prefix("//") else {
            return Err(Self::blocked("URL is missing authority separator"));
        };

        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.is_empty() {
            return Err(Self::blocked("URL is missing a host"));
        }
        if authority.contains('\\') {
            return Err(Self::blocked("URL authority contains invalid characters"));
        }
        if authority.contains('@') {
            return Err(Self::blocked("URL authority must not contain userinfo"));
        }

        if let Some(after_open) = authority.strip_prefix('[') {
            let Some((ipv6_str, remainder)) = after_open.split_once(']') else {
                return Err(Self::blocked("URL has an unterminated IPv6 literal"));
            };
            if !remainder.is_empty() {
                let Some(port_str) = remainder.strip_prefix(':') else {
                    return Err(Self::blocked("URL has an invalid IPv6 host/port separator"));
                };
                if port_str.is_empty()
                    || !port_str.bytes().all(|b| b.is_ascii_digit())
                    || port_str.parse::<u16>().is_err()
                {
                    return Err(Self::blocked("URL has an invalid port"));
                }
            }
            if ipv6_str.contains('%') {
                return Err(Self::blocked("URL uses a zone-scoped IPv6 address"));
            }
            let ip = ipv6_str
                .parse::<Ipv6Addr>()
                .map_err(|_| Self::blocked("URL has an invalid IPv6 address"))?;
            self.validate_resolved_ip(&IpAddr::V6(ip))?;
            return Ok(ValidatedTarget::Network(trimmed.to_owned()));
        }

        let host = match authority.rsplit_once(':') {
            Some((h, port_str)) => {
                if port_str.is_empty()
                    || !port_str.bytes().all(|b| b.is_ascii_digit())
                    || port_str.parse::<u16>().is_err()
                {
                    return Err(Self::blocked(
                        "URL has an invalid port or unbracketed IPv6 host",
                    ));
                }
                h
            }
            None => authority,
        };

        if host.is_empty() || host.contains([':', '[', ']', '%']) {
            return Err(Self::blocked("URL has an invalid host"));
        }

        let normalized = host.to_ascii_lowercase();
        let normalized = normalized.trim_end_matches('.');
        if normalized.is_empty() {
            return Err(Self::blocked("URL has an empty host"));
        }

        if self.block_private_networks && is_forbidden_hostname(normalized) {
            return Err(Self::blocked(
                "URL targets a forbidden internal or loopback hostname",
            ));
        }

        if let Ok(ipv4) = normalized.parse::<Ipv4Addr>() {
            self.validate_resolved_ip(&IpAddr::V4(ipv4))?;
            return Ok(ValidatedTarget::Network(trimmed.to_owned()));
        }

        if normalized.split('.').any(str::is_empty) {
            return Err(Self::blocked("URL contains an empty domain label"));
        }

        if normalized.rsplit('.').next().is_some_and(|last_label| {
            last_label
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_digit())
        }) {
            return Err(Self::blocked("URL uses a non-canonical numeric host"));
        }

        Ok(ValidatedTarget::Network(trimmed.to_owned()))
    }

    fn validate_file_url(&self, after_scheme: &str) -> Result<ValidatedTarget, EngineError> {
        if self.allowed_file_roots.is_empty() {
            return Err(Self::blocked("file:// navigation is disabled by policy"));
        }

        let parsed_path = parse_file_url_path(after_scheme, cfg!(windows))?;
        let canonical_path = std::fs::canonicalize(Path::new(&parsed_path)).map_err(|_| {
            Self::blocked("file:// target does not exist or cannot be canonicalized")
        })?;
        let normalized_target = normalize_canonical_path(&canonical_path, cfg!(windows))?;

        let contained = self.allowed_file_roots.iter().any(|root| {
            std::fs::canonicalize(root)
                .ok()
                .and_then(|canonical_root| {
                    normalize_canonical_path(&canonical_root, cfg!(windows)).ok()
                })
                .is_some_and(|normalized_root| normalized_target.starts_with(&normalized_root))
        });

        if !contained {
            return Err(Self::blocked(
                "file:// target escapes allowlisted directories",
            ));
        }

        let url = format_canonical_file_url(&normalized_target, cfg!(windows))?;
        Ok(ValidatedTarget::LocalFile {
            url,
            canonical_path,
        })
    }
}

/// Returns `true` if `s` starts with an ASCII Windows drive prefix (`<letter>:/` or `<letter>:\`).
fn is_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
}

/// Parses the portion of a `file:` URL after the `file:` scheme into a local filesystem path.
///
/// Enforces fail-closed authority checks (only empty authority `file:///...` or exact
/// `file://localhost/...` are permitted), blocks UNC/network share and device namespace forms
/// (`file://server/share`, `file:////server/share`, `file://localhost//server/share`), and when
/// `windows_semantics` is `true`, enforces RFC 8089 Windows drive-letter paths (`/C:/...`).
pub(super) fn parse_file_url_path(
    after_scheme: &str,
    windows_semantics: bool,
) -> Result<String, EngineError> {
    let Some(rest) = after_scheme.strip_prefix("//") else {
        return Err(EngineNavigationPolicy::blocked(
            "file:// URL must use standard file:///path syntax",
        ));
    };

    let path_part = if rest.starts_with('/') {
        rest
    } else {
        let Some((authority, _)) = rest.split_once('/') else {
            return Err(EngineNavigationPolicy::blocked(
                "file:// URL must not specify a remote host",
            ));
        };
        if !authority.eq_ignore_ascii_case("localhost") {
            return Err(EngineNavigationPolicy::blocked(
                "file:// URL must not specify a remote host",
            ));
        }
        &rest[authority.len()..]
    };

    if path_part.starts_with("//") {
        return Err(EngineNavigationPolicy::blocked(
            "file:// URL must not target a UNC or network share path",
        ));
    }
    if path_part.contains(['?', '#', '\\', '\0']) {
        return Err(EngineNavigationPolicy::blocked(
            "file:// URL contains invalid path characters",
        ));
    }

    if windows_semantics {
        let stripped = path_part.strip_prefix('/').ok_or_else(|| {
            EngineNavigationPolicy::blocked(
                "file:// URL must use standard file:///C:/path syntax on Windows",
            )
        })?;
        if !is_windows_drive_prefix(stripped) {
            return Err(EngineNavigationPolicy::blocked(
                "file:// URL must specify an absolute Windows drive path",
            ));
        }
        // Reject additional colons after `<drive>:` to block NTFS Alternate Data Streams (ADS).
        if stripped[2..].contains(':') {
            return Err(EngineNavigationPolicy::blocked(
                "file:// URL contains invalid path characters",
            ));
        }
        return Ok(stripped.replace('/', "\\"));
    }

    Ok(path_part.to_owned())
}

/// Strips the Windows `\\?\` verbatim drive prefix while rejecting UNC and device namespace paths.
pub(super) fn strip_windows_verbatim_prefix(path: &str) -> Result<&str, EngineError> {
    if let Some(stripped) = path.strip_prefix(r"\\?\") {
        if stripped.len() >= 4 && stripped[..4].eq_ignore_ascii_case(r"UNC\") {
            return Err(EngineNavigationPolicy::blocked(
                "file:// target must not resolve to a UNC network path",
            ));
        }
        if !is_windows_drive_prefix(stripped) {
            return Err(EngineNavigationPolicy::blocked(
                "file:// target must resolve to a local drive path",
            ));
        }
        return Ok(stripped);
    }

    if path.starts_with(r"\\") || path.starts_with("//") {
        return Err(EngineNavigationPolicy::blocked(
            "file:// target must not resolve to a UNC network path",
        ));
    }

    Ok(path)
}

/// Normalizes a canonicalized filesystem path for consistent root containment checks.
pub(super) fn normalize_canonical_path(
    path: &Path,
    windows_semantics: bool,
) -> Result<PathBuf, EngineError> {
    if !windows_semantics {
        return Ok(path.to_path_buf());
    }
    let path_str = path
        .to_str()
        .ok_or_else(|| EngineNavigationPolicy::blocked("file:// target path is not valid UTF-8"))?;
    let stripped = strip_windows_verbatim_prefix(path_str)?;
    Ok(PathBuf::from(stripped))
}

/// Formats a normalized canonical filesystem path as a valid RFC 8089 `file:///` URL.
pub(super) fn format_canonical_file_url(
    path: &Path,
    windows_semantics: bool,
) -> Result<String, EngineError> {
    if !windows_semantics {
        return Ok(format!("file://{}", path.display()));
    }
    let path_str = path
        .to_str()
        .ok_or_else(|| EngineNavigationPolicy::blocked("file:// target path is not valid UTF-8"))?;
    let stripped = strip_windows_verbatim_prefix(path_str)?;
    let normalized = stripped.replace('\\', "/");
    Ok(format!("file:///{normalized}"))
}

pub(crate) fn is_forbidden_hostname(normalized: &str) -> bool {
    normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized == "local"
        || normalized.ends_with(".local")
        || normalized == "internal"
        || normalized.ends_with(".internal")
        || normalized == "ip6-localhost"
        || normalized == "ip6-loopback"
}

pub(crate) fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_this_network = octets[0] == 0;
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_reserved = octets[0] >= 240;

    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || is_this_network
        || is_cgnat
        || is_reserved
}

pub(crate) fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    let first_segment = segments[0];
    let is_unique_local = (first_segment & 0xfe00) == 0xfc00;
    let is_link_local = (first_segment & 0xffc0) == 0xfe80;
    let is_site_local = (first_segment & 0xffc0) == 0xfec0;
    let is_discard_only = matches!(segments, [0x0100, 0, 0, 0, ..]);
    let is_teredo = first_segment == 0x2001 && segments[1] == 0x0000;
    let is_benchmarking = first_segment == 0x2001 && segments[1] == 0x0002 && segments[2] == 0x0000;
    let is_documentation = first_segment == 0x2001 && segments[1] == 0x0db8;
    let is_local_nat64 = matches!(segments, [0x0064, 0xff9b, 0x0001, ..]);

    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    if let Some(v4) = ip.to_ipv4() {
        return is_forbidden_ipv4(v4);
    }

    // RFC 6052 well-known NAT64 (64:ff9b::/96): inspect embedded IPv4 in the last 32 bits.
    if let [0x0064, 0xff9b, 0, 0, 0, 0, hi, lo] = segments {
        let v4 = Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
        return is_forbidden_ipv4(v4);
    }

    // RFC 2765 SIIT IPv4-translated (::ffff:0:0:0/96): inspect embedded IPv4 in the last 32 bits.
    if let [0, 0, 0, 0, 0xffff, 0, hi, lo] = segments {
        let v4 = Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
        return is_forbidden_ipv4(v4);
    }

    // RFC 3056 6to4 (2002::/16): inspect embedded IPv4 in segments[1..=2].
    if first_segment == 0x2002 {
        let v4 = Ipv4Addr::from((u32::from(segments[1]) << 16) | u32::from(segments[2]));
        return is_forbidden_ipv4(v4);
    }

    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_unique_local
        || is_link_local
        || is_site_local
        || is_discard_only
        || is_teredo
        || is_benchmarking
        || is_documentation
        || is_local_nat64
}

/// Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent DOM injection when
/// interpolating untrusted text into fallback HTML markup.
pub(super) fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#x27;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Builds the HTML-escaped offline-mode notice rendered when `http_fetcher` is `None`.
pub(super) fn build_offline_mode_notice_html(validated_url: &str) -> String {
    let escaped = escape_html(validated_url);
    format!(
        "<html><head><title>Page: {escaped}</title></head>\
         <body style=\"background-color: #f4f6fb; color: #111827; padding: 16px;\">\
         <main style=\"background-color: #ffffff; border: 1px solid #cbd5e1; padding: 16px;\">\
         <h1 style=\"color: #1e1b4b;\">Offline Mode — Live Networking Unavailable</h1>\
         <p>This page could not be fetched because live HTTPS networking is currently offline or disabled in this offline build (ADR 0005).</p>\
         <p>Requested address: {escaped}</p>\
         <p>To browse live websites, use a preview-net or non-production build with Pure-Rust TLS enabled, or open a local document to continue offline.</p>\
         </main></body></html>"
    )
}
