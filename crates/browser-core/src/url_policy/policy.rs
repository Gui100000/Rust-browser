use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::file_url::validate_file_url;
use super::ip_guard::is_forbidden_hostname;
use super::{is_forbidden_ipv4, is_forbidden_ipv6, validate_allowed_file_root};
use crate::error::CoreError;

fn default_allowed_schemes() -> Vec<String> {
    vec!["https".to_owned(), "http".to_owned()]
}

const fn default_true() -> bool {
    true
}

/// Normalized URL that has passed [`NavigationPolicy`] validation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ValidatedUrl(pub(super) String);

impl ValidatedUrl {
    /// Returns the validated URL as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the wrapper and returns the inner validated URL string.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

/// Policy interface for validating navigation targets and resolved socket IP addresses.
pub trait UrlPolicy: Send + Sync {
    /// Validates and normalizes a candidate navigation URL.
    fn validate_url(&self, raw: &str) -> Result<ValidatedUrl, CoreError>;

    /// Validates a resolved socket [`IpAddr`] after DNS lookup or HTTP redirect to prevent
    /// DNS-rebinding and redirect-based SSRF.
    fn validate_resolved_ip(&self, ip: &IpAddr) -> Result<(), CoreError>;
}

/// TOML-serializable URL and SSRF navigation security policy.
///
/// # Examples
///
/// ```
/// use std::net::{IpAddr, Ipv4Addr};
///
/// use browser_core::{CoreError, NavigationPolicy};
///
/// let policy = NavigationPolicy::default();
/// let ok = policy
///     .validate_url("https://example.org/docs")
///     .expect("public HTTPS URL is allowed");
/// assert_eq!(ok.as_str(), "https://example.org/docs");
///
/// let blocked = policy.validate_url("http://169.254.169.254/latest/meta-data/");
/// assert!(matches!(blocked, Err(CoreError::NavigationBlocked(_))));
///
/// let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// assert!(matches!(
///     policy.validate_resolved_ip(&loopback),
///     Err(CoreError::NavigationBlocked(_))
/// ));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavigationPolicy {
    /// Allowed external URL schemes (e.g., `["https", "http"]`).
    #[serde(default = "default_allowed_schemes")]
    pub allowed_schemes: Vec<String>,
    /// Whether exact `about:blank` navigation is permitted.
    #[serde(default = "default_true")]
    pub allow_about_blank: bool,
    /// Blocks loopback, RFC1918 private, link-local/metadata, CGNAT, ULA, and IPv4-mapped IPv6 targets.
    #[serde(default = "default_true")]
    pub block_private_networks: bool,
    /// Blocks `https://` to `http://` downgrade redirects fail-closed (default: `true`).
    #[serde(default = "default_true")]
    pub block_https_downgrades: bool,
    /// Optional explicit allowlisted canonical local directories permitted for `file://` navigation.
    ///
    /// Empty by default, disabling all `file://` navigation.
    #[serde(default)]
    pub allowed_file_roots: Vec<PathBuf>,
}

impl Default for NavigationPolicy {
    fn default() -> Self {
        Self {
            allowed_schemes: default_allowed_schemes(),
            allow_about_blank: true,
            block_private_networks: true,
            block_https_downgrades: true,
            allowed_file_roots: Vec::new(),
        }
    }
}

impl NavigationPolicy {
    /// Creates a policy that additionally allows canonicalized `file://` paths under `roots`.
    #[must_use]
    pub fn with_allowed_file_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.allowed_file_roots = roots;
        self
    }

    /// Validates that this navigation policy maintains fail-closed SSRF protection and safe
    /// `file://` root containment.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `block_private_networks` is disabled or if any
    /// entry in `allowed_file_roots` is empty, contains NUL bytes or `..` traversal, is a
    /// symbolic link or non-directory, targets a UNC/device namespace, or points to a broad
    /// filesystem root (`/`, drive root, or home directory).
    pub fn validate(&self) -> Result<(), CoreError> {
        if !self.block_private_networks {
            return Err(CoreError::ConfigError(
                "navigation.block_private_networks cannot be disabled via configuration".to_owned(),
            ));
        }

        for root in &self.allowed_file_roots {
            validate_allowed_file_root(root)?;
        }

        Ok(())
    }

    /// Validates and normalizes a candidate navigation URL against this policy.
    ///
    /// Error messages intentionally omit the raw URL to avoid leaking sensitive internal targets
    /// or credentials into logs.
    pub fn validate_url(&self, raw: &str) -> Result<ValidatedUrl, CoreError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CoreError::NavigationBlocked(
                "URL must not be empty".to_owned(),
            ));
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(CoreError::NavigationBlocked(
                "URL must not contain control characters or whitespace".to_owned(),
            ));
        }

        if trimmed.eq_ignore_ascii_case("about:blank") {
            if self.allow_about_blank {
                return Ok(ValidatedUrl("about:blank".to_owned()));
            }
            return Err(CoreError::NavigationBlocked(
                "about:blank navigation is disabled by policy".to_owned(),
            ));
        }

        let Some((scheme_raw, after_scheme)) = trimmed.split_once(':') else {
            return Err(CoreError::NavigationBlocked(
                "URL is missing a scheme".to_owned(),
            ));
        };
        let scheme = scheme_raw.to_ascii_lowercase();

        if scheme == "file" {
            return validate_file_url(&self.allowed_file_roots, after_scheme);
        }

        // Only `http` and `https` are supported as external network schemes; fail closed on
        // `javascript:`, `data:`, `ftp:`, etc.
        if (scheme != "http" && scheme != "https")
            || !self
                .allowed_schemes
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&scheme))
        {
            return Err(CoreError::NavigationBlocked(
                "URL uses a disallowed scheme".to_owned(),
            ));
        }

        let Some(rest) = after_scheme.strip_prefix("//") else {
            return Err(CoreError::NavigationBlocked(
                "URL is missing authority separator".to_owned(),
            ));
        };

        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.is_empty() {
            return Err(CoreError::NavigationBlocked(
                "URL is missing a host".to_owned(),
            ));
        }
        if authority.contains('\\') {
            return Err(CoreError::NavigationBlocked(
                "URL authority contains invalid characters".to_owned(),
            ));
        }
        if authority.contains('@') {
            return Err(CoreError::NavigationBlocked(
                "URL authority must not contain userinfo".to_owned(),
            ));
        }

        if let Some(after_open) = authority.strip_prefix('[') {
            let Some((ipv6_str, remainder)) = after_open.split_once(']') else {
                return Err(CoreError::NavigationBlocked(
                    "URL has an unterminated IPv6 literal".to_owned(),
                ));
            };
            if !remainder.is_empty() {
                let Some(port_str) = remainder.strip_prefix(':') else {
                    return Err(CoreError::NavigationBlocked(
                        "URL has an invalid IPv6 host/port separator".to_owned(),
                    ));
                };
                if port_str.is_empty()
                    || !port_str.bytes().all(|b| b.is_ascii_digit())
                    || port_str.parse::<u16>().is_err()
                {
                    return Err(CoreError::NavigationBlocked(
                        "URL has an invalid port".to_owned(),
                    ));
                }
            }
            if ipv6_str.contains('%') {
                return Err(CoreError::NavigationBlocked(
                    "URL uses a zone-scoped IPv6 address".to_owned(),
                ));
            }
            let ip = ipv6_str.parse::<Ipv6Addr>().map_err(|_| {
                CoreError::NavigationBlocked("URL has an invalid IPv6 address".to_owned())
            })?;
            self.validate_resolved_ip(&IpAddr::V6(ip))?;
            return Ok(ValidatedUrl(trimmed.to_owned()));
        }

        let host = match authority.rsplit_once(':') {
            Some((h, port_str)) => {
                if port_str.is_empty()
                    || !port_str.bytes().all(|b| b.is_ascii_digit())
                    || port_str.parse::<u16>().is_err()
                {
                    return Err(CoreError::NavigationBlocked(
                        "URL has an invalid port or unbracketed IPv6 host".to_owned(),
                    ));
                }
                h
            }
            None => authority,
        };

        if host.is_empty() || host.contains([':', '[', ']', '%']) {
            return Err(CoreError::NavigationBlocked(
                "URL has an invalid host".to_owned(),
            ));
        }

        let normalized = host.to_ascii_lowercase();
        let normalized = normalized.trim_end_matches('.');
        if normalized.is_empty() {
            return Err(CoreError::NavigationBlocked(
                "URL has an empty host".to_owned(),
            ));
        }

        if self.block_private_networks && is_forbidden_hostname(normalized) {
            return Err(CoreError::NavigationBlocked(
                "URL targets a forbidden internal or loopback hostname".to_owned(),
            ));
        }

        if let Ok(ipv4) = normalized.parse::<Ipv4Addr>() {
            self.validate_resolved_ip(&IpAddr::V4(ipv4))?;
            return Ok(ValidatedUrl(trimmed.to_owned()));
        }

        if normalized.split('.').any(str::is_empty) {
            return Err(CoreError::NavigationBlocked(
                "URL contains an empty domain label".to_owned(),
            ));
        }

        // Reject non-canonical numeric IPv4 representations (decimal, octal, hex, or shorthand
        // forms like 127.1, 0177.0.0.1, 0x7f000001, or 2130706433). Valid public DNS TLDs
        // never begin with an ASCII digit.
        if normalized.rsplit('.').next().is_some_and(|last_label| {
            last_label
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_digit())
        }) {
            return Err(CoreError::NavigationBlocked(
                "URL uses a non-canonical numeric host".to_owned(),
            ));
        }

        Ok(ValidatedUrl(trimmed.to_owned()))
    }

    /// Validates a resolved socket [`IpAddr`] against the private/loopback/metadata blocklist.
    pub fn validate_resolved_ip(&self, ip: &IpAddr) -> Result<(), CoreError> {
        if !self.block_private_networks {
            return Ok(());
        }
        let forbidden = match ip {
            IpAddr::V4(v4) => is_forbidden_ipv4(*v4),
            IpAddr::V6(v6) => is_forbidden_ipv6(*v6),
        };
        if forbidden {
            return Err(CoreError::NavigationBlocked(
                "URL targets a forbidden private, loopback, or link-local IP address".to_owned(),
            ));
        }
        Ok(())
    }
}

impl UrlPolicy for NavigationPolicy {
    fn validate_url(&self, raw: &str) -> Result<ValidatedUrl, CoreError> {
        Self::validate_url(self, raw)
    }

    fn validate_resolved_ip(&self, ip: &IpAddr) -> Result<(), CoreError> {
        Self::validate_resolved_ip(self, ip)
    }
}
