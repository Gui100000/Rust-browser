//! Centralized Pure-Rust URL and SSRF navigation security policy.
//!
//! Enforces scheme allowlists, hostname/IP SSRF blocking (loopback, RFC1918, link-local/metadata,
//! CGNAT, ULA, IPv4-mapped IPv6, and non-canonical numeric IPv4 forms), optional canonicalized
//! `file://` root containment, and a resolved-IP validation hook for Phase 2+ network fetchers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

fn default_allowed_schemes() -> Vec<String> {
    vec!["https".to_owned(), "http".to_owned()]
}

const fn default_true() -> bool {
    true
}

/// Normalized URL that has passed [`NavigationPolicy`] validation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ValidatedUrl(String);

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
            return self.validate_file_url(after_scheme);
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
        if normalized
            .rsplit('.')
            .next()
            .is_some_and(|last_label| last_label.bytes().next().is_some_and(|b| b.is_ascii_digit()))
        {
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

    fn validate_file_url(&self, after_scheme: &str) -> Result<ValidatedUrl, CoreError> {
        if self.allowed_file_roots.is_empty() {
            return Err(CoreError::NavigationBlocked(
                "file:// navigation is disabled by policy".to_owned(),
            ));
        }
        let Some(path_part) = after_scheme.strip_prefix("//") else {
            return Err(CoreError::NavigationBlocked(
                "file:// URL must use standard file:///path syntax".to_owned(),
            ));
        };
        if !path_part.starts_with('/') {
            return Err(CoreError::NavigationBlocked(
                "file:// URL must not specify a remote host".to_owned(),
            ));
        }
        if path_part.contains(['?', '#', '\\', '\0']) {
            return Err(CoreError::NavigationBlocked(
                "file:// URL contains invalid path characters".to_owned(),
            ));
        }

        let canonical_target = std::fs::canonicalize(Path::new(path_part)).map_err(|_| {
            CoreError::NavigationBlocked(
                "file:// target does not exist or cannot be canonicalized".to_owned(),
            )
        })?;

        let contained = self.allowed_file_roots.iter().any(|root| {
            std::fs::canonicalize(root)
                .is_ok_and(|canonical_root| canonical_target.starts_with(&canonical_root))
        });

        if !contained {
            return Err(CoreError::NavigationBlocked(
                "file:// target escapes allowlisted directories".to_owned(),
            ));
        }

        Ok(ValidatedUrl(format!("file://{}", canonical_target.display())))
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

/// Returns `true` if `normalized` (lowercase, trailing dot stripped) is a forbidden local/internal hostname.
fn is_forbidden_hostname(normalized: &str) -> bool {
    normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized == "local"
        || normalized.ends_with(".local")
        || normalized == "internal"
        || normalized.ends_with(".internal")
        || normalized == "ip6-localhost"
        || normalized == "ip6-loopback"
}

/// Returns `true` if an IPv4 address targets loopback, private, link-local, or otherwise non-public space.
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

/// Returns `true` if an IPv6 address targets loopback, link-local, unique-local, multicast,
/// unspecified, or a forbidden IPv4-mapped/IPv4-compatible address.
pub(crate) fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    let first_segment = ip.segments()[0];
    let is_unique_local = (first_segment & 0xfe00) == 0xfc00;
    let is_link_local = (first_segment & 0xffc0) == 0xfe80;

    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    if let Some(v4) = ip.to_ipv4() {
        return is_forbidden_ipv4(v4);
    }

    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_unique_local
        || is_link_local
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_allows_public_http_https_and_about_blank() {
        let policy = NavigationPolicy::default();

        assert_eq!(
            policy.validate_url("about:blank").unwrap().as_str(),
            "about:blank"
        );
        assert_eq!(
            policy.validate_url("  ABOUT:BLANK  ").unwrap().as_str(),
            "about:blank"
        );

        for url in [
            "https://example.org",
            "http://example.org/path?query=1#frag",
            "HTTPS://www.rust-lang.org:443/tools/install",
            "https://93.184.216.34/",
            "https://[2606:2800:220:1:248:1893:25c8:1946]/",
            "https://[::ffff:93.184.216.34]/",
        ] {
            assert!(
                policy.validate_url(url).is_ok(),
                "expected public URL '{url}' to be allowed"
            );
        }
    }

    #[test]
    fn default_policy_blocks_ssrf_private_networks_and_dangerous_schemes() {
        let policy = NavigationPolicy::default();

        let forbidden = [
            "",
            "   ",
            "file:///etc/passwd",
            "file:///tmp/ssrf-marker",
            "FILE:///etc/passwd",
            "javascript:void(0)",
            "JavaScript:alert(1)",
            "data:text/html,test",
            "data:text/html,<script>alert(1)</script>",
            "ftp://example.org/file",
            "http://localhost/admin",
            "http://sub.localhost/",
            "http://printer.local/",
            "http://metadata.google.internal/",
            "http://ip6-localhost/",
            "http://127.0.0.1/",
            "http://127.0.0.1:1/ssrf-marker",
            "http://169.254.169.254/ssrf-marker",
            "http://10.0.0.1/ssrf-marker",
            "http://172.16.0.1/",
            "http://172.31.255.254/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://0.0.0.0/",
            "http://[::1]/ssrf-marker",
            "http://[::]/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[::ffff:192.168.1.1]/",
            "http://[::127.0.0.1]/",
            "http://example.com@127.0.0.1/",
            "http://user:pass@example.org/",
            "http://127.0.0.1\\@example.com/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "https://example.org/has space",
            "https://example.org\r\nX-Injected: 1",
        ];

        for url in forbidden {
            let err = policy
                .validate_url(url)
                .expect_err(&format!("expected '{url}' to be blocked"));
            assert!(
                matches!(err, CoreError::NavigationBlocked(_)),
                "expected NavigationBlocked for '{url}', got {err:?}"
            );
            // Ensure sensitive URL payloads are not echoed in the error message.
            let msg = err.to_string();
            assert!(
                !msg.contains("169.254.169.254") && !msg.contains("user:pass"),
                "error message must not leak sensitive internal URLs or credentials: {msg}"
            );
        }
    }

    #[test]
    fn resolved_ip_hook_blocks_private_and_allows_public_ips() {
        let policy = NavigationPolicy::default();

        for blocked_ip in [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6("fc00::1".parse().unwrap()),
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
            IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()),
        ] {
            assert!(
                matches!(
                    policy.validate_resolved_ip(&blocked_ip),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "expected resolved IP {blocked_ip} to be blocked"
            );
        }

        for allowed_ip in [
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V6("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()),
            IpAddr::V6("::ffff:93.184.216.34".parse().unwrap()),
        ] {
            assert!(
                policy.validate_resolved_ip(&allowed_ip).is_ok(),
                "expected public IP {allowed_ip} to be allowed"
            );
        }
    }

    #[test]
    fn allowlisted_file_roots_enforce_canonical_containment_and_block_traversal() {
        let base = std::env::temp_dir().join(format!(
            "rust_browser_url_policy_test_{}",
            std::process::id()
        ));
        let allowed_dir = base.join("allowed");
        let outside_dir = base.join("outside");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");
        std::fs::create_dir_all(&outside_dir).expect("create outside dir");

        let allowed_file = allowed_dir.join("index.html");
        let outside_file = outside_dir.join("secret.txt");
        std::fs::write(&allowed_file, "<h1>Safe</h1>").expect("write allowed file");
        std::fs::write(&outside_file, "secret").expect("write outside file");

        let policy = NavigationPolicy::default().with_allowed_file_roots(vec![allowed_dir.clone()]);

        // Direct file inside allowlisted root succeeds
        let ok_url = format!("file://{}", allowed_file.display());
        assert!(policy.validate_url(&ok_url).is_ok());

        // Path traversal escaping allowlisted root is blocked
        let traversal_url = format!(
            "file://{}/../outside/secret.txt",
            allowed_dir.display()
        );
        assert!(matches!(
            policy.validate_url(&traversal_url),
            Err(CoreError::NavigationBlocked(_))
        ));

        // Direct outside file is blocked
        let outside_url = format!("file://{}", outside_file.display());
        assert!(matches!(
            policy.validate_url(&outside_url),
            Err(CoreError::NavigationBlocked(_))
        ));

        // Remote host in file:// authority is blocked
        assert!(matches!(
            policy.validate_url("file://evil.example/etc/passwd"),
            Err(CoreError::NavigationBlocked(_))
        ));

        // Symlink inside allowlisted root pointing outside is blocked
        #[cfg(unix)]
        {
            let link_path = allowed_dir.join("escape_link.html");
            std::os::unix::fs::symlink(&outside_file, &link_path).expect("create symlink");
            let symlink_url = format!("file://{}", link_path.display());
            assert!(matches!(
                policy.validate_url(&symlink_url),
                Err(CoreError::NavigationBlocked(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
