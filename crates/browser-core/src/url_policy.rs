//! Centralized Pure-Rust URL and SSRF navigation security policy.
//!
//! Enforces scheme allowlists, hostname/IP SSRF blocking (loopback, RFC1918, link-local/metadata,
//! CGNAT, ULA, IPv4-mapped IPv6, and non-canonical numeric IPv4 forms), optional canonicalized
//! `file://` root containment, and a resolved-IP validation hook for Phase 2+ network fetchers.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};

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

    fn validate_file_url(&self, after_scheme: &str) -> Result<ValidatedUrl, CoreError> {
        if self.allowed_file_roots.is_empty() {
            return Err(CoreError::NavigationBlocked(
                "file:// navigation is disabled by policy".to_owned(),
            ));
        }

        let parsed_path = parse_file_url_path(after_scheme, cfg!(windows))?;
        let canonical_target = std::fs::canonicalize(Path::new(&parsed_path)).map_err(|_| {
            CoreError::NavigationBlocked(
                "file:// target does not exist or cannot be canonicalized".to_owned(),
            )
        })?;
        let normalized_target = normalize_canonical_path(&canonical_target, cfg!(windows))?;

        let contained = self.allowed_file_roots.iter().any(|root| {
            validate_allowed_file_root(root).is_ok()
                && std::fs::canonicalize(root)
                    .ok()
                    .and_then(|canonical_root| {
                        normalize_canonical_path(&canonical_root, cfg!(windows)).ok()
                    })
                    .is_some_and(|normalized_root| {
                        !is_broad_filesystem_root(&normalized_root)
                            && !is_home_directory(&normalized_root)
                            && normalized_target.starts_with(&normalized_root)
                    })
        });

        if !contained {
            return Err(CoreError::NavigationBlocked(
                "file:// target escapes allowlisted directories".to_owned(),
            ));
        }

        let canonical_url = format_canonical_file_url(&normalized_target, cfg!(windows))?;
        Ok(ValidatedUrl(canonical_url))
    }
}

/// Returns `true` if `raw` represents a Windows drive root such as `C:`, `C:/`, `C:\`, or `\\?\C:\`.
fn is_windows_drive_root_str(raw: &str) -> bool {
    let trimmed = raw.trim();
    let without_verbatim = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let stripped = without_verbatim.trim_end_matches(['/', '\\']);
    let bytes = stripped.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Returns `true` if `path` refers to a filesystem root (`/` or Windows drive root).
pub(crate) fn is_broad_filesystem_root(path: &Path) -> bool {
    if let Some(raw) = path.to_str() {
        let trimmed = raw.trim();
        if trimmed == "~" || trimmed == "~/" || trimmed == r"~\" {
            return true;
        }
        if is_windows_drive_root_str(trimmed) {
            return true;
        }
    }

    let mut has_root_or_prefix = false;
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) => has_root_or_prefix = true,
            Component::Normal(_) => has_normal = true,
            Component::CurDir | Component::ParentDir => {}
        }
    }

    has_root_or_prefix && !has_normal
}

/// Returns `true` if `raw` targets a UNC share or Windows device namespace path.
fn is_unc_or_device_path(path: &Path) -> bool {
    path.to_str().is_some_and(|raw| {
        let trimmed = raw.trim();
        trimmed.starts_with(r"\\") || trimmed.starts_with("//")
    })
}

/// Normalizes a path lexically by stripping trailing separators and `.` components for equality checks.
fn normalize_lexical_for_compare(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        if !matches!(component, Component::CurDir) {
            out.push(component.as_os_str());
        }
    }
    out
}

/// Collects candidate current-user home directory paths from standard environment variables.
fn current_user_home_dirs() -> Vec<PathBuf> {
    let mut homes = Vec::new();
    for key in ["HOME", "USERPROFILE"] {
        if let Some(val) = std::env::var_os(key)
            && !val.is_empty()
        {
            homes.push(PathBuf::from(val));
        }
    }
    if let (Some(drive), Some(home_path)) =
        (std::env::var_os("HOMEDRIVE"), std::env::var_os("HOMEPATH"))
        && !drive.is_empty()
        && !home_path.is_empty()
    {
        let mut combined = drive;
        combined.push(home_path);
        homes.push(PathBuf::from(combined));
    }
    homes
}

/// Returns `true` if `path` matches the current user's home directory (lexically or canonically).
fn is_home_directory(path: &Path) -> bool {
    let normalized = normalize_lexical_for_compare(path);
    let canonical = std::fs::canonicalize(path).ok();

    for home in current_user_home_dirs() {
        if normalize_lexical_for_compare(&home) == normalized {
            return true;
        }
        if let (Some(canon_path), Ok(canon_home)) = (&canonical, std::fs::canonicalize(&home))
            && canon_path == &canon_home
        {
            return true;
        }
    }
    false
}

/// Validates a single `navigation.allowed_file_roots` path fail-closed with redacted error messages.
pub(crate) fn validate_allowed_file_root(path: &Path) -> Result<(), CoreError> {
    if path.as_os_str().is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(CoreError::ConfigError(
            "navigation.allowed_file_roots must not contain empty paths".to_owned(),
        ));
    }

    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(CoreError::ConfigError(
            "navigation.allowed_file_roots must not contain NUL bytes".to_owned(),
        ));
    }

    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CoreError::ConfigError(
            "navigation.allowed_file_roots must not contain '..' traversal components".to_owned(),
        ));
    }

    if is_unc_or_device_path(path) {
        return Err(CoreError::ConfigError(
            "navigation.allowed_file_roots must not target UNC or device namespace paths"
                .to_owned(),
        ));
    }

    if is_broad_filesystem_root(path) || is_home_directory(path) {
        return Err(CoreError::ConfigError(
            "navigation.allowed_file_roots must not allow a filesystem root or home directory"
                .to_owned(),
        ));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(meta) = std::fs::symlink_metadata(parent)
        && meta.file_type().is_symlink()
    {
        return Err(CoreError::ConfigError(
            "navigation.allowed_file_roots parent directory must not be a symbolic link".to_owned(),
        ));
    }

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::ConfigError(
                    "navigation.allowed_file_roots must not contain symbolic links".to_owned(),
                ));
            }
            if !meta.is_dir() {
                return Err(CoreError::ConfigError(
                    "navigation.allowed_file_roots entries must reference directories".to_owned(),
                ));
            }
            if let Ok(canonical) = std::fs::canonicalize(path) {
                let normalized = normalize_canonical_path(&canonical, cfg!(windows))
                    .unwrap_or_else(|_| canonical.clone());
                if is_broad_filesystem_root(&normalized) || is_home_directory(&normalized) {
                    return Err(CoreError::ConfigError(
                        "navigation.allowed_file_roots must not resolve to a filesystem root or home directory"
                            .to_owned(),
                    ));
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => {
            return Err(CoreError::ConfigError(
                "navigation.allowed_file_roots entry could not be inspected safely".to_owned(),
            ));
        }
    }

    Ok(())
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
fn parse_file_url_path(after_scheme: &str, windows_semantics: bool) -> Result<String, CoreError> {
    let Some(rest) = after_scheme.strip_prefix("//") else {
        return Err(CoreError::NavigationBlocked(
            "file:// URL must use standard file:///path syntax".to_owned(),
        ));
    };

    let path_part = if rest.starts_with('/') {
        rest
    } else {
        let Some((authority, _)) = rest.split_once('/') else {
            return Err(CoreError::NavigationBlocked(
                "file:// URL must not specify a remote host".to_owned(),
            ));
        };
        if !authority.eq_ignore_ascii_case("localhost") {
            return Err(CoreError::NavigationBlocked(
                "file:// URL must not specify a remote host".to_owned(),
            ));
        }
        &rest[authority.len()..]
    };

    if path_part.starts_with("//") {
        return Err(CoreError::NavigationBlocked(
            "file:// URL must not target a UNC or network share path".to_owned(),
        ));
    }
    if path_part.contains(['?', '#', '\\', '\0']) {
        return Err(CoreError::NavigationBlocked(
            "file:// URL contains invalid path characters".to_owned(),
        ));
    }

    if windows_semantics {
        let stripped = path_part.strip_prefix('/').ok_or_else(|| {
            CoreError::NavigationBlocked(
                "file:// URL must use standard file:///C:/path syntax on Windows".to_owned(),
            )
        })?;
        if !is_windows_drive_prefix(stripped) {
            return Err(CoreError::NavigationBlocked(
                "file:// URL must specify an absolute Windows drive path".to_owned(),
            ));
        }
        // Reject additional colons after `<drive>:` to block NTFS Alternate Data Streams (ADS).
        if stripped[2..].contains(':') {
            return Err(CoreError::NavigationBlocked(
                "file:// URL contains invalid path characters".to_owned(),
            ));
        }
        return Ok(stripped.replace('/', "\\"));
    }

    Ok(path_part.to_owned())
}

/// Strips the Windows `\\?\` verbatim drive prefix while rejecting UNC and device namespace paths.
fn strip_windows_verbatim_prefix(path: &str) -> Result<&str, CoreError> {
    if let Some(stripped) = path.strip_prefix(r"\\?\") {
        if stripped.len() >= 4 && stripped[..4].eq_ignore_ascii_case(r"UNC\") {
            return Err(CoreError::NavigationBlocked(
                "file:// target must not resolve to a UNC network path".to_owned(),
            ));
        }
        if !is_windows_drive_prefix(stripped) {
            return Err(CoreError::NavigationBlocked(
                "file:// target must resolve to a local drive path".to_owned(),
            ));
        }
        return Ok(stripped);
    }

    if path.starts_with(r"\\") || path.starts_with("//") {
        return Err(CoreError::NavigationBlocked(
            "file:// target must not resolve to a UNC network path".to_owned(),
        ));
    }

    Ok(path)
}

/// Normalizes a canonicalized filesystem path for consistent root containment checks.
fn normalize_canonical_path(path: &Path, windows_semantics: bool) -> Result<PathBuf, CoreError> {
    if !windows_semantics {
        return Ok(path.to_path_buf());
    }
    let path_str = path.to_str().ok_or_else(|| {
        CoreError::NavigationBlocked("file:// target path is not valid UTF-8".to_owned())
    })?;
    let stripped = strip_windows_verbatim_prefix(path_str)?;
    Ok(PathBuf::from(stripped))
}

/// Formats a normalized canonical filesystem path as a valid RFC 8089 `file:///` URL.
fn format_canonical_file_url(path: &Path, windows_semantics: bool) -> Result<String, CoreError> {
    if !windows_semantics {
        return Ok(format!("file://{}", path.display()));
    }
    let path_str = path.to_str().ok_or_else(|| {
        CoreError::NavigationBlocked("file:// target path is not valid UTF-8".to_owned())
    })?;
    let stripped = strip_windows_verbatim_prefix(path_str)?;
    let normalized = stripped.replace('\\', "/");
    Ok(format!("file:///{normalized}"))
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
/// unspecified, a forbidden IPv4-embedding transition address (IPv4-mapped, IPv4-compatible,
/// RFC 6052 NAT64, RFC 8215 local-use NAT64, RFC 2765 SIIT, RFC 3056 6to4, RFC 4380 Teredo),
/// or a non-globally-routable special-purpose range (discard-only, documentation, benchmarking,
/// deprecated site-local).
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

#[cfg(test)]
#[path = "url_policy_tests.rs"]
mod tests;
