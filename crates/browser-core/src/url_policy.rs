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
    fn ipv6_transition_and_special_purpose_prefixes_are_blocked_while_public_unicast_is_allowed() {
        let policy = NavigationPolicy::default();

        let blocked_urls = [
            // RFC 6052 well-known NAT64 (64:ff9b::/96) embedding forbidden IPv4
            "http://[64:ff9b::127.0.0.1]/ssrf-marker",
            "http://[64:ff9b::169.254.169.254]/ssrf-marker",
            "http://[64:ff9b::10.0.0.1]/ssrf-marker",
            "http://[64:ff9b::100.64.0.1]/ssrf-marker",
            // RFC 8215 local-use NAT64 (64:ff9b:1::/48) blocked unconditionally
            "http://[64:ff9b:1::127.0.0.1]/ssrf-marker",
            "http://[64:ff9b:1::93.184.216.34]/ssrf-marker",
            // RFC 2765 SIIT IPv4-translated (::ffff:0:0:0/96) embedding forbidden IPv4
            "http://[::ffff:0:127.0.0.1]/ssrf-marker",
            "http://[::ffff:0:169.254.169.254]/ssrf-marker",
            // RFC 3056 6to4 (2002::/16) embedding forbidden IPv4
            "http://[2002:7f00:0001::1]/ssrf-marker",
            "http://[2002:a9fe:a9fe::1]/ssrf-marker",
            "http://[2002:0a00:0001::1]/ssrf-marker",
            // RFC 4380 Teredo (2001::/32) blocked unconditionally
            "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/ssrf-marker",
            // Non-globally-routable special-purpose ranges
            "http://[100::1]/ssrf-marker",
            "http://[2001:db8::1]/ssrf-marker",
            "http://[2001:2::1]/ssrf-marker",
            "http://[fec0::1]/ssrf-marker",
            "http://[feff::1]/ssrf-marker",
        ];

        for url in blocked_urls {
            let err = policy
                .validate_url(url)
                .expect_err(&format!("expected '{url}' to be blocked"));
            assert!(
                matches!(err, CoreError::NavigationBlocked(_)),
                "expected NavigationBlocked for '{url}', got {err:?}"
            );
            let msg = err.to_string();
            assert!(
                !msg.contains("ssrf-marker") && !msg.contains("64:ff9b"),
                "error message must not leak raw URL: {msg}"
            );
        }

        let blocked_ips = [
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::127.0.0.1",
            "64:ff9b:1::93.184.216.34",
            "::ffff:0:127.0.0.1",
            "::ffff:0:169.254.169.254",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "100::1",
            "2001:db8::1",
            "2001:2::1",
            "fec0::1",
            "feff::1",
        ];

        for ip_str in blocked_ips {
            let ip: IpAddr = IpAddr::V6(ip_str.parse().unwrap());
            assert!(
                matches!(
                    policy.validate_resolved_ip(&ip),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "expected resolved IPv6 {ip_str} to be blocked"
            );
        }

        // Public global unicast IPv6 and public IPv4-embedding transition addresses remain allowed.
        let allowed_urls = [
            "https://[2606:2800:220:1:248:1893:25c8:1946]/",
            "https://[2001:4860:4860::8888]/",
            "https://[64:ff9b::93.184.216.34]/",
            "https://[::ffff:0:93.184.216.34]/",
            "https://[2002:5db8:d822::1]/",
        ];

        for url in allowed_urls {
            assert!(
                policy.validate_url(url).is_ok(),
                "expected public IPv6 URL '{url}' to be allowed"
            );
        }

        for ip_str in [
            "2606:2800:220:1:248:1893:25c8:1946",
            "2001:4860:4860::8888",
            "64:ff9b::93.184.216.34",
            "::ffff:0:93.184.216.34",
            "2002:5db8:d822::1",
        ] {
            let ip: IpAddr = IpAddr::V6(ip_str.parse().unwrap());
            assert!(
                policy.validate_resolved_ip(&ip).is_ok(),
                "expected public IPv6 {ip_str} to be allowed"
            );
        }
    }

    fn path_to_file_url(path: &Path) -> String {
        let raw = path.to_string_lossy();
        let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        let normalized = trimmed.replace('\\', "/");
        if normalized.starts_with('/') {
            format!("file://{normalized}")
        } else {
            format!("file:///{normalized}")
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

        // Direct file inside allowlisted root succeeds and produces an idempotent file:/// URL
        let ok_url = path_to_file_url(&allowed_file);
        let validated = policy
            .validate_url(&ok_url)
            .expect("expected allowlisted file URL to succeed");
        assert!(validated.as_str().starts_with("file:///"));
        assert_eq!(
            policy
                .validate_url(validated.as_str())
                .expect("validated file URL should be idempotent"),
            validated
        );

        // RFC 8089 file://localhost/... for an allowlisted local file succeeds
        let localhost_url = ok_url.replacen("file:///", "file://localhost/", 1);
        assert!(policy.validate_url(&localhost_url).is_ok());

        // Path traversal escaping allowlisted root is blocked
        let traversal_url = format!("{}/../outside/secret.txt", path_to_file_url(&allowed_dir));
        assert!(matches!(
            policy.validate_url(&traversal_url),
            Err(CoreError::NavigationBlocked(_))
        ));

        // Direct outside file is blocked
        let outside_url = path_to_file_url(&outside_file);
        assert!(matches!(
            policy.validate_url(&outside_url),
            Err(CoreError::NavigationBlocked(_))
        ));

        // Remote host, UNC network shares, and non-localhost authorities are blocked
        for blocked in [
            "file://evil.example/etc/passwd",
            "file://server/share/index.html",
            "file:////server/share/index.html",
            "file://localhost//server/share/index.html",
            "file://localhost:80/etc/passwd",
            "file://127.0.0.1/etc/passwd",
        ] {
            assert!(
                matches!(
                    policy.validate_url(blocked),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "expected '{blocked}' to be blocked"
            );
        }

        // Symlink inside allowlisted root pointing outside is blocked
        #[cfg(unix)]
        {
            let link_path = allowed_dir.join("escape_link.html");
            std::os::unix::fs::symlink(&outside_file, &link_path).expect("create symlink");
            let symlink_url = path_to_file_url(&link_path);
            assert!(matches!(
                policy.validate_url(&symlink_url),
                Err(CoreError::NavigationBlocked(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn windows_file_url_parsing_normalizes_drive_paths_and_rejects_unc_or_malformed() {
        // Valid RFC 8089 Windows drive-letter file:// URLs
        assert_eq!(
            parse_file_url_path("///C:/Users/alice/index.html", true).unwrap(),
            r"C:\Users\alice\index.html"
        );
        assert_eq!(
            parse_file_url_path("///c:/Users/alice/index.html", true).unwrap(),
            r"c:\Users\alice\index.html"
        );
        assert_eq!(
            parse_file_url_path("//localhost/C:/Users/alice/index.html", true).unwrap(),
            r"C:\Users\alice\index.html"
        );
        assert_eq!(
            parse_file_url_path("//LOCALHOST/D:/docs/readme.md", true).unwrap(),
            r"D:\docs\readme.md"
        );
        assert_eq!(parse_file_url_path("///C:/", true).unwrap(), r"C:\");

        // Rejected UNC shares, non-localhost authorities, drive-relative paths, ADS, and backslashes
        for rejected in [
            "//server/share/file.txt",
            "////server/share/file.txt",
            "//localhost//server/share/file.txt",
            "////?/C:/Windows/win.ini",
            "////./PhysicalDrive0",
            "//127.0.0.1/C:/file.txt",
            "//localhost:80/C:/file.txt",
            "//localhost",
            "/C:/Users/alice/index.html",
            "///C:relative/file.txt",
            "///C:",
            "///1:/Users/alice/index.html",
            "///Windows/System32/cmd.exe",
            "///C:/allowed/index.html:Zone.Identifier",
            r"///C:\Users\alice\index.html",
            "///C:/allowed/index.html?query=1",
            "///C:/allowed/index.html#frag",
            "///C:/allowed/index.html\0",
        ] {
            assert!(
                matches!(
                    parse_file_url_path(rejected, true),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "expected Windows file URL suffix '{rejected}' to be rejected"
            );
        }
    }

    #[test]
    fn windows_verbatim_prefix_normalization_and_url_formatting() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Users\alice\index.html").unwrap(),
            r"C:\Users\alice\index.html"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"C:\Users\alice\index.html").unwrap(),
            r"C:\Users\alice\index.html"
        );
        assert_eq!(
            format_canonical_file_url(Path::new(r"\\?\C:\Users\alice\index.html"), true).unwrap(),
            "file:///C:/Users/alice/index.html"
        );
        assert_eq!(
            format_canonical_file_url(Path::new("/tmp/allowed/index.html"), false).unwrap(),
            "file:///tmp/allowed/index.html"
        );

        for rejected in [
            r"\\?\UNC\server\share\secret.txt",
            r"\\?\unc\server\share\secret.txt",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\file.txt",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\file.txt",
            r"\\.\PhysicalDrive0",
            r"\\server\share\secret.txt",
            "//server/share/secret.txt",
        ] {
            assert!(
                matches!(
                    strip_windows_verbatim_prefix(rejected),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "expected Windows canonical path '{rejected}' to be rejected"
            );
        }
    }

    #[test]
    fn navigation_policy_block_https_downgrades_defaults_true_and_is_toml_backwards_compatible() {
        let default_policy = NavigationPolicy::default();
        assert!(default_policy.block_https_downgrades);

        // Legacy TOML omitting `block_https_downgrades` must deserialize with fail-closed `true`.
        let legacy_toml = r#"
allowed_schemes = ["https"]
allow_about_blank = false
block_private_networks = true
"#;
        let parsed: NavigationPolicy =
            toml::from_str(legacy_toml).expect("legacy NavigationPolicy TOML must deserialize");
        assert_eq!(parsed.allowed_schemes, vec!["https".to_owned()]);
        assert!(!parsed.allow_about_blank);
        assert!(parsed.block_private_networks);
        assert!(parsed.block_https_downgrades);

        let opt_out_toml = "block_https_downgrades = false\n";
        let opt_out: NavigationPolicy =
            toml::from_str(opt_out_toml).expect("explicit opt-out TOML must deserialize");
        assert!(!opt_out.block_https_downgrades);
    }

    #[test]
    fn navigation_policy_validate_rejects_disabled_ssrf_and_unsafe_file_roots() {
        let disabled_ssrf = NavigationPolicy {
            block_private_networks: false,
            ..NavigationPolicy::default()
        };
        let err = disabled_ssrf
            .validate()
            .expect_err("block_private_networks=false must fail validation");
        assert!(matches!(err, CoreError::ConfigError(_)));

        let mut invalid_roots: Vec<PathBuf> = vec![
            PathBuf::from(""),
            PathBuf::from("   "),
            PathBuf::from("/"),
            PathBuf::from("///"),
            PathBuf::from("/."),
            PathBuf::from("~"),
            PathBuf::from("~/"),
            PathBuf::from("C:"),
            PathBuf::from("C:/"),
            PathBuf::from(r"C:\"),
            PathBuf::from(r"\\?\C:\"),
            PathBuf::from(r"\\server\share\docs"),
            PathBuf::from("//server/share/docs"),
            PathBuf::from("/opt/docs/../etc"),
            PathBuf::from("../secret"),
            PathBuf::from("/opt/safe\0hidden"),
        ];
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            invalid_roots.push(PathBuf::from(home));
        }

        for root in invalid_roots {
            let policy = NavigationPolicy::default().with_allowed_file_roots(vec![root.clone()]);
            let err = policy.validate().expect_err(&format!(
                "expected root '{}' to be rejected",
                root.display()
            ));
            assert!(matches!(err, CoreError::ConfigError(_)));
            // Error messages must be redacted and not echo raw paths.
            let msg = err.to_string();
            assert!(
                !msg.contains("secret") && !msg.contains("hidden") && !msg.contains("server"),
                "error message must not echo raw path: {msg}"
            );
        }

        // Directly constructed NavigationPolicy with root `/` must also refuse file:// access.
        let root_policy =
            NavigationPolicy::default().with_allowed_file_roots(vec![PathBuf::from("/")]);
        let base = std::env::temp_dir().join(format!(
            "rust_browser_root_bypass_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create temp dir");
        let probe_file = base.join("probe.txt");
        std::fs::write(&probe_file, "probe").expect("write probe file");
        let probe_url = path_to_file_url(&probe_file);
        assert!(matches!(
            root_policy.validate_url(&probe_url),
            Err(CoreError::NavigationBlocked(_))
        ));

        // Regular file (non-directory) and symlink roots are rejected.
        let file_root_policy =
            NavigationPolicy::default().with_allowed_file_roots(vec![probe_file.clone()]);
        assert!(matches!(
            file_root_policy.validate(),
            Err(CoreError::ConfigError(_))
        ));

        #[cfg(unix)]
        {
            let target_dir = base.join("real_dir");
            let link_dir = base.join("symlink_dir");
            std::fs::create_dir_all(&target_dir).expect("create target dir");
            std::os::unix::fs::symlink(&target_dir, &link_dir).expect("create dir symlink");
            let symlink_policy =
                NavigationPolicy::default().with_allowed_file_roots(vec![link_dir.clone()]);
            assert!(matches!(
                symlink_policy.validate(),
                Err(CoreError::ConfigError(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
