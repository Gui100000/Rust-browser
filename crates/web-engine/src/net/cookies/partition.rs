//! Partition key, `SameSite`, and `StoredCookie` domain types for the RFC 6265bis [`super::CookieJar`].

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::super::HttpMethod;
use super::super::url_util::{HttpScheme, ParsedHttpUrl};
use super::matching::{domain_matches_normalized, path_matches, site_registrable_domain};

/// Default cookie partition identifier used by legacy unpartitioned callers.
pub const DEFAULT_COOKIE_PARTITION_ID: &str = "default";

/// Partition key scoping cookies to a logical tab/actor partition and optional top-level site
/// (RFC 6265bis CHIPS).
///
/// [`fmt::Debug`] redacts `partition_id` so internal partition identifiers are never leaked into
/// debug logs, audit trails, or UI strings.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CookiePartitionKey {
    /// Logical browser tab or actor cookie partition identifier.
    pub partition_id: String,
    /// Optional canonical schemeful top-level site (e.g. `"https://site-a.example"`) for CHIPS
    /// `Partitioned` cookies, or `None` for unpartitioned cookies within `partition_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_level_site: Option<String>,
}

impl Default for CookiePartitionKey {
    fn default() -> Self {
        Self {
            partition_id: DEFAULT_COOKIE_PARTITION_ID.to_owned(),
            top_level_site: None,
        }
    }
}

impl fmt::Debug for CookiePartitionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookiePartitionKey")
            .field("partition_id", &"[REDACTED]")
            .field("has_top_level_site", &self.top_level_site.is_some())
            .finish()
    }
}

impl CookiePartitionKey {
    /// Creates an unpartitioned [`CookiePartitionKey`] scoped to `partition_id`.
    ///
    /// Empty or whitespace-only identifiers fall back to [`DEFAULT_COOKIE_PARTITION_ID`].
    #[must_use]
    pub fn new(partition_id: impl Into<String>) -> Self {
        Self {
            partition_id: normalize_partition_id(partition_id.into()),
            top_level_site: None,
        }
    }

    /// Attaches an optional normalized top-level site for RFC 6265bis CHIPS isolation.
    #[must_use]
    pub fn with_top_level_site(mut self, top_level_site: Option<String>) -> Self {
        self.top_level_site = top_level_site.and_then(|s| canonical_top_level_site(&s));
        self
    }

    /// Returns a copy of this partition key with `top_level_site` cleared.
    #[must_use]
    pub fn unpartitioned(&self) -> Self {
        Self {
            partition_id: normalize_partition_id(self.partition_id.clone()),
            top_level_site: None,
        }
    }
}

pub(super) fn normalize_partition_id(raw: String) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        DEFAULT_COOKIE_PARTITION_ID.to_owned()
    } else if trimmed.len() == raw.len() {
        raw
    } else {
        trimmed.to_owned()
    }
}

/// Computes the canonical schemeful site string (`scheme://registrable-domain`) for `url`.
pub(crate) fn schemeful_site_for_url(url: &ParsedHttpUrl) -> String {
    let host_lower = url.host.to_ascii_lowercase();
    let host_is_ip = url.is_ipv6_literal || host_lower.parse::<IpAddr>().is_ok();
    let site_host = site_registrable_domain(&host_lower, host_is_ip);
    if url.is_ipv6_literal {
        format!("{}://[{site_host}]", url.scheme.as_str())
    } else {
        format!("{}://{site_host}", url.scheme.as_str())
    }
}

/// Normalizes a raw top-level site URL or site identifier into a canonical lowercase key.
pub(crate) fn canonical_top_level_site(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(parsed) = ParsedHttpUrl::parse(trimmed) {
        return Some(schemeful_site_for_url(&parsed));
    }
    Some(trimmed.to_ascii_lowercase())
}

/// RFC 6265bis `SameSite` cookie enforcement policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SameSite {
    /// Never sent on cross-site requests or cross-origin redirects.
    Strict,
    /// Sent on same-site requests and top-level safe (`GET`/`HEAD`) cross-site navigations.
    #[default]
    Lax,
    /// Sent on cross-site requests only when `Secure` is also set (HTTPS-only).
    None,
}

/// A parsed, RFC 6265bis-scoped cookie stored inside a [`super::CookieJar`].
///
/// [`fmt::Debug`] redacts `value` and `partition_key` so raw cookie secrets and internal
/// partition identifiers are never leaked into logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCookie {
    /// Cookie name.
    pub name: String,
    /// Cookie value.
    pub value: String,
    /// Lowercase normalized domain scope (without leading `.`).
    pub domain: String,
    /// `true` when no `Domain` attribute was specified (host-only exact match).
    pub host_only: bool,
    /// Normalized path scope (always starts with `/`).
    pub path: String,
    /// `true` when the cookie must only be transmitted over `https://`.
    pub secure: bool,
    /// `true` when the cookie must be hidden from non-HTTP APIs (such as JavaScript `document.cookie`).
    pub http_only: bool,
    /// `SameSite` attribute (`Strict`, `Lax`, or `None`).
    pub same_site: SameSite,
    /// Optional expiration timestamp as seconds since Unix epoch (`None` = session cookie).
    pub expires_epoch_secs: Option<i64>,
    /// Partition key isolating this cookie by tab/actor partition and optional top-level site.
    #[serde(default)]
    pub partition_key: CookiePartitionKey,
    /// `true` when the RFC 6265bis CHIPS `Partitioned` attribute was set.
    #[serde(default)]
    pub partitioned: bool,
}

impl fmt::Debug for StoredCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCookie")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("host_only", &self.host_only)
            .field("path", &self.path)
            .field("secure", &self.secure)
            .field("http_only", &self.http_only)
            .field("same_site", &self.same_site)
            .field("expires_epoch_secs", &self.expires_epoch_secs)
            .field("partition_key", &self.partition_key)
            .field("partitioned", &self.partitioned)
            .finish()
    }
}

/// Pre-normalized request context computed once per cookie lookup so per-cookie matching
/// performs zero heap allocations and avoids repeating IP/public-suffix checks.
pub(super) struct NormalizedRequest<'a> {
    pub(super) scheme: HttpScheme,
    pub(super) host_lower: &'a str,
    pub(super) host_is_ip: bool,
    pub(super) path: &'a str,
    pub(super) method: HttpMethod,
    pub(super) is_cross_site: bool,
    pub(super) now_epoch_secs: i64,
}

impl StoredCookie {
    /// Returns `true` if this cookie has expired at `now_epoch_secs`.
    #[must_use]
    pub const fn is_expired(&self, now_epoch_secs: i64) -> bool {
        match self.expires_epoch_secs {
            Some(exp) => exp <= now_epoch_secs,
            None => false,
        }
    }

    /// Returns `true` if this cookie matches `req` under RFC 6265 domain, path, `Secure`, and
    /// `SameSite` rules without allocating or re-validating stored domains.
    pub(super) fn matches_request(&self, req: &NormalizedRequest<'_>) -> bool {
        if self.is_expired(req.now_epoch_secs) {
            return false;
        }
        if self.secure && req.scheme != HttpScheme::Https {
            return false;
        }
        if !domain_matches_normalized(req.host_lower, req.host_is_ip, &self.domain, self.host_only)
        {
            return false;
        }
        if !path_matches(req.path, &self.path) {
            return false;
        }
        if req.is_cross_site {
            match self.same_site {
                SameSite::Strict => return false,
                SameSite::Lax => {
                    if !matches!(req.method, HttpMethod::Get | HttpMethod::Head) {
                        return false;
                    }
                }
                SameSite::None => {
                    if !self.secure {
                        return false;
                    }
                }
            }
        }
        true
    }
}
