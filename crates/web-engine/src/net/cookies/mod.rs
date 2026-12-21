//! Pure-Rust in-memory RFC 6265 HTTP Cookie Jar (`crates/web-engine`).
//!
//! Enforces `Domain`, `Path`, `Secure`, `HttpOnly`, `SameSite`, `Max-Age`, and `Expires`
//! attributes with strict capacity and byte limits, zero external dependencies, and
//! `#![forbid(unsafe_code)]`.

mod matching;
mod parser;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[cfg(test)]
pub(crate) use self::matching::COMMON_MULTI_LABEL_PUBLIC_SUFFIXES;
use self::matching::{domain_matches_normalized, path_matches, request_path_only, scopes_overlap};
pub(crate) use self::matching::{registrable_domain_key, site_registrable_domain};
use self::parser::parse_set_cookie;
use super::HttpMethod;
use super::url_util::{HttpScheme, ParsedHttpUrl};

/// Default maximum number of cookies retained in a [`CookieJar`] (`1,024`).
pub const DEFAULT_MAX_COOKIES: usize = 1_024;

/// Default maximum byte length of a single `Set-Cookie` header value (`4,096` bytes per RFC 6265 §6.1).
pub const DEFAULT_MAX_COOKIE_BYTES: usize = 4_096;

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

/// A parsed, RFC 6265-scoped cookie stored inside a [`CookieJar`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
}

/// Pre-normalized request context computed once per cookie lookup so per-cookie matching
/// performs zero heap allocations and avoids repeating IP/public-suffix checks.
struct NormalizedRequest<'a> {
    scheme: HttpScheme,
    host_lower: &'a str,
    host_is_ip: bool,
    path: &'a str,
    method: HttpMethod,
    is_cross_site: bool,
    now_epoch_secs: i64,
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
    fn matches_request(&self, req: &NormalizedRequest<'_>) -> bool {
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

#[derive(Debug)]
struct JarEntry {
    seq: u64,
    cookie: StoredCookie,
}

#[derive(Debug, Default)]
struct CookieJarInner {
    buckets: BTreeMap<String, Vec<JarEntry>>,
    total_cookies: usize,
    next_seq: u64,
}

impl CookieJarInner {
    fn purge_expired_in_bucket(&mut self, bucket_key: &str, now_epoch_secs: i64) {
        let mut should_remove = false;
        if let Some(entries) = self.buckets.get_mut(bucket_key) {
            let before = entries.len();
            entries.retain(|entry| !entry.cookie.is_expired(now_epoch_secs));
            let removed = before - entries.len();
            self.total_cookies = self.total_cookies.saturating_sub(removed);
            should_remove = entries.is_empty();
        }
        if should_remove {
            self.buckets.remove(bucket_key);
        }
    }

    fn purge_expired_all(&mut self, now_epoch_secs: i64) {
        let mut removed_total = 0usize;
        self.buckets.retain(|_, entries| {
            let before = entries.len();
            entries.retain(|entry| !entry.cookie.is_expired(now_epoch_secs));
            removed_total += before - entries.len();
            !entries.is_empty()
        });
        self.total_cookies = self.total_cookies.saturating_sub(removed_total);
    }

    /// Evicts one cookie globally in deterministic FIFO order (`seq`), always preferring the
    /// oldest non-`Secure` cookie first. When `allow_evict_secure` is `false` (non-HTTPS
    /// responses), `Secure` cookies are never evicted and `false` is returned.
    fn evict_one(&mut self, allow_evict_secure: bool) -> bool {
        let mut oldest_non_secure: Option<(&str, usize, u64)> = None;
        let mut oldest_secure: Option<(&str, usize, u64)> = None;

        for (bucket_key, entries) in &self.buckets {
            for (idx, entry) in entries.iter().enumerate() {
                if !entry.cookie.secure {
                    if oldest_non_secure.is_none_or(|(_, _, best_seq)| entry.seq < best_seq) {
                        oldest_non_secure = Some((bucket_key.as_str(), idx, entry.seq));
                    }
                } else if allow_evict_secure
                    && oldest_secure.is_none_or(|(_, _, best_seq)| entry.seq < best_seq)
                {
                    oldest_secure = Some((bucket_key.as_str(), idx, entry.seq));
                }
            }
        }

        let Some((target_key, idx, _)) = oldest_non_secure.or(oldest_secure) else {
            return false;
        };
        let bucket_key = target_key.to_owned();

        let mut should_remove_bucket = false;
        if let Some(entries) = self.buckets.get_mut(&bucket_key) {
            entries.remove(idx);
            self.total_cookies = self.total_cookies.saturating_sub(1);
            should_remove_bucket = entries.is_empty();
        }
        if should_remove_bucket {
            self.buckets.remove(&bucket_key);
        }
        true
    }
}

/// Thread-safe, bounded, 100% Pure-Rust in-memory RFC 6265 HTTP [`CookieJar`].
///
/// Can be shared via `Arc<CookieJar>` and attached to [`super::PureRustHttpFetcher::with_cookie_jar`].
#[derive(Debug)]
pub struct CookieJar {
    inner: Mutex<CookieJarInner>,
    max_cookies: usize,
    max_cookie_bytes: usize,
}

impl Default for CookieJar {
    fn default() -> Self {
        Self::new()
    }
}

impl CookieJar {
    /// Creates an empty [`CookieJar`] with default bounds (`1,024` cookies, `4,096` bytes each).
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(CookieJarInner::default()),
            max_cookies: DEFAULT_MAX_COOKIES,
            max_cookie_bytes: DEFAULT_MAX_COOKIE_BYTES,
        }
    }

    /// Configures the maximum number of cookies stored in the jar.
    #[must_use]
    pub const fn with_max_cookies(mut self, max_cookies: usize) -> Self {
        self.max_cookies = max_cookies;
        self
    }

    /// Returns the number of currently stored cookies.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.total_cookies).unwrap_or(0)
    }

    /// Returns `true` when the jar contains no cookies.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes all cookies from the jar.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.buckets.clear();
            guard.total_cookies = 0;
        }
    }

    #[cfg(test)]
    pub(crate) fn bucket_count(&self) -> usize {
        self.inner.lock().map(|g| g.buckets.len()).unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn bucket_len(&self, bucket_key: &str) -> usize {
        self.inner
            .lock()
            .map(|g| g.buckets.get(bucket_key).map_or(0, Vec::len))
            .unwrap_or(0)
    }

    /// Parses and stores one or more `Set-Cookie` response header values scoped to `request_url`.
    ///
    /// Malformed headers, invalid domains, IP-literal domain attributes, or `SameSite=None`
    /// without `Secure` are silently ignored per RFC 6265 fail-closed rules.
    pub fn store_from_response(&self, request_url: &str, set_cookie_headers: &[&str]) {
        let Ok(parsed) = ParsedHttpUrl::parse(request_url) else {
            return;
        };
        let now = current_epoch_secs();
        self.store_set_cookies_for_url(&parsed, set_cookie_headers.iter().copied(), now);
    }

    /// Computes the HTTP `Cookie` request header value for `request_url`, enforcing `Domain`,
    /// `Path`, `Secure`, `SameSite`, and expiration.
    #[must_use]
    pub fn cookie_header_for_request(
        &self,
        request_url: &str,
        method: HttpMethod,
        is_cross_site: bool,
    ) -> Option<String> {
        let parsed = ParsedHttpUrl::parse(request_url).ok()?;
        self.cookie_header_for_parsed_url(&parsed, method, is_cross_site, current_epoch_secs())
    }

    /// Returns all matching non-expired cookies for `request_url`.
    ///
    /// Pass `include_http_only = false` for non-HTTP script contexts (`document.cookie`) so
    /// `HttpOnly` cookies are strictly hidden.
    #[must_use]
    pub fn cookies_for_url(&self, request_url: &str, include_http_only: bool) -> Vec<StoredCookie> {
        let Ok(parsed) = ParsedHttpUrl::parse(request_url) else {
            return Vec::new();
        };
        let now = current_epoch_secs();
        let host_lower = parsed.host.to_ascii_lowercase();
        let host_is_ip = host_lower.parse::<IpAddr>().is_ok();
        let bucket_key = registrable_domain_key(&host_lower, host_is_ip);
        let req = NormalizedRequest {
            scheme: parsed.scheme,
            host_lower: &host_lower,
            host_is_ip,
            path: request_path_only(&parsed.request_target),
            method: HttpMethod::Get,
            is_cross_site: false,
            now_epoch_secs: now,
        };

        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        guard.purge_expired_in_bucket(bucket_key, now);

        let Some(entries) = guard.buckets.get(bucket_key) else {
            return Vec::new();
        };
        let mut matched: Vec<StoredCookie> = entries
            .iter()
            .filter(|entry| {
                (include_http_only || !entry.cookie.http_only) && entry.cookie.matches_request(&req)
            })
            .map(|entry| entry.cookie.clone())
            .collect();
        matched.sort_by_key(|a| std::cmp::Reverse(a.path.len()));
        matched
    }

    /// Parses and validates a batch of `Set-Cookie` headers outside the jar lock, then acquires
    /// the lock once to apply all valid cookies in header order.
    pub(crate) fn store_set_cookies_for_url<'a, I>(
        &self,
        url: &ParsedHttpUrl,
        raw_headers: I,
        now_epoch_secs: i64,
    ) where
        I: IntoIterator<Item = &'a str>,
    {
        let host_lower = url.host.to_ascii_lowercase();
        let host_is_ip = host_lower.parse::<IpAddr>().is_ok();
        let mut parsed_cookies = Vec::new();

        for raw_header in raw_headers {
            if raw_header.len() > self.max_cookie_bytes {
                continue;
            }
            if let Some(cookie) =
                parse_set_cookie(url, &host_lower, host_is_ip, raw_header, now_epoch_secs)
            {
                parsed_cookies.push(cookie);
            }
        }

        if parsed_cookies.is_empty() {
            return;
        }

        let bucket_key = registrable_domain_key(&host_lower, host_is_ip);
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };

        // Purge expired entries in the target bucket once before applying the batch.
        guard.purge_expired_in_bucket(bucket_key, now_epoch_secs);

        let is_https = url.scheme == HttpScheme::Https;
        for cookie in parsed_cookies {
            // RFC 6265bis §5.7: non-HTTPS responses must not overwrite, expire, or shadow an
            // existing `Secure` cookie with the same name and overlapping domain/path scope.
            if !is_https
                && guard.buckets.get(bucket_key).is_some_and(|entries| {
                    entries.iter().any(|entry| {
                        entry.cookie.secure
                            && entry.cookie.name == cookie.name
                            && scopes_overlap(&entry.cookie, &cookie, host_is_ip)
                    })
                })
            {
                continue;
            }

            // Replace existing cookie with identical (name, domain, path) per RFC 6265 §5.3.
            let mut removed = 0usize;
            let mut remove_empty_bucket = false;
            if let Some(entries) = guard.buckets.get_mut(bucket_key) {
                let before = entries.len();
                entries.retain(|entry| {
                    !(entry.cookie.name == cookie.name
                        && entry.cookie.domain == cookie.domain
                        && entry.cookie.path == cookie.path)
                });
                removed = before - entries.len();
                remove_empty_bucket = entries.is_empty();
            }
            if removed > 0 {
                guard.total_cookies = guard.total_cookies.saturating_sub(removed);
            }
            if remove_empty_bucket {
                guard.buckets.remove(bucket_key);
            }

            // If the new cookie is already expired (e.g. Max-Age=0), removal is complete.
            if cookie.is_expired(now_epoch_secs) || self.max_cookies == 0 {
                continue;
            }

            if guard.total_cookies >= self.max_cookies {
                // Sweep expired cookies across all buckets only when at global capacity.
                guard.purge_expired_all(now_epoch_secs);
            }
            if guard.total_cookies >= self.max_cookies && !guard.evict_one(is_https) {
                // Never allow a non-HTTPS response to evict an existing `Secure` cookie.
                continue;
            }

            let seq = guard.next_seq;
            guard.next_seq = guard.next_seq.wrapping_add(1);
            guard
                .buckets
                .entry(bucket_key.to_owned())
                .or_default()
                .push(JarEntry { seq, cookie });
            guard.total_cookies += 1;
        }
    }

    pub(crate) fn cookie_header_for_parsed_url(
        &self,
        url: &ParsedHttpUrl,
        method: HttpMethod,
        is_cross_site: bool,
        now_epoch_secs: i64,
    ) -> Option<String> {
        let host_lower = url.host.to_ascii_lowercase();
        let host_is_ip = host_lower.parse::<IpAddr>().is_ok();
        let bucket_key = registrable_domain_key(&host_lower, host_is_ip);
        let req = NormalizedRequest {
            scheme: url.scheme,
            host_lower: &host_lower,
            host_is_ip,
            path: request_path_only(&url.request_target),
            method,
            is_cross_site,
            now_epoch_secs,
        };

        let Ok(mut guard) = self.inner.lock() else {
            return None;
        };
        guard.purge_expired_in_bucket(bucket_key, now_epoch_secs);

        let entries = guard.buckets.get(bucket_key)?;
        let mut matched: Vec<&StoredCookie> = entries
            .iter()
            .filter(|entry| entry.cookie.matches_request(&req))
            .map(|entry| &entry.cookie)
            .collect();

        if matched.is_empty() {
            return None;
        }

        // RFC 6265 §5.4: longer paths are listed first.
        matched.sort_by_key(|a| std::cmp::Reverse(a.path.len()));

        let mut header = String::new();
        for (idx, cookie) in matched.iter().enumerate() {
            if idx > 0 {
                header.push_str("; ");
            }
            header.push_str(&cookie.name);
            header.push('=');
            header.push_str(&cookie.value);
        }
        Some(header)
    }
}

pub(crate) fn current_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
