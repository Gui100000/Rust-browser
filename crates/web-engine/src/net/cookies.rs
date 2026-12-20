//! Pure-Rust in-memory RFC 6265 HTTP Cookie Jar (`crates/web-engine`).
//!
//! Enforces `Domain`, `Path`, `Secure`, `HttpOnly`, `SameSite`, `Max-Age`, and `Expires`
//! attributes with strict capacity and byte limits, zero external dependencies, and
//! `#![forbid(unsafe_code)]`.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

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

fn parse_set_cookie(
    url: &ParsedHttpUrl,
    host_lower: &str,
    host_is_ip: bool,
    raw_header: &str,
    now_epoch_secs: i64,
) -> Option<StoredCookie> {
    if raw_header
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return None;
    }

    #[cfg(feature = "net")]
    {
        parse_set_cookie_with_cookie_store(url, host_lower, host_is_ip, raw_header, now_epoch_secs)
    }

    #[cfg(not(feature = "net"))]
    {
        parse_set_cookie_minimal(url, host_lower, host_is_ip, raw_header, now_epoch_secs)
    }
}

#[cfg(feature = "net")]
fn has_invalid_trailing_dot_domain_attr(raw_header: &str) -> bool {
    for part in raw_header.split(';').skip(1) {
        let trimmed = part.trim();
        let Some((attr_name, attr_val)) = trimmed.split_once('=') else {
            continue;
        };
        if attr_name.trim().eq_ignore_ascii_case("domain") {
            let val = attr_val.trim();
            if val.ends_with('.') {
                return true;
            }
        }
    }
    false
}

#[cfg(feature = "net")]
fn parse_set_cookie_with_cookie_store(
    url: &ParsedHttpUrl,
    host_lower: &str,
    host_is_ip: bool,
    raw_header: &str,
    now_epoch_secs: i64,
) -> Option<StoredCookie> {
    use cookie_store::{Cookie as StoreCookie, CookieDomain, CookieExpiration, RawCookie};

    if has_invalid_trailing_dot_domain_attr(raw_header) {
        return None;
    }

    let raw_cookie = RawCookie::parse(raw_header).ok()?;
    let name = raw_cookie.name().trim();
    let value = raw_cookie.value().trim();
    if name.is_empty() || !is_valid_cookie_name(name) {
        return None;
    }

    let req_url = url::Url::parse(&url.canonical_url).ok()?;

    // Validate explicit Domain attribute strictly (trailing dot, single-label, IP literal,
    // full Public Suffix List via `psl`, and RFC 6265 domain-match against request host).
    let (domain, host_only) = if let Some(raw_dom) = raw_cookie.domain() {
        let trimmed_raw = raw_dom.trim();
        if trimmed_raw.is_empty() {
            (host_lower.to_owned(), true)
        } else {
            let normalized = trimmed_raw.trim_start_matches('.').to_ascii_lowercase();
            let trimmed = normalized.trim_end_matches('.');
            if normalized.ends_with('.')
                || trimmed.is_empty()
                || !trimmed.contains('.')
                || trimmed.parse::<IpAddr>().is_ok()
                || is_public_suffix_domain(trimmed)
            {
                return None;
            }
            if !domain_matches_normalized(host_lower, host_is_ip, trimmed, false) {
                return None;
            }
            (trimmed.to_owned(), false)
        }
    } else {
        (host_lower.to_owned(), true)
    };

    // Delegate RFC 6265 path, domain normalization, and IMF/RFC850/asctime Expires parsing to
    // `cookie_store 0.22.1`.
    let parsed_store_cookie = StoreCookie::try_from_raw_cookie(&raw_cookie, &req_url).ok()?;
    let effective_domain = match parsed_store_cookie.domain {
        CookieDomain::HostOnly(_) => domain,
        CookieDomain::Suffix(ref suffix) if !host_only => {
            if is_public_suffix_domain(suffix) {
                return None;
            }
            suffix.clone()
        }
        _ => domain,
    };

    let path = match raw_cookie.path() {
        Some(raw_path) if raw_path.starts_with('/') => raw_path.to_owned(),
        _ => default_cookie_path(&url.request_target),
    };

    let secure = raw_cookie.secure().unwrap_or(false);
    let http_only = raw_cookie.http_only().unwrap_or(false);
    let same_site = match raw_cookie.same_site() {
        Some(ss) => match format!("{ss:?}").to_ascii_lowercase().as_str() {
            "strict" => SameSite::Strict,
            "none" => SameSite::None,
            _ => SameSite::Lax,
        },
        None => SameSite::Lax,
    };

    // RFC 6265bis: non-HTTPS origins cannot set `Secure` cookies.
    if secure && url.scheme != HttpScheme::Https {
        return None;
    }

    // RFC 6265bis: enforce `__Secure-` and `__Host-` cookie name prefix rules.
    if starts_with_ignore_ascii_case(name, "__secure-")
        && (!secure || url.scheme != HttpScheme::Https)
    {
        return None;
    }
    if starts_with_ignore_ascii_case(name, "__host-")
        && (!secure || url.scheme != HttpScheme::Https || !host_only || path != "/")
    {
        return None;
    }

    // RFC 6265bis: `SameSite=None` cookies MUST also specify `Secure`.
    if same_site == SameSite::None && !secure {
        return None;
    }

    // `Max-Age` takes precedence over `Expires` per RFC 6265 §5.3, anchored to `now_epoch_secs`
    // for deterministic evaluation.
    let expires_epoch_secs = if let Some(max_age) = raw_cookie.max_age() {
        let delta = max_age.whole_seconds();
        Some(if delta <= 0 {
            i64::MIN
        } else {
            now_epoch_secs.saturating_add(delta)
        })
    } else {
        match parsed_store_cookie.expires {
            CookieExpiration::AtUtc(dt) => Some(dt.unix_timestamp()),
            CookieExpiration::SessionEnd => None,
        }
    };

    Some(StoredCookie {
        name: name.to_owned(),
        value: value.to_owned(),
        domain: effective_domain,
        host_only,
        path,
        secure,
        http_only,
        same_site,
        expires_epoch_secs,
    })
}

#[cfg(feature = "net")]
fn is_public_suffix_domain(normalized_domain: &str) -> bool {
    use psl::Psl;

    let trimmed = normalized_domain.trim_end_matches('.');
    if is_common_public_suffix(trimmed) {
        return true;
    }
    psl::List
        .suffix(trimmed.as_bytes())
        .is_some_and(|suffix| suffix.is_known() && suffix.as_bytes() == trimmed.as_bytes())
}

#[cfg(not(feature = "net"))]
fn parse_set_cookie_minimal(
    url: &ParsedHttpUrl,
    host_lower: &str,
    host_is_ip: bool,
    raw_header: &str,
    now_epoch_secs: i64,
) -> Option<StoredCookie> {
    let mut parts = raw_header.split(';');
    let name_value = parts.next()?.trim();
    let (raw_name, raw_value) = name_value.split_once('=')?;
    let name = raw_name.trim();
    let value = raw_value.trim();

    if name.is_empty() || !is_valid_cookie_name(name) {
        return None;
    }

    let mut domain = host_lower.to_owned();
    let mut host_only = true;
    let mut path = default_cookie_path(&url.request_target);
    let mut secure = false;
    let mut http_only = false;
    let mut same_site = SameSite::Lax;
    let mut max_age_secs: Option<i64> = None;
    let mut expires_secs: Option<i64> = None;

    for raw_attr in parts {
        let attr = raw_attr.trim();
        if attr.is_empty() {
            continue;
        }
        let (attr_name, attr_val) = match attr.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), Some(v.trim())),
            None => (attr.to_ascii_lowercase(), None),
        };

        match attr_name.as_str() {
            "domain" => {
                if let Some(raw_dom) = attr_val {
                    if raw_dom.is_empty() {
                        continue;
                    }
                    let normalized = raw_dom.trim_start_matches('.').to_ascii_lowercase();
                    let trimmed = normalized.trim_end_matches('.');
                    // Reject trailing-dot domains (e.g. `com.`, `co.uk.`), single-label domains
                    // (e.g. `com`), IP literals, and common multi-label public suffixes
                    // (e.g. `co.uk`, `github.io`) as Domain attributes.
                    if normalized.ends_with('.')
                        || trimmed.is_empty()
                        || !trimmed.contains('.')
                        || trimmed.parse::<IpAddr>().is_ok()
                        || is_common_public_suffix(trimmed)
                    {
                        return None;
                    }
                    // Request host must domain-match the specified Domain attribute.
                    if !domain_matches_normalized(host_lower, host_is_ip, trimmed, false) {
                        return None;
                    }
                    domain = trimmed.to_owned();
                    host_only = false;
                }
            }
            "path" => {
                if let Some(raw_path) = attr_val
                    && raw_path.starts_with('/')
                {
                    path = raw_path.to_owned();
                }
            }
            "secure" => {
                secure = true;
            }
            "httponly" => {
                http_only = true;
            }
            "samesite" => {
                if let Some(val) = attr_val {
                    match val.to_ascii_lowercase().as_str() {
                        "strict" => same_site = SameSite::Strict,
                        "lax" => same_site = SameSite::Lax,
                        "none" => same_site = SameSite::None,
                        _ => {}
                    }
                }
            }
            "max-age" => {
                if let Some(val) = attr_val
                    && let Ok(delta) = val.parse::<i64>()
                {
                    max_age_secs = Some(if delta <= 0 {
                        i64::MIN
                    } else {
                        now_epoch_secs.saturating_add(delta)
                    });
                }
            }
            "expires" => {
                if let Some(val) = attr_val
                    && let Some(ts) = parse_http_date_epoch_secs(val)
                {
                    expires_secs = Some(ts);
                }
            }
            _ => {}
        }
    }

    // RFC 6265bis: non-HTTPS origins cannot set `Secure` cookies.
    if secure && url.scheme != HttpScheme::Https {
        return None;
    }

    // RFC 6265bis: enforce `__Secure-` and `__Host-` cookie name prefix rules.
    if starts_with_ignore_ascii_case(name, "__secure-")
        && (!secure || url.scheme != HttpScheme::Https)
    {
        return None;
    }
    if starts_with_ignore_ascii_case(name, "__host-")
        && (!secure || url.scheme != HttpScheme::Https || !host_only || path != "/")
    {
        return None;
    }

    // RFC 6265bis: `SameSite=None` cookies MUST also specify `Secure`.
    if same_site == SameSite::None && !secure {
        return None;
    }

    // `Max-Age` takes precedence over `Expires` per RFC 6265 §5.3.
    let expires_epoch_secs = max_age_secs.or(expires_secs);

    Some(StoredCookie {
        name: name.to_owned(),
        value: value.to_owned(),
        domain,
        host_only,
        path,
        secure,
        http_only,
        same_site,
        expires_epoch_secs,
    })
}

/// Strictly sorted, zero-dependency table of common multi-label public suffixes
/// (ccTLD second-level registries and shared hosting suffixes) that must never be accepted
/// as cookie `Domain` attributes.
pub(crate) const COMMON_MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "ac.in",
    "ac.jp",
    "ac.nz",
    "ac.uk",
    "ac.za",
    "ad.jp",
    "amazonaws.com",
    "appspot.com",
    "asn.au",
    "azurewebsites.net",
    "blogspot.com",
    "cloudfront.net",
    "co.il",
    "co.in",
    "co.jp",
    "co.kr",
    "co.nz",
    "co.uk",
    "co.za",
    "com.ar",
    "com.au",
    "com.br",
    "com.cn",
    "com.es",
    "com.hk",
    "com.mx",
    "com.pl",
    "com.sg",
    "com.tr",
    "com.tw",
    "com.ua",
    "ed.jp",
    "edu.au",
    "edu.br",
    "edu.cn",
    "edu.hk",
    "edu.in",
    "edu.sg",
    "edu.tw",
    "firebaseapp.com",
    "fly.dev",
    "github.io",
    "gitlab.io",
    "go.jp",
    "go.kr",
    "gob.ar",
    "gob.es",
    "gob.mx",
    "gov.au",
    "gov.br",
    "gov.cn",
    "gov.hk",
    "gov.il",
    "gov.in",
    "gov.sg",
    "gov.tr",
    "gov.tw",
    "gov.ua",
    "gov.uk",
    "gov.za",
    "govt.nz",
    "gr.jp",
    "herokuapp.com",
    "id.au",
    "lg.jp",
    "ltd.uk",
    "me.uk",
    "ne.jp",
    "ne.kr",
    "net.au",
    "net.br",
    "net.cn",
    "net.hk",
    "net.in",
    "net.nz",
    "net.pl",
    "net.sg",
    "net.tw",
    "net.uk",
    "nhs.uk",
    "or.jp",
    "or.kr",
    "org.ar",
    "org.au",
    "org.br",
    "org.cn",
    "org.es",
    "org.hk",
    "org.il",
    "org.in",
    "org.mx",
    "org.nz",
    "org.pl",
    "org.sg",
    "org.tr",
    "org.tw",
    "org.ua",
    "org.uk",
    "org.za",
    "pages.dev",
    "plc.uk",
    "render.com",
    "s3.amazonaws.com",
    "sch.uk",
    "vercel.app",
    "web.app",
    "workers.dev",
];

fn is_common_public_suffix(normalized_domain: &str) -> bool {
    let trimmed = normalized_domain.trim_end_matches('.');
    COMMON_MULTI_LABEL_PUBLIC_SUFFIXES
        .binary_search(&trimmed)
        .is_ok()
}

fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn is_valid_cookie_name(name: &str) -> bool {
    name.bytes().all(|b| {
        b > 0x20
            && b < 0x7f
            && !matches!(
                b,
                b'(' | b')'
                    | b'<'
                    | b'>'
                    | b'@'
                    | b','
                    | b';'
                    | b':'
                    | b'\\'
                    | b'"'
                    | b'/'
                    | b'['
                    | b']'
                    | b'?'
                    | b'='
                    | b'{'
                    | b'}'
            )
    })
}

fn request_path_only(request_target: &str) -> &str {
    match request_target.find('?') {
        Some(idx) => &request_target[..idx],
        None => request_target,
    }
}

/// RFC 6265 §5.1.4 default-path algorithm.
fn default_cookie_path(request_target: &str) -> String {
    let uri_path = request_path_only(request_target);
    if uri_path.is_empty() || !uri_path.starts_with('/') {
        return "/".to_owned();
    }
    match uri_path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(idx) => uri_path[..idx].to_owned(),
    }
}

/// Derives the canonical lowercase registrable-domain bucket key for `normalized_host`.
///
/// Uses [`COMMON_MULTI_LABEL_PUBLIC_SUFFIXES`] (matching longer multi-label suffixes such as
/// `s3.amazonaws.com` before shorter ones such as `amazonaws.com`), while keeping IP literals,
/// trailing-dot hosts, single-label hosts, and exact public suffixes as exact keys.
pub(crate) fn registrable_domain_key(normalized_host: &str, is_ip: bool) -> &str {
    if normalized_host.is_empty()
        || is_ip
        || normalized_host.ends_with('.')
        || !normalized_host.contains('.')
    {
        return normalized_host;
    }

    if is_common_public_suffix(normalized_host) {
        return normalized_host;
    }

    // Iterate dot boundaries from left to right so longer multi-label suffixes
    // (e.g. `s3.amazonaws.com`) are matched before shorter suffixes (`amazonaws.com`).
    let mut prev_dot: Option<usize> = None;
    for (dot_idx, _) in normalized_host.match_indices('.') {
        let suffix = &normalized_host[dot_idx + 1..];
        if suffix.contains('.') && is_common_public_suffix(suffix) {
            return match prev_dot {
                Some(prev) => &normalized_host[prev + 1..],
                None => normalized_host,
            };
        }
        prev_dot = Some(dot_idx);
    }

    if let Some(last_dot) = normalized_host.rfind('.')
        && let Some(second_last_dot) = normalized_host[..last_dot].rfind('.')
    {
        return &normalized_host[second_last_dot + 1..];
    }

    normalized_host
}

/// Derives the schemeful same-site host key for `normalized_host`.
///
/// Returns `normalized_host` unchanged for empty hosts, IP literals, trailing-dot hosts,
/// single-label hosts, and exact public suffixes. For DNS domains with a registrable domain,
/// uses `psl::List` under `feature = "net"` and [`registrable_domain_key`] under minimal builds.
pub(crate) fn site_registrable_domain(normalized_host: &str, is_ip: bool) -> &str {
    if normalized_host.is_empty()
        || is_ip
        || normalized_host.ends_with('.')
        || !normalized_host.contains('.')
    {
        return normalized_host;
    }

    #[cfg(feature = "net")]
    {
        use psl::Psl;

        if let Some(domain) = psl::List.domain(normalized_host.as_bytes())
            && let Ok(domain_str) = std::str::from_utf8(domain.as_bytes())
        {
            return domain_str;
        }
        normalized_host
    }

    #[cfg(not(feature = "net"))]
    {
        registrable_domain_key(normalized_host, is_ip)
    }
}

/// Zero-allocation RFC 6265 §5.1.3 domain-matching on pre-normalized lowercase slices.
///
/// Assumes `cookie_domain_lower` was already normalized and validated at insertion time by
/// `parse_set_cookie` (so non-`host_only` cookies never have IP literals, trailing dots,
/// single-label domains, or public suffixes).
fn domain_matches_normalized(
    request_host_lower: &str,
    request_host_is_ip: bool,
    cookie_domain_lower: &str,
    host_only: bool,
) -> bool {
    if request_host_lower == cookie_domain_lower {
        return true;
    }
    if host_only || request_host_is_ip {
        return false;
    }
    request_host_lower.len() > cookie_domain_lower.len()
        && request_host_lower.ends_with(cookie_domain_lower)
        && request_host_lower.as_bytes()[request_host_lower.len() - cookie_domain_lower.len() - 1]
            == b'.'
}

/// Returns `true` when two cookies' domain and path scopes overlap in either direction
/// so that a request could match both cookies (RFC 6265bis §5.7).
fn scopes_overlap(existing: &StoredCookie, incoming: &StoredCookie, domain_is_ip: bool) -> bool {
    let domains_overlap = domain_matches_normalized(
        &existing.domain,
        domain_is_ip,
        &incoming.domain,
        incoming.host_only,
    ) || domain_matches_normalized(
        &incoming.domain,
        domain_is_ip,
        &existing.domain,
        existing.host_only,
    );
    let paths_overlap = path_matches(&existing.path, &incoming.path)
        || path_matches(&incoming.path, &existing.path);
    domains_overlap && paths_overlap
}

/// RFC 6265 §5.1.4 path-matching algorithm.
fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    if request_path == cookie_path {
        return true;
    }
    if request_path.starts_with(cookie_path) {
        if cookie_path.ends_with('/') {
            return true;
        }
        if request_path.as_bytes().get(cookie_path.len()) == Some(&b'/') {
            return true;
        }
    }
    false
}

/// Minimal Pure-Rust IMF-fixdate / RFC 6265 `Expires` HTTP-date parser
/// (e.g. `Wed, 21 Oct 2026 07:28:00 GMT`).
#[cfg(not(feature = "net"))]
fn parse_http_date_epoch_secs(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    // Strip optional weekday prefix (`Wed, `).
    let rest = match trimmed.split_once(',') {
        Some((_, after)) => after.trim(),
        None => trimmed,
    };
    let tokens: Vec<&str> = rest
        .split(|c: char| c.is_ascii_whitespace() || c == '-')
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.len() < 4 {
        return None;
    }

    let day: u32 = tokens[0].parse().ok()?;
    let month: u32 = match tokens[1].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let mut year: i64 = tokens[2].parse().ok()?;
    if (0..=69).contains(&year) {
        year += 2000;
    } else if (70..=99).contains(&year) {
        year += 1900;
    }

    let mut time_parts = tokens[3].split(':');
    let hour: u32 = time_parts.next()?.parse().ok()?;
    let minute: u32 = time_parts.next()?.parse().ok()?;
    let second: u32 = time_parts.next()?.parse().ok()?;

    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let secs = days
        .saturating_mul(86_400)
        .saturating_add(i64::from(hour) * 3_600)
        .saturating_add(i64::from(minute) * 60)
        .saturating_add(i64::from(second));
    Some(secs)
}

/// Converts a proleptic Gregorian calendar date to days since 1970-01-01 (Howard Hinnant algorithm).
#[cfg(not(feature = "net"))]
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
