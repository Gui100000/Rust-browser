//! Pure-Rust in-memory RFC 6265 HTTP Cookie Jar (`crates/web-engine`).
//!
//! Enforces `Domain`, `Path`, `Secure`, `HttpOnly`, `SameSite`, `Max-Age`, and `Expires`
//! attributes with strict capacity and byte limits, zero external dependencies, and
//! `#![forbid(unsafe_code)]`.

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

impl StoredCookie {
    /// Returns `true` if this cookie has expired at `now_epoch_secs`.
    #[must_use]
    pub const fn is_expired(&self, now_epoch_secs: i64) -> bool {
        match self.expires_epoch_secs {
            Some(exp) => exp <= now_epoch_secs,
            None => false,
        }
    }

    /// Returns `true` if this cookie matches `url` under RFC 6265 domain, path, `Secure`, and
    /// `SameSite` rules.
    pub(crate) fn matches_request(
        &self,
        url: &ParsedHttpUrl,
        method: HttpMethod,
        is_cross_site: bool,
        now_epoch_secs: i64,
    ) -> bool {
        if self.is_expired(now_epoch_secs) {
            return false;
        }
        if self.secure && url.scheme != HttpScheme::Https {
            return false;
        }
        if !domain_matches(&url.host, &self.domain, self.host_only) {
            return false;
        }
        let req_path = request_path_only(&url.request_target);
        if !path_matches(req_path, &self.path) {
            return false;
        }
        if is_cross_site {
            match self.same_site {
                SameSite::Strict => return false,
                SameSite::Lax => {
                    if !matches!(method, HttpMethod::Get | HttpMethod::Head) {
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

#[derive(Debug, Default)]
struct CookieJarInner {
    cookies: Vec<StoredCookie>,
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
        self.inner.lock().map(|g| g.cookies.len()).unwrap_or(0)
    }

    /// Returns `true` when the jar contains no cookies.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes all cookies from the jar.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.cookies.clear();
        }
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
        for header in set_cookie_headers {
            self.store_set_cookie_for_url(&parsed, header, now);
        }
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
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        let mut matched: Vec<StoredCookie> = guard
            .cookies
            .iter()
            .filter(|c| {
                (include_http_only || !c.http_only)
                    && c.matches_request(&parsed, HttpMethod::Get, false, now)
            })
            .cloned()
            .collect();
        matched.sort_by_key(|a| std::cmp::Reverse(a.path.len()));
        matched
    }

    pub(crate) fn store_set_cookie_for_url(
        &self,
        url: &ParsedHttpUrl,
        raw_header: &str,
        now_epoch_secs: i64,
    ) {
        if raw_header.len() > self.max_cookie_bytes {
            return;
        }
        let Some(cookie) = parse_set_cookie(url, raw_header, now_epoch_secs) else {
            return;
        };

        let Ok(mut guard) = self.inner.lock() else {
            return;
        };

        // Remove expired entries first.
        guard.cookies.retain(|c| !c.is_expired(now_epoch_secs));

        // RFC 6265bis §5.7: non-HTTPS responses must not overwrite, expire, or shadow an existing
        // `Secure` cookie with the same name and overlapping domain/path scope.
        if url.scheme != HttpScheme::Https
            && guard
                .cookies
                .iter()
                .any(|c| c.secure && c.name == cookie.name && scopes_overlap(c, &cookie))
        {
            return;
        }

        // Replace existing cookie with identical (name, domain, path) per RFC 6265 §5.3.
        guard.cookies.retain(|c| {
            !(c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path)
        });

        // If the new cookie is already expired (e.g. Max-Age=0), removal is complete.
        if cookie.is_expired(now_epoch_secs) || self.max_cookies == 0 {
            return;
        }

        if guard.cookies.len() >= self.max_cookies {
            if url.scheme != HttpScheme::Https {
                let Some(evict_idx) = guard.cookies.iter().position(|c| !c.secure) else {
                    // Never allow a non-HTTPS response to evict an existing `Secure` cookie.
                    return;
                };
                guard.cookies.remove(evict_idx);
            } else if let Some(evict_idx) = guard.cookies.iter().position(|c| !c.secure) {
                guard.cookies.remove(evict_idx);
            } else {
                guard.cookies.remove(0);
            }
        }
        guard.cookies.push(cookie);
    }

    pub(crate) fn cookie_header_for_parsed_url(
        &self,
        url: &ParsedHttpUrl,
        method: HttpMethod,
        is_cross_site: bool,
        now_epoch_secs: i64,
    ) -> Option<String> {
        let Ok(mut guard) = self.inner.lock() else {
            return None;
        };
        guard.cookies.retain(|c| !c.is_expired(now_epoch_secs));

        let mut matched: Vec<&StoredCookie> = guard
            .cookies
            .iter()
            .filter(|c| c.matches_request(url, method, is_cross_site, now_epoch_secs))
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
    raw_header: &str,
    now_epoch_secs: i64,
) -> Option<StoredCookie> {
    if raw_header
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return None;
    }

    let mut parts = raw_header.split(';');
    let name_value = parts.next()?.trim();
    let (raw_name, raw_value) = name_value.split_once('=')?;
    let name = raw_name.trim();
    let value = raw_value.trim();

    if name.is_empty() || !is_valid_cookie_name(name) {
        return None;
    }

    let mut domain = url.host.to_ascii_lowercase();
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
                    if !domain_matches(&url.host, trimmed, false) {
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

/// RFC 6265 §5.1.3 domain-matching algorithm.
fn domain_matches(request_host: &str, cookie_domain: &str, host_only: bool) -> bool {
    let host = request_host.to_ascii_lowercase();
    let domain = cookie_domain.to_ascii_lowercase();
    if host == domain {
        return true;
    }
    if host_only || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let trimmed_domain = domain.trim_end_matches('.');
    if domain.ends_with('.')
        || trimmed_domain.is_empty()
        || !trimmed_domain.contains('.')
        || trimmed_domain.parse::<IpAddr>().is_ok()
        || is_common_public_suffix(trimmed_domain)
    {
        return false;
    }
    host.ends_with(&domain)
        && host.len() > domain.len()
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

/// Returns `true` when two cookies' domain and path scopes overlap in either direction
/// so that a request could match both cookies (RFC 6265bis §5.7).
fn scopes_overlap(existing: &StoredCookie, incoming: &StoredCookie) -> bool {
    let domains_overlap = domain_matches(&existing.domain, &incoming.domain, incoming.host_only)
        || domain_matches(&incoming.domain, &existing.domain, existing.host_only);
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
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
