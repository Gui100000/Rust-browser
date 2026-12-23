//! Opt-in, 100% Pure-Rust HTTP/1.1 & HTTPS networking transport layer (`crates/web-engine`).
//!
//! Strictly follows `docs/adr/0005-tls-crypto-provider-policy.md` and `deny.toml`:
//! - The [`HttpFetcher`] trait, [`HttpRequest`], [`HttpResponse`], [`HttpResponseMetadata`],
//!   [`FetchedPageMetadata`], [`HttpFetchLimits`], [`HttpFetchError`], [`DisabledHttpFetcher`],
//!   [`InMemoryHttpFetcher`], and [`PureRustHttpFetcher`] (HTTP/1.1) are always available,
//!   including under `--no-default-features`, with zero new dependencies.
//! - Enabling the opt-in `net` Cargo feature activates 100% Pure-Rust HTTPS/TLS via `rustls`
//!   (`default-features = false`, zero `ring` / `aws-lc-sys`), `rustls-rustcrypto`, and
//!   `webpki-roots`.
//! - Every initial URL, redirect target, and resolved socket `IpAddr` is validated against
//!   [`crate::EngineNavigationPolicy`] before connecting.

mod cancellation;
#[cfg(feature = "net")]
mod charset;
mod client;
mod codec;
mod cookies;
mod error;
mod fetcher;
#[cfg(feature = "net")]
mod hyper_pool;
#[cfg(feature = "net")]
mod hyper_transport;
mod pool;
mod privacy;
mod response;
#[cfg(feature = "net")]
mod tls;
mod url_util;
#[cfg(feature = "net")]
mod zstd_codec;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub use self::cancellation::FetchCancellation;
pub use self::client::PureRustHttpFetcher;
pub use self::cookies::{
    CookieJar, CookieJarSnapshot, CookieJarSnapshotEntry, CookiePartitionKey,
    DEFAULT_COOKIE_PARTITION_ID, DEFAULT_MAX_COOKIE_BYTES, DEFAULT_MAX_COOKIES,
    DEFAULT_MAX_COOKIES_PER_PARTITION, SameSite, StoredCookie,
};
pub use self::error::HttpFetchError;
pub use self::fetcher::{DisabledHttpFetcher, HttpFetcher, InMemoryHttpFetcher};
pub use self::privacy::SharedPrivacySignals;
#[cfg(all(test, feature = "net"))]
use self::response::parse_content_type_charset;
pub use self::response::{FetchedPageMetadata, HttpResponse, HttpResponseMetadata};
#[cfg(feature = "net")]
pub use self::tls::{build_pure_rust_tls_config, default_pure_rust_crypto_provider};
pub use self::url_util::redact_url_for_error;
pub(crate) use self::url_util::{HttpScheme, ParsedHttpUrl};

/// Default maximum number of HTTP redirects followed per request (`10`).
pub const DEFAULT_MAX_REDIRECTS: usize = 10;

/// Default maximum HTTP response body size in bytes (`10 MiB`), applied to both raw wire bytes
/// and decompressed gzip/deflate payloads.
pub const DEFAULT_MAX_RESPONSE_BODY_BYTES: usize = 10 * 1024 * 1024;

/// Default maximum HTTP request body size in bytes (`10 MiB`).
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 10 * 1024 * 1024;

/// Default maximum total size of HTTP response status line + headers (`64 KiB`).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;

/// Default maximum number of HTTP response header lines (`128`).
pub const DEFAULT_MAX_HEADER_COUNT: usize = 128;

/// Default TCP connect timeout (`10s`).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default socket read timeout (`15s`).
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Default socket write timeout (`10s`).
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default `User-Agent` header advertised by [`PureRustHttpFetcher`].
///
/// Uses a modern standards-compatible browser token while retaining the `RustBrowser/0.1`
/// product identifier so complex modern sites (YouTube, Google, Wikipedia) serve full HTML
/// instead of legacy-client interstitials or bot-rejection errors.
pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 RustBrowser/0.1";

/// Default `Accept-Language` header advertised by [`PureRustHttpFetcher`] when not overridden.
pub const DEFAULT_ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";

/// Supported HTTP request methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum HttpMethod {
    /// HTTP `GET` request.
    #[default]
    Get,
    /// HTTP `HEAD` request (headers only, no response body).
    Head,
    /// HTTP `POST` request (submits a request body).
    Post,
    /// HTTP `PUT` request (replaces target resource with request body).
    Put,
    /// HTTP `DELETE` request (deletes target resource).
    Delete,
}

impl HttpMethod {
    /// Returns the uppercase HTTP method token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
        }
    }
}

/// Outbound HTTP/HTTPS request descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    /// HTTP method (`GET`, `HEAD`, `POST`, `PUT`, or `DELETE`).
    pub method: HttpMethod,
    /// Target `http://` or `https://` URL.
    pub url: String,
    /// Optional additional request headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Lowercase header names explicitly marked by the caller as sensitive credentials
    /// to be stripped and zeroized on cross-origin redirects.
    #[serde(default)]
    pub sensitive_headers: BTreeSet<String>,
    /// Optional bounded request body bytes.
    #[serde(default)]
    pub body: Option<Vec<u8>>,
    /// Optional cookie partition key scoping jar reads and writes to a specific tab or actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_partition: Option<CookiePartitionKey>,
    /// Optional top-level site URL/origin for RFC 6265bis CHIPS and cross-site cookie checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_level_site: Option<String>,
}

impl HttpRequest {
    fn without_body(method: HttpMethod, url: impl Into<String>) -> Self {
        Self {
            method,
            url: url.into(),
            headers: BTreeMap::new(),
            sensitive_headers: BTreeSet::new(),
            body: None,
            cookie_partition: None,
            top_level_site: None,
        }
    }

    fn with_content_body(
        method: HttpMethod,
        url: impl Into<String>,
        content_type: impl Into<String>,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        let mut req = Self::without_body(method, url);
        req.headers
            .insert("Content-Type".to_owned(), content_type.into());
        req.body = Some(body.into());
        req
    }

    /// Creates an HTTP `GET` request for `url`.
    #[must_use]
    pub fn get(url: impl Into<String>) -> Self {
        Self::without_body(HttpMethod::Get, url)
    }

    /// Creates an HTTP `HEAD` request for `url`.
    #[must_use]
    pub fn head(url: impl Into<String>) -> Self {
        Self::without_body(HttpMethod::Head, url)
    }

    /// Creates an HTTP `POST` request for `url` with the given `Content-Type` and `body`.
    #[must_use]
    pub fn post(
        url: impl Into<String>,
        content_type: impl Into<String>,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        Self::with_content_body(HttpMethod::Post, url, content_type, body)
    }

    /// Creates an HTTP `PUT` request for `url` with the given `Content-Type` and `body`.
    #[must_use]
    pub fn put(
        url: impl Into<String>,
        content_type: impl Into<String>,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        Self::with_content_body(HttpMethod::Put, url, content_type, body)
    }

    /// Creates an HTTP `DELETE` request for `url`.
    #[must_use]
    pub fn delete(url: impl Into<String>) -> Self {
        Self::without_body(HttpMethod::Delete, url)
    }

    /// Inserts an additional request header and returns `self`.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name.into(), value.into());
        self
    }

    /// Inserts a sensitive request header (such as an API key or auth token), marks its name for
    /// cross-origin redirect stripping and memory zeroization, and returns `self`.
    #[must_use]
    pub fn with_sensitive_header(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        let header_name = name.into();
        self.sensitive_headers
            .insert(header_name.to_ascii_lowercase());
        self.headers.insert(header_name, value.into());
        self
    }

    /// Marks `name` (case-insensitively) as a sensitive credential header to be stripped and
    /// zeroized on cross-origin redirects.
    pub fn mark_header_sensitive(&mut self, name: &str) {
        self.sensitive_headers.insert(name.to_ascii_lowercase());
    }

    /// Attaches a request body payload and returns `self`.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// Attaches a [`CookiePartitionKey`] to scope cookie jar reads and writes for this request.
    #[must_use]
    pub fn with_cookie_partition(mut self, partition: CookiePartitionKey) -> Self {
        self.cookie_partition = Some(partition);
        self
    }

    /// Attaches a top-level site URL or origin for CHIPS partitioning and cross-site cookie checks.
    #[must_use]
    pub fn with_top_level_site(mut self, top_level_site: impl Into<String>) -> Self {
        self.top_level_site = Some(top_level_site.into());
        self
    }
}

/// Security and resource limits enforced by [`PureRustHttpFetcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpFetchLimits {
    /// Maximum number of HTTP redirects followed per request (default: `5`).
    pub max_redirects: usize,
    /// Maximum response body size in bytes, both raw and decompressed (default: `10 MiB`).
    pub max_body_bytes: usize,
    /// Maximum total bytes for status line + response headers (default: `64 KiB`).
    pub max_header_bytes: usize,
    /// Maximum number of response header lines (default: `128`).
    pub max_header_count: usize,
    /// TCP connection establishment timeout (default: `10s`).
    pub connect_timeout: Duration,
    /// Socket read timeout (default: `15s`).
    pub read_timeout: Duration,
    /// Socket write timeout (default: `10s`).
    pub write_timeout: Duration,
}

impl Default for HttpFetchLimits {
    fn default() -> Self {
        Self {
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_body_bytes: DEFAULT_MAX_RESPONSE_BODY_BYTES,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_header_count: DEFAULT_MAX_HEADER_COUNT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
        }
    }
}

/// Derives the origin `robots.txt` URL (`scheme://host[:port]/robots.txt`) for a valid HTTP/HTTPS
/// URL, returning `None` if `url` is not a valid `http://` or `https://` URL.
#[must_use]
pub fn origin_robots_txt_url(url: &str) -> Option<String> {
    url_util::ParsedHttpUrl::parse(url)
        .ok()
        .map(|parsed| parsed.origin_robots_txt_url())
}
