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

#[cfg(feature = "net")]
mod charset;
mod client;
mod codec;
mod cookies;
#[cfg(feature = "net")]
mod hyper_pool;
#[cfg(feature = "net")]
mod hyper_transport;
mod pool;
mod privacy;
#[cfg(feature = "net")]
mod tls;
mod url_util;
#[cfg(feature = "net")]
mod zstd_codec;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use self::client::PureRustHttpFetcher;
pub use self::cookies::{
    CookieJar, CookieJarSnapshot, CookieJarSnapshotEntry, CookiePartitionKey,
    DEFAULT_COOKIE_PARTITION_ID, DEFAULT_MAX_COOKIE_BYTES, DEFAULT_MAX_COOKIES,
    DEFAULT_MAX_COOKIES_PER_PARTITION, SameSite, StoredCookie,
};
pub use self::privacy::SharedPrivacySignals;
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

/// Structured HTTP response metadata captured from response headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponseMetadata {
    /// Final canonical URL after following any validated redirects.
    pub final_url: String,
    /// HTTP status code (e.g., `200`, `404`).
    pub status_code: u16,
    /// Captured `Content-Type` header value, if present.
    pub content_type: Option<String>,
    /// Captured `Content-Language` header value, if present.
    pub content_language: Option<String>,
    /// Captured `X-Robots-Tag` header value, if present.
    pub x_robots_tag: Option<String>,
    /// Captured `TDM-Reservation` header value, if present.
    pub tdm_reservation: Option<String>,
    /// Captured `TDM-Policy` header value, if present.
    pub tdm_policy: Option<String>,
    /// All captured response headers normalized to lowercase header names (single-value
    /// backwards-compatible map; duplicate `Set-Cookie` headers are preserved individually in
    /// [`Self::raw_headers`] and accessible via [`Self::header_values`]).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// All captured response headers in wire order with lowercase header names, preserving
    /// duplicate headers (such as multiple `Set-Cookie` headers) without comma-folding.
    #[serde(default)]
    pub raw_headers: Vec<(String, String)>,
}

impl HttpResponseMetadata {
    /// Constructs [`HttpResponseMetadata`] from normalized lowercase response headers.
    #[must_use]
    pub fn from_headers(
        final_url: String,
        status_code: u16,
        headers: BTreeMap<String, String>,
    ) -> Self {
        let raw_headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        let content_type = headers.get("content-type").cloned();
        let content_language = headers.get("content-language").cloned();
        let x_robots_tag = headers.get("x-robots-tag").cloned();
        let tdm_reservation = headers.get("tdm-reservation").cloned();
        let tdm_policy = headers.get("tdm-policy").cloned();
        Self {
            final_url,
            status_code,
            content_type,
            content_language,
            x_robots_tag,
            tdm_reservation,
            tdm_policy,
            headers,
            raw_headers,
        }
    }

    /// Constructs [`HttpResponseMetadata`] from wire-ordered `(lowercase_name, value)` pairs,
    /// preserving duplicate headers (especially `set-cookie`) without comma-folding while
    /// maintaining backwards-compatible single-value lookups in [`Self::headers`].
    #[must_use]
    pub fn from_raw_headers(
        final_url: String,
        status_code: u16,
        raw_headers: Vec<(String, String)>,
    ) -> Self {
        let mut headers: BTreeMap<String, String> = BTreeMap::new();
        for (name, value) in &raw_headers {
            if name == "set-cookie" {
                headers.entry(name.clone()).or_insert_with(|| value.clone());
            } else {
                headers
                    .entry(name.clone())
                    .and_modify(|existing| {
                        existing.push_str(", ");
                        existing.push_str(value);
                    })
                    .or_insert_with(|| value.clone());
            }
        }
        let content_type = headers.get("content-type").cloned();
        let content_language = headers.get("content-language").cloned();
        let x_robots_tag = headers.get("x-robots-tag").cloned();
        let tdm_reservation = headers.get("tdm-reservation").cloned();
        let tdm_policy = headers.get("tdm-policy").cloned();
        Self {
            final_url,
            status_code,
            content_type,
            content_language,
            x_robots_tag,
            tdm_reservation,
            tdm_policy,
            headers,
            raw_headers,
        }
    }

    /// Returns all individual response header values matching `name` (case-insensitive) in wire
    /// order without comma-folding (ideal for `set-cookie`).
    #[must_use]
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        let target = name.to_ascii_lowercase();
        if !self.raw_headers.is_empty() {
            return self
                .raw_headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(&target))
                .map(|(_, v)| v.as_str())
                .collect();
        }
        self.headers
            .get(&target)
            .map(|v| vec![v.as_str()])
            .unwrap_or_default()
    }

    /// Returns the backwards-compatible single/folded response header value matching `name`
    /// (case-insensitive).
    #[must_use]
    pub fn header_value(&self, name: &str) -> Option<&str> {
        let target = name.to_ascii_lowercase();
        self.headers.get(&target).map(String::as_str)
    }
}

/// Complete HTTP response containing decoded body bytes and structured [`HttpResponseMetadata`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Structured response status, final URL, and captured compliance/content headers.
    pub metadata: HttpResponseMetadata,
    /// Decoded response body bytes (already decompressed if `gzip`, `deflate`, or `br`).
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Decodes the response body as UTF-8, replacing invalid byte sequences lossily.
    #[must_use]
    pub fn body_text_lossy(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Decodes the response body into a UTF-8 `String`, respecting UTF-8/UTF-16 BOMs, unfolded
    /// HTTP `Content-Type` `charset=` parameters, and bounded HTML `<meta>` charset declarations
    /// via Pure-Rust `encoding_rs` when the `net` feature is enabled, and falling back cleanly to
    /// UTF-8 lossy decoding otherwise.
    #[must_use]
    pub fn decode_body_text(&self) -> String {
        #[cfg(feature = "net")]
        {
            if let Some((encoding, bom_len)) = encoding_rs::Encoding::for_bom(&self.body) {
                return decode_with_encoding_rs(encoding, &self.body[bom_len..]);
            }

            let encoding = resolve_content_type_encoding(&self.metadata)
                .or_else(|| {
                    if charset::should_prescan_html_meta(&self.metadata) {
                        charset::prescan_html_meta_charset(&self.body)
                    } else {
                        None
                    }
                })
                .unwrap_or(encoding_rs::UTF_8);

            decode_with_encoding_rs(encoding, &self.body)
        }

        #[cfg(not(feature = "net"))]
        {
            let bytes = self
                .body
                .strip_prefix(&[0xEF, 0xBB, 0xBF])
                .unwrap_or(&self.body);
            String::from_utf8_lossy(bytes).into_owned()
        }
    }
}

#[cfg(feature = "net")]
fn resolve_content_type_encoding(
    metadata: &HttpResponseMetadata,
) -> Option<&'static encoding_rs::Encoding> {
    let values = metadata.header_values("content-type");
    if !values.is_empty() {
        for raw in values.into_iter().rev() {
            if let Some(enc) = parse_content_type_encoding(raw) {
                return Some(enc);
            }
        }
        return None;
    }

    metadata
        .content_type
        .as_deref()
        .and_then(parse_content_type_encoding)
}

#[cfg(feature = "net")]
fn parse_content_type_encoding(content_type: &str) -> Option<&'static encoding_rs::Encoding> {
    for part in content_type.rsplit(',') {
        if let Some(label) = parse_content_type_charset(part)
            && let Some(enc) = encoding_rs::Encoding::for_label(label.as_bytes())
        {
            return Some(enc);
        }
    }
    None
}

#[cfg(feature = "net")]
fn parse_content_type_charset(content_type: &str) -> Option<&str> {
    for segment in content_type.rsplit(',') {
        for param in segment.split(';').skip(1) {
            let trimmed = param.trim();
            let Some((key, raw_val)) = trimmed.split_once('=') else {
                continue;
            };
            if key.trim().eq_ignore_ascii_case("charset") {
                let val = raw_val.trim();
                let unquoted = val
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .or_else(|| val.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                    .unwrap_or(val)
                    .trim();
                if !unquoted.is_empty() {
                    return Some(unquoted);
                }
            }
        }
    }
    None
}

#[cfg(feature = "net")]
fn decode_with_encoding_rs(encoding: &'static encoding_rs::Encoding, bytes: &[u8]) -> String {
    if encoding == encoding_rs::UTF_8 {
        return String::from_utf8_lossy(bytes).into_owned();
    }

    let mut decoder = encoding.new_decoder_without_bom_handling();
    let mut output = String::with_capacity(bytes.len());
    let mut scratch = [0u8; 8192];
    let mut offset = 0usize;

    loop {
        let (result, read, written, _) =
            decoder.decode_to_utf8(&bytes[offset..], &mut scratch, true);
        offset = offset.saturating_add(read);
        if written > 0 {
            if let Ok(text) = std::str::from_utf8(&scratch[..written]) {
                output.push_str(text);
            } else {
                output.push_str(&String::from_utf8_lossy(&scratch[..written]));
            }
        }
        match result {
            encoding_rs::CoderResult::InputEmpty => break,
            encoding_rs::CoderResult::OutputFull => continue,
        }
    }

    output
}

/// Page-level fetch metadata surfaced by [`crate::PureRustWebEngine::fetch_and_load_url`],
/// combining HTTP response headers with optional origin `robots.txt` text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchedPageMetadata {
    /// Structured HTTP response metadata (`final_url`, `status_code`, `Content-Type`,
    /// `Content-Language`, `X-Robots-Tag`, `TDM-Reservation`, `TDM-Policy`, and `headers`).
    pub response: HttpResponseMetadata,
    /// Origin `robots.txt` body fetched alongside the page when available (`200 OK`).
    pub robots_txt: Option<String>,
}

/// Redacted errors returned by [`HttpFetcher`] implementations.
///
/// All `redacted_url` fields strip userinfo credentials, query strings, and fragments so secrets
/// are never leaked in error messages or logs.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HttpFetchError {
    /// The target URL was syntactically invalid or contained forbidden characters/userinfo.
    #[error("invalid URL ({redacted_url}): {reason}")]
    InvalidUrl {
        /// Credential- and query-redacted URL.
        redacted_url: String,
        /// Human-readable validation error.
        reason: String,
    },

    /// The URL used a scheme disallowed by the active navigation policy.
    #[error("disallowed URL scheme ({redacted_url}): scheme is not permitted by navigation policy")]
    DisallowedScheme {
        /// Credential- and query-redacted URL.
        redacted_url: String,
    },

    /// The URL, redirect target, or resolved socket IP was blocked by SSRF policy.
    #[error("SSRF policy blocked request ({redacted_url}): {reason}")]
    SsrfBlocked {
        /// Credential- and query-redacted URL.
        redacted_url: String,
        /// Policy rejection reason.
        reason: String,
    },

    /// Hostname DNS resolution failed or returned no addresses.
    #[error("DNS resolution failed ({redacted_url}): {reason}")]
    DnsResolutionFailed {
        /// Credential- and query-redacted URL.
        redacted_url: String,
        /// Redacted resolution failure detail.
        reason: String,
    },

    /// Maximum redirect hop count was exceeded.
    #[error("too many redirects ({redacted_url}): exceeded limit of {max_redirects}")]
    TooManyRedirects {
        /// Credential- and query-redacted URL.
        redacted_url: String,
        /// Configured maximum redirects.
        max_redirects: usize,
    },

    /// A redirect cycle was detected.
    #[error("redirect loop detected ({redacted_url})")]
    RedirectLoop {
        /// Credential- and query-redacted URL.
        redacted_url: String,
    },

    /// A redirect response had a missing, invalid, or policy-blocked redirect target
    /// (such as an HTTPS-to-HTTP downgrade or a cross-origin 307/308 body replay).
    #[error("invalid redirect ({redacted_url}): {reason}")]
    InvalidRedirect {
        /// Credential- and query-redacted URL.
        redacted_url: String,
        /// Human-readable redirect error.
        reason: String,
    },

    /// Response headers exceeded configured byte or header count limits.
    #[error("HTTP header limit exceeded ({redacted_url}): {reason}")]
    HeaderLimitExceeded {
        /// Credential- and query-redacted URL.
        redacted_url: String,
        /// Limit detail.
        reason: String,
    },

    /// Outbound request body exceeded configured `max_body_bytes`.
    #[error("HTTP request body exceeded limit of {limit_bytes} bytes ({redacted_url})")]
    RequestTooLarge {
        /// Credential- and query-redacted URL.
        redacted_url: String,
        /// Maximum allowed body size in bytes.
        limit_bytes: usize,
    },

    /// Raw or decompressed response body exceeded configured `max_body_bytes`.
    #[error("HTTP response body exceeded limit of {limit_bytes} bytes ({redacted_url})")]
    ResponseTooLarge {
        /// Credential- and query-redacted URL.
        redacted_url: String,
        /// Maximum allowed body size in bytes.
        limit_bytes: usize,
    },

    /// Response `gzip`, `deflate`, or `br` decoding failed.
    #[error("HTTP response decompression failed ({redacted_url}): {reason}")]
    DecompressionError {
        /// Credential- and query-redacted URL.
        redacted_url: String,
        /// Decompression failure reason.
        reason: String,
    },

    /// Malformed HTTP/1.1 wire framing or status line.
    #[error("HTTP/1.1 protocol error ({redacted_url}): {reason}")]
    ProtocolError {
        /// Credential- and query-redacted URL.
        redacted_url: String,
        /// Protocol violation detail.
        reason: String,
    },

    /// Pure-Rust TLS configuration or handshake error.
    #[error("TLS error ({redacted_url}): {reason}")]
    TlsError {
        /// Credential- and query-redacted URL.
        redacted_url: String,
        /// TLS failure detail.
        reason: String,
    },

    /// HTTPS was requested while the opt-in `net` Cargo feature is disabled.
    #[error("HTTPS transport requires the opt-in `web-engine/net` Cargo feature ({redacted_url})")]
    TlsFeatureDisabled {
        /// Credential- and query-redacted URL.
        redacted_url: String,
    },

    /// Underlying socket I/O or timeout failure.
    #[error("network I/O error ({redacted_url}): {reason}")]
    Io {
        /// Credential- and query-redacted URL.
        redacted_url: String,
        /// I/O error detail.
        reason: String,
    },

    /// Outbound networking is explicitly disabled by configuration.
    #[error("HTTP fetching is disabled ({redacted_url})")]
    Disabled {
        /// Credential- and query-redacted URL.
        redacted_url: String,
    },

    /// Request was cancelled by the caller before completion.
    #[error("HTTP request cancelled ({redacted_url})")]
    Cancelled {
        /// Credential- and query-redacted URL.
        redacted_url: String,
    },
}

#[cfg_attr(feature = "net", allow(dead_code))]
const MAX_TRACKED_CANCEL_STREAMS: usize = 64;

#[derive(Debug, Default)]
struct FetchCancellationInner {
    cancelled: AtomicBool,
    #[cfg_attr(feature = "net", allow(dead_code))]
    next_token: AtomicU64,
    active_streams: Mutex<BTreeMap<u64, TcpStream>>,
    #[cfg(feature = "net")]
    notify: tokio::sync::Notify,
}

/// Cooperative cancellation handle for in-flight [`HttpFetcher`] requests.
///
/// Backed solely by Rust `std` primitives (`AtomicBool`, `AtomicU64`, and a bounded
/// `Mutex<BTreeMap<u64, TcpStream>>`), calling [`Self::cancel`] sets the cancellation flag and
/// invokes [`TcpStream::shutdown`] with [`Shutdown::Both`] on every registered active socket so
/// concurrent stalled reads, writes, or TLS handshakes unblock immediately.
#[derive(Debug, Clone, Default)]
pub struct FetchCancellation {
    inner: Arc<FetchCancellationInner>,
}

impl FetchCancellation {
    /// Creates a new uncancelled [`FetchCancellation`] handle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if [`Self::cancel`] has been called on this handle or any clone of it.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// Marks the request cancelled and shuts down every currently registered [`TcpStream`] in both
    /// directions so concurrent blocking socket reads/writes unblock immediately.
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::SeqCst);
        #[cfg(feature = "net")]
        self.inner.notify.notify_waiters();
        let streams = {
            let mut guard = match self.inner.active_streams.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            std::mem::take(&mut *guard)
        };
        for (_, stream) in streams {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    /// Asynchronously waits until [`Self::cancel`] has been invoked.
    #[cfg(feature = "net")]
    pub(crate) async fn cancelled_async(&self) {
        loop {
            let mut notified = std::pin::pin!(self.inner.notify.notified());
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
            if self.is_cancelled() {
                return;
            }
        }
    }

    /// Registers a cloned handle to `stream` under a monotonically increasing token so
    /// [`Self::cancel`] can shut down all concurrent in-flight sockets immediately.
    ///
    /// Returns `None` (and shuts down `stream`) if cancellation was already requested before
    /// registration completed.
    #[cfg_attr(feature = "net", allow(dead_code))]
    pub(crate) fn register_stream(&self, stream: &TcpStream) -> Option<u64> {
        if self.is_cancelled() {
            let _ = stream.shutdown(Shutdown::Both);
            return None;
        }
        let cloned = stream.try_clone().ok();
        let mut guard = match self.inner.active_streams.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.is_cancelled() {
            let _ = stream.shutdown(Shutdown::Both);
            if let Some(dup) = cloned {
                let _ = dup.shutdown(Shutdown::Both);
            }
            return None;
        }
        let token = self
            .inner
            .next_token
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        if let Some(dup) = cloned
            && guard.len() < MAX_TRACKED_CANCEL_STREAMS
        {
            guard.insert(token, dup);
        }
        Some(token)
    }

    /// Removes the registered active [`TcpStream`] handle for `token` once a network hop completes.
    #[cfg_attr(feature = "net", allow(dead_code))]
    pub(crate) fn unregister_stream(&self, token: u64) {
        let mut guard = match self.inner.active_streams.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.remove(&token);
    }
}

/// Object-safe synchronous HTTP/HTTPS transport trait.
///
/// Available in all feature configurations (including `--no-default-features`) so engine logic and
/// deterministic test doubles remain decoupled from concrete TLS/network implementations.
pub trait HttpFetcher: Send + Sync {
    /// Executes an [`HttpRequest`] and returns the bounded, decoded [`HttpResponse`].
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError>;

    /// Executes an [`HttpRequest`] with cooperative [`FetchCancellation`].
    ///
    /// The default implementation checks cancellation before delegating to [`Self::fetch`] so
    /// existing test doubles compile without modification.
    fn fetch_cancellable(
        &self,
        request: &HttpRequest,
        cancellation: &FetchCancellation,
    ) -> Result<HttpResponse, HttpFetchError> {
        if cancellation.is_cancelled() {
            return Err(HttpFetchError::Cancelled {
                redacted_url: redact_url_for_error(&request.url),
            });
        }
        self.fetch(request)
    }

    /// Convenience helper issuing an HTTP `GET` request for `url`.
    fn get(&self, url: &str) -> Result<HttpResponse, HttpFetchError> {
        self.fetch(&HttpRequest::get(url))
    }

    /// Convenience helper issuing a cancellable HTTP `GET` request for `url`.
    fn get_cancellable(
        &self,
        url: &str,
        cancellation: &FetchCancellation,
    ) -> Result<HttpResponse, HttpFetchError> {
        self.fetch_cancellable(&HttpRequest::get(url), cancellation)
    }

    /// Returns a shared reference to the attached [`CookieJar`], if any.
    fn cookie_jar(&self) -> Option<&Arc<CookieJar>> {
        None
    }
}

impl<T: HttpFetcher + ?Sized> HttpFetcher for Arc<T> {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.as_ref().fetch(request)
    }
    fn fetch_cancellable(
        &self,
        request: &HttpRequest,
        cancellation: &FetchCancellation,
    ) -> Result<HttpResponse, HttpFetchError> {
        self.as_ref().fetch_cancellable(request, cancellation)
    }
    fn cookie_jar(&self) -> Option<&Arc<CookieJar>> {
        self.as_ref().cookie_jar()
    }
}

impl<T: HttpFetcher + ?Sized> HttpFetcher for Box<T> {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.as_ref().fetch(request)
    }
    fn fetch_cancellable(
        &self,
        request: &HttpRequest,
        cancellation: &FetchCancellation,
    ) -> Result<HttpResponse, HttpFetchError> {
        self.as_ref().fetch_cancellable(request, cancellation)
    }
    fn cookie_jar(&self) -> Option<&Arc<CookieJar>> {
        self.as_ref().cookie_jar()
    }
}

/// Fail-closed [`HttpFetcher`] that rejects all outbound requests (default offline mode).
#[derive(Debug, Clone, Copy, Default)]
pub struct DisabledHttpFetcher;

impl HttpFetcher for DisabledHttpFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        Err(HttpFetchError::Disabled {
            redacted_url: redact_url_for_error(&request.url),
        })
    }
}

/// Deterministic in-memory [`HttpFetcher`] for offline unit tests and reproducible fixtures.
#[derive(Debug, Clone, Default)]
pub struct InMemoryHttpFetcher {
    responses: BTreeMap<String, HttpResponse>,
}

impl InMemoryHttpFetcher {
    /// Creates an empty [`InMemoryHttpFetcher`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a canned [`HttpResponse`] for exact `url`.
    #[must_use]
    pub fn with_response(mut self, url: impl Into<String>, response: HttpResponse) -> Self {
        self.responses.insert(url.into(), response);
        self
    }

    /// Registers a canned `200 OK` `text/html; charset=utf-8` response for `url`.
    #[must_use]
    pub fn with_html(
        mut self,
        url: impl Into<String>,
        html: impl Into<String>,
        extra_headers: BTreeMap<String, String>,
    ) -> Self {
        let url_str = url.into();
        let mut headers = BTreeMap::new();
        headers.insert(
            "content-type".to_owned(),
            "text/html; charset=utf-8".to_owned(),
        );
        for (k, v) in extra_headers {
            headers.insert(k.to_ascii_lowercase(), v);
        }
        let metadata = HttpResponseMetadata::from_headers(url_str.clone(), 200, headers);
        self.responses.insert(
            url_str,
            HttpResponse {
                metadata,
                body: html.into().into_bytes(),
            },
        );
        self
    }
}

impl HttpFetcher for InMemoryHttpFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.responses
            .get(&request.url)
            .cloned()
            .ok_or_else(|| HttpFetchError::Io {
                redacted_url: redact_url_for_error(&request.url),
                reason: "no canned in-memory response registered for URL".to_owned(),
            })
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
