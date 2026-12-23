//! Redacted HTTP/HTTPS fetch error types.

use thiserror::Error;

/// Redacted errors returned by [`HttpFetcher`](super::HttpFetcher) implementations.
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
