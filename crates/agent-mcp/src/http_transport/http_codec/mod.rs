//! Bounded, zero-dependency HTTP/1.1 request/response & SSE codec with loopback origin validation.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod chunked;
mod loopback;
mod request;
mod response;

use std::io;

pub use loopback::{
    validate_loopback_host_header, validate_loopback_host_header_for_port,
    validate_loopback_origin, validate_loopback_origin_for_port,
};
pub use request::{
    read_http_request, read_http_request_with_deadline, read_http_request_with_timeout,
    request_wants_keep_alive,
};
pub(crate) use request::{read_http_request_with_timeout_buffered, wait_for_next_keep_alive_bytes};
pub(crate) use response::close_http_with_linger;
pub use response::{
    write_http_response, write_http_response_with_keep_alive, write_sse_comment, write_sse_event,
    write_sse_headers,
};

/// Hard cap on inbound HTTP header section bytes (16 KiB) to prevent header-flood OOM.
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Hard cap on the number of HTTP headers parsed per request.
pub const MAX_HTTP_HEADERS: usize = 64;

/// Parsed HTTP/1.1 request with bounded headers and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// HTTP method (e.g., `"GET"`, `"POST"`, `"DELETE"`).
    pub method: String,
    /// Request path without query string (e.g., `"/mcp"`).
    pub path: String,
    /// Optional raw query string (after `?`).
    pub query: Option<String>,
    /// HTTP version token (e.g., `"HTTP/1.1"`).
    pub version: String,
    /// Parsed header `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Raw request body bytes.
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// Looks up the first header value matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Iterates over all header values matching `name` (ASCII case-insensitive).
    pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Errors encountered while reading and parsing a bounded HTTP/1.1 request.
#[derive(Debug)]
pub enum HttpReadError {
    /// Underlying socket or stream I/O failure.
    Io(io::Error),
    /// Peer closed the connection cleanly before sending a request.
    Eof,
    /// Malformed request line or header syntax.
    MalformedRequest(String),
    /// Header section exceeded [`MAX_HTTP_HEADER_BYTES`] or [`MAX_HTTP_HEADERS`].
    HeadersTooLarge,
    /// Declared `Content-Length` exceeded the configured `max_body_bytes`.
    BodyTooLarge {
        /// Maximum permitted body size in bytes.
        max_bytes: usize,
    },
    /// Unsupported or stacked `Transfer-Encoding` (anything other than single `chunked`) on
    /// loopback endpoint.
    UnsupportedTransferEncoding,
    /// Cumulative request deadline elapsed before headers and body completed.
    Timeout,
}

impl From<io::Error> for HttpReadError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn loopback_origin_validation_accepts_strict_loopback_and_rejects_rebinding() {
        for origin in [
            None,
            Some("http://127.0.0.1"),
            Some("http://127.0.0.1:8080"),
            Some("http://localhost:3000"),
            Some("https://localhost"),
            Some("http://[::1]"),
            Some("http://[::1]:9222"),
        ] {
            assert!(validate_loopback_origin(origin));
        }
        for origin in [
            "null",
            "file:///etc/passwd",
            "http://evil.example",
            "http://localhost.evil.com",
            "http://127.0.0.1.evil.com",
            "http://127.0.0.1@evil.example",
            "http://127.0.0.1/path",
            "http://127.0.0.1:99999",
        ] {
            assert!(!validate_loopback_origin(Some(origin)));
        }
    }

    #[test]
    fn read_http_request_rejects_oversized_body_before_allocation() {
        let raw = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 9999999\r\n\r\n";
        let mut cursor = std::io::Cursor::new(&raw[..]);
        let err = read_http_request(&mut cursor, 1024);
        assert!(matches!(
            err,
            Err(HttpReadError::BodyTooLarge { max_bytes: 1024 })
        ));
    }

    #[test]
    fn loopback_origin_for_port_rejects_cross_port_and_allows_exact_port_or_omitted() {
        for (origin, port) in [
            (None, 8787),
            (Some("http://127.0.0.1:8787"), 8787),
            (Some("http://localhost:8787"), 8787),
            (Some("http://[::1]:8787"), 8787),
            (Some("https://127.0.0.1:8787"), 8787),
            (Some("http://127.0.0.1"), 80),
            (Some("https://localhost"), 443),
        ] {
            assert!(validate_loopback_origin_for_port(origin, port));
        }
        for origin in [
            "http://127.0.0.1:3000",
            "http://localhost:9222",
            "http://[::1]:8080",
            "http://127.0.0.1",
            "http://evil.example:8787",
        ] {
            assert!(!validate_loopback_origin_for_port(Some(origin), 8787));
        }
    }

    #[test]
    fn read_http_request_with_deadline_returns_timeout_when_expired() {
        let raw = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 4\r\n\r\n";
        let mut cursor = std::io::Cursor::new(&raw[..]);
        let expired = Instant::now() - Duration::from_secs(1);
        let err = read_http_request_with_deadline(&mut cursor, 1024, Some(expired));
        assert!(matches!(err, Err(HttpReadError::Timeout)));
    }
}
