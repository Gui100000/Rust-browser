//! Pure-Rust HTTP/1.1 wire codec, bounded `miniz_oxide` gzip/deflate decompression, and opt-in
//! `brotli-decompressor` (`br`) and `ruzstd` (`zstd`) decompression.

use std::collections::BTreeMap;

use super::HttpFetchError;
use super::url_util::ParsedHttpUrl;

mod decompress;
mod http1;

#[cfg(any(feature = "net", test))]
pub(crate) use decompress::decode_content_encoding_cow;
#[cfg(test)]
pub(crate) use decompress::{MAX_CONTENT_ENCODING_LAYERS, crc32_ieee, decode_content_encoding};
#[cfg(test)]
pub(crate) use http1::{MAX_INTERIM_RESPONSES, read_http1_response};
#[cfg(any(not(feature = "net"), test))]
pub(crate) use http1::{read_http1_response_with_stream, write_http1_request};

/// Raw parsed HTTP/1.1 response head (HTTP/1.1 flag, status code, backwards-compatible map, and
/// wire-ordered raw headers preserving duplicates such as multiple `Set-Cookie` headers).
#[derive(Debug, Clone)]
pub(crate) struct ParsedResponseHead {
    pub(crate) is_http_1_1: bool,
    pub(crate) status_code: u16,
    pub(crate) headers: BTreeMap<String, String>,
    pub(crate) raw_headers: Vec<(String, String)>,
}

/// Outcome of reading an HTTP/1.1 response while retaining ownership of the underlying stream for
/// potential keep-alive pooling.
#[cfg_attr(feature = "net", allow(dead_code))]
pub(crate) struct ReadResponseOutcome<R> {
    pub(crate) head: ParsedResponseHead,
    pub(crate) body: Vec<u8>,
    pub(crate) reader: R,
    /// `true` only when the exchange used HTTP/1.1, used explicit framing (never EOF-delimited or
    /// `101 Switching Protocols`), neither request nor response requested `Connection: close`, and
    /// zero unread trailing bytes remained in the reader buffer.
    pub(crate) reusable: bool,
}

/// Failure from [`read_http1_response_with_stream`] carrying whether any response bytes had
/// already arrived from the peer before the error occurred.
#[derive(Debug)]
#[cfg_attr(feature = "net", allow(dead_code))]
pub(crate) struct ReadResponseError {
    pub(crate) error: HttpFetchError,
    pub(crate) received_any_bytes: bool,
}

/// Returns `true` if any `Connection` header in `headers` contains the `close` token
/// (case-insensitive, comma-delimited).
pub(crate) fn request_headers_connection_close(headers: &BTreeMap<String, String>) -> bool {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .any(|(_, v)| connection_value_has_close(v))
}

pub(super) fn raw_headers_connection_close(raw_headers: &[(String, String)]) -> bool {
    raw_headers
        .iter()
        .filter(|(k, _)| k == "connection")
        .any(|(_, v)| connection_value_has_close(v))
}

fn connection_value_has_close(value: &str) -> bool {
    value
        .split(',')
        .map(str::trim)
        .any(|token| token.eq_ignore_ascii_case("close"))
}

/// Validates request headers and `User-Agent` for CRLF/NUL/forbidden characters before opening
/// any network connection.
pub(crate) fn validate_request_headers(
    url: &ParsedHttpUrl,
    user_agent: &str,
    extra_headers: &BTreeMap<String, String>,
) -> Result<(), HttpFetchError> {
    if has_crlf(user_agent) {
        return Err(HttpFetchError::ProtocolError {
            redacted_url: url.redacted(),
            reason: "User-Agent header contains forbidden CR/LF characters".to_owned(),
        });
    }
    for (name, value) in extra_headers {
        if name.is_empty()
            || has_crlf(name)
            || has_crlf(value)
            || name.contains(':')
            || name.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        {
            return Err(HttpFetchError::ProtocolError {
                redacted_url: url.redacted(),
                reason: "request header contains forbidden characters".to_owned(),
            });
        }
    }
    Ok(())
}

pub(super) fn has_crlf(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}
