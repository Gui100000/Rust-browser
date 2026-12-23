//! HTTP/1.1 request wire serialization with header validation and smuggling defenses.

use std::collections::BTreeMap;
use std::io::{self, IoSlice, Write};

use crate::net::url_util::ParsedHttpUrl;
use crate::net::{DEFAULT_ACCEPT_LANGUAGE, HttpFetchError, HttpMethod};

use super::super::{has_crlf, validate_request_headers};

/// Writes an HTTP/1.1 request (with optional bounded body) to `writer`, rejecting CRLF header
/// injection and request smuggling headers.
#[cfg_attr(feature = "net", allow(dead_code))]
pub(crate) fn write_http1_request<W: Write>(
    writer: &mut W,
    method: HttpMethod,
    url: &ParsedHttpUrl,
    user_agent: &str,
    extra_headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
    max_body_bytes: usize,
) -> Result<(), HttpFetchError> {
    validate_request_headers(url, user_agent, extra_headers)?;

    if let Some(body_bytes) = body
        && body_bytes.len() > max_body_bytes
    {
        return Err(HttpFetchError::RequestTooLarge {
            redacted_url: url.redacted(),
            limit_bytes: max_body_bytes,
        });
    }

    let mut request_buf = String::with_capacity(256);
    request_buf.push_str(method.as_str());
    request_buf.push(' ');
    request_buf.push_str(&url.request_target);
    request_buf.push_str(" HTTP/1.1\r\n");
    request_buf.push_str("Host: ");
    request_buf.push_str(&url.host_header());
    request_buf.push_str("\r\n");

    let mut has_user_agent = false;
    let mut has_accept = false;
    let mut has_accept_language = false;
    let mut has_accept_encoding = false;
    let mut has_connection = false;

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
        let lower = name.to_ascii_lowercase();
        // Host and framing headers are always controlled by the wire codec to prevent smuggling.
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "transfer-encoding"
        ) {
            continue;
        }
        if lower == "user-agent" {
            has_user_agent = true;
        } else if lower == "accept" {
            has_accept = true;
        } else if lower == "accept-language" {
            has_accept_language = true;
        } else if lower == "accept-encoding" {
            has_accept_encoding = true;
        } else if lower == "connection" {
            has_connection = true;
        }
        request_buf.push_str(name);
        request_buf.push_str(": ");
        request_buf.push_str(value);
        request_buf.push_str("\r\n");
    }

    if let Some(body_bytes) = body {
        request_buf.push_str("Content-Length: ");
        request_buf.push_str(&body_bytes.len().to_string());
        request_buf.push_str("\r\n");
    } else if matches!(method, HttpMethod::Post | HttpMethod::Put) {
        request_buf.push_str("Content-Length: 0\r\n");
    }

    if !has_user_agent {
        request_buf.push_str("User-Agent: ");
        request_buf.push_str(user_agent);
        request_buf.push_str("\r\n");
    }
    if !has_accept {
        request_buf.push_str(
            "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n",
        );
    }
    if !has_accept_language {
        request_buf.push_str("Accept-Language: ");
        request_buf.push_str(DEFAULT_ACCEPT_LANGUAGE);
        request_buf.push_str("\r\n");
    }
    if !has_accept_encoding {
        #[cfg(feature = "net")]
        request_buf.push_str("Accept-Encoding: gzip, deflate, br, zstd\r\n");
        #[cfg(not(feature = "net"))]
        request_buf.push_str("Accept-Encoding: gzip, deflate\r\n");
    }
    if !has_connection {
        request_buf.push_str("Connection: keep-alive\r\n");
    }
    request_buf.push_str("\r\n");

    let body_slice = body.unwrap_or(&[]);
    write_all_two_slices(writer, request_buf.as_bytes(), body_slice).map_err(|err| {
        HttpFetchError::Io {
            redacted_url: url.redacted(),
            reason: format!("failed to write HTTP/1.1 request: {err}"),
        }
    })?;
    writer.flush().map_err(|err| HttpFetchError::Io {
        redacted_url: url.redacted(),
        reason: format!("failed to flush HTTP/1.1 request: {err}"),
    })?;
    Ok(())
}

#[cfg_attr(feature = "net", allow(dead_code))]
fn write_all_two_slices<W: Write>(
    writer: &mut W,
    mut first: &[u8],
    mut second: &[u8],
) -> io::Result<()> {
    while !first.is_empty() && !second.is_empty() {
        let bufs = [IoSlice::new(first), IoSlice::new(second)];
        match writer.write_vectored(&bufs) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => {
                if n < first.len() {
                    first = &first[n..];
                } else {
                    let rem = n - first.len();
                    first = &[];
                    second = &second[rem..];
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    if !first.is_empty() {
        writer.write_all(first)?;
    }
    if !second.is_empty() {
        writer.write_all(second)?;
    }
    Ok(())
}
