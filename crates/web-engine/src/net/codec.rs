//! Pure-Rust HTTP/1.1 wire codec, bounded `miniz_oxide` gzip/deflate decompression, and opt-in
//! `brotli-decompressor` (`br`) and `ruzstd` (`zstd`) decompression.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, IoSlice, Read, Write};

use super::url_util::ParsedHttpUrl;
use super::{DEFAULT_ACCEPT_LANGUAGE, HttpFetchError, HttpFetchLimits, HttpMethod};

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

fn raw_headers_connection_close(raw_headers: &[(String, String)]) -> bool {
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

/// Maximum number of `1xx` interim informational response heads (excluding `101 Switching
/// Protocols`) skipped before failing closed to prevent unbounded interim-header floods.
pub(crate) const MAX_INTERIM_RESPONSES: usize = 8;

/// Reads and parses an HTTP/1.1 response head and bounded, optionally decompressed body.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn read_http1_response<R: Read>(
    reader: R,
    method: HttpMethod,
    redacted_url: &str,
    limits: &HttpFetchLimits,
) -> Result<(ParsedResponseHead, Vec<u8>), HttpFetchError> {
    read_http1_response_with_stream(reader, method, redacted_url, limits, false)
        .map(|outcome| (outcome.head, outcome.body))
        .map_err(|err| err.error)
}

/// Reads and parses an HTTP/1.1 response head and bounded, optionally decompressed body while
/// returning the underlying `reader` and strict keep-alive reuse eligibility.
pub(crate) fn read_http1_response_with_stream<R: Read>(
    reader: R,
    method: HttpMethod,
    redacted_url: &str,
    limits: &HttpFetchLimits,
    request_connection_close: bool,
) -> Result<ReadResponseOutcome<R>, ReadResponseError> {
    let mut buf_reader = BufReader::new(reader);
    let mut received_any_bytes = false;
    let mut interim_count = 0usize;
    let head = loop {
        let parsed = read_response_head(
            &mut buf_reader,
            redacted_url,
            limits,
            &mut received_any_bytes,
        )
        .map_err(|error| ReadResponseError {
            error,
            received_any_bytes,
        })?;
        if (100..200).contains(&parsed.status_code) && parsed.status_code != 101 {
            interim_count += 1;
            if interim_count > MAX_INTERIM_RESPONSES {
                return Err(ReadResponseError {
                    error: HttpFetchError::ProtocolError {
                        redacted_url: redacted_url.to_owned(),
                        reason: format!(
                            "exceeded maximum interim 1xx responses ({MAX_INTERIM_RESPONSES})"
                        ),
                    },
                    received_any_bytes,
                });
            }
            continue;
        }
        break parsed;
    };

    // Responses to HEAD, 101 Switching Protocols, 204 No Content, and 304 Not Modified carry no
    // HTTP/1.1 message body.
    let no_body = method == HttpMethod::Head
        || head.status_code == 101
        || head.status_code == 204
        || head.status_code == 304;

    if no_body {
        let explicit_bodyless = head.status_code != 101;
        let reusable = head.is_http_1_1
            && explicit_bodyless
            && !request_connection_close
            && !raw_headers_connection_close(&head.raw_headers)
            && buf_reader.buffer().is_empty();
        return Ok(ReadResponseOutcome {
            head,
            body: Vec::new(),
            reader: buf_reader.into_inner(),
            reusable,
        });
    }

    let is_chunked = head
        .headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    let (raw_body, explicit_clean_framing) = if is_chunked {
        read_chunked_body(&mut buf_reader, redacted_url, limits.max_body_bytes).map_err(
            |error| ReadResponseError {
                error,
                received_any_bytes,
            },
        )?
    } else if let Some(cl_val) = head.headers.get("content-length") {
        let declared_len =
            parse_content_length(cl_val, redacted_url).map_err(|error| ReadResponseError {
                error,
                received_any_bytes,
            })?;
        if declared_len > limits.max_body_bytes {
            return Err(ReadResponseError {
                error: HttpFetchError::ResponseTooLarge {
                    redacted_url: redacted_url.to_owned(),
                    limit_bytes: limits.max_body_bytes,
                },
                received_any_bytes,
            });
        }
        let bytes =
            read_exact_bounded(&mut buf_reader, declared_len, redacted_url).map_err(|error| {
                ReadResponseError {
                    error,
                    received_any_bytes,
                }
            })?;
        (bytes, true)
    } else {
        let bytes = read_eof_bounded(&mut buf_reader, redacted_url, limits.max_body_bytes)
            .map_err(|error| ReadResponseError {
                error,
                received_any_bytes,
            })?;
        (bytes, false)
    };

    let body = if raw_body.is_empty() {
        raw_body
    } else {
        match head.headers.get("content-encoding") {
            Some(enc) => match decode_content_encoding_cow(
                &raw_body,
                enc,
                redacted_url,
                limits.max_body_bytes,
            )
            .map_err(|error| ReadResponseError {
                error,
                received_any_bytes,
            })? {
                Cow::Borrowed(_) => raw_body,
                Cow::Owned(decoded) => decoded,
            },
            None => raw_body,
        }
    };

    let reusable = head.is_http_1_1
        && explicit_clean_framing
        && !request_connection_close
        && !raw_headers_connection_close(&head.raw_headers)
        && buf_reader.buffer().is_empty();

    Ok(ReadResponseOutcome {
        head,
        body,
        reader: buf_reader.into_inner(),
        reusable,
    })
}

fn read_response_head<R: BufRead>(
    reader: &mut R,
    redacted_url: &str,
    limits: &HttpFetchLimits,
    received_any_bytes: &mut bool,
) -> Result<ParsedResponseHead, HttpFetchError> {
    let mut total_bytes = 0usize;
    let status_line = read_bounded_line(
        reader,
        limits.max_header_bytes,
        &mut total_bytes,
        redacted_url,
        Some(received_any_bytes),
    )?;
    let (is_http_1_1, status_code) = parse_status_line(&status_line, redacted_url)?;

    let mut headers = BTreeMap::new();
    let mut raw_headers = Vec::new();
    let mut header_count = 0usize;

    loop {
        let line = read_bounded_line(
            reader,
            limits.max_header_bytes,
            &mut total_bytes,
            redacted_url,
            Some(received_any_bytes),
        )?;
        if line.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > limits.max_header_count {
            return Err(HttpFetchError::HeaderLimitExceeded {
                redacted_url: redacted_url.to_owned(),
                reason: format!(
                    "response exceeded max header count ({})",
                    limits.max_header_count
                ),
            });
        }

        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err(HttpFetchError::ProtocolError {
                redacted_url: redacted_url.to_owned(),
                reason: "malformed HTTP response header line".to_owned(),
            });
        };
        let name = raw_name.trim().to_ascii_lowercase();
        let value = raw_val.trim().to_owned();
        if name.is_empty() {
            return Err(HttpFetchError::ProtocolError {
                redacted_url: redacted_url.to_owned(),
                reason: "empty HTTP response header name".to_owned(),
            });
        }

        raw_headers.push((name.clone(), value.clone()));

        // Preserve `Set-Cookie` without comma-folding (RFC 9110 §5.3); fold other headers
        // for backwards-compatible single-value lookups.
        if name == "set-cookie" {
            headers.entry(name).or_insert(value);
        } else {
            headers
                .entry(name)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&value);
                })
                .or_insert(value);
        }
    }

    Ok(ParsedResponseHead {
        is_http_1_1,
        status_code,
        headers,
        raw_headers,
    })
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_total_bytes: usize,
    total_bytes: &mut usize,
    redacted_url: &str,
    mut received_any_bytes: Option<&mut bool>,
) -> Result<String, HttpFetchError> {
    let mut line_bytes = Vec::new();
    loop {
        let available = reader.fill_buf().map_err(|err| HttpFetchError::Io {
            redacted_url: redacted_url.to_owned(),
            reason: format!("failed reading HTTP headers: {err}"),
        })?;
        if available.is_empty() {
            return Err(HttpFetchError::ProtocolError {
                redacted_url: redacted_url.to_owned(),
                reason: "unexpected EOF while reading HTTP response headers".to_owned(),
            });
        }
        if let Some(flag) = received_any_bytes.as_deref_mut() {
            *flag = true;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=pos];
            *total_bytes = total_bytes.saturating_add(chunk.len());
            if *total_bytes > max_total_bytes {
                return Err(HttpFetchError::HeaderLimitExceeded {
                    redacted_url: redacted_url.to_owned(),
                    reason: format!("response headers exceeded {max_total_bytes} bytes"),
                });
            }
            line_bytes.extend_from_slice(chunk);
            reader.consume(pos + 1);
            break;
        }
        let len = available.len();
        *total_bytes = total_bytes.saturating_add(len);
        if *total_bytes > max_total_bytes {
            return Err(HttpFetchError::HeaderLimitExceeded {
                redacted_url: redacted_url.to_owned(),
                reason: format!("response headers exceeded {max_total_bytes} bytes"),
            });
        }
        line_bytes.extend_from_slice(available);
        reader.consume(len);
    }

    while matches!(line_bytes.last(), Some(b'\n' | b'\r')) {
        line_bytes.pop();
    }
    Ok(String::from_utf8_lossy(&line_bytes).into_owned())
}

fn parse_status_line(line: &str, redacted_url: &str) -> Result<(bool, u16), HttpFetchError> {
    let mut parts = line.split_whitespace();
    let Some(version) = parts.next() else {
        return Err(HttpFetchError::ProtocolError {
            redacted_url: redacted_url.to_owned(),
            reason: "empty HTTP status line".to_owned(),
        });
    };
    if !version.starts_with("HTTP/1.") {
        return Err(HttpFetchError::ProtocolError {
            redacted_url: redacted_url.to_owned(),
            reason: "unsupported HTTP response version".to_owned(),
        });
    }
    let is_http_1_1 = version == "HTTP/1.1";
    let Some(code_str) = parts.next() else {
        return Err(HttpFetchError::ProtocolError {
            redacted_url: redacted_url.to_owned(),
            reason: "missing HTTP status code".to_owned(),
        });
    };
    let status_code = code_str
        .parse::<u16>()
        .map_err(|_| HttpFetchError::ProtocolError {
            redacted_url: redacted_url.to_owned(),
            reason: "invalid HTTP status code".to_owned(),
        })?;
    if !(100..=599).contains(&status_code) {
        return Err(HttpFetchError::ProtocolError {
            redacted_url: redacted_url.to_owned(),
            reason: "HTTP status code out of valid range".to_owned(),
        });
    }
    Ok((is_http_1_1, status_code))
}

fn parse_content_length(value: &str, redacted_url: &str) -> Result<usize, HttpFetchError> {
    // Handle duplicate identical Content-Length values joined with ", " per RFC 9112 §6.3.
    let mut parsed: Option<usize> = None;
    for part in value.split(',') {
        let trimmed = part.trim();
        let len = trimmed
            .parse::<usize>()
            .map_err(|_| HttpFetchError::ProtocolError {
                redacted_url: redacted_url.to_owned(),
                reason: "invalid Content-Length header".to_owned(),
            })?;
        match parsed {
            None => parsed = Some(len),
            Some(prev) if prev == len => {}
            Some(_) => {
                return Err(HttpFetchError::ProtocolError {
                    redacted_url: redacted_url.to_owned(),
                    reason: "conflicting Content-Length headers".to_owned(),
                });
            }
        }
    }
    parsed.ok_or_else(|| HttpFetchError::ProtocolError {
        redacted_url: redacted_url.to_owned(),
        reason: "empty Content-Length header".to_owned(),
    })
}

fn read_exact_into_bounded<R: Read>(
    reader: &mut R,
    body: &mut Vec<u8>,
    expected_len: usize,
    redacted_url: &str,
) -> Result<(), HttpFetchError> {
    body.reserve(expected_len.min(64 * 1024));
    let mut remaining = expected_len;
    let mut chunk = [0u8; 8192];
    while remaining > 0 {
        let to_read = remaining.min(chunk.len());
        let n = reader
            .read(&mut chunk[..to_read])
            .map_err(|err| HttpFetchError::Io {
                redacted_url: redacted_url.to_owned(),
                reason: format!("failed reading HTTP response body: {err}"),
            })?;
        if n == 0 {
            return Err(HttpFetchError::ProtocolError {
                redacted_url: redacted_url.to_owned(),
                reason: "unexpected EOF before Content-Length bytes were received".to_owned(),
            });
        }
        body.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }
    Ok(())
}

fn read_exact_bounded<R: Read>(
    reader: &mut R,
    expected_len: usize,
    redacted_url: &str,
) -> Result<Vec<u8>, HttpFetchError> {
    let mut body = Vec::new();
    read_exact_into_bounded(reader, &mut body, expected_len, redacted_url)?;
    Ok(body)
}

fn read_eof_bounded<R: Read>(
    reader: &mut R,
    redacted_url: &str,
    max_body_bytes: usize,
) -> Result<Vec<u8>, HttpFetchError> {
    let mut body = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(n) => n,
            // Many real-world HTTPS servers close the TCP connection without sending a TLS
            // `close_notify` alert, which `rustls` surfaces as `UnexpectedEof`. When response
            // bytes have already been received in a close-delimited body, treat this as EOF.
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && !body.is_empty() => 0,
            Err(err) => {
                return Err(HttpFetchError::Io {
                    redacted_url: redacted_url.to_owned(),
                    reason: format!("failed reading HTTP response body: {err}"),
                });
            }
        };
        if n == 0 {
            break;
        }
        if body.len().saturating_add(n) > max_body_bytes {
            return Err(HttpFetchError::ResponseTooLarge {
                redacted_url: redacted_url.to_owned(),
                limit_bytes: max_body_bytes,
            });
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    redacted_url: &str,
    max_body_bytes: usize,
) -> Result<(Vec<u8>, bool), HttpFetchError> {
    const MAX_CHUNK_SIZE_LINE_BYTES: usize = 8 * 1024;
    const MAX_TRAILER_BYTES: usize = 64 * 1024;

    let mut body = Vec::new();
    let max_chunks = max_body_bytes.max(1024);
    let mut chunk_count = 0usize;
    let mut clean_termination = true;

    loop {
        chunk_count += 1;
        if chunk_count > max_chunks {
            return Err(HttpFetchError::ProtocolError {
                redacted_url: redacted_url.to_owned(),
                reason: "chunked transfer-encoding exceeded maximum chunk count".to_owned(),
            });
        }
        let mut line_bytes = 0usize;
        let size_line = read_bounded_line(
            reader,
            MAX_CHUNK_SIZE_LINE_BYTES,
            &mut line_bytes,
            redacted_url,
            None,
        )?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size =
            usize::from_str_radix(size_hex, 16).map_err(|_| HttpFetchError::ProtocolError {
                redacted_url: redacted_url.to_owned(),
                reason: "invalid chunked transfer-encoding size".to_owned(),
            })?;

        if chunk_size == 0 {
            // Consume optional trailer lines until empty line. If the server closes the socket
            // (or TLS without `close_notify`) immediately after `0\r\n`, the chunked payload is
            // already complete so treat EOF here as termination, but mark the connection as not
            // cleanly reusable for keep-alive pooling.
            let mut trailer_bytes = 0usize;
            loop {
                match read_bounded_line(
                    reader,
                    MAX_TRAILER_BYTES,
                    &mut trailer_bytes,
                    redacted_url,
                    None,
                ) {
                    Ok(trailer) if trailer.is_empty() => break,
                    Ok(_) => {}
                    Err(HttpFetchError::ProtocolError { ref reason, .. })
                        if reason.contains("unexpected EOF") =>
                    {
                        clean_termination = false;
                        break;
                    }
                    Err(HttpFetchError::Io { ref reason, .. })
                        if reason.contains("unexpected end of file")
                            || reason.contains("UnexpectedEof") =>
                    {
                        clean_termination = false;
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
            break;
        }

        if body.len().saturating_add(chunk_size) > max_body_bytes {
            return Err(HttpFetchError::ResponseTooLarge {
                redacted_url: redacted_url.to_owned(),
                limit_bytes: max_body_bytes,
            });
        }

        read_exact_into_bounded(reader, &mut body, chunk_size, redacted_url)?;

        // Expect trailing CRLF after each chunk payload.
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|err| HttpFetchError::Io {
                redacted_url: redacted_url.to_owned(),
                reason: format!("failed reading chunk terminator: {err}"),
            })?;
        if crlf != *b"\r\n" {
            return Err(HttpFetchError::ProtocolError {
                redacted_url: redacted_url.to_owned(),
                reason: "missing CRLF after chunk payload".to_owned(),
            });
        }
    }

    Ok((body, clean_termination))
}

/// Maximum number of stacked `Content-Encoding` tokens accepted in a single HTTP response
/// (counting repeated `identity` tokens) to prevent chained decompression DoS.
pub(crate) const MAX_CONTENT_ENCODING_LAYERS: usize = 4;

/// Maximum cumulative decoded bytes multiplier across stacked `Content-Encoding` layers
/// relative to `max_body_bytes`.
const MAX_CUMULATIVE_DECODED_BYTES_MULTIPLIER: usize = 2;

/// Decodes `gzip` / `x-gzip` / `deflate` / `br` (when `net` is enabled) / `identity` content
/// encodings with a strict upper bound on stacked layers and cumulative decompressed size to
/// prevent decompression-bomb memory/CPU exhaustion, borrowing `raw` without copying when only
/// `identity` (or empty) encodings apply.
pub(crate) fn decode_content_encoding_cow<'a>(
    raw: &'a [u8],
    encoding_header: &str,
    redacted_url: &str,
    max_body_bytes: usize,
) -> Result<Cow<'a, [u8]>, HttpFetchError> {
    if encoding_header.trim().is_empty() {
        return Ok(Cow::Borrowed(raw));
    }

    let encodings: Vec<&str> = encoding_header
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if encodings.len() > MAX_CONTENT_ENCODING_LAYERS {
        return Err(HttpFetchError::DecompressionError {
            redacted_url: redacted_url.to_owned(),
            reason: format!(
                "Content-Encoding chain has {} layers, exceeding maximum of {MAX_CONTENT_ENCODING_LAYERS}",
                encodings.len()
            ),
        });
    }

    let cumulative_budget = max_body_bytes.saturating_mul(MAX_CUMULATIVE_DECODED_BYTES_MULTIPLIER);
    let mut cumulative_decoded_bytes = 0usize;

    // Apply decoders in reverse order of Content-Encoding application (RFC 9110 §8.4).
    let mut current: Cow<'a, [u8]> = Cow::Borrowed(raw);
    for &enc in encodings.iter().rev() {
        if enc.eq_ignore_ascii_case("identity") {
            continue;
        }

        let remaining_budget = cumulative_budget.saturating_sub(cumulative_decoded_bytes);
        let layer_limit = max_body_bytes.min(remaining_budget);

        let decoded_res = if enc.eq_ignore_ascii_case("gzip") || enc.eq_ignore_ascii_case("x-gzip")
        {
            decompress_gzip_bounded(&current, redacted_url, layer_limit)
        } else if enc.eq_ignore_ascii_case("deflate") || enc.eq_ignore_ascii_case("x-deflate") {
            decompress_deflate_bounded(&current, redacted_url, layer_limit)
        } else if enc.eq_ignore_ascii_case("br") {
            #[cfg(feature = "net")]
            {
                decompress_brotli_bounded(&current, redacted_url, layer_limit)
            }
            #[cfg(not(feature = "net"))]
            {
                return Err(HttpFetchError::DecompressionError {
                    redacted_url: redacted_url.to_owned(),
                    reason:
                        "Brotli (br) Content-Encoding requires the opt-in `web-engine/net` Cargo feature"
                            .to_owned(),
                });
            }
        } else if enc.eq_ignore_ascii_case("zstd") {
            #[cfg(feature = "net")]
            {
                super::zstd_codec::decompress_zstd_bounded(&current, redacted_url, layer_limit)
            }
            #[cfg(not(feature = "net"))]
            {
                return Err(HttpFetchError::DecompressionError {
                    redacted_url: redacted_url.to_owned(),
                    reason:
                        "Zstandard (zstd) Content-Encoding requires the opt-in `web-engine/net` Cargo feature"
                            .to_owned(),
                });
            }
        } else {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: format!(
                    "unsupported Content-Encoding '{}'",
                    enc.to_ascii_lowercase()
                ),
            });
        };

        let decoded = match decoded_res {
            Ok(bytes) => bytes,
            Err(HttpFetchError::ResponseTooLarge { redacted_url, .. })
                if layer_limit < max_body_bytes =>
            {
                return Err(HttpFetchError::ResponseTooLarge {
                    redacted_url,
                    limit_bytes: cumulative_budget,
                });
            }
            Err(err) => return Err(err),
        };

        cumulative_decoded_bytes = cumulative_decoded_bytes
            .checked_add(decoded.len())
            .filter(|&total| total <= cumulative_budget)
            .ok_or_else(|| HttpFetchError::ResponseTooLarge {
                redacted_url: redacted_url.to_owned(),
                limit_bytes: cumulative_budget,
            })?;
        current = Cow::Owned(decoded);
    }
    Ok(current)
}

/// Decodes `gzip` / `x-gzip` / `deflate` / `br` / `zstd` (when `net` is enabled) / `identity`
/// content encodings with a strict upper bound on decompressed size to prevent decompression-bomb
/// memory exhaustion.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn decode_content_encoding(
    raw: &[u8],
    encoding_header: &str,
    redacted_url: &str,
    max_body_bytes: usize,
) -> Result<Vec<u8>, HttpFetchError> {
    decode_content_encoding_cow(raw, encoding_header, redacted_url, max_body_bytes)
        .map(Cow::into_owned)
}

/// Pure-Rust bounded Brotli (`br`) decompression using `brotli-decompressor` with strict
/// decompression-bomb enforcement against `max_output_bytes`.
#[cfg(feature = "net")]
pub(crate) fn decompress_brotli_bounded(
    data: &[u8],
    redacted_url: &str,
    max_output_bytes: usize,
) -> Result<Vec<u8>, HttpFetchError> {
    if data.is_empty() {
        return Err(HttpFetchError::DecompressionError {
            redacted_url: redacted_url.to_owned(),
            reason: "empty Brotli stream".to_owned(),
        });
    }

    let mut decoder = brotli_decompressor::Decompressor::new(data, 4096);
    let mut output = Vec::new();
    let mut chunk = [0u8; 8192];

    loop {
        let remaining = max_output_bytes.saturating_sub(output.len());
        let read_len = chunk.len().min(remaining.saturating_add(1));
        let n = decoder.read(&mut chunk[..read_len]).map_err(|err| {
            HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: format!("Brotli decompression failed: {err}"),
            }
        })?;
        if n == 0 {
            break;
        }
        if output.len().saturating_add(n) > max_output_bytes {
            return Err(HttpFetchError::ResponseTooLarge {
                redacted_url: redacted_url.to_owned(),
                limit_bytes: max_output_bytes,
            });
        }
        output.extend_from_slice(&chunk[..n]);
    }

    Ok(output)
}

/// Pure-Rust RFC 1952 single- and multi-member gzip decompression using `miniz_oxide` with
/// strict cumulative output size bound and per-member CRC-32 / ISIZE integrity verification.
pub(crate) fn decompress_gzip_bounded(
    data: &[u8],
    redacted_url: &str,
    max_output_bytes: usize,
) -> Result<Vec<u8>, HttpFetchError> {
    if data.len() < 18 {
        return Err(HttpFetchError::DecompressionError {
            redacted_url: redacted_url.to_owned(),
            reason: "invalid gzip header".to_owned(),
        });
    }

    let mut output = Vec::new();
    let mut offset = 0usize;

    while offset < data.len() {
        let remaining_data = &data[offset..];
        let header_len = parse_gzip_member_header(remaining_data, redacted_url)?;
        let deflate_input = &remaining_data[header_len..];
        let remaining_budget = max_output_bytes.saturating_sub(output.len());

        let (member_out, in_consumed) = inflate_raw_deflate_member(
            deflate_input,
            redacted_url,
            remaining_budget,
            max_output_bytes,
        )?;

        let trailer_start = header_len + in_consumed;
        if trailer_start + 8 > remaining_data.len() {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "truncated gzip member trailer".to_owned(),
            });
        }

        let expected_crc = u32::from_le_bytes([
            remaining_data[trailer_start],
            remaining_data[trailer_start + 1],
            remaining_data[trailer_start + 2],
            remaining_data[trailer_start + 3],
        ]);
        let expected_isize = u32::from_le_bytes([
            remaining_data[trailer_start + 4],
            remaining_data[trailer_start + 5],
            remaining_data[trailer_start + 6],
            remaining_data[trailer_start + 7],
        ]);

        let actual_crc = crc32_ieee(&member_out);
        let actual_isize = (member_out.len() as u64 & 0xffff_ffff) as u32;
        if actual_crc != expected_crc || actual_isize != expected_isize {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "gzip trailer CRC32/ISIZE mismatch".to_owned(),
            });
        }

        output.extend_from_slice(&member_out);
        offset += trailer_start + 8;
    }

    Ok(output)
}

fn parse_gzip_member_header(data: &[u8], redacted_url: &str) -> Result<usize, HttpFetchError> {
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err(HttpFetchError::DecompressionError {
            redacted_url: redacted_url.to_owned(),
            reason: "invalid gzip header".to_owned(),
        });
    }

    let flags = data[3];
    // Reserved flag bits (bits 5..7) must be zero per RFC 1952.
    if (flags & 0xe0) != 0 {
        return Err(HttpFetchError::DecompressionError {
            redacted_url: redacted_url.to_owned(),
            reason: "invalid gzip header flags".to_owned(),
        });
    }

    let mut pos = 10usize;
    let max_header_end = data.len() - 8;

    // FEXTRA
    if (flags & 0x04) != 0 {
        if pos + 2 > max_header_end {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "truncated gzip FEXTRA header".to_owned(),
            });
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + xlen > max_header_end {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "truncated gzip FEXTRA payload".to_owned(),
            });
        }
        pos += xlen;
    }

    // FNAME (null-terminated)
    if (flags & 0x08) != 0 {
        let Some(nul) = data[pos..max_header_end].iter().position(|&b| b == 0) else {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "unterminated gzip FNAME field".to_owned(),
            });
        };
        pos += nul + 1;
    }

    // FCOMMENT (null-terminated)
    if (flags & 0x10) != 0 {
        let Some(nul) = data[pos..max_header_end].iter().position(|&b| b == 0) else {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "unterminated gzip FCOMMENT field".to_owned(),
            });
        };
        pos += nul + 1;
    }

    // FHCRC (2-byte header CRC16)
    if (flags & 0x02) != 0 {
        if pos + 2 > max_header_end {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "truncated gzip FHCRC field".to_owned(),
            });
        }
        pos += 2;
    }

    Ok(pos)
}

fn inflate_raw_deflate_member(
    deflate_input: &[u8],
    redacted_url: &str,
    remaining_budget: usize,
    total_limit_bytes: usize,
) -> Result<(Vec<u8>, usize), HttpFetchError> {
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

    let mut decompressor = DecompressorOxide::new();
    let initial_cap = remaining_budget.min(4096);
    let mut out_buf = vec![0u8; initial_cap];
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;

    loop {
        let (status, in_consumed, out_written) = decompress(
            &mut decompressor,
            &deflate_input[in_pos..],
            &mut out_buf,
            out_pos,
            inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        );
        in_pos += in_consumed;
        out_pos += out_written;

        match status {
            TINFLStatus::Done => {
                out_buf.truncate(out_pos);
                return Ok((out_buf, in_pos));
            }
            TINFLStatus::HasMoreOutput => {
                if out_buf.len() >= remaining_budget {
                    return Err(HttpFetchError::ResponseTooLarge {
                        redacted_url: redacted_url.to_owned(),
                        limit_bytes: total_limit_bytes,
                    });
                }
                let next_len = out_buf
                    .len()
                    .saturating_mul(2)
                    .max(4096)
                    .min(remaining_budget);
                out_buf.resize(next_len, 0);
            }
            other => {
                return Err(HttpFetchError::DecompressionError {
                    redacted_url: redacted_url.to_owned(),
                    reason: format!("gzip inflate failed ({})", tinfl_status_description(other)),
                });
            }
        }
    }
}

/// Pure-Rust bounded `deflate` decompression using `miniz_oxide` (RFC 1950 zlib-wrapped first,
/// falling back to RFC 1951 raw deflate for non-compliant servers).
pub(crate) fn decompress_deflate_bounded(
    data: &[u8],
    redacted_url: &str,
    max_output_bytes: usize,
) -> Result<Vec<u8>, HttpFetchError> {
    match miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(data, max_output_bytes) {
        Ok(bytes) => Ok(bytes),
        Err(err) if err.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
            Err(HttpFetchError::ResponseTooLarge {
                redacted_url: redacted_url.to_owned(),
                limit_bytes: max_output_bytes,
            })
        }
        Err(_) => miniz_oxide::inflate::decompress_to_vec_with_limit(data, max_output_bytes)
            .map_err(|err| match err.status {
                miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
                    HttpFetchError::ResponseTooLarge {
                        redacted_url: redacted_url.to_owned(),
                        limit_bytes: max_output_bytes,
                    }
                }
                _ => HttpFetchError::DecompressionError {
                    redacted_url: redacted_url.to_owned(),
                    reason: format!(
                        "deflate inflate failed ({})",
                        tinfl_status_description(err.status)
                    ),
                },
            }),
    }
}

fn tinfl_status_description(status: miniz_oxide::inflate::TINFLStatus) -> &'static str {
    use miniz_oxide::inflate::TINFLStatus;
    match status {
        TINFLStatus::FailedCannotMakeProgress => "stream cannot make progress",
        TINFLStatus::BadParam => "invalid decompression parameters",
        TINFLStatus::Adler32Mismatch => "Adler-32 checksum mismatch",
        TINFLStatus::Failed => "corrupted compressed stream",
        TINFLStatus::NeedsMoreInput => "truncated compressed stream",
        TINFLStatus::HasMoreOutput => "decompressed output exceeded buffer limit",
        TINFLStatus::Done => "completed",
        _ => "decompression error",
    }
}

/// Computes standard IEEE 802.3 CRC-32 (used for RFC 1952 gzip trailer verification).
pub(crate) fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn has_crlf(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}
