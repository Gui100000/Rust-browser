//! Bounded HTTP/1.1 request reader, deadline enforcement, and keep-alive framing helpers.

#![forbid(unsafe_code)]

use std::io::{self, ErrorKind, Read};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::chunked::read_chunked_body;
use super::{HttpReadError, HttpRequest, MAX_HTTP_HEADER_BYTES, MAX_HTTP_HEADERS};

/// Reads and parses a single HTTP/1.1 request from `stream`, enforcing [`MAX_HTTP_HEADER_BYTES`]
/// and `max_body_bytes` strictly BEFORE allocating the body buffer.
///
/// # Errors
/// Returns [`HttpReadError`] on I/O failure, EOF, malformed syntax, or limit violations.
pub fn read_http_request<R: Read>(
    stream: &mut R,
    max_body_bytes: usize,
) -> Result<HttpRequest, HttpReadError> {
    read_http_request_with_deadline(stream, max_body_bytes, None)
}

/// Reads and parses a single HTTP/1.1 request from a [`TcpStream`] with a strict cumulative
/// `total_timeout` spanning both header and body reads.
///
/// Tightens the socket read timeout to the remaining deadline before every read so Slowloris
/// clients cannot extend worker occupancy by trickling bytes.
///
/// # Errors
/// Returns [`HttpReadError::Timeout`] when `total_timeout` elapses, or other [`HttpReadError`]
/// variants on I/O failure, EOF, malformed syntax, or limit violations.
pub fn read_http_request_with_timeout(
    stream: &mut TcpStream,
    max_body_bytes: usize,
    total_timeout: Duration,
) -> Result<HttpRequest, HttpReadError> {
    let mut carry = Vec::new();
    read_http_request_with_timeout_buffered(stream, &mut carry, max_body_bytes, total_timeout)
}

/// Reads and parses a single HTTP/1.1 request from a [`TcpStream`] with a strict cumulative
/// `total_timeout`, preserving any already-read bytes beyond the end of the request body in
/// `carry` for subsequent keep-alive requests on the same connection.
///
/// # Errors
/// Returns [`HttpReadError::Timeout`] when `total_timeout` elapses, or other [`HttpReadError`]
/// variants on I/O failure, EOF, malformed syntax, or limit violations.
pub(crate) fn read_http_request_with_timeout_buffered(
    stream: &mut TcpStream,
    carry: &mut Vec<u8>,
    max_body_bytes: usize,
    total_timeout: Duration,
) -> Result<HttpRequest, HttpReadError> {
    let deadline = Instant::now() + total_timeout.max(Duration::from_millis(1));
    let mut reader = DeadlineTcpReader { stream, deadline };
    read_http_request_inner(&mut reader, carry, max_body_bytes, Some(deadline))
}

/// Waits up to `idle_timeout` for the first byte of the next HTTP/1.1 keep-alive request,
/// returning `true` when bytes were buffered into `carry` or `false` on EOF, idle expiry,
/// shutdown, or socket error.
pub(crate) fn wait_for_next_keep_alive_bytes(
    stream: &mut TcpStream,
    carry: &mut Vec<u8>,
    idle_timeout: Duration,
    shutdown: &AtomicBool,
) -> bool {
    let deadline = Instant::now() + idle_timeout;
    let mut buf = [0u8; 512];
    while !shutdown.load(Ordering::SeqCst) {
        let Some(remaining) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return false;
        };
        let slice = remaining
            .min(Duration::from_millis(250))
            .max(Duration::from_millis(1));
        let _ = stream.set_read_timeout(Some(slice));
        match stream.read(&mut buf) {
            Ok(0) => return false,
            Ok(n) => {
                carry.extend_from_slice(&buf[..n]);
                return true;
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::Interrupted | ErrorKind::TimedOut | ErrorKind::WouldBlock
                ) => {}
            Err(_) => return false,
        }
    }
    false
}

struct DeadlineTcpReader<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

impl Read for DeadlineTcpReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "HTTP request deadline exceeded",
            ));
        }
        let remaining = self.deadline.saturating_duration_since(now);
        let _ = self
            .stream
            .set_read_timeout(Some(remaining.max(Duration::from_millis(1))));
        self.stream.read(buf)
    }
}

/// Reads and parses a single HTTP/1.1 request from `stream`, enforcing [`MAX_HTTP_HEADER_BYTES`],
/// `max_body_bytes` strictly BEFORE allocating the body buffer, and an optional cumulative
/// `deadline` across all header and body reads.
///
/// # Errors
/// Returns [`HttpReadError::Timeout`] when `deadline` elapses, or other [`HttpReadError`]
/// variants on I/O failure, EOF, malformed syntax, or limit violations.
pub fn read_http_request_with_deadline<R: Read>(
    stream: &mut R,
    max_body_bytes: usize,
    deadline: Option<Instant>,
) -> Result<HttpRequest, HttpReadError> {
    let mut carry = Vec::new();
    read_http_request_inner(stream, &mut carry, max_body_bytes, deadline)
}

fn read_http_request_inner<R: Read>(
    stream: &mut R,
    carry: &mut Vec<u8>,
    max_body_bytes: usize,
    deadline: Option<Instant>,
) -> Result<HttpRequest, HttpReadError> {
    let mut header_buf = std::mem::take(carry);
    if header_buf.capacity() < 512 {
        header_buf.reserve(512 - header_buf.len());
    }
    let mut chunk = [0u8; 512];
    let header_end;

    loop {
        if let Some(pos) = find_header_end(&header_buf) {
            if pos > MAX_HTTP_HEADER_BYTES {
                return Err(HttpReadError::HeadersTooLarge);
            }
            header_end = pos;
            break;
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            return Err(HttpReadError::Timeout);
        }
        if header_buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(HttpReadError::HeadersTooLarge);
        }
        let remaining = MAX_HTTP_HEADER_BYTES - header_buf.len();
        let to_read = remaining.min(chunk.len());
        let n = match stream.read(&mut chunk[..to_read]) {
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err)
                if deadline.is_some()
                    && matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
            {
                return Err(HttpReadError::Timeout);
            }
            Err(err) => return Err(HttpReadError::Io(err)),
        };
        if n == 0 {
            if header_buf.is_empty() {
                return Err(HttpReadError::Eof);
            }
            return Err(HttpReadError::MalformedRequest(
                "unexpected EOF while reading HTTP headers".to_owned(),
            ));
        }
        header_buf.extend_from_slice(&chunk[..n]);
    }

    let header_delim_len = if header_buf[header_end..].starts_with(b"\r\n\r\n") {
        4
    } else if header_buf[header_end..].starts_with(b"\n\n") {
        2
    } else {
        0
    };
    let header_section_end = header_end + header_delim_len;
    let header_section = &header_buf[..header_section_end];
    let body_prefix = &header_buf[header_section_end..];

    let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
    let mut parsed = httparse::Request::new(&mut raw_headers);
    match parsed.parse(header_section) {
        Ok(httparse::Status::Complete(consumed)) if consumed == header_section_end => {}
        Ok(httparse::Status::Complete(_) | httparse::Status::Partial) => {
            return Err(HttpReadError::MalformedRequest(
                "incomplete or trailing data in HTTP header section".to_owned(),
            ));
        }
        Err(httparse::Error::TooManyHeaders) => return Err(HttpReadError::HeadersTooLarge),
        Err(err) => {
            return Err(HttpReadError::MalformedRequest(format!(
                "malformed HTTP request: {err}"
            )));
        }
    }

    let method = parsed
        .method
        .ok_or_else(|| HttpReadError::MalformedRequest("missing HTTP method".to_owned()))?
        .to_owned();
    let raw_target = parsed
        .path
        .ok_or_else(|| HttpReadError::MalformedRequest("missing HTTP target".to_owned()))?;
    let version = match parsed.version {
        Some(0) => "HTTP/1.0".to_owned(),
        Some(1) => "HTTP/1.1".to_owned(),
        _ => {
            return Err(HttpReadError::MalformedRequest(
                "invalid HTTP/1.x request line".to_owned(),
            ));
        }
    };

    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (raw_target.to_owned(), None),
    };

    let mut headers = Vec::with_capacity(parsed.headers.len());
    let mut host_count = 0usize;
    let mut content_length_count = 0usize;
    for hdr in parsed.headers {
        let name = hdr.name;
        let val = std::str::from_utf8(hdr.value).map_err(|_| {
            HttpReadError::MalformedRequest("HTTP headers must be valid UTF-8".into())
        })?;
        if val.contains('\r') || val.contains('\n') || val.contains('\0') {
            return Err(HttpReadError::MalformedRequest(
                "invalid control character in HTTP header line".to_owned(),
            ));
        }
        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 {
                return Err(HttpReadError::MalformedRequest(
                    "duplicate Host header is not allowed".to_owned(),
                ));
            }
        }
        if name.eq_ignore_ascii_case("content-length") {
            content_length_count += 1;
            if content_length_count > 1 {
                return Err(HttpReadError::MalformedRequest(
                    "duplicate Content-Length header is not allowed".to_owned(),
                ));
            }
        }
        headers.push((name.to_owned(), val.trim().to_owned()));
    }

    let transfer_encodings: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        .map(|(_, v)| v.as_str())
        .collect();
    let has_content_length = content_length_count > 0;

    let body = if !transfer_encodings.is_empty() {
        // Reject Transfer-Encoding + Content-Length request smuggling (RFC 9112 §6.3).
        if has_content_length {
            return Err(HttpReadError::MalformedRequest(
                "request cannot specify both Transfer-Encoding and Content-Length".to_owned(),
            ));
        }
        // Only single-coding `chunked` is accepted; reject unknown/stacked codings fail-closed.
        let codings: Vec<&str> = transfer_encodings
            .iter()
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if codings.len() != 1 || !codings[0].eq_ignore_ascii_case("chunked") {
            return Err(HttpReadError::UnsupportedTransferEncoding);
        }
        read_chunked_body(stream, body_prefix, carry, max_body_bytes, deadline)?
    } else {
        let content_length = match headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        {
            None => 0usize,
            Some((_, raw_len)) => raw_len.parse::<usize>().map_err(|_| {
                HttpReadError::MalformedRequest("invalid Content-Length header".to_owned())
            })?,
        };

        if content_length > max_body_bytes {
            return Err(HttpReadError::BodyTooLarge {
                max_bytes: max_body_bytes,
            });
        }

        let mut body = Vec::with_capacity(content_length);
        if content_length > 0 {
            let copy_len = body_prefix.len().min(content_length);
            body.extend_from_slice(&body_prefix[..copy_len]);
            let remaining = content_length - copy_len;
            if remaining > 0 {
                let mut offset = body.len();
                body.resize(content_length, 0);
                while offset < content_length {
                    if let Some(dl) = deadline
                        && Instant::now() >= dl
                    {
                        return Err(HttpReadError::Timeout);
                    }
                    match stream.read(&mut body[offset..]) {
                        Ok(0) => {
                            return Err(HttpReadError::Io(io::Error::new(
                                ErrorKind::UnexpectedEof,
                                "unexpected EOF while reading HTTP body",
                            )));
                        }
                        Ok(n) => offset += n,
                        Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                        Err(err)
                            if deadline.is_some()
                                && matches!(
                                    err.kind(),
                                    ErrorKind::TimedOut | ErrorKind::WouldBlock
                                ) =>
                        {
                            return Err(HttpReadError::Timeout);
                        }
                        Err(err) => return Err(HttpReadError::Io(err)),
                    }
                }
            }
        }
        if body_prefix.len() > content_length {
            carry.extend_from_slice(&body_prefix[content_length..]);
        }
        body
    };

    Ok(HttpRequest {
        method,
        path,
        query,
        version,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| buf.windows(2).position(|w| w == b"\n\n"))
}

/// Returns `true` if `req` permits persistent HTTP keep-alive reuse under RFC 9112 §9.3.
///
/// Any `Connection` token matching `close` (case-insensitive) opts out fail-closed.
/// `HTTP/1.1` defaults to persistent; `HTTP/1.0` requires an explicit `keep-alive` token.
#[must_use]
pub fn request_wants_keep_alive(req: &HttpRequest) -> bool {
    let mut has_keep_alive = false;
    for token in req
        .header_values("connection")
        .flat_map(|v| v.split(','))
        .map(str::trim)
    {
        if token.eq_ignore_ascii_case("close") {
            return false;
        }
        has_keep_alive |= token.eq_ignore_ascii_case("keep-alive");
    }
    req.version.eq_ignore_ascii_case("HTTP/1.1")
        || (req.version.eq_ignore_ascii_case("HTTP/1.0") && has_keep_alive)
}
