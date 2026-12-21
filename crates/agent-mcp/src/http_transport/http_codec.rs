//! Bounded, zero-dependency HTTP/1.1 request/response & SSE codec with loopback origin validation.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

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

    let (header_bytes, leftover) = header_buf.split_at(header_end);
    let body_prefix = if leftover.starts_with(b"\r\n\r\n") {
        &leftover[4..]
    } else if leftover.starts_with(b"\n\n") {
        &leftover[2..]
    } else {
        leftover
    };

    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|_| HttpReadError::MalformedRequest("HTTP headers must be valid UTF-8".into()))?;
    let mut lines = header_text.split('\n');
    let request_line = lines
        .next()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .ok_or_else(|| HttpReadError::MalformedRequest("missing HTTP request line".to_owned()))?;
    if request_line.contains('\r') || request_line.contains('\0') {
        return Err(HttpReadError::MalformedRequest(
            "invalid control character in HTTP request line".to_owned(),
        ));
    }

    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HttpReadError::MalformedRequest("missing HTTP method".to_owned()))?
        .to_owned();
    let raw_target = parts
        .next()
        .ok_or_else(|| HttpReadError::MalformedRequest("missing HTTP target".to_owned()))?;
    let version = parts
        .next()
        .ok_or_else(|| HttpReadError::MalformedRequest("missing HTTP version".to_owned()))?
        .to_owned();
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(HttpReadError::MalformedRequest(
            "invalid HTTP/1.x request line".to_owned(),
        ));
    }

    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (raw_target.to_owned(), None),
    };

    let mut headers = Vec::new();
    let mut host_count = 0usize;
    let mut content_length_count = 0usize;
    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.contains('\r') || line.contains('\0') {
            return Err(HttpReadError::MalformedRequest(
                "invalid control character in HTTP header line".to_owned(),
            ));
        }
        if headers.len() >= MAX_HTTP_HEADERS {
            return Err(HttpReadError::HeadersTooLarge);
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(HttpReadError::MalformedRequest(
                "malformed HTTP header line".to_owned(),
            ));
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b':' | b'(' | b')'))
        {
            return Err(HttpReadError::MalformedRequest(
                "invalid HTTP header name".to_owned(),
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

const MAX_CHUNK_LINE_BYTES: usize = 256;
const MAX_CHUNK_TRAILER_BYTES: usize = 4096;

fn read_chunked_body<R: Read>(
    stream: &mut R,
    prefix: &[u8],
    carry: &mut Vec<u8>,
    max_body_bytes: usize,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, HttpReadError> {
    let mut buf = prefix.to_vec();
    let mut cursor = 0usize;
    let mut decoded = Vec::new();

    loop {
        let line = read_crlf_line(
            stream,
            &mut buf,
            &mut cursor,
            MAX_CHUNK_LINE_BYTES,
            deadline,
        )?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HttpReadError::MalformedRequest(
                "invalid chunk size in Transfer-Encoding: chunked body".to_owned(),
            ));
        }
        let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            HttpReadError::MalformedRequest("chunk size overflow in chunked body".to_owned())
        })?;

        if chunk_size == 0 {
            // Consume optional trailer headers terminated by an empty CRLF line.
            let mut trailer_bytes = 0usize;
            loop {
                let trailer = read_crlf_line(
                    stream,
                    &mut buf,
                    &mut cursor,
                    MAX_CHUNK_TRAILER_BYTES.saturating_sub(trailer_bytes).max(2),
                    deadline,
                )?;
                if trailer.is_empty() {
                    break;
                }
                trailer_bytes = trailer_bytes.saturating_add(trailer.len() + 2);
                if trailer_bytes > MAX_CHUNK_TRAILER_BYTES {
                    return Err(HttpReadError::HeadersTooLarge);
                }
            }
            break;
        }

        if decoded.len().saturating_add(chunk_size) > max_body_bytes {
            return Err(HttpReadError::BodyTooLarge {
                max_bytes: max_body_bytes,
            });
        }

        // Need `chunk_size` payload bytes + trailing `\r\n`.
        let needed = chunk_size
            .checked_add(2)
            .ok_or(HttpReadError::BodyTooLarge {
                max_bytes: max_body_bytes,
            })?;
        ensure_buffered(stream, &mut buf, &mut cursor, needed, deadline)?;
        decoded.extend_from_slice(&buf[cursor..cursor + chunk_size]);
        if &buf[cursor + chunk_size..cursor + chunk_size + 2] != b"\r\n" {
            return Err(HttpReadError::MalformedRequest(
                "missing CRLF terminator after chunk data".to_owned(),
            ));
        }
        cursor += needed;
        compact_buffer(&mut buf, &mut cursor);
    }

    if cursor < buf.len() {
        carry.extend_from_slice(&buf[cursor..]);
    }
    Ok(decoded)
}

fn compact_buffer(buf: &mut Vec<u8>, cursor: &mut usize) {
    if *cursor > 0 && (*cursor >= 4096 || *cursor == buf.len()) {
        buf.drain(..*cursor);
        *cursor = 0;
    }
}

fn ensure_buffered<R: Read>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    cursor: &mut usize,
    needed: usize,
    deadline: Option<Instant>,
) -> Result<(), HttpReadError> {
    let mut tmp = [0u8; 1024];
    while buf.len().saturating_sub(*cursor) < needed {
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            return Err(HttpReadError::Timeout);
        }
        let missing = needed - buf.len().saturating_sub(*cursor);
        let to_read = missing.min(tmp.len());
        match stream.read(&mut tmp[..to_read]) {
            Ok(0) => {
                return Err(HttpReadError::Io(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading chunked HTTP body",
                )));
            }
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err)
                if deadline.is_some()
                    && matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
            {
                return Err(HttpReadError::Timeout);
            }
            Err(err) => return Err(HttpReadError::Io(err)),
        }
    }
    Ok(())
}

fn read_crlf_line<R: Read>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    cursor: &mut usize,
    max_len: usize,
    deadline: Option<Instant>,
) -> Result<String, HttpReadError> {
    let mut tmp = [0u8; 256];
    loop {
        let slice = &buf[*cursor..];
        if let Some(pos) = slice.windows(2).position(|w| w == b"\r\n") {
            if pos > max_len {
                return Err(HttpReadError::MalformedRequest(
                    "chunk header line exceeds maximum length".to_owned(),
                ));
            }
            let line = std::str::from_utf8(&slice[..pos])
                .map_err(|_| {
                    HttpReadError::MalformedRequest("chunk header line must be valid UTF-8".into())
                })?
                .to_owned();
            *cursor += pos + 2;
            compact_buffer(buf, cursor);
            return Ok(line);
        }
        if slice.len() > max_len + 2 {
            return Err(HttpReadError::MalformedRequest(
                "chunk header line exceeds maximum length".to_owned(),
            ));
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            return Err(HttpReadError::Timeout);
        }
        match stream.read(&mut tmp) {
            Ok(0) => {
                return Err(HttpReadError::MalformedRequest(
                    "unexpected EOF while reading chunk header line".to_owned(),
                ));
            }
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err)
                if deadline.is_some()
                    && matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
            {
                return Err(HttpReadError::Timeout);
            }
            Err(err) => return Err(HttpReadError::Io(err)),
        }
    }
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

/// Writes a complete HTTP/1.1 response with `Content-Length` and `Connection: close`.
///
/// # Errors
/// Returns any underlying [`io::Error`].
pub fn write_http_response<W: Write>(
    stream: &mut W,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    write_http_response_with_keep_alive(
        stream,
        status,
        reason,
        extra_headers,
        content_type,
        body,
        false,
    )
}

/// Writes a complete HTTP/1.1 response with `Content-Length` and either
/// `Connection: keep-alive` (when `keep_alive` is `true`) or `Connection: close`.
///
/// # Errors
/// Returns any underlying [`io::Error`].
pub fn write_http_response_with_keep_alive<W: Write>(
    stream: &mut W,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
) -> io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {conn}\r\n",
        body.len()
    );
    for (name, value) in extra_headers {
        append_sanitized_header(&mut head, name, value);
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

/// Performs a bounded RFC 7230 §6.6 lingering close after writing an early-abort
/// HTTP error response (such as `408 Request Timeout`, `413 Payload Too Large`,
/// or `431 Request Header Fields Too Large`).
///
/// Half-closes the write half (`Shutdown::Write`) and briefly drains any
/// in-flight client bytes until the peer closes its write side (`Ok(0)`), the
/// byte cap (`4096`) is reached, or `linger` elapses. This prevents Windows
/// Winsock from emitting a TCP `RST` on immediate `closesocket()` when a
/// trickling client writes one more byte, which would otherwise discard the
/// unread HTTP error response in the client's receive buffer.
pub(crate) fn close_http_with_linger(stream: &mut TcpStream, linger: Duration) {
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_nonblocking(false);
    let deadline = Instant::now() + linger.max(Duration::from_millis(1));
    let mut drain_buf = [0u8; 1024];
    let mut drained = 0usize;
    while drained < 4096 {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));
        match stream.read(&mut drain_buf) {
            Ok(0) => break,
            Ok(n) => drained = drained.saturating_add(n),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn append_sanitized_header(head: &mut String, name: &str, value: &str) {
    head.extend(name.chars().filter(|&c| !matches!(c, '\r' | '\n' | '\0')));
    head.push_str(": ");
    head.extend(value.chars().filter(|&c| !matches!(c, '\r' | '\n' | '\0')));
    head.push_str("\r\n");
}

/// Writes HTTP/1.1 Server-Sent Events (`text/event-stream`) response headers and flushes.
///
/// # Errors
/// Returns any underlying [`io::Error`].
pub fn write_sse_headers<W: Write>(
    stream: &mut W,
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let mut head = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n",
    );
    for (name, value) in extra_headers {
        append_sanitized_header(&mut head, name, value);
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.flush()
}

/// Writes a single SSE event frame (`event: <name>\ndata: <line>\n\n`) and flushes.
///
/// # Errors
/// Returns any underlying [`io::Error`].
pub fn write_sse_event<W: Write>(
    stream: &mut W,
    event_name: &str,
    data_json: &str,
) -> io::Result<()> {
    let mut frame = String::with_capacity(event_name.len() + data_json.len() + 24);
    frame.push_str("event: ");
    frame.push_str(event_name);
    frame.push('\n');
    for line in data_json.lines() {
        frame.push_str("data: ");
        frame.push_str(line);
        frame.push('\n');
    }
    frame.push('\n');
    stream.write_all(frame.as_bytes())?;
    stream.flush()
}

/// Writes an SSE comment heartbeat frame (`: <comment>\n\n`) and flushes.
///
/// # Errors
/// Returns any underlying [`io::Error`].
pub fn write_sse_comment<W: Write>(stream: &mut W, comment: &str) -> io::Result<()> {
    let sanitized: String = comment
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n'))
        .collect();
    stream.write_all(format!(": {sanitized}\n\n").as_bytes())?;
    stream.flush()
}

/// Fail-closed DNS-rebinding defense for `Origin` headers on loopback endpoints.
///
/// - Missing `Origin` (`None`) is allowed (non-browser CLI/MCP/CDP clients omit `Origin`).
/// - Present `Origin` MUST strictly match `http(s)://127.0.0.1[:port]`,
///   `http(s)://localhost[:port]`, or `http(s)://[::1][:port]`.
/// - All other origins (including `null`, `file://`, `http://localhost.evil.com`,
///   userinfo `@`, or paths) are rejected fail-closed (`false`).
#[must_use]
pub fn validate_loopback_origin(origin: Option<&str>) -> bool {
    parse_loopback_origin_port(origin).is_some()
}

/// Fail-closed DNS-rebinding and cross-port loopback defense for `Origin` headers.
///
/// - Missing `Origin` (`None`) is allowed (non-browser CLI/MCP/CDP clients omit `Origin`).
/// - Present `Origin` MUST strictly match `http(s)://127.0.0.1[:port]`,
///   `http(s)://localhost[:port]`, or `http(s)://[::1][:port]` AND resolve to `expected_port`
///   (using implicit default ports `80` for `http://` and `443` for `https://` when omitted).
/// - Cross-port loopback origins and all non-loopback origins are rejected fail-closed (`false`).
#[must_use]
pub fn validate_loopback_origin_for_port(origin: Option<&str>, expected_port: u16) -> bool {
    origin.is_none() || parse_loopback_origin_port(origin) == Some(Some(expected_port))
}

/// Parses a loopback `Origin` header, returning:
/// - `Some(None)` when `origin` is `None` (omitted `Origin` header).
/// - `Some(Some(port))` when `origin` is a valid loopback origin with effective `port`.
/// - `None` when `origin` is invalid or non-loopback.
fn parse_loopback_origin_port(origin: Option<&str>) -> Option<Option<u16>> {
    let Some(raw) = origin else {
        return Some(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let (rest, default_port) = if let Some(after) = trimmed.strip_prefix("http://") {
        (after, 80u16)
    } else {
        let after = trimmed.strip_prefix("https://")?;
        (after, 443u16)
    };
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return None;
    }
    parse_loopback_authority_port(rest)
        .map(|explicit_port| Some(explicit_port.unwrap_or(default_port)))
}

/// Fail-closed DNS-rebinding defense for `Host` headers on loopback endpoints.
///
/// When a `Host` header is present, it MUST strictly match `127.0.0.1[:port]`,
/// `localhost[:port]`, or `[::1][:port]`.
#[must_use]
pub fn validate_loopback_host_header(host: Option<&str>) -> bool {
    let Some(raw) = host else {
        return true;
    };
    parse_trimmed_loopback_host(raw).is_some()
}

/// Fail-closed DNS-rebinding and bound-port pinning defense for `Host` headers on loopback
/// endpoints.
///
/// When a `Host` header is present, it MUST strictly match `127.0.0.1[:port]`,
/// `localhost[:port]`, or `[::1][:port]` AND resolve to `expected_port` (default port `80` when
/// omitted).
#[must_use]
pub fn validate_loopback_host_header_for_port(host: Option<&str>, expected_port: u16) -> bool {
    let Some(raw) = host else {
        return true;
    };
    match parse_trimmed_loopback_host(raw) {
        Some(Some(port)) => port == expected_port,
        Some(None) => expected_port == 80,
        None => false,
    }
}

fn parse_trimmed_loopback_host(raw: &str) -> Option<Option<u16>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    parse_loopback_authority_port(trimmed)
}

fn parse_loopback_authority_port(authority: &str) -> Option<Option<u16>> {
    if let Some(rest) = authority.strip_prefix("[::1]") {
        if rest.is_empty() {
            return Some(None);
        }
        return parse_port_suffix(rest).map(Some);
    }
    let (host, port_suffix) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    let host_ok = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1";
    if !host_ok {
        return None;
    }
    match port_suffix {
        None => Some(None),
        Some(port_str) if !port_str.is_empty() => port_str.parse::<u16>().ok().map(Some),
        Some(_) => None,
    }
}

fn parse_port_suffix(rest: &str) -> Option<u16> {
    rest.strip_prefix(':')
        .filter(|s| !s.is_empty())?
        .parse::<u16>()
        .ok()
}

#[cfg(test)]
mod tests {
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
