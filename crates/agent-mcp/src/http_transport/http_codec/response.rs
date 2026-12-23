//! HTTP/1.1 response writers, Server-Sent Events (SSE) frame encoders, and lingering close.

#![forbid(unsafe_code)]

use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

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
