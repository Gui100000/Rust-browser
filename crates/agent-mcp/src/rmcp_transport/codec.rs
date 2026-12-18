//! Async HTTP/1.1 + SSE wire codec for the `rmcp-transport` Streamable-HTTP server.
//!
//! Enforces strict header/body bounds, rejects `Transfer-Encoding` + `Content-Length`
//! smuggling (`400`), rejects non-chunked `Transfer-Encoding` (`411`), and decodes
//! bounded `Transfer-Encoding: chunked` request bodies asynchronously.

#![forbid(unsafe_code)]

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::http_transport::{HttpReadError, HttpRequest, MAX_HTTP_HEADER_BYTES, MAX_HTTP_HEADERS};

pub(super) async fn read_http_request_async(
    stream: &mut TcpStream,
    max_body_bytes: usize,
) -> Result<HttpRequest, HttpReadError> {
    let mut header_buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let header_end;

    loop {
        if let Some(pos) = find_header_end(&header_buf) {
            header_end = pos;
            break;
        }
        if header_buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(HttpReadError::HeadersTooLarge);
        }
        let remaining = MAX_HTTP_HEADER_BYTES - header_buf.len();
        let read_len = remaining.min(chunk.len());
        let n = stream.read(&mut chunk[..read_len]).await?;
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

    let body = if !transfer_encodings.is_empty() {
        if content_length_count > 0 {
            return Err(HttpReadError::MalformedRequest(
                "request cannot specify both Transfer-Encoding and Content-Length".to_owned(),
            ));
        }
        let codings: Vec<&str> = transfer_encodings
            .iter()
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if codings.len() != 1 || !codings[0].eq_ignore_ascii_case("chunked") {
            return Err(HttpReadError::UnsupportedTransferEncoding);
        }
        read_chunked_body_async(stream, body_prefix, max_body_bytes).await?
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
                let offset = body.len();
                body.resize(content_length, 0);
                stream.read_exact(&mut body[offset..]).await?;
            }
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

async fn read_chunked_body_async(
    stream: &mut TcpStream,
    prefix: &[u8],
    max_body_bytes: usize,
) -> Result<Vec<u8>, HttpReadError> {
    let mut buf = prefix.to_vec();
    let mut cursor = 0usize;
    let mut decoded = Vec::new();

    loop {
        let line = read_crlf_line_async(stream, &mut buf, &mut cursor, 256).await?;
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
            let mut trailer_bytes = 0usize;
            loop {
                let trailer = read_crlf_line_async(
                    stream,
                    &mut buf,
                    &mut cursor,
                    4096usize.saturating_sub(trailer_bytes).max(2),
                )
                .await?;
                if trailer.is_empty() {
                    break;
                }
                trailer_bytes = trailer_bytes.saturating_add(trailer.len() + 2);
                if trailer_bytes > 4096 {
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
        let needed = chunk_size
            .checked_add(2)
            .ok_or(HttpReadError::BodyTooLarge {
                max_bytes: max_body_bytes,
            })?;
        let mut tmp = [0u8; 1024];
        while buf.len().saturating_sub(cursor) < needed {
            let missing = needed - buf.len().saturating_sub(cursor);
            let read_len = missing.min(tmp.len());
            let n = stream.read(&mut tmp[..read_len]).await?;
            if n == 0 {
                return Err(HttpReadError::MalformedRequest(
                    "unexpected EOF while reading chunked HTTP body".to_owned(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        decoded.extend_from_slice(&buf[cursor..cursor + chunk_size]);
        if &buf[cursor + chunk_size..cursor + chunk_size + 2] != b"\r\n" {
            return Err(HttpReadError::MalformedRequest(
                "missing CRLF terminator after chunk data".to_owned(),
            ));
        }
        cursor += needed;
        if cursor >= 4096 || cursor == buf.len() {
            buf.drain(..cursor);
            cursor = 0;
        }
    }
    Ok(decoded)
}

async fn read_crlf_line_async(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    cursor: &mut usize,
    max_len: usize,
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
            if *cursor >= 4096 || *cursor == buf.len() {
                buf.drain(..*cursor);
                *cursor = 0;
            }
            return Ok(line);
        }
        if slice.len() > max_len + 2 {
            return Err(HttpReadError::MalformedRequest(
                "chunk header line exceeds maximum length".to_owned(),
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(HttpReadError::MalformedRequest(
                "unexpected EOF while reading chunk header line".to_owned(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(pos);
    }
    buf.windows(2).position(|w| w == b"\n\n")
}

pub(super) async fn write_http_response_async(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra_headers {
        append_sanitized_header(&mut head, name, value);
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

pub(super) async fn write_sse_headers_async(
    stream: &mut TcpStream,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let mut head = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n",
    );
    for (name, value) in extra_headers {
        append_sanitized_header(&mut head, name, value);
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await
}

pub(super) async fn write_sse_event_async(
    stream: &mut TcpStream,
    event_name: &str,
    data_json: &str,
) -> std::io::Result<()> {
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
    stream.write_all(frame.as_bytes()).await?;
    stream.flush().await
}

pub(super) async fn write_sse_comment_async(
    stream: &mut TcpStream,
    comment: &str,
) -> std::io::Result<()> {
    let sanitized: String = comment
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n'))
        .collect();
    let frame = format!(": {sanitized}\n\n");
    stream.write_all(frame.as_bytes()).await?;
    stream.flush().await
}

fn append_sanitized_header(head: &mut String, name: &str, value: &str) {
    for ch in name.chars() {
        if !matches!(ch, '\r' | '\n' | '\0') {
            head.push(ch);
        }
    }
    head.push_str(": ");
    for ch in value.chars() {
        if !matches!(ch, '\r' | '\n' | '\0') {
            head.push(ch);
        }
    }
    head.push_str("\r\n");
}
