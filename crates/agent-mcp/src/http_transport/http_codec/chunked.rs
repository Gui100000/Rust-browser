//! Bounded RFC 9112 `Transfer-Encoding: chunked` body decoder.

#![forbid(unsafe_code)]

use std::io::{self, ErrorKind, Read};
use std::time::Instant;

use super::HttpReadError;

const MAX_CHUNK_LINE_BYTES: usize = 256;
const MAX_CHUNK_TRAILER_BYTES: usize = 4096;

pub(super) fn read_chunked_body<R: Read>(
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
