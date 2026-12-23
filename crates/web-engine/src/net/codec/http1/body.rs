//! Bounded HTTP/1.1 body readers for `Content-Length`, close-delimited, and chunked framing.

use std::io::{self, BufRead, Read};

use crate::net::HttpFetchError;

use super::headers::read_bounded_line;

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

pub(super) fn read_exact_bounded<R: Read>(
    reader: &mut R,
    expected_len: usize,
    redacted_url: &str,
) -> Result<Vec<u8>, HttpFetchError> {
    let mut body = Vec::new();
    read_exact_into_bounded(reader, &mut body, expected_len, redacted_url)?;
    Ok(body)
}

pub(super) fn read_eof_bounded<R: Read>(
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

pub(super) fn read_chunked_body<R: BufRead>(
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
