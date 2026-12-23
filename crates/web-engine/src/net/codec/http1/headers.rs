//! HTTP/1.1 response head, status-line, bounded-line, and `Content-Length` parsing.

use std::collections::BTreeMap;
use std::io::BufRead;

use crate::net::{HttpFetchError, HttpFetchLimits};

use super::super::ParsedResponseHead;

pub(super) fn read_response_head<R: BufRead>(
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

pub(super) fn read_bounded_line<R: BufRead>(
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

pub(super) fn parse_content_length(
    value: &str,
    redacted_url: &str,
) -> Result<usize, HttpFetchError> {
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
