//! HTTP/1.1 response orchestration, interim `1xx` handling, framing dispatch, and keep-alive reuse.

use std::borrow::Cow;
use std::io::{BufReader, Read};

use crate::net::{HttpFetchError, HttpFetchLimits, HttpMethod};

use super::super::decompress::decode_content_encoding_cow;
use super::super::{
    ParsedResponseHead, ReadResponseError, ReadResponseOutcome, raw_headers_connection_close,
};
use super::body::{read_chunked_body, read_eof_bounded, read_exact_bounded};
use super::headers::{parse_content_length, read_response_head};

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
