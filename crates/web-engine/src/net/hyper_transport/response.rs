//! Hyper error classification and bounded HTTP response header/body reading & decompression.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io;
use std::time::Instant;

use http_body_util::BodyExt;

use super::super::client::RawHopResponse;
use super::super::codec::decode_content_encoding_cow;
use super::super::hyper_pool::HeaderBudget;
use super::super::{FetchCancellation, HttpFetchError, HttpFetchLimits, HttpMethod};
use super::{check_cancelled, wait_cancelled};

pub(super) fn map_hyper_error(
    err: &hyper::Error,
    redacted_url: &str,
    budget: Option<&HeaderBudget>,
    cancellation: Option<&FetchCancellation>,
) -> HttpFetchError {
    if cancellation.is_some_and(FetchCancellation::is_cancelled) {
        return HttpFetchError::Cancelled {
            redacted_url: redacted_url.to_owned(),
        };
    }
    if budget.is_some_and(HeaderBudget::is_exceeded) || err.to_string().contains("too large") {
        return HttpFetchError::HeaderLimitExceeded {
            redacted_url: redacted_url.to_owned(),
            reason: format!("response headers exceeded configured limit: {err}"),
        };
    }
    if err.is_parse()
        || err.is_parse_status()
        || err.is_incomplete_message()
        || err.is_body_write_aborted()
        || err.to_string().contains("error reading a body")
        || std::error::Error::source(err)
            .and_then(|s| s.downcast_ref::<io::Error>())
            .is_some_and(|io_err| io_err.kind() == io::ErrorKind::UnexpectedEof)
        || std::error::Error::source(err)
            .and_then(|s| s.downcast_ref::<h2::Error>())
            .is_some_and(|h2_err| h2_err.reason().is_some())
    {
        return HttpFetchError::ProtocolError {
            redacted_url: redacted_url.to_owned(),
            reason: format!("HTTP protocol error: {err}"),
        };
    }
    HttpFetchError::Io {
        redacted_url: redacted_url.to_owned(),
        reason: format!("HTTP transport error: {err}"),
    }
}

pub(super) async fn read_hyper_response(
    resp: http::Response<hyper::body::Incoming>,
    method: HttpMethod,
    redacted_url: &str,
    limits: &HttpFetchLimits,
    budget: Option<&HeaderBudget>,
    cancellation: Option<&FetchCancellation>,
) -> Result<(RawHopResponse, bool), HttpFetchError> {
    if budget.is_some_and(HeaderBudget::is_exceeded) {
        return Err(HttpFetchError::HeaderLimitExceeded {
            redacted_url: redacted_url.to_owned(),
            reason: format!(
                "response headers exceeded {} bytes",
                limits.max_header_bytes
            ),
        });
    }

    let status_code = resp.status().as_u16();
    let header_map = resp.headers();

    if header_map.len() > limits.max_header_count {
        return Err(HttpFetchError::HeaderLimitExceeded {
            redacted_url: redacted_url.to_owned(),
            reason: format!(
                "response exceeded max header count ({})",
                limits.max_header_count
            ),
        });
    }

    let mut total_header_bytes = 16usize; // status line baseline
    let mut raw_headers = Vec::with_capacity(header_map.len());
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut response_connection_close = false;

    for (name, value) in header_map {
        let name_lower = name.as_str().to_ascii_lowercase();
        let val_str = String::from_utf8_lossy(value.as_bytes()).trim().to_owned();
        total_header_bytes = total_header_bytes
            .saturating_add(name_lower.len())
            .saturating_add(val_str.len())
            .saturating_add(4);
        if total_header_bytes > limits.max_header_bytes {
            return Err(HttpFetchError::HeaderLimitExceeded {
                redacted_url: redacted_url.to_owned(),
                reason: format!(
                    "response headers exceeded {} bytes",
                    limits.max_header_bytes
                ),
            });
        }
        if name_lower == "connection"
            && val_str
                .split(',')
                .map(str::trim)
                .any(|tok| tok.eq_ignore_ascii_case("close"))
        {
            response_connection_close = true;
        }
        raw_headers.push((name_lower.clone(), val_str.clone()));
        if name_lower == "set-cookie" {
            headers.entry(name_lower).or_insert(val_str);
        } else {
            headers
                .entry(name_lower)
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(&val_str);
                })
                .or_insert(val_str);
        }
    }

    let no_body = method == HttpMethod::Head || matches!(status_code, 101 | 204 | 304);
    if no_body {
        return Ok((
            RawHopResponse {
                status_code,
                headers,
                raw_headers,
                body: Vec::new(),
            },
            !response_connection_close && status_code != 101,
        ));
    }

    // Fail-closed up front if Content-Length exceeds `max_body_bytes`.
    if let Some(cl_val) = headers.get("content-length")
        && let Ok(declared_len) = cl_val
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .parse::<usize>()
        && declared_len > limits.max_body_bytes
    {
        return Err(HttpFetchError::ResponseTooLarge {
            redacted_url: redacted_url.to_owned(),
            limit_bytes: limits.max_body_bytes,
        });
    }

    let mut incoming = resp.into_body();
    let mut raw_body = Vec::new();
    let body_deadline = Instant::now().checked_add(limits.read_timeout);

    loop {
        check_cancelled(cancellation, redacted_url)?;
        let remaining = match body_deadline {
            Some(d) => {
                let rem = d.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(HttpFetchError::Io {
                        redacted_url: redacted_url.to_owned(),
                        reason: "socket read timed out".to_owned(),
                    });
                }
                rem
            }
            None => limits.read_timeout,
        };

        let next_frame = tokio::select! {
            biased;
            () = wait_cancelled(cancellation) => {
                return Err(HttpFetchError::Cancelled {
                    redacted_url: redacted_url.to_owned(),
                });
            }
            frame_res = tokio::time::timeout(remaining, incoming.frame()) => match frame_res {
                Ok(opt) => opt,
                Err(_) => {
                    check_cancelled(cancellation, redacted_url)?;
                    return Err(HttpFetchError::Io {
                        redacted_url: redacted_url.to_owned(),
                        reason: "socket read timed out".to_owned(),
                    });
                }
            }
        };

        let Some(frame_result) = next_frame else {
            break;
        };
        let frame = frame_result
            .map_err(|err| map_hyper_error(&err, redacted_url, budget, cancellation))?;
        if let Some(data) = frame.data_ref() {
            if raw_body.len().saturating_add(data.len()) > limits.max_body_bytes {
                return Err(HttpFetchError::ResponseTooLarge {
                    redacted_url: redacted_url.to_owned(),
                    limit_bytes: limits.max_body_bytes,
                });
            }
            raw_body.extend_from_slice(data);
        }
    }

    let body = if raw_body.is_empty() {
        raw_body
    } else {
        match headers.get("content-encoding") {
            Some(enc) => match decode_content_encoding_cow(
                &raw_body,
                enc,
                redacted_url,
                limits.max_body_bytes,
            )? {
                Cow::Borrowed(_) => raw_body,
                Cow::Owned(decoded) => decoded,
            },
            None => raw_body,
        }
    };

    Ok((
        RawHopResponse {
            status_code,
            headers,
            raw_headers,
            body,
        },
        !response_connection_close,
    ))
}
