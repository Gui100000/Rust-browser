//! Async 100% Pure-Rust `hyper` + `h2` + `tokio-rustls` HTTP/1.1 & HTTP/2 transport with
//! SSRF-pinned connection pooling and cooperative cancellation (`feature = "net"`).

mod connect;
mod request;
mod response;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::client::conn::{http1, http2};
use rustls::ClientConfig;
use tokio::sync::Notify;

use self::connect::open_fresh_conn;
use self::request::build_hyper_request;
use self::response::{map_hyper_error, read_hyper_response};
use super::client::RawHopResponse;
use super::codec::request_headers_connection_close;
use super::hyper_pool::HeaderBudget;
pub(super) use super::hyper_pool::HyperConnectionPool;
use super::pool::PoolKey;
use super::url_util::{HttpScheme, ParsedHttpUrl};
use super::{FetchCancellation, HttpFetchError, HttpFetchLimits, HttpMethod};

enum ActiveConn {
    Http1 {
        sender: http1::SendRequest<Full<Bytes>>,
        budget: Arc<HeaderBudget>,
        resolved_ip: IpAddr,
    },
    Http2 {
        sender: http2::SendRequest<Full<Bytes>>,
        resolved_ip: IpAddr,
    },
}

struct AttemptFailure {
    error: HttpFetchError,
    /// `true` when the pooled connection failed before any request bytes were written to the wire
    /// (safe to retry on a fresh connection for all HTTP methods).
    before_send: bool,
    /// `true` when the connection failed after request write but before any response bytes
    /// arrived (safe to retry only for idempotent `GET`/`HEAD`).
    retryable_before_response: bool,
}

impl AttemptFailure {
    fn fatal(error: HttpFetchError) -> Self {
        Self {
            error,
            before_send: false,
            retryable_before_response: false,
        }
    }
}

/// Maximum number of `1xx` interim informational response heads (excluding `101 Switching
/// Protocols`) accepted before failing closed to prevent unbounded interim-header floods.
const MAX_INTERIM_RESPONSES: usize = 8;

fn too_many_interim_responses_error(redacted_url: String) -> HttpFetchError {
    HttpFetchError::ProtocolError {
        redacted_url,
        reason: format!(
            "server sent too many interim 1xx responses (limit: {MAX_INTERIM_RESPONSES})"
        ),
    }
}

async fn wait_cancelled(cancellation: Option<&FetchCancellation>) {
    match cancellation {
        Some(cancel) => cancel.cancelled_async().await,
        None => std::future::pending().await,
    }
}

fn check_cancelled(
    cancellation: Option<&FetchCancellation>,
    redacted_url: &str,
) -> Result<(), HttpFetchError> {
    if cancellation.is_some_and(FetchCancellation::is_cancelled) {
        return Err(HttpFetchError::Cancelled {
            redacted_url: redacted_url.to_owned(),
        });
    }
    Ok(())
}

async fn race_cancel_timeout<T, E, F>(
    fut: F,
    timeout: Duration,
    cancellation: Option<&FetchCancellation>,
    redacted_url: &str,
    timeout_msg: &'static str,
) -> Result<Result<T, E>, HttpFetchError>
where
    F: Future<Output = Result<T, E>>,
{
    check_cancelled(cancellation, redacted_url)?;
    tokio::select! {
        biased;
        () = wait_cancelled(cancellation) => Err(HttpFetchError::Cancelled {
            redacted_url: redacted_url.to_owned(),
        }),
        res = tokio::time::timeout(timeout, fut) => match res {
            Ok(inner) => Ok(inner),
            Err(_) => {
                check_cancelled(cancellation, redacted_url)?;
                Err(HttpFetchError::Io {
                    redacted_url: redacted_url.to_owned(),
                    reason: timeout_msg.to_owned(),
                })
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_on_conn(
    conn: ActiveConn,
    pool: &HyperConnectionPool,
    method: HttpMethod,
    parsed: &ParsedHttpUrl,
    user_agent: &str,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
    limits: &HttpFetchLimits,
    request_connection_close: bool,
    cancellation: Option<&FetchCancellation>,
) -> Result<RawHopResponse, AttemptFailure> {
    let redacted = parsed.redacted();
    match conn {
        ActiveConn::Http1 {
            mut sender,
            budget,
            resolved_ip,
        } => {
            match race_cancel_timeout(
                sender.ready(),
                limits.write_timeout,
                cancellation,
                &redacted,
                "HTTP/1.1 connection readiness timed out",
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    return Err(AttemptFailure {
                        error: map_hyper_error(&err, &redacted, Some(&budget), cancellation),
                        before_send: true,
                        retryable_before_response: true,
                    });
                }
                Err(error) => return Err(AttemptFailure::fatal(error)),
            }
            let mut req = build_hyper_request(method, parsed, user_agent, headers, body, false)
                .map_err(AttemptFailure::fatal)?;
            let interim_count = Arc::new(AtomicUsize::new(0));
            let interim_exceeded = Arc::new(Notify::new());
            {
                let count = Arc::clone(&interim_count);
                let exceeded = Arc::clone(&interim_exceeded);
                hyper::ext::on_informational(&mut req, move |res| {
                    if res.status() != http::StatusCode::SWITCHING_PROTOCOLS
                        && count.fetch_add(1, Ordering::AcqRel) + 1 > MAX_INTERIM_RESPONSES
                    {
                        exceeded.notify_one();
                    }
                });
            }
            budget.arm(limits.max_header_bytes);
            let send_fut = async {
                tokio::select! {
                    biased;
                    () = interim_exceeded.notified() => Err(None),
                    res = sender.send_request(req) => res.map_err(Some),
                }
            };
            let resp = match race_cancel_timeout(
                send_fut,
                limits.read_timeout,
                cancellation,
                &redacted,
                "socket read timed out",
            )
            .await
            {
                Ok(Ok(r)) if interim_count.load(Ordering::Acquire) <= MAX_INTERIM_RESPONSES => r,
                Ok(Ok(_) | Err(None)) => {
                    return Err(AttemptFailure::fatal(too_many_interim_responses_error(
                        redacted,
                    )));
                }
                Ok(Err(Some(err))) => {
                    if interim_count.load(Ordering::Acquire) > MAX_INTERIM_RESPONSES {
                        return Err(AttemptFailure::fatal(too_many_interim_responses_error(
                            redacted,
                        )));
                    }
                    let retryable = !budget.received_any_bytes() && !budget.is_exceeded();
                    return Err(AttemptFailure {
                        error: map_hyper_error(&err, &redacted, Some(&budget), cancellation),
                        before_send: false,
                        retryable_before_response: retryable,
                    });
                }
                Err(error) => return Err(AttemptFailure::fatal(error)),
            };

            let (hop_resp, resp_reusable) =
                read_hyper_response(resp, method, &redacted, limits, Some(&budget), cancellation)
                    .await
                    .map_err(AttemptFailure::fatal)?;

            check_cancelled(cancellation, &redacted).map_err(AttemptFailure::fatal)?;

            if resp_reusable && !request_connection_close {
                pool.checkin_h1(
                    PoolKey {
                        scheme: parsed.scheme,
                        host: parsed.host.clone(),
                        port: parsed.port,
                        resolved_ip,
                    },
                    sender,
                    budget,
                );
            }
            Ok(hop_resp)
        }
        ActiveConn::Http2 {
            mut sender,
            resolved_ip,
        } => {
            match race_cancel_timeout(
                sender.ready(),
                limits.write_timeout,
                cancellation,
                &redacted,
                "HTTP/2 connection readiness timed out",
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    return Err(AttemptFailure {
                        error: map_hyper_error(&err, &redacted, None, cancellation),
                        before_send: true,
                        retryable_before_response: true,
                    });
                }
                Err(error) => return Err(AttemptFailure::fatal(error)),
            }
            let req = build_hyper_request(method, parsed, user_agent, headers, body, true)
                .map_err(AttemptFailure::fatal)?;
            let resp = match race_cancel_timeout(
                sender.send_request(req),
                limits.read_timeout,
                cancellation,
                &redacted,
                "socket read timed out",
            )
            .await
            {
                Ok(Ok(r)) => r,
                Ok(Err(err)) => {
                    return Err(AttemptFailure {
                        error: map_hyper_error(&err, &redacted, None, cancellation),
                        before_send: false,
                        retryable_before_response: true,
                    });
                }
                Err(error) => return Err(AttemptFailure::fatal(error)),
            };

            let (hop_resp, _) =
                read_hyper_response(resp, method, &redacted, limits, None, cancellation)
                    .await
                    .map_err(AttemptFailure::fatal)?;

            // Keep HTTP/2 multiplexed sender in pool if still open.
            if !request_connection_close && !sender.is_closed() {
                let key = PoolKey {
                    scheme: parsed.scheme,
                    host: parsed.host.clone(),
                    port: parsed.port,
                    resolved_ip,
                };
                if pool
                    .checkout_h2(
                        parsed.scheme,
                        &parsed.host,
                        parsed.port,
                        &[SocketAddr::new(resolved_ip, parsed.port)],
                    )
                    .is_none()
                {
                    pool.checkin_h2(key, sender);
                }
            }
            Ok(hop_resp)
        }
    }
}

/// Executes a single SSRF-validated HTTP/1.1 or HTTP/2 hop over `hyper` + `tokio-rustls`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_hyper_hop(
    pool: &HyperConnectionPool,
    method: HttpMethod,
    parsed: &ParsedHttpUrl,
    addrs: &[SocketAddr],
    user_agent: &str,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
    limits: &HttpFetchLimits,
    tls_config: Option<Arc<ClientConfig>>,
    cancellation: Option<&FetchCancellation>,
) -> Result<RawHopResponse, HttpFetchError> {
    let redacted = parsed.redacted();
    check_cancelled(cancellation, &redacted)?;
    // Enforce outbound request body size before touching the pool or opening a socket.
    if let Some(body_bytes) = body
        && body_bytes.len() > limits.max_body_bytes
    {
        return Err(HttpFetchError::RequestTooLarge {
            redacted_url: redacted,
            limit_bytes: limits.max_body_bytes,
        });
    }

    let request_connection_close = request_headers_connection_close(headers);

    // 1. Prefer an existing multiplexed HTTP/2 connection for HTTPS origins.
    if parsed.scheme == HttpScheme::Https
        && let Some((sender, resolved_ip)) =
            pool.checkout_h2(parsed.scheme, &parsed.host, parsed.port, addrs)
    {
        match execute_on_conn(
            ActiveConn::Http2 {
                sender,
                resolved_ip,
            },
            pool,
            method,
            parsed,
            user_agent,
            headers,
            body,
            limits,
            request_connection_close,
            cancellation,
        )
        .await
        {
            Ok(resp) => return Ok(resp),
            Err(fail) => {
                check_cancelled(cancellation, &redacted)?;
                let can_retry = fail.before_send
                    || (fail.retryable_before_response
                        && matches!(method, HttpMethod::Get | HttpMethod::Head));
                if !can_retry {
                    return Err(fail.error);
                }
            }
        }
    }

    // 2. Try an idle HTTP/1.1 keep-alive connection pinned to one of the validated IPs.
    if let Some((sender, budget, resolved_ip)) =
        pool.checkout_h1(parsed.scheme, &parsed.host, parsed.port, addrs)
    {
        match execute_on_conn(
            ActiveConn::Http1 {
                sender,
                budget,
                resolved_ip,
            },
            pool,
            method,
            parsed,
            user_agent,
            headers,
            body,
            limits,
            request_connection_close,
            cancellation,
        )
        .await
        {
            Ok(resp) => return Ok(resp),
            Err(fail) => {
                check_cancelled(cancellation, &redacted)?;
                let can_retry = fail.before_send
                    || (fail.retryable_before_response
                        && matches!(method, HttpMethod::Get | HttpMethod::Head));
                if !can_retry {
                    return Err(fail.error);
                }
            }
        }
    }

    // 3. Open a fresh SSRF-pinned TCP (+ optional TLS with ALPN) connection.
    let fresh = open_fresh_conn(parsed, addrs, limits, tls_config, cancellation).await?;
    // If ALPN negotiated HTTP/2, publish the multiplexed handle to the pool immediately so
    // concurrent requests to the same origin share this single TCP+TLS connection.
    if let ActiveConn::Http2 {
        ref sender,
        resolved_ip,
    } = fresh
        && !request_connection_close
    {
        pool.checkin_h2(
            PoolKey {
                scheme: parsed.scheme,
                host: parsed.host.clone(),
                port: parsed.port,
                resolved_ip,
            },
            sender.clone(),
        );
    }

    execute_on_conn(
        fresh,
        pool,
        method,
        parsed,
        user_agent,
        headers,
        body,
        limits,
        request_connection_close,
        cancellation,
    )
    .await
    .map_err(|fail| fail.error)
}
