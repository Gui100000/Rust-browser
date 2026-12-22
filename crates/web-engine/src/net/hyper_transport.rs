//! Async 100% Pure-Rust `hyper` + `h2` + `tokio-rustls` HTTP/1.1 & HTTP/2 transport with
//! SSRF-pinned connection pooling and cooperative cancellation (`feature = "net"`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;

use super::client::RawHopResponse;
use super::codec::{
    decode_content_encoding_cow, request_headers_connection_close, validate_request_headers,
};
pub(super) use super::hyper_pool::HyperConnectionPool;
use super::hyper_pool::{HeaderBudget, TokioExecutor, TokioIo};
use super::pool::PoolKey;
use super::url_util::{HttpScheme, ParsedHttpUrl};
use super::{
    DEFAULT_ACCEPT_LANGUAGE, FetchCancellation, HttpFetchError, HttpFetchLimits, HttpMethod,
};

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

fn h2_max_header_list_size(limits: &HttpFetchLimits) -> u32 {
    u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX)
}

fn build_h2_client(limits: &HttpFetchLimits) -> http2::Builder<TokioExecutor> {
    let mut builder = http2::Builder::new(TokioExecutor);
    builder.max_header_list_size(h2_max_header_list_size(limits));
    builder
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

async fn connect_validated_tcp_async(
    addrs: &[SocketAddr],
    connect_timeout: Duration,
    redacted_url: &str,
    cancellation: Option<&FetchCancellation>,
) -> Result<(TcpStream, IpAddr), HttpFetchError> {
    check_cancelled(cancellation, redacted_url)?;
    let deadline = Instant::now().checked_add(connect_timeout);
    let mut last_err: Option<io::Error> = None;

    for addr in addrs {
        check_cancelled(cancellation, redacted_url)?;
        let attempt_timeout = match deadline {
            Some(d) => {
                let remaining = d.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    last_err.get_or_insert_with(|| {
                        io::Error::new(io::ErrorKind::TimedOut, "TCP connect deadline expired")
                    });
                    break;
                }
                remaining
            }
            None => connect_timeout,
        };

        let connect_res = race_cancel_timeout(
            TcpStream::connect(*addr),
            attempt_timeout,
            cancellation,
            redacted_url,
            "TCP connect timed out",
        )
        .await;

        match connect_res {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                check_cancelled(cancellation, redacted_url)?;
                return Ok((stream, addr.ip()));
            }
            Ok(Err(err)) => {
                check_cancelled(cancellation, redacted_url)?;
                last_err = Some(err);
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    break;
                }
            }
            Err(HttpFetchError::Cancelled { redacted_url }) => {
                return Err(HttpFetchError::Cancelled { redacted_url });
            }
            Err(_) => {
                last_err = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TCP connect deadline expired",
                ));
                break;
            }
        }
    }

    check_cancelled(cancellation, redacted_url)?;
    let reason = last_err.map_or_else(
        || "no validated addresses available".to_owned(),
        |e| format!("TCP connect failed: {e}"),
    );
    Err(HttpFetchError::Io {
        redacted_url: redacted_url.to_owned(),
        reason,
    })
}

async fn open_fresh_conn(
    parsed: &ParsedHttpUrl,
    addrs: &[SocketAddr],
    limits: &HttpFetchLimits,
    tls_config: Option<Arc<ClientConfig>>,
    cancellation: Option<&FetchCancellation>,
) -> Result<ActiveConn, HttpFetchError> {
    let redacted = parsed.redacted();
    let (tcp_stream, resolved_ip) =
        connect_validated_tcp_async(addrs, limits.connect_timeout, &redacted, cancellation).await?;

    match parsed.scheme {
        HttpScheme::Http => {
            let budget = Arc::new(HeaderBudget::new(limits.max_header_bytes));
            let io = TokioIo::with_budget(tcp_stream, Arc::clone(&budget));
            let (sender, conn) = race_cancel_timeout(
                http1::Builder::new().title_case_headers(true).handshake(io),
                limits.connect_timeout,
                cancellation,
                &redacted,
                "HTTP/1.1 handshake timed out",
            )
            .await?
            .map_err(|err| HttpFetchError::ProtocolError {
                redacted_url: redacted,
                reason: format!("HTTP/1.1 handshake failed: {err}"),
            })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(ActiveConn::Http1 {
                sender,
                budget,
                resolved_ip,
            })
        }
        HttpScheme::Https => {
            let cfg = tls_config.ok_or_else(|| HttpFetchError::TlsError {
                redacted_url: redacted.clone(),
                reason: "missing TLS client configuration".to_owned(),
            })?;
            let server_name = ServerName::try_from(parsed.host.clone()).map_err(|_| {
                HttpFetchError::TlsError {
                    redacted_url: redacted.clone(),
                    reason: "invalid TLS server name (SNI)".to_owned(),
                }
            })?;
            let connector = TlsConnector::from(cfg);
            let tls_stream = race_cancel_timeout(
                connector.connect(server_name, tcp_stream),
                limits.connect_timeout,
                cancellation,
                &redacted,
                "TLS handshake timed out",
            )
            .await?
            .map_err(|err| HttpFetchError::TlsError {
                redacted_url: redacted.clone(),
                reason: format!("TLS handshake failed: {err}"),
            })?;

            let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
            if negotiated_h2 {
                let io = TokioIo::new(tls_stream);
                let (sender, conn) = race_cancel_timeout(
                    build_h2_client(limits).handshake(io),
                    limits.connect_timeout,
                    cancellation,
                    &redacted,
                    "HTTP/2 handshake timed out",
                )
                .await?
                .map_err(|err| HttpFetchError::ProtocolError {
                    redacted_url: redacted,
                    reason: format!("HTTP/2 handshake failed: {err}"),
                })?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok(ActiveConn::Http2 {
                    sender,
                    resolved_ip,
                })
            } else {
                let budget = Arc::new(HeaderBudget::new(limits.max_header_bytes));
                let io = TokioIo::with_budget(tls_stream, Arc::clone(&budget));
                let (sender, conn) = race_cancel_timeout(
                    http1::Builder::new().title_case_headers(true).handshake(io),
                    limits.connect_timeout,
                    cancellation,
                    &redacted,
                    "HTTP/1.1 over TLS handshake timed out",
                )
                .await?
                .map_err(|err| HttpFetchError::ProtocolError {
                    redacted_url: redacted,
                    reason: format!("HTTP/1.1 handshake failed: {err}"),
                })?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok(ActiveConn::Http1 {
                    sender,
                    budget,
                    resolved_ip,
                })
            }
        }
    }
}

fn build_hyper_request(
    method: HttpMethod,
    parsed: &ParsedHttpUrl,
    user_agent: &str,
    extra_headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
    is_h2: bool,
) -> Result<Request<Full<Bytes>>, HttpFetchError> {
    validate_request_headers(parsed, user_agent, extra_headers)?;
    let redacted = parsed.redacted();
    let http_method = match method {
        HttpMethod::Get => Method::GET,
        HttpMethod::Head => Method::HEAD,
        HttpMethod::Post => Method::POST,
        HttpMethod::Put => Method::PUT,
        HttpMethod::Delete => Method::DELETE,
    };

    let uri_str = if is_h2 {
        parsed.canonical_url.as_str()
    } else {
        parsed.request_target.as_str()
    };
    let uri: Uri = uri_str.parse().map_err(|err| HttpFetchError::InvalidUrl {
        redacted_url: redacted.clone(),
        reason: format!("invalid HTTP request URI: {err}"),
    })?;

    let mut builder = Request::builder().method(http_method).uri(uri);
    if !is_h2 {
        builder = builder.header(http::header::HOST, parsed.host_header());
    }

    let mut has_user_agent = false;
    let mut has_accept = false;
    let mut has_accept_language = false;
    let mut has_accept_encoding = false;
    let mut has_connection = false;

    for (name, value) in extra_headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "transfer-encoding"
        ) {
            continue;
        }
        // RFC 9113 §8.2.2 forbids connection-specific headers on HTTP/2.
        if is_h2
            && matches!(
                lower.as_str(),
                "connection" | "keep-alive" | "proxy-connection" | "upgrade"
            )
        {
            continue;
        }
        match lower.as_str() {
            "user-agent" => has_user_agent = true,
            "accept" => has_accept = true,
            "accept-language" => has_accept_language = true,
            "accept-encoding" => has_accept_encoding = true,
            "connection" => has_connection = true,
            _ => {}
        }
        let header_name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| HttpFetchError::ProtocolError {
                redacted_url: redacted.clone(),
                reason: "request header contains forbidden characters".to_owned(),
            })?;
        let header_val =
            HeaderValue::from_str(value).map_err(|_| HttpFetchError::ProtocolError {
                redacted_url: redacted.clone(),
                reason: "request header contains forbidden characters".to_owned(),
            })?;
        builder = builder.header(header_name, header_val);
    }

    if !has_user_agent {
        builder = builder.header(http::header::USER_AGENT, user_agent);
    }
    if !has_accept {
        builder = builder.header(
            http::header::ACCEPT,
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        );
    }
    if !has_accept_language {
        builder = builder.header(http::header::ACCEPT_LANGUAGE, DEFAULT_ACCEPT_LANGUAGE);
    }
    if !has_accept_encoding {
        builder = builder.header(http::header::ACCEPT_ENCODING, "gzip, deflate, br, zstd");
    }
    if !is_h2 && !has_connection {
        builder = builder.header(http::header::CONNECTION, "keep-alive");
    }

    let body_bytes = match body {
        Some(slice) => Bytes::copy_from_slice(slice),
        None => Bytes::new(),
    };
    builder
        .body(Full::new(body_bytes))
        .map_err(|err| HttpFetchError::ProtocolError {
            redacted_url: redacted,
            reason: format!("failed to construct HTTP request: {err}"),
        })
}

fn map_hyper_error(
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

async fn read_hyper_response(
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_parsed_url(scheme: &str, port: u16) -> ParsedHttpUrl {
        ParsedHttpUrl::parse(&format!("{scheme}://127.0.0.1:{port}/test")).unwrap()
    }

    #[test]
    fn h2_max_header_list_size_saturates_without_truncating() {
        let mut limits = HttpFetchLimits {
            max_header_bytes: 16 * 1024,
            ..HttpFetchLimits::default()
        };
        assert_eq!(h2_max_header_list_size(&limits), 16 * 1024);

        limits.max_header_bytes = usize::MAX;
        assert_eq!(h2_max_header_list_size(&limits), u32::MAX);
    }

    #[tokio::test]
    async fn h2_client_rejects_oversized_response_header_list() {
        let limits = HttpFetchLimits {
            max_header_bytes: 256,
            read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            ..HttpFetchLimits::default()
        };
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server = tokio::spawn(async move {
            let mut h2_server = h2::server::handshake(server_io).await.unwrap();
            if let Some(Ok((_req, mut respond))) = h2_server.accept().await {
                let oversized = "x".repeat(2048);
                let resp = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header("x-oversized", oversized)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
            }
            // Keep server alive briefly while client observes rejection.
            while let Some(Ok(_)) = h2_server.accept().await {}
        });

        let (sender, conn) = build_h2_client(&limits)
            .handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let pool = HyperConnectionPool::new();
        let parsed = test_parsed_url("https", 443);
        let res = execute_on_conn(
            ActiveConn::Http2 {
                sender,
                resolved_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            },
            &pool,
            HttpMethod::Get,
            &parsed,
            "RustBrowser-Test/1.0",
            &BTreeMap::new(),
            None,
            &limits,
            false,
            None,
        )
        .await;

        let err = res
            .err()
            .expect("oversized HTTP/2 header list must fail closed")
            .error;
        assert!(
            matches!(
                err,
                HttpFetchError::HeaderLimitExceeded { .. } | HttpFetchError::ProtocolError { .. }
            ),
            "expected HeaderLimitExceeded or ProtocolError, got: {err:?}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn h2_builder_enforces_max_header_list_size_at_framing_layer() {
        let limits = HttpFetchLimits {
            max_header_bytes: 256,
            ..HttpFetchLimits::default()
        };
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server = tokio::spawn(async move {
            let mut h2_server = h2::server::handshake(server_io).await.unwrap();
            if let Some(Ok((_req, mut respond))) = h2_server.accept().await {
                let oversized = "y".repeat(2048);
                let resp = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header("x-oversized", oversized)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
            }
            while let Some(Ok(_)) = h2_server.accept().await {}
        });

        let (mut sender, conn) = build_h2_client(&limits)
            .handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri("https://127.0.0.1/test")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let err = sender
            .send_request(req)
            .await
            .expect_err("h2 framing layer must reject 2 KiB header under 256-byte limit");
        let mapped = map_hyper_error(&err, "https://127.0.0.1/test", None, None);
        assert!(
            matches!(
                mapped,
                HttpFetchError::HeaderLimitExceeded { .. } | HttpFetchError::ProtocolError { .. }
            ),
            "expected HeaderLimitExceeded or ProtocolError, got: {mapped:?}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn h2_client_accepts_response_headers_within_budget() {
        let limits = HttpFetchLimits {
            max_header_bytes: 4096,
            read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            ..HttpFetchLimits::default()
        };
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server = tokio::spawn(async move {
            let mut h2_server = h2::server::handshake(server_io).await.unwrap();
            if let Some(Ok((_req, mut respond))) = h2_server.accept().await {
                let resp = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header("content-type", "text/plain")
                    .body(())
                    .unwrap();
                let mut stream = respond.send_response(resp, false).unwrap();
                stream
                    .send_data(Bytes::from_static(b"h2-ok"), true)
                    .unwrap();
            }
            while let Some(Ok(_)) = h2_server.accept().await {}
        });

        let (sender, conn) = build_h2_client(&limits)
            .handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let pool = HyperConnectionPool::new();
        let parsed = test_parsed_url("https", 443);
        let resp = execute_on_conn(
            ActiveConn::Http2 {
                sender,
                resolved_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            },
            &pool,
            HttpMethod::Get,
            &parsed,
            "RustBrowser-Test/1.0",
            &BTreeMap::new(),
            None,
            &limits,
            false,
            None,
        )
        .await
        .map_err(|fail| fail.error)
        .expect("headers within budget should succeed");

        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body, b"h2-ok");
        server.abort();
    }

    #[tokio::test]
    async fn h1_accepts_up_to_max_interim_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let mut wire = Vec::new();
            for _ in 0..MAX_INTERIM_RESPONSES {
                wire.extend_from_slice(
                    b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n",
                );
            }
            wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            sock.write_all(&wire).await.unwrap();
            let _ = sock.shutdown().await;
        });

        let pool = HyperConnectionPool::new();
        let parsed = test_parsed_url("http", addr.port());
        let limits = HttpFetchLimits {
            read_timeout: Duration::from_secs(5),
            ..HttpFetchLimits::default()
        };
        let resp = execute_hyper_hop(
            &pool,
            HttpMethod::Get,
            &parsed,
            &[addr],
            "RustBrowser-Test/1.0",
            &BTreeMap::new(),
            None,
            &limits,
            None,
            None,
        )
        .await
        .expect("MAX_INTERIM_RESPONSES interim heads before 200 OK must succeed");

        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn h1_rejects_excessive_coalesced_interim_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let mut wire = Vec::new();
            for _ in 0..=MAX_INTERIM_RESPONSES {
                wire.extend_from_slice(
                    b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n",
                );
            }
            wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            let _ = sock.write_all(&wire).await;
            let _ = sock.shutdown().await;
        });

        let pool = HyperConnectionPool::new();
        let parsed = test_parsed_url("http", addr.port());
        let limits = HttpFetchLimits {
            read_timeout: Duration::from_secs(5),
            ..HttpFetchLimits::default()
        };
        let err = execute_hyper_hop(
            &pool,
            HttpMethod::Get,
            &parsed,
            &[addr],
            "RustBrowser-Test/1.0",
            &BTreeMap::new(),
            None,
            &limits,
            None,
            None,
        )
        .await
        .err()
        .expect("exceeding MAX_INTERIM_RESPONSES must fail closed");

        match err {
            HttpFetchError::ProtocolError { reason, .. } => {
                assert!(
                    reason.contains("interim 1xx"),
                    "unexpected plain-language reason: {reason}"
                );
            }
            other => panic!("expected ProtocolError, got: {other:?}"),
        }
        let _ = server.await;
    }

    #[tokio::test]
    async fn h1_aborts_unbounded_interim_response_stream_without_waiting_for_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            for _ in 0..(MAX_INTERIM_RESPONSES + 4) {
                if sock
                    .write_all(
                        b"HTTP/1.1 103 Early Hints\r\nLink: </flood.css>; rel=preload\r\n\r\n",
                    )
                    .await
                    .is_err()
                {
                    break;
                }
            }
            // Never send a final status; hold connection open so a missing cap would hang.
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let pool = HyperConnectionPool::new();
        let parsed = test_parsed_url("http", addr.port());
        let limits = HttpFetchLimits {
            read_timeout: Duration::from_secs(10),
            ..HttpFetchLimits::default()
        };
        let started = Instant::now();
        let err = execute_hyper_hop(
            &pool,
            HttpMethod::Get,
            &parsed,
            &[addr],
            "RustBrowser-Test/1.0",
            &BTreeMap::new(),
            None,
            &limits,
            None,
            None,
        )
        .await
        .err()
        .expect("unbounded 1xx stream must abort immediately");

        assert!(
            started.elapsed() < Duration::from_secs(3),
            "should fail closed before read_timeout, elapsed={:?}",
            started.elapsed()
        );
        match err {
            HttpFetchError::ProtocolError { reason, .. } => {
                assert!(
                    reason.contains("interim 1xx"),
                    "unexpected plain-language reason: {reason}"
                );
            }
            other => panic!("expected ProtocolError, got: {other:?}"),
        }
        server.abort();
    }
}
