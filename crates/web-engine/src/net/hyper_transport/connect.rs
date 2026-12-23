//! SSRF-pinned TCP dialing, TLS/SNI/ALPN negotiation, and HTTP/1.1 / HTTP/2 client handshakes.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyper::client::conn::{http1, http2};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::super::hyper_pool::{HeaderBudget, TokioExecutor, TokioIo};
use super::super::url_util::{HttpScheme, ParsedHttpUrl};
use super::super::{FetchCancellation, HttpFetchError, HttpFetchLimits};
use super::{ActiveConn, check_cancelled, race_cancel_timeout};

pub(super) fn h2_max_header_list_size(limits: &HttpFetchLimits) -> u32 {
    u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX)
}

pub(super) fn build_h2_client(limits: &HttpFetchLimits) -> http2::Builder<TokioExecutor> {
    let mut builder = http2::Builder::new(TokioExecutor);
    builder.max_header_list_size(h2_max_header_list_size(limits));
    builder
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

pub(super) async fn open_fresh_conn(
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
