//! Tokio runtime bridging, URL/IP SSRF policy checks, DNS validation, and TCP connection setup.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::backend::policy::ValidatedTarget;
#[cfg(not(feature = "net"))]
use crate::net::pool::PooledTransport;
use crate::net::url_util::{HttpScheme, ParsedHttpUrl};
use crate::net::{FetchCancellation, HttpFetchError};

use super::PureRustHttpFetcher;
use super::dns_cache::ResolvedAddrs;
use super::stream::check_cancelled;

impl PureRustHttpFetcher {
    #[cfg(feature = "net")]
    fn net_runtime(&self, redacted_url: &str) -> Result<&tokio::runtime::Runtime, HttpFetchError> {
        let res = self.runtime.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_io()
                .enable_time()
                .thread_name("web-engine-net")
                .build()
                .map_err(|err| err.to_string())
        });
        match res {
            Ok(rt) => Ok(rt),
            Err(reason) => Err(HttpFetchError::Io {
                redacted_url: redacted_url.to_owned(),
                reason: format!("failed to initialize async HTTP runtime: {reason}"),
            }),
        }
    }

    #[cfg(feature = "net")]
    pub(super) fn block_on_net<F, T>(&self, redacted_url: &str, fut: F) -> Result<T, HttpFetchError>
    where
        F: std::future::Future<Output = Result<T, HttpFetchError>> + Send,
        T: Send,
    {
        let rt = self.net_runtime(redacted_url)?;
        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| rt.block_on(fut))
                    .join()
                    .map_err(|_| HttpFetchError::Io {
                        redacted_url: redacted_url.to_owned(),
                        reason: "async HTTP bridge thread panicked".to_owned(),
                    })?
            })
        } else {
            rt.block_on(fut)
        }
    }

    pub(super) fn validate_url_policy(&self, parsed: &ParsedHttpUrl) -> Result<(), HttpFetchError> {
        if !self.policy.is_scheme_allowed(parsed.scheme.as_str()) {
            return Err(HttpFetchError::DisallowedScheme {
                redacted_url: parsed.redacted(),
            });
        }

        #[cfg(test)]
        if self.allow_loopback_for_tests
            && let Ok(ip) = parsed.host.parse::<IpAddr>()
            && ip.is_loopback()
        {
            return Ok(());
        }

        match self.policy.validate_url(&parsed.canonical_url) {
            Ok(ValidatedTarget::Network(_)) => Ok(()),
            Ok(ValidatedTarget::AboutBlank | ValidatedTarget::LocalFile { .. }) => {
                Err(HttpFetchError::DisallowedScheme {
                    redacted_url: parsed.redacted(),
                })
            }
            Err(err) => Err(HttpFetchError::SsrfBlocked {
                redacted_url: parsed.redacted(),
                reason: err.to_string(),
            }),
        }
    }

    pub(crate) fn validate_redirect_hop(
        &self,
        current: &ParsedHttpUrl,
        next: &ParsedHttpUrl,
        status_code: u16,
        has_body: bool,
    ) -> Result<(), HttpFetchError> {
        self.validate_url_policy(next)?;

        // Fail closed on HTTPS-to-HTTP downgrade redirects before any DNS lookup or TCP connect.
        if current.scheme == HttpScheme::Https
            && next.scheme == HttpScheme::Http
            && self.policy.block_https_downgrades
        {
            return Err(HttpFetchError::InvalidRedirect {
                redacted_url: next.redacted(),
                reason: format!(
                    "HTTP {status_code} redirect from HTTPS to plaintext HTTP is blocked by policy"
                ),
            });
        }

        // Fail closed on cross-origin 307/308 redirects carrying a request body.
        if !current.same_origin(next)
            && matches!(status_code, 307 | 308)
            && has_body
            && !self.allow_cross_origin_body_redirects
        {
            return Err(HttpFetchError::InvalidRedirect {
                redacted_url: next.redacted(),
                reason: format!(
                    "cross-origin HTTP {status_code} redirect with request body is blocked by default"
                ),
            });
        }

        Ok(())
    }

    fn validate_ip_policy(&self, ip: IpAddr, redacted_url: &str) -> Result<(), HttpFetchError> {
        #[cfg(test)]
        if self.allow_loopback_for_tests && ip.is_loopback() {
            return Ok(());
        }

        self.policy
            .validate_resolved_ip(&ip)
            .map_err(|_| HttpFetchError::SsrfBlocked {
                redacted_url: redacted_url.to_owned(),
                reason: "resolved socket IP address is forbidden by SSRF policy".to_owned(),
            })
    }

    pub(super) fn resolve_and_validate_addrs(
        &self,
        parsed: &ParsedHttpUrl,
        cancellation: Option<&FetchCancellation>,
    ) -> Result<ResolvedAddrs, HttpFetchError> {
        let redacted = parsed.redacted();
        check_cancelled(cancellation, &redacted)?;

        // Fast path for IP literals: avoid unnecessary DNS queries and do not mutate DNS cache.
        if let Ok(ip) = parsed.host.parse::<IpAddr>() {
            self.validate_ip_policy(ip, &redacted)?;
            return Ok(ResolvedAddrs {
                addrs: vec![SocketAddr::new(ip, parsed.port)],
                from_cache: false,
            });
        }

        // Fast path for test DNS overrides: keep existing offline redirect tests off the DNS cache.
        #[cfg(test)]
        if let Some(&ip) = self
            .test_dns_overrides
            .get(&parsed.host.to_ascii_lowercase())
        {
            self.validate_ip_policy(ip, &redacted)?;
            return Ok(ResolvedAddrs {
                addrs: vec![SocketAddr::new(ip, parsed.port)],
                from_cache: false,
            });
        }

        self.dns_cache.resolve_or_coalesce(
            &parsed.host,
            parsed.port,
            &redacted,
            cancellation,
            || self.resolve_os_addrs(&parsed.host, parsed.port, &redacted, cancellation),
            |ip| self.validate_ip_policy(ip, &redacted),
        )
    }

    #[cfg(feature = "net")]
    fn resolve_os_addrs(
        &self,
        host: &str,
        port: u16,
        redacted: &str,
        cancellation: Option<&FetchCancellation>,
    ) -> Result<Vec<SocketAddr>, HttpFetchError> {
        let host_owned = host.to_owned();
        let redacted_owned = redacted.to_owned();
        let connect_timeout = self.limits.connect_timeout;
        #[cfg(test)]
        let test_resolver = self.test_dns_resolver.clone();

        self.block_on_net(redacted, async move {
            let mut lookup_handle = tokio::task::spawn_blocking(move || {
                #[cfg(test)]
                if let Some(resolver) = test_resolver {
                    return resolver(&host_owned, port);
                }
                (host_owned.as_str(), port)
                    .to_socket_addrs()
                    .map(Iterator::collect::<Vec<_>>)
            });

            let cancel_fut = async {
                match cancellation {
                    Some(cancel) => cancel.cancelled_async().await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                biased;
                () = cancel_fut => {
                    lookup_handle.abort();
                    Err(HttpFetchError::Cancelled {
                        redacted_url: redacted_owned,
                    })
                }
                res = tokio::time::timeout(connect_timeout, &mut lookup_handle) => {
                    match res {
                        Ok(Ok(Ok(addrs))) => Ok(addrs),
                        Ok(Ok(Err(err))) => Err(HttpFetchError::DnsResolutionFailed {
                            redacted_url: redacted_owned,
                            reason: format!("DNS lookup failed: {err}"),
                        }),
                        Ok(Err(join_err)) => Err(HttpFetchError::DnsResolutionFailed {
                            redacted_url: redacted_owned,
                            reason: format!("DNS lookup worker failed: {join_err}"),
                        }),
                        Err(_) => {
                            lookup_handle.abort();
                            check_cancelled(cancellation, &redacted_owned)?;
                            Err(HttpFetchError::DnsResolutionFailed {
                                redacted_url: redacted_owned,
                                reason: "DNS lookup timed out".to_owned(),
                            })
                        }
                    }
                }
            }
        })
    }

    #[cfg(not(feature = "net"))]
    fn resolve_os_addrs(
        &self,
        host: &str,
        port: u16,
        redacted: &str,
        cancellation: Option<&FetchCancellation>,
    ) -> Result<Vec<SocketAddr>, HttpFetchError> {
        #[cfg(test)]
        if let Some(ref resolver) = self.test_dns_resolver {
            let resolved =
                resolver(host, port).map_err(|err| HttpFetchError::DnsResolutionFailed {
                    redacted_url: redacted.to_owned(),
                    reason: format!("DNS lookup failed: {err}"),
                })?;
            check_cancelled(cancellation, redacted)?;
            return Ok(resolved);
        }

        let resolved: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|err| HttpFetchError::DnsResolutionFailed {
                redacted_url: redacted.to_owned(),
                reason: format!("DNS lookup failed: {err}"),
            })?
            .collect();
        check_cancelled(cancellation, redacted)?;
        Ok(resolved)
    }

    #[cfg_attr(feature = "net", allow(dead_code))]
    pub(in crate::net) fn connect_validated_tcp(
        &self,
        addrs: &[SocketAddr],
        redacted_url: &str,
        cancellation: Option<&FetchCancellation>,
    ) -> Result<(TcpStream, IpAddr), HttpFetchError> {
        self.connect_validated_tcp_with(
            addrs,
            redacted_url,
            cancellation,
            TcpStream::connect_timeout,
        )
    }

    #[cfg_attr(feature = "net", allow(dead_code))]
    pub(in crate::net) fn connect_validated_tcp_with<F>(
        &self,
        addrs: &[SocketAddr],
        redacted_url: &str,
        cancellation: Option<&FetchCancellation>,
        mut connector: F,
    ) -> Result<(TcpStream, IpAddr), HttpFetchError>
    where
        F: FnMut(&SocketAddr, Duration) -> io::Result<TcpStream>,
    {
        check_cancelled(cancellation, redacted_url)?;
        let deadline = Instant::now().checked_add(self.limits.connect_timeout);
        let mut last_err: Option<io::Error> = None;

        for addr in addrs {
            check_cancelled(cancellation, redacted_url)?;
            let attempt_timeout = match deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        last_err.get_or_insert_with(|| {
                            io::Error::new(io::ErrorKind::TimedOut, "TCP connect deadline expired")
                        });
                        break;
                    }
                    remaining
                }
                None => self.limits.connect_timeout,
            };

            match connector(addr, attempt_timeout) {
                Ok(stream) => {
                    check_cancelled(cancellation, redacted_url)?;
                    self.apply_socket_timeouts(&stream, redacted_url)?;
                    return Ok((stream, addr.ip()));
                }
                Err(err) => {
                    check_cancelled(cancellation, redacted_url)?;
                    last_err = Some(err);
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        break;
                    }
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

    #[cfg_attr(feature = "net", allow(dead_code))]
    pub(super) fn apply_socket_timeouts(
        &self,
        stream: &TcpStream,
        redacted_url: &str,
    ) -> Result<(), HttpFetchError> {
        stream
            .set_read_timeout(Some(self.limits.read_timeout))
            .map_err(|err| HttpFetchError::Io {
                redacted_url: redacted_url.to_owned(),
                reason: format!("failed to set read timeout: {err}"),
            })?;
        stream
            .set_write_timeout(Some(self.limits.write_timeout))
            .map_err(|err| HttpFetchError::Io {
                redacted_url: redacted_url.to_owned(),
                reason: format!("failed to set write timeout: {err}"),
            })?;
        Ok(())
    }

    #[cfg(not(feature = "net"))]
    pub(super) fn open_fresh_transport(
        &self,
        parsed: &ParsedHttpUrl,
        addrs: &[SocketAddr],
        redacted: &str,
        cancellation: Option<&FetchCancellation>,
    ) -> Result<(PooledTransport, IpAddr), HttpFetchError> {
        let (tcp_stream, resolved_ip) =
            self.connect_validated_tcp(addrs, redacted, cancellation)?;
        match parsed.scheme {
            HttpScheme::Http => Ok((PooledTransport::Http(tcp_stream), resolved_ip)),
            HttpScheme::Https => Err(HttpFetchError::TlsFeatureDisabled {
                redacted_url: redacted.to_owned(),
            }),
        }
    }
}
