//! HTTP hop execution, cookie header preparation, and redirect/cancellation orchestration.

use std::collections::BTreeMap;
#[cfg(not(feature = "net"))]
use std::net::{IpAddr, TcpStream};

#[cfg(not(feature = "net"))]
use crate::net::codec::{
    ReadResponseError, read_http1_response_with_stream, request_headers_connection_close,
    write_http1_request,
};
use crate::net::cookies::{CookiePartitionKey, canonical_top_level_site, current_epoch_secs};
#[cfg(feature = "net")]
use crate::net::hyper_transport::execute_hyper_hop;
#[cfg(not(feature = "net"))]
use crate::net::pool::{PoolKey, PooledTransport};
use crate::net::privacy::{strip_body_headers, strip_sensitive_headers};
use crate::net::url_util::{HttpScheme, ParsedHttpUrl};
use crate::net::{
    FetchCancellation, HttpFetchError, HttpMethod, HttpRequest, HttpResponse, HttpResponseMetadata,
    redact_url_for_error,
};

use super::PureRustHttpFetcher;
use super::stream::check_cancelled;
#[cfg(not(feature = "net"))]
use super::stream::{ActiveStreamGuard, CancellableTcpStream};

pub(in crate::net) struct RawHopResponse {
    pub(in crate::net) status_code: u16,
    pub(in crate::net) headers: BTreeMap<String, String>,
    pub(in crate::net) raw_headers: Vec<(String, String)>,
    pub(in crate::net) body: Vec<u8>,
}

#[cfg(not(feature = "net"))]
struct HopAttemptError {
    error: HttpFetchError,
    retryable_before_response: bool,
}

impl PureRustHttpFetcher {
    fn execute_single_hop(
        &self,
        method: HttpMethod,
        parsed: &ParsedHttpUrl,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
        cancellation: Option<&FetchCancellation>,
    ) -> Result<RawHopResponse, HttpFetchError> {
        let redacted = parsed.redacted();
        check_cancelled(cancellation, &redacted)?;

        // Fail-closed BEFORE any DNS lookup, pool checkout, or TCP socket open when `net` is off.
        #[cfg(not(feature = "net"))]
        if parsed.scheme == HttpScheme::Https {
            return Err(HttpFetchError::TlsFeatureDisabled {
                redacted_url: redacted,
            });
        }

        // Always validate URL policy, resolve DNS, and validate EVERY resolved IP against
        // `EngineNavigationPolicy` on every hop BEFORE checking out any pooled socket.
        self.validate_url_policy(parsed)?;
        let resolved = self.resolve_and_validate_addrs(parsed, cancellation)?;

        #[cfg(feature = "net")]
        {
            let tls_config = if parsed.scheme == HttpScheme::Https {
                Some(self.tls_client_config()?)
            } else {
                None
            };
            match self.block_on_net(
                &redacted,
                execute_hyper_hop(
                    &self.hyper_pool,
                    method,
                    parsed,
                    &resolved.addrs,
                    &self.user_agent,
                    headers,
                    body,
                    &self.limits,
                    tls_config.clone(),
                    cancellation,
                ),
            ) {
                Ok(resp) => Ok(resp),
                Err(err) if resolved.from_cache && is_fresh_tcp_dial_failure(&err) => {
                    self.dns_cache.invalidate_if_matching(
                        &parsed.host,
                        parsed.port,
                        &resolved.addrs,
                    );
                    let fresh = self.resolve_and_validate_addrs(parsed, cancellation)?;
                    self.block_on_net(
                        &redacted,
                        execute_hyper_hop(
                            &self.hyper_pool,
                            method,
                            parsed,
                            &fresh.addrs,
                            &self.user_agent,
                            headers,
                            body,
                            &self.limits,
                            tls_config,
                            cancellation,
                        ),
                    )
                }
                Err(err) => Err(err),
            }
        }

        #[cfg(not(feature = "net"))]
        {
            if let Some((pooled_transport, resolved_ip)) = self.connection_pool.checkout(
                parsed.scheme,
                &parsed.host,
                parsed.port,
                &resolved.addrs,
            ) {
                match self.execute_transport_attempt(
                    pooled_transport,
                    resolved_ip,
                    method,
                    parsed,
                    headers,
                    body,
                    cancellation,
                ) {
                    Ok(resp) => return Ok(resp),
                    Err(attempt_err) => {
                        check_cancelled(cancellation, &redacted)?;
                        // Retry once on a fresh connection when an idempotent GET/HEAD fails on a
                        // reused pooled socket before any response bytes arrive. Never blindly retry
                        // non-idempotent POST/PUT/DELETE after write.
                        if !(attempt_err.retryable_before_response
                            && matches!(method, HttpMethod::Get | HttpMethod::Head))
                        {
                            return Err(attempt_err.error);
                        }
                    }
                }
            }

            let (fresh_transport, resolved_ip) =
                match self.open_fresh_transport(parsed, &resolved.addrs, &redacted, cancellation) {
                    Ok(pair) => pair,
                    Err(err) if resolved.from_cache && is_fresh_tcp_dial_failure(&err) => {
                        self.dns_cache.invalidate_if_matching(
                            &parsed.host,
                            parsed.port,
                            &resolved.addrs,
                        );
                        let fresh = self.resolve_and_validate_addrs(parsed, cancellation)?;
                        self.open_fresh_transport(parsed, &fresh.addrs, &redacted, cancellation)?
                    }
                    Err(err) => return Err(err),
                };
            match self.execute_transport_attempt(
                fresh_transport,
                resolved_ip,
                method,
                parsed,
                headers,
                body,
                cancellation,
            ) {
                Ok(resp) => Ok(resp),
                Err(attempt_err) => {
                    check_cancelled(cancellation, &redacted)?;
                    Err(attempt_err.error)
                }
            }
        }
    }

    #[cfg(not(feature = "net"))]
    #[allow(clippy::too_many_arguments)]
    fn execute_transport_attempt(
        &self,
        transport: PooledTransport,
        resolved_ip: IpAddr,
        method: HttpMethod,
        parsed: &ParsedHttpUrl,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
        cancellation: Option<&FetchCancellation>,
    ) -> Result<RawHopResponse, HopAttemptError> {
        let redacted = parsed.redacted();
        if let Err(error) = self.apply_socket_timeouts(transport.tcp_stream(), &redacted) {
            return Err(HopAttemptError {
                error,
                retryable_before_response: true,
            });
        }

        let stream_token = match cancellation {
            Some(cancel) => match cancel.register_stream(transport.tcp_stream()) {
                Some(token) => Some((cancel, token)),
                None => {
                    return Err(HopAttemptError {
                        error: HttpFetchError::Cancelled {
                            redacted_url: redacted,
                        },
                        retryable_before_response: false,
                    });
                }
            },
            None => None,
        };
        let stream_guard = ActiveStreamGuard {
            cancellation: stream_token,
        };
        let req_close = request_headers_connection_close(headers);

        let result = match transport {
            PooledTransport::Http(stream) => self.execute_http_hop(
                stream,
                method,
                parsed,
                headers,
                body,
                req_close,
                cancellation,
            ),
        };

        // Always unregister the active stream BEFORE checking cancellation or returning the socket
        // to the pool so a concurrent `cancel()` cannot shut down a newly pooled socket.
        drop(stream_guard);

        match result {
            Ok((resp, maybe_reusable_transport)) => {
                if let Err(error) = check_cancelled(cancellation, &redacted) {
                    return Err(HopAttemptError {
                        error,
                        retryable_before_response: false,
                    });
                }
                if let Some(reusable_transport) = maybe_reusable_transport {
                    let key = PoolKey {
                        scheme: parsed.scheme,
                        host: parsed.host.clone(),
                        port: parsed.port,
                        resolved_ip,
                    };
                    self.connection_pool.checkin(key, reusable_transport);
                }
                Ok(resp)
            }
            Err(err) => Err(err),
        }
    }

    #[cfg(not(feature = "net"))]
    #[allow(clippy::too_many_arguments)]
    fn execute_http_hop(
        &self,
        stream: TcpStream,
        method: HttpMethod,
        parsed: &ParsedHttpUrl,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
        request_connection_close: bool,
        cancellation: Option<&FetchCancellation>,
    ) -> Result<(RawHopResponse, Option<PooledTransport>), HopAttemptError> {
        let redacted = parsed.redacted();
        let mut stream = CancellableTcpStream::new(
            stream,
            cancellation,
            self.limits.read_timeout,
            self.limits.write_timeout,
        );
        if let Err(error) = write_http1_request(
            &mut stream,
            method,
            parsed,
            &self.user_agent,
            headers,
            body,
            self.limits.max_body_bytes,
        ) {
            let retryable = matches!(error, HttpFetchError::Io { .. });
            return Err(HopAttemptError {
                error,
                retryable_before_response: retryable,
            });
        }
        let outcome = read_http1_response_with_stream(
            stream,
            method,
            &redacted,
            &self.limits,
            request_connection_close,
        )
        .map_err(
            |ReadResponseError {
                 error,
                 received_any_bytes,
             }| HopAttemptError {
                error,
                retryable_before_response: !received_any_bytes,
            },
        )?;
        let reusable_transport = outcome
            .reusable
            .then(|| PooledTransport::Http(outcome.reader.into_inner()));
        Ok((
            RawHopResponse {
                status_code: outcome.head.status_code,
                headers: outcome.head.headers,
                raw_headers: outcome.head.raw_headers,
                body: outcome.body,
            },
            reusable_transport,
        ))
    }

    fn prepare_outbound_cookies(
        &self,
        parsed: &ParsedHttpUrl,
        method: HttpMethod,
        headers: &BTreeMap<String, String>,
        is_cross_site: bool,
        now_epoch_secs: i64,
        partition: &CookiePartitionKey,
    ) -> (Option<String>, Option<u64>) {
        if let Some((_, explicit_cookie)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        {
            return (None, Some(fingerprint_cookie_header(explicit_cookie)));
        }
        let jar_cookie = self.cookie_jar.as_ref().and_then(|jar| {
            jar.cookie_header_for_parsed_url_in_partition(
                parsed,
                method,
                is_cross_site,
                now_epoch_secs,
                partition,
            )
        });
        let fingerprint = jar_cookie.as_deref().map(fingerprint_cookie_header);
        (jar_cookie, fingerprint)
    }

    pub(super) fn fetch_with_cancellation(
        &self,
        request: &HttpRequest,
        cancellation: Option<&FetchCancellation>,
    ) -> Result<HttpResponse, HttpFetchError> {
        check_cancelled(cancellation, &redact_url_for_error(&request.url))?;
        let mut current = ParsedHttpUrl::parse(&request.url)?;
        self.validate_url_policy(&current)?;

        if let Some(ref body_bytes) = request.body
            && body_bytes.len() > self.limits.max_body_bytes
        {
            return Err(HttpFetchError::RequestTooLarge {
                redacted_url: current.redacted(),
                limit_bytes: self.limits.max_body_bytes,
            });
        }

        let mut cookie_partition = request.cookie_partition.clone().unwrap_or_default();
        if cookie_partition.top_level_site.is_none()
            && let Some(ref raw_site) = request.top_level_site
        {
            cookie_partition.top_level_site = canonical_top_level_site(raw_site);
        }
        let top_level_site_parsed = request
            .top_level_site
            .as_deref()
            .or(cookie_partition.top_level_site.as_deref())
            .and_then(|raw| ParsedHttpUrl::parse(raw).ok());

        let mut method = request.method;
        let mut headers = request.headers.clone();
        let mut body: Option<&[u8]> = request.body.as_deref();
        let mut redirects = 0usize;
        let mut is_cross_site = top_level_site_parsed
            .as_ref()
            .is_some_and(|top| !top.same_site(&current));
        let (mut pending_jar_cookie, initial_cookie_fp) = self.prepare_outbound_cookies(
            &current,
            method,
            &headers,
            is_cross_site,
            current_epoch_secs(),
            &cookie_partition,
        );
        let mut visited = vec![(current.canonical_url.clone(), method, initial_cookie_fp)];

        loop {
            check_cancelled(cancellation, &current.redacted())?;
            let mut hop_headers = headers.clone();
            if let Some(cookie_header) = pending_jar_cookie.take() {
                hop_headers.insert("Cookie".to_owned(), cookie_header);
            }
            self.privacy_signals.apply_headers(&mut hop_headers);

            let RawHopResponse {
                status_code,
                headers: response_headers,
                raw_headers,
                body: response_body,
            } = self.execute_single_hop(method, &current, &hop_headers, body, cancellation)?;

            if let Some(ref jar) = self.cookie_jar {
                let now = current_epoch_secs();
                let set_cookies = raw_headers
                    .iter()
                    .filter(|(name, _)| name == "set-cookie")
                    .map(|(_, value)| value.as_str());
                jar.store_set_cookies_for_url_in_partition(
                    &current,
                    set_cookies,
                    now,
                    &cookie_partition,
                );
            }

            if is_redirect_status(status_code) {
                check_cancelled(cancellation, &current.redacted())?;
                // Prefer the first raw `location` header so duplicate Location headers from
                // intermediate proxies are never comma-folded into an invalid URL.
                let location = raw_headers
                    .iter()
                    .find(|(k, _)| k == "location")
                    .map(|(_, v)| v.as_str())
                    .or_else(|| response_headers.get("location").map(String::as_str));
                let Some(location) = location else {
                    return Err(HttpFetchError::InvalidRedirect {
                        redacted_url: current.redacted(),
                        reason: format!("HTTP {status_code} redirect missing Location header"),
                    });
                };

                if redirects >= self.limits.max_redirects {
                    return Err(HttpFetchError::TooManyRedirects {
                        redacted_url: current.redacted(),
                        max_redirects: self.limits.max_redirects,
                    });
                }

                let next = current.resolve_redirect(location)?;
                self.validate_redirect_hop(&current, &next, status_code, body.is_some())?;

                // Strip sensitive and non-allowlisted headers on cross-origin redirects,
                // zeroizing removed header values in memory.
                if !current.same_origin(&next) {
                    strip_sensitive_headers(&mut headers, &request.sensitive_headers);
                }
                // Classify cross-registrable-domain hops, IP-literal host changes, and any scheme
                // transition (upgrade or downgrade) as cross-site for the remainder of the chain.
                if !current.same_site(&next)
                    || top_level_site_parsed
                        .as_ref()
                        .is_some_and(|top| !top.same_site(&next))
                {
                    is_cross_site = true;
                }

                // RFC 9110 §15.4.2–§15.4.9 redirect method & body semantics:
                // - 301/302: switch POST -> GET and drop request body.
                // - 303: switch any non-HEAD method -> GET and drop request body.
                // - 307/308: preserve original method and request body.
                match status_code {
                    301 | 302 if method == HttpMethod::Post => {
                        method = HttpMethod::Get;
                        body = None;
                        strip_body_headers(&mut headers);
                    }
                    303 if method != HttpMethod::Head => {
                        method = HttpMethod::Get;
                        body = None;
                        strip_body_headers(&mut headers);
                    }
                    _ => {}
                }

                let (next_jar_cookie, next_cookie_fp) = self.prepare_outbound_cookies(
                    &next,
                    method,
                    &headers,
                    is_cross_site,
                    current_epoch_secs(),
                    &cookie_partition,
                );
                if visited.iter().any(|(u, m, fp)| {
                    u == &next.canonical_url && *m == method && *fp == next_cookie_fp
                }) {
                    return Err(HttpFetchError::RedirectLoop {
                        redacted_url: next.redacted(),
                    });
                }

                visited.push((next.canonical_url.clone(), method, next_cookie_fp));
                pending_jar_cookie = next_jar_cookie;
                current = next;
                redirects += 1;
                continue;
            }

            let metadata = HttpResponseMetadata::from_raw_headers(
                current.canonical_url,
                status_code,
                raw_headers,
            );
            return Ok(HttpResponse {
                metadata,
                body: response_body,
            });
        }
    }
}

const fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn is_fresh_tcp_dial_failure(err: &HttpFetchError) -> bool {
    matches!(
        err,
        HttpFetchError::Io { reason, .. }
            if reason.starts_with("TCP connect failed:")
                || reason == "no validated addresses available"
    )
}

fn fingerprint_cookie_header(cookie_header: &str) -> u64 {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    cookie_header.hash(&mut hasher);
    hasher.finish()
}
