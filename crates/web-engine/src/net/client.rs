//! SSRF- and DNS-rebinding-hardened 100% Pure-Rust HTTP/1.1 & HTTPS client.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(feature = "net")]
use std::sync::Arc;

#[cfg(feature = "net")]
use rustls::ClientConfig;
#[cfg(feature = "net")]
use rustls::crypto::CryptoProvider;

use crate::backend::EngineNavigationPolicy;
use crate::backend::policy::ValidatedTarget;

use super::codec::{read_http1_response, write_http1_request};
#[cfg(feature = "net")]
use super::tls::{
    build_pure_rust_tls_config, connect_tls_stream, default_pure_rust_crypto_provider,
};
use super::url_util::{HttpScheme, ParsedHttpUrl};
use super::{
    DEFAULT_USER_AGENT, HttpFetchError, HttpFetchLimits, HttpFetcher, HttpMethod, HttpRequest,
    HttpResponse, HttpResponseMetadata,
};

/// 100% Pure-Rust HTTP/1.1 & HTTPS fetcher with fail-closed SSRF and DNS-rebinding defenses.
///
/// Validates the initial URL, every redirect target, and **every** resolved socket [`IpAddr`]
/// against [`EngineNavigationPolicy`] before opening a TCP connection directly to the validated
/// [`SocketAddr`] (eliminating DNS-rebinding TOCTOU windows).
///
/// When compiled with `--features net`, HTTPS connections use `rustls` (`default-features = false`)
/// with an injected Pure-Rust [`rustls::crypto::CryptoProvider`] (defaulting to
/// `rustls-rustcrypto`) and `webpki-roots` Mozilla CA certificates per ADR 0005.
pub struct PureRustHttpFetcher {
    policy: EngineNavigationPolicy,
    limits: HttpFetchLimits,
    user_agent: String,
    #[cfg(feature = "net")]
    tls_provider: Arc<CryptoProvider>,
    #[cfg(feature = "net")]
    tls_config_override: Option<Arc<ClientConfig>>,
    #[cfg(test)]
    allow_loopback_for_tests: bool,
}

impl std::fmt::Debug for PureRustHttpFetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PureRustHttpFetcher")
            .field("policy", &self.policy)
            .field("limits", &self.limits)
            .field("user_agent", &self.user_agent)
            .finish()
    }
}

impl Default for PureRustHttpFetcher {
    fn default() -> Self {
        Self::new()
    }
}

struct RawHopResponse {
    status_code: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl PureRustHttpFetcher {
    /// Creates a new [`PureRustHttpFetcher`] with fail-closed SSRF policy and default security
    /// limits (`max_redirects = 5`, `max_body_bytes = 10 MiB`, strict timeouts).
    #[must_use]
    pub fn new() -> Self {
        Self {
            policy: EngineNavigationPolicy::default(),
            limits: HttpFetchLimits::default(),
            user_agent: DEFAULT_USER_AGENT.to_owned(),
            #[cfg(feature = "net")]
            tls_provider: default_pure_rust_crypto_provider(),
            #[cfg(feature = "net")]
            tls_config_override: None,
            #[cfg(test)]
            allow_loopback_for_tests: false,
        }
    }

    /// Configures the [`EngineNavigationPolicy`] enforced on initial URLs, redirects, and resolved
    /// socket IP addresses.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: EngineNavigationPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Configures transport security limits (redirects, timeouts, max body/header sizes).
    #[must_use]
    pub fn with_limits(mut self, limits: HttpFetchLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Configures the default `User-Agent` header sent when not overridden by the request.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = user_agent.into();
        self
    }

    /// Injects a custom [`rustls::crypto::CryptoProvider`] per ADR 0005.
    #[cfg(feature = "net")]
    #[must_use]
    pub fn with_tls_crypto_provider(mut self, provider: Arc<CryptoProvider>) -> Self {
        self.tls_provider = provider;
        self.tls_config_override = None;
        self
    }

    /// Injects a pre-built [`rustls::ClientConfig`] (for example with custom root certificates in
    /// tests or enterprise deployments).
    #[cfg(feature = "net")]
    #[must_use]
    pub fn with_tls_client_config(mut self, config: Arc<ClientConfig>) -> Self {
        self.tls_config_override = Some(config);
        self
    }

    /// Builds or returns the active Pure-Rust [`rustls::ClientConfig`].
    #[cfg(feature = "net")]
    pub fn tls_client_config(&self) -> Result<Arc<ClientConfig>, HttpFetchError> {
        if let Some(ref cfg) = self.tls_config_override {
            return Ok(Arc::clone(cfg));
        }
        build_pure_rust_tls_config(Arc::clone(&self.tls_provider))
    }

    /// Returns a reference to the active [`EngineNavigationPolicy`].
    #[must_use]
    pub const fn navigation_policy(&self) -> &EngineNavigationPolicy {
        &self.policy
    }

    /// Returns a reference to the active [`HttpFetchLimits`].
    #[must_use]
    pub const fn limits(&self) -> &HttpFetchLimits {
        &self.limits
    }

    /// Test-only helper permitting loopback `127.0.0.1` / `::1` connections while preserving all
    /// other SSRF blocks (RFC1918, metadata `169.254.169.254`, CGNAT, ULA, NAT64, SIIT, 6to4,
    /// Teredo, forbidden hostnames).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_allow_loopback_for_tests(mut self, allow: bool) -> Self {
        self.allow_loopback_for_tests = allow;
        self
    }

    fn validate_url_policy(&self, parsed: &ParsedHttpUrl) -> Result<(), HttpFetchError> {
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

    fn resolve_and_validate_addrs(
        &self,
        parsed: &ParsedHttpUrl,
    ) -> Result<Vec<SocketAddr>, HttpFetchError> {
        let redacted = parsed.redacted();

        // Fast path for IP literals: avoid unnecessary DNS queries.
        if let Ok(ip) = parsed.host.parse::<IpAddr>() {
            self.validate_ip_policy(ip, &redacted)?;
            return Ok(vec![SocketAddr::new(ip, parsed.port)]);
        }

        let resolved: Vec<SocketAddr> = (parsed.host.as_str(), parsed.port)
            .to_socket_addrs()
            .map_err(|err| HttpFetchError::DnsResolutionFailed {
                redacted_url: redacted.clone(),
                reason: format!("DNS lookup failed: {err}"),
            })?
            .collect();

        if resolved.is_empty() {
            return Err(HttpFetchError::DnsResolutionFailed {
                redacted_url: redacted,
                reason: "DNS lookup returned no socket addresses".to_owned(),
            });
        }

        // Fail-closed: validate EVERY resolved IP address before connecting to ANY of them,
        // preventing dual-record / DNS-rebinding bypasses.
        for addr in &resolved {
            self.validate_ip_policy(addr.ip(), &redacted)?;
        }

        Ok(resolved)
    }

    fn connect_validated_tcp(
        &self,
        addrs: &[SocketAddr],
        redacted_url: &str,
    ) -> Result<TcpStream, HttpFetchError> {
        let mut last_err: Option<std::io::Error> = None;
        for addr in addrs {
            match TcpStream::connect_timeout(addr, self.limits.connect_timeout) {
                Ok(stream) => {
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
                    return Ok(stream);
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }

        let reason = last_err.map_or_else(
            || "no validated addresses available".to_owned(),
            |e| format!("TCP connect failed: {e}"),
        );
        Err(HttpFetchError::Io {
            redacted_url: redacted_url.to_owned(),
            reason,
        })
    }

    fn execute_single_hop(
        &self,
        method: HttpMethod,
        parsed: &ParsedHttpUrl,
        headers: &BTreeMap<String, String>,
    ) -> Result<RawHopResponse, HttpFetchError> {
        let redacted = parsed.redacted();
        let addrs = self.resolve_and_validate_addrs(parsed)?;
        let tcp_stream = self.connect_validated_tcp(&addrs, &redacted)?;

        match parsed.scheme {
            HttpScheme::Http => {
                let mut stream = tcp_stream;
                write_http1_request(&mut stream, method, parsed, &self.user_agent, headers)?;
                let (head, body) = read_http1_response(stream, method, &redacted, &self.limits)?;
                Ok(RawHopResponse {
                    status_code: head.status_code,
                    headers: head.headers,
                    body,
                })
            }
            HttpScheme::Https => self.execute_https_hop(tcp_stream, method, parsed, headers),
        }
    }

    #[cfg(feature = "net")]
    fn execute_https_hop(
        &self,
        tcp_stream: TcpStream,
        method: HttpMethod,
        parsed: &ParsedHttpUrl,
        headers: &BTreeMap<String, String>,
    ) -> Result<RawHopResponse, HttpFetchError> {
        let redacted = parsed.redacted();
        let tls_config = self.tls_client_config()?;
        let mut tls_stream = connect_tls_stream(tcp_stream, &parsed.host, &redacted, tls_config)?;
        write_http1_request(&mut tls_stream, method, parsed, &self.user_agent, headers)?;
        let (head, body) = read_http1_response(tls_stream, method, &redacted, &self.limits)?;
        Ok(RawHopResponse {
            status_code: head.status_code,
            headers: head.headers,
            body,
        })
    }

    #[cfg(not(feature = "net"))]
    fn execute_https_hop(
        &self,
        _tcp_stream: TcpStream,
        _method: HttpMethod,
        parsed: &ParsedHttpUrl,
        _headers: &BTreeMap<String, String>,
    ) -> Result<RawHopResponse, HttpFetchError> {
        Err(HttpFetchError::TlsFeatureDisabled {
            redacted_url: parsed.redacted(),
        })
    }
}

impl HttpFetcher for PureRustHttpFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        let mut current = ParsedHttpUrl::parse(&request.url)?;
        self.validate_url_policy(&current)?;

        let mut method = request.method;
        let mut headers = request.headers.clone();
        let mut visited = vec![current.canonical_url.clone()];
        let mut redirects = 0usize;

        loop {
            let RawHopResponse {
                status_code,
                headers: response_headers,
                body,
            } = self.execute_single_hop(method, &current, &headers)?;

            if is_redirect_status(status_code) {
                let Some(location) = response_headers.get("location") else {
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
                self.validate_url_policy(&next)?;

                if visited.iter().any(|u| u == &next.canonical_url) {
                    return Err(HttpFetchError::RedirectLoop {
                        redacted_url: next.redacted(),
                    });
                }

                // Strip sensitive credential headers on cross-origin redirects.
                if !current.same_origin(&next) {
                    strip_sensitive_headers(&mut headers);
                }

                // RFC 9110 §15.4.4: 303 See Other converts non-HEAD methods to GET.
                if status_code == 303 && method != HttpMethod::Head {
                    method = HttpMethod::Get;
                }

                visited.push(next.canonical_url.clone());
                current = next;
                redirects += 1;
                continue;
            }

            let metadata = HttpResponseMetadata::from_headers(
                current.canonical_url,
                status_code,
                response_headers,
            );
            return Ok(HttpResponse { metadata, body });
        }
    }
}

const fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn strip_sensitive_headers(headers: &mut BTreeMap<String, String>) {
    headers.retain(|k, _| {
        !matches!(
            k.to_ascii_lowercase().as_str(),
            "authorization" | "cookie" | "proxy-authorization"
        )
    });
}
