//! SSRF- and DNS-rebinding-hardened 100% Pure-Rust HTTP/1.1 & HTTPS client.

#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(test)]
use std::io;
#[cfg(test)]
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
#[cfg(feature = "net")]
use std::sync::OnceLock;
#[cfg(test)]
use std::time::Duration;

#[cfg(feature = "net")]
use rustls::ClientConfig;
#[cfg(feature = "net")]
use rustls::crypto::CryptoProvider;

use crate::backend::EngineNavigationPolicy;

use super::cookies::CookieJar;
#[cfg(feature = "net")]
use super::hyper_transport::HyperConnectionPool;
#[cfg(not(feature = "net"))]
use super::pool::ConnectionPool;
use super::privacy::SharedPrivacySignals;
#[cfg(test)]
pub(super) use super::privacy::{KNOWN_SENSITIVE_HEADERS, strip_sensitive_headers};
#[cfg(feature = "net")]
use super::tls::{build_pure_rust_tls_config, default_pure_rust_crypto_provider};
use super::{
    DEFAULT_USER_AGENT, FetchCancellation, HttpFetchError, HttpFetchLimits, HttpFetcher,
    HttpRequest, HttpResponse,
};

mod dns_cache;
mod pipeline;
mod stream;
mod transport;

use self::dns_cache::DnsCache;
#[cfg(test)]
type TestDnsResolver = Arc<dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync>;

#[cfg(feature = "net")]
pub(super) use pipeline::RawHopResponse;
#[cfg(test)]
pub(super) use stream::CancellableTcpStream;

/// 100% Pure-Rust HTTP/1.1 & HTTPS fetcher with fail-closed SSRF and DNS-rebinding defenses.
///
/// Validates the initial URL, every redirect target, and **every** resolved socket
/// [`std::net::IpAddr`] against [`EngineNavigationPolicy`] before opening a TCP connection
/// directly to the validated [`std::net::SocketAddr`] (eliminating DNS-rebinding TOCTOU windows).
///
/// When compiled with `--features net`, HTTPS connections use `rustls` (`default-features = false`)
/// with an injected Pure-Rust `rustls::crypto::CryptoProvider` (defaulting to
/// `rustls-rustcrypto`) and `webpki-roots` Mozilla CA certificates per ADR 0005.
pub struct PureRustHttpFetcher {
    policy: EngineNavigationPolicy,
    limits: HttpFetchLimits,
    user_agent: String,
    cookie_jar: Option<Arc<CookieJar>>,
    privacy_signals: SharedPrivacySignals,
    allow_cross_origin_body_redirects: bool,
    #[cfg(not(feature = "net"))]
    connection_pool: ConnectionPool,
    #[cfg(feature = "net")]
    hyper_pool: HyperConnectionPool,
    #[cfg(feature = "net")]
    runtime: OnceLock<Result<tokio::runtime::Runtime, String>>,
    #[cfg(feature = "net")]
    tls_provider: Arc<CryptoProvider>,
    #[cfg(feature = "net")]
    tls_config_override: Option<Arc<ClientConfig>>,
    #[cfg(feature = "net")]
    tls_config_cache: OnceLock<Arc<ClientConfig>>,
    dns_cache: DnsCache,
    #[cfg(test)]
    allow_loopback_for_tests: bool,
    #[cfg(test)]
    test_dns_overrides: BTreeMap<String, IpAddr>,
    #[cfg(test)]
    test_dns_resolver: Option<TestDnsResolver>,
}

impl std::fmt::Debug for PureRustHttpFetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PureRustHttpFetcher")
            .field("policy", &self.policy)
            .field("limits", &self.limits)
            .field("user_agent", &self.user_agent)
            .field("has_cookie_jar", &self.cookie_jar.is_some())
            .field("privacy_signals", &self.privacy_signals)
            .field(
                "allow_https_downgrade_redirects",
                &!self.policy.block_https_downgrades,
            )
            .field(
                "allow_cross_origin_body_redirects",
                &self.allow_cross_origin_body_redirects,
            )
            .finish()
    }
}

impl Default for PureRustHttpFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl PureRustHttpFetcher {
    /// Creates a new [`PureRustHttpFetcher`] with fail-closed SSRF policy and default security
    /// limits (`max_redirects = 10`, `max_body_bytes = 10 MiB`, strict timeouts).
    #[must_use]
    pub fn new() -> Self {
        Self {
            policy: EngineNavigationPolicy::default(),
            limits: HttpFetchLimits::default(),
            user_agent: DEFAULT_USER_AGENT.to_owned(),
            cookie_jar: None,
            privacy_signals: SharedPrivacySignals::default(),
            allow_cross_origin_body_redirects: false,
            #[cfg(not(feature = "net"))]
            connection_pool: ConnectionPool::new(),
            #[cfg(feature = "net")]
            hyper_pool: HyperConnectionPool::new(),
            #[cfg(feature = "net")]
            runtime: OnceLock::new(),
            #[cfg(feature = "net")]
            tls_provider: default_pure_rust_crypto_provider(),
            #[cfg(feature = "net")]
            tls_config_override: None,
            #[cfg(feature = "net")]
            tls_config_cache: OnceLock::new(),
            dns_cache: DnsCache::new(),
            #[cfg(test)]
            allow_loopback_for_tests: false,
            #[cfg(test)]
            test_dns_overrides: BTreeMap::new(),
            #[cfg(test)]
            test_dns_resolver: None,
        }
    }

    /// Explicitly opts into allowing HTTPS-to-HTTP downgrade redirects.
    ///
    /// Fail-closed by default (`false`): redirects from `https://` to `http://` are rejected
    /// before DNS lookup or TCP connection to protect transport confidentiality, headers,
    /// request bodies, and cookies.
    #[must_use]
    pub const fn with_allow_https_downgrade_redirects(mut self, allow: bool) -> Self {
        self.policy.block_https_downgrades = !allow;
        self
    }

    /// Explicitly opts into replaying request bodies on cross-origin HTTP `307`/`308` redirects.
    ///
    /// Fail-closed by default (`false`): cross-origin `307` and `308` redirects carrying a
    /// request body are rejected before connecting to the second origin.
    #[must_use]
    pub const fn with_allow_cross_origin_body_redirects(mut self, allow: bool) -> Self {
        self.allow_cross_origin_body_redirects = allow;
        self
    }

    /// Attaches a Pure-Rust RFC 6265 [`CookieJar`] for automatic `Set-Cookie` capture and scoped
    /// `Cookie` header injection across requests and redirects.
    #[must_use]
    pub fn with_cookie_jar(mut self, cookie_jar: Arc<CookieJar>) -> Self {
        self.cookie_jar = Some(cookie_jar);
        self
    }

    /// Returns a reference to the attached [`CookieJar`], if configured.
    #[must_use]
    pub fn cookie_jar(&self) -> Option<&Arc<CookieJar>> {
        self.cookie_jar.as_ref()
    }

    /// Attaches a lock-free [`SharedPrivacySignals`] policy handle for live `Sec-GPC: 1` and
    /// `DNT: 1` header injection on initial requests and redirect hops.
    #[must_use]
    pub fn with_privacy_signals(mut self, privacy_signals: SharedPrivacySignals) -> Self {
        self.privacy_signals = privacy_signals;
        self
    }

    /// Returns a reference to the active [`SharedPrivacySignals`] policy handle.
    #[must_use]
    pub const fn privacy_signals(&self) -> &SharedPrivacySignals {
        &self.privacy_signals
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
        self.tls_config_cache = OnceLock::new();
        self
    }

    /// Injects a pre-built [`rustls::ClientConfig`] (for example with custom root certificates in
    /// tests or enterprise deployments).
    #[cfg(feature = "net")]
    #[must_use]
    pub fn with_tls_client_config(mut self, config: Arc<ClientConfig>) -> Self {
        self.tls_config_override = Some(config);
        self.tls_config_cache = OnceLock::new();
        self
    }

    /// Builds or returns the cached Pure-Rust [`rustls::ClientConfig`].
    #[cfg(feature = "net")]
    pub fn tls_client_config(&self) -> Result<Arc<ClientConfig>, HttpFetchError> {
        if let Some(ref cfg) = self.tls_config_override {
            return Ok(Arc::clone(cfg));
        }
        if let Some(cached) = self.tls_config_cache.get() {
            return Ok(Arc::clone(cached));
        }
        let built = build_pure_rust_tls_config(Arc::clone(&self.tls_provider))?;
        let cached = self.tls_config_cache.get_or_init(|| built);
        Ok(Arc::clone(cached))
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

    /// Test-only helper mapping a hostname directly to a resolved [`IpAddr`] for offline
    /// multi-domain loopback redirect tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_test_dns_override(mut self, host: impl Into<String>, ip: IpAddr) -> Self {
        self.test_dns_overrides
            .insert(host.into().to_ascii_lowercase(), ip);
        self
    }

    /// Test-only helper injecting a custom cold-cache DNS resolver closure that flows through the
    /// production [`DnsCache`] coalescing, TTL, SSRF validation, and dial-retry pipeline.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_test_dns_resolver<F>(mut self, resolver: F) -> Self
    where
        F: Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
    {
        self.test_dns_resolver = Some(Arc::new(resolver));
        self
    }

    /// Test-only helper returning the number of unexpired entries currently held in the DNS cache.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn dns_cache_len(&self) -> usize {
        self.dns_cache.len()
    }

    /// Test-only helper configuring custom connection pool limits and idle timeout.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_connection_pool_config(
        mut self,
        max_idle_per_key: usize,
        max_total_idle: usize,
        idle_timeout: Duration,
    ) -> Self {
        #[cfg(not(feature = "net"))]
        {
            self.connection_pool =
                ConnectionPool::with_config(max_idle_per_key, max_total_idle, idle_timeout);
        }
        #[cfg(feature = "net")]
        {
            self.hyper_pool =
                HyperConnectionPool::with_config(max_idle_per_key, max_total_idle, idle_timeout);
        }
        self
    }

    /// Test-only helper returning the number of idle connections currently held in the pool.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn pooled_connection_count(&self) -> usize {
        #[cfg(not(feature = "net"))]
        {
            self.connection_pool.idle_len()
        }
        #[cfg(feature = "net")]
        {
            self.hyper_pool.idle_len()
        }
    }
}

impl HttpFetcher for PureRustHttpFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.fetch_with_cancellation(request, None)
    }

    fn fetch_cancellable(
        &self,
        request: &HttpRequest,
        cancellation: &FetchCancellation,
    ) -> Result<HttpResponse, HttpFetchError> {
        self.fetch_with_cancellation(request, Some(cancellation))
    }

    fn cookie_jar(&self) -> Option<&Arc<CookieJar>> {
        self.cookie_jar.as_ref()
    }
}
