//! SSRF- and DNS-rebinding-hardened 100% Pure-Rust HTTP/1.1 & HTTPS client.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IoSlice, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
#[cfg(feature = "net")]
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[cfg(feature = "net")]
use rustls::ClientConfig;
#[cfg(feature = "net")]
use rustls::crypto::CryptoProvider;

use crate::backend::EngineNavigationPolicy;
use crate::backend::policy::ValidatedTarget;

use super::codec::{read_http1_response, write_http1_request};
use super::cookies::{CookieJar, current_epoch_secs};
#[cfg(feature = "net")]
use super::tls::{
    build_pure_rust_tls_config, connect_tls_stream, default_pure_rust_crypto_provider,
};
use super::url_util::{HttpScheme, ParsedHttpUrl};
use super::{
    DEFAULT_USER_AGENT, FetchCancellation, HttpFetchError, HttpFetchLimits, HttpFetcher,
    HttpMethod, HttpRequest, HttpResponse, HttpResponseMetadata, redact_url_for_error,
};

/// 100% Pure-Rust HTTP/1.1 & HTTPS fetcher with fail-closed SSRF and DNS-rebinding defenses.
///
/// Validates the initial URL, every redirect target, and **every** resolved socket [`IpAddr`]
/// against [`EngineNavigationPolicy`] before opening a TCP connection directly to the validated
/// [`SocketAddr`] (eliminating DNS-rebinding TOCTOU windows).
///
/// When compiled with `--features net`, HTTPS connections use `rustls` (`default-features = false`)
/// with an injected Pure-Rust `rustls::crypto::CryptoProvider` (defaulting to
/// `rustls-rustcrypto`) and `webpki-roots` Mozilla CA certificates per ADR 0005.
pub struct PureRustHttpFetcher {
    policy: EngineNavigationPolicy,
    limits: HttpFetchLimits,
    user_agent: String,
    cookie_jar: Option<Arc<CookieJar>>,
    allow_cross_origin_body_redirects: bool,
    #[cfg(feature = "net")]
    tls_provider: Arc<CryptoProvider>,
    #[cfg(feature = "net")]
    tls_config_override: Option<Arc<ClientConfig>>,
    #[cfg(feature = "net")]
    tls_config_cache: OnceLock<Arc<ClientConfig>>,
    #[cfg(test)]
    allow_loopback_for_tests: bool,
}

impl std::fmt::Debug for PureRustHttpFetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PureRustHttpFetcher")
            .field("policy", &self.policy)
            .field("limits", &self.limits)
            .field("user_agent", &self.user_agent)
            .field("has_cookie_jar", &self.cookie_jar.is_some())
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

struct RawHopResponse {
    status_code: u16,
    headers: BTreeMap<String, String>,
    raw_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct ActiveStreamGuard<'a> {
    cancellation: Option<&'a FetchCancellation>,
}

impl Drop for ActiveStreamGuard<'_> {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancellation {
            cancel.clear_stream();
        }
    }
}

/// Maximum socket poll slice used for cooperative cancellation checks when a [`FetchCancellation`]
/// handle is attached.
///
/// On Unix/macOS, [`FetchCancellation::cancel`] also shuts down the active socket immediately via
/// `Shutdown::Both`. On Windows (Winsock), `shutdown()` from another thread does not wake a thread
/// already blocked inside synchronous `recv()`/`send()`, so slicing socket timeouts into short
/// cooperative intervals ensures cancellation unblocks promptly (<200ms) on all platforms while
/// enforcing the overall read/write deadline.
const CANCELLATION_POLL_SLICE: Duration = Duration::from_millis(25);

/// Minimum non-zero socket timeout slice passed to `set_read_timeout`/`set_write_timeout` so
/// sub-millisecond remaining budgets never become `0` (which Winsock treats as infinite).
const MIN_POLL_SLICE: Duration = Duration::from_millis(1);

/// Builds the I/O error returned by [`CancellableTcpStream`] when cancellation is observed.
///
/// Must NEVER use [`io::ErrorKind::Interrupted`]: Rust's `std::io` helpers (`Write::write_all`,
/// `Read::read_exact`, `Read::read_to_end`, `BufRead::read_until`) automatically retry
/// `Interrupted` in an unbounded loop, which would spin at 100% CPU forever on cancellation.
fn cancelled_io_error() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "HTTP request cancelled")
}

/// Cooperative cancellation & deadline wrapper around [`TcpStream`].
///
/// When `cancellation` is `None`, reads and writes delegate directly to the underlying
/// [`TcpStream`] with its configured timeouts. When `cancellation` is `Some(_)`, socket timeouts
/// are sliced into [`CANCELLATION_POLL_SLICE`] intervals clamped to the remaining hop deadline,
/// retrying `WouldBlock` / `TimedOut` / `Interrupted` until data arrives, cancellation is
/// observed, or the overall deadline expires.
pub(super) struct CancellableTcpStream<'a> {
    stream: TcpStream,
    cancellation: Option<&'a FetchCancellation>,
    read_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
    current_read_timeout: Option<Duration>,
    current_write_timeout: Option<Duration>,
}

impl<'a> CancellableTcpStream<'a> {
    pub(super) fn new(
        stream: TcpStream,
        cancellation: Option<&'a FetchCancellation>,
        read_timeout: Duration,
        write_timeout: Duration,
    ) -> Self {
        let now = Instant::now();
        Self {
            stream,
            cancellation,
            read_deadline: now.checked_add(read_timeout),
            write_deadline: now.checked_add(write_timeout),
            current_read_timeout: Some(read_timeout),
            current_write_timeout: Some(write_timeout),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancellation
            .is_some_and(FetchCancellation::is_cancelled)
    }

    fn next_slice(deadline: Option<Instant>, timeout_msg: &'static str) -> io::Result<Duration> {
        let Some(deadline) = deadline else {
            return Ok(CANCELLATION_POLL_SLICE);
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, timeout_msg));
        }
        Ok(remaining.min(CANCELLATION_POLL_SLICE).max(MIN_POLL_SLICE))
    }

    fn ensure_read_slice(&mut self, slice: Duration) -> io::Result<()> {
        if self.current_read_timeout != Some(slice) {
            if let Err(err) = self.stream.set_read_timeout(Some(slice)) {
                if self.is_cancelled() {
                    return Err(cancelled_io_error());
                }
                return Err(err);
            }
            self.current_read_timeout = Some(slice);
        }
        Ok(())
    }

    fn ensure_write_slice(&mut self, slice: Duration) -> io::Result<()> {
        if self.current_write_timeout != Some(slice) {
            if let Err(err) = self.stream.set_write_timeout(Some(slice)) {
                if self.is_cancelled() {
                    return Err(cancelled_io_error());
                }
                return Err(err);
            }
            self.current_write_timeout = Some(slice);
        }
        Ok(())
    }
}

impl Read for CancellableTcpStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancellation.is_none() {
            return self.stream.read(buf);
        }

        loop {
            if self.is_cancelled() {
                return Err(cancelled_io_error());
            }
            let slice = Self::next_slice(self.read_deadline, "socket read timed out")?;
            self.ensure_read_slice(slice)?;

            match self.stream.read(buf) {
                Ok(n) => {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    return Ok(n);
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    if let Some(deadline) = self.read_deadline
                        && Instant::now() >= deadline
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "socket read timed out",
                        ));
                    }
                }
                Err(err) => {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    return Err(err);
                }
            }
        }
    }
}

impl Write for CancellableTcpStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancellation.is_none() {
            return self.stream.write(buf);
        }

        loop {
            if self.is_cancelled() {
                return Err(cancelled_io_error());
            }
            let slice = Self::next_slice(self.write_deadline, "socket write timed out")?;
            self.ensure_write_slice(slice)?;

            match self.stream.write(buf) {
                Ok(n) => {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    return Ok(n);
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    if let Some(deadline) = self.write_deadline
                        && Instant::now() >= deadline
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "socket write timed out",
                        ));
                    }
                }
                Err(err) => {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    return Err(err);
                }
            }
        }
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        if self.cancellation.is_none() {
            return self.stream.write_vectored(bufs);
        }

        loop {
            if self.is_cancelled() {
                return Err(cancelled_io_error());
            }
            let slice = Self::next_slice(self.write_deadline, "socket write timed out")?;
            self.ensure_write_slice(slice)?;

            match self.stream.write_vectored(bufs) {
                Ok(n) => {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    return Ok(n);
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    if let Some(deadline) = self.write_deadline
                        && Instant::now() >= deadline
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "socket write timed out",
                        ));
                    }
                }
                Err(err) => {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    return Err(err);
                }
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.is_cancelled() {
            return Err(cancelled_io_error());
        }
        self.stream.flush()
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
            allow_cross_origin_body_redirects: false,
            #[cfg(feature = "net")]
            tls_provider: default_pure_rust_crypto_provider(),
            #[cfg(feature = "net")]
            tls_config_override: None,
            #[cfg(feature = "net")]
            tls_config_cache: OnceLock::new(),
            #[cfg(test)]
            allow_loopback_for_tests: false,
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

    fn validate_url_policy(&self, parsed: &ParsedHttpUrl) -> Result<(), HttpFetchError> {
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

    fn resolve_and_validate_addrs(
        &self,
        parsed: &ParsedHttpUrl,
        cancellation: Option<&FetchCancellation>,
    ) -> Result<Vec<SocketAddr>, HttpFetchError> {
        let redacted = parsed.redacted();
        check_cancelled(cancellation, &redacted)?;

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
        check_cancelled(cancellation, &redacted)?;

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
        cancellation: Option<&FetchCancellation>,
    ) -> Result<TcpStream, HttpFetchError> {
        let mut last_err: Option<std::io::Error> = None;
        for addr in addrs {
            check_cancelled(cancellation, redacted_url)?;
            match TcpStream::connect_timeout(addr, self.limits.connect_timeout) {
                Ok(stream) => {
                    check_cancelled(cancellation, redacted_url)?;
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
                    check_cancelled(cancellation, redacted_url)?;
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
        body: Option<&[u8]>,
        cancellation: Option<&FetchCancellation>,
    ) -> Result<RawHopResponse, HttpFetchError> {
        let redacted = parsed.redacted();
        check_cancelled(cancellation, &redacted)?;

        // Fail-closed BEFORE any DNS lookup or TCP socket open when `net` feature is disabled.
        #[cfg(not(feature = "net"))]
        if parsed.scheme == HttpScheme::Https {
            return Err(HttpFetchError::TlsFeatureDisabled {
                redacted_url: redacted,
            });
        }

        let addrs = self.resolve_and_validate_addrs(parsed, cancellation)?;
        let tcp_stream = self.connect_validated_tcp(&addrs, &redacted, cancellation)?;
        if let Some(cancel) = cancellation
            && !cancel.register_stream(&tcp_stream)
        {
            return Err(HttpFetchError::Cancelled {
                redacted_url: redacted,
            });
        }
        let _stream_guard = ActiveStreamGuard { cancellation };

        let result = match parsed.scheme {
            HttpScheme::Http => {
                self.execute_http_hop(tcp_stream, method, parsed, headers, body, cancellation)
            }
            HttpScheme::Https => {
                self.execute_https_hop(tcp_stream, method, parsed, headers, body, cancellation)
            }
        };

        match result {
            Ok(resp) => {
                check_cancelled(cancellation, &redacted)?;
                Ok(resp)
            }
            Err(err) => {
                check_cancelled(cancellation, &redacted)?;
                Err(err)
            }
        }
    }

    fn execute_http_hop(
        &self,
        stream: TcpStream,
        method: HttpMethod,
        parsed: &ParsedHttpUrl,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
        cancellation: Option<&FetchCancellation>,
    ) -> Result<RawHopResponse, HttpFetchError> {
        let redacted = parsed.redacted();
        let mut stream = CancellableTcpStream::new(
            stream,
            cancellation,
            self.limits.read_timeout,
            self.limits.write_timeout,
        );
        write_http1_request(
            &mut stream,
            method,
            parsed,
            &self.user_agent,
            headers,
            body,
            self.limits.max_body_bytes,
        )?;
        let (head, resp_body) = read_http1_response(stream, method, &redacted, &self.limits)?;
        Ok(RawHopResponse {
            status_code: head.status_code,
            headers: head.headers,
            raw_headers: head.raw_headers,
            body: resp_body,
        })
    }

    #[cfg(feature = "net")]
    fn execute_https_hop(
        &self,
        tcp_stream: TcpStream,
        method: HttpMethod,
        parsed: &ParsedHttpUrl,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
        cancellation: Option<&FetchCancellation>,
    ) -> Result<RawHopResponse, HttpFetchError> {
        let redacted = parsed.redacted();
        let tls_config = self.tls_client_config()?;
        let rustls::StreamOwned { conn, sock } =
            connect_tls_stream(tcp_stream, &parsed.host, &redacted, tls_config)?;
        let cancellable = CancellableTcpStream::new(
            sock,
            cancellation,
            self.limits.read_timeout,
            self.limits.write_timeout,
        );
        let mut tls_stream = rustls::StreamOwned::new(conn, cancellable);
        write_http1_request(
            &mut tls_stream,
            method,
            parsed,
            &self.user_agent,
            headers,
            body,
            self.limits.max_body_bytes,
        )?;
        let (head, resp_body) = read_http1_response(tls_stream, method, &redacted, &self.limits)?;
        Ok(RawHopResponse {
            status_code: head.status_code,
            headers: head.headers,
            raw_headers: head.raw_headers,
            body: resp_body,
        })
    }

    #[cfg(not(feature = "net"))]
    fn execute_https_hop(
        &self,
        _tcp_stream: TcpStream,
        _method: HttpMethod,
        parsed: &ParsedHttpUrl,
        _headers: &BTreeMap<String, String>,
        _body: Option<&[u8]>,
        _cancellation: Option<&FetchCancellation>,
    ) -> Result<RawHopResponse, HttpFetchError> {
        Err(HttpFetchError::TlsFeatureDisabled {
            redacted_url: parsed.redacted(),
        })
    }
    fn fetch_with_cancellation(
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

        let mut method = request.method;
        let mut headers = request.headers.clone();
        let mut body: Option<&[u8]> = request.body.as_deref();
        let mut visited = vec![current.canonical_url.clone()];
        let mut redirects = 0usize;
        let mut is_cross_site = false;

        loop {
            check_cancelled(cancellation, &current.redacted())?;
            let mut hop_headers = headers.clone();
            let has_explicit_cookie = hop_headers.keys().any(|k| k.eq_ignore_ascii_case("cookie"));
            if !has_explicit_cookie
                && let Some(ref jar) = self.cookie_jar
                && let Some(cookie_header) = jar.cookie_header_for_parsed_url(
                    &current,
                    method,
                    is_cross_site,
                    current_epoch_secs(),
                )
            {
                hop_headers.insert("Cookie".to_owned(), cookie_header);
            }

            let RawHopResponse {
                status_code,
                headers: response_headers,
                raw_headers,
                body: response_body,
            } = self.execute_single_hop(method, &current, &hop_headers, body, cancellation)?;

            if let Some(ref jar) = self.cookie_jar {
                let now = current_epoch_secs();
                for (name, value) in &raw_headers {
                    if name == "set-cookie" {
                        jar.store_set_cookie_for_url(&current, value, now);
                    }
                }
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

                if visited.iter().any(|u| u == &next.canonical_url) {
                    return Err(HttpFetchError::RedirectLoop {
                        redacted_url: next.redacted(),
                    });
                }

                // Strip sensitive and non-allowlisted headers on cross-origin redirects,
                // zeroizing removed header values in memory.
                if !current.same_origin(&next) {
                    strip_sensitive_headers(&mut headers, &request.sensitive_headers);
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

                visited.push(next.canonical_url.clone());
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
}

const fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Known credential, API key, and token header names (strictly sorted lowercase) that must
/// always be stripped and zeroized on cross-origin redirects.
pub(super) const KNOWN_SENSITIVE_HEADERS: &[&str] = &[
    "api-key",
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-access-token",
    "x-api-key",
    "x-api-token",
    "x-auth-token",
    "x-csrf-token",
    "x-goog-api-key",
    "x-xsrf-token",
];

/// Safe request headers permitted to survive a cross-origin redirect unless explicitly marked
/// sensitive by the caller.
///
/// All other headers (including [`KNOWN_SENSITIVE_HEADERS`] and any custom application headers)
/// are stripped fail-closed and zeroized in memory.
const SAFE_CROSS_ORIGIN_REDIRECT_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "cache-control",
    "content-encoding",
    "content-language",
    "content-type",
    "pragma",
    "upgrade-insecure-requests",
    "user-agent",
];

fn zeroize_header_value(value: String) {
    let mut bytes = value.into_bytes();
    bytes.fill(0);
    std::hint::black_box(&mut bytes);
}

pub(super) fn strip_sensitive_headers(
    headers: &mut BTreeMap<String, String>,
    sensitive_headers: &BTreeSet<String>,
) {
    let keys_to_remove: Vec<String> = headers
        .keys()
        .filter(|k| {
            let lower = k.to_ascii_lowercase();
            let is_known_sensitive = KNOWN_SENSITIVE_HEADERS
                .binary_search(&lower.as_str())
                .is_ok();
            let is_caller_sensitive = sensitive_headers
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&lower));
            let is_allowlisted = SAFE_CROSS_ORIGIN_REDIRECT_HEADERS
                .binary_search(&lower.as_str())
                .is_ok();
            is_known_sensitive || is_caller_sensitive || !is_allowlisted
        })
        .cloned()
        .collect();

    for key in keys_to_remove {
        if let Some(value) = headers.remove(&key) {
            zeroize_header_value(value);
        }
    }
}

fn strip_body_headers(headers: &mut BTreeMap<String, String>) {
    headers.retain(|k, _| {
        !matches!(
            k.to_ascii_lowercase().as_str(),
            "content-length" | "content-type" | "content-encoding" | "transfer-encoding"
        )
    });
}
