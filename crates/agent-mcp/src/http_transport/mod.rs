//! Zero-dependency, Pure-Rust loopback Streamable-HTTP MCP `2026-07-28` server.
//!
//! Exposes a single `/mcp` endpoint over `std::net::TcpListener` with:
//! - Strict loopback-only binding (`127.0.0.1` / `[::1]`; non-loopback binds fail closed).
//! - Fail-closed `Origin` and `Host` DNS-rebinding validation (HTTP `403 Forbidden`).
//! - `POST /mcp` for JSON-RPC 2.0 requests (`Mcp-Session-Id`, `MCP-Protocol-Version: 2026-07-28`,
//!   pre-parse `max_frame_bytes` enforcement returning HTTP `413 Payload Too Large`, fail-closed
//!   `UntrustedWebContent` default trust ceiling, spoofed `ActorIdentity::Human` stripping, and
//!   secret redaction).
//! - `GET /mcp` for Server-Sent Events (`text/event-stream`) streaming `subscriptions/listen`
//!   updates while strictly honoring Zero-Token Sleep (pausing cleanly with zero DOM diffs or
//!   screenshots while human control is active).
//! - `DELETE /mcp` for `Mcp-Session-Id` session teardown.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod async_host;
mod control;
mod host;
pub mod http_codec;
pub mod session;

use std::io::{self, ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use browser_core::{TrustLevel, redact_sensitive_text};
use serde_json::json;
use thiserror::Error;
use web_engine::WebEngineBackend;

use crate::orchestrator::SharedStateOrchestrator;
use crate::protocol::jsonrpc_resources::parse_subscription_filter;
use crate::protocol::{
    DEFAULT_MAX_JSONRPC_FRAME_BYTES, JsonRpcNotification, MCP_PROTOCOL_VERSION,
    McpJsonRpcDispatcher, McpServerInfo,
};

pub use async_host::AsyncOrchestratorHost;
pub use host::OrchestratorHost;
pub use http_codec::{
    HttpReadError, HttpRequest, MAX_HTTP_HEADER_BYTES, MAX_HTTP_HEADERS, read_http_request,
    read_http_request_with_deadline, read_http_request_with_timeout, request_wants_keep_alive,
    validate_loopback_host_header, validate_loopback_host_header_for_port,
    validate_loopback_origin, validate_loopback_origin_for_port, write_http_response,
    write_http_response_with_keep_alive, write_sse_comment, write_sse_event, write_sse_headers,
};
pub use session::{
    DEFAULT_HTTP_SESSION_TTL, DEFAULT_MAX_HTTP_SESSIONS, HARD_MAX_HTTP_SESSIONS, LaunchSecret,
    McpHttpSession, McpSessionStore, SessionCreateError,
};

/// Hard upper bound for inbound Streamable-HTTP JSON-RPC frame size (4 MiB).
pub const HARD_MAX_HTTP_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum concurrent worker connections served by [`StreamableHttpServer`].
pub const DEFAULT_MAX_HTTP_CONCURRENT_CONNECTIONS: usize = 16;

/// Default maximum sequential HTTP/1.1 requests served over a single keep-alive TCP connection.
pub const DEFAULT_MAX_HTTP_REQUESTS_PER_CONNECTION: usize = 64;

/// Hard upper bound on sequential HTTP/1.1 requests served over a single keep-alive connection.
pub const HARD_MAX_HTTP_REQUESTS_PER_CONNECTION: usize = 1024;

/// Default idle timeout between sequential HTTP/1.1 keep-alive requests on a reused connection.
pub const DEFAULT_HTTP_KEEP_ALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

/// Hard upper bound on the idle timeout between sequential HTTP/1.1 keep-alive requests.
pub const HARD_MAX_HTTP_KEEP_ALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default periodic `: keepalive` comment interval for `GET /mcp` SSE streams.
pub const DEFAULT_SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Errors returned when starting or configuring [`StreamableHttpServer`].
#[derive(Debug, Error)]
pub enum HttpTransportError {
    /// Refused to bind to a non-loopback address (fail-closed loopback-only policy).
    #[error("refusing to bind Streamable-HTTP MCP server to non-loopback address {0}")]
    NonLoopbackBindDenied(SocketAddr),
    /// Underlying socket or thread I/O error.
    #[error("Streamable-HTTP I/O error: {0}")]
    Io(#[from] io::Error),
}

const fn clamp_usize(val: usize, min: usize, max: usize) -> usize {
    if val < min {
        min
    } else if val > max {
        max
    } else {
        val
    }
}

const fn clamp_wire_trust_ceiling(level: TrustLevel) -> TrustLevel {
    match level {
        TrustLevel::TrustedSystem => TrustLevel::UserDirect,
        other => other,
    }
}

/// Configuration for [`StreamableHttpServer`].
#[derive(Debug, Clone)]
pub struct StreamableHttpConfig {
    /// Loopback bind address (defaults to `127.0.0.1:0` for ephemeral OS-assigned port).
    pub bind_addr: SocketAddr,
    /// Maximum accepted inbound request body size in bytes (defaults to
    /// [`DEFAULT_MAX_JSONRPC_FRAME_BYTES`], clamped to `1..=HARD_MAX_HTTP_FRAME_BYTES`).
    pub max_frame_bytes: usize,
    /// Maximum [`TrustLevel`] accepted from wire `tools/call` requests (defaults fail-closed
    /// to [`TrustLevel::UntrustedWebContent`]; `TrustedSystem` is clamped to `UserDirect`).
    pub max_trust_level: TrustLevel,
    /// Maximum concurrent client connections (defaults to 16, clamped to `1..=64`).
    pub max_concurrent_connections: usize,
    /// Maximum retained `Mcp-Session-Id` sessions (defaults to [`DEFAULT_MAX_HTTP_SESSIONS`]).
    pub max_sessions: usize,
    /// Idle TTL for `Mcp-Session-Id` sessions (defaults to [`DEFAULT_HTTP_SESSION_TTL`]).
    pub session_ttl: Duration,
    /// Cumulative per-request socket read deadline across headers and body.
    pub read_timeout: Duration,
    /// Per-connection socket write timeout.
    pub write_timeout: Duration,
    /// Maximum sequential HTTP/1.1 requests served over a single persistent keep-alive TCP
    /// connection (defaults to [`DEFAULT_MAX_HTTP_REQUESTS_PER_CONNECTION`], clamped to
    /// `1..=HARD_MAX_HTTP_REQUESTS_PER_CONNECTION`).
    pub max_requests_per_connection: usize,
    /// Bounded idle read timeout while waiting for the next HTTP/1.1 request on a reused
    /// keep-alive connection (defaults to [`DEFAULT_HTTP_KEEP_ALIVE_IDLE_TIMEOUT`], clamped to
    /// `10ms..=HARD_MAX_HTTP_KEEP_ALIVE_IDLE_TIMEOUT`).
    pub keep_alive_idle_timeout: Duration,
    /// Poll interval for `GET /mcp` SSE streams when waiting for subscription events.
    pub sse_poll_interval: Duration,
    /// Periodic `: keepalive` comment interval for `GET /mcp` SSE streams (defaults to
    /// [`DEFAULT_SSE_KEEPALIVE_INTERVAL`]).
    pub sse_keepalive_interval: Duration,
    /// Server identity advertised during `initialize`.
    pub server_info: McpServerInfo,
    /// Optional 256-bit CSPRNG bearer secret required in `Authorization: Bearer <secret>`
    /// headers on `/mcp` requests when configured.
    pub launch_secret: Option<LaunchSecret>,
    /// Optional 256-bit CSPRNG bearer secret required in `Authorization: Bearer <secret>`
    /// headers on `/control/*` requests; defaults to `None` (fail-closed HTTP `403`).
    pub operator_control_secret: Option<LaunchSecret>,
}

impl Default for StreamableHttpConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_frame_bytes: DEFAULT_MAX_JSONRPC_FRAME_BYTES,
            max_trust_level: TrustLevel::UntrustedWebContent,
            max_concurrent_connections: DEFAULT_MAX_HTTP_CONCURRENT_CONNECTIONS,
            max_sessions: DEFAULT_MAX_HTTP_SESSIONS,
            session_ttl: DEFAULT_HTTP_SESSION_TTL,
            read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            max_requests_per_connection: DEFAULT_MAX_HTTP_REQUESTS_PER_CONNECTION,
            keep_alive_idle_timeout: DEFAULT_HTTP_KEEP_ALIVE_IDLE_TIMEOUT,
            sse_poll_interval: Duration::from_millis(25),
            sse_keepalive_interval: DEFAULT_SSE_KEEPALIVE_INTERVAL,
            server_info: McpServerInfo::default(),
            launch_secret: None,
            operator_control_secret: None,
        }
    }
}

impl StreamableHttpConfig {
    /// Sets the loopback bind address.
    #[must_use]
    pub const fn with_bind_addr(mut self, addr: SocketAddr) -> Self {
        self.bind_addr = addr;
        self
    }

    /// Requires `Authorization: Bearer <secret>` authentication on `/mcp` HTTP requests.
    #[must_use]
    pub fn with_launch_secret(mut self, secret: LaunchSecret) -> Self {
        self.launch_secret = Some(secret);
        self
    }

    /// Requires a distinct `Authorization: Bearer <secret>` token on `/control/*` requests.
    #[must_use]
    pub fn with_operator_control_secret(mut self, secret: LaunchSecret) -> Self {
        self.operator_control_secret = Some(secret);
        self
    }

    /// Sets the maximum inbound JSON-RPC body size in bytes.
    #[must_use]
    pub const fn with_max_frame_bytes(mut self, max_bytes: usize) -> Self {
        self.max_frame_bytes = max_bytes;
        self
    }

    /// Sets the maximum wire [`TrustLevel`], clamping `TrustedSystem` down to `UserDirect`.
    #[must_use]
    pub const fn with_max_trust_level(mut self, level: TrustLevel) -> Self {
        self.max_trust_level = clamp_wire_trust_ceiling(level);
        self
    }

    /// Returns the effective bounded maximum frame size.
    #[must_use]
    pub const fn effective_max_frame_bytes(&self) -> usize {
        clamp_usize(self.max_frame_bytes, 1, HARD_MAX_HTTP_FRAME_BYTES)
    }

    /// Returns the effective clamped maximum wire [`TrustLevel`].
    #[must_use]
    pub const fn effective_max_trust_level(&self) -> TrustLevel {
        clamp_wire_trust_ceiling(self.max_trust_level)
    }

    /// Returns the effective bounded concurrent connection cap.
    #[must_use]
    pub const fn effective_max_concurrent_connections(&self) -> usize {
        clamp_usize(self.max_concurrent_connections, 1, 64)
    }

    /// Returns the effective bounded SSE poll interval (at least 5 ms to prevent busy polling).
    #[must_use]
    pub fn effective_sse_poll_interval(&self) -> Duration {
        self.sse_poll_interval.max(Duration::from_millis(5))
    }

    /// Returns the effective bounded SSE keepalive comment interval (at least 50 ms).
    #[must_use]
    pub fn effective_sse_keepalive_interval(&self) -> Duration {
        self.sse_keepalive_interval.max(Duration::from_millis(50))
    }

    /// Sets the maximum sequential HTTP/1.1 requests served per persistent keep-alive connection.
    #[must_use]
    pub const fn with_max_requests_per_connection(mut self, max_requests: usize) -> Self {
        self.max_requests_per_connection = max_requests;
        self
    }

    /// Sets the idle timeout between sequential HTTP/1.1 requests on a keep-alive connection.
    #[must_use]
    pub const fn with_keep_alive_idle_timeout(mut self, timeout: Duration) -> Self {
        self.keep_alive_idle_timeout = timeout;
        self
    }

    /// Returns the effective bounded maximum sequential requests per keep-alive connection.
    #[must_use]
    pub const fn effective_max_requests_per_connection(&self) -> usize {
        clamp_usize(
            self.max_requests_per_connection,
            1,
            HARD_MAX_HTTP_REQUESTS_PER_CONNECTION,
        )
    }

    /// Returns the effective bounded idle timeout between keep-alive requests.
    #[must_use]
    pub fn effective_keep_alive_idle_timeout(&self) -> Duration {
        self.keep_alive_idle_timeout.clamp(
            Duration::from_millis(10),
            HARD_MAX_HTTP_KEEP_ALIVE_IDLE_TIMEOUT,
        )
    }

    /// Returns the effective bounded session idle TTL (at least 1 ms).
    #[must_use]
    pub fn effective_session_ttl(&self) -> Duration {
        self.session_ttl.max(Duration::from_millis(1))
    }
}

/// Handle to a running [`StreamableHttpServer`] background listener.
///
/// Dropping this handle signals a clean shutdown and joins the accept loop thread.
pub struct StreamableHttpHandle {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl StreamableHttpHandle {
    /// Returns the actual bound loopback [`SocketAddr`].
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the full `http://<addr>/mcp` endpoint URL.
    #[must_use]
    pub fn endpoint_url(&self) -> String {
        format!("http://{}/mcp", self.local_addr)
    }

    /// Signals the accept loop and active SSE streams to shut down cleanly.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        wake_blocking_accept(self.local_addr);
    }

    /// Returns `true` if shutdown has been requested (either locally or via `POST /control/shutdown`).
    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }
}

impl Drop for StreamableHttpHandle {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

/// Unblocks a blocking loopback [`TcpListener::accept`] call during clean shutdown using a
/// bounded self-connect to `local_addr`.
pub(crate) fn wake_blocking_accept(local_addr: SocketAddr) {
    let _ = TcpStream::connect_timeout(&local_addr, Duration::from_millis(50));
}

/// Zero-dependency loopback Streamable-HTTP MCP `2026-07-28` server.
pub struct StreamableHttpServer;

impl StreamableHttpServer {
    /// Binds and starts the loopback Streamable-HTTP MCP server on a background thread.
    ///
    /// # Errors
    /// - Returns [`HttpTransportError::NonLoopbackBindDenied`] if `config.bind_addr` is not
    ///   loopback (`127.0.0.1` or `[::1]`).
    /// - Returns [`HttpTransportError::Io`] if binding or spawning the accept thread fails.
    pub fn bind<E: WebEngineBackend + Send + 'static>(
        orchestrator: Arc<Mutex<SharedStateOrchestrator<E>>>,
        config: StreamableHttpConfig,
    ) -> Result<StreamableHttpHandle, HttpTransportError> {
        Self::bind_host(orchestrator, config)
    }

    /// Binds and starts the loopback Streamable-HTTP MCP server against an arbitrary
    /// [`OrchestratorHost`] (such as a shared `BrowserApp` session wrapper).
    ///
    /// # Errors
    /// - Returns [`HttpTransportError::NonLoopbackBindDenied`] if `config.bind_addr` is not
    ///   loopback (`127.0.0.1` or `[::1]`).
    /// - Returns [`HttpTransportError::Io`] if binding or spawning the accept thread fails.
    pub fn bind_host(
        host: Arc<dyn OrchestratorHost>,
        config: StreamableHttpConfig,
    ) -> Result<StreamableHttpHandle, HttpTransportError> {
        if !config.bind_addr.ip().is_loopback() {
            return Err(HttpTransportError::NonLoopbackBindDenied(config.bind_addr));
        }

        let listener = TcpListener::bind(config.bind_addr)?;
        let local_addr = listener.local_addr()?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let sessions = Arc::new(Mutex::new(McpSessionStore::with_ttl(
            config.max_sessions,
            config.effective_session_ttl(),
        )));
        let active_connections = Arc::new(AtomicUsize::new(0));
        let max_conns = config.effective_max_concurrent_connections();

        let accept_shutdown = Arc::clone(&shutdown);
        let accept_thread = thread::Builder::new()
            .name("agent-mcp-http-accept".to_owned())
            .spawn(move || {
                while !accept_shutdown.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _peer)) => {
                            if accept_shutdown.load(Ordering::SeqCst) {
                                let _ = stream.shutdown(Shutdown::Both);
                                break;
                            }
                            let prev = active_connections.fetch_add(1, Ordering::SeqCst);
                            if prev >= max_conns {
                                active_connections.fetch_sub(1, Ordering::SeqCst);
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_write_timeout(Some(
                                    config.write_timeout.min(Duration::from_millis(200)),
                                ));
                                reject_and_close(
                                    &mut stream,
                                    503,
                                    "Service Unavailable",
                                    "too many concurrent connections",
                                );
                                continue;
                            }
                            let orch = Arc::clone(&host);
                            let sess = Arc::clone(&sessions);
                            let stop = Arc::clone(&accept_shutdown);
                            let conns = Arc::clone(&active_connections);
                            let cfg = config.clone();
                            let spawn_result = thread::Builder::new()
                                .name("agent-mcp-http-conn".to_owned())
                                .spawn(move || {
                                    let _guard = ConnectionGuard(conns);
                                    handle_connection(stream, local_addr, orch, sess, stop, cfg);
                                });
                            if spawn_result.is_err() {
                                active_connections.fetch_sub(1, Ordering::SeqCst);
                            }
                        }
                        Err(err) if err.kind() == ErrorKind::Interrupted => {}
                        Err(_) => {
                            if accept_shutdown.load(Ordering::SeqCst) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            })?;

        Ok(StreamableHttpHandle {
            local_addr,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }
}

struct ConnectionGuard(Arc<AtomicUsize>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn write_mcp_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
    keep_alive: bool,
) -> io::Result<()> {
    write_http_response_with_keep_alive(
        stream,
        status,
        reason,
        &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
        "application/json",
        body,
        keep_alive,
    )
}

fn reject_err(stream: &mut TcpStream, status: u16, reason: &str, msg: &str) -> bool {
    let body = json!({ "error": msg }).to_string();
    let _ = write_mcp_json(stream, status, reason, body.as_bytes(), false);
    false
}

fn reject_and_close(stream: &mut TcpStream, status: u16, reason: &str, msg: &str) {
    reject_err(stream, status, reason, msg);
    close_http_gracefully(stream);
}

fn handle_read_error(stream: &mut TcpStream, err: HttpReadError) {
    let (status, reason, msg, linger) = match err {
        HttpReadError::Eof | HttpReadError::Io(_) => return,
        HttpReadError::Timeout => (
            408,
            "Request Timeout",
            "HTTP request exceeded cumulative read deadline".into(),
            true,
        ),
        HttpReadError::BodyTooLarge { max_bytes } => (
            413,
            "Payload Too Large",
            format!("request body exceeds maximum size of {max_bytes} bytes"),
            true,
        ),
        HttpReadError::HeadersTooLarge => (
            431,
            "Request Header Fields Too Large",
            "HTTP headers exceed maximum allowed size".into(),
            true,
        ),
        HttpReadError::UnsupportedTransferEncoding => (
            411,
            "Length Required",
            "unsupported Transfer-Encoding; send Content-Length or chunked".into(),
            false,
        ),
        HttpReadError::MalformedRequest(m) => {
            (400, "Bad Request", redact_sensitive_text(&m), false)
        }
    };
    reject_err(stream, status, reason, &msg);
    if linger {
        http_codec::close_http_with_linger(stream, Duration::from_millis(100));
    } else {
        close_http_gracefully(stream);
    }
}

fn handle_connection(
    mut stream: TcpStream,
    local_addr: SocketAddr,
    host: Arc<dyn OrchestratorHost>,
    sessions: Arc<Mutex<McpSessionStore>>,
    shutdown: Arc<AtomicBool>,
    config: StreamableHttpConfig,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(config.read_timeout));
    let _ = stream.set_write_timeout(Some(config.write_timeout));

    let max_body_bytes = config.effective_max_frame_bytes();
    let max_requests = config.effective_max_requests_per_connection();
    let idle_timeout = config.effective_keep_alive_idle_timeout();
    let mut read_carry = Vec::new();
    let mut requests_served = 0usize;

    while requests_served < max_requests && !shutdown.load(Ordering::SeqCst) {
        if requests_served > 0
            && read_carry.is_empty()
            && !http_codec::wait_for_next_keep_alive_bytes(
                &mut stream,
                &mut read_carry,
                idle_timeout,
                &shutdown,
            )
        {
            return;
        }

        let req = match http_codec::read_http_request_with_timeout_buffered(
            &mut stream,
            &mut read_carry,
            max_body_bytes,
            config.read_timeout,
        ) {
            Ok(req) => req,
            Err(err) => {
                handle_read_error(&mut stream, err);
                return;
            }
        };

        requests_served += 1;
        let allow_keep_alive = requests_served < max_requests
            && !shutdown.load(Ordering::SeqCst)
            && request_wants_keep_alive(&req);

        // Fail-closed DNS-rebinding & cross-port defense: re-validate every Origin and Host
        // header on every request (never cached across keep-alive requests).
        let origins_valid = req
            .header_values("origin")
            .all(|origin| validate_loopback_origin_for_port(Some(origin), local_addr.port()));
        if !origins_valid
            || !validate_loopback_host_header_for_port(req.header("host"), local_addr.port())
        {
            reject_and_close(
                &mut stream,
                403,
                "Forbidden",
                "origin or host header rejected by loopback DNS-rebinding policy",
            );
            return;
        }

        if control::try_handle_control_request(
            &mut stream,
            local_addr,
            &req,
            host.as_ref(),
            &shutdown,
            config.operator_control_secret.as_ref(),
            config.launch_secret.as_ref(),
        ) {
            close_http_gracefully(&mut stream);
            return;
        }

        // Fail-closed LaunchSecret bearer authentication re-validated on every request.
        if let Some(ref secret) = config.launch_secret
            && !secret.verify_authorization_header(req.header("authorization"))
        {
            let _ = write_http_response(
                &mut stream,
                401,
                "Unauthorized",
                &[
                    ("WWW-Authenticate", "Bearer realm=\"rust-browser-mcp\""),
                    ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
                ],
                "application/json",
                br#"{"error":"missing or invalid Authorization bearer token"}"#,
            );
            close_http_gracefully(&mut stream);
            return;
        }

        if req.path != "/mcp" {
            reject_and_close(&mut stream, 404, "Not Found", "not found; use /mcp");
            return;
        }

        let keep_open = match req.method.as_str() {
            "POST" => handle_post_mcp(
                &mut stream,
                &req,
                host.as_ref(),
                &sessions,
                &config,
                allow_keep_alive,
            ),
            "GET" => {
                handle_get_mcp_sse(
                    &mut stream,
                    &req,
                    host.as_ref(),
                    &sessions,
                    &shutdown,
                    &config,
                );
                return;
            }
            "DELETE" => handle_delete_mcp(&mut stream, &req, &sessions, allow_keep_alive),
            _ => {
                let _ = write_http_response(
                    &mut stream,
                    405,
                    "Method Not Allowed",
                    &[
                        ("Allow", "GET, POST, DELETE"),
                        ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
                    ],
                    "application/json",
                    br#"{"error":"method not allowed"}"#,
                );
                false
            }
        };

        if !keep_open {
            close_http_gracefully(&mut stream);
            return;
        }
    }
}

fn close_http_gracefully(stream: &mut TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    // Drain a small bounded amount of already-buffered client bytes so closing
    // the socket does not emit a TCP RST (notably on Windows Winsock) that can
    // discard an unread HTTP response in the client's receive buffer.
    let _ = stream.set_nonblocking(true);
    let mut drain_buf = [0u8; 1024];
    for _ in 0..4 {
        match stream.read(&mut drain_buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

fn is_json_content_type(header_val: Option<&str>) -> bool {
    header_val
        .and_then(|raw| raw.split(';').next())
        .is_some_and(|mt| mt.trim().eq_ignore_ascii_case("application/json"))
}

fn handle_post_mcp(
    stream: &mut TcpStream,
    req: &HttpRequest,
    host: &dyn OrchestratorHost,
    sessions: &Arc<Mutex<McpSessionStore>>,
    config: &StreamableHttpConfig,
    allow_keep_alive: bool,
) -> bool {
    if !is_json_content_type(req.header("content-type")) {
        return reject_err(
            stream,
            415,
            "Unsupported Media Type",
            "POST /mcp requires Content-Type: application/json",
        );
    }

    let Ok(raw_body) = std::str::from_utf8(&req.body) else {
        let _ = write_mcp_json(
            stream,
            400,
            "Bad Request",
            br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error: request body must be valid UTF-8"}}"#,
            false,
        );
        return false;
    };

    let dispatcher = McpJsonRpcDispatcher::new()
        .with_server_info(config.server_info.clone())
        .with_max_frame_bytes(config.effective_max_frame_bytes())
        .with_max_trust_level(config.effective_max_trust_level());

    // Parse and validate the JSON-RPC 2.0 frame exactly once outside all session and host locks.
    let parsed_frame = dispatcher.parse_and_validate_frame(raw_body);
    let is_initialize = parsed_frame
        .as_ref()
        .is_ok_and(|rpc| rpc.method == "initialize");

    let client_session_id = req
        .header("mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if !is_initialize {
        let Some(ref sid) = client_session_id else {
            return reject_err(
                stream,
                400,
                "Bad Request",
                "missing Mcp-Session-Id header; call initialize first",
            );
        };
        if !sessions
            .lock()
            .map(|mut store| store.touch(sid))
            .unwrap_or(false)
        {
            return reject_err(
                stream,
                404,
                "Not Found",
                "unknown or terminated Mcp-Session-Id",
            );
        }
    }

    let (listen_filter, response) = match parsed_frame {
        Ok(rpc_req) => {
            let filter = (rpc_req.method == "subscriptions/listen")
                .then(|| parse_subscription_filter(rpc_req.params.as_ref()).ok())
                .flatten();
            let Some(response) = host.dispatch_mcp_request_sync(&dispatcher, rpc_req) else {
                return reject_err(
                    stream,
                    500,
                    "Internal Server Error",
                    "orchestrator state unavailable",
                );
            };
            (filter, response)
        }
        Err(err_resp) => (None, Some(*err_resp)),
    };

    let mut assigned_session_id = (!is_initialize).then_some(client_session_id).flatten();
    if is_initialize && response.as_ref().is_some_and(|r| r.error.is_none()) {
        let Ok(created) = sessions.lock().map(|mut store| store.create_session()) else {
            return reject_err(
                stream,
                500,
                "Internal Server Error",
                "session registry unavailable",
            );
        };
        match created {
            Ok(sid) => assigned_session_id = Some(sid),
            Err(SessionCreateError::CapacityExceeded { .. }) => {
                return reject_err(
                    stream,
                    503,
                    "Service Unavailable",
                    "maximum active MCP sessions reached",
                );
            }
            Err(SessionCreateError::EntropyUnavailable(_)) => {
                return reject_err(
                    stream,
                    500,
                    "Internal Server Error",
                    "failed to generate cryptographic session token",
                );
            }
        }
    }

    if let Some(filter) = listen_filter
        && let Some(ref sid) = assigned_session_id
        && let Ok(mut store) = sessions.lock()
    {
        store.set_filter(sid, filter);
    }

    let mut extra_headers: Vec<(&str, &str)> = vec![("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)];
    if let Some(ref sid) = assigned_session_id {
        extra_headers.push(("Mcp-Session-Id", sid.as_str()));
    }

    let (status, reason, body) = match response {
        None => (202, "Accepted", String::new()),
        Some(rpc_resp) => (
            200,
            "OK",
            rpc_resp.to_json_string().unwrap_or_else(|_| {
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}"
                    .to_owned()
            }),
        ),
    };
    write_http_response_with_keep_alive(
        stream,
        status,
        reason,
        &extra_headers,
        "application/json",
        body.as_bytes(),
        allow_keep_alive,
    )
    .is_ok()
        && allow_keep_alive
}

fn is_tcp_peer_closed(stream: &TcpStream) -> bool {
    let mut peek_buf = [0u8; 1];
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let closed = match stream.peek(&mut peek_buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => false,
        Err(_) => true,
    };
    let _ = stream.set_nonblocking(false);
    closed
}

fn handle_get_mcp_sse(
    stream: &mut TcpStream,
    req: &HttpRequest,
    host: &dyn OrchestratorHost,
    sessions: &Arc<Mutex<McpSessionStore>>,
    shutdown: &Arc<AtomicBool>,
    config: &StreamableHttpConfig,
) {
    let Some(sid) = req
        .header("mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    else {
        reject_and_close(stream, 400, "Bad Request", "missing Mcp-Session-Id header");
        return;
    };

    if !sessions
        .lock()
        .map(|mut store| store.touch(&sid))
        .unwrap_or(false)
    {
        reject_and_close(
            stream,
            404,
            "Not Found",
            "unknown or terminated Mcp-Session-Id",
        );
        return;
    }

    let extra_headers: [(&str, &str); 2] = [
        ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
        ("Mcp-Session-Id", sid.as_str()),
    ];
    if write_sse_headers(stream, &extra_headers).is_err() {
        return;
    }

    let keepalive_interval = config.effective_sse_keepalive_interval();
    let fallback_poll_interval = config.effective_sse_poll_interval();
    let event_notifier = host.subscription_event_notifier();
    let mut last_write = Instant::now();
    let mut was_paused = false;

    while !shutdown.load(Ordering::SeqCst) {
        if is_tcp_peer_closed(stream) {
            break;
        }

        let (filter, mut cursor) = match sessions.lock() {
            Ok(mut store) => match store.get_filter_cursor_and_touch(&sid) {
                Some(pair) => pair,
                None => break, // Session terminated via DELETE /mcp or expired.
            },
            Err(_) => break,
        };

        let gen_before = event_notifier
            .as_ref()
            .map(|n| n.current_generation())
            .unwrap_or(0);

        let Some((paused, events)) = host.poll_subscription_events_since(&mut cursor, &filter)
        else {
            break;
        };

        if let Ok(mut store) = sessions.lock() {
            store.update_event_cursor(&sid, cursor);
        }

        let wait_slice = keepalive_interval
            .saturating_sub(last_write.elapsed())
            .clamp(Duration::from_millis(5), Duration::from_millis(250));
        if paused {
            if !was_paused {
                was_paused = true;
                if write_sse_comment(stream, "zero-token-sleep").is_err() {
                    break;
                }
                last_write = Instant::now();
            }
            // Park event-driven on HandoffWaitGate with zero orchestrator lock polling.
            if let Some(gate) = host.handoff_gate(filter.tab_id) {
                let _ = gate.wait_until_resumed_sync_timeout(wait_slice);
            } else if let Some(ref notifier) = event_notifier {
                let _ = notifier.wait_sync_timeout(gen_before, wait_slice);
            } else {
                thread::sleep(fallback_poll_interval);
            }
        } else {
            was_paused = false;
            let delivered_any = !events.is_empty();
            for event in events {
                let payload = serde_json::to_value(&event).unwrap_or_else(|_| json!({}));
                let notification = JsonRpcNotification::new(
                    "notifications/resources/updated",
                    Some(json!({
                        "uri": event.resource_uri(),
                        "tab_id": event.tab_id(),
                        "kind": event.kind(),
                        "event": payload,
                    })),
                );
                if let Ok(encoded) = serde_json::to_string(&notification) {
                    if write_sse_event(stream, "message", &encoded).is_err() {
                        return;
                    }
                    last_write = Instant::now();
                }
            }

            if !delivered_any {
                if let Some(ref notifier) = event_notifier {
                    let _ = notifier.wait_sync_timeout(gen_before, wait_slice);
                } else {
                    thread::sleep(fallback_poll_interval);
                }
            }
        }

        if last_write.elapsed() >= keepalive_interval {
            if write_sse_comment(stream, "keepalive").is_err() {
                break;
            }
            last_write = Instant::now();
        }
    }
}

fn handle_delete_mcp(
    stream: &mut TcpStream,
    req: &HttpRequest,
    sessions: &Arc<Mutex<McpSessionStore>>,
    allow_keep_alive: bool,
) -> bool {
    let Some(sid) = req
        .header("mcp-session-id")
        .filter(|s| !s.trim().is_empty())
    else {
        return reject_err(stream, 400, "Bad Request", "missing Mcp-Session-Id header");
    };

    if sessions
        .lock()
        .map(|mut store| store.remove(sid))
        .unwrap_or(false)
    {
        write_mcp_json(stream, 204, "No Content", b"", allow_keep_alive).is_ok() && allow_keep_alive
    } else {
        reject_err(stream, 404, "Not Found", "unknown Mcp-Session-Id")
    }
}
