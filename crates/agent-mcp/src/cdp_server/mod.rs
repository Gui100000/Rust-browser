//! Zero-dependency, Pure-Rust loopback CDP HTTP discovery and RFC 6455 WebSocket server.
//!
//! Exposes Chrome DevTools Protocol (CDP) compatibility endpoints over `std::net::TcpListener`:
//! - Strict loopback-only binding (`127.0.0.1` / `[::1]`; non-loopback binds fail closed).
//! - Fail-closed `Origin` and `Host` DNS-rebinding validation (HTTP `403 Forbidden`).
//! - `GET /json/version` returning real browser metadata and WebSocket debugger URL.
//! - `GET /json/list` (and `GET /json`) returning live tab targets with
//!   `ws://<bound_addr>/devtools/page/{tab_id}`.
//! - `GET /devtools/page/{tab_id}` (and `GET /devtools/browser`) performing an RFC 6455
//!   WebSocket upgrade and routing masked client frames through
//!   [`SharedStateOrchestrator::dispatch_cdp`] under full `TaintFirewall`, rights/TDM,
//!   anti-loop circuit-breaker, Zero-Token Sleep, and secret-redaction enforcement.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod events;
pub mod sha1;
pub mod targets;
pub mod ws_frame;

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use browser_core::{TabId, TrustLevel, redact_sensitive_text};
use serde_json::{Value, json};
use thiserror::Error;
use web_engine::WebEngineBackend;

use crate::governance_core::CDP_PROTOCOL_VERSION;
pub use crate::http_transport::OrchestratorHost;
use crate::http_transport::{
    HttpReadError, HttpRequest, LaunchSecret, read_http_request_with_timeout,
    validate_loopback_host_header_for_port, validate_loopback_origin_for_port, write_http_response,
};
use crate::orchestrator::SharedStateOrchestrator;
use crate::protocol::{
    CdpCommand, DEFAULT_MAX_JSONRPC_FRAME_BYTES, JSONRPC_INVALID_PARAMS, JSONRPC_PARSE_ERROR,
    JsonRpcError, redact_json_value,
};
use crate::wasi_runtime::decode_base64_bounded;

pub use events::CdpDomainSubscriptions;
pub use sha1::{WEBSOCKET_GUID, compute_websocket_accept, sha1_digest};
pub use ws_frame::{
    DEFAULT_MAX_WS_FRAGMENTS, WsFrame, WsMessageReader, WsOpcode, WsReadError, read_client_frame,
    read_client_message, write_server_close, write_server_frame, write_server_pong,
    write_server_text,
};

/// Hard upper bound for inbound CDP WebSocket frame size (4 MiB).
pub const HARD_MAX_CDP_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum concurrent CDP client connections.
pub const DEFAULT_MAX_CDP_CONCURRENT_CONNECTIONS: usize = 16;

/// Default idle timeout for silent CDP WebSocket connections before closing with code `1001`.
pub const DEFAULT_CDP_WS_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Errors returned when starting or configuring [`CdpServer`].
#[derive(Debug, Error)]
pub enum CdpServerError {
    /// Refused to bind to a non-loopback address (fail-closed loopback-only policy).
    #[error("refusing to bind CDP server to non-loopback address {0}")]
    NonLoopbackBindDenied(SocketAddr),
    /// Underlying socket or thread I/O error.
    #[error("CDP server I/O error: {0}")]
    Io(#[from] io::Error),
}

const fn clamp_wire_trust_ceiling(level: TrustLevel) -> TrustLevel {
    match level {
        TrustLevel::TrustedSystem => TrustLevel::UserDirect,
        other => other,
    }
}

/// Configuration for [`CdpServer`].
#[derive(Debug, Clone)]
pub struct CdpServerConfig {
    /// Loopback bind address (defaults to `127.0.0.1:0` for ephemeral OS-assigned port).
    pub bind_addr: SocketAddr,
    /// Maximum accepted inbound WebSocket frame size in bytes (defaults to
    /// [`DEFAULT_MAX_JSONRPC_FRAME_BYTES`], clamped to `1..=HARD_MAX_CDP_FRAME_BYTES`).
    pub max_frame_bytes: usize,
    /// Maximum [`TrustLevel`] accepted from wire CDP commands (defaults fail-closed to
    /// [`TrustLevel::UntrustedWebContent`]; `TrustedSystem` is clamped to `UserDirect`).
    pub max_trust_level: TrustLevel,
    /// Maximum concurrent client connections (defaults to 16, clamped to `1..=64`).
    pub max_concurrent_connections: usize,
    /// Cumulative socket read deadline for HTTP discovery and WebSocket upgrade requests.
    pub read_timeout: Duration,
    /// Socket write timeout.
    pub write_timeout: Duration,
    /// Idle timeout for silent upgraded WebSocket connections before closing with RFC 6455
    /// close code `1001` (defaults to [`DEFAULT_CDP_WS_IDLE_TIMEOUT`]).
    pub ws_idle_timeout: Duration,
    /// Optional 256-bit CSPRNG bearer secret required in `Authorization: Bearer <secret>`
    /// headers on all CDP discovery and WebSocket upgrade requests when configured.
    pub launch_secret: Option<LaunchSecret>,
}

impl Default for CdpServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_frame_bytes: DEFAULT_MAX_JSONRPC_FRAME_BYTES,
            max_trust_level: TrustLevel::UntrustedWebContent,
            max_concurrent_connections: DEFAULT_MAX_CDP_CONCURRENT_CONNECTIONS,
            read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            ws_idle_timeout: DEFAULT_CDP_WS_IDLE_TIMEOUT,
            launch_secret: None,
        }
    }
}

impl CdpServerConfig {
    /// Sets the loopback bind address.
    #[must_use]
    pub const fn with_bind_addr(mut self, addr: SocketAddr) -> Self {
        self.bind_addr = addr;
        self
    }

    /// Requires `Authorization: Bearer <secret>` authentication on all CDP HTTP discovery
    /// and WebSocket upgrade requests.
    #[must_use]
    pub fn with_launch_secret(mut self, secret: LaunchSecret) -> Self {
        self.launch_secret = Some(secret);
        self
    }

    /// Explicitly disables bearer authentication on this loopback CDP configuration
    /// (intended for deterministic unit/integration test harnesses).
    #[must_use]
    pub fn without_launch_secret(mut self) -> Self {
        self.launch_secret = None;
        self
    }

    /// Sets the maximum inbound WebSocket frame size in bytes.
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

    /// Sets the idle timeout for silent upgraded WebSocket connections.
    #[must_use]
    pub const fn with_ws_idle_timeout(mut self, timeout: Duration) -> Self {
        self.ws_idle_timeout = timeout;
        self
    }

    /// Returns the effective bounded WebSocket idle timeout (at least 50 ms).
    #[must_use]
    pub fn effective_ws_idle_timeout(&self) -> Duration {
        self.ws_idle_timeout.max(Duration::from_millis(50))
    }

    /// Returns the effective bounded maximum frame size.
    #[must_use]
    pub const fn effective_max_frame_bytes(&self) -> usize {
        if self.max_frame_bytes == 0 {
            1
        } else if self.max_frame_bytes > HARD_MAX_CDP_FRAME_BYTES {
            HARD_MAX_CDP_FRAME_BYTES
        } else {
            self.max_frame_bytes
        }
    }

    /// Returns the effective clamped maximum wire [`TrustLevel`].
    #[must_use]
    pub const fn effective_max_trust_level(&self) -> TrustLevel {
        clamp_wire_trust_ceiling(self.max_trust_level)
    }

    /// Returns the effective bounded concurrent connection cap.
    #[must_use]
    pub const fn effective_max_concurrent_connections(&self) -> usize {
        if self.max_concurrent_connections == 0 {
            1
        } else if self.max_concurrent_connections > 64 {
            64
        } else {
            self.max_concurrent_connections
        }
    }
}

/// Handle to a running [`CdpServer`] background listener.
///
/// Dropping this handle signals a clean shutdown and joins the accept loop thread.
pub struct CdpServerHandle {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl CdpServerHandle {
    /// Returns the actual bound loopback [`SocketAddr`].
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the HTTP discovery URL for `/json/version`.
    #[must_use]
    pub fn version_url(&self) -> String {
        format!("http://{}/json/version", self.local_addr)
    }

    /// Returns the HTTP discovery URL for `/json/list`.
    #[must_use]
    pub fn list_url(&self) -> String {
        format!("http://{}/json/list", self.local_addr)
    }

    /// Returns the WebSocket debugger URL for a specific tab target.
    #[must_use]
    pub fn page_ws_url(&self, tab_id: TabId) -> String {
        format!("ws://{}/devtools/page/{}", self.local_addr, tab_id.0)
    }

    /// Signals the accept loop and active WebSocket sessions to shut down cleanly.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        crate::http_transport::wake_blocking_accept(self.local_addr);
    }
}

impl Drop for CdpServerHandle {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

/// Zero-dependency loopback CDP HTTP discovery and RFC 6455 WebSocket server.
pub struct CdpServer;

impl CdpServer {
    /// Binds and starts the loopback CDP server on a background thread.
    ///
    /// # Errors
    /// - Returns [`CdpServerError::NonLoopbackBindDenied`] if `config.bind_addr` is not
    ///   loopback (`127.0.0.1` or `[::1]`).
    /// - Returns [`CdpServerError::Io`] if binding or spawning the accept thread fails.
    pub fn bind<E: WebEngineBackend + Send + 'static>(
        orchestrator: Arc<Mutex<SharedStateOrchestrator<E>>>,
        config: CdpServerConfig,
    ) -> Result<CdpServerHandle, CdpServerError> {
        Self::bind_host(orchestrator, config)
    }

    /// Binds and starts the loopback CDP server against an arbitrary [`OrchestratorHost`]
    /// (such as a shared `BrowserApp` session wrapper).
    ///
    /// # Errors
    /// - Returns [`CdpServerError::NonLoopbackBindDenied`] if `config.bind_addr` is not
    ///   loopback (`127.0.0.1` or `[::1]`).
    /// - Returns [`CdpServerError::Io`] if binding or spawning the accept thread fails.
    pub fn bind_host(
        host: Arc<dyn OrchestratorHost>,
        config: CdpServerConfig,
    ) -> Result<CdpServerHandle, CdpServerError> {
        if !config.bind_addr.ip().is_loopback() {
            return Err(CdpServerError::NonLoopbackBindDenied(config.bind_addr));
        }

        let listener = TcpListener::bind(config.bind_addr)?;
        let local_addr = listener.local_addr()?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let active_connections = Arc::new(AtomicUsize::new(0));
        let max_conns = config.effective_max_concurrent_connections();

        let accept_shutdown = Arc::clone(&shutdown);
        let accept_thread = thread::Builder::new()
            .name("agent-mcp-cdp-accept".to_owned())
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
                                let _ = write_http_response(
                                    &mut stream,
                                    503,
                                    "Service Unavailable",
                                    &[],
                                    "application/json",
                                    br#"{"error":"too many concurrent CDP connections"}"#,
                                );
                                close_http_gracefully(&mut stream);
                                continue;
                            }
                            let orch = Arc::clone(&host);
                            let stop = Arc::clone(&accept_shutdown);
                            let conns = Arc::clone(&active_connections);
                            let cfg = config.clone();
                            let spawn_result = thread::Builder::new()
                                .name("agent-mcp-cdp-conn".to_owned())
                                .spawn(move || {
                                    let _guard = ConnectionGuard(conns);
                                    handle_cdp_connection(stream, local_addr, orch, stop, cfg);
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

        Ok(CdpServerHandle {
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

fn handle_cdp_connection(
    mut stream: TcpStream,
    local_addr: SocketAddr,
    host: Arc<dyn OrchestratorHost>,
    shutdown: Arc<AtomicBool>,
    config: CdpServerConfig,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(config.read_timeout));
    let _ = stream.set_write_timeout(Some(config.write_timeout));

    let req = match read_http_request_with_timeout(&mut stream, 64 * 1024, config.read_timeout) {
        Ok(req) => req,
        Err(HttpReadError::Eof | HttpReadError::Io(_)) => return,
        Err(HttpReadError::Timeout) => {
            let _ = write_http_response(
                &mut stream,
                408,
                "Request Timeout",
                &[],
                "application/json",
                br#"{"error":"HTTP request exceeded cumulative read deadline"}"#,
            );
            crate::http_transport::http_codec::close_http_with_linger(
                &mut stream,
                Duration::from_millis(100),
            );
            return;
        }
        Err(HttpReadError::HeadersTooLarge) => {
            let _ = write_http_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &[],
                "application/json",
                br#"{"error":"HTTP headers too large"}"#,
            );
            crate::http_transport::http_codec::close_http_with_linger(
                &mut stream,
                Duration::from_millis(100),
            );
            return;
        }
        Err(_) => {
            let _ = write_http_response(
                &mut stream,
                400,
                "Bad Request",
                &[],
                "application/json",
                br#"{"error":"malformed HTTP request"}"#,
            );
            close_http_gracefully(&mut stream);
            return;
        }
    };

    // Fail-closed DNS-rebinding & cross-port defense: validate every Origin and single Host
    // header against the exact bound loopback port.
    let origins_valid = req
        .header_values("origin")
        .all(|origin| validate_loopback_origin_for_port(Some(origin), local_addr.port()));
    let mut host_headers = req.header_values("host");
    let host_valid = match (host_headers.next(), host_headers.next()) {
        (None, _) => true,
        (Some(host), None) => validate_loopback_host_header_for_port(Some(host), local_addr.port()),
        (Some(_), Some(_)) => false,
    };
    if !origins_valid || !host_valid {
        let _ = write_http_response(
            &mut stream,
            403,
            "Forbidden",
            &[],
            "application/json",
            br#"{"error":"origin or host header rejected by loopback DNS-rebinding policy"}"#,
        );
        close_http_gracefully(&mut stream);
        return;
    }

    // Fail-closed LaunchSecret bearer authentication when configured.
    // Rejects missing, malformed, duplicate, or mismatched Authorization headers across all
    // CDP discovery and WebSocket upgrade endpoints before touching SharedStateOrchestrator.
    if let Some(ref secret) = config.launch_secret {
        let mut auth_headers = req.header_values("authorization");
        let auth_ok = match (auth_headers.next(), auth_headers.next()) {
            (Some(val), None) => secret.verify_authorization_header(Some(val)),
            _ => false,
        };
        if !auth_ok {
            let _ = write_http_response(
                &mut stream,
                401,
                "Unauthorized",
                &[("WWW-Authenticate", "Bearer realm=\"rust-browser-cdp\"")],
                "application/json",
                br#"{"error":"Missing or invalid Authorization: Bearer token"}"#,
            );
            close_http_gracefully(&mut stream);
            return;
        }
    }

    if req.path == "/json/new" {
        if req.method != "PUT" {
            let _ = write_http_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[("Allow", "PUT")],
                "application/json",
                br#"{"error":"only PUT is supported on /json/new"}"#,
            );
            close_http_gracefully(&mut stream);
            return;
        }
        targets::handle_json_new(
            &mut stream,
            &req,
            local_addr,
            host.as_ref(),
            config.effective_max_trust_level(),
        );
        close_http_gracefully(&mut stream);
        return;
    }

    if req.method != "GET" {
        let _ = write_http_response(
            &mut stream,
            405,
            "Method Not Allowed",
            &[("Allow", "GET")],
            "application/json",
            br#"{"error":"only GET is supported on CDP discovery and WebSocket endpoints"}"#,
        );
        close_http_gracefully(&mut stream);
        return;
    }

    match req.path.as_str() {
        "/json/version" => {
            handle_json_version(&mut stream, local_addr);
            close_http_gracefully(&mut stream);
        }
        "/json/list" | "/json" => {
            handle_json_list(&mut stream, local_addr, host.as_ref());
            close_http_gracefully(&mut stream);
        }
        "/devtools/browser" => {
            handle_ws_upgrade(&mut stream, &req, None, host.as_ref(), &shutdown, &config);
        }
        other => {
            if let Some(raw_tab_id) = other.strip_prefix("/json/activate/") {
                targets::handle_json_activate(
                    &mut stream,
                    raw_tab_id,
                    host.as_ref(),
                    config.effective_max_trust_level(),
                );
                close_http_gracefully(&mut stream);
            } else if let Some(raw_tab_id) = other.strip_prefix("/json/close/") {
                targets::handle_json_close(
                    &mut stream,
                    raw_tab_id,
                    host.as_ref(),
                    config.effective_max_trust_level(),
                );
                close_http_gracefully(&mut stream);
            } else if let Some(raw_tab_id) = other.strip_prefix("/devtools/page/") {
                match raw_tab_id.parse::<u64>() {
                    Ok(id) => {
                        let tab_id = TabId(id);
                        let tab_exists = host
                            .tab_targets_snapshot()
                            .is_some_and(|tabs| tabs.iter().any(|t| t.tab_id == tab_id));
                        if !tab_exists {
                            let _ = write_http_response(
                                &mut stream,
                                404,
                                "Not Found",
                                &[],
                                "application/json",
                                br#"{"error":"unknown tab_id in /devtools/page/{tab_id}"}"#,
                            );
                            close_http_gracefully(&mut stream);
                            return;
                        }
                        handle_ws_upgrade(
                            &mut stream,
                            &req,
                            Some(tab_id),
                            host.as_ref(),
                            &shutdown,
                            &config,
                        );
                    }
                    Err(_) => {
                        let _ = write_http_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            &[],
                            "application/json",
                            br#"{"error":"invalid tab_id in /devtools/page/{tab_id}"}"#,
                        );
                        close_http_gracefully(&mut stream);
                    }
                }
            } else {
                let _ = write_http_response(
                    &mut stream,
                    404,
                    "Not Found",
                    &[],
                    "application/json",
                    br#"{"error":"unknown CDP endpoint"}"#,
                );
                close_http_gracefully(&mut stream);
            }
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

fn handle_json_version(stream: &mut TcpStream, local_addr: SocketAddr) {
    let version = env!("CARGO_PKG_VERSION");
    let payload = json!({
        "Browser": format!("Rust-browser/{version}"),
        "Protocol-Version": CDP_PROTOCOL_VERSION,
        "User-Agent": format!("Rust-browser/{version}"),
        "V8-Version": "boa-pure-rust",
        "webSocketDebuggerUrl": format!("ws://{local_addr}/devtools/browser"),
    });
    let body = payload.to_string();
    let _ = write_http_response(
        stream,
        200,
        "OK",
        &[],
        "application/json; charset=UTF-8",
        body.as_bytes(),
    );
}

fn handle_json_list(stream: &mut TcpStream, local_addr: SocketAddr, host: &dyn OrchestratorHost) {
    let Some(targets) = host.tab_targets_snapshot() else {
        let _ = write_http_response(
            stream,
            500,
            "Internal Server Error",
            &[],
            "application/json",
            br#"{"error":"orchestrator state unavailable"}"#,
        );
        return;
    };

    let list: Vec<Value> = targets
        .into_iter()
        .map(|tab| {
            let ws_url = format!("ws://{local_addr}/devtools/page/{}", tab.tab_id.0);
            json!({
                "id": tab.tab_id.0.to_string(),
                "type": "page",
                "title": redact_sensitive_text(&tab.title),
                "url": redact_sensitive_text(&tab.url),
                "active": tab.active,
                "webSocketDebuggerUrl": ws_url,
            })
        })
        .collect();
    let body = Value::Array(list).to_string();
    let _ = write_http_response(
        stream,
        200,
        "OK",
        &[],
        "application/json; charset=UTF-8",
        body.as_bytes(),
    );
}

fn is_valid_rfc6455_websocket_key(key: &str) -> bool {
    key.len() == 24
        && key.bytes().all(|b| b > 0x20 && b < 0x7f)
        && decode_base64_bounded(key, 16).is_ok_and(|decoded| decoded.len() == 16)
}

fn handle_ws_upgrade(
    stream: &mut TcpStream,
    req: &HttpRequest,
    target_tab: Option<TabId>,
    host: &dyn OrchestratorHost,
    shutdown: &Arc<AtomicBool>,
    config: &CdpServerConfig,
) {
    let upgrade_ok = req
        .header("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let connection_ok = req.header("connection").is_some_and(|v| {
        v.split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    });
    let version_ok = req
        .header("sec-websocket-version")
        .is_some_and(|v| v.trim() == "13");
    let Some(ws_key) = req
        .header("sec-websocket-key")
        .map(str::trim)
        .filter(|k| is_valid_rfc6455_websocket_key(k))
    else {
        let _ = write_http_response(
            stream,
            400,
            "Bad Request",
            &[],
            "application/json",
            br#"{"error":"missing or malformed Sec-WebSocket-Key header"}"#,
        );
        close_http_gracefully(stream);
        return;
    };

    if !upgrade_ok || !connection_ok || !version_ok {
        let _ = write_http_response(
            stream,
            400,
            "Bad Request",
            &[],
            "application/json",
            br#"{"error":"invalid RFC 6455 WebSocket upgrade headers"}"#,
        );
        close_http_gracefully(stream);
        return;
    }

    let accept = compute_websocket_accept(ws_key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(handshake.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    let max_frame_bytes = config.effective_max_frame_bytes();
    let max_trust = config.effective_max_trust_level();
    let idle_timeout = config.effective_ws_idle_timeout();
    let mut last_activity = Instant::now();
    let mut reader = WsMessageReader::new(max_frame_bytes);
    let mut event_pusher = events::CdpEventPusher::new(target_tab, host);

    while !shutdown.load(Ordering::SeqCst) {
        let remaining = idle_timeout.saturating_sub(last_activity.elapsed());
        if remaining.is_zero() {
            close_ws_gracefully(stream, 1001);
            break;
        }
        let max_slice = if event_pusher.any_enabled() {
            Duration::from_millis(25)
        } else {
            Duration::from_millis(200)
        };
        let poll_slice = remaining.min(max_slice).max(Duration::from_millis(1));
        let _ = stream.set_read_timeout(Some(poll_slice));

        match reader.read_message(stream, shutdown) {
            Ok(frame) => {
                last_activity = Instant::now();
                match frame.opcode {
                    WsOpcode::Ping => {
                        if write_server_pong(stream, &frame.payload).is_err() {
                            break;
                        }
                    }
                    WsOpcode::Pong => {}
                    WsOpcode::Close => {
                        let response_code = validate_client_close_payload(&frame.payload);
                        close_ws_gracefully(stream, response_code);
                        break;
                    }
                    WsOpcode::Binary | WsOpcode::Continuation => {
                        close_ws_gracefully(stream, 1003);
                        break;
                    }
                    WsOpcode::Text => {
                        let Ok(text) = std::str::from_utf8(&frame.payload) else {
                            close_ws_gracefully(stream, 1007);
                            break;
                        };
                        let reply = dispatch_cdp_text_frame(
                            text,
                            target_tab,
                            max_trust,
                            host,
                            &mut event_pusher,
                        );
                        if write_server_text(stream, &reply).is_err() {
                            break;
                        }
                        if event_pusher.flush_events(stream, host, true).is_err() {
                            break;
                        }
                    }
                }
            }
            Err(WsReadError::Io(ref err))
                if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                if last_activity.elapsed() >= idle_timeout {
                    close_ws_gracefully(stream, 1001);
                    break;
                }
                if event_pusher.flush_events(stream, host, false).is_err() {
                    break;
                }
                continue;
            }
            Err(WsReadError::FrameTooLarge { .. } | WsReadError::TooManyFragments { .. }) => {
                close_ws_gracefully(stream, 1009);
                break;
            }
            Err(
                WsReadError::UnmaskedClientFrame
                | WsReadError::ProtocolError(_)
                | WsReadError::InvalidOpcode(_),
            ) => {
                close_ws_gracefully(stream, 1002);
                break;
            }
            Err(WsReadError::Shutdown | WsReadError::Eof | WsReadError::Io(_)) => break,
        }
    }
}

const fn is_valid_rfc6455_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1011 | 3000..=4999)
}

fn validate_client_close_payload(payload: &[u8]) -> u16 {
    match payload.len() {
        0 => 1000,
        1 => 1002,
        _ => {
            let code = u16::from_be_bytes([payload[0], payload[1]]);
            if !is_valid_rfc6455_close_code(code) {
                return 1002;
            }
            if std::str::from_utf8(&payload[2..]).is_err() {
                return 1007;
            }
            1000
        }
    }
}

fn close_ws_gracefully(stream: &mut TcpStream, status_code: u16) {
    let _ = write_server_close(stream, status_code);
    let _ = stream.shutdown(Shutdown::Write);
    // Drain a small bounded amount of already-buffered client bytes so closing
    // the socket does not emit a TCP RST that clobbers the Close frame.
    let _ = stream.set_nonblocking(true);
    let mut drain_buf = [0u8; 256];
    let _ = stream.read(&mut drain_buf);
}

fn dispatch_cdp_text_frame(
    text: &str,
    target_tab: Option<TabId>,
    max_trust: TrustLevel,
    host: &dyn OrchestratorHost,
    event_pusher: &mut events::CdpEventPusher,
) -> String {
    let parsed: Value = match serde_json::from_str(text) {
        Ok(val) => val,
        Err(_) => {
            return encode_cdp_error(0, JSONRPC_PARSE_ERROR, "CDP frame is not valid JSON", None);
        }
    };
    let Some(obj) = parsed.as_object() else {
        return encode_cdp_error(
            0,
            JSONRPC_INVALID_PARAMS,
            "CDP command must be a JSON object",
            None,
        );
    };

    let cmd_id = obj.get("id").and_then(Value::as_u64).unwrap_or(0);
    let Some(method) = obj
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| !m.trim().is_empty())
    else {
        return encode_cdp_error(
            cmd_id,
            JSONRPC_INVALID_PARAMS,
            "CDP command requires non-empty string `method`",
            None,
        );
    };

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
    let requested_trust = match obj.get("trust").or_else(|| obj.get("trust_level")) {
        None | Some(Value::Null) => TrustLevel::UntrustedWebContent,
        Some(val) => match serde_json::from_value::<TrustLevel>(val.clone()) {
            Ok(level) => level,
            Err(_) => {
                return encode_cdp_error(
                    cmd_id,
                    JSONRPC_INVALID_PARAMS,
                    "CDP command `trust` must be a valid TrustLevel",
                    None,
                );
            }
        },
    };
    let effective_trust = requested_trust.min(max_trust);

    let command = CdpCommand {
        id: cmd_id,
        method: method.to_owned(),
        params: params.clone(),
        trust: effective_trust,
        tab_id: target_tab,
        actor: None,
        correlation_id: None,
    };

    let Some(result) = host.dispatch_cdp(command) else {
        return encode_cdp_error(cmd_id, -32603, "orchestrator state unavailable", None);
    };

    match result {
        Ok(resp) => {
            event_pusher.on_command_succeeded(method, &params, host);
            let mut res_val = resp.result;
            redact_json_value(&mut res_val);
            json!({
                "id": resp.id,
                "result": res_val,
            })
            .to_string()
        }
        Err(err) => {
            let rpc_err = JsonRpcError::from_agent_error(&err);
            encode_cdp_error(cmd_id, rpc_err.code, &rpc_err.message, rpc_err.data)
        }
    }
}

fn encode_cdp_error(id: u64, code: i32, message: &str, data: Option<Value>) -> String {
    let mut err_obj = json!({
        "code": code,
        "message": redact_sensitive_text(message),
    });
    if let Some(mut extra) = data {
        redact_json_value(&mut extra);
        if let Some(map) = err_obj.as_object_mut() {
            map.insert("data".to_owned(), extra);
        }
    }
    json!({
        "id": id,
        "error": err_obj,
    })
    .to_string()
}
