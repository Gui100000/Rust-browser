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

pub mod http_codec;
pub mod session;

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use browser_core::{TrustLevel, redact_sensitive_text};
use serde_json::{Value, json};
use thiserror::Error;
use web_engine::WebEngineBackend;

use crate::orchestrator::SharedStateOrchestrator;
use crate::protocol::jsonrpc_resources::parse_subscription_filter;
use crate::protocol::{
    DEFAULT_MAX_JSONRPC_FRAME_BYTES, JsonRpcNotification, MCP_PROTOCOL_VERSION,
    McpJsonRpcDispatcher, McpServerInfo, SubscriptionFilter,
};

pub use http_codec::{
    HttpReadError, HttpRequest, MAX_HTTP_HEADER_BYTES, MAX_HTTP_HEADERS, read_http_request,
    validate_loopback_host_header, validate_loopback_origin, write_http_response,
    write_sse_comment, write_sse_event, write_sse_headers,
};
pub use session::{
    DEFAULT_MAX_HTTP_SESSIONS, HARD_MAX_HTTP_SESSIONS, McpHttpSession, McpSessionStore,
};

/// Hard upper bound for inbound Streamable-HTTP JSON-RPC frame size (4 MiB).
pub const HARD_MAX_HTTP_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum concurrent worker connections served by [`StreamableHttpServer`].
pub const DEFAULT_MAX_HTTP_CONCURRENT_CONNECTIONS: usize = 16;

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
    /// Per-connection socket read timeout.
    pub read_timeout: Duration,
    /// Per-connection socket write timeout.
    pub write_timeout: Duration,
    /// Poll interval for `GET /mcp` SSE streams when waiting for subscription events.
    pub sse_poll_interval: Duration,
    /// Server identity advertised during `initialize`.
    pub server_info: McpServerInfo,
}

impl Default for StreamableHttpConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_frame_bytes: DEFAULT_MAX_JSONRPC_FRAME_BYTES,
            max_trust_level: TrustLevel::UntrustedWebContent,
            max_concurrent_connections: DEFAULT_MAX_HTTP_CONCURRENT_CONNECTIONS,
            max_sessions: DEFAULT_MAX_HTTP_SESSIONS,
            read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            sse_poll_interval: Duration::from_millis(25),
            server_info: McpServerInfo::default(),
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
        if self.max_frame_bytes == 0 {
            1
        } else if self.max_frame_bytes > HARD_MAX_HTTP_FRAME_BYTES {
            HARD_MAX_HTTP_FRAME_BYTES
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

    /// Returns the effective bounded SSE poll interval (at least 5 ms to prevent busy polling).
    #[must_use]
    pub fn effective_sse_poll_interval(&self) -> Duration {
        self.sse_poll_interval.max(Duration::from_millis(5))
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
        if !config.bind_addr.ip().is_loopback() {
            return Err(HttpTransportError::NonLoopbackBindDenied(config.bind_addr));
        }

        let listener = TcpListener::bind(config.bind_addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let sessions = Arc::new(Mutex::new(McpSessionStore::new(config.max_sessions)));
        let active_connections = Arc::new(AtomicUsize::new(0));
        let max_conns = config.effective_max_concurrent_connections();

        let accept_shutdown = Arc::clone(&shutdown);
        let accept_thread = thread::Builder::new()
            .name("agent-mcp-http-accept".to_owned())
            .spawn(move || {
                while !accept_shutdown.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _peer)) => {
                            let prev = active_connections.fetch_add(1, Ordering::SeqCst);
                            if prev >= max_conns {
                                active_connections.fetch_sub(1, Ordering::SeqCst);
                                let _ = write_http_response(
                                    &mut stream,
                                    503,
                                    "Service Unavailable",
                                    &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                                    "application/json",
                                    br#"{"error":"too many concurrent connections"}"#,
                                );
                                continue;
                            }
                            let orch = Arc::clone(&orchestrator);
                            let sess = Arc::clone(&sessions);
                            let stop = Arc::clone(&accept_shutdown);
                            let conns = Arc::clone(&active_connections);
                            let cfg = config.clone();
                            let spawn_result = thread::Builder::new()
                                .name("agent-mcp-http-conn".to_owned())
                                .spawn(move || {
                                    let _guard = ConnectionGuard(conns);
                                    handle_connection(stream, orch, sess, stop, cfg);
                                });
                            if spawn_result.is_err() {
                                active_connections.fetch_sub(1, Ordering::SeqCst);
                            }
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => {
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

fn handle_connection<E: WebEngineBackend + Send + 'static>(
    mut stream: TcpStream,
    orchestrator: Arc<Mutex<SharedStateOrchestrator<E>>>,
    sessions: Arc<Mutex<McpSessionStore>>,
    shutdown: Arc<AtomicBool>,
    config: StreamableHttpConfig,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(config.read_timeout));
    let _ = stream.set_write_timeout(Some(config.write_timeout));

    let max_body_bytes = config.effective_max_frame_bytes();
    let req = match read_http_request(&mut stream, max_body_bytes) {
        Ok(req) => req,
        Err(HttpReadError::Eof) => return,
        Err(HttpReadError::BodyTooLarge { max_bytes }) => {
            let body = json!({
                "error": format!("request body exceeds maximum size of {max_bytes} bytes")
            })
            .to_string();
            let _ = write_http_response(
                &mut stream,
                413,
                "Payload Too Large",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                body.as_bytes(),
            );
            return;
        }
        Err(HttpReadError::HeadersTooLarge) => {
            let _ = write_http_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"HTTP headers exceed maximum allowed size"}"#,
            );
            return;
        }
        Err(HttpReadError::UnsupportedTransferEncoding) => {
            let _ = write_http_response(
                &mut stream,
                411,
                "Length Required",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"chunked transfer encoding is not supported; send Content-Length"}"#,
            );
            return;
        }
        Err(HttpReadError::MalformedRequest(msg)) => {
            let body = json!({ "error": redact_sensitive_text(&msg) }).to_string();
            let _ = write_http_response(
                &mut stream,
                400,
                "Bad Request",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                body.as_bytes(),
            );
            return;
        }
        Err(HttpReadError::Io(_)) => return,
    };

    // Fail-closed DNS-rebinding defense: validate every Origin and Host header.
    let origins_valid = req
        .header_values("origin")
        .all(|origin| validate_loopback_origin(Some(origin)));
    if !origins_valid || !validate_loopback_host_header(req.header("host")) {
        let _ = write_http_response(
            &mut stream,
            403,
            "Forbidden",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"origin or host header rejected by loopback DNS-rebinding policy"}"#,
        );
        return;
    }

    if req.path != "/mcp" {
        let _ = write_http_response(
            &mut stream,
            404,
            "Not Found",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"not found; use /mcp"}"#,
        );
        return;
    }

    match req.method.as_str() {
        "POST" => handle_post_mcp(&mut stream, &req, &orchestrator, &sessions, &config),
        "GET" => handle_get_mcp_sse(
            &mut stream,
            &req,
            &orchestrator,
            &sessions,
            &shutdown,
            &config,
        ),
        "DELETE" => handle_delete_mcp(&mut stream, &req, &sessions),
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
        }
    }
}

fn is_json_content_type(header_val: Option<&str>) -> bool {
    let Some(raw) = header_val else {
        return false;
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

fn handle_post_mcp<E: WebEngineBackend>(
    stream: &mut TcpStream,
    req: &HttpRequest,
    orchestrator: &Arc<Mutex<SharedStateOrchestrator<E>>>,
    sessions: &Arc<Mutex<McpSessionStore>>,
    config: &StreamableHttpConfig,
) {
    if !is_json_content_type(req.header("content-type")) {
        let _ = write_http_response(
            stream,
            415,
            "Unsupported Media Type",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"POST /mcp requires Content-Type: application/json"}"#,
        );
        return;
    }

    let raw_body = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => {
            let _ = write_http_response(
                stream,
                400,
                "Bad Request",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error: request body must be valid UTF-8"}}"#,
            );
            return;
        }
    };

    let parsed_method: Option<(String, Option<Value>)> =
        serde_json::from_str::<Value>(raw_body).ok().and_then(|v| {
            let obj = v.as_object()?;
            let method = obj.get("method")?.as_str()?.to_owned();
            let params = obj.get("params").cloned();
            Some((method, params))
        });

    let is_initialize = parsed_method
        .as_ref()
        .is_some_and(|(m, _)| m == "initialize");

    let client_session_id = req.header("mcp-session-id").map(str::to_owned);
    if !is_initialize && let Some(ref sid) = client_session_id {
        let valid = sessions
            .lock()
            .map(|store| store.contains(sid))
            .unwrap_or(false);
        if !valid {
            let _ = write_http_response(
                stream,
                404,
                "Not Found",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"unknown or terminated Mcp-Session-Id"}"#,
            );
            return;
        }
    }

    let dispatcher = McpJsonRpcDispatcher::new()
        .with_server_info(config.server_info.clone())
        .with_max_frame_bytes(config.effective_max_frame_bytes())
        .with_max_trust_level(config.effective_max_trust_level());

    let response = match orchestrator.lock() {
        Ok(mut orch) => dispatcher.handle_raw_json_sync(&mut *orch, raw_body),
        Err(_) => {
            let _ = write_http_response(
                stream,
                500,
                "Internal Server Error",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"orchestrator state unavailable"}"#,
            );
            return;
        }
    };

    let mut assigned_session_id = if is_initialize {
        None
    } else {
        client_session_id
    };
    if is_initialize
        && response.as_ref().is_some_and(|r| r.error.is_none())
        && let Ok(mut store) = sessions.lock()
    {
        assigned_session_id = Some(store.create_session());
    }

    if let Some((ref method, ref params)) = parsed_method
        && method == "subscriptions/listen"
        && let Some(ref sid) = assigned_session_id
        && let Ok(filter) = parse_subscription_filter(params.as_ref())
        && let Ok(mut store) = sessions.lock()
    {
        store.set_filter(sid, filter);
    }

    let mut extra_headers: Vec<(&str, &str)> = vec![("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)];
    if let Some(ref sid) = assigned_session_id {
        extra_headers.push(("Mcp-Session-Id", sid.as_str()));
    }

    match response {
        None => {
            let _ = write_http_response(
                stream,
                202,
                "Accepted",
                &extra_headers,
                "application/json",
                b"",
            );
        }
        Some(rpc_resp) => {
            let body = rpc_resp.to_json_string().unwrap_or_else(|_| {
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}"
                    .to_owned()
            });
            let _ = write_http_response(
                stream,
                200,
                "OK",
                &extra_headers,
                "application/json",
                body.as_bytes(),
            );
        }
    }
}

fn handle_get_mcp_sse<E: WebEngineBackend>(
    stream: &mut TcpStream,
    req: &HttpRequest,
    orchestrator: &Arc<Mutex<SharedStateOrchestrator<E>>>,
    sessions: &Arc<Mutex<McpSessionStore>>,
    shutdown: &Arc<AtomicBool>,
    config: &StreamableHttpConfig,
) {
    let session_id = req.header("mcp-session-id").map(str::to_owned);
    if let Some(ref sid) = session_id {
        let valid = sessions
            .lock()
            .map(|store| store.contains(sid))
            .unwrap_or(false);
        if !valid {
            let _ = write_http_response(
                stream,
                404,
                "Not Found",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"unknown or terminated Mcp-Session-Id"}"#,
            );
            return;
        }
    }

    let mut extra_headers: Vec<(&str, &str)> = vec![("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)];
    if let Some(ref sid) = session_id {
        extra_headers.push(("Mcp-Session-Id", sid.as_str()));
    }
    if write_sse_headers(stream, &extra_headers).is_err() {
        return;
    }

    let mut was_paused = false;
    while !shutdown.load(Ordering::SeqCst) {
        let filter = if let Some(ref sid) = session_id {
            match sessions.lock() {
                Ok(store) => match store.get_filter(sid) {
                    Some(f) => f,
                    None => break, // Session terminated via DELETE /mcp.
                },
                Err(_) => break,
            }
        } else {
            SubscriptionFilter::default()
        };

        let poll_result = match orchestrator.lock() {
            Ok(mut orch) => {
                if !orch.handoff().can_emit_agent_updates() {
                    Ok((true, Vec::new()))
                } else {
                    let events = orch.drain_subscription_events(&filter);
                    Ok((false, events))
                }
            }
            Err(_) => Err(()),
        };

        let Ok((paused, events)) = poll_result else {
            break;
        };

        if paused {
            if !was_paused {
                was_paused = true;
                if write_sse_comment(stream, "zero-token-sleep").is_err() {
                    break;
                }
            }
        } else {
            was_paused = false;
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
                if let Ok(encoded) = serde_json::to_string(&notification)
                    && write_sse_event(stream, "message", &encoded).is_err()
                {
                    return;
                }
            }
        }

        thread::sleep(config.effective_sse_poll_interval());
    }
}

fn handle_delete_mcp(
    stream: &mut TcpStream,
    req: &HttpRequest,
    sessions: &Arc<Mutex<McpSessionStore>>,
) {
    let Some(sid) = req
        .header("mcp-session-id")
        .filter(|s| !s.trim().is_empty())
    else {
        let _ = write_http_response(
            stream,
            400,
            "Bad Request",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"missing Mcp-Session-Id header"}"#,
        );
        return;
    };

    let removed = sessions
        .lock()
        .map(|mut store| store.remove(sid))
        .unwrap_or(false);

    if removed {
        let _ = write_http_response(
            stream,
            204,
            "No Content",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            b"",
        );
    } else {
        let _ = write_http_response(
            stream,
            404,
            "Not Found",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"unknown Mcp-Session-Id"}"#,
        );
    }
}
