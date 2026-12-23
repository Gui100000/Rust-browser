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
mod config;
mod connection;
mod control;
mod host;
pub mod http_codec;
mod post_mcp;
pub mod session;
mod sse;

use std::io::ErrorKind;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use web_engine::WebEngineBackend;

use crate::orchestrator::SharedStateOrchestrator;
use crate::protocol::MCP_PROTOCOL_VERSION;

pub use async_host::AsyncOrchestratorHost;
pub use config::{
    DEFAULT_HTTP_KEEP_ALIVE_IDLE_TIMEOUT, DEFAULT_MAX_HTTP_CONCURRENT_CONNECTIONS,
    DEFAULT_MAX_HTTP_REQUESTS_PER_CONNECTION, DEFAULT_SSE_KEEPALIVE_INTERVAL,
    HARD_MAX_HTTP_FRAME_BYTES, HARD_MAX_HTTP_KEEP_ALIVE_IDLE_TIMEOUT,
    HARD_MAX_HTTP_REQUESTS_PER_CONNECTION, HttpTransportError, StreamableHttpConfig,
};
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

use connection::{
    handle_connection, is_tcp_peer_closed, reject_and_close, reject_err, write_mcp_json,
};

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
