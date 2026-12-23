//! Loopback TCP listener lifecycle, connection concurrency cap, and handle teardown for [`CdpServer`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::ErrorKind;
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use browser_core::TabId;
use web_engine::WebEngineBackend;

use super::config::{CdpServerConfig, CdpServerError};
use super::http::{close_http_gracefully, handle_cdp_connection};
use crate::http_transport::{OrchestratorHost, write_http_response};
use crate::orchestrator::SharedStateOrchestrator;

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
