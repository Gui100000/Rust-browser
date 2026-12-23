//! Running loopback transport lifecycle handles, shutdown forwarding, and [`BrowserApp`] /
//! [`BrowserAppSession`] server startup wiring.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use agent_mcp::{
    CdpServer, CdpServerConfig, CdpServerError, CdpServerHandle, HttpTransportError,
    OrchestratorHost, SharedStateOrchestrator, StreamableHttpConfig, StreamableHttpHandle,
    StreamableHttpServer,
};
use browser_core::ViewportSize;
use web_engine::PureRustWebEngine;

use crate::BrowserApp;
use crate::live_session::BrowserAppSession;

/// Errors returned when starting one or both live loopback transports on [`BrowserApp`].
#[derive(Debug)]
pub enum LiveTransportError {
    /// Failed to bind or start the loopback Streamable-HTTP MCP server.
    McpHttp(HttpTransportError),
    /// Failed to bind or start the loopback CDP HTTP/WebSocket server.
    Cdp(CdpServerError),
}

impl fmt::Display for LiveTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::McpHttp(err) => write!(f, "{err}"),
            Self::Cdp(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for LiveTransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::McpHttp(err) => Some(err),
            Self::Cdp(err) => Some(err),
        }
    }
}

impl From<HttpTransportError> for LiveTransportError {
    fn from(err: HttpTransportError) -> Self {
        Self::McpHttp(err)
    }
}

impl From<CdpServerError> for LiveTransportError {
    fn from(err: CdpServerError) -> Self {
        Self::Cdp(err)
    }
}

/// Outcome returned by [`LiveTransportHandles::wait_until_shutdown_or_attach`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HeadlessWaitOutcome {
    /// Shutdown was requested locally or via loopback `POST /control/shutdown`.
    Shutdown,
    /// A live desktop GUI attach was requested (for example via `POST /control/attach`) with the
    /// target logical [`ViewportSize`]. Active HTTP and CDP transports remain running.
    AttachGui(ViewportSize),
}

/// RAII background watcher that forwards loopback transport shutdown (`POST /control/shutdown`)
/// into [`BrowserAppSession::request_host_shutdown`] while a desktop GUI host is active.
///
/// Dropping this guard stops and joins the watcher thread promptly so [`LiveTransportHandles`]
/// can finish tearing down cleanly.
pub struct ShutdownForwarderGuard {
    stop_flag: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Drop for ShutdownForwarderGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// Running loopback transport handles sharing a single live [`BrowserAppSession`].
///
/// Retains the full [`BrowserApp`] (including `RedbTabManager`, vaults, bookmarks, history, and
/// [`browser_ui::HeadlessUiShell`]) for the lifetime of the servers. Dropping this handle cleanly
/// signals shutdown and joins both background accept threads.
pub struct LiveTransportHandles {
    session: Arc<BrowserAppSession>,
    shutdown: Arc<AtomicBool>,
    mcp_http: Option<Arc<StreamableHttpHandle>>,
    cdp: Option<CdpServerHandle>,
}

impl LiveTransportHandles {
    /// Returns the shared live [`BrowserApp`] handle backing the active transport server(s).
    #[must_use]
    pub fn app(&self) -> &Arc<Mutex<BrowserApp>> {
        self.session.app()
    }

    /// Returns the shared [`BrowserAppSession`] implementing [`OrchestratorHost`].
    #[must_use]
    pub const fn session(&self) -> &Arc<BrowserAppSession> {
        &self.session
    }

    /// Returns a reference to the running Streamable-HTTP MCP handle, if enabled.
    #[must_use]
    pub fn mcp_http(&self) -> Option<&StreamableHttpHandle> {
        self.mcp_http.as_deref()
    }

    /// Returns a reference to the running CDP server handle, if enabled.
    #[must_use]
    pub const fn cdp(&self) -> Option<&CdpServerHandle> {
        self.cdp.as_ref()
    }

    /// Returns a cloned shutdown flag that can be triggered from another thread to stop
    /// [`Self::wait_until_shutdown`] cleanly.
    #[must_use]
    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    /// Returns `true` if shutdown has been requested on these transport handles (including via
    /// loopback `POST /control/shutdown`).
    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
            || self
                .mcp_http
                .as_deref()
                .is_some_and(StreamableHttpHandle::is_shutdown)
    }

    /// Signals all active background transport listeners and [`Self::wait_until_shutdown`] to shut
    /// down cleanly.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(ref handle) = self.mcp_http {
            handle.shutdown();
        }
        if let Some(ref handle) = self.cdp {
            handle.shutdown();
        }
    }

    /// Blocks in bounded 50 ms increments until [`Self::shutdown`] (or [`Self::shutdown_flag`])
    /// is signaled, then ensures all active listeners are signaled to stop cleanly.
    pub fn wait_until_shutdown(&self) {
        while !self.is_shutdown() {
            thread::sleep(Duration::from_millis(50));
        }
        self.shutdown();
    }

    /// Blocks in bounded 50 ms increments until either [`Self::is_shutdown`] becomes `true` or
    /// `check_attach` returns `Some(viewport)`.
    ///
    /// Returning [`HeadlessWaitOutcome::AttachGui`] leaves all active HTTP and CDP listeners
    /// running so the main thread can enter the desktop GUI session without dropping open tabs or
    /// transport connections.
    pub fn wait_until_shutdown_or_attach<F>(&self, mut check_attach: F) -> HeadlessWaitOutcome
    where
        F: FnMut() -> Option<ViewportSize>,
    {
        loop {
            if self.is_shutdown() {
                self.shutdown();
                return HeadlessWaitOutcome::Shutdown;
            }
            if let Some(viewport) = check_attach() {
                return HeadlessWaitOutcome::AttachGui(viewport);
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Spawns a lightweight RAII background watcher that forwards loopback transport shutdown
    /// (`POST /control/shutdown`) to [`BrowserAppSession::request_host_shutdown`] so an active
    /// desktop GUI event loop exits cleanly.
    #[must_use]
    pub fn spawn_session_shutdown_forwarder(&self) -> ShutdownForwarderGuard {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop_flag);
        let session = Arc::clone(&self.session);
        let shutdown = Arc::clone(&self.shutdown);
        let mcp_http = self.mcp_http.as_ref().map(Arc::clone);
        let worker = thread::Builder::new()
            .name("rust-browser-shutdown-forwarder".to_owned())
            .spawn(move || {
                while !thread_stop.load(Ordering::SeqCst) {
                    let triggered = shutdown.load(Ordering::SeqCst)
                        || mcp_http
                            .as_deref()
                            .is_some_and(StreamableHttpHandle::is_shutdown);
                    if triggered && session.request_host_shutdown() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            })
            .ok();
        ShutdownForwarderGuard { stop_flag, worker }
    }
}

impl BrowserAppSession {
    /// Binds and starts any combination of loopback Streamable-HTTP MCP and loopback CDP servers
    /// sharing this live [`BrowserAppSession`] (retaining `RedbTabManager`, vaults, bookmarks,
    /// history, and UI state) without consuming or dropping any subsystem.
    ///
    /// If binding the second listener fails, the first listener is dropped and shut down cleanly.
    ///
    /// # Errors
    /// Returns [`LiveTransportError::McpHttp`] or [`LiveTransportError::Cdp`] if binding either
    /// listener fails or if a non-loopback bind address is supplied.
    pub fn start_live_transports(
        self: &Arc<Self>,
        mcp_http: Option<StreamableHttpConfig>,
        cdp: Option<CdpServerConfig>,
    ) -> Result<LiveTransportHandles, LiveTransportError> {
        let mcp_handle = match mcp_http {
            Some(cfg) => {
                let host: Arc<dyn OrchestratorHost> = self.clone();
                Some(Arc::new(StreamableHttpServer::bind_host(host, cfg)?))
            }
            None => None,
        };
        let cdp_handle = match cdp {
            Some(cfg) => {
                let host: Arc<dyn OrchestratorHost> = self.clone();
                Some(CdpServer::bind_host(host, cfg)?)
            }
            None => None,
        };
        Ok(LiveTransportHandles {
            session: Arc::clone(self),
            shutdown: Arc::new(AtomicBool::new(false)),
            mcp_http: mcp_handle,
            cdp: cdp_handle,
        })
    }
}

impl BrowserApp {
    /// Consumes this [`BrowserApp`] and returns its live
    /// [`SharedStateOrchestrator<PureRustWebEngine>`] wrapped in `Arc<Mutex<_>>`.
    ///
    /// Prefer [`Self::into_live_session`] when serving live transports so `RedbTabManager`,
    /// vaults, bookmarks, history, and UI state remain alive and synchronized.
    #[must_use]
    pub fn into_shared_orchestrator(
        self,
    ) -> Arc<Mutex<SharedStateOrchestrator<PureRustWebEngine>>> {
        Arc::new(Mutex::new(self.orchestrator))
    }

    /// Binds and starts a loopback-only Pure-Rust Streamable-HTTP MCP `2026-07-28` server
    /// (`POST`/`GET` SSE/`DELETE /mcp`) backed by a shared [`BrowserAppSession`] retaining the
    /// full [`BrowserApp`].
    ///
    /// Preserves fail-closed loopback binding, `TrustLevel` clamping, `TaintFirewall`, and
    /// secret redaction.
    ///
    /// # Errors
    /// Returns [`HttpTransportError::NonLoopbackBindDenied`] if `config.bind_addr` is not
    /// loopback, or [`HttpTransportError::Io`] if binding or thread spawning fails.
    pub fn serve_mcp_http(
        self,
        config: StreamableHttpConfig,
    ) -> Result<StreamableHttpHandle, HttpTransportError> {
        let host: Arc<dyn OrchestratorHost> = self.into_live_session();
        StreamableHttpServer::bind_host(host, config)
    }

    /// Binds and starts a loopback-only Pure-Rust CDP HTTP discovery and RFC 6455 WebSocket
    /// server (`/json/version`, `/json/list`, `/devtools/page/{tab_id}`) backed by a shared
    /// [`BrowserAppSession`] retaining the full [`BrowserApp`].
    ///
    /// Preserves fail-closed loopback binding, `TrustLevel` clamping, `TaintFirewall`, and
    /// secret redaction.
    ///
    /// # Errors
    /// Returns [`CdpServerError::NonLoopbackBindDenied`] if `config.bind_addr` is not loopback,
    /// or [`CdpServerError::Io`] if binding or thread spawning fails.
    pub fn serve_cdp(self, config: CdpServerConfig) -> Result<CdpServerHandle, CdpServerError> {
        let host: Arc<dyn OrchestratorHost> = self.into_live_session();
        CdpServer::bind_host(host, config)
    }

    /// Binds and starts any combination of loopback Streamable-HTTP MCP and loopback CDP servers
    /// sharing a single live [`BrowserAppSession`] (retaining `RedbTabManager`, vaults, bookmarks,
    /// history, and UI state).
    ///
    /// If binding the second listener fails, the first listener is dropped and shut down cleanly.
    ///
    /// # Errors
    /// Returns [`LiveTransportError::McpHttp`] or [`LiveTransportError::Cdp`] if binding either
    /// listener fails or if a non-loopback bind address is supplied.
    pub fn start_live_transports(
        self,
        mcp_http: Option<StreamableHttpConfig>,
        cdp: Option<CdpServerConfig>,
    ) -> Result<LiveTransportHandles, LiveTransportError> {
        let session = self.into_live_session();
        session.start_live_transports(mcp_http, cdp)
    }
}
