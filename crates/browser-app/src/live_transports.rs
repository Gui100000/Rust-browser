//! Pure-Rust loopback Streamable-HTTP MCP `2026-07-28` and CDP WebSocket transport wiring for
//! [`BrowserApp`].
//!
//! Connects [`agent_mcp::StreamableHttpServer`] (`POST`/`GET` SSE/`DELETE /mcp`) and
//! [`agent_mcp::CdpServer`] (`/json/version`, `/json/list`, RFC 6455 `/devtools/page/{tab_id}`)
//! directly to [`BrowserApp`]'s live [`SharedStateOrchestrator<PureRustWebEngine>`] while
//! preserving fail-closed loopback binding, `TrustLevel` clamping, `TaintFirewall`, and secret
//! redaction with zero external dependencies.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use agent_mcp::{
    CdpServer, CdpServerConfig, CdpServerError, CdpServerHandle, HttpTransportError,
    SharedStateOrchestrator, StreamableHttpConfig, StreamableHttpHandle, StreamableHttpServer,
};
use web_engine::PureRustWebEngine;

use crate::BrowserApp;

/// Parses a loopback-only socket address (for example `127.0.0.1:8787` or `[::1]:8787`) for
/// `--mcp-http`.
///
/// Rejects malformed addresses and any non-loopback IP address fail-closed.
///
/// # Errors
/// Returns a plain-language error message if `raw` cannot be parsed as a [`SocketAddr`] or if
/// its IP address is not a loopback address.
pub fn parse_loopback_socket_addr(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "missing value for --mcp-http; expected a loopback address such as 127.0.0.1:8787"
                .to_owned(),
        );
    }
    let addr: SocketAddr = trimmed.parse().map_err(|_| {
        format!(
            "invalid --mcp-http address `{trimmed}`; expected a loopback host:port such as 127.0.0.1:8787"
        )
    })?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "refusing non-loopback --mcp-http address `{addr}`; only loopback addresses (127.0.0.1 or [::1]) are permitted"
        ));
    }
    Ok(addr)
}

/// Parses a non-zero TCP port for `--remote-debugging-port`, binding strictly to `127.0.0.1`.
///
/// Rejects `0` and non-numeric or out-of-range port values fail-closed.
///
/// # Errors
/// Returns a plain-language error message if `raw` is not a valid port in `1..=65535`.
pub fn parse_remote_debugging_port(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "missing value for --remote-debugging-port; expected a TCP port in 1..=65535"
                .to_owned(),
        );
    }
    let port: u16 = trimmed.parse().map_err(|_| {
        format!(
            "invalid --remote-debugging-port `{trimmed}`; expected a TCP port number in 1..=65535"
        )
    })?;
    if port == 0 {
        return Err(
            "invalid --remote-debugging-port `0`; port must be in 1..=65535 (ephemeral port 0 is rejected fail-closed)"
                .to_owned(),
        );
    }
    Ok(port)
}

/// Constructs a fail-closed [`StreamableHttpConfig`] bound to `bind_addr`.
///
/// Preserves [`StreamableHttpConfig::default`] security invariants (`max_trust_level` defaults to
/// [`browser_core::TrustLevel::UntrustedWebContent`], `TrustedSystem` is clamped to `UserDirect`,
/// and bounded frame/session limits are enforced).
#[must_use]
pub fn default_mcp_http_config(bind_addr: SocketAddr) -> StreamableHttpConfig {
    StreamableHttpConfig::default().with_bind_addr(bind_addr)
}

/// Constructs a fail-closed [`CdpServerConfig`] bound strictly to `127.0.0.1:<port>`.
///
/// # Errors
/// Returns an error message if `port == 0`.
pub fn default_cdp_server_config(port: u16) -> Result<CdpServerConfig, String> {
    if port == 0 {
        return Err(
            "invalid CDP port `0`; port must be in 1..=65535 (ephemeral port 0 is rejected fail-closed)"
                .to_owned(),
        );
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    Ok(CdpServerConfig::default().with_bind_addr(addr))
}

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

/// Running loopback transport handles sharing a single live
/// [`SharedStateOrchestrator<PureRustWebEngine>`].
///
/// Dropping this handle cleanly signals shutdown and joins both background accept threads.
pub struct LiveTransportHandles {
    orchestrator: Arc<Mutex<SharedStateOrchestrator<PureRustWebEngine>>>,
    mcp_http: Option<StreamableHttpHandle>,
    cdp: Option<CdpServerHandle>,
}

impl LiveTransportHandles {
    /// Returns the shared live orchestrator backing the active transport server(s).
    #[must_use]
    pub const fn orchestrator(&self) -> &Arc<Mutex<SharedStateOrchestrator<PureRustWebEngine>>> {
        &self.orchestrator
    }

    /// Returns a reference to the running Streamable-HTTP MCP handle, if enabled.
    #[must_use]
    pub const fn mcp_http(&self) -> Option<&StreamableHttpHandle> {
        self.mcp_http.as_ref()
    }

    /// Returns a reference to the running CDP server handle, if enabled.
    #[must_use]
    pub const fn cdp(&self) -> Option<&CdpServerHandle> {
        self.cdp.as_ref()
    }

    /// Signals all active background transport listeners to shut down cleanly.
    pub fn shutdown(&self) {
        if let Some(ref handle) = self.mcp_http {
            handle.shutdown();
        }
        if let Some(ref handle) = self.cdp {
            handle.shutdown();
        }
    }
}

impl BrowserApp {
    /// Consumes this [`BrowserApp`] and returns its live
    /// [`SharedStateOrchestrator<PureRustWebEngine>`] wrapped in `Arc<Mutex<_>>` for sharing
    /// across background loopback transport listeners.
    #[must_use]
    pub fn into_shared_orchestrator(
        self,
    ) -> Arc<Mutex<SharedStateOrchestrator<PureRustWebEngine>>> {
        Arc::new(Mutex::new(self.orchestrator))
    }

    /// Binds and starts a loopback-only Pure-Rust Streamable-HTTP MCP `2026-07-28` server
    /// (`POST`/`GET` SSE/`DELETE /mcp`) backed by this application's live orchestrator.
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
        let orchestrator = self.into_shared_orchestrator();
        StreamableHttpServer::bind(orchestrator, config)
    }

    /// Binds and starts a loopback-only Pure-Rust CDP HTTP discovery and RFC 6455 WebSocket
    /// server (`/json/version`, `/json/list`, `/devtools/page/{tab_id}`) backed by this
    /// application's live orchestrator.
    ///
    /// Preserves fail-closed loopback binding, `TrustLevel` clamping, `TaintFirewall`, and
    /// secret redaction.
    ///
    /// # Errors
    /// Returns [`CdpServerError::NonLoopbackBindDenied`] if `config.bind_addr` is not loopback,
    /// or [`CdpServerError::Io`] if binding or thread spawning fails.
    pub fn serve_cdp(self, config: CdpServerConfig) -> Result<CdpServerHandle, CdpServerError> {
        let orchestrator = self.into_shared_orchestrator();
        CdpServer::bind(orchestrator, config)
    }

    /// Binds and starts any combination of loopback Streamable-HTTP MCP and loopback CDP servers
    /// sharing the exact same live [`SharedStateOrchestrator<PureRustWebEngine>`].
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
        let orchestrator = self.into_shared_orchestrator();
        let mcp_handle = match mcp_http {
            Some(cfg) => Some(StreamableHttpServer::bind(Arc::clone(&orchestrator), cfg)?),
            None => None,
        };
        let cdp_handle = match cdp {
            Some(cfg) => Some(CdpServer::bind(Arc::clone(&orchestrator), cfg)?),
            None => None,
        };
        Ok(LiveTransportHandles {
            orchestrator,
            mcp_http: mcp_handle,
            cdp: cdp_handle,
        })
    }
}
