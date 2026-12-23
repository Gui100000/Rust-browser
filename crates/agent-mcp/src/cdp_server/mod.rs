//! Pure-Rust loopback CDP HTTP discovery and RFC 6455 WebSocket server.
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

mod config;
pub mod events;
mod http;
mod server;
#[cfg(not(feature = "cdp-tungstenite"))]
pub mod sha1;
pub mod targets;
mod ws_dispatch;
#[cfg(not(feature = "cdp-tungstenite"))]
pub mod ws_frame;
pub(crate) mod ws_session;

#[cfg(doc)]
use crate::orchestrator::SharedStateOrchestrator;

pub use crate::http_transport::OrchestratorHost;
pub use config::{
    CdpServerConfig, CdpServerError, DEFAULT_CDP_WS_IDLE_TIMEOUT,
    DEFAULT_MAX_CDP_CONCURRENT_CONNECTIONS, HARD_MAX_CDP_FRAME_BYTES,
};
pub use events::CdpDomainSubscriptions;
pub use server::{CdpServer, CdpServerHandle};
pub use ws_session::{DEFAULT_MAX_WS_FRAGMENTS, WsOpcode, compute_websocket_accept};
