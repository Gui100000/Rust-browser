//! Configuration, error types, and bounded defaults for the loopback CDP server.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use browser_core::TrustLevel;
use thiserror::Error;

#[cfg(doc)]
use super::CdpServer;
use crate::http_transport::LaunchSecret;
use crate::protocol::DEFAULT_MAX_JSONRPC_FRAME_BYTES;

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
