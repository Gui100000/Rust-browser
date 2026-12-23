//! Configuration and error types for [`super::StreamableHttpServer`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use browser_core::TrustLevel;
use thiserror::Error;

use crate::protocol::{DEFAULT_MAX_JSONRPC_FRAME_BYTES, McpServerInfo};

use super::session::{DEFAULT_HTTP_SESSION_TTL, DEFAULT_MAX_HTTP_SESSIONS, LaunchSecret};

/// Hard upper bound for inbound Streamable-HTTP JSON-RPC frame size (4 MiB).
pub const HARD_MAX_HTTP_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum concurrent worker connections served by [`super::StreamableHttpServer`].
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

/// Errors returned when starting or configuring [`super::StreamableHttpServer`].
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

/// Configuration for [`super::StreamableHttpServer`].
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
