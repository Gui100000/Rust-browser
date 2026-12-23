//! Pure-Rust loopback Streamable-HTTP MCP `2026-07-28` and CDP WebSocket transport wiring for
//! [`crate::BrowserApp`].
//!
//! Connects [`agent_mcp::StreamableHttpServer`] (`POST`/`GET` SSE/`DELETE /mcp`) and
//! [`agent_mcp::CdpServer`] (`/json/version`, `/json/list`, RFC 6455 `/devtools/page/{tab_id}`)
//! through [`crate::live_session::BrowserAppSession`]'s isolated per-tab
//! [`agent_mcp::AsyncSharedStateOrchestrator`] while preserving fail-closed loopback binding,
//! `LaunchSecret` bearer auth, `TrustLevel` clamping, `TaintFirewall`, and secret redaction with
//! zero external dependencies.

mod config;
mod runtime;
mod secret;

pub use config::{
    default_cdp_server_config, default_cdp_server_config_with_secret, default_mcp_http_config,
    default_mcp_http_config_with_secret, parse_loopback_socket_addr, parse_remote_debugging_port,
    parse_transport_trust_ceiling,
};
pub use runtime::{
    HeadlessWaitOutcome, LiveTransportError, LiveTransportHandles, ShutdownForwarderGuard,
};
pub use secret::{
    LAUNCH_SECRET_ENV_VAR, LaunchSecretSource, ResolvedLaunchSecret, RuntimeLaunchSecretFile,
    format_launch_secret_stderr_notice, format_loopback_auth_stderr_notice, resolve_launch_secret,
    resolve_launch_secret_from_env_value, runtime_auth_file_path, write_runtime_launch_secret_file,
};
