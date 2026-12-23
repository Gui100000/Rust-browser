//! Fail-closed CLI parsing and loopback configuration builders for MCP Streamable-HTTP and CDP
//! WebSocket transports.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use agent_mcp::{CdpServerConfig, LaunchSecret, StreamableHttpConfig};
use browser_core::TrustLevel;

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

/// Parses an explicit opt-in CLI wire transport trust ceiling (`--transport-trust-ceiling`).
///
/// Supported values (case-insensitive):
/// - `untrusted`, `untrusted-web`, `untrusted-web-content`, `untrusted_web_content` ->
///   [`TrustLevel::UntrustedWebContent`] (the fail-closed default)
/// - `external`, `external-tool`, `external-tool-output`, `external_tool_output` ->
///   [`TrustLevel::ExternalToolOutput`]
/// - `user`, `user-direct`, `user_direct` -> [`TrustLevel::UserDirect`]
///
/// [`TrustLevel::TrustedSystem`] is strictly forbidden on wire transports and fails closed.
///
/// # Errors
/// Returns a plain-language error message if `raw` is empty, unrecognized, or attempts to select
/// `TrustedSystem`.
pub fn parse_transport_trust_ceiling(raw: &str) -> Result<TrustLevel, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "missing value for --transport-trust-ceiling; expected one of: untrusted-web-content, external-tool-output, user-direct"
                .to_owned(),
        );
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "untrusted" | "untrusted-web" | "untrusted-web-content" | "untrusted_web_content" => {
            Ok(TrustLevel::UntrustedWebContent)
        }
        "external" | "external-tool" | "external-tool-output" | "external_tool_output" => {
            Ok(TrustLevel::ExternalToolOutput)
        }
        "user" | "user-direct" | "user_direct" => Ok(TrustLevel::UserDirect),
        "system" | "trusted-system" | "trusted_system" => Err(
            "refusing --transport-trust-ceiling `trusted-system`; TrustedSystem is forbidden on wire transports (maximum allowed ceiling is `user-direct`)"
                .to_owned(),
        ),
        other => Err(format!(
            "invalid --transport-trust-ceiling `{other}`; expected one of: untrusted-web-content, external-tool-output, user-direct"
        )),
    }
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

/// Constructs a fail-closed [`StreamableHttpConfig`] bound to `bind_addr` with mandatory
/// `Authorization: Bearer` authentication using `secret`.
#[must_use]
pub fn default_mcp_http_config_with_secret(
    bind_addr: SocketAddr,
    secret: LaunchSecret,
) -> StreamableHttpConfig {
    default_mcp_http_config(bind_addr).with_launch_secret(secret)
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

/// Constructs a fail-closed [`CdpServerConfig`] bound strictly to `127.0.0.1:<port>` with
/// mandatory `Authorization: Bearer` authentication using `secret`.
///
/// # Errors
/// Returns an error message if `port == 0`.
pub fn default_cdp_server_config_with_secret(
    port: u16,
    secret: LaunchSecret,
) -> Result<CdpServerConfig, String> {
    default_cdp_server_config(port).map(|cfg| cfg.with_launch_secret(secret))
}
