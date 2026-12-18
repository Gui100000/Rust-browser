//! Pure-Rust JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server.
//!
//! Connects external MCP clients directly to any [`McpServerInterface`] implementation
//! (including [`crate::SharedStateOrchestrator`]) over stdin/stdout or any
//! `std::io::BufRead` + `std::io::Write` byte stream without introducing external dependencies.
//!
//! Supports both standard MCP newline-delimited JSON (`NDJSON`) and LSP-style
//! `Content-Length: N\r\n\r\n` framing with bounded, OOM-resistant frame reading and automatic
//! secret redaction on error payloads.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::{self, BufRead, Write};
use std::sync::Arc;

use browser_core::action_log::redact_action_log_text_cow;
use browser_core::{ActorIdentity, TrustLevel};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::http_transport::OrchestratorHost;
use crate::protocol::{McpJsonRpcDispatcher, McpServerInfo, McpServerInterface};
use crate::stdio_framing::{FrameReadOutcome, read_next_frame, write_frame};

/// Default MCP protocol revision advertised during `initialize`.
pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2026-07-28";

/// Default maximum accepted JSON-RPC frame size in bytes (1 MiB).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Hard upper bound for [`StdioTransportConfig::max_frame_bytes`] (4 MiB).
pub const HARD_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;

/// Wire framing format for JSON-RPC 2.0 messages over stdio.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsonRpcFraming {
    /// One UTF-8 JSON-RPC object per `\n`-terminated line (MCP stdio standard).
    NewlineDelimited,
    /// `Content-Length: N\r\n\r\n` header framing followed by `N` UTF-8 bytes.
    ContentLength,
    /// Automatically detects `Content-Length` vs newline-delimited framing per message and
    /// replies in the matching wire format.
    #[default]
    AutoDetect,
}

/// Configuration for [`StdioMcpServer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StdioTransportConfig {
    /// Maximum accepted inbound frame size in bytes; clamped to `1..=HARD_MAX_FRAME_BYTES`.
    pub max_frame_bytes: usize,
    /// Server name reported in `initialize` `serverInfo.name`.
    pub server_name: String,
    /// Server version reported in `initialize` `serverInfo.version`.
    pub server_version: String,
    /// Wire framing mode for reading requests and writing responses.
    pub framing: JsonRpcFraming,
    /// MCP protocol version advertised in `initialize` `protocolVersion`.
    pub protocol_version: String,
    /// Maximum [`TrustLevel`] accepted from wire `tools/call` requests (defaults fail-closed
    /// to [`TrustLevel::UntrustedWebContent`]; [`TrustLevel::TrustedSystem`] is always clamped
    /// down to [`TrustLevel::UserDirect`]).
    #[serde(default = "default_max_trust_level")]
    pub max_trust_level: TrustLevel,
    /// Optional server-side bound [`ActorIdentity`] for this stdio transport connection.
    ///
    /// Defaults to `None` (unauthenticated wire callers fail closed to
    /// [`ActorIdentity::AnonymousUntrusted`], except wire [`ActorIdentity::Human`] at
    /// [`TrustLevel::UserDirect`]). When `Some`, wire-supplied `params.actor` descriptors are
    /// ignored and the bound actor is stamped only when `effective_trust` satisfies its role
    /// trust floor.
    #[serde(default)]
    pub bound_actor: Option<ActorIdentity>,
    /// When `true`, duplicates the redacted JSON payload into `content[0].text` for legacy
    /// text-only MCP clients that ignore `structuredContent`. Defaults to `false`, emitting
    /// a concise deterministic summary in `content[0].text` and the full payload in
    /// `structuredContent`.
    #[serde(default)]
    pub legacy_dual_text_content: bool,
}

const fn default_max_trust_level() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

const fn clamp_wire_trust_ceiling(level: TrustLevel) -> TrustLevel {
    match level {
        TrustLevel::TrustedSystem => TrustLevel::UserDirect,
        other => other,
    }
}

impl Default for StdioTransportConfig {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            server_name: "rust-browser-agent-mcp".to_owned(),
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
            framing: JsonRpcFraming::AutoDetect,
            protocol_version: DEFAULT_MCP_PROTOCOL_VERSION.to_owned(),
            max_trust_level: TrustLevel::UntrustedWebContent,
            bound_actor: None,
            legacy_dual_text_content: false,
        }
    }
}

impl StdioTransportConfig {
    /// Returns the bounded effective maximum frame size clamped to `1..=HARD_MAX_FRAME_BYTES`.
    #[must_use]
    pub const fn effective_max_frame_bytes(&self) -> usize {
        if self.max_frame_bytes == 0 {
            1
        } else if self.max_frame_bytes > HARD_MAX_FRAME_BYTES {
            HARD_MAX_FRAME_BYTES
        } else {
            self.max_frame_bytes
        }
    }

    /// Configures the maximum [`TrustLevel`] a wire caller may request via `tools/call`.
    ///
    /// Wire transports are never permitted to mint [`TrustLevel::TrustedSystem`]; passing
    /// `TrustedSystem` is clamped down to [`TrustLevel::UserDirect`]. Omitted `trust` fields
    /// always default fail-closed to [`TrustLevel::UntrustedWebContent`].
    #[must_use]
    pub const fn with_max_trust_level(mut self, max_trust_level: TrustLevel) -> Self {
        self.max_trust_level = clamp_wire_trust_ceiling(max_trust_level);
        self
    }

    /// Returns the bounded effective maximum wire [`TrustLevel`], clamping
    /// [`TrustLevel::TrustedSystem`] down to [`TrustLevel::UserDirect`].
    #[must_use]
    pub const fn effective_max_trust_level(&self) -> TrustLevel {
        clamp_wire_trust_ceiling(self.max_trust_level)
    }

    /// Binds a server-side [`ActorIdentity`] to this stdio transport connection.
    ///
    /// When set, wire-supplied `params.actor` descriptors are ignored (though malformed actor
    /// JSON still fails with `-32602`) and the bound actor is stamped only if the request's
    /// `effective_trust` meets the role trust floor (`UserDirect` for [`ActorIdentity::Human`],
    /// `ExternalToolOutput` for [`ActorIdentity::AutonomousAgent`] and
    /// [`ActorIdentity::HeadlessGrounding`]).
    #[must_use]
    pub fn with_bound_actor(mut self, actor: ActorIdentity) -> Self {
        self.bound_actor = Some(actor);
        self
    }

    /// Enables or disables legacy dual JSON text encoding in `content[0].text`.
    ///
    /// Defaults to `false`, emitting a concise deterministic summary in `content[0].text`
    /// while placing the full redacted payload in `structuredContent`.
    #[must_use]
    pub const fn with_legacy_dual_text_content(mut self, enabled: bool) -> Self {
        self.legacy_dual_text_content = enabled;
        self
    }
}

/// Cumulative transport counters recorded by [`StdioMcpServer`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StdioTransportStats {
    /// Number of JSON-RPC requests with an `id` that were processed.
    pub requests_handled: u64,
    /// Number of JSON-RPC notifications (without `id`) acknowledged silently.
    pub notifications_handled: u64,
    /// Number of JSON-RPC error frames or MCP `isError: true` tool results returned.
    pub errors_returned: u64,
    /// Number of inbound frames rejected for exceeding `max_frame_bytes` without OOM.
    pub oversized_frames_rejected: u64,
}

/// Synchronous JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server wrapping any
/// [`McpServerInterface`] implementation.
pub struct StdioMcpServer<'a, S: McpServerInterface> {
    server: &'a mut S,
    config: StdioTransportConfig,
    stats: StdioTransportStats,
}

impl<'a, S: McpServerInterface> StdioMcpServer<'a, S> {
    /// Creates a new [`StdioMcpServer`] wrapping `server` with `config`.
    #[must_use]
    pub fn new(server: &'a mut S, config: StdioTransportConfig) -> Self {
        Self {
            server,
            config,
            stats: StdioTransportStats::default(),
        }
    }

    /// Creates a new [`StdioMcpServer`] wrapping `server` with [`StdioTransportConfig::default`].
    #[must_use]
    pub fn with_default_config(server: &'a mut S) -> Self {
        Self::new(server, StdioTransportConfig::default())
    }

    /// Returns the active [`StdioTransportConfig`].
    #[must_use]
    pub const fn config(&self) -> &StdioTransportConfig {
        &self.config
    }

    /// Returns a snapshot of the cumulative [`StdioTransportStats`].
    #[must_use]
    pub const fn stats(&self) -> StdioTransportStats {
        self.stats
    }

    /// Serves JSON-RPC 2.0 / MCP `2026-07-28` requests from `reader` and writes responses to
    /// `writer` until `reader` reaches EOF.
    ///
    /// # Errors
    ///
    /// Returns any underlying [`io::Error`] encountered while reading from `reader` or writing
    /// to `writer`. Protocol errors, malformed JSON, and oversized frames are handled in-band
    /// via JSON-RPC error responses and do not abort the transport loop.
    pub fn serve<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        mut writer: W,
    ) -> Result<StdioTransportStats, io::Error> {
        let max_bytes = self.config.effective_max_frame_bytes();

        loop {
            match read_next_frame(&mut reader, self.config.framing, max_bytes)? {
                FrameReadOutcome::Eof => break,
                FrameReadOutcome::Oversized { framing } => {
                    self.stats.oversized_frames_rejected =
                        self.stats.oversized_frames_rejected.saturating_add(1);
                    self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
                    let err_json = encode_jsonrpc_error(
                        Value::Null,
                        JSONRPC_INVALID_REQUEST,
                        &format!(
                            "Invalid Request: frame exceeds maximum size of {max_bytes} bytes"
                        ),
                    );
                    write_frame(&mut writer, framing, &err_json)?;
                }
                FrameReadOutcome::InvalidHeader { framing, message } => {
                    self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
                    let err_json =
                        encode_jsonrpc_error(Value::Null, JSONRPC_INVALID_REQUEST, &message);
                    write_frame(&mut writer, framing, &err_json)?;
                }
                FrameReadOutcome::InvalidUtf8 { framing } => {
                    self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
                    let err_json = encode_jsonrpc_error(
                        Value::Null,
                        JSONRPC_PARSE_ERROR,
                        "Parse error: frame is not valid UTF-8",
                    );
                    write_frame(&mut writer, framing, &err_json)?;
                }
                FrameReadOutcome::Frame { payload, framing } => {
                    if let Some(response) = self.handle_json_line(&payload) {
                        write_frame(&mut writer, framing, &response)?;
                    }
                }
            }
        }

        Ok(self.stats)
    }

    /// Dispatches a single JSON-RPC 2.0 / MCP `2026-07-28` message string.
    ///
    /// Returns `Some(response_json)` for requests and protocol errors, or `None` for
    /// JSON-RPC notifications (messages without an `id` field) and blank lines.
    pub fn handle_json_line(&mut self, line: &str) -> Option<String> {
        let max_bytes = self.config.effective_max_frame_bytes();
        if line.len() > max_bytes {
            self.stats.oversized_frames_rejected =
                self.stats.oversized_frames_rejected.saturating_add(1);
            self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
            return Some(encode_jsonrpc_error(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                &format!("Invalid Request: frame exceeds maximum size of {max_bytes} bytes"),
            ));
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }

        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(val) => val,
            Err(_) => {
                self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
                return Some(encode_jsonrpc_error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    "Parse error: invalid JSON",
                ));
            }
        };

        let Some(obj) = parsed.as_object() else {
            self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
            return Some(encode_jsonrpc_error(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: JSON-RPC message must be a JSON object",
            ));
        };

        let id = match obj.get("id") {
            None => None,
            Some(Value::Null) => Some(Value::Null),
            Some(val @ Value::String(_)) => Some(val.clone()),
            Some(val @ Value::Number(n)) if n.as_i64().is_some() || n.as_u64().is_some() => {
                Some(val.clone())
            }
            Some(_) => {
                self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
                return Some(encode_jsonrpc_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "Invalid Request: `id` must be a string, integer, or null",
                ));
            }
        };
        let is_notification = id.is_none();

        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
            return Some(encode_jsonrpc_error(
                id.unwrap_or(Value::Null),
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: `jsonrpc` must be \"2.0\"",
            ));
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
            return Some(encode_jsonrpc_error(
                id.unwrap_or(Value::Null),
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: `method` must be a string",
            ));
        };

        if is_notification {
            self.stats.notifications_handled = self.stats.notifications_handled.saturating_add(1);
            return None;
        }

        let request_id = id.unwrap_or(Value::Null);
        self.stats.requests_handled = self.stats.requests_handled.saturating_add(1);

        match method {
            "initialize"
            | "ping"
            | "tools/list"
            | "tools/call"
            | "resources/list"
            | "resources/read"
            | "resources/templates/list"
            | "resources/subscribe"
            | "resources/unsubscribe"
            | "subscriptions/listen" => Some(self.dispatch_via_jsonrpc(trimmed)),
            other => {
                self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
                Some(encode_jsonrpc_error(
                    request_id,
                    JSONRPC_METHOD_NOT_FOUND,
                    &format!("Method not found: {other}"),
                ))
            }
        }
    }

    fn dispatch_via_jsonrpc(&mut self, raw_line: &str) -> String {
        let dispatcher = McpJsonRpcDispatcher::new()
            .with_server_info(McpServerInfo {
                name: self.config.server_name.clone(),
                version: self.config.server_version.clone(),
            })
            .with_protocol_version(self.config.protocol_version.clone())
            .with_max_frame_bytes(self.config.effective_max_frame_bytes())
            .with_max_trust_level(self.config.effective_max_trust_level())
            .with_bound_actor(self.config.bound_actor.clone())
            .with_legacy_dual_text_content(self.config.legacy_dual_text_content);

        match dispatcher.handle_raw_json_server(self.server, raw_line) {
            Some(response) => {
                let is_tool_error = response
                    .result
                    .as_ref()
                    .and_then(|r| r.get("isError"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if response.error.is_some() || is_tool_error {
                    self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
                }
                response.to_json_string().unwrap_or_else(|_| {
                    "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}"
                        .to_owned()
                })
            }
            None => encode_jsonrpc_error(Value::Null, -32603, "Internal error"),
        }
    }
}

fn encode_jsonrpc_error(id: Value, code: i64, message: &str) -> String {
    let safe_message = redact_action_log_text_cow(message);
    let envelope = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": safe_message.as_ref(),
        },
    });
    serde_json::to_string(&envelope).unwrap_or_else(|_| {
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}"
            .to_owned()
    })
}

/// Serves JSON-RPC 2.0 / MCP `2026-07-28` frames from `reader` and writes responses to `writer`
/// until `reader` reaches EOF, invoking `on_frame` strictly for each decoded payload without
/// holding any application lock across blocking `reader` or `writer` I/O.
///
/// # Errors
/// Returns any underlying [`io::Error`] encountered while reading from `reader` or writing to
/// `writer`.
pub fn serve_stdio_with_handler<R: BufRead, W: Write, F>(
    mut reader: R,
    mut writer: W,
    config: StdioTransportConfig,
    mut on_frame: F,
) -> Result<StdioTransportStats, io::Error>
where
    F: FnMut(&str, &StdioTransportConfig, &mut StdioTransportStats) -> Option<String>,
{
    let max_bytes = config.effective_max_frame_bytes();
    let mut stats = StdioTransportStats::default();
    loop {
        match read_next_frame(&mut reader, config.framing, max_bytes)? {
            FrameReadOutcome::Eof => break,
            FrameReadOutcome::Oversized { framing } => {
                stats.oversized_frames_rejected = stats.oversized_frames_rejected.saturating_add(1);
                stats.errors_returned = stats.errors_returned.saturating_add(1);
                let err_json = encode_jsonrpc_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    &format!("Invalid Request: frame exceeds maximum size of {max_bytes} bytes"),
                );
                write_frame(&mut writer, framing, &err_json)?;
            }
            FrameReadOutcome::InvalidHeader { framing, message } => {
                stats.errors_returned = stats.errors_returned.saturating_add(1);
                let err_json = encode_jsonrpc_error(Value::Null, JSONRPC_INVALID_REQUEST, &message);
                write_frame(&mut writer, framing, &err_json)?;
            }
            FrameReadOutcome::InvalidUtf8 { framing } => {
                stats.errors_returned = stats.errors_returned.saturating_add(1);
                let err_json = encode_jsonrpc_error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    "Parse error: frame is not valid UTF-8",
                );
                write_frame(&mut writer, framing, &err_json)?;
            }
            FrameReadOutcome::Frame { payload, framing } => {
                if let Some(response) = on_frame(&payload, &config, &mut stats) {
                    write_frame(&mut writer, framing, &response)?;
                }
            }
        }
    }
    Ok(stats)
}

/// Serves JSON-RPC 2.0 / MCP `2026-07-28` requests from `reader` and writes responses to `writer`
/// against a shared [`OrchestratorHost`] until `reader` reaches EOF.
///
/// Unlike [`StdioMcpServer`], this function never holds any application or orchestrator mutex
/// across blocking `reader` or `writer` I/O, making it safe to run on a dedicated I/O thread
/// alongside live desktop GUI, Streamable-HTTP MCP, and CDP servers.
///
/// # Errors
/// Returns any underlying [`io::Error`] encountered while reading from `reader` or writing to
/// `writer`.
pub fn serve_stdio_host<R: BufRead, W: Write>(
    host: &Arc<dyn OrchestratorHost>,
    mut reader: R,
    mut writer: W,
    config: StdioTransportConfig,
) -> Result<StdioTransportStats, io::Error> {
    let max_bytes = config.effective_max_frame_bytes();
    let dispatcher = McpJsonRpcDispatcher::new()
        .with_server_info(McpServerInfo {
            name: config.server_name.clone(),
            version: config.server_version.clone(),
        })
        .with_protocol_version(config.protocol_version.clone())
        .with_max_frame_bytes(max_bytes)
        .with_max_trust_level(config.effective_max_trust_level())
        .with_bound_actor(config.bound_actor.clone())
        .with_legacy_dual_text_content(config.legacy_dual_text_content);

    let mut stats = StdioTransportStats::default();
    loop {
        match read_next_frame(&mut reader, config.framing, max_bytes)? {
            FrameReadOutcome::Eof => break,
            FrameReadOutcome::Oversized { framing } => {
                stats.oversized_frames_rejected = stats.oversized_frames_rejected.saturating_add(1);
                stats.errors_returned = stats.errors_returned.saturating_add(1);
                let err_json = encode_jsonrpc_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    &format!("Invalid Request: frame exceeds maximum size of {max_bytes} bytes"),
                );
                write_frame(&mut writer, framing, &err_json)?;
            }
            FrameReadOutcome::InvalidHeader { framing, message } => {
                stats.errors_returned = stats.errors_returned.saturating_add(1);
                let err_json = encode_jsonrpc_error(Value::Null, JSONRPC_INVALID_REQUEST, &message);
                write_frame(&mut writer, framing, &err_json)?;
            }
            FrameReadOutcome::InvalidUtf8 { framing } => {
                stats.errors_returned = stats.errors_returned.saturating_add(1);
                let err_json = encode_jsonrpc_error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    "Parse error: frame is not valid UTF-8",
                );
                write_frame(&mut writer, framing, &err_json)?;
            }
            FrameReadOutcome::Frame { payload, framing } => {
                if payload.trim().is_empty() {
                    continue;
                }
                match host.dispatch_mcp_json_sync(&dispatcher, &payload) {
                    Some(Some(response)) => {
                        stats.requests_handled = stats.requests_handled.saturating_add(1);
                        if response.error.is_some() {
                            stats.errors_returned = stats.errors_returned.saturating_add(1);
                        }
                        if let Ok(json_text) = serde_json::to_string(&response) {
                            write_frame(&mut writer, framing, &json_text)?;
                        }
                    }
                    Some(None) => {
                        stats.notifications_handled = stats.notifications_handled.saturating_add(1);
                    }
                    None => {
                        stats.errors_returned = stats.errors_returned.saturating_add(1);
                        let err_json = encode_jsonrpc_error(
                            Value::Null,
                            -32603,
                            "Internal error: orchestrator host unavailable",
                        );
                        write_frame(&mut writer, framing, &err_json)?;
                    }
                }
            }
        }
    }

    Ok(stats)
}
