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

use browser_core::{
    ActorIdentity, TabId, TrustLevel, redact_action_log_text, redact_sensitive_text,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::protocol::{
    AgentError, ClientCapabilities, McpServerInterface, McpToolCall, McpToolOutcome,
};

/// Default MCP protocol revision advertised during `initialize`.
pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2026-07-28";

/// Default maximum accepted JSON-RPC frame size in bytes (1 MiB).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Hard upper bound for [`StdioTransportConfig::max_frame_bytes`] (4 MiB).
pub const HARD_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

const MAX_HEADER_LINE_BYTES: usize = 4096;
const MAX_HEADER_COUNT: usize = 32;
const DRAIN_BUFFER_BYTES: usize = 4096;

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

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

        let id = obj.get("id").cloned();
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
        let params = obj.get("params");

        match method {
            "initialize" => Some(self.handle_initialize(request_id, params)),
            "ping" => Some(encode_jsonrpc_result(request_id, json!({}))),
            "tools/list" => Some(encode_jsonrpc_result(
                request_id,
                json!({ "tools": mcp_tool_catalog() }),
            )),
            "tools/call" => Some(self.handle_tools_call(request_id, params)),
            other => {
                self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
                let safe_method = redact_error_message(other);
                Some(encode_jsonrpc_error(
                    request_id,
                    JSONRPC_METHOD_NOT_FOUND,
                    &format!("Method not found: {safe_method}"),
                ))
            }
        }
    }

    fn handle_initialize(&mut self, request_id: Value, params: Option<&Value>) -> String {
        if let Some(caps) = params.and_then(extract_client_capabilities) {
            self.server.set_client_capabilities(caps);
        }

        encode_jsonrpc_result(
            request_id,
            json!({
                "protocolVersion": self.config.protocol_version,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": self.config.server_name,
                    "version": self.config.server_version
                }
            }),
        )
    }

    fn handle_tools_call(&mut self, request_id: Value, params: Option<&Value>) -> String {
        let tool_call = match parse_tools_call_params(
            params,
            self.config.effective_max_trust_level(),
            self.config.bound_actor.as_ref(),
        ) {
            Ok(call) => call,
            Err(message) => {
                self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
                return encode_jsonrpc_error(request_id, JSONRPC_INVALID_PARAMS, &message);
            }
        };

        match self.server.call_tool_v2(tool_call) {
            Ok(outcome) => {
                let is_error = matches!(&outcome, McpToolOutcome::Complete(resp) if !resp.success);
                if is_error {
                    self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
                }
                let structured = serde_json::to_value(&outcome)
                    .unwrap_or_else(|_| json!({ "error": "failed to serialize MCP tool outcome" }));
                let text = serde_json::to_string(&structured)
                    .unwrap_or_else(|_| "{\"error\":\"serialization failure\"}".to_owned());
                encode_jsonrpc_result(
                    request_id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": text,
                        }],
                        "structuredContent": structured,
                        "isError": is_error,
                    }),
                )
            }
            Err(err) => {
                self.stats.errors_returned = self.stats.errors_returned.saturating_add(1);
                let error_code = agent_error_code(&err);
                let redacted = redact_error_message(&err.to_string());
                encode_jsonrpc_result(
                    request_id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": redacted,
                        }],
                        "structuredContent": {
                            "error_code": error_code,
                            "message": redacted,
                        },
                        "isError": true,
                    }),
                )
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireFraming {
    NewlineDelimited,
    ContentLength,
}

enum FrameReadOutcome {
    Eof,
    Frame {
        payload: String,
        framing: WireFraming,
    },
    Oversized {
        framing: WireFraming,
    },
    InvalidHeader {
        framing: WireFraming,
        message: String,
    },
    InvalidUtf8 {
        framing: WireFraming,
    },
}

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    Oversized,
}

fn read_next_frame<R: BufRead>(
    reader: &mut R,
    mode: JsonRpcFraming,
    max_bytes: usize,
) -> Result<FrameReadOutcome, io::Error> {
    match mode {
        JsonRpcFraming::NewlineDelimited => read_line_or_auto_frame(reader, max_bytes, false),
        JsonRpcFraming::ContentLength => read_content_length_frame(reader, None, max_bytes),
        JsonRpcFraming::AutoDetect => read_line_or_auto_frame(reader, max_bytes, true),
    }
}

fn read_line_or_auto_frame<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    detect_headers: bool,
) -> Result<FrameReadOutcome, io::Error> {
    loop {
        match read_bounded_line(reader, max_bytes)? {
            BoundedLine::Eof => return Ok(FrameReadOutcome::Eof),
            BoundedLine::Oversized => {
                return Ok(FrameReadOutcome::Oversized {
                    framing: WireFraming::NewlineDelimited,
                });
            }
            BoundedLine::Line(bytes) => {
                if bytes.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                if detect_headers && looks_like_header_line(&bytes) {
                    return read_content_length_frame(reader, Some(bytes), max_bytes);
                }
                return match String::from_utf8(bytes) {
                    Ok(payload) => Ok(FrameReadOutcome::Frame {
                        payload,
                        framing: WireFraming::NewlineDelimited,
                    }),
                    Err(_) => Ok(FrameReadOutcome::InvalidUtf8 {
                        framing: WireFraming::NewlineDelimited,
                    }),
                };
            }
        }
    }
}

fn looks_like_header_line(line: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(line) else {
        return false;
    };
    let Some((name, _)) = text.split_once(':') else {
        return false;
    };
    let trimmed = name.trim();
    trimmed.eq_ignore_ascii_case("content-length") || trimmed.eq_ignore_ascii_case("content-type")
}

fn read_content_length_frame<R: BufRead>(
    reader: &mut R,
    first_header_line: Option<Vec<u8>>,
    max_bytes: usize,
) -> Result<FrameReadOutcome, io::Error> {
    let mut content_length: Option<usize> = None;
    let mut header_count: usize = 0;
    let mut pending_first = first_header_line;

    loop {
        let line_bytes = if let Some(first) = pending_first.take() {
            first
        } else {
            match read_bounded_line(reader, MAX_HEADER_LINE_BYTES)? {
                BoundedLine::Eof => {
                    if header_count == 0 {
                        return Ok(FrameReadOutcome::Eof);
                    }
                    return Ok(FrameReadOutcome::InvalidHeader {
                        framing: WireFraming::ContentLength,
                        message: "Invalid Request: unexpected EOF while reading headers".to_owned(),
                    });
                }
                BoundedLine::Oversized => {
                    return Ok(FrameReadOutcome::Oversized {
                        framing: WireFraming::ContentLength,
                    });
                }
                BoundedLine::Line(bytes) => bytes,
            }
        };

        let trimmed_bytes = trim_crlf(&line_bytes);
        if trimmed_bytes.is_empty() {
            if header_count == 0 {
                continue;
            }
            break;
        }

        header_count = header_count.saturating_add(1);
        if header_count > MAX_HEADER_COUNT {
            return Ok(FrameReadOutcome::Oversized {
                framing: WireFraming::ContentLength,
            });
        }

        let Ok(header_str) = std::str::from_utf8(trimmed_bytes) else {
            return Ok(FrameReadOutcome::InvalidHeader {
                framing: WireFraming::ContentLength,
                message: "Invalid Request: non-UTF-8 header line".to_owned(),
            });
        };

        let Some((name, value)) = header_str.split_once(':') else {
            return Ok(FrameReadOutcome::InvalidHeader {
                framing: WireFraming::ContentLength,
                message: "Invalid Request: malformed Content-Length header".to_owned(),
            });
        };

        if name.trim().eq_ignore_ascii_case("content-length") {
            let parsed_len = match value.trim().parse::<usize>() {
                Ok(len) => len,
                Err(_) => {
                    return Ok(FrameReadOutcome::InvalidHeader {
                        framing: WireFraming::ContentLength,
                        message: "Invalid Request: invalid Content-Length value".to_owned(),
                    });
                }
            };
            content_length = Some(parsed_len);
        }
    }

    let Some(length) = content_length else {
        return Ok(FrameReadOutcome::InvalidHeader {
            framing: WireFraming::ContentLength,
            message: "Invalid Request: missing Content-Length header".to_owned(),
        });
    };

    if length == 0 {
        return Ok(FrameReadOutcome::InvalidHeader {
            framing: WireFraming::ContentLength,
            message: "Invalid Request: Content-Length must be greater than zero".to_owned(),
        });
    }

    if length > max_bytes {
        drain_exact_or_eof(reader, length)?;
        return Ok(FrameReadOutcome::Oversized {
            framing: WireFraming::ContentLength,
        });
    }

    let mut body = vec![0u8; length];
    if let Err(err) = reader.read_exact(&mut body) {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            return Ok(FrameReadOutcome::InvalidHeader {
                framing: WireFraming::ContentLength,
                message: "Invalid Request: truncated Content-Length frame body".to_owned(),
            });
        }
        return Err(err);
    }

    match String::from_utf8(body) {
        Ok(payload) => Ok(FrameReadOutcome::Frame {
            payload,
            framing: WireFraming::ContentLength,
        }),
        Err(_) => Ok(FrameReadOutcome::InvalidUtf8 {
            framing: WireFraming::ContentLength,
        }),
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<BoundedLine, io::Error> {
    let mut buf = Vec::new();
    let mut saw_any = false;
    let mut oversized = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if !saw_any {
                return Ok(BoundedLine::Eof);
            }
            if oversized {
                return Ok(BoundedLine::Oversized);
            }
            return Ok(BoundedLine::Line(buf));
        }

        saw_any = true;
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let (chunk, found_newline) = match newline_pos {
            Some(pos) => (&available[..=pos], true),
            None => (available, false),
        };
        let consume_len = chunk.len();

        if !oversized {
            let effective_chunk = if found_newline {
                trim_crlf(chunk)
            } else {
                chunk
            };
            if buf.len().saturating_add(effective_chunk.len()) > max_bytes {
                oversized = true;
                buf.clear();
            } else {
                buf.extend_from_slice(chunk);
            }
        }

        reader.consume(consume_len);

        if found_newline {
            if oversized {
                return Ok(BoundedLine::Oversized);
            }
            return Ok(BoundedLine::Line(buf));
        }
    }
}

fn drain_exact_or_eof<R: BufRead>(reader: &mut R, mut remaining: usize) -> Result<(), io::Error> {
    let mut scratch = [0u8; DRAIN_BUFFER_BYTES];
    while remaining > 0 {
        let to_read = remaining.min(scratch.len());
        let n = reader.read(&mut scratch[..to_read])?;
        if n == 0 {
            break;
        }
        remaining = remaining.saturating_sub(n);
    }
    Ok(())
}

fn trim_crlf(bytes: &[u8]) -> &[u8] {
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    bytes.strip_suffix(b"\r").unwrap_or(bytes)
}

fn write_frame<W: Write>(
    writer: &mut W,
    framing: WireFraming,
    json_payload: &str,
) -> Result<(), io::Error> {
    match framing {
        WireFraming::NewlineDelimited => {
            writer.write_all(json_payload.as_bytes())?;
            writer.write_all(b"\n")?;
        }
        WireFraming::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n", json_payload.len())?;
            writer.write_all(json_payload.as_bytes())?;
        }
    }
    writer.flush()
}

fn extract_client_capabilities(params: &Value) -> Option<ClientCapabilities> {
    let caps = params.get("capabilities")?.as_object()?;
    let supports_input_required = caps.get("inputRequired").is_some()
        || caps
            .get("supports_input_required")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || caps
            .get("experimental")
            .and_then(Value::as_object)
            .and_then(|exp| exp.get("inputRequired"))
            .is_some();
    let supports_subscriptions_listen = caps
        .get("subscriptions")
        .and_then(Value::as_object)
        .and_then(|sub| sub.get("listen"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || caps
            .get("supports_subscriptions_listen")
            .and_then(Value::as_bool)
            .unwrap_or(false);

    if supports_input_required || supports_subscriptions_listen {
        Some(ClientCapabilities {
            supports_input_required,
            supports_subscriptions_listen,
        })
    } else {
        None
    }
}

const fn actor_meets_trust_floor(actor: &ActorIdentity, effective_trust: TrustLevel) -> bool {
    match actor {
        ActorIdentity::Human => effective_trust as u8 >= TrustLevel::UserDirect as u8,
        ActorIdentity::AutonomousAgent { .. } | ActorIdentity::HeadlessGrounding { .. } => {
            effective_trust as u8 >= TrustLevel::ExternalToolOutput as u8
        }
        ActorIdentity::AnonymousUntrusted => false,
    }
}

fn resolve_stdio_actor(
    bound_actor: Option<&ActorIdentity>,
    wire_actor: Option<ActorIdentity>,
    effective_trust: TrustLevel,
) -> Option<ActorIdentity> {
    if let Some(configured) = bound_actor {
        return actor_meets_trust_floor(configured, effective_trust).then(|| configured.clone());
    }
    match wire_actor {
        Some(ActorIdentity::Human) if effective_trust >= TrustLevel::UserDirect => {
            Some(ActorIdentity::Human)
        }
        _ => None,
    }
}

fn parse_tools_call_params(
    params: Option<&Value>,
    max_trust_level: TrustLevel,
    bound_actor: Option<&ActorIdentity>,
) -> Result<McpToolCall, String> {
    let Some(obj) = params.and_then(Value::as_object) else {
        return Err("Invalid params: `params` must be a JSON object".to_owned());
    };

    let Some(name) = obj.get("name").and_then(Value::as_str) else {
        return Err("Invalid params: `name` must be a non-empty string".to_owned());
    };
    if name.trim().is_empty() {
        return Err("Invalid params: `name` must not be empty".to_owned());
    }

    let arguments = match obj.get("arguments") {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(val @ Value::Object(_)) => val.clone(),
        Some(_) => {
            return Err("Invalid params: `arguments` must be a JSON object".to_owned());
        }
    };

    let effective_max_trust = clamp_wire_trust_ceiling(max_trust_level);
    let requested_trust = match obj.get("trust") {
        None | Some(Value::Null) => TrustLevel::UntrustedWebContent,
        Some(val) => serde_json::from_value::<TrustLevel>(val.clone())
            .map_err(|_| "Invalid params: invalid `trust` value".to_owned())?,
    };
    let effective_trust = requested_trust.min(effective_max_trust);

    let tab_id = match obj.get("tab_id") {
        None | Some(Value::Null) => None,
        Some(val) => {
            let raw = val
                .as_u64()
                .ok_or_else(|| "Invalid params: `tab_id` must be an unsigned integer".to_owned())?;
            Some(TabId(raw))
        }
    };

    let wire_actor = match obj.get("actor") {
        None | Some(Value::Null) => None,
        Some(val) => Some(
            serde_json::from_value::<ActorIdentity>(val.clone())
                .map_err(|_| "Invalid params: invalid `actor` descriptor".to_owned())?,
        ),
    };
    let actor = resolve_stdio_actor(bound_actor, wire_actor, effective_trust);

    let correlation_id = match obj.get("correlation_id") {
        None | Some(Value::Null) => None,
        Some(val) => {
            let text = val
                .as_str()
                .ok_or_else(|| "Invalid params: `correlation_id` must be a string".to_owned())?;
            Some(text.to_owned())
        }
    };

    Ok(McpToolCall {
        tool_name: name.to_owned(),
        arguments,
        trust: effective_trust,
        tab_id,
        actor,
        correlation_id,
    })
}

fn encode_jsonrpc_result(id: Value, result: Value) -> String {
    let envelope = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    });
    serde_json::to_string(&envelope).unwrap_or_else(|_| {
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}"
            .to_owned()
    })
}

fn encode_jsonrpc_error(id: Value, code: i64, message: &str) -> String {
    let envelope = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        },
    });
    serde_json::to_string(&envelope).unwrap_or_else(|_| {
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}"
            .to_owned()
    })
}

fn redact_error_message(raw: &str) -> String {
    let step1 = redact_sensitive_text(raw);
    redact_action_log_text(&step1)
}

const fn agent_error_code(err: &AgentError) -> &'static str {
    match err {
        AgentError::Core(_) => "core_error",
        AgentError::Engine(_) => "engine_error",
        AgentError::ZeroTokenSleepActive => "zero_token_sleep_active",
        AgentError::CircuitBreakerTripped => "circuit_breaker_tripped",
        AgentError::TaintDenied(_) => "taint_denied",
        AgentError::HumanApprovalRequired(_) => "human_approval_required",
        AgentError::NavigationBlocked(_) => "navigation_blocked",
        AgentError::RightsOptOutBlocked { .. } => "rights_opt_out_blocked",
        AgentError::HookBlocked(_) => "hook_blocked",
        AgentError::Rollback(_) => "rollback_error",
        AgentError::Bridge(_) => "bridge_error",
        AgentError::SessionHandoff(_) => "session_handoff_error",
        AgentError::Protocol(_) => "protocol_error",
    }
}

fn tool_schema(name: &str, description: &str, props_spec: &str, required_spec: &str) -> Value {
    let mut prop_map = Map::new();
    for entry in props_spec.split(',').filter(|s| !s.is_empty()) {
        if let Some((prop_name, prop_type)) = entry.split_once(':') {
            let schema = match prop_type {
                "string[]" => json!({ "type": "array", "items": { "type": "string" } }),
                "integer[]" => json!({ "type": "array", "items": { "type": "integer" } }),
                other => json!({ "type": other }),
            };
            prop_map.insert(prop_name.to_owned(), schema);
        }
    }
    let required: Vec<&str> = required_spec.split(',').filter(|s| !s.is_empty()).collect();
    json!({
        "name": name,
        "description": description,
        "inputSchema": { "type": "object", "properties": prop_map, "required": required }
    })
}

fn mcp_tool_catalog() -> Vec<Value> {
    const CATALOG: &str = "\
navigate|Navigate tab to validated URL and return semantic diff.|url:string|url
get_semantic_diff|Retrieve bounded semantic DOM diff for tab.|refresh:boolean,max_diff_nodes:integer|
noop_probe|Inspect semantic Merkle root hash without mutation.||
handoff_status|Check human handoff status (wait_secs <= 25s).|wait_secs:integer|
resume_handoff|Correlate completed handoff via handoff_id and request_state.|handoff_id:string,request_state:string|handoff_id,request_state
download|Validate and initiate a policy-checked download.|url:string,filename:string|url
list_skills|List built-in browser agent guidance skills.||
get_skill|Retrieve Markdown instructions for a guidance skill.|name:string|name
list_byok_providers|List BYOK providers without exposing secrets.||
request_byok_credential|Request governed BYOK provider access.|provider_id:string,purpose:string|provider_id
run_wasi_tool|Execute a bounded Pure-Rust WASI sandbox module.|module_id:string,module_bytes_base64:string,stdin:string|module_id
run_terminal_command|Request HITL-approved local terminal execution.|program:string,args:string[],cwd:string|program
list_action_checkpoints|List compact metadata-only agent action checkpoint summaries.|limit:integer,offset:integer|
rollback_agent_steps|Roll back agent steps or restore checkpoint (UserDirect).|steps:integer,checkpoint_id:integer,human_reason:string|human_reason
bridge_register_participant|Register participant on multi-agent bridge.|participant_id:string,display_name:string,role:string|participant_id,display_name,role
bridge_send_message|Publish taint-monotonic message on bridge.|channel_id:string,sender_id:string,body:string|channel_id,sender_id,body
bridge_inspect_stream|Query bounded live transcript from bridge.|since_seq:integer,limit:integer|
bridge_human_intervene|Execute human intervention on bridge channel.|channel_id:string,intervention:object|channel_id,intervention
handoff_workspace_save|Persist session handoff packet in workspace.|packet:object|packet
handoff_workspace_load|Load specific or latest session handoff packet.|handoff_id:string,include_markdown:boolean|
handoff_workspace_list|List retained session handoff packets.|limit:integer|
handoff_workspace_delete|Delete session handoff packet by handoff_id.|handoff_id:string|handoff_id
action_log_query|Query segmented browser action log entries.|filter:object|
action_log_analyze|Analyze segmented browser action log entries.|filter:object|
action_log_export|Export filtered action log entries.|format:string,filter:object|format
action_log_delete|Delete action log entries (UserDirect).|entry_ids:integer[],filter:object,clear_all:boolean|
pre_auth_check|Evaluate action against PreAuthorizationStore.|origin:string,action_kind:string,sensitivity:string,actor:string,session_id:string|origin,action_kind,sensitivity
pre_auth_grant|Mint human pre-authorization grant (UserDirect).|origin:string,action_kind:string,duration:object,max_risk_level:string,human_rationale:string|origin,action_kind,duration,max_risk_level,human_rationale
pre_auth_revoke|Revoke pre-authorization grant (UserDirect).|grant_id:string,session_id:string|
edit_captured_media|Apply post-capture zoom/crop, resize, and/or video FPS retiming and export media with FileMetadataReport.|payload_base64:string,source_format:string,target_format:string,zoom_factor:number,target_width:integer,target_height:integer,target_fps:integer|payload_base64
export_captured_media|Universally export captured screenshot or video into target MediaFormat with FileMetadataReport.|payload_base64:string,source_format:string,target_format:string,zoom_factor:number,target_width:integer,target_height:integer,target_fps:integer|payload_base64,target_format
inspect_file_metadata|Inspect file format, spoofing mismatch, SHA-256, media/document properties, and redacted embedded metadata.|payload_base64:string,text:string,file_name:string,source_label:string|";

    CATALOG
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(4, '|');
            let name = parts.next()?;
            let desc = parts.next()?;
            let props = parts.next()?;
            let req = parts.next()?;
            Some(tool_schema(name, desc, props, req))
        })
        .collect()
}
