//! `McpJsonRpcDispatcher` configuration, builders, frame validation, and `initialize` result builder.

use browser_core::TrustLevel;
use serde_json::{Value, json};

use crate::protocol::jsonrpc_parse;

use super::capabilities::{MCP_PROTOCOL_VERSION, McpServerCapabilities, McpServerInfo};
use super::envelopes::{DEFAULT_MAX_JSONRPC_FRAME_BYTES, JsonRpcRequest, JsonRpcResponse};

/// Pure-Rust JSON-RPC 2.0 dispatcher for MCP `2026-07-28` stdio and Streamable-HTTP frames.
///
/// Enforces:
/// - Hard `max_frame_bytes` DoS cap checked **before** JSON deserialization.
/// - Strict `jsonrpc == "2.0"` validation.
/// - Fail-closed `TrustLevel::UntrustedWebContent` default (and maximum cap by default) on
///   `tools/call` so external MCP clients cannot self-escalate privileges.
/// - Non-blocking `McpToolOutcome` / `HandoffTicket` elicitation via `call_tool_v2`.
/// - Recursive secret redaction across all error and response payloads.
#[derive(Debug, Clone)]
pub struct McpJsonRpcDispatcher {
    pub(super) server_info: McpServerInfo,
    pub(super) capabilities: McpServerCapabilities,
    pub(super) protocol_version: String,
    pub(super) max_frame_bytes: usize,
    pub(super) max_trust_level: TrustLevel,
    pub(super) bound_actor: Option<browser_core::ActorIdentity>,
    pub(super) legacy_dual_text_content: bool,
}

impl Default for McpJsonRpcDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl McpJsonRpcDispatcher {
    /// Creates a dispatcher with default server metadata, 2 MiB frame cap, and fail-closed
    /// `TrustLevel::UntrustedWebContent` maximum wire trust level.
    #[must_use]
    pub fn new() -> Self {
        Self {
            server_info: McpServerInfo::default(),
            capabilities: McpServerCapabilities::default(),
            protocol_version: MCP_PROTOCOL_VERSION.to_owned(),
            max_frame_bytes: DEFAULT_MAX_JSONRPC_FRAME_BYTES,
            max_trust_level: TrustLevel::UntrustedWebContent,
            bound_actor: None,
            legacy_dual_text_content: false,
        }
    }

    /// Overrides the MCP protocol revision advertised during `initialize`.
    #[must_use]
    pub fn with_protocol_version(mut self, protocol_version: impl Into<String>) -> Self {
        self.protocol_version = protocol_version.into();
        self
    }

    /// Binds a server-side [`browser_core::ActorIdentity`] to this dispatcher connection.
    #[must_use]
    pub fn with_bound_actor(mut self, actor: Option<browser_core::ActorIdentity>) -> Self {
        self.bound_actor = actor;
        self
    }

    /// Overrides the server identity metadata advertised during `initialize`.
    #[must_use]
    pub fn with_server_info(mut self, server_info: McpServerInfo) -> Self {
        self.server_info = server_info;
        self
    }

    /// Overrides the server capabilities advertised during `initialize`.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: McpServerCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Overrides the maximum accepted JSON-RPC frame size in bytes (minimum 1 byte).
    #[must_use]
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes.max(1);
        self
    }

    /// Configures the maximum [`TrustLevel`] a caller may request via `tools/call` `trust_level`.
    ///
    /// Wire callers are never permitted to escalate to [`TrustLevel::TrustedSystem`]; passing
    /// `TrustedSystem` is clamped to [`TrustLevel::UserDirect`]. Omitted `trust_level` fields
    /// always default fail-closed to [`TrustLevel::UntrustedWebContent`].
    #[must_use]
    pub fn with_max_trust_level(mut self, max_trust_level: TrustLevel) -> Self {
        self.max_trust_level = if max_trust_level == TrustLevel::TrustedSystem {
            TrustLevel::UserDirect
        } else {
            max_trust_level
        };
        self
    }

    /// Enables or disables legacy dual JSON text encoding in `content[0].text` for
    /// `tools/call` responses.
    ///
    /// Defaults to `false`, emitting a concise deterministic summary in `content[0].text`
    /// while placing the full redacted payload in `structuredContent`.
    #[must_use]
    pub const fn with_legacy_dual_text_content(mut self, enabled: bool) -> Self {
        self.legacy_dual_text_content = enabled;
        self
    }

    /// Returns whether legacy dual JSON text encoding in `content[0].text` is enabled.
    #[must_use]
    pub const fn legacy_dual_text_content(&self) -> bool {
        self.legacy_dual_text_content
    }

    /// Returns the configured maximum frame size in bytes.
    #[must_use]
    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// Returns the configured server metadata.
    #[must_use]
    pub fn server_info(&self) -> &McpServerInfo {
        &self.server_info
    }

    /// Returns the configured server capabilities.
    #[must_use]
    pub fn capabilities(&self) -> &McpServerCapabilities {
        &self.capabilities
    }

    /// Enforces `max_frame_bytes` before JSON parsing, parses a raw JSON-RPC 2.0 frame, and
    /// validates its `jsonrpc`, `id`, `method`, and `params` fields outside orchestrator locks.
    ///
    /// # Errors
    /// Returns a pre-redacted [`JsonRpcResponse`] error payload (`-32700` parse error or
    /// `-32600` invalid request) if the frame exceeds `max_frame_bytes`, is malformed JSON, or
    /// violates JSON-RPC 2.0 framing rules.
    pub fn parse_and_validate_frame(
        &self,
        raw: &str,
    ) -> Result<JsonRpcRequest, Box<JsonRpcResponse>> {
        jsonrpc_parse::parse_and_validate_jsonrpc_frame(raw, self.max_frame_bytes)
    }

    pub(super) fn build_initialize_result(&self) -> Value {
        json!({
            "protocolVersion": self.protocol_version,
            "capabilities": self.capabilities,
            "serverInfo": self.server_info,
        })
    }
}
