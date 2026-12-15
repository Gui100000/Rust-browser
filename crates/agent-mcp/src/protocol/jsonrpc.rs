//! Pure-Rust, zero-new-dependency JSON-RPC 2.0 wire codec and MCP `2026-07-28` dispatcher.
//!
//! Enables external MCP clients communicating over stdio or Streamable-HTTP frames to invoke
//! [`SharedStateOrchestrator`] (synchronously) or [`AsyncSharedStateOrchestrator`]
//! (runtime-agnostically asynchronously) while preserving fail-closed `TaintFirewall`,
//! Zero-Token Sleep, non-blocking `HandoffTicket` elicitation, bounded frame limits, and
//! secret redaction.

use browser_core::{CoreError, TabId, TrustLevel, redact_sensitive_text};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use web_engine::{WebEngineBackend, WebEngineFactory};

use crate::async_orchestrator::AsyncSharedStateOrchestrator;
use crate::handoff_gate::BoxFuture;
use crate::orchestrator::SharedStateOrchestrator;
use crate::session_handoff::SessionHandoffError;

use super::{
    AgentError, AsyncMcpServerInterface, ClientCapabilities, McpServerInterface, McpToolCall,
    McpToolOutcome,
};

/// Canonical MCP protocol version negotiated by [`McpJsonRpcDispatcher`].
pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";

/// Hard default DoS frame-size cap (2 MiB) enforced before JSON deserialization.
pub const DEFAULT_MAX_JSONRPC_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// JSON-RPC 2.0 Parse error (`-32700`).
pub const JSONRPC_PARSE_ERROR: i32 = -32700;
/// JSON-RPC 2.0 Invalid Request (`-32600`).
pub const JSONRPC_INVALID_REQUEST: i32 = -32600;
/// JSON-RPC 2.0 Method not found (`-32601`).
pub const JSONRPC_METHOD_NOT_FOUND: i32 = -32601;
/// JSON-RPC 2.0 Invalid params (`-32602`).
pub const JSONRPC_INVALID_PARAMS: i32 = -32602;
/// JSON-RPC 2.0 Internal error (`-32603`).
pub const JSONRPC_INTERNAL_ERROR: i32 = -32603;

/// MCP server error code: outbound updates suspended under Zero-Token Sleep.
pub const MCP_ERR_ZERO_TOKEN_SLEEP: i32 = -32001;
/// MCP server error code: action denied by fail-closed `TaintFirewall`.
pub const MCP_ERR_TAINT_DENIED: i32 = -32002;
/// MCP server error code: action paused pending human approval.
pub const MCP_ERR_HUMAN_APPROVAL_REQUIRED: i32 = -32003;
/// MCP server error code: anti-loop circuit breaker tripped.
pub const MCP_ERR_CIRCUIT_BREAKER_TRIPPED: i32 = -32004;
/// MCP server error code: navigation, rights/TDM opt-out, or lifecycle hook blocked action.
pub const MCP_ERR_POLICY_BLOCKED: i32 = -32005;

const JSONRPC_VERSION: &str = "2.0";

/// JSON-RPC 2.0 request/response correlation identifier (`number | string | null`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    /// Numeric correlation identifier.
    Number(i64),
    /// String correlation identifier.
    String(String),
    /// Explicit JSON `null` identifier (used for parse/invalid-request error responses).
    Null,
}

/// Inbound JSON-RPC 2.0 request or notification envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    /// Protocol version string (must equal `"2.0"`).
    pub jsonrpc: String,
    /// Optional request identifier; `None` indicates a JSON-RPC notification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<JsonRpcId>,
    /// Target JSON-RPC method name (e.g., `"initialize"`, `"tools/call"`).
    pub method: String,
    /// Optional structured parameters object or array.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

/// Outbound JSON-RPC 2.0 notification envelope (carries no `id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcNotification {
    /// Protocol version string (`"2.0"`).
    pub jsonrpc: String,
    /// Notification method name (e.g., `"notifications/resources/updated"`).
    pub method: String,
    /// Optional structured notification payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl JsonRpcNotification {
    /// Creates a JSON-RPC 2.0 notification with secret-redacted `params`.
    #[must_use]
    pub fn new(method: impl Into<String>, params: Option<Value>) -> Self {
        let redacted_params = params.map(|mut v| {
            redact_json_value(&mut v);
            v
        });
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            method: redact_sensitive_text(&method.into()),
            params: redacted_params,
        }
    }
}

/// Structured JSON-RPC 2.0 error object with secret-redacted message and optional safety data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Standard JSON-RPC 2.0 or MCP server error code.
    pub code: i32,
    /// Human-readable, secret-redacted error description.
    pub message: String,
    /// Optional structured error details (always secret-redacted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    /// Constructs a redacted [`JsonRpcError`] with an explicit error code, message, and data.
    #[must_use]
    pub fn new(code: i32, message: impl AsRef<str>, data: Option<Value>) -> Self {
        let redacted_data = data.map(|mut v| {
            redact_json_value(&mut v);
            v
        });
        Self {
            code,
            message: redact_sensitive_text(message.as_ref()),
            data: redacted_data,
        }
    }

    /// Creates a `-32700` Parse error response object.
    #[must_use]
    pub fn parse_error(detail: impl AsRef<str>) -> Self {
        Self::new(
            JSONRPC_PARSE_ERROR,
            format!("Parse error: {}", detail.as_ref()),
            Some(json!({ "kind": "parse_error" })),
        )
    }

    /// Creates a `-32600` Invalid Request error object.
    #[must_use]
    pub fn invalid_request(detail: impl AsRef<str>) -> Self {
        Self::new(
            JSONRPC_INVALID_REQUEST,
            format!("Invalid Request: {}", detail.as_ref()),
            Some(json!({ "kind": "invalid_request" })),
        )
    }

    /// Creates a `-32601` Method not found error object.
    #[must_use]
    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            JSONRPC_METHOD_NOT_FOUND,
            format!("Method not found: {method}"),
            Some(json!({ "kind": "method_not_found", "method": method })),
        )
    }

    /// Creates a `-32602` Invalid params error object.
    #[must_use]
    pub fn invalid_params(detail: impl AsRef<str>) -> Self {
        Self::new(
            JSONRPC_INVALID_PARAMS,
            format!("Invalid params: {}", detail.as_ref()),
            Some(json!({ "kind": "invalid_params" })),
        )
    }

    /// Creates a `-32603` Internal error object.
    #[must_use]
    pub fn internal_error(detail: impl AsRef<str>) -> Self {
        Self::new(
            JSONRPC_INTERNAL_ERROR,
            format!("Internal error: {}", detail.as_ref()),
            Some(json!({ "kind": "internal_error" })),
        )
    }

    /// Maps an [`AgentError`] to a structured, secret-redacted [`JsonRpcError`].
    #[must_use]
    pub fn from_agent_error(err: &AgentError) -> Self {
        match err {
            AgentError::ZeroTokenSleepActive => Self::new(
                MCP_ERR_ZERO_TOKEN_SLEEP,
                err.to_string(),
                Some(json!({ "kind": "zero_token_sleep", "waitingForHuman": true })),
            ),
            AgentError::TaintDenied(reason) => Self::new(
                MCP_ERR_TAINT_DENIED,
                format!("Action denied by taint firewall: {reason}"),
                Some(json!({ "kind": "taint_denied" })),
            ),
            AgentError::SessionHandoff(
                err @ (SessionHandoffError::TaintEscalationDenied { .. }
                | SessionHandoffError::TrustDowngradeOverwriteDenied { .. }
                | SessionHandoffError::TrustBoundaryDeleteDenied { .. }
                | SessionHandoffError::EvictionTrustBoundaryDenied { .. }),
            ) => Self::new(
                MCP_ERR_TAINT_DENIED,
                err.to_string(),
                Some(json!({ "kind": "taint_denied" })),
            ),
            AgentError::HumanApprovalRequired(reason) => Self::new(
                MCP_ERR_HUMAN_APPROVAL_REQUIRED,
                format!("Human approval required: {reason}"),
                Some(json!({ "kind": "human_approval_required", "waitingForHuman": true })),
            ),
            AgentError::CircuitBreakerTripped => Self::new(
                MCP_ERR_CIRCUIT_BREAKER_TRIPPED,
                err.to_string(),
                Some(json!({ "kind": "circuit_breaker_tripped", "waitingForHuman": true })),
            ),
            AgentError::NavigationBlocked(reason) => Self::new(
                MCP_ERR_POLICY_BLOCKED,
                format!("Navigation blocked by policy: {reason}"),
                Some(json!({ "kind": "navigation_blocked" })),
            ),
            AgentError::RightsOptOutBlocked { reason } => Self::new(
                MCP_ERR_POLICY_BLOCKED,
                format!("Automated ingestion blocked by rights policy: {reason}"),
                Some(json!({ "kind": "rights_opt_out_blocked" })),
            ),
            AgentError::HookBlocked(reason) => Self::new(
                MCP_ERR_POLICY_BLOCKED,
                format!("Lifecycle hook blocked action: {reason}"),
                Some(json!({ "kind": "hook_blocked" })),
            ),
            AgentError::Protocol(detail) => Self::new(
                JSONRPC_INVALID_PARAMS,
                format!("Protocol error: {detail}"),
                Some(json!({ "kind": "protocol_error" })),
            ),
            AgentError::Core(CoreError::TabNotFound(tab_id)) => Self::new(
                JSONRPC_INVALID_PARAMS,
                format!("Tab {} not found", tab_id.0),
                Some(json!({ "kind": "tab_not_found", "tab_id": tab_id.0 })),
            ),
            other => Self::internal_error(other.to_string()),
        }
    }
}

/// Outbound JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// Protocol version string (`"2.0"`).
    pub jsonrpc: String,
    /// Correlation identifier copied from the originating request (or `Null` on parse errors).
    pub id: JsonRpcId,
    /// Structured result payload when the call succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Structured error object when the call failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Creates a successful JSON-RPC 2.0 response with secret-redacted `result`.
    #[must_use]
    pub fn ok(id: JsonRpcId, mut result: Value) -> Self {
        redact_json_value(&mut result);
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Creates an error JSON-RPC 2.0 response.
    #[must_use]
    pub fn err(id: JsonRpcId, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: None,
            error: Some(error),
        }
    }

    /// Serializes this response envelope to a compact JSON string.
    ///
    /// # Errors
    /// Returns [`serde_json::Error`] if serialization fails.
    pub fn to_json_string(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// MCP server identity metadata returned during `initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerInfo {
    /// Human-readable server identifier.
    pub name: String,
    /// Semantic version of the server implementation.
    pub version: String,
}

impl Default for McpServerInfo {
    fn default() -> Self {
        Self {
            name: "rust-browser-mcp".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Advertised MCP `tools` capability object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolsCapability {
    /// Whether the server emits dynamic `notifications/tools/list_changed` events.
    pub list_changed: bool,
}

/// Advertised MCP `resources` capability object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpResourcesCapability {
    /// Whether `resources/subscribe` and `resources/unsubscribe` are supported.
    pub subscribe: bool,
    /// Whether the server emits dynamic `notifications/resources/list_changed` events.
    pub list_changed: bool,
}

/// Advertised MCP `2026-07-28` `elicitation` capability object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpElicitationCapability {
    /// Whether non-blocking `InputRequired` handoff tickets are supported.
    pub input_required: bool,
    /// Explicitly `false`: credential/2FA/payment collection remains strictly in the local UI.
    pub credential_form_mode: bool,
}

/// MCP `2026-07-28` server capability advertisement returned by `initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerCapabilities {
    /// Tool discovery and invocation capabilities.
    pub tools: McpToolsCapability,
    /// Resource subscription capabilities (`resources.subscribe = true`).
    pub resources: McpResourcesCapability,
    /// Non-blocking human-in-the-loop elicitation capabilities.
    pub elicitation: McpElicitationCapability,
}

impl Default for McpServerCapabilities {
    fn default() -> Self {
        Self {
            tools: McpToolsCapability {
                list_changed: false,
            },
            resources: McpResourcesCapability {
                subscribe: true,
                list_changed: false,
            },
            elicitation: McpElicitationCapability {
                input_required: true,
                credential_form_mode: false,
            },
        }
    }
}

/// Tool catalog entry returned by `tools/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolDefinition {
    /// Canonical MCP tool name.
    pub name: String,
    /// Concise description of tool behavior and safety boundaries.
    pub description: String,
    /// JSON Schema describing the expected `arguments` object.
    pub input_schema: Value,
}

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
    server_info: McpServerInfo,
    capabilities: McpServerCapabilities,
    max_frame_bytes: usize,
    max_trust_level: TrustLevel,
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
            max_frame_bytes: DEFAULT_MAX_JSONRPC_FRAME_BYTES,
            max_trust_level: TrustLevel::UntrustedWebContent,
        }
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

    /// Dispatches a single raw JSON-RPC 2.0 frame synchronously against [`SharedStateOrchestrator`].
    ///
    /// Returns `None` for valid JSON-RPC notifications (such as `notifications/initialized`) and
    /// `Some(JsonRpcResponse)` for requests, parse errors, or invalid frames.
    pub fn handle_raw_json_sync<E: WebEngineBackend>(
        &self,
        orchestrator: &mut SharedStateOrchestrator<E>,
        raw: &str,
    ) -> Option<JsonRpcResponse> {
        let req = match self.parse_and_validate_frame(raw) {
            Ok(req) => req,
            Err(resp) => return Some(*resp),
        };

        if req.method == "notifications/initialized" {
            return None;
        }
        // Per JSON-RPC 2.0, valid notifications carry no `id` and receive no response.
        let id = req.id?;

        let response = match req.method.as_str() {
            "initialize" => match parse_initialize_params(req.params.as_ref()) {
                Ok(client_caps) => {
                    orchestrator.set_client_capabilities(client_caps);
                    JsonRpcResponse::ok(id, self.build_initialize_result())
                }
                Err(err) => JsonRpcResponse::err(id, err),
            },
            "ping" => JsonRpcResponse::ok(id, json!({})),
            "tools/list" => JsonRpcResponse::ok(id, build_tools_list_result()),
            "tools/call" => {
                match parse_tools_call_params(req.params.as_ref(), self.max_trust_level) {
                    Ok(call) => match orchestrator.call_tool_v2(call) {
                        Ok(outcome) => JsonRpcResponse::ok(id, encode_tool_outcome(&outcome)),
                        Err(err) => JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err)),
                    },
                    Err(err) => JsonRpcResponse::err(id, err),
                }
            }
            "resources/subscribe" => match parse_subscribe_uri(req.params.as_ref()) {
                Ok(uri) => match orchestrator.subscribe_resource(&uri) {
                    Ok(sub) => JsonRpcResponse::ok(id, encode_subscription(&sub)),
                    Err(err) => JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err)),
                },
                Err(err) => JsonRpcResponse::err(id, err),
            },
            "resources/unsubscribe" => match parse_unsubscribe_id(req.params.as_ref()) {
                Ok(sub_id) => match orchestrator.unsubscribe_resource(&sub_id) {
                    Ok(removed) => JsonRpcResponse::ok(
                        id,
                        json!({
                            "unsubscribed": removed,
                            "subscription_id": sub_id,
                        }),
                    ),
                    Err(err) => JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err)),
                },
                Err(err) => JsonRpcResponse::err(id, err),
            },
            unknown => JsonRpcResponse::err(id, JsonRpcError::method_not_found(unknown)),
        };

        Some(response)
    }

    /// Dispatches a single raw JSON-RPC 2.0 frame asynchronously (runtime-agnostically) against
    /// [`AsyncSharedStateOrchestrator`].
    ///
    /// Returns `None` for valid JSON-RPC notifications (such as `notifications/initialized`) and
    /// `Some(JsonRpcResponse)` for requests, parse errors, or invalid frames.
    pub fn handle_raw_json_async<'a, F: WebEngineFactory>(
        &'a self,
        orchestrator: &'a AsyncSharedStateOrchestrator<F>,
        raw: &'a str,
    ) -> BoxFuture<'a, Option<JsonRpcResponse>> {
        Box::pin(async move {
            let req = match self.parse_and_validate_frame(raw) {
                Ok(req) => req,
                Err(resp) => return Some(*resp),
            };

            if req.method == "notifications/initialized" {
                return None;
            }
            let id = req.id?;

            let response = match req.method.as_str() {
                "initialize" => match parse_initialize_params(req.params.as_ref()) {
                    Ok(client_caps) => {
                        orchestrator.set_client_capabilities(client_caps);
                        JsonRpcResponse::ok(id, self.build_initialize_result())
                    }
                    Err(err) => JsonRpcResponse::err(id, err),
                },
                "ping" => JsonRpcResponse::ok(id, json!({})),
                "tools/list" => JsonRpcResponse::ok(id, build_tools_list_result()),
                "tools/call" => {
                    match parse_tools_call_params(req.params.as_ref(), self.max_trust_level) {
                        Ok(call) => match orchestrator.call_tool_v2(call).await {
                            Ok(outcome) => JsonRpcResponse::ok(id, encode_tool_outcome(&outcome)),
                            Err(err) => {
                                JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err))
                            }
                        },
                        Err(err) => JsonRpcResponse::err(id, err),
                    }
                }
                "resources/subscribe" => match parse_subscribe_uri(req.params.as_ref()) {
                    Ok(uri) => match orchestrator.subscribe_resource(&uri).await {
                        Ok(sub) => JsonRpcResponse::ok(id, encode_subscription(&sub)),
                        Err(err) => JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err)),
                    },
                    Err(err) => JsonRpcResponse::err(id, err),
                },
                "resources/unsubscribe" => match parse_unsubscribe_id(req.params.as_ref()) {
                    Ok(sub_id) => match orchestrator.unsubscribe_resource(&sub_id).await {
                        Ok(removed) => JsonRpcResponse::ok(
                            id,
                            json!({
                                "unsubscribed": removed,
                                "subscription_id": sub_id,
                            }),
                        ),
                        Err(err) => JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err)),
                    },
                    Err(err) => JsonRpcResponse::err(id, err),
                },
                unknown => JsonRpcResponse::err(id, JsonRpcError::method_not_found(unknown)),
            };

            Some(response)
        })
    }

    fn parse_and_validate_frame(&self, raw: &str) -> Result<JsonRpcRequest, Box<JsonRpcResponse>> {
        if raw.len() > self.max_frame_bytes {
            return Err(Box::new(JsonRpcResponse::err(
                JsonRpcId::Null,
                JsonRpcError::invalid_request(format!(
                    "frame size {} bytes exceeds maximum allowed {} bytes",
                    raw.len(),
                    self.max_frame_bytes
                )),
            )));
        }

        let value: Value = serde_json::from_str(raw).map_err(|err| {
            Box::new(JsonRpcResponse::err(
                JsonRpcId::Null,
                JsonRpcError::parse_error(err.to_string()),
            ))
        })?;

        let Some(obj) = value.as_object() else {
            return Err(Box::new(JsonRpcResponse::err(
                JsonRpcId::Null,
                JsonRpcError::invalid_request("JSON-RPC frame must be a JSON object"),
            )));
        };

        let id = match obj.get("id") {
            None => None,
            Some(Value::Null) => Some(JsonRpcId::Null),
            Some(Value::String(s)) => Some(JsonRpcId::String(s.clone())),
            Some(Value::Number(n)) => match n.as_i64() {
                Some(v) => Some(JsonRpcId::Number(v)),
                None => {
                    return Err(Box::new(JsonRpcResponse::err(
                        JsonRpcId::Null,
                        JsonRpcError::invalid_request("`id` number must be an i64 integer"),
                    )));
                }
            },
            Some(_) => {
                return Err(Box::new(JsonRpcResponse::err(
                    JsonRpcId::Null,
                    JsonRpcError::invalid_request("`id` must be a string, integer, or null"),
                )));
            }
        };

        let response_id = id.clone().unwrap_or(JsonRpcId::Null);

        match obj.get("jsonrpc").and_then(Value::as_str) {
            Some(JSONRPC_VERSION) => {}
            Some(other) => {
                return Err(Box::new(JsonRpcResponse::err(
                    response_id,
                    JsonRpcError::invalid_request(format!(
                        "unsupported `jsonrpc` version `{other}`; expected `2.0`"
                    )),
                )));
            }
            None => {
                return Err(Box::new(JsonRpcResponse::err(
                    response_id,
                    JsonRpcError::invalid_request("missing required `jsonrpc` field (`2.0`)"),
                )));
            }
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Err(Box::new(JsonRpcResponse::err(
                response_id,
                JsonRpcError::invalid_request("missing or non-string `method` field"),
            )));
        };
        if method.is_empty() {
            return Err(Box::new(JsonRpcResponse::err(
                response_id,
                JsonRpcError::invalid_request("`method` must not be empty"),
            )));
        }

        let params = match obj.get("params") {
            None | Some(Value::Null) => None,
            Some(v @ (Value::Object(_) | Value::Array(_))) => Some(v.clone()),
            Some(_) => {
                return Err(Box::new(JsonRpcResponse::err(
                    response_id,
                    JsonRpcError::invalid_request("`params` must be a JSON object or array"),
                )));
            }
        };

        Ok(JsonRpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            method: method.to_owned(),
            params,
        })
    }

    fn build_initialize_result(&self) -> Value {
        json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": self.capabilities,
            "serverInfo": self.server_info,
        })
    }
}

fn parse_initialize_params(params: Option<&Value>) -> Result<ClientCapabilities, JsonRpcError> {
    let Some(params) = params else {
        return Ok(ClientCapabilities::minimal());
    };
    let Some(obj) = params.as_object() else {
        return Err(JsonRpcError::invalid_params(
            "`initialize` params must be a JSON object",
        ));
    };

    if let Some(version) = obj.get("protocolVersion")
        && !version.is_string()
    {
        return Err(JsonRpcError::invalid_params(
            "`protocolVersion` must be a string",
        ));
    }

    let Some(caps_val) = obj.get("capabilities") else {
        return Ok(ClientCapabilities::minimal());
    };
    let Some(caps) = caps_val.as_object() else {
        return Err(JsonRpcError::invalid_params(
            "`capabilities` must be a JSON object",
        ));
    };

    let supports_input_required = caps
        .get("supports_input_required")
        .and_then(Value::as_bool)
        .or_else(|| caps.get("inputRequired").and_then(Value::as_bool))
        .or_else(|| {
            caps.get("elicitation").map(|v| match v {
                Value::Bool(b) => *b,
                Value::Object(map) => map
                    .get("inputRequired")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                _ => false,
            })
        })
        .unwrap_or(false);

    let supports_subscriptions_listen = caps
        .get("supports_subscriptions_listen")
        .and_then(Value::as_bool)
        .or_else(|| caps.get("subscriptionsListen").and_then(Value::as_bool))
        .or_else(|| {
            caps.get("subscriptions").map(|v| match v {
                Value::Bool(b) => *b,
                Value::Object(map) => map.get("listen").and_then(Value::as_bool).unwrap_or(true),
                _ => false,
            })
        })
        .unwrap_or(false);

    Ok(ClientCapabilities {
        supports_input_required,
        supports_subscriptions_listen,
    })
}

fn parse_tools_call_params(
    params: Option<&Value>,
    max_trust_level: TrustLevel,
) -> Result<McpToolCall, JsonRpcError> {
    let Some(obj) = params.and_then(Value::as_object) else {
        return Err(JsonRpcError::invalid_params(
            "`tools/call` requires a JSON object `params`",
        ));
    };

    let Some(name) = obj.get("name").and_then(Value::as_str) else {
        return Err(JsonRpcError::invalid_params(
            "`tools/call` requires string parameter `name`",
        ));
    };
    if name.trim().is_empty() {
        return Err(JsonRpcError::invalid_params(
            "`tools/call` parameter `name` must not be empty",
        ));
    }

    let arguments = match obj.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(v @ Value::Object(_)) => v.clone(),
        Some(_) => {
            return Err(JsonRpcError::invalid_params(
                "`tools/call` parameter `arguments` must be a JSON object",
            ));
        }
    };

    let tab_id = match obj.get("tab_id") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => match n.as_u64() {
            Some(id) => Some(TabId(id)),
            None => {
                return Err(JsonRpcError::invalid_params(
                    "`tools/call` parameter `tab_id` must be a non-negative integer",
                ));
            }
        },
        Some(_) => {
            return Err(JsonRpcError::invalid_params(
                "`tools/call` parameter `tab_id` must be a non-negative integer",
            ));
        }
    };

    // Fail-closed: default to UntrustedWebContent and clamp strictly to <= max_trust_level.
    let requested_trust = match obj.get("trust_level") {
        None | Some(Value::Null) => TrustLevel::UntrustedWebContent,
        Some(val) => serde_json::from_value::<TrustLevel>(val.clone()).map_err(|_| {
            JsonRpcError::invalid_params(
                "`tools/call` parameter `trust_level` must be a valid TrustLevel",
            )
        })?,
    };
    let effective_trust = requested_trust.min(max_trust_level);

    let correlation_id = match obj.get("correlation_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(JsonRpcError::invalid_params(
                "`tools/call` parameter `correlation_id` must be a string",
            ));
        }
    };

    Ok(McpToolCall {
        tool_name: name.to_owned(),
        arguments,
        trust: effective_trust,
        tab_id,
        actor: None,
        correlation_id,
    })
}

fn parse_subscribe_uri(params: Option<&Value>) -> Result<String, JsonRpcError> {
    let Some(obj) = params.and_then(Value::as_object) else {
        return Err(JsonRpcError::invalid_params(
            "`resources/subscribe` requires a JSON object `params`",
        ));
    };
    let Some(uri) = obj.get("uri").and_then(Value::as_str) else {
        return Err(JsonRpcError::invalid_params(
            "`resources/subscribe` requires string parameter `uri`",
        ));
    };
    Ok(uri.to_owned())
}

fn parse_unsubscribe_id(params: Option<&Value>) -> Result<String, JsonRpcError> {
    let Some(obj) = params.and_then(Value::as_object) else {
        return Err(JsonRpcError::invalid_params(
            "`resources/unsubscribe` requires a JSON object `params`",
        ));
    };
    let id = obj
        .get("subscription_id")
        .or_else(|| obj.get("uri"))
        .and_then(Value::as_str);
    match id {
        Some(val) if !val.trim().is_empty() => Ok(val.to_owned()),
        _ => Err(JsonRpcError::invalid_params(
            "`resources/unsubscribe` requires non-empty string parameter `subscription_id` or `uri`",
        )),
    }
}

fn encode_subscription(sub: &super::McpResourceSubscription) -> Value {
    json!({
        "subscription_id": sub.subscription_id,
        "resource_uri": sub.resource_uri,
        "paused_for_human": sub.paused_for_human,
    })
}

fn encode_tool_outcome(outcome: &McpToolOutcome) -> Value {
    match outcome {
        McpToolOutcome::Complete(resp) => {
            let mut payload = resp.payload.clone();
            redact_json_value(&mut payload);
            let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
            json!({
                "outcome": "complete",
                "isError": !resp.success,
                "content": [{ "type": "text", "text": text }],
                "structuredContent": payload,
            })
        }
        McpToolOutcome::InputRequired {
            ticket,
            input_requests,
        } => {
            let mut ticket_val = serde_json::to_value(ticket).unwrap_or_else(|_| json!({}));
            redact_json_value(&mut ticket_val);
            let mut requests_val =
                serde_json::to_value(input_requests).unwrap_or_else(|_| json!([]));
            redact_json_value(&mut requests_val);
            let notice = redact_sensitive_text(&ticket.local_ui_notice);
            json!({
                "outcome": "input_required",
                "waitingForHuman": true,
                "isError": false,
                "ticket": ticket_val,
                "inputRequests": requests_val,
                "content": [{ "type": "text", "text": notice }],
            })
        }
        McpToolOutcome::WaitingForHumanFallback { ticket } => {
            let mut ticket_val = serde_json::to_value(ticket).unwrap_or_else(|_| json!({}));
            redact_json_value(&mut ticket_val);
            let notice = redact_sensitive_text(&ticket.local_ui_notice);
            json!({
                "outcome": "waiting_for_human_fallback",
                "waitingForHuman": true,
                "isError": false,
                "ticket": ticket_val,
                "content": [{ "type": "text", "text": notice }],
            })
        }
    }
}

/// Recursively redacts credentials, bearer tokens, URL userinfo, and sensitive JSON fields.
pub(crate) fn redact_json_value(value: &mut Value) {
    match value {
        Value::String(s) => {
            *s = redact_sensitive_text(s);
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if is_sensitive_json_key(key) && val.is_string() {
                    *val = Value::String("[REDACTED]".to_owned());
                } else {
                    redact_json_value(val);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn is_sensitive_json_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "secret"
            | "client_secret"
            | "api_key"
            | "apikey"
            | "access_token"
            | "refresh_token"
            | "auth_token"
            | "id_token"
            | "session_token"
            | "authorization"
            | "cookie"
            | "set-cookie"
            | "private_key"
            | "token"
    )
}

use super::tool_catalog::mcp_tool_catalog;

fn build_tools_list_result() -> Value {
    json!({
        "tools": mcp_tool_catalog(),
    })
}
