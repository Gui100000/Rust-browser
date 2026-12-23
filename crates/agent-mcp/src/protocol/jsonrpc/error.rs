//! JSON-RPC 2.0 and MCP server error codes and redacted error envelopes.

use browser_core::CoreError;
use browser_core::action_log::redact_action_log_text_cow;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::protocol::AgentError;
use crate::protocol::jsonrpc_resources::redact_json_value;
use crate::session_handoff::SessionHandoffError;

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
            message: redact_action_log_text_cow(message.as_ref()).into_owned(),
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
