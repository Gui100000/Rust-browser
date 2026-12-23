//! JSON-RPC 2.0 wire envelopes: identifiers, requests, notifications, and responses.

use browser_core::action_log::redact_action_log_text_cow;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::protocol::jsonrpc_resources::redact_json_value;

use super::error::JsonRpcError;

/// Hard default DoS frame-size cap (2 MiB) enforced before JSON deserialization.
pub const DEFAULT_MAX_JSONRPC_FRAME_BYTES: usize = 2 * 1024 * 1024;

pub(in crate::protocol) const JSONRPC_VERSION: &str = "2.0";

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
            method: redact_action_log_text_cow(&method.into()).into_owned(),
            params: redacted_params,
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
        Self::ok_pre_redacted(id, result)
    }

    /// Creates a successful JSON-RPC 2.0 response whose `result` has already been
    /// structurally redacted before string serialization (e.g. `resources/read` or
    /// `legacy_dual_text_content` `tools/call` envelopes).
    #[must_use]
    pub(crate) fn ok_pre_redacted(id: JsonRpcId, result: Value) -> Self {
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
