//! Bounded JSON-RPC 2.0 frame parsing, `initialize` parameter parsing, and
//! pre-redacted tool outcome encoding helpers for [`super::McpJsonRpcDispatcher`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde_json::Value;

use super::jsonrpc::{JSONRPC_VERSION, JsonRpcError, JsonRpcId, JsonRpcRequest, JsonRpcResponse};
use super::jsonrpc_resources::encode_tool_outcome;
use super::{ClientCapabilities, McpToolOutcome};

/// Enforces `max_frame_bytes` before JSON parsing, parses a raw JSON-RPC 2.0 frame,
/// and validates its `jsonrpc`, `id`, `method`, and `params` fields.
pub(super) fn parse_and_validate_jsonrpc_frame(
    raw: &str,
    max_frame_bytes: usize,
) -> Result<JsonRpcRequest, Box<JsonRpcResponse>> {
    if raw.len() > max_frame_bytes {
        return Err(Box::new(JsonRpcResponse::err(
            JsonRpcId::Null,
            JsonRpcError::invalid_request(format!(
                "frame size {} bytes exceeds maximum allowed {} bytes",
                raw.len(),
                max_frame_bytes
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

/// Parses optional `initialize` request parameters into [`ClientCapabilities`].
pub(super) fn parse_initialize_params(
    params: Option<&Value>,
) -> Result<ClientCapabilities, JsonRpcError> {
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
        .or_else(|| {
            caps.get("inputRequired")
                .map(|v| matches!(v, Value::Bool(true) | Value::Object(_)))
        })
        .or_else(|| {
            caps.get("experimental")
                .and_then(Value::as_object)
                .and_then(|exp| exp.get("inputRequired"))
                .map(|v| matches!(v, Value::Bool(true) | Value::Object(_)))
        })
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

/// Encodes an [`McpToolOutcome`] into a redacted [`JsonRpcResponse`].
pub(super) fn encode_tool_outcome_response(
    id: JsonRpcId,
    outcome: &McpToolOutcome,
    legacy_dual_text_content: bool,
) -> JsonRpcResponse {
    let encoded = encode_tool_outcome(outcome, legacy_dual_text_content);
    if legacy_dual_text_content && matches!(outcome, McpToolOutcome::Complete(_)) {
        JsonRpcResponse::ok_pre_redacted(id, encoded)
    } else {
        JsonRpcResponse::ok(id, encoded)
    }
}
