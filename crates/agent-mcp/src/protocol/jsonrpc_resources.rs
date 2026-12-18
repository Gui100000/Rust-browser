//! MCP `2026-07-28` resource (`resources/list`, `resources/read`, `resources/templates/list`)
//! and `subscriptions/listen` parameter parsing, encoding, and `browser://` resource helpers.

use std::borrow::Cow;

use browser_core::action_log::redact_action_log_text_cow;
use browser_core::{ActorIdentity, CoreError, TabId, TrustLevel};
use serde_json::{Value, json};
use web_engine::SemanticGraph;

use crate::governance_core::{TabTargetSnapshot, validate_resource_uri};

use super::jsonrpc::JsonRpcError;
use super::tool_catalog::mcp_tool_catalog;
use super::{
    AgentError, McpResourceSubscription, McpToolCall, McpToolOutcome, SubscriptionEvent,
    SubscriptionEventKind, SubscriptionFilter,
};

/// Recursively redacts credentials, bearer tokens, URL userinfo, API key prefixes, JWTs,
/// and sensitive JSON fields in a single tree pass, avoiding allocations on clean leaves.
///
/// For MCP resource objects carrying `mimeType: "application/json"`, parses and redacts the
/// embedded JSON `text` field structurally before re-serializing instead of running flat-text
/// redaction over serialized JSON syntax.
pub(crate) fn redact_json_value(value: &mut Value) {
    match value {
        Value::String(s) => {
            if let Cow::Owned(redacted) = redact_action_log_text_cow(s) {
                *s = redacted;
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        Value::Object(map) => {
            let is_json_resource = map
                .get("mimeType")
                .and_then(Value::as_str)
                .is_some_and(is_application_json_mime);
            for (key, val) in map.iter_mut() {
                if is_sensitive_json_key(key) && val.is_string() {
                    if val.as_str() != Some("[REDACTED]") {
                        *val = Value::String("[REDACTED]".to_owned());
                    }
                } else if is_json_resource
                    && key == "text"
                    && let Value::String(text) = val
                {
                    if let Ok(mut parsed) = serde_json::from_str::<Value>(text) {
                        redact_json_value(&mut parsed);
                        if let Ok(serialized) = serde_json::to_string(&parsed) {
                            *text = serialized;
                        }
                    } else if let Cow::Owned(redacted) = redact_action_log_text_cow(text) {
                        *text = redacted;
                    }
                } else {
                    redact_json_value(val);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn is_application_json_mime(mime: &str) -> bool {
    mime.split(';')
        .next()
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
}

fn is_sensitive_json_key(key: &str) -> bool {
    const SENSITIVE_KEYS: &[&str] = &[
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "auth_token",
        "id_token",
        "session_token",
        "authorization",
        "cookie",
        "set-cookie",
        "private_key",
        "token",
    ];
    SENSITIVE_KEYS
        .iter()
        .any(|sensitive| key.eq_ignore_ascii_case(sensitive))
}

/// Returns the canonical MCP `2026-07-28` `browser://` resource URI templates.
pub(crate) fn default_resource_templates() -> Vec<Value> {
    vec![
        json!({
            "uriTemplate": "browser://tab/{tab_id}/semantic-graph",
            "name": "Tab Semantic Graph",
            "description": "DOM/ARIA semantic graph for the specified browser tab (suspended during Zero-Token Sleep).",
            "mimeType": "application/json",
        }),
        json!({
            "uriTemplate": "browser://session/semantic-diff/tab-{tab_id}",
            "name": "Tab Semantic Diff",
            "description": "Incremental Merkle semantic diff for the specified browser tab (suspended during Zero-Token Sleep).",
            "mimeType": "application/json",
        }),
        json!({
            "uriTemplate": "browser://session/handoff/{handoff_id}",
            "name": "Handoff Ticket Status",
            "description": "Non-secret human handoff ticket metadata for the specified handoff ID.",
            "mimeType": "application/json",
        }),
    ]
}

/// Builds the `resources` array for MCP `resources/list` from registered tab snapshots.
pub(crate) fn build_resources_list(tabs: &[TabTargetSnapshot]) -> Vec<Value> {
    let mut resources = Vec::with_capacity(1 + tabs.len().saturating_mul(2));
    resources.push(json!({
        "uri": "browser://tabs",
        "name": "Open Browser Tabs",
        "description": "List of registered browser tabs and active tab selection.",
        "mimeType": "application/json",
    }));
    for tab in tabs {
        resources.push(json!({
            "uri": format!("browser://tab/{}/semantic-graph", tab.tab_id.0),
            "name": format!("Tab {} Semantic Graph", tab.tab_id.0),
            "description": format!("Current semantic graph for tab {}", tab.tab_id.0),
            "mimeType": "application/json",
        }));
        resources.push(json!({
            "uri": format!("browser://session/semantic-diff/tab-{}", tab.tab_id.0),
            "name": format!("Tab {} Semantic Diff", tab.tab_id.0),
            "description": format!("Latest incremental semantic diff for tab {}", tab.tab_id.0),
            "mimeType": "application/json",
        }));
    }
    resources
}

/// Parses a `resources/read` `uri` parameter.
pub(crate) fn parse_read_resource_uri(params: Option<&Value>) -> Result<String, JsonRpcError> {
    let Some(obj) = params.and_then(Value::as_object) else {
        return Err(JsonRpcError::invalid_params(
            "`resources/read` requires a JSON object `params`",
        ));
    };
    let Some(uri) = obj
        .get("uri")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    else {
        return Err(JsonRpcError::invalid_params(
            "`resources/read` requires non-empty string parameter `uri`",
        ));
    };
    Ok(uri.to_owned())
}

/// Parses a `subscriptions/listen` [`SubscriptionFilter`] parameter object.
///
/// Accepts either top-level fields (`resource_uri_prefix`, `tab_id`, `event_kinds`) or a nested
/// `filter` object, and defaults to an empty filter (matching all eligible events) when omitted.
pub(crate) fn parse_subscription_filter(
    params: Option<&Value>,
) -> Result<SubscriptionFilter, JsonRpcError> {
    let Some(params) = params else {
        return Ok(SubscriptionFilter::default());
    };
    let Some(root_obj) = params.as_object() else {
        return Err(JsonRpcError::invalid_params(
            "`subscriptions/listen` params must be a JSON object",
        ));
    };
    let obj = match root_obj.get("filter") {
        Some(Value::Object(nested)) => nested,
        Some(Value::Null) | None => root_obj,
        Some(_) => {
            return Err(JsonRpcError::invalid_params(
                "`subscriptions/listen` `filter` must be a JSON object",
            ));
        }
    };

    let resource_uri_prefix = match obj
        .get("resource_uri_prefix")
        .or_else(|| obj.get("resourceUriPrefix"))
    {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(JsonRpcError::invalid_params(
                "`resource_uri_prefix` must be a string",
            ));
        }
    };

    let tab_id = match obj.get("tab_id").or_else(|| obj.get("tabId")) {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => match n.as_u64() {
            Some(id) => Some(TabId(id)),
            None => {
                return Err(JsonRpcError::invalid_params(
                    "`tab_id` must be a non-negative integer",
                ));
            }
        },
        Some(_) => {
            return Err(JsonRpcError::invalid_params(
                "`tab_id` must be a non-negative integer",
            ));
        }
    };

    let event_kinds = match obj.get("event_kinds").or_else(|| obj.get("eventKinds")) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut kinds = Vec::with_capacity(items.len());
            for item in items {
                let kind: SubscriptionEventKind =
                    serde_json::from_value(item.clone()).map_err(|_| {
                        JsonRpcError::invalid_params(
                            "`event_kinds` entries must be valid SubscriptionEventKind values",
                        )
                    })?;
                kinds.push(kind);
            }
            kinds
        }
        Some(_) => {
            return Err(JsonRpcError::invalid_params(
                "`event_kinds` must be an array",
            ));
        }
    };

    Ok(SubscriptionFilter {
        resource_uri_prefix,
        tab_id,
        event_kinds,
    })
}

/// Encodes drained [`SubscriptionEvent`] items into the `subscriptions/listen` JSON result.
///
/// Redaction is applied once at the outbound `JsonRpcResponse::ok` envelope boundary.
pub(crate) fn encode_subscription_listen_result(
    events: &[SubscriptionEvent],
    paused_for_human: bool,
) -> Value {
    let mut encoded_events = Vec::with_capacity(events.len());
    for event in events {
        let val = serde_json::to_value(event).unwrap_or_else(|_| json!({}));
        encoded_events.push(json!({
            "uri": event.resource_uri(),
            "tab_id": event.tab_id(),
            "kind": event.kind(),
            "payload": val,
        }));
    }
    json!({
        "paused_for_human": paused_for_human,
        "events": encoded_events,
    })
}

/// Encodes a JSON payload into an MCP `2026-07-28` `resources/read` content envelope.
///
/// Redacts `payload` structurally before JSON string serialization and redacts `uri`
/// so both direct `read_mcp_resource` callers and wire transports receive valid,
/// secret-redacted JSON without flat-text re-scanning corruption.
pub(crate) fn encode_resource_read_content(uri: &str, mut payload: Value) -> Value {
    redact_json_value(&mut payload);
    let safe_uri = redact_action_log_text_cow(uri);
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "contents": [{
            "uri": safe_uri.as_ref(),
            "mimeType": "application/json",
            "text": text,
        }]
    })
}

/// Parsed target of a `browser://` resource URI.
pub(crate) enum ParsedBrowserResourceUri {
    Tabs,
    TabSemanticGraph(TabId),
    TabSemanticDiff(TabId),
    HandoffTicket(String),
}

/// Validates and parses a `browser://` URI for `resources/read`.
pub(crate) fn parse_browser_resource_uri(
    uri: &str,
) -> Result<ParsedBrowserResourceUri, AgentError> {
    validate_resource_uri(uri)?;
    if uri == "browser://tabs" {
        return Ok(ParsedBrowserResourceUri::Tabs);
    }
    if let Some(rest) = uri.strip_prefix("browser://tab/")
        && let Some((id_str, suffix)) = rest.split_once('/')
        && suffix == "semantic-graph"
        && let Ok(id) = id_str.parse::<u64>()
    {
        return Ok(ParsedBrowserResourceUri::TabSemanticGraph(TabId(id)));
    }
    if let Some(id_str) = uri.strip_prefix("browser://session/semantic-diff/tab-")
        && let Ok(id) = id_str.parse::<u64>()
    {
        return Ok(ParsedBrowserResourceUri::TabSemanticDiff(TabId(id)));
    }
    if let Some(handoff_id) = uri.strip_prefix("browser://session/handoff/")
        && !handoff_id.is_empty()
        && !handoff_id.contains('/')
        && handoff_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Ok(ParsedBrowserResourceUri::HandoffTicket(
            handoff_id.to_owned(),
        ));
    }
    Err(AgentError::Protocol(format!(
        "unsupported or unknown browser resource URI: {uri}"
    )))
}

/// Encodes a [`SemanticGraph`] as a JSON summary for `resources/read`.
pub(crate) fn encode_semantic_graph_resource(tab_id: TabId, graph: &SemanticGraph) -> Value {
    let nodes: Vec<Value> = graph
        .nodes
        .values()
        .take(256)
        .map(|node| {
            json!({
                "id": node.id.0,
                "role": format!("{:?}", node.role),
                "text": &node.text,
                "children": node.children.iter().map(|c| c.0).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "tab_id": tab_id,
        "url": &graph.url,
        "title": &graph.title,
        "merkle_root_hash": graph.merkle_root_hash(),
        "node_count": graph.nodes.len(),
        "nodes": nodes,
    })
}

/// Encodes tab target snapshots as JSON for `browser://tabs`.
pub(crate) fn encode_tabs_resource(tabs: &[TabTargetSnapshot]) -> Value {
    let items: Vec<Value> = tabs
        .iter()
        .map(|tab| {
            json!({
                "tab_id": tab.tab_id.0,
                "url": &tab.url,
                "title": &tab.title,
                "active": tab.active,
            })
        })
        .collect();
    json!({ "tabs": items })
}

/// Helper to return [`CoreError::TabNotFound`] wrapped in [`AgentError::Core`].
pub(crate) fn tab_not_found_err(tab_id: TabId) -> AgentError {
    AgentError::Core(CoreError::TabNotFound(tab_id))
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

fn resolve_wire_actor(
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

/// Parses `tools/call` JSON-RPC params with fail-closed trust clamping and actor stripping.
pub(crate) fn parse_tools_call_params(
    params: Option<&Value>,
    max_trust_level: TrustLevel,
    bound_actor: Option<&ActorIdentity>,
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
    // Accept both `trust_level` and `trust` keys; validate wire `actor` syntax and strip spoofed
    // descriptors unless authorized by `bound_actor` or `UserDirect` human trust floor.
    let requested_trust = match obj.get("trust_level").or_else(|| obj.get("trust")) {
        None | Some(Value::Null) => TrustLevel::UntrustedWebContent,
        Some(val) => serde_json::from_value::<TrustLevel>(val.clone()).map_err(|_| {
            JsonRpcError::invalid_params(
                "`tools/call` parameter `trust_level` must be a valid TrustLevel",
            )
        })?,
    };
    let effective_trust = requested_trust.min(max_trust_level);

    let wire_actor = match obj.get("actor") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("human") => Some(ActorIdentity::Human),
        Some(val) => Some(
            serde_json::from_value::<ActorIdentity>(val.clone()).map_err(|_| {
                JsonRpcError::invalid_params(
                    "`tools/call` parameter `actor` must be a valid ActorIdentity",
                )
            })?,
        ),
    };
    let actor = resolve_wire_actor(bound_actor, wire_actor, effective_trust);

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
        actor,
        correlation_id,
    })
}

/// Parses `resources/subscribe` `uri` parameter.
pub(crate) fn parse_subscribe_uri(params: Option<&Value>) -> Result<String, JsonRpcError> {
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

/// Parses `resources/unsubscribe` `subscription_id` (or `uri`) parameter.
pub(crate) fn parse_unsubscribe_id(params: Option<&Value>) -> Result<String, JsonRpcError> {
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

/// Encodes an [`McpResourceSubscription`] into JSON.
pub(crate) fn encode_subscription(sub: &McpResourceSubscription) -> Value {
    json!({
        "subscription_id": sub.subscription_id,
        "resource_uri": sub.resource_uri,
        "paused_for_human": sub.paused_for_human,
    })
}

/// Encodes an [`McpToolOutcome`] into an MCP `2026-07-28` JSON-RPC result payload.
///
/// By default (`legacy_dual_text_content == false`), emits the full payload in
/// `structuredContent` and a concise deterministic summary in `content[0].text`.
/// Outbound redaction is applied once at the `JsonRpcResponse::ok` envelope boundary.
pub(crate) fn encode_tool_outcome(
    outcome: &McpToolOutcome,
    legacy_dual_text_content: bool,
) -> Value {
    match outcome {
        McpToolOutcome::Complete(resp) => {
            if legacy_dual_text_content {
                let mut payload = resp.payload.clone();
                redact_json_value(&mut payload);
                let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
                json!({
                    "outcome": "complete",
                    "isError": !resp.success,
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": payload,
                })
            } else {
                let summary = if resp.success { "ok" } else { "error" };
                json!({
                    "outcome": "complete",
                    "isError": !resp.success,
                    "content": [{ "type": "text", "text": summary }],
                    "structuredContent": resp.payload,
                })
            }
        }
        McpToolOutcome::InputRequired {
            ticket,
            input_requests,
        } => {
            let ticket_val = serde_json::to_value(ticket).unwrap_or_else(|_| json!({}));
            let requests_val = serde_json::to_value(input_requests).unwrap_or_else(|_| json!([]));
            json!({
                "outcome": "input_required",
                "waitingForHuman": true,
                "isError": false,
                "ticket": ticket_val,
                "inputRequests": requests_val,
                "content": [{ "type": "text", "text": ticket.local_ui_notice }],
            })
        }
        McpToolOutcome::WaitingForHumanFallback { ticket } => {
            let ticket_val = serde_json::to_value(ticket).unwrap_or_else(|_| json!({}));
            json!({
                "outcome": "waiting_for_human_fallback",
                "waitingForHuman": true,
                "isError": false,
                "ticket": ticket_val,
                "content": [{ "type": "text", "text": ticket.local_ui_notice }],
            })
        }
    }
}

/// Builds the `tools/list` result payload.
pub(crate) fn build_tools_list_result() -> Value {
    json!({
        "tools": mcp_tool_catalog(),
    })
}
