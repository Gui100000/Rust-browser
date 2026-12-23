//! MCP `2026-07-28` server metadata, capability advertisements, and tool catalog definitions.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Canonical MCP protocol version negotiated by [`super::McpJsonRpcDispatcher`].
pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";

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

/// Advertised MCP `2026-07-28` `subscriptions` capability object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSubscriptionsCapability {
    /// Whether `subscriptions/listen` is supported.
    pub listen: bool,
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
    /// Filtered subscription listening capabilities (`subscriptions.listen = true`).
    pub subscriptions: McpSubscriptionsCapability,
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
            subscriptions: McpSubscriptionsCapability { listen: true },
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
