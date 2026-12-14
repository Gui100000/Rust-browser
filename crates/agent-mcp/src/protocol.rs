//! Protocol error types, message envelopes, and trait boundaries for MCP, CDP, and grounding.

use browser_core::{CoreError, HandoffReason, TabId, TrustLevel};
use file_normalizer::NormalizedBundle;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use web_engine::{CompatibilityDiagnostic, EngineError, SemanticDiff, SetOfMarkOverlay};

const fn default_untrusted_trust_level() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

/// Errors produced by MCP, CDP, or headless grounding orchestration.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// Propagated domain or session error from `browser-core`.
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    /// Propagated rendering or navigation error from `web-engine`.
    #[error("web engine error: {0}")]
    Engine(#[from] EngineError),

    /// Outbound agent updates are suspended under Zero-Token Sleep while awaiting human action.
    #[error("emissions suspended under Zero-Token Sleep while waiting for human")]
    ZeroTokenSleepActive,

    /// Anti-loop circuit breaker tripped after consecutive non-mutating actions.
    #[error("circuit breaker tripped after repeated non-mutating actions")]
    CircuitBreakerTripped,

    /// Action was denied unconditionally by the taint firewall.
    #[error("action denied by taint firewall: {0}")]
    TaintDenied(String),

    /// Action was paused pending explicit human approval.
    #[error("human approval required by taint firewall: {0}")]
    HumanApprovalRequired(String),

    /// Target URL violated the configured [`browser_core::NavigationPolicy`].
    #[error("navigation blocked by policy: {0}")]
    NavigationBlocked(String),

    /// Target URL or normalized document was blocked by a publisher rights/TDM opt-out
    /// (`robots.txt`, `tdmrep.json`, `X-Robots-Tag`, `TDM-Reservation`, or `<meta>` directives).
    #[error("automated ingestion blocked by rights policy: {reason}")]
    RightsOptOutBlocked {
        /// Human-readable reason explaining which rights or TDM opt-out rule blocked the action.
        reason: String,
    },

    /// A registered [`browser_core::LifecycleHook`] blocked the action.
    #[error("lifecycle hook blocked action: {0}")]
    HookBlocked(String),

    /// Malformed protocol request, unsupported method, or invalid subscription URI.
    #[error("protocol error: {0}")]
    Protocol(String),
}

/// MCP Elicitation request emitted when the browser transitions into `WaitingForHuman`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpElicitationRequest {
    /// Tab that triggered the human-intervention pause.
    pub tab_id: TabId,
    /// Structured reason for pausing autonomous execution.
    pub reason: HandoffReason,
    /// Human-readable prompt explaining what action is requested from the operator.
    pub prompt: String,
}

/// MCP Resource Subscription descriptor for semantic diff updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpResourceSubscription {
    /// Unique identifier assigned to the active subscription.
    pub subscription_id: String,
    /// Validated `browser://` resource URI being observed.
    pub resource_uri: String,
    /// Whether diff notifications are currently suspended under Zero-Token Sleep or human GUI mode.
    pub paused_for_human: bool,
}

/// Inbound MCP tool invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolCall {
    /// Name of the MCP tool to invoke (e.g., `"navigate"`, `"get_semantic_diff"`, `"noop_probe"`).
    pub tool_name: String,
    /// JSON arguments object passed to the tool handler.
    pub arguments: serde_json::Value,
    /// Data provenance trust level; deserializes fail-closed to [`TrustLevel::UntrustedWebContent`].
    #[serde(default = "default_untrusted_trust_level")]
    pub trust: TrustLevel,
    /// Optional target [`TabId`]; defaults to the orchestrator's active tab when `None`.
    #[serde(default)]
    pub tab_id: Option<TabId>,
}

impl McpToolCall {
    /// Creates an MCP `navigate` tool call targeting `url`.
    #[must_use]
    pub fn navigate(url: impl Into<String>, trust: TrustLevel) -> Self {
        Self {
            tool_name: "navigate".to_owned(),
            arguments: serde_json::json!({ "url": url.into() }),
            trust,
            tab_id: None,
        }
    }

    /// Creates an MCP `noop_probe` tool call.
    #[must_use]
    pub fn noop_probe(trust: TrustLevel) -> Self {
        Self {
            tool_name: "noop_probe".to_owned(),
            arguments: serde_json::json!({}),
            trust,
            tab_id: None,
        }
    }

    /// Targets this MCP tool call at a specific registered [`TabId`].
    #[must_use]
    pub const fn with_tab_id(mut self, tab_id: TabId) -> Self {
        self.tab_id = Some(tab_id);
        self
    }
}

/// Outbound MCP tool response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolResponse {
    /// Whether the tool invocation completed successfully.
    pub success: bool,
    /// Structured JSON payload returned to the MCP client.
    pub payload: serde_json::Value,
}

/// Trait boundary for `rmcp` v2.2+ MCP server integration (Elicitation + Subscriptions).
pub trait McpServerInterface: Send + Sync {
    /// Dispatches an inbound [`McpToolCall`] after enforcing Zero-Token Sleep, navigation policy,
    /// taint firewall rules, lifecycle hooks, and the anti-loop circuit breaker.
    fn handle_tool_call(&mut self, call: McpToolCall) -> Result<McpToolResponse, AgentError>;
    /// Registers a bounded `browser://` resource subscription for semantic diff notifications.
    fn subscribe_resource(&mut self, resource_uri: &str) -> Result<McpResourceSubscription, AgentError>;
    /// Removes an active subscription by ID, returning `true` if a subscription was removed.
    fn unsubscribe_resource(&mut self, subscription_id: &str) -> Result<bool, AgentError>;
    /// Returns the currently pending [`McpElicitationRequest`] while paused for human review, if any.
    fn pending_elicitation(&self) -> Option<&McpElicitationRequest>;
}

/// Chrome DevTools Protocol (CDP) command envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpCommand {
    /// Client-supplied JSON-RPC request identifier echoed in [`CdpResponse::id`].
    pub id: u64,
    /// CDP domain and method name (e.g., `"Page.navigate"`, `"DOM.getDocument"`).
    pub method: String,
    /// JSON parameter object for the CDP method.
    pub params: serde_json::Value,
    /// Data provenance trust level; deserializes fail-closed to [`TrustLevel::UntrustedWebContent`].
    #[serde(default = "default_untrusted_trust_level")]
    pub trust: TrustLevel,
    /// Optional target [`TabId`]; defaults to the orchestrator's active tab when `None`.
    #[serde(default)]
    pub tab_id: Option<TabId>,
}

impl CdpCommand {
    /// Targets this CDP command at a specific registered [`TabId`].
    #[must_use]
    pub const fn with_tab_id(mut self, tab_id: TabId) -> Self {
        self.tab_id = Some(tab_id);
        self
    }
}

/// Chrome DevTools Protocol (CDP) response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpResponse {
    /// Request identifier echoed from [`CdpCommand::id`].
    pub id: u64,
    /// JSON result object returned by the CDP handler.
    pub result: serde_json::Value,
}

/// Trait boundary for CDP compatibility bridge.
pub trait CdpBridge: Send + Sync {
    /// Dispatches a [`CdpCommand`] through the shared-state orchestrator safety pipeline.
    fn dispatch_cdp(&mut self, command: CdpCommand) -> Result<CdpResponse, AgentError>;
}

/// Request sent to the headless LLM web grounding endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroundingRequest {
    /// Target URL to navigate to and ground.
    pub url: String,
    /// Whether to include a [`SetOfMarkOverlay`] alongside the semantic diff.
    pub include_set_of_mark: bool,
    /// Requested logical viewport width in pixels.
    pub viewport_width: u32,
    /// Requested logical viewport height in pixels.
    pub viewport_height: u32,
    /// Data provenance trust level; deserializes fail-closed to [`TrustLevel::UntrustedWebContent`].
    #[serde(default = "default_untrusted_trust_level")]
    pub trust: TrustLevel,
    /// Optional target [`TabId`]; defaults to the orchestrator's active tab when `None`.
    #[serde(default)]
    pub tab_id: Option<TabId>,
}

impl GroundingRequest {
    /// Targets this grounding request at a specific registered [`TabId`].
    #[must_use]
    pub const fn with_tab_id(mut self, tab_id: TabId) -> Self {
        self.tab_id = Some(tab_id);
        self
    }
}

/// Response returned by the headless LLM web grounding endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroundingResponse {
    /// Final resolved URL after navigation.
    pub url: String,
    /// Incremental or origin-reset [`SemanticDiff`] of the page's semantic graph.
    pub semantic_diff: SemanticDiff,
    /// Optional [`SetOfMarkOverlay`] interactive element overlay when requested.
    pub set_of_mark: Option<SetOfMarkOverlay>,
    /// Optional 4-channel [`NormalizedBundle`] produced from the extracted page text.
    pub normalized_bundle: Option<NormalizedBundle>,
    /// Structured web platform compatibility diagnostics emitted by the engine for this page.
    #[serde(default)]
    pub compatibility_diagnostics: Vec<CompatibilityDiagnostic>,
}

/// Trait boundary for headless LLM web grounding endpoints.
pub trait GroundingEndpoint: Send + Sync {
    /// Navigates, extracts semantic diffs, and optionally computes Set-of-Mark and 4-channel normalization.
    fn ground(&mut self, request: GroundingRequest) -> Result<GroundingResponse, AgentError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_messages_default_fail_closed_to_untrusted_web_content() {
        let mcp: McpToolCall = serde_json::from_str(
            r#"{"tool_name":"navigate","arguments":{"url":"https://example.org"}}"#,
        )
        .expect("McpToolCall without trust should deserialize");
        assert_eq!(mcp.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(mcp.tab_id, None);

        let cdp: CdpCommand = serde_json::from_str(
            r#"{"id":1,"method":"Page.navigate","params":{"url":"https://example.org"}}"#,
        )
        .expect("CdpCommand without trust should deserialize");
        assert_eq!(cdp.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(cdp.tab_id, None);

        let ground: GroundingRequest = serde_json::from_str(
            r#"{"url":"https://example.org","include_set_of_mark":false,"viewport_width":800,"viewport_height":600}"#,
        )
        .expect("GroundingRequest without trust should deserialize");
        assert_eq!(ground.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(ground.tab_id, None);

        let targeted: GroundingRequest = serde_json::from_str(
            r#"{"url":"https://example.org","include_set_of_mark":false,"viewport_width":800,"viewport_height":600,"tab_id":2}"#,
        )
        .expect("GroundingRequest with tab_id should deserialize");
        assert_eq!(targeted.tab_id, Some(TabId(2)));
    }

    #[test]
    fn protocol_messages_reject_unrecognized_trust_labels() {
        let mcp_err = serde_json::from_str::<McpToolCall>(
            r#"{"tool_name":"navigate","arguments":{},"trust":"superuser"}"#,
        );
        assert!(mcp_err.is_err());

        let cdp_err = serde_json::from_str::<CdpCommand>(
            r#"{"id":1,"method":"Page.navigate","params":{},"trust":"admin"}"#,
        );
        assert!(cdp_err.is_err());

        let ground_err = serde_json::from_str::<GroundingRequest>(
            r#"{"url":"https://example.org","include_set_of_mark":false,"viewport_width":800,"viewport_height":600,"trust":"root"}"#,
        );
        assert!(ground_err.is_err());
    }

    #[test]
    fn grounding_response_defaults_compatibility_diagnostics_when_omitted() {
        let legacy_json = r#"{
            "url": "https://example.org",
            "semantic_diff": {
                "previous_root_hash": 0,
                "current_root_hash": 42,
                "added": [],
                "modified": [],
                "removed": []
            },
            "set_of_mark": null,
            "normalized_bundle": null
        }"#;
        let parsed: GroundingResponse = serde_json::from_str(legacy_json)
            .expect("legacy GroundingResponse JSON without compatibility_diagnostics must deserialize");
        assert_eq!(parsed.url, "https://example.org");
        assert!(parsed.compatibility_diagnostics.is_empty());
    }
}
