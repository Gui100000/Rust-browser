use browser_core::{CoreError, HandoffReason, TabId, TrustLevel};
use file_normalizer::NormalizedBundle;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use web_engine::{EngineError, SemanticDiff, SetOfMarkOverlay};

const fn default_untrusted_trust_level() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

/// Errors produced by MCP, CDP, or headless grounding orchestration.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AgentError {
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("web engine error: {0}")]
    Engine(#[from] EngineError),

    #[error("emissions suspended under Zero-Token Sleep while waiting for human")]
    ZeroTokenSleepActive,

    #[error("circuit breaker tripped after repeated non-mutating actions")]
    CircuitBreakerTripped,

    #[error("action denied by taint firewall: {0}")]
    TaintDenied(String),

    #[error("human approval required by taint firewall: {0}")]
    HumanApprovalRequired(String),

    #[error("navigation blocked by policy: {0}")]
    NavigationBlocked(String),

    #[error("lifecycle hook blocked action: {0}")]
    HookBlocked(String),

    #[error("protocol error: {0}")]
    Protocol(String),
}

/// MCP Elicitation request emitted when the browser transitions into `WaitingForHuman`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpElicitationRequest {
    pub tab_id: TabId,
    pub reason: HandoffReason,
    pub prompt: String,
}

/// MCP Resource Subscription descriptor for semantic diff updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpResourceSubscription {
    pub subscription_id: String,
    pub resource_uri: String,
    pub paused_for_human: bool,
}

/// Inbound MCP tool invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolCall {
    pub tool_name: String,
    pub arguments: serde_json::Value,
    #[serde(default = "default_untrusted_trust_level")]
    pub trust: TrustLevel,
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
    pub success: bool,
    pub payload: serde_json::Value,
}

/// Trait boundary for `rmcp` v2.2+ MCP server integration (Elicitation + Subscriptions).
pub trait McpServerInterface: Send + Sync {
    fn handle_tool_call(&mut self, call: McpToolCall) -> Result<McpToolResponse, AgentError>;
    fn subscribe_resource(&mut self, resource_uri: &str) -> Result<McpResourceSubscription, AgentError>;
    fn unsubscribe_resource(&mut self, subscription_id: &str) -> Result<bool, AgentError>;
    fn pending_elicitation(&self) -> Option<&McpElicitationRequest>;
}

/// Chrome DevTools Protocol (CDP) command envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpCommand {
    pub id: u64,
    pub method: String,
    pub params: serde_json::Value,
    #[serde(default = "default_untrusted_trust_level")]
    pub trust: TrustLevel,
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
    pub id: u64,
    pub result: serde_json::Value,
}

/// Trait boundary for CDP compatibility bridge.
pub trait CdpBridge: Send + Sync {
    fn dispatch_cdp(&mut self, command: CdpCommand) -> Result<CdpResponse, AgentError>;
}

/// Request sent to the headless LLM web grounding endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroundingRequest {
    pub url: String,
    pub include_set_of_mark: bool,
    pub viewport_width: u32,
    pub viewport_height: u32,
    #[serde(default = "default_untrusted_trust_level")]
    pub trust: TrustLevel,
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
    pub url: String,
    pub semantic_diff: SemanticDiff,
    pub set_of_mark: Option<SetOfMarkOverlay>,
    pub normalized_bundle: Option<NormalizedBundle>,
}

/// Trait boundary for headless LLM web grounding endpoints.
pub trait GroundingEndpoint: Send + Sync {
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
}
