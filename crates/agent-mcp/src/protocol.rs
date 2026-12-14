use browser_core::{CoreError, HandoffReason, TabId};
use file_normalizer::NormalizedBundle;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use web_engine::{EngineError, SemanticDiff, SetOfMarkOverlay};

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
