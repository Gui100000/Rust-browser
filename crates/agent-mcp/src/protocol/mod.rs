//! Protocol error types, message envelopes, and trait boundaries for MCP, CDP, and grounding.

mod cdp;
mod grounding;
mod jsonrpc;
mod jsonrpc_parse;
pub(crate) mod jsonrpc_resources;
mod mcp;
mod mcp_builders;
mod subscription;
mod sync_adapter;
#[cfg(test)]
mod tests;
mod tool_catalog;

use browser_core::{CoreError, TrustLevel};
use thiserror::Error;
use web_engine::EngineError;

use crate::multi_agent_bridge::BridgeError;
use crate::rollback::RollbackError;
use crate::session_handoff::SessionHandoffError;

pub use cdp::{AsyncCdpBridge, CdpBridge, CdpCommand, CdpResponse};
pub use grounding::{
    AsyncGroundingEndpoint, AttributedGroundingRequest, GroundingEndpoint, GroundingRequest,
    GroundingResponse,
};
pub use jsonrpc::{
    DEFAULT_MAX_JSONRPC_FRAME_BYTES, JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JsonRpcError,
    JsonRpcId, JsonRpcNotification, JsonRpcRequest, JsonRpcResponse,
    MCP_ERR_CIRCUIT_BREAKER_TRIPPED, MCP_ERR_HUMAN_APPROVAL_REQUIRED, MCP_ERR_POLICY_BLOCKED,
    MCP_ERR_TAINT_DENIED, MCP_ERR_ZERO_TOKEN_SLEEP, MCP_PROTOCOL_VERSION, McpElicitationCapability,
    McpJsonRpcDispatcher, McpResourcesCapability, McpServerCapabilities, McpServerInfo,
    McpSubscriptionsCapability, McpToolDefinition, McpToolsCapability,
};
pub use mcp::{
    AsyncMcpServerInterface, ClientCapabilities, HandoffResolutionReceipt, HandoffTicket,
    InputRequestDescriptor, InputRequestMode, McpElicitationRequest, McpResourceSubscription,
    McpServerInterface, McpToolCall, McpToolOutcome, McpToolResponse,
};
pub use subscription::{SubscriptionEvent, SubscriptionEventKind, SubscriptionFilter};
pub use sync_adapter::SyncOrchestratorAsyncAdapter;
pub use tool_catalog::mcp_tool_catalog;

pub(crate) use jsonrpc_resources::redact_json_value;

pub(super) const fn default_untrusted_trust_level() -> TrustLevel {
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

    /// Action checkpoint rollback or restore error.
    #[error("rollback error: {0}")]
    Rollback(#[from] RollbackError),

    /// Multi-agent collaboration bridge error (taint escalation, privilege boundary, circuit breaker, or inspection policy).
    #[error("multi-agent bridge error: {0}")]
    Bridge(#[from] BridgeError),

    /// Browser-hosted session handoff workspace validation or taint-monotonicity error.
    #[error("session handoff error: {0}")]
    SessionHandoff(#[from] SessionHandoffError),

    /// Malformed protocol request, unsupported method, or invalid subscription URI.
    #[error("protocol error: {0}")]
    Protocol(String),
}

/// Hard upper bound (in seconds) for bounded handoff wait intervals (`<= 25s`),
/// staying well below the standard 60-second MCP client request timeout.
pub const MAX_HANDOFF_WAIT_CAP_SECS: u64 = 25;
