//! Shared-state orchestration interfaces for MCP (`rmcp`-ready), CDP, and headless
//! LLM web grounding endpoints.
//!
//! Concrete `rmcp` transport wiring is introduced in Phase 2+; Phase 1 defines the
//! protocol traits, Zero-Token Sleep enforcement, and circuit-breaker orchestration.

pub mod orchestrator;
pub mod protocol;

pub use orchestrator::SharedStateOrchestrator;
pub use protocol::{
    AgentError, CdpBridge, CdpCommand, CdpResponse, GroundingEndpoint, GroundingRequest,
    GroundingResponse, McpElicitationRequest, McpResourceSubscription, McpServerInterface,
    McpToolCall, McpToolResponse,
};
