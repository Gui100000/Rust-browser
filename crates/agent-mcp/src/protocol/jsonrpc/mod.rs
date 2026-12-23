//! Pure-Rust, zero-new-dependency JSON-RPC 2.0 wire codec and MCP `2026-07-28` dispatcher.
//!
//! Enables external MCP clients communicating over stdio or Streamable-HTTP frames to invoke
//! [`crate::orchestrator::SharedStateOrchestrator`] (synchronously) or
//! [`crate::async_orchestrator::AsyncSharedStateOrchestrator`] (runtime-agnostically
//! asynchronously) while preserving fail-closed `TaintFirewall`, Zero-Token Sleep, non-blocking
//! `HandoffTicket` elicitation, bounded frame limits, and secret redaction.

mod capabilities;
mod dispatch_async;
mod dispatch_sync;
mod dispatcher;
mod envelopes;
mod error;

pub use capabilities::{
    MCP_PROTOCOL_VERSION, McpElicitationCapability, McpResourcesCapability, McpServerCapabilities,
    McpServerInfo, McpSubscriptionsCapability, McpToolDefinition, McpToolsCapability,
};
pub use dispatcher::McpJsonRpcDispatcher;
pub(super) use envelopes::JSONRPC_VERSION;
pub use envelopes::{
    DEFAULT_MAX_JSONRPC_FRAME_BYTES, JsonRpcId, JsonRpcNotification, JsonRpcRequest,
    JsonRpcResponse,
};
pub use error::{
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JsonRpcError, MCP_ERR_CIRCUIT_BREAKER_TRIPPED,
    MCP_ERR_HUMAN_APPROVAL_REQUIRED, MCP_ERR_POLICY_BLOCKED, MCP_ERR_TAINT_DENIED,
    MCP_ERR_ZERO_TOKEN_SLEEP,
};
