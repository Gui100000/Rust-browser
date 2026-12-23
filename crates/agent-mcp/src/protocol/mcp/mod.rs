//! Core MCP `2026-07-28` protocol types, [`McpToolCall`] builders, and server trait boundaries.

mod handoff;
mod server;
mod tool_call;
mod tool_call_builders;

pub use handoff::{
    ClientCapabilities, HandoffResolutionReceipt, HandoffTicket, InputRequestDescriptor,
    InputRequestMode, McpElicitationRequest, McpResourceSubscription, McpToolOutcome,
};
pub use server::{AsyncMcpServerInterface, McpServerInterface};
pub use tool_call::{McpToolCall, McpToolResponse};
