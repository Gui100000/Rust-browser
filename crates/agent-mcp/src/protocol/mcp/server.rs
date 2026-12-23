//! Synchronous and runtime-agnostic async MCP server trait boundaries.

use crate::handoff_gate::BoxFuture;

use super::super::AgentError;
use super::super::jsonrpc_resources::default_resource_templates;
use super::super::subscription::{SubscriptionEvent, SubscriptionFilter};
use super::handoff::{
    ClientCapabilities, McpElicitationRequest, McpResourceSubscription, McpToolOutcome,
};
use super::tool_call::{McpToolCall, McpToolResponse};

/// Trait boundary for `rmcp` v2.2+ MCP server integration (Elicitation + Subscriptions).
pub trait McpServerInterface: Send + Sync {
    /// Dispatches an inbound [`McpToolCall`] after enforcing Zero-Token Sleep, navigation policy,
    /// taint firewall rules, lifecycle hooks, and the anti-loop circuit breaker.
    fn handle_tool_call(&mut self, call: McpToolCall) -> Result<McpToolResponse, AgentError>;
    /// Dispatches an inbound [`McpToolCall`] using the non-blocking MCP `2026-07-28`
    /// [`McpToolOutcome`] contract.
    ///
    /// By default, delegates to [`Self::handle_tool_call`] and wraps successful responses in
    /// [`McpToolOutcome::Complete`]. Implementations supporting non-blocking handoff tickets
    /// (such as [`crate::SharedStateOrchestrator`]) override this method.
    fn call_tool_v2(&mut self, call: McpToolCall) -> Result<McpToolOutcome, AgentError> {
        self.handle_tool_call(call).map(McpToolOutcome::Complete)
    }
    /// Updates negotiated MCP `2026-07-28` [`ClientCapabilities`] after an `initialize` handshake.
    ///
    /// The default implementation is a no-op for minimal servers that do not track per-session
    /// client capability negotiation.
    fn set_client_capabilities(&mut self, _capabilities: ClientCapabilities) {}
    /// Registers a bounded `browser://` resource subscription for semantic diff notifications.
    fn subscribe_resource(
        &mut self,
        resource_uri: &str,
    ) -> Result<McpResourceSubscription, AgentError>;
    /// Removes an active subscription by ID, returning `true` if a subscription was removed.
    fn unsubscribe_resource(&mut self, subscription_id: &str) -> Result<bool, AgentError>;
    /// Returns the currently pending [`McpElicitationRequest`] while paused for human review, if any.
    fn pending_elicitation(&self) -> Option<&McpElicitationRequest>;

    /// Returns whether outbound agent updates (DOM diffs, resource reads, subscription events)
    /// are currently permitted (false during Zero-Token Sleep or `HumanGui` mode).
    fn can_emit_agent_updates(&self) -> bool {
        true
    }

    /// Validates a [`SubscriptionFilter`] for MCP `2026-07-28` `subscriptions/listen`.
    fn accepted_subscription_filter(&self, _filter: &SubscriptionFilter) -> Result<(), AgentError> {
        Ok(())
    }

    /// Drains queued [`SubscriptionEvent`] values matching `filter`, suppressing all events
    /// while Zero-Token Sleep is active.
    fn drain_subscription_events(
        &mut self,
        _filter: &SubscriptionFilter,
    ) -> Result<Vec<SubscriptionEvent>, AgentError> {
        Ok(Vec::new())
    }

    /// Lists available `browser://` resource descriptors for `resources/list`.
    fn list_resources(&self) -> Vec<serde_json::Value> {
        Vec::new()
    }

    /// Lists canonical `browser://` resource URI templates for `resources/templates/list`.
    fn list_resource_templates(&self) -> Vec<serde_json::Value> {
        default_resource_templates()
    }

    /// Reads a `browser://` resource URI for `resources/read`, enforcing Zero-Token Sleep.
    fn read_resource(&mut self, resource_uri: &str) -> Result<serde_json::Value, AgentError> {
        Err(AgentError::Protocol(format!(
            "resource not found: {resource_uri}"
        )))
    }
}

/// Runtime-agnostic async trait boundary for `rmcp` v2.2+ MCP server integration.
///
/// Uses `&self` receivers and [`BoxFuture`] so implementations can wrap
/// `Arc<std::sync::Mutex<SharedStateOrchestrator<E>>>` or future per-tab actor handles without
/// introducing any async runtime dependency into `agent-mcp`.
pub trait AsyncMcpServerInterface: Send + Sync {
    /// Asynchronously dispatches an inbound [`McpToolCall`] after enforcing Zero-Token Sleep,
    /// navigation policy, taint firewall rules, lifecycle hooks, and the anti-loop circuit breaker.
    fn handle_tool_call(
        &self,
        call: McpToolCall,
    ) -> BoxFuture<'_, Result<McpToolResponse, AgentError>>;

    /// Asynchronously dispatches an inbound [`McpToolCall`] using the non-blocking MCP `2026-07-28`
    /// [`McpToolOutcome`] contract.
    ///
    /// By default, delegates to [`Self::handle_tool_call`] and wraps successful responses in
    /// [`McpToolOutcome::Complete`].
    fn call_tool_v2(&self, call: McpToolCall) -> BoxFuture<'_, Result<McpToolOutcome, AgentError>> {
        Box::pin(async move {
            self.handle_tool_call(call)
                .await
                .map(McpToolOutcome::Complete)
        })
    }

    /// Asynchronously updates negotiated MCP `2026-07-28` [`ClientCapabilities`] after an
    /// `initialize` handshake.
    fn set_client_capabilities(
        &self,
        _capabilities: ClientCapabilities,
    ) -> BoxFuture<'_, Result<(), AgentError>> {
        Box::pin(async { Ok(()) })
    }

    /// Asynchronously registers a bounded `browser://` resource subscription for semantic diff
    /// notifications.
    fn subscribe_resource<'a>(
        &'a self,
        resource_uri: &'a str,
    ) -> BoxFuture<'a, Result<McpResourceSubscription, AgentError>>;

    /// Asynchronously removes an active subscription by ID, returning `true` if removed.
    fn unsubscribe_resource<'a>(
        &'a self,
        subscription_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, AgentError>>;

    /// Asynchronously validates a [`SubscriptionFilter`] for MCP `2026-07-28`
    /// `subscriptions/listen`.
    fn accepted_subscription_filter<'a>(
        &'a self,
        _filter: &'a SubscriptionFilter,
    ) -> BoxFuture<'a, Result<(), AgentError>> {
        Box::pin(async { Ok(()) })
    }

    /// Asynchronously drains queued [`SubscriptionEvent`] values matching `filter`, suppressing
    /// events for tabs paused in Zero-Token Sleep.
    fn drain_subscription_events<'a>(
        &'a self,
        _filter: &'a SubscriptionFilter,
    ) -> BoxFuture<'a, Result<Vec<SubscriptionEvent>, AgentError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Asynchronously returns the currently pending [`McpElicitationRequest`] while paused for
    /// human review, if any.
    fn pending_elicitation(
        &self,
    ) -> BoxFuture<'_, Result<Option<McpElicitationRequest>, AgentError>>;
}
