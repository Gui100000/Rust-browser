use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use browser_core::{ActorIdentity, TabId};
use web_engine::WebEngineBackend;

use crate::handoff_gate::{BoxFuture, HandoffGateEvent, HandoffWaitGate};
use crate::orchestrator::SharedStateOrchestrator;

use super::{
    AgentError, AsyncCdpBridge, AsyncGroundingEndpoint, AsyncMcpServerInterface, CdpBridge,
    CdpCommand, CdpResponse, ClientCapabilities, GroundingEndpoint, GroundingRequest,
    GroundingResponse, McpElicitationRequest, McpResourceSubscription, McpServerInterface,
    McpToolCall, McpToolOutcome, McpToolResponse, SubscriptionEvent, SubscriptionFilter,
};

/// Runtime-agnostic async adapter wrapping `Arc<std::sync::Mutex<SharedStateOrchestrator<E>>>`.
///
/// Implements [`AsyncMcpServerInterface`], [`AsyncCdpBridge`], and [`AsyncGroundingEndpoint`]
/// using [`BoxFuture`] and awaits per-tab [`HandoffWaitGate`] handles without ever holding a
/// [`MutexGuard`] across an `.await` point.
///
/// # Examples
///
/// ```rust
/// use std::task::{Context, Poll, Waker};
/// use agent_mcp::{
///     AsyncMcpServerInterface, McpToolCall, SharedStateOrchestrator, SyncOrchestratorAsyncAdapter,
/// };
/// use browser_core::{ControlMode, TrustLevel};
/// use web_engine::MockWebEngine;
///
/// let adapter = SyncOrchestratorAsyncAdapter::from_orchestrator(
///     SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent),
/// );
/// let mut fut = adapter.handle_tool_call(McpToolCall::navigate(
///     "https://www.rust-lang.org",
///     TrustLevel::UserDirect,
/// ));
/// let mut cx = Context::from_waker(Waker::noop());
/// match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(Ok(resp)) => assert!(resp.success),
///     other => panic!("expected Ready(Ok(_)), got {other:?}"),
/// }
/// ```
pub struct SyncOrchestratorAsyncAdapter<E: WebEngineBackend> {
    orchestrator: Arc<Mutex<SharedStateOrchestrator<E>>>,
}

impl<E: WebEngineBackend> Clone for SyncOrchestratorAsyncAdapter<E> {
    fn clone(&self) -> Self {
        Self {
            orchestrator: Arc::clone(&self.orchestrator),
        }
    }
}

impl<E: WebEngineBackend> fmt::Debug for SyncOrchestratorAsyncAdapter<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncOrchestratorAsyncAdapter")
            .finish_non_exhaustive()
    }
}

impl<E: WebEngineBackend> SyncOrchestratorAsyncAdapter<E> {
    /// Wraps an existing `Arc<Mutex<SharedStateOrchestrator<E>>>` behind async protocol traits.
    #[must_use]
    pub const fn new(orchestrator: Arc<Mutex<SharedStateOrchestrator<E>>>) -> Self {
        Self { orchestrator }
    }

    /// Wraps a [`SharedStateOrchestrator`] in a fresh `Arc<Mutex<_>>` async adapter.
    #[must_use]
    pub fn from_orchestrator(orchestrator: SharedStateOrchestrator<E>) -> Self {
        Self::new(Arc::new(Mutex::new(orchestrator)))
    }

    /// Returns a shared reference to the underlying `Arc<Mutex<SharedStateOrchestrator<E>>>`.
    #[must_use]
    pub const fn orchestrator(&self) -> &Arc<Mutex<SharedStateOrchestrator<E>>> {
        &self.orchestrator
    }

    fn lock_orchestrator(&self) -> Result<MutexGuard<'_, SharedStateOrchestrator<E>>, AgentError> {
        self.orchestrator
            .lock()
            .map_err(|_| AgentError::Protocol("orchestrator state lock poisoned".to_owned()))
    }

    /// Retrieves the per-tab [`HandoffWaitGate`] handle for `tab_id` without holding the
    /// orchestrator mutex after returning.
    pub fn tab_handoff_gate(&self, tab_id: TabId) -> Result<Arc<HandoffWaitGate>, AgentError> {
        let guard = self.lock_orchestrator()?;
        guard.tab_handoff_gate(tab_id)
    }

    /// Awaits handoff resolution (or tab closure) for `tab_id` via its [`HandoffWaitGate`]
    /// with zero polling and without holding the orchestrator mutex across `.await`.
    pub fn wait_for_handoff_resolution(
        &self,
        tab_id: TabId,
    ) -> BoxFuture<'_, Result<HandoffGateEvent, AgentError>> {
        Box::pin(async move {
            let gate = {
                let guard = self.lock_orchestrator()?;
                guard.tab_handoff_gate(tab_id)?
            };
            Ok(gate.wait_until_resumed().await)
        })
    }

    /// Asynchronously dispatches an inbound [`McpToolCall`] using the non-blocking MCP `2026-07-28`
    /// [`McpToolOutcome`] contract.
    ///
    /// When `handoff_status` is called with `wait_secs > 0` while the target tab is suspended in
    /// `WaitingForHuman` inside an active Tokio runtime (`rmcp-transport` feature), parks
    /// asynchronously on the tab's [`HandoffWaitGate`] with zero polling and zero orchestrator
    /// mutex held across `.await`.
    pub fn call_tool_v2(
        &self,
        call: McpToolCall,
    ) -> BoxFuture<'_, Result<McpToolOutcome, AgentError>> {
        Box::pin(async move {
            #[cfg(feature = "rmcp-transport")]
            if call.tool_name == "handoff_status"
                && tokio::runtime::Handle::try_current().is_ok()
                && let Ok(wait_secs) =
                    crate::governance_core::parse_capped_wait_secs(&call.arguments)
                && wait_secs > 0
            {
                let gate_opt = {
                    let guard = self.lock_orchestrator()?;
                    if matches!(
                        guard.handoff().state(),
                        browser_core::HandoffState::WaitingForHuman { .. }
                    ) {
                        let target_tab = call.tab_id.unwrap_or_else(|| guard.active_tab_id());
                        guard.tab_handoff_gate(target_tab).ok()
                    } else {
                        None
                    }
                };
                if let Some(gate) = gate_opt {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(wait_secs),
                        gate.wait_until_resumed(),
                    )
                    .await;
                }
            }

            let mut guard = self.lock_orchestrator()?;
            guard.call_tool_v2(call)
        })
    }

    /// Updates negotiated MCP `2026-07-28` [`ClientCapabilities`] on the wrapped orchestrator.
    pub fn set_client_capabilities(
        &self,
        capabilities: ClientCapabilities,
    ) -> Result<(), AgentError> {
        let mut guard = self.lock_orchestrator()?;
        guard.set_client_capabilities(capabilities);
        Ok(())
    }

    /// Validates a [`SubscriptionFilter`] against the wrapped orchestrator.
    pub fn accepted_subscription_filter(
        &self,
        filter: &SubscriptionFilter,
    ) -> Result<(), AgentError> {
        let guard = self.lock_orchestrator()?;
        guard.accepted_subscription_filter(filter)
    }

    /// Drains queued [`SubscriptionEvent`] values matching `filter` from the wrapped orchestrator.
    pub fn drain_subscription_events(
        &self,
        filter: &SubscriptionFilter,
    ) -> Result<Vec<SubscriptionEvent>, AgentError> {
        let mut guard = self.lock_orchestrator()?;
        Ok(guard.drain_subscription_events(filter))
    }

    /// Executes a headless grounding request with explicit caller attribution and optional
    /// correlation ID on the wrapped orchestrator.
    pub fn ground_with_attribution(
        &self,
        request: GroundingRequest,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>> {
        Box::pin(async move {
            let mut guard = self.lock_orchestrator()?;
            guard.ground_with_attribution(request, actor, correlation_id)
        })
    }
}

impl<E: WebEngineBackend> AsyncMcpServerInterface for SyncOrchestratorAsyncAdapter<E> {
    fn handle_tool_call(
        &self,
        call: McpToolCall,
    ) -> BoxFuture<'_, Result<McpToolResponse, AgentError>> {
        Box::pin(async move {
            let mut guard = self.lock_orchestrator()?;
            guard.handle_tool_call(call)
        })
    }

    fn call_tool_v2(&self, call: McpToolCall) -> BoxFuture<'_, Result<McpToolOutcome, AgentError>> {
        SyncOrchestratorAsyncAdapter::call_tool_v2(self, call)
    }

    fn set_client_capabilities(
        &self,
        capabilities: ClientCapabilities,
    ) -> BoxFuture<'_, Result<(), AgentError>> {
        Box::pin(async move {
            SyncOrchestratorAsyncAdapter::set_client_capabilities(self, capabilities)
        })
    }

    fn subscribe_resource<'a>(
        &'a self,
        resource_uri: &'a str,
    ) -> BoxFuture<'a, Result<McpResourceSubscription, AgentError>> {
        Box::pin(async move {
            let mut guard = self.lock_orchestrator()?;
            guard.subscribe_resource(resource_uri)
        })
    }

    fn unsubscribe_resource<'a>(
        &'a self,
        subscription_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, AgentError>> {
        Box::pin(async move {
            let mut guard = self.lock_orchestrator()?;
            guard.unsubscribe_resource(subscription_id)
        })
    }

    fn accepted_subscription_filter<'a>(
        &'a self,
        filter: &'a SubscriptionFilter,
    ) -> BoxFuture<'a, Result<(), AgentError>> {
        Box::pin(
            async move { SyncOrchestratorAsyncAdapter::accepted_subscription_filter(self, filter) },
        )
    }

    fn drain_subscription_events<'a>(
        &'a self,
        filter: &'a SubscriptionFilter,
    ) -> BoxFuture<'a, Result<Vec<SubscriptionEvent>, AgentError>> {
        Box::pin(
            async move { SyncOrchestratorAsyncAdapter::drain_subscription_events(self, filter) },
        )
    }

    fn pending_elicitation(
        &self,
    ) -> BoxFuture<'_, Result<Option<McpElicitationRequest>, AgentError>> {
        Box::pin(async move {
            let guard = self.lock_orchestrator()?;
            Ok(guard.pending_elicitation().cloned())
        })
    }
}

impl<E: WebEngineBackend> AsyncCdpBridge for SyncOrchestratorAsyncAdapter<E> {
    fn send_command(&self, command: CdpCommand) -> BoxFuture<'_, Result<CdpResponse, AgentError>> {
        Box::pin(async move {
            let mut guard = self.lock_orchestrator()?;
            guard.dispatch_cdp(command)
        })
    }
}

impl<E: WebEngineBackend> AsyncGroundingEndpoint for SyncOrchestratorAsyncAdapter<E> {
    fn ground(
        &self,
        request: GroundingRequest,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>> {
        Box::pin(async move {
            let mut guard = self.lock_orchestrator()?;
            guard.ground(request)
        })
    }

    fn ground_with_attribution(
        &self,
        request: GroundingRequest,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>> {
        SyncOrchestratorAsyncAdapter::ground_with_attribution(self, request, actor, correlation_id)
    }
}
