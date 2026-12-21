//! Object-safe [`OrchestratorHost`] trait bridging loopback MCP HTTP, CDP, and `rmcp`
//! transports to shared orchestrator owners (`SharedStateOrchestrator` or `BrowserAppSession`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::sync::{Arc, Mutex};

use browser_core::{TabId, TrustLevel};
use serde_json::json;
use web_engine::WebEngineBackend;

use crate::governance_core::{SubscriptionEventNotifier, TabTargetSnapshot};
use crate::handoff_gate::HandoffWaitGate;
use crate::orchestrator::SharedStateOrchestrator;
use crate::protocol::{
    AgentError, CdpBridge, CdpCommand, CdpResponse, JsonRpcRequest, JsonRpcResponse,
    McpJsonRpcDispatcher, SubscriptionEvent, SubscriptionFilter,
};

/// Object-safe host boundary allowing live loopback MCP HTTP, `rmcp`, and CDP servers to
/// dispatch against any shared orchestrator owner (such as a detached
/// `Arc<Mutex<SharedStateOrchestrator<E>>>` or a full `BrowserApp` session wrapper).
///
/// Implementations must acquire any internal mutex only for the synchronous
/// dispatch and reconciliation step and never hold locks across blocking socket I/O or `.await`.
pub trait OrchestratorHost: Send + Sync {
    /// Dispatches a raw JSON-RPC 2.0 MCP request frame using `dispatcher`.
    ///
    /// Returns `None` if the underlying host state is unavailable (for example,
    /// due to a poisoned mutex).
    fn dispatch_mcp_json_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        raw_body: &str,
    ) -> Option<Option<JsonRpcResponse>>;

    /// Dispatches an already-parsed and validated JSON-RPC 2.0 MCP request using `dispatcher`,
    /// avoiding a second JSON parse inside host locks.
    ///
    /// Defaults to encoding `req` back to JSON and delegating to
    /// [`Self::dispatch_mcp_json_sync`] for custom host implementations that only implement the
    /// raw-JSON method.
    fn dispatch_mcp_request_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        req: JsonRpcRequest,
    ) -> Option<Option<JsonRpcResponse>> {
        let encoded = serde_json::to_string(&req).ok()?;
        self.dispatch_mcp_json_sync(dispatcher, &encoded)
    }

    /// Polls subscription events for `GET /mcp` SSE streams while honoring Zero-Token Sleep.
    ///
    /// Returns `Some((true, Vec::new()))` when agent updates are paused for human control,
    /// `Some((false, events))` when active, or `None` if the host state is unavailable.
    fn poll_subscription_events(
        &self,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)>;

    /// Non-destructively reads subscription events with sequence numbers strictly greater than
    /// `*cursor`, advancing `*cursor` for the caller's session without stealing events from
    /// concurrent SSE clients.
    ///
    /// Defaults to [`Self::poll_subscription_events`] for custom host implementations that do
    /// not expose a sequence-numbered log.
    fn poll_subscription_events_since(
        &self,
        _cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        self.poll_subscription_events(filter)
    }

    /// Returns the event-driven [`HandoffWaitGate`] for `tab_id` (or the active tab when `None`),
    /// allowing SSE streams and `handoff_status` waiters to park with zero polling loops and zero
    /// locks held while waiting for human handoff resolution.
    fn handoff_gate(&self, _tab_id: Option<TabId>) -> Option<Arc<HandoffWaitGate>> {
        None
    }

    /// Returns a shared handle to the event-driven [`SubscriptionEventNotifier`] so SSE streams
    /// can park on event arrival without 25 ms polling loops.
    fn subscription_event_notifier(&self) -> Option<Arc<SubscriptionEventNotifier>> {
        None
    }

    /// Returns a snapshot of live tab targets for CDP discovery (`/json/list` and
    /// `/devtools/page/{tab_id}` validation), or `None` if the host state is unavailable.
    fn tab_targets_snapshot(&self) -> Option<Vec<TabTargetSnapshot>>;

    /// Dispatches a single CDP command, returning `None` if the host state is unavailable.
    fn dispatch_cdp(&self, command: CdpCommand) -> Option<Result<CdpResponse, AgentError>>;

    /// Creates a new browser tab target through `GovernanceCore` (`Target.createTarget`) for
    /// CDP `PUT /json/new`, returning the created [`TabTargetSnapshot`].
    ///
    /// Defaults to delegating through [`Self::dispatch_cdp`] and [`Self::tab_targets_snapshot`]
    /// so custom [`OrchestratorHost`] implementations remain source-compatible.
    fn create_cdp_target(
        &self,
        url: Option<&str>,
        trust: TrustLevel,
    ) -> Option<Result<TabTargetSnapshot, AgentError>> {
        let target_url = url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("about:blank");
        let cmd = CdpCommand {
            id: 0,
            method: "Target.createTarget".to_owned(),
            params: json!({ "url": target_url }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        let resp = match self.dispatch_cdp(cmd)? {
            Ok(resp) => resp,
            Err(err) => return Some(Err(err)),
        };
        let created_id = resp
            .result
            .get("tabId")
            .and_then(serde_json::Value::as_u64)
            .map(TabId)?;
        if let Some(snapshot) = self
            .tab_targets_snapshot()
            .and_then(|tabs| tabs.into_iter().find(|t| t.tab_id == created_id))
        {
            Some(Ok(snapshot))
        } else {
            Some(Ok(TabTargetSnapshot {
                tab_id: created_id,
                url: target_url.to_owned(),
                title: String::new(),
                active: false,
            }))
        }
    }

    /// Activates an existing browser tab target through `GovernanceCore` (`Target.activateTarget`)
    /// for CDP `GET /json/activate/{id}`.
    ///
    /// Defaults to delegating through [`Self::dispatch_cdp`] so custom [`OrchestratorHost`]
    /// implementations remain source-compatible.
    fn activate_cdp_target(
        &self,
        tab_id: TabId,
        trust: TrustLevel,
    ) -> Option<Result<(), AgentError>> {
        let cmd = CdpCommand {
            id: 0,
            method: "Target.activateTarget".to_owned(),
            params: json!({ "targetId": format!("tab-{}", tab_id.0) }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        Some(self.dispatch_cdp(cmd)?.map(|_| ()))
    }

    /// Closes an existing browser tab target through `GovernanceCore` (`Target.closeTarget`) for
    /// CDP `GET /json/close/{id}`.
    ///
    /// Defaults to delegating through [`Self::dispatch_cdp`] so custom [`OrchestratorHost`]
    /// implementations remain source-compatible.
    fn close_cdp_target(&self, tab_id: TabId, trust: TrustLevel) -> Option<Result<(), AgentError>> {
        let cmd = CdpCommand {
            id: 0,
            method: "Target.closeTarget".to_owned(),
            params: json!({ "targetId": format!("tab-{}", tab_id.0) }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        Some(self.dispatch_cdp(cmd)?.map(|_| ()))
    }

    /// Requests re-attachment of a detached desktop GUI surface (`POST /control/attach`).
    ///
    /// Returns `Ok(true)` if an attach request was dispatched to a live GUI host, `Ok(false)` if
    /// no desktop GUI host is registered (headless-only run), or `Err` on dispatch failure.
    fn request_surface_attach(&self) -> Result<bool, String> {
        Ok(false)
    }

    /// Resolves a pending `WaitingForHuman` handoff or pre-authorization prompt from a loopback
    /// operator control endpoint (`POST /control/approve` or `POST /control/deny`).
    ///
    /// # Errors
    /// Returns a plain-language error if no handoff/pre-authorization is pending or the host does
    /// not support operator resolution.
    fn resolve_operator_handoff(
        &self,
        _approve: bool,
        _rationale: Option<&str>,
    ) -> Result<String, String> {
        Err("operator handoff resolution is not supported by this host".to_owned())
    }
}

impl<E: WebEngineBackend + Send + 'static> OrchestratorHost for Mutex<SharedStateOrchestrator<E>> {
    fn dispatch_mcp_json_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        raw_body: &str,
    ) -> Option<Option<JsonRpcResponse>> {
        self.lock()
            .ok()
            .map(|mut orch| dispatcher.handle_raw_json_sync(&mut *orch, raw_body))
    }

    fn dispatch_mcp_request_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        req: JsonRpcRequest,
    ) -> Option<Option<JsonRpcResponse>> {
        self.lock()
            .ok()
            .map(|mut orch| dispatcher.handle_parsed_request_sync(&mut *orch, req))
    }

    fn poll_subscription_events(
        &self,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        self.lock().ok().map(|mut orch| {
            if !orch.handoff().can_emit_agent_updates() {
                (true, Vec::new())
            } else {
                let events = orch.drain_subscription_events(filter);
                (false, events)
            }
        })
    }

    fn poll_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        self.lock().ok().map(|orch| {
            if !orch.handoff().can_emit_agent_updates() {
                (true, Vec::new())
            } else {
                let events = orch.read_subscription_events_since(cursor, filter);
                (false, events)
            }
        })
    }

    fn handoff_gate(&self, tab_id: Option<TabId>) -> Option<Arc<HandoffWaitGate>> {
        let orch = self.lock().ok()?;
        let target = tab_id.unwrap_or_else(|| orch.active_tab_id());
        orch.tab_handoff_gate(target).ok()
    }

    fn subscription_event_notifier(&self) -> Option<Arc<SubscriptionEventNotifier>> {
        let orch = self.lock().ok()?;
        Some(orch.subscription_event_notifier())
    }

    fn tab_targets_snapshot(&self) -> Option<Vec<TabTargetSnapshot>> {
        self.lock().ok().map(|orch| orch.tab_targets_snapshot())
    }

    fn dispatch_cdp(&self, command: CdpCommand) -> Option<Result<CdpResponse, AgentError>> {
        self.lock().ok().map(|mut orch| orch.dispatch_cdp(command))
    }
}

impl<E: WebEngineBackend + Send + 'static> OrchestratorHost
    for Arc<Mutex<SharedStateOrchestrator<E>>>
{
    fn dispatch_mcp_json_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        raw_body: &str,
    ) -> Option<Option<JsonRpcResponse>> {
        (**self).dispatch_mcp_json_sync(dispatcher, raw_body)
    }

    fn dispatch_mcp_request_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        req: JsonRpcRequest,
    ) -> Option<Option<JsonRpcResponse>> {
        (**self).dispatch_mcp_request_sync(dispatcher, req)
    }

    fn poll_subscription_events(
        &self,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        (**self).poll_subscription_events(filter)
    }

    fn poll_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        (**self).poll_subscription_events_since(cursor, filter)
    }

    fn handoff_gate(&self, tab_id: Option<TabId>) -> Option<Arc<HandoffWaitGate>> {
        (**self).handoff_gate(tab_id)
    }

    fn subscription_event_notifier(&self) -> Option<Arc<SubscriptionEventNotifier>> {
        (**self).subscription_event_notifier()
    }

    fn tab_targets_snapshot(&self) -> Option<Vec<TabTargetSnapshot>> {
        (**self).tab_targets_snapshot()
    }

    fn dispatch_cdp(&self, command: CdpCommand) -> Option<Result<CdpResponse, AgentError>> {
        (**self).dispatch_cdp(command)
    }

    fn create_cdp_target(
        &self,
        url: Option<&str>,
        trust: TrustLevel,
    ) -> Option<Result<TabTargetSnapshot, AgentError>> {
        (**self).create_cdp_target(url, trust)
    }

    fn activate_cdp_target(
        &self,
        tab_id: TabId,
        trust: TrustLevel,
    ) -> Option<Result<(), AgentError>> {
        (**self).activate_cdp_target(tab_id, trust)
    }

    fn close_cdp_target(&self, tab_id: TabId, trust: TrustLevel) -> Option<Result<(), AgentError>> {
        (**self).close_cdp_target(tab_id, trust)
    }
}
