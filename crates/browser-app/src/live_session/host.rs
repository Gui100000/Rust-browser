//! [`OrchestratorHost`] and MCP stdio transport dispatch for [`super::BrowserAppSession`].

use std::io::{self, BufRead, Write};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use agent_mcp::{
    AgentError, CdpCommand, CdpResponse, JsonRpcRequest, JsonRpcResponse, McpJsonRpcDispatcher,
    OrchestratorHost, StdioMcpServer, StdioTransportConfig, StdioTransportStats, SubscriptionEvent,
    SubscriptionFilter, TabTargetSnapshot, serve_stdio_with_handler,
};
use browser_core::{
    HandoffState, HumanAuthorizationDecision, HumanAuthorizationResponse, TabId, TrustLevel,
};
use browser_ui::{PreAuthDecisionCommand, PreAuthDecisionWithMessage, UiShell};
use web_engine::WebEngineBackend;

use super::BrowserAppSession;

impl BrowserAppSession {
    /// Serves JSON-RPC 2.0 / MCP `2026-07-28` messages over `reader` and `writer` backed by this
    /// shared [`BrowserAppSession`] without holding the [`crate::BrowserApp`] mutex across
    /// blocking I/O.
    ///
    /// # Errors
    /// Returns any underlying [`io::Error`] encountered while reading from `reader` or writing
    /// to `writer`.
    pub fn serve_mcp_stdio<R: BufRead, W: Write>(
        self: &Arc<Self>,
        reader: R,
        writer: W,
        config: StdioTransportConfig,
    ) -> Result<StdioTransportStats, io::Error> {
        serve_stdio_with_handler(reader, writer, config, |payload, cfg, stats| {
            let (response, waiting_for_human, should_wakeup) = {
                let Ok(mut app) = self.app.lock() else {
                    stats.errors_returned = stats.errors_returned.saturating_add(1);
                    return Some(
                        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error: session lock poisoned\"}}"
                            .to_owned(),
                    );
                };
                let frame_hash_before = app.orchestrator().engine().viewport_frame_hash();
                let mut server = StdioMcpServer::new(app.orchestrator_mut(), cfg.clone());
                let response = server.handle_json_line(payload);
                let frame_stats = server.stats();
                stats.requests_handled = stats
                    .requests_handled
                    .saturating_add(frame_stats.requests_handled);
                stats.notifications_handled = stats
                    .notifications_handled
                    .saturating_add(frame_stats.notifications_handled);
                stats.errors_returned = stats
                    .errors_returned
                    .saturating_add(frame_stats.errors_returned);
                stats.oversized_frames_rejected = stats
                    .oversized_frames_rejected
                    .saturating_add(frame_stats.oversized_frames_rejected);
                let frame_hash_after = app.orchestrator().engine().viewport_frame_hash();
                let reconciled = app.reconcile_from_orchestrator();
                let waiting = matches!(
                    app.orchestrator().handoff().state(),
                    HandoffState::WaitingForHuman { .. }
                );
                let should_wakeup = reconciled || frame_hash_after != frame_hash_before || waiting;
                (response, waiting, should_wakeup)
            };
            if should_wakeup {
                self.notify_wakeup(waiting_for_human);
            }
            response
        })
    }
}

impl OrchestratorHost for BrowserAppSession {
    fn dispatch_mcp_json_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        raw_body: &str,
    ) -> Option<Option<JsonRpcResponse>> {
        let response = self
            .async_host
            .dispatch_mcp_json_sync(dispatcher, raw_body)?;
        self.reconcile_after_async_dispatch();
        Some(response)
    }

    fn dispatch_mcp_request_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        req: JsonRpcRequest,
    ) -> Option<Option<JsonRpcResponse>> {
        let response = self.async_host.dispatch_mcp_request_sync(dispatcher, req)?;
        self.reconcile_after_async_dispatch();
        Some(response)
    }

    fn poll_subscription_events(
        &self,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        self.async_host.poll_subscription_events(filter)
    }

    fn poll_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        self.async_host
            .poll_subscription_events_since(cursor, filter)
    }

    fn handoff_gate(&self, tab_id: Option<TabId>) -> Option<Arc<agent_mcp::HandoffWaitGate>> {
        self.async_host.handoff_gate(tab_id)
    }

    fn subscription_event_notifier(&self) -> Option<Arc<agent_mcp::SubscriptionEventNotifier>> {
        self.async_host.subscription_event_notifier()
    }

    fn tab_targets_snapshot(&self) -> Option<Vec<TabTargetSnapshot>> {
        self.async_host.tab_targets_snapshot()
    }

    fn dispatch_cdp(&self, command: CdpCommand) -> Option<Result<CdpResponse, AgentError>> {
        let result = self.async_host.dispatch_cdp(command)?;
        self.reconcile_after_async_dispatch();
        Some(result)
    }

    fn request_surface_attach(&self) -> Result<bool, String> {
        let attach_cb = self
            .attach_callback
            .lock()
            .map_err(|_| "attach callback lock poisoned".to_owned())?
            .as_ref()
            .map(Arc::clone);
        let Some(callback) = attach_cb else {
            return Ok(false);
        };
        let viewport = self
            .app
            .lock()
            .map_err(|_| "browser session lock poisoned".to_owned())?
            .ui()
            .layout()
            .viewport;
        callback(viewport)?;
        Ok(true)
    }

    fn resolve_operator_handoff(
        &self,
        approve: bool,
        rationale: Option<&str>,
    ) -> Result<String, String> {
        let decision = if approve {
            PreAuthDecisionCommand::AllowOnce
        } else {
            PreAuthDecisionCommand::Deny
        };
        let default_rationale = if approve {
            "approved via loopback operator control"
        } else {
            "denied via loopback operator control"
        };
        let effective_rationale = rationale
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_rationale);
        let human_message = rationale
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let payload = PreAuthDecisionWithMessage {
            decision,
            human_message: human_message.clone(),
        };

        let async_decision = if approve {
            HumanAuthorizationDecision::AllowOnce
        } else {
            HumanAuthorizationDecision::Deny
        };
        let async_handoff_resolved = self
            .async_orchestrator
            .active_tab_id()
            .and_then(|tab_id| {
                self.async_orchestrator
                    .resolve_handoff_with_response(
                        tab_id,
                        HumanAuthorizationResponse {
                            decision: async_decision,
                            human_message: human_message.clone(),
                        },
                        None,
                    )
                    .ok()
            })
            .is_some();

        let (result_json, waiting_for_human) = {
            let mut app = self
                .app
                .lock()
                .map_err(|_| "browser session lock poisoned".to_owned())?;
            match app.handle_pre_auth_decision_with_message(
                payload,
                TrustLevel::UserDirect,
                effective_rationale,
            ) {
                Ok(outcome) => {
                    app.reconcile_from_orchestrator();
                    let waiting = matches!(
                        app.orchestrator().handoff().state(),
                        HandoffState::WaitingForHuman { .. }
                    ) || matches!(
                        self.active_async_handoff_state(),
                        HandoffState::WaitingForHuman { .. }
                    );
                    let json_payload = format!(
                        "{{\"approved\":{approve},\"decision\":\"{:?}\",\"handoff_resolved\":{},\"grant_minted\":{}}}",
                        outcome.decision,
                        outcome.handoff_receipt.is_some() || async_handoff_resolved,
                        outcome.grant.is_some(),
                    );
                    (json_payload, waiting)
                }
                Err(_) if async_handoff_resolved => {
                    let observed_epoch = self.async_orchestrator.reconciliation_epoch();
                    let snapshots = self.async_orchestrator.tab_targets_snapshot();
                    let handoff_state = self.active_async_handoff_state();
                    app.reconcile_from_snapshots(&snapshots, handoff_state);
                    self.last_reconciled_epoch
                        .fetch_max(observed_epoch, Ordering::AcqRel);
                    let waiting = matches!(handoff_state, HandoffState::WaitingForHuman { .. });
                    let json_payload = format!(
                        "{{\"approved\":{approve},\"decision\":\"{decision:?}\",\"handoff_resolved\":true,\"grant_minted\":false}}"
                    );
                    (json_payload, waiting)
                }
                Err(err) => return Err(err.to_string()),
            }
        };
        self.notify_wakeup(waiting_for_human);
        Ok(result_json)
    }
}
