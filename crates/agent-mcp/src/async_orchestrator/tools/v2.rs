use browser_core::{AuditEventKind, AuditOutcome, HandoffState};
use web_engine::WebEngineFactory;

use crate::governance_core::audit_outcome_for_error;
use crate::handoff_gate::BoxFuture;
use crate::protocol::{AgentError, AsyncMcpServerInterface, McpToolCall, McpToolOutcome};

use super::super::AsyncSharedStateOrchestrator;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// MCP `2026-07-28` asynchronous tool dispatch returning a typed [`McpToolOutcome`].
    ///
    /// - Supports built-in `handoff_status` (with `wait_secs` strictly capped to `<= 25` seconds)
    ///   and `resume_handoff` (correlating `handoff_id` + opaque `request_state` after human
    ///   completion and returning the post-handoff semantic diff tagged untrusted).
    /// - Never blocks on server-to-client `elicit` calls: when [`HandoffState::WaitingForHuman`]
    ///   is active or triggered (circuit breaker trip, taint `HumanApprovalRequired`, hook
    ///   escalation, or active handoff), immediately returns [`McpToolOutcome::InputRequired`]
    ///   (if `supports_input_required == true`) or [`McpToolOutcome::WaitingForHumanFallback`]
    ///   (for minimal clients).
    pub fn call_tool_v2(
        &self,
        call: McpToolCall,
    ) -> BoxFuture<'_, Result<McpToolOutcome, AgentError>> {
        Box::pin(async move {
            let actor = call.effective_actor();
            let trust = call.trust;
            let correlation_id = call.correlation_id.clone();
            let tool_name = call.tool_name.clone();
            let requested_tab = call.tab_id;

            match call.tool_name.as_str() {
                "handoff_status" => {
                    #[cfg(feature = "rmcp-transport")]
                    if tokio::runtime::Handle::try_current().is_ok()
                        && let Ok(wait_secs) =
                            crate::governance_core::parse_capped_wait_secs(&call.arguments)
                        && wait_secs > 0
                        && let Ok(session) = self.resolve_session(call.tab_id)
                        && matches!(
                            session.handoff_state(),
                            HandoffState::WaitingForHuman { .. }
                        )
                    {
                        let gate = std::sync::Arc::clone(&session.handoff_gate);
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_secs(wait_secs),
                            gate.wait_until_resumed(),
                        )
                        .await;
                    }
                    let result = self.resolve_session(call.tab_id).and_then(|session| {
                        let target_tab = session.tab_id;
                        let is_waiting = matches!(
                            session.handoff_state(),
                            HandoffState::WaitingForHuman { .. }
                        );
                        self.read_core().handle_handoff_status(
                            target_tab,
                            is_waiting,
                            &call.arguments,
                        )
                    });
                    let outcome = match &result {
                        Ok(_) => AuditOutcome::Allowed,
                        Err(err) => audit_outcome_for_error(err),
                    };
                    let audit_tab = requested_tab.or_else(|| self.active_tab_id());
                    let active_mode = self.mode_for_tab(audit_tab);
                    self.services.record_browser_action(
                        "mcp",
                        &actor,
                        active_mode,
                        trust,
                        audit_tab,
                        "handoff_status",
                        None,
                        "mcp v2 tool `handoff_status`",
                        correlation_id.as_deref(),
                        result.as_ref().err(),
                    );
                    self.services.record_audit(
                        actor,
                        trust,
                        correlation_id.as_deref(),
                        audit_tab,
                        AuditEventKind::McpToolCall,
                        outcome,
                        "mcp v2 tool `handoff_status`",
                    );
                    return result;
                }
                "resume_handoff" => {
                    let ticket_tab = call
                        .arguments
                        .get("handoff_id")
                        .and_then(serde_json::Value::as_str)
                        .and_then(|id| self.read_core().handoff_tab_id(id));
                    let session_opt = ticket_tab
                        .and_then(|tid| self.tab_session(tid).ok())
                        .or_else(|| self.resolve_session(call.tab_id).ok());
                    let (is_waiting, can_emit) = session_opt.as_ref().map_or((false, true), |s| {
                        let st = s.lock_state();
                        (
                            matches!(st.handoff.state(), HandoffState::WaitingForHuman { .. }),
                            st.handoff.can_emit_agent_updates(),
                        )
                    });
                    let result = self.write_core().handle_resume_handoff(
                        is_waiting,
                        can_emit,
                        &call.arguments,
                    );
                    let audit_tab = requested_tab.or_else(|| self.active_tab_id());
                    let active_mode = self.mode_for_tab(audit_tab);
                    let outcome = match &result {
                        Ok(McpToolOutcome::Complete(_)) => {
                            self.services.record_browser_action(
                                "mcp",
                                &actor,
                                active_mode,
                                trust,
                                audit_tab,
                                "resume_handoff",
                                None,
                                "mcp v2 tool `resume_handoff`",
                                correlation_id.as_deref(),
                                None,
                            );
                            AuditOutcome::Allowed
                        }
                        Ok(
                            McpToolOutcome::InputRequired { .. }
                            | McpToolOutcome::WaitingForHumanFallback { .. },
                        ) => {
                            self.services.record_browser_action_waiting(
                                "mcp",
                                &actor,
                                active_mode,
                                trust,
                                audit_tab,
                                "resume_handoff",
                                None,
                                "mcp v2 tool `resume_handoff` waiting for human",
                                correlation_id.as_deref(),
                            );
                            AuditOutcome::HumanApprovalRequired
                        }
                        Err(err) => {
                            self.services.record_browser_action(
                                "mcp",
                                &actor,
                                active_mode,
                                trust,
                                audit_tab,
                                "resume_handoff",
                                None,
                                "mcp v2 tool `resume_handoff`",
                                correlation_id.as_deref(),
                                Some(err),
                            );
                            audit_outcome_for_error(err)
                        }
                    };
                    self.services.record_audit(
                        actor,
                        trust,
                        correlation_id.as_deref(),
                        audit_tab,
                        AuditEventKind::McpToolCall,
                        outcome,
                        "mcp v2 tool `resume_handoff`",
                    );
                    return result;
                }
                _ => {}
            }

            let session = match self.resolve_session(call.tab_id) {
                Ok(session) => session,
                Err(err) => {
                    let summary = format!("mcp v2 tool `{tool_name}` failed tab resolution");
                    self.services.record_browser_action(
                        "mcp",
                        &actor,
                        self.initial_mode,
                        trust,
                        requested_tab,
                        &tool_name,
                        None,
                        summary.clone(),
                        correlation_id.as_deref(),
                        Some(&err),
                    );
                    self.services.record_audit(
                        actor,
                        trust,
                        correlation_id.as_deref(),
                        requested_tab,
                        AuditEventKind::McpToolCall,
                        audit_outcome_for_error(&err),
                        summary,
                    );
                    return Err(err);
                }
            };
            let target_tab = session.tab_id;
            let is_waiting = matches!(
                session.handoff_state(),
                HandoffState::WaitingForHuman { .. }
            );

            if is_waiting {
                let ticket = self.current_or_issued_ticket_for_waiting(&session);
                let summary = format!(
                    "mcp v2 tool `{tool_name}` paused under WaitingForHuman (ticket={})",
                    ticket.handoff_id
                );
                let active_mode = self.mode_for_tab(Some(target_tab));
                self.services.record_browser_action_waiting(
                    "mcp",
                    &actor,
                    active_mode,
                    trust,
                    Some(target_tab),
                    &tool_name,
                    None,
                    summary.clone(),
                    correlation_id.as_deref(),
                );
                self.services.record_audit(
                    actor,
                    trust,
                    correlation_id.as_deref(),
                    Some(target_tab),
                    AuditEventKind::McpToolCall,
                    AuditOutcome::HumanApprovalRequired,
                    summary,
                );
                return Ok(self.read_core().build_handoff_outcome(ticket));
            }

            match self.handle_tool_call(call).await {
                Ok(response) => Ok(McpToolOutcome::Complete(response)),
                Err(AgentError::CircuitBreakerTripped | AgentError::HumanApprovalRequired(_)) => {
                    let ticket = self.current_or_issued_ticket_for_waiting(&session);
                    Ok(self.read_core().build_handoff_outcome(ticket))
                }
                Err(other) => Err(other),
            }
        })
    }
}
