//! MCP tool dispatch, engine/tab handlers, headless grounding, and protocol trait
//! implementations for [`SharedStateOrchestrator`].

mod dispatch;
mod grounding;
mod handlers;
mod traits;

use browser_core::{AuditEventKind, AuditOutcome, HandoffState, TabContextMode, TabId};
use web_engine::WebEngineBackend;
use web_engine::net::CookiePartitionKey;

use crate::governance_core::audit_outcome_for_error;
use crate::protocol::{AgentError, McpServerInterface, McpToolCall, McpToolOutcome};

use super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    fn resolve_agent_cookie_partition(&self, tab_id: TabId) -> CookiePartitionKey {
        if let Ok(Some(ctx)) = self.services.tab_context_registry.get_tab_context(tab_id) {
            if ctx.mode() == TabContextMode::UnifiedShared {
                let human_id = match self.services.active_session_id() {
                    Some(sid) if !sid.is_empty() => format!("{sid}:tab-{}", tab_id.0),
                    _ => format!("tab-{}", tab_id.0),
                };
                return CookiePartitionKey::new(human_id);
            }
            return CookiePartitionKey::new(ctx.agent_profile().oauth_cookie_partition_id.clone());
        }
        CookiePartitionKey::new(format!("agent-oauth-tab-{}", tab_id.0))
    }

    /// Dispatches an inbound [`McpToolCall`] using the non-blocking MCP `2026-07-28`
    /// [`McpToolOutcome`] contract.
    ///
    /// - Supports built-in `handoff_status` (with `wait_secs` strictly capped to `<= 25` seconds)
    ///   and `resume_handoff` (correlating `handoff_id` + opaque `request_state` after human
    ///   completion and returning the post-handoff semantic diff tagged untrusted).
    /// - Never blocks on server-to-client `elicit` calls: when [`HandoffState::WaitingForHuman`]
    ///   is active or triggered (circuit breaker trip, taint `HumanApprovalRequired`, or active
    ///   handoff), immediately returns [`McpToolOutcome::InputRequired`] (if
    ///   `supports_input_required == true`) or [`McpToolOutcome::WaitingForHumanFallback`]
    ///   (for minimal clients).
    pub fn call_tool_v2(&mut self, call: McpToolCall) -> Result<McpToolOutcome, AgentError> {
        let actor = call.effective_actor();
        let trust = call.trust;
        let correlation_id = call.correlation_id.clone();
        let tool_name = call.tool_name.clone();
        let requested_tab = call.tab_id;
        let is_waiting = matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });

        match call.tool_name.as_str() {
            "handoff_status" => {
                let result = self.resolve_tab_id(call.tab_id).and_then(|target_tab| {
                    self.core
                        .handle_handoff_status(target_tab, is_waiting, &call.arguments)
                });
                let outcome = match &result {
                    Ok(_) => AuditOutcome::Allowed,
                    Err(err) => audit_outcome_for_error(err),
                };
                let audit_tab = requested_tab.or(Some(self.active_tab_id));
                self.services.record_browser_action(
                    "mcp",
                    &actor,
                    self.current_control_mode(),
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
                let can_emit = self.handoff.can_emit_agent_updates();
                let result = self
                    .core
                    .handle_resume_handoff(is_waiting, can_emit, &call.arguments);
                let audit_tab = requested_tab.or(Some(self.active_tab_id));
                let mode = self.current_control_mode();
                let outcome = match &result {
                    Ok(McpToolOutcome::Complete(_)) => {
                        self.services.record_browser_action(
                            "mcp",
                            &actor,
                            mode,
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
                            mode,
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
                            mode,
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

        let target_tab = match self.resolve_tab_id(call.tab_id) {
            Ok(tab) => tab,
            Err(err) => {
                let summary = format!("mcp v2 tool `{tool_name}` failed tab resolution");
                self.services.record_browser_action(
                    "mcp",
                    &actor,
                    self.current_control_mode(),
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

        if is_waiting {
            let ticket = self.current_or_issued_ticket_for_waiting(target_tab);
            let summary = format!(
                "mcp v2 tool `{tool_name}` paused under WaitingForHuman (ticket={})",
                ticket.handoff_id
            );
            self.services.record_browser_action_waiting(
                "mcp",
                &actor,
                self.current_control_mode(),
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
            return Ok(self.core.build_handoff_outcome(ticket));
        }

        match self.handle_tool_call(call) {
            Ok(response) => Ok(McpToolOutcome::Complete(response)),
            Err(AgentError::CircuitBreakerTripped | AgentError::HumanApprovalRequired(_)) => {
                let ticket = self.current_or_issued_ticket_for_waiting(target_tab);
                Ok(self.core.build_handoff_outcome(ticket))
            }
            Err(other) => Err(other),
        }
    }
}
