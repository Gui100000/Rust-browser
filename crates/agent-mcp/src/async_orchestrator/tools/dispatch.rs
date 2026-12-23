use browser_core::{ActorIdentity, AuditEventKind, AuditOutcome, HandoffState, TabId, TrustLevel};
use serde_json::json;
use web_engine::WebEngineFactory;

use crate::governance_core::{
    GateOutcome, GovernanceCore, SansIoToolOutcome, classify_mcp_tool,
    parse_optional_auth_message_arg, parse_rollback_arguments, try_execute_privileged_mcp_tool,
};
use crate::protocol::{AgentError, McpToolCall, McpToolOutcome, McpToolResponse};
use crate::rollback::RollbackReceiptSummary;

use super::super::AsyncSharedStateOrchestrator;
use super::ToolExecContext;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    pub(in crate::async_orchestrator) async fn handle_tool_call_inner(
        &self,
        call: McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<(TabId, McpToolResponse), AgentError> {
        let resume_tab_override = if call.tool_name.as_str() == "resume_handoff" {
            call.arguments
                .get("handoff_id")
                .and_then(serde_json::Value::as_str)
                .and_then(|id| self.read_core().handoff_tab_id(id))
        } else {
            None
        };
        let session = self.resolve_session(resume_tab_override.or(call.tab_id))?;
        let target_tab = session.tab_id;

        if call.tool_name.as_str() == "handoff_status" {
            let is_waiting = matches!(
                session.handoff_state(),
                HandoffState::WaitingForHuman { .. }
            );
            let outcome =
                self.read_core()
                    .handle_handoff_status(target_tab, is_waiting, &call.arguments)?;
            return match outcome {
                McpToolOutcome::Complete(resp) => Ok((target_tab, resp)),
                McpToolOutcome::InputRequired { ticket, .. }
                | McpToolOutcome::WaitingForHumanFallback { ticket } => {
                    Err(AgentError::HumanApprovalRequired(ticket.local_ui_notice))
                }
            };
        }

        if call.tool_name.as_str() == "resume_handoff" {
            let (is_waiting, can_emit) = {
                let state = session.lock_state();
                (
                    matches!(state.handoff.state(), HandoffState::WaitingForHuman { .. }),
                    state.handoff.can_emit_agent_updates(),
                )
            };
            let outcome =
                self.write_core()
                    .handle_resume_handoff(is_waiting, can_emit, &call.arguments)?;
            return match outcome {
                McpToolOutcome::Complete(resp) => Ok((target_tab, resp)),
                McpToolOutcome::InputRequired { ticket, .. }
                | McpToolOutcome::WaitingForHumanFallback { ticket } => {
                    Err(AgentError::HumanApprovalRequired(ticket.local_ui_notice))
                }
            };
        }

        if call.tool_name.as_str() == "rollback_agent_steps" {
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "untrusted or non-human caller cannot trigger action rollback".to_owned();
                self.services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(target_tab),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!(
                        "denied MCP rollback_agent_steps on tab {}: trust {:?}",
                        target_tab.0, call.trust
                    ),
                );
                return Err(AgentError::TaintDenied(deny_reason));
            }
            let (target, reason) = parse_rollback_arguments(&call.arguments)?;
            let receipt = self.execute_rollback_inner(
                target_tab,
                target,
                &reason,
                call.trust,
                actor.clone(),
                correlation_id,
            )?;
            self.restore_engine_from_rollback_receipt(target_tab, &receipt)
                .await;
            let receipt_summary = RollbackReceiptSummary::from_receipt(&receipt);
            return Ok((
                target_tab,
                McpToolResponse {
                    success: true,
                    payload: json!({
                        "tab_id": target_tab,
                        "receipt": receipt_summary,
                    }),
                },
            ));
        }

        if let Some(privileged_res) = try_execute_privileged_mcp_tool(
            &self.services,
            Some(target_tab),
            &call,
            actor,
            correlation_id,
        ) {
            return privileged_res.map(|resp| (target_tab, resp));
        }

        let mode = Self::check_tab_active_and_mode(&session)?;

        let validated_nav_url = if matches!(call.tool_name.as_str(), "navigate" | "download") {
            if let Some(url) = call
                .arguments
                .get("url")
                .and_then(serde_json::Value::as_str)
            {
                Some(self.read_core().validate_navigation_url(url)?)
            } else {
                None
            }
        } else {
            None
        };

        let validated_agent_message =
            parse_optional_auth_message_arg(&call.arguments, "agent_message")?;

        let sensitivity = classify_mcp_tool(call.tool_name.as_str());
        if !GovernanceCore::defers_taint_to_pre_auth_gate(call.tool_name.as_str()) {
            let taint_outcome = self.read_core().evaluate_taint_policy(
                &self.services,
                call.trust,
                sensitivity,
                target_tab,
                actor,
                correlation_id,
            );
            if let GateOutcome::Reject {
                error,
                trigger_handoff,
            } = taint_outcome
            {
                if let Some(mut trigger) = trigger_handoff {
                    if trigger.agent_message.is_none() {
                        trigger.agent_message = validated_agent_message.clone();
                    }
                    self.apply_handoff_trigger(&session, trigger);
                }
                return Err(error);
            }
        }

        let ctx = ToolExecContext {
            target_tab,
            mode,
            call: &call,
            actor,
            correlation_id,
        };

        match call.tool_name.as_str() {
            "navigate" => {
                self.execute_navigate_tool(
                    &session,
                    &ctx,
                    validated_nav_url,
                    validated_agent_message.as_deref(),
                )
                .await
            }
            "get_semantic_diff" => self.execute_get_semantic_diff_tool(&session, &ctx).await,
            "capture_page" => self.execute_capture_page_tool(&session, &ctx).await,
            "translate_page" => self.execute_translate_page_tool(&session, &ctx).await,
            "noop_probe" => self.execute_noop_probe_tool(&session, &ctx).await,
            "list_action_checkpoints" => self.execute_list_action_checkpoints_tool(&session, &ctx),
            _ => {
                let can_emit = session.lock_state().handoff.can_emit_agent_updates();
                // Acquire a short core snapshot and drop `read_core()` before executing
                // sans-I/O tools (including WASI sandboxes and lifecycle hooks) so no
                // GovernanceCore lock is held during external callbacks.
                let core_snapshot = self.read_core().snapshot_for_sans_io();
                let outcome = core_snapshot.execute_sans_io_mcp_tool(
                    &self.services,
                    target_tab,
                    can_emit,
                    validated_nav_url,
                    &call,
                    actor,
                    correlation_id,
                );
                match outcome {
                    SansIoToolOutcome::Response(resp) => Ok((target_tab, resp)),
                    SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff,
                    } => {
                        if let Some(mut trigger) = trigger_handoff {
                            if trigger.agent_message.is_none() {
                                trigger.agent_message = validated_agent_message.clone();
                            }
                            self.apply_handoff_trigger(&session, trigger);
                        }
                        Err(error)
                    }
                    SansIoToolOutcome::NeedsEngineOrTab => Err(AgentError::Protocol(format!(
                        "unhandled MCP tool: {}",
                        call.tool_name
                    ))),
                }
            }
        }
    }
}
