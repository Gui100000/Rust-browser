use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, HandoffState, TabId, TrustLevel,
};
use serde_json::json;
use web_engine::WebEngineBackend;

use crate::governance_core::{
    GateOutcome, GovernanceCore, SansIoToolOutcome, classify_mcp_tool,
    parse_optional_auth_message_arg, parse_rollback_arguments, try_execute_privileged_mcp_tool,
};
use crate::protocol::{AgentError, McpToolCall, McpToolOutcome, McpToolResponse};
use crate::rollback::RollbackReceiptSummary;

use super::super::SharedStateOrchestrator;

pub(super) struct ToolDispatchContext<'a> {
    pub(super) target_tab: TabId,
    pub(super) mode: ControlMode,
    pub(super) can_emit: bool,
    pub(super) call: &'a McpToolCall,
    pub(super) actor: &'a ActorIdentity,
    pub(super) correlation_id: Option<&'a str>,
    pub(super) validated_agent_message: Option<&'a str>,
}

pub(super) fn attach_agent_msg<T>(
    outcome: GateOutcome<T>,
    agent_message: Option<&str>,
) -> GateOutcome<T> {
    match outcome {
        GateOutcome::Proceed(v) => GateOutcome::Proceed(v),
        GateOutcome::Reject {
            error,
            trigger_handoff,
        } => GateOutcome::Reject {
            error,
            trigger_handoff: trigger_handoff.map(|mut trigger| {
                if trigger.agent_message.is_none() {
                    trigger.agent_message = agent_message.map(str::to_owned);
                }
                trigger
            }),
        },
    }
}

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    pub(super) fn handle_tool_call_inner(
        &mut self,
        call: McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<McpToolResponse, AgentError> {
        if call.tool_name.as_str() == "handoff_status" {
            let target_tab = self.resolve_tab_id(call.tab_id)?;
            let is_waiting = matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });
            return match self
                .core
                .handle_handoff_status(target_tab, is_waiting, &call.arguments)?
            {
                McpToolOutcome::Complete(resp) => Ok(resp),
                McpToolOutcome::InputRequired { ticket, .. }
                | McpToolOutcome::WaitingForHumanFallback { ticket } => {
                    Err(AgentError::HumanApprovalRequired(ticket.local_ui_notice))
                }
            };
        }

        if call.tool_name.as_str() == "resume_handoff" {
            let is_waiting = matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });
            let can_emit = self.handoff.can_emit_agent_updates();
            return match self
                .core
                .handle_resume_handoff(is_waiting, can_emit, &call.arguments)?
            {
                McpToolOutcome::Complete(resp) => Ok(resp),
                McpToolOutcome::InputRequired { ticket, .. }
                | McpToolOutcome::WaitingForHumanFallback { ticket } => {
                    Err(AgentError::HumanApprovalRequired(ticket.local_ui_notice))
                }
            };
        }

        if call.tool_name.as_str() == "rollback_agent_steps" {
            let target_tab = self.resolve_tab_id(call.tab_id)?;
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
            let receipt_summary = RollbackReceiptSummary::from_receipt(&receipt);
            return Ok(McpToolResponse {
                success: true,
                payload: json!({
                    "tab_id": target_tab,
                    "receipt": receipt_summary,
                }),
            });
        }

        let target_tab = self.resolve_tab_id(call.tab_id)?;

        if let Some(privileged_result) = try_execute_privileged_mcp_tool(
            &self.services,
            Some(target_tab),
            &call,
            actor,
            correlation_id,
        ) {
            return privileged_result;
        }

        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let can_emit = self.handoff.can_emit_agent_updates();
        let mode = self.current_control_mode();

        let validated_nav_url = if matches!(call.tool_name.as_str(), "navigate" | "download") {
            if let Some(url) = call
                .arguments
                .get("url")
                .and_then(serde_json::Value::as_str)
            {
                Some(self.core.validate_navigation_url(url)?)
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
            let taint_outcome = self.core.evaluate_taint_policy(
                &self.services,
                call.trust,
                sensitivity,
                target_tab,
                actor,
                correlation_id,
            );
            self.unwrap_gate(attach_agent_msg(
                taint_outcome,
                validated_agent_message.as_deref(),
            ))?;
        }

        match self.core.execute_sans_io_mcp_tool(
            &self.services,
            target_tab,
            can_emit,
            validated_nav_url.clone(),
            &call,
            actor,
            correlation_id,
        ) {
            SansIoToolOutcome::Response(resp) => return Ok(resp),
            SansIoToolOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let Some(mut trigger) = trigger_handoff {
                    if trigger.agent_message.is_none() {
                        trigger.agent_message = validated_agent_message.clone();
                    }
                    self.apply_handoff_trigger(trigger);
                }
                return Err(error);
            }
            SansIoToolOutcome::NeedsEngineOrTab => {}
        }

        let ctx = ToolDispatchContext {
            target_tab,
            mode,
            can_emit,
            call: &call,
            actor,
            correlation_id,
            validated_agent_message: validated_agent_message.as_deref(),
        };

        match call.tool_name.as_str() {
            "navigate" => self.execute_navigate_tool(&ctx, validated_nav_url),
            "get_semantic_diff" => self.execute_get_semantic_diff_tool(&ctx),
            "list_action_checkpoints" => self.execute_list_action_checkpoints_tool(&ctx),
            "capture_page" => self.execute_capture_page_tool(&ctx),
            "translate_page" => self.execute_translate_page_tool(&ctx),
            "noop_probe" => self.execute_noop_probe_tool(&ctx),
            other => Err(AgentError::Protocol(format!("unknown MCP tool: {other}"))),
        }
    }
}
