use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, CoreError, DeviceFormFactor,
    HandoffReason, HandoffResolution, SandboxDecision, TabId, TaintDecision,
    TerminalCommandRequest, TerminalCommandResult, redact_sensitive_text,
};

use crate::protocol::{AgentError, McpToolCall};

use super::super::{
    GateOutcome, GovernanceCore, GovernanceServices, HandoffTriggerRequest, PendingTerminalHandoff,
    SansIoToolOutcome, audit_outcome_for_error, parse_optional_auth_message_arg,
    parse_terminal_command_arguments, redacted_terminal_command_summary,
};

impl GovernanceCore {
    pub(super) fn execute_run_terminal_command_tool(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        call: &McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> SansIoToolOutcome {
        // Un-bypassable security invariant: terminal sandboxing and HITL promotion gates
        // remain strictly enforced in BOTH DualIsolated and UnifiedShared tab modes.
        let _sandbox_enforced = services
            .tab_context_registry
            .is_terminal_sandbox_required(tab_id);
        let _hitl_enforced = services
            .tab_context_registry
            .is_hitl_terminal_promotion_required(tab_id);
        let agent_message = match parse_optional_auth_message_arg(&call.arguments, "agent_message")
        {
            Ok(msg) => msg,
            Err(error) => {
                return SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                };
            }
        };
        let request = match parse_terminal_command_arguments(&call.arguments, call.trust) {
            Ok(r) => r,
            Err(error) => {
                return SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                };
            }
        };
        let cmd_summary = redacted_terminal_command_summary(&request);
        let decision = match self
            .sandbox_policy
            .evaluate_terminal(self.device_form_factor, &request)
        {
            Ok(d) => d,
            Err(err) => {
                return SansIoToolOutcome::Reject {
                    error: AgentError::Core(err),
                    trigger_handoff: None,
                };
            }
        };
        match decision {
            SandboxDecision::Deny { mut reason } => {
                if matches!(
                    self.device_form_factor,
                    DeviceFormFactor::Tablet | DeviceFormFactor::Phone
                ) && !reason.contains("run_wasi_tool")
                {
                    reason.push_str(" (use MCP tool `run_wasi_tool` instead)");
                }
                services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("terminal command denied ({cmd_summary}): {reason}"),
                );
                SansIoToolOutcome::Reject {
                    error: AgentError::TaintDenied(reason),
                    trigger_handoff: None,
                }
            }
            SandboxDecision::RequireHumanApproval { .. } | SandboxDecision::Allow => {
                if let TaintDecision::Deny { reason } = self
                    .taint_firewall
                    .evaluate(call.trust, ActionSensitivity::PaymentOrDestructive)
                {
                    services.record_audit(
                        actor.clone(),
                        call.trust,
                        correlation_id,
                        Some(tab_id),
                        AuditEventKind::TaintDecision,
                        AuditOutcome::Denied {
                            reason: reason.clone(),
                        },
                        format!("taint firewall denied {cmd_summary}: {reason}"),
                    );
                    return SansIoToolOutcome::Reject {
                        error: AgentError::TaintDenied(reason),
                        trigger_handoff: None,
                    };
                }
                // Evaluate pre-authorization policy in read-only mode (rejecting
                // risk-ceiling violations without consuming finite grants or logging
                // contradictory Allowed entries), while preserving mandatory HITL
                // `TerminalApprovalToken` enforcement even when a grant matches.
                let term_origin = format!("terminal://{}", request.program.trim());
                if let GateOutcome::Reject {
                    error: AgentError::TaintDenied(reason),
                    trigger_handoff,
                } = self.check_pre_authorization_policy(
                    services,
                    &term_origin,
                    "run_terminal_command",
                    ActionSensitivity::PaymentOrDestructive,
                    call.trust,
                    tab_id,
                    actor,
                    correlation_id,
                ) {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::TaintDenied(reason),
                        trigger_handoff,
                    };
                }
                let prompt = format!("Human approval required to execute desktop {cmd_summary}");
                let audit_summary = match agent_message.as_deref() {
                    Some(msg) if !msg.is_empty() => format!(
                        "desktop terminal command paused for human approval: {cmd_summary} (agent_message={})",
                        redact_sensitive_text(msg)
                    ),
                    _ => {
                        format!("desktop terminal command paused for human approval: {cmd_summary}")
                    }
                };
                services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::HumanApprovalRequired,
                    audit_summary,
                );
                SansIoToolOutcome::Reject {
                    error: AgentError::HumanApprovalRequired(prompt.clone()),
                    trigger_handoff: Some(HandoffTriggerRequest {
                        tab_id,
                        reason: HandoffReason::UserRequested,
                        prompt,
                        actor: Some(actor.clone()),
                        correlation_id: correlation_id.map(str::to_owned),
                        agent_message,
                        pending_terminal: Some(Box::new(PendingTerminalHandoff {
                            request,
                            actor: actor.clone(),
                        })),
                    }),
                }
            }
        }
    }

    /// Evaluates human-authorized desktop terminal execution through [`SandboxExecutionPolicy`]
    /// and [`TerminalBackend`], returning the [`TerminalCommandResult`] or mapped [`AgentError`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn authorize_and_execute_terminal_command<F>(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        resolution: HandoffResolution,
        actor: ActorIdentity,
        is_waiting: bool,
        mut resolve_waiting: F,
    ) -> Result<TerminalCommandResult, AgentError>
    where
        F: FnMut(HandoffResolution),
    {
        let cmd_summary = redacted_terminal_command_summary(request);

        let token = match self.sandbox_policy.authorize_terminal_with_human(
            self.device_form_factor,
            &resolution,
            tab_id,
            request,
        ) {
            Ok(token) => token,
            Err(err) => {
                if is_waiting
                    && matches!(
                        resolution,
                        HandoffResolution::Denied { .. } | HandoffResolution::Cancelled
                    )
                {
                    resolve_waiting(resolution);
                }
                let agent_err = match err {
                    CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                    other => AgentError::Core(other),
                };
                services.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&agent_err),
                    format!(
                        "desktop terminal command authorization rejected ({cmd_summary}): {agent_err}"
                    ),
                );
                return Err(agent_err);
            }
        };

        if is_waiting {
            resolve_waiting(HandoffResolution::Approved);
        }

        match self
            .terminal_backend
            .execute_command(tab_id, request, token)
        {
            Ok(result) => {
                services.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!(
                        "desktop terminal command executed ({cmd_summary}): exit_code={}, truncated={}",
                        result.exit_code, result.truncated
                    ),
                );
                Ok(result)
            }
            Err(err) => {
                let agent_err = match err {
                    CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                    other => AgentError::Core(other),
                };
                services.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&agent_err),
                    format!(
                        "desktop terminal command execution failed ({cmd_summary}): {agent_err}"
                    ),
                );
                Err(agent_err)
            }
        }
    }
}
