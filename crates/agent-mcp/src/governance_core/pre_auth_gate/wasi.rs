use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, CoreError, DeviceFormFactor,
    HandoffReason, PreAuthorizationDecision, SandboxDecision, SandboxExecutionPolicy, TabId,
    TrustLevel, WasiResourceLimits, WasiSandbox, redact_sensitive_text,
};
use serde_json::json;

use crate::protocol::{AgentError, McpToolCall, McpToolResponse};

use super::super::{
    GateOutcome, GovernanceCore, GovernanceServices, HandoffTriggerRequest, SansIoToolOutcome,
    clamp_wasi_limits_to_host, parse_wasi_tool_arguments,
};

impl GovernanceCore {
    /// Evaluates WASI sandbox policy + pre-authorization gate and executes the WASI module without
    /// holding any `GovernanceCore` lock.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_wasi_tool_unlocked(
        services: &GovernanceServices,
        wasi_sandbox: &dyn WasiSandbox,
        sandbox_policy: SandboxExecutionPolicy,
        device_form_factor: DeviceFormFactor,
        host_wasi_limits: &WasiResourceLimits,
        tab_id: TabId,
        call: &McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
        agent_message: Option<String>,
    ) -> SansIoToolOutcome {
        let (request, requested_limits) =
            match parse_wasi_tool_arguments(&call.arguments, call.trust) {
                Ok(v) => v,
                Err(error) => {
                    return SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    };
                }
            };
        let redacted_module_id = redact_sensitive_text(&request.module_id);
        let requested_virtual_dirs = !requested_limits.allowed_virtual_dirs.is_empty();
        let decision =
            match sandbox_policy.evaluate_wasi(device_form_factor, &request, &requested_limits) {
                Ok(d) => d,
                Err(err) => {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Core(err),
                        trigger_handoff: None,
                    };
                }
            };
        let limits = match clamp_wasi_limits_to_host(requested_limits, host_wasi_limits) {
            Ok(clamped) => clamped,
            Err(error) => {
                return SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                };
            }
        };
        if let Err(err) = crate::wasi_sha256::verify_optional_module_sha256(
            &request.module_bytes,
            request.module_sha256.as_deref(),
        ) {
            return SansIoToolOutcome::Reject {
                error: AgentError::Core(err),
                trigger_handoff: None,
            };
        }

        let check_pre_auth_for_wasi = || -> GateOutcome<()> {
            if call.trust == TrustLevel::UntrustedWebContent {
                return GateOutcome::Reject {
                    error: AgentError::TaintDenied(
                        "untrusted web content cannot match or consume pre-authorization grants"
                            .to_owned(),
                    ),
                    trigger_handoff: None,
                };
            }
            let origin = format!("wasi://{}", request.module_id);
            let actor_label = Self::actor_scope_label(actor);
            let session_id = services.active_session_id();
            match services.pre_auth_store.evaluate_and_consume(
                &origin,
                "run_wasi_tool",
                ActionSensitivity::LocalFileUpload,
                call.trust,
                actor_label,
                session_id.as_deref(),
            ) {
                Ok(PreAuthorizationDecision::Allowed {
                    grant_id,
                    remaining_uses,
                }) => {
                    let remaining_desc =
                        remaining_uses.map_or_else(|| "unlimited".to_owned(), |n| n.to_string());
                    services.record_audit(
                        actor.clone(),
                        call.trust,
                        correlation_id,
                        Some(tab_id),
                        AuditEventKind::SensitiveAction,
                        AuditOutcome::Allowed,
                        format!(
                            "pre-authorization allowed run_wasi_tool on {origin} (grant_id={grant_id}, remaining_uses={remaining_desc})"
                        ),
                    );
                    GateOutcome::Proceed(())
                }
                Ok(PreAuthorizationDecision::Denied { reason }) => {
                    services.record_audit(
                        actor.clone(),
                        call.trust,
                        correlation_id,
                        Some(tab_id),
                        AuditEventKind::SensitiveAction,
                        AuditOutcome::Denied {
                            reason: reason.clone(),
                        },
                        format!("pre-authorization denied run_wasi_tool on {origin}: {reason}"),
                    );
                    GateOutcome::Reject {
                        error: AgentError::TaintDenied(reason),
                        trigger_handoff: None,
                    }
                }
                Ok(PreAuthorizationDecision::RequiresHumanApproval { assessment }) => {
                    if matches!(
                        call.trust,
                        TrustLevel::UserDirect | TrustLevel::TrustedSystem
                    ) {
                        return GateOutcome::Proceed(());
                    }
                    let reason = format!(
                        "human approval required for `run_wasi_tool` on `{origin}` (risk={}, score={})",
                        assessment.level, assessment.score
                    );
                    services.record_audit(
                        actor.clone(),
                        call.trust,
                        correlation_id,
                        Some(tab_id),
                        AuditEventKind::SensitiveAction,
                        AuditOutcome::HumanApprovalRequired,
                        reason.clone(),
                    );
                    GateOutcome::Reject {
                        error: AgentError::HumanApprovalRequired(reason.clone()),
                        trigger_handoff: Some(HandoffTriggerRequest {
                            tab_id,
                            reason: HandoffReason::UserRequested,
                            prompt: reason,
                            actor: Some(actor.clone()),
                            correlation_id: correlation_id.map(str::to_owned),
                            agent_message: agent_message.clone(),
                            pending_terminal: None,
                        }),
                    }
                }
                Err(err) => GateOutcome::Reject {
                    error: AgentError::Core(err),
                    trigger_handoff: None,
                },
            }
        };

        let execute_now = || -> SansIoToolOutcome {
            let result = match wasi_sandbox
                .execute_wasi(&request, &limits)
                .map_err(|err| match err {
                    CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                    CoreError::WaitingForHuman => AgentError::HumanApprovalRequired(format!(
                        "WASI sandbox `{redacted_module_id}` requires human approval"
                    )),
                    other => AgentError::Core(other),
                }) {
                Ok(res) => res,
                Err(error) => {
                    return SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    };
                }
            };
            services.record_audit(
                actor.clone(),
                call.trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                format!(
                    "WASI module `{redacted_module_id}` executed on {device_form_factor:?} (exit_code={}, fuel_consumed={}, truncated={})",
                    result.exit_code, result.fuel_consumed, result.truncated
                ),
            );
            SansIoToolOutcome::Response(McpToolResponse {
                success: true,
                payload: json!({
                    "tab_id": tab_id,
                    "module_id": request.module_id,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "exit_code": result.exit_code,
                    "fuel_consumed": result.fuel_consumed,
                    "truncated": result.truncated,
                    "trust": TrustLevel::ExternalToolOutput,
                }),
            })
        };

        match decision {
            SandboxDecision::Allow => {
                if requested_virtual_dirs
                    && call.trust == TrustLevel::ExternalToolOutput
                    && let GateOutcome::Reject {
                        error,
                        trigger_handoff,
                    } = check_pre_auth_for_wasi()
                {
                    return SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff,
                    };
                }
                execute_now()
            }
            SandboxDecision::RequireHumanApproval { reason } => {
                if call.trust == TrustLevel::ExternalToolOutput {
                    match check_pre_auth_for_wasi() {
                        GateOutcome::Proceed(()) => return execute_now(),
                        GateOutcome::Reject {
                            error: AgentError::TaintDenied(denied_reason),
                            trigger_handoff,
                        } => {
                            return SansIoToolOutcome::Reject {
                                error: AgentError::TaintDenied(denied_reason),
                                trigger_handoff,
                            };
                        }
                        GateOutcome::Reject { .. } => {}
                    }
                }
                let prompt = format!(
                    "Human approval required for WASI tool `{redacted_module_id}`: {reason}"
                );
                let audit_summary = match agent_message.as_deref() {
                    Some(msg) if !msg.is_empty() => format!(
                        "WASI module `{redacted_module_id}` paused for human approval: {reason} (agent_message={})",
                        redact_sensitive_text(msg)
                    ),
                    _ => format!(
                        "WASI module `{redacted_module_id}` paused for human approval: {reason}"
                    ),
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
                    error: AgentError::HumanApprovalRequired(reason),
                    trigger_handoff: Some(HandoffTriggerRequest {
                        tab_id,
                        reason: HandoffReason::UserRequested,
                        prompt,
                        actor: Some(actor.clone()),
                        correlation_id: correlation_id.map(str::to_owned),
                        agent_message,
                        pending_terminal: None,
                    }),
                }
            }
            SandboxDecision::Deny { reason } => {
                services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("WASI module `{redacted_module_id}` denied: {reason}"),
                );
                SansIoToolOutcome::Reject {
                    error: AgentError::TaintDenied(reason),
                    trigger_handoff: None,
                }
            }
        }
    }
}
