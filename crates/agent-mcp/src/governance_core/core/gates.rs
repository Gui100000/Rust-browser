use browser_core::{
    ActionSensitivity, ActorIdentity, AntiLoopCircuitBreaker, AuditEventKind, AuditOutcome,
    ByokProviderRef, CircuitBreakerStatus, ControlMode, CoreError, HandoffReason, HookDecision,
    LifecycleEvent, LlmProviderId, RightsDecision, RightsMetadata, TabId, TaintDecision,
    TrustLevel, ValidatedUrl,
};

use crate::protocol::AgentError;

use super::super::{
    GateOutcome, GovernanceCore, GovernanceServices, HandoffTriggerRequest, TabGovernanceState,
};

impl GovernanceCore {
    pub(crate) fn validate_navigation_url(&self, raw: &str) -> Result<ValidatedUrl, AgentError> {
        self.navigation_policy
            .validate_url(raw)
            .map_err(|err| match err {
                CoreError::NavigationBlocked(reason) => AgentError::NavigationBlocked(reason),
                other => AgentError::Core(other),
            })
    }

    pub(crate) fn evaluate_rights_for_url(
        &self,
        url: &str,
        mode: ControlMode,
        page_metadata: Option<&RightsMetadata>,
    ) -> RightsDecision {
        self.rights_evaluator.evaluate_url(url, mode, page_metadata)
    }

    pub(crate) fn enforce_rights_policy(
        &self,
        url: &str,
        mode: ControlMode,
        page_metadata: Option<&RightsMetadata>,
    ) -> Result<RightsDecision, AgentError> {
        match self.evaluate_rights_for_url(url, mode, page_metadata) {
            RightsDecision::BlockAutomatedIngestion { reason } => {
                Err(AgentError::RightsOptOutBlocked { reason })
            }
            decision => Ok(decision),
        }
    }

    pub(crate) fn resolve_byok_provider(
        &self,
        provider: &LlmProviderId,
    ) -> Result<ByokProviderRef, AgentError> {
        let entry = self
            .vault_config
            .find_by_provider(provider)
            .ok_or_else(|| {
                AgentError::Protocol(format!("BYOK provider `{provider}` is not configured"))
            })?;
        entry.validate()?;
        Ok(entry.clone())
    }

    pub(crate) fn evaluate_taint_policy(
        &self,
        services: &GovernanceServices,
        trust: TrustLevel,
        sensitivity: ActionSensitivity,
        tab_id: TabId,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        match self.taint_firewall.evaluate(trust, sensitivity) {
            TaintDecision::Allow => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Allowed,
                    format!("taint firewall allowed {sensitivity:?}"),
                );
                GateOutcome::Proceed(())
            }
            TaintDecision::Deny { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("taint firewall denied {sensitivity:?}: {reason}"),
                );
                GateOutcome::Reject {
                    error: AgentError::TaintDenied(reason),
                    trigger_handoff: None,
                }
            }
            TaintDecision::RequireHumanApproval { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::TaintDecision,
                    AuditOutcome::HumanApprovalRequired,
                    format!("taint firewall escalated {sensitivity:?} to human approval: {reason}"),
                );
                let handoff_reason = match sensitivity {
                    ActionSensitivity::PaymentOrDestructive => HandoffReason::PaymentConfirmation,
                    ActionSensitivity::CredentialAccess => HandoffReason::TwoFactorAuth,
                    ActionSensitivity::ReadOnly
                    | ActionSensitivity::Navigation
                    | ActionSensitivity::FormSubmission
                    | ActionSensitivity::LocalFileUpload => HandoffReason::UserRequested,
                };
                GateOutcome::Reject {
                    error: AgentError::HumanApprovalRequired(reason.clone()),
                    trigger_handoff: Some(HandoffTriggerRequest {
                        tab_id,
                        reason: handoff_reason,
                        prompt: reason,
                        actor: Some(actor.clone()),
                        correlation_id: correlation_id.map(str::to_owned),
                        agent_message: None,
                        pending_terminal: None,
                    }),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dispatch_hook(
        &self,
        services: &GovernanceServices,
        can_emit: bool,
        event: LifecycleEvent,
        tab_id: TabId,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        if !can_emit {
            return GateOutcome::Reject {
                error: AgentError::ZeroTokenSleepActive,
                trigger_handoff: None,
            };
        }
        match self.hook_bus.dispatch(&event) {
            HookDecision::Continue => GateOutcome::Proceed(()),
            HookDecision::Block { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::HookBlock,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("lifecycle hook blocked action: {reason}"),
                );
                GateOutcome::Reject {
                    error: AgentError::HookBlocked(reason),
                    trigger_handoff: None,
                }
            }
            HookDecision::RequireHumanApproval { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::HookBlock,
                    AuditOutcome::HumanApprovalRequired,
                    format!("lifecycle hook required human approval: {reason}"),
                );
                GateOutcome::Reject {
                    error: AgentError::HumanApprovalRequired(reason.clone()),
                    trigger_handoff: Some(HandoffTriggerRequest {
                        tab_id,
                        reason: HandoffReason::UserRequested,
                        prompt: reason,
                        actor: Some(actor.clone()),
                        correlation_id: correlation_id.map(str::to_owned),
                        agent_message: None,
                        pending_terminal: None,
                    }),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_circuit_breaker(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        stability_hash: u64,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        let status = tab_state.circuit_breaker.record_action_hash(stability_hash);
        if let CircuitBreakerStatus::Tripped {
            consecutive_no_op_actions,
        } = status
        {
            services.record_audit(
                actor.clone(),
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::CircuitBreakerTrip,
                AuditOutcome::HumanApprovalRequired,
                format!(
                    "circuit breaker tripped after {consecutive_no_op_actions} consecutive non-mutating actions (root_hash={stability_hash})"
                ),
            );
            let _ = self
                .hook_bus
                .dispatch(&LifecycleEvent::OnCircuitBreakerTrip {
                    tab_id,
                    root_hash: stability_hash,
                    consecutive_repeats: consecutive_no_op_actions,
                });
            return GateOutcome::Reject {
                error: AgentError::CircuitBreakerTripped,
                trigger_handoff: Some(HandoffTriggerRequest {
                    tab_id,
                    reason: HandoffReason::CircuitBreakerTripped,
                    prompt: "Agent repeated 3 actions without DOM/semantic mutation; human handoff required.".to_owned(),
                    actor: Some(actor.clone()),
                    correlation_id: correlation_id.map(str::to_owned),
                    agent_message: None,
                    pending_terminal: None,
                }),
            };
        }
        GateOutcome::Proceed(())
    }
}
