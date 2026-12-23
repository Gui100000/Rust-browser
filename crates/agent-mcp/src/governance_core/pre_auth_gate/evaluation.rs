use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, PreAuthorizationDecision,
    TabId, TaintDecision, TrustLevel, ValidatedUrl,
};

use crate::protocol::AgentError;

use super::super::{
    GateOutcome, GovernanceCore, GovernanceServices, HandoffTriggerRequest, extract_origin,
};

impl GovernanceCore {
    /// Evaluates [`browser_core::PreAuthorizationStore`] for a mutating action, recording
    /// `grant_id` and `remaining_uses` in [`browser_core::AuditSink`] on allow, failing closed on
    /// untrusted web content or risk ceiling violations, and triggering
    /// [`browser_core::HandoffState::WaitingForHuman`] via [`HandoffTriggerRequest`] when human
    /// approval is required.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_pre_authorization(
        &self,
        services: &GovernanceServices,
        origin: &str,
        action_kind: &str,
        sensitivity: ActionSensitivity,
        trust: TrustLevel,
        tab_id: TabId,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        if trust == TrustLevel::UntrustedWebContent {
            let reason =
                "untrusted web content cannot match or consume pre-authorization grants".to_owned();
            services.record_audit(
                actor.clone(),
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!("pre-authorization denied for {action_kind} on {origin}: {reason}"),
            );
            return GateOutcome::Reject {
                error: AgentError::TaintDenied(reason),
                trigger_handoff: None,
            };
        }

        let actor_label = Self::actor_scope_label(actor);
        let session_id = services.active_session_id();
        let decision = match services.pre_auth_store.evaluate_and_consume(
            origin,
            action_kind,
            sensitivity,
            trust,
            actor_label,
            session_id.as_deref(),
        ) {
            Ok(d) => d,
            Err(err) => {
                return GateOutcome::Reject {
                    error: AgentError::Core(err),
                    trigger_handoff: None,
                };
            }
        };

        match decision {
            PreAuthorizationDecision::Allowed {
                grant_id,
                remaining_uses,
            } => {
                let remaining_desc =
                    remaining_uses.map_or_else(|| "unlimited".to_owned(), |n| n.to_string());
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!(
                        "pre-authorization allowed {action_kind} on {origin} (grant_id={grant_id}, remaining_uses={remaining_desc})"
                    ),
                );
                GateOutcome::Proceed(())
            }
            PreAuthorizationDecision::Denied { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("pre-authorization denied {action_kind} on {origin}: {reason}"),
                );
                GateOutcome::Reject {
                    error: AgentError::TaintDenied(reason),
                    trigger_handoff: None,
                }
            }
            PreAuthorizationDecision::RequiresHumanApproval { assessment } => {
                if matches!(trust, TrustLevel::UserDirect | TrustLevel::TrustedSystem) {
                    return GateOutcome::Proceed(());
                }
                let reason = format!(
                    "human approval required for `{action_kind}` on `{origin}` (risk={}, score={})",
                    assessment.level, assessment.score
                );
                services.record_audit(
                    actor.clone(),
                    trust,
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
                        reason: Self::handoff_reason_for_sensitivity(sensitivity),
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

    /// Evaluates [`browser_core::PreAuthorizationStore`] in read-only mode without consuming finite
    /// grants or recording [`AuditOutcome::Allowed`]. Records [`AuditOutcome::Denied`] and returns
    /// [`AgentError::TaintDenied`] only on [`TrustLevel::UntrustedWebContent`] or
    /// [`PreAuthorizationDecision::Denied`]; otherwise returns [`GateOutcome::Proceed(())`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_pre_authorization_policy(
        &self,
        services: &GovernanceServices,
        origin: &str,
        action_kind: &str,
        sensitivity: ActionSensitivity,
        trust: TrustLevel,
        tab_id: TabId,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        if trust == TrustLevel::UntrustedWebContent {
            let reason =
                "untrusted web content cannot match or consume pre-authorization grants".to_owned();
            services.record_audit(
                actor.clone(),
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!("pre-authorization denied for {action_kind} on {origin}: {reason}"),
            );
            return GateOutcome::Reject {
                error: AgentError::TaintDenied(reason),
                trigger_handoff: None,
            };
        }

        let actor_label = Self::actor_scope_label(actor);
        let session_id = services.active_session_id();
        let decision = match services.pre_auth_store.evaluate_without_consuming(
            origin,
            action_kind,
            sensitivity,
            trust,
            actor_label,
            session_id.as_deref(),
        ) {
            Ok(d) => d,
            Err(err) => {
                return GateOutcome::Reject {
                    error: AgentError::Core(err),
                    trigger_handoff: None,
                };
            }
        };

        match decision {
            PreAuthorizationDecision::Denied { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("pre-authorization denied {action_kind} on {origin}: {reason}"),
                );
                GateOutcome::Reject {
                    error: AgentError::TaintDenied(reason),
                    trigger_handoff: None,
                }
            }
            PreAuthorizationDecision::Allowed { .. }
            | PreAuthorizationDecision::RequiresHumanApproval { .. } => GateOutcome::Proceed(()),
        }
    }

    /// Runs [`browser_core::TaintFirewall`] first and then the mandatory
    /// [`browser_core::PreAuthorizationStore`] gate for mutating actions.
    /// `TaintDecision::Deny` and `TrustLevel::UntrustedWebContent` always fail closed without
    /// ever consulting or consuming a pre-authorization grant.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_taint_and_pre_auth(
        &self,
        services: &GovernanceServices,
        origin: &str,
        action_kind: &str,
        sensitivity: ActionSensitivity,
        trust: TrustLevel,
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
                self.evaluate_pre_authorization(
                    services,
                    origin,
                    action_kind,
                    sensitivity,
                    trust,
                    tab_id,
                    actor,
                    correlation_id,
                )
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
                if trust == TrustLevel::UntrustedWebContent {
                    services.record_audit(
                        actor.clone(),
                        trust,
                        correlation_id,
                        Some(tab_id),
                        AuditEventKind::TaintDecision,
                        AuditOutcome::HumanApprovalRequired,
                        format!(
                            "taint firewall escalated {sensitivity:?} to human approval: {reason}"
                        ),
                    );
                    return GateOutcome::Reject {
                        error: AgentError::HumanApprovalRequired(reason.clone()),
                        trigger_handoff: Some(HandoffTriggerRequest {
                            tab_id,
                            reason: Self::handoff_reason_for_sensitivity(sensitivity),
                            prompt: reason,
                            actor: Some(actor.clone()),
                            correlation_id: correlation_id.map(str::to_owned),
                            agent_message: None,
                            pending_terminal: None,
                        }),
                    };
                }
                self.evaluate_pre_authorization(
                    services,
                    origin,
                    action_kind,
                    sensitivity,
                    trust,
                    tab_id,
                    actor,
                    correlation_id,
                )
            }
        }
    }

    /// Evaluates taint + pre-authorization for an MCP `download` call.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_download_gate(
        &self,
        services: &GovernanceServices,
        validated: &ValidatedUrl,
        trust: TrustLevel,
        tab_id: TabId,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        let extracted = extract_origin(validated.as_str());
        let origin = if extracted.is_empty() {
            "about:blank"
        } else {
            extracted.as_str()
        };
        self.evaluate_taint_and_pre_auth(
            services,
            origin,
            "download",
            ActionSensitivity::Navigation,
            trust,
            tab_id,
            actor,
            correlation_id,
        )
    }
}
