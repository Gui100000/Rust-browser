use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, SelectiveCopyItem,
    SelectiveCopyRecord, TabId, TrustLevel, UnifiedSharedRiskAck, redact_sensitive_text,
};

use crate::protocol::AgentError;

use super::super::{GovernanceServices, audit_outcome_for_error, record_mcp_action_log};
use super::inspection::map_tab_context_error;

#[allow(clippy::too_many_arguments)]
pub(crate) fn opt_in_unified_shared_inner(
    services: &GovernanceServices,
    tab_id: TabId,
    actor: &ActorIdentity,
    actor_trust: TrustLevel,
    correlation_id: Option<&str>,
    risk_acknowledgment: &str,
) -> Result<UnifiedSharedRiskAck, AgentError> {
    let result = services
        .tab_context_registry
        .opt_in_unified_shared(tab_id, actor_trust, risk_acknowledgment)
        .map_err(map_tab_context_error);

    match &result {
        Ok(ack) => {
            let summary = format!(
                "tab {} switched to UnifiedShared context mode (ack={}; terminal_sandbox=enforced, hitl=enforced)",
                tab_id.0, ack.acknowledgment_note
            );
            services.record_audit(
                actor.clone(),
                actor_trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                summary.clone(),
            );
            record_mcp_action_log(
                &services.action_log,
                actor,
                ControlMode::HumanGui,
                actor_trust,
                Some(tab_id),
                "tab_context_set_mode",
                Some("unified_shared"),
                summary,
                correlation_id,
                None,
            );
        }
        Err(err) => {
            let redacted_note = redact_sensitive_text(risk_acknowledgment);
            let summary = format!(
                "denied tab {} switch to UnifiedShared (trust={actor_trust:?}, ack={redacted_note}): {err}",
                tab_id.0
            );
            services.record_audit(
                actor.clone(),
                actor_trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                audit_outcome_for_error(err),
                summary.clone(),
            );
            record_mcp_action_log(
                &services.action_log,
                actor,
                ControlMode::HumanGui,
                actor_trust,
                Some(tab_id),
                "tab_context_set_mode",
                Some("unified_shared"),
                summary,
                correlation_id,
                Some(err),
            );
        }
    }
    result
}

pub(crate) fn restore_dual_isolated_inner(
    services: &GovernanceServices,
    tab_id: TabId,
    actor: &ActorIdentity,
    actor_trust: TrustLevel,
    correlation_id: Option<&str>,
) -> Result<(), AgentError> {
    let result = services
        .tab_context_registry
        .restore_dual_isolated(tab_id, actor_trust)
        .map_err(map_tab_context_error);

    match &result {
        Ok(()) => {
            let summary = format!("tab {} restored to DualIsolated context mode", tab_id.0);
            services.record_audit(
                actor.clone(),
                actor_trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                summary.clone(),
            );
            record_mcp_action_log(
                &services.action_log,
                actor,
                ControlMode::HumanGui,
                actor_trust,
                Some(tab_id),
                "tab_context_set_mode",
                Some("dual_isolated"),
                summary,
                correlation_id,
                None,
            );
        }
        Err(err) => {
            let summary = format!(
                "denied tab {} restore to DualIsolated (trust={actor_trust:?}): {err}",
                tab_id.0
            );
            services.record_audit(
                actor.clone(),
                actor_trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                audit_outcome_for_error(err),
                summary.clone(),
            );
            record_mcp_action_log(
                &services.action_log,
                actor,
                ControlMode::HumanGui,
                actor_trust,
                Some(tab_id),
                "tab_context_set_mode",
                Some("dual_isolated"),
                summary,
                correlation_id,
                Some(err),
            );
        }
    }
    result
}

pub(crate) fn selective_copy_human_to_agent_inner(
    services: &GovernanceServices,
    tab_id: TabId,
    actor: &ActorIdentity,
    actor_trust: TrustLevel,
    correlation_id: Option<&str>,
    item: SelectiveCopyItem,
) -> Result<SelectiveCopyRecord, AgentError> {
    let result = services
        .tab_context_registry
        .selective_copy_from_human(tab_id, actor_trust, item)
        .map_err(map_tab_context_error);

    match &result {
        Ok(record) => {
            let summary = format!(
                "selective Human->Agent copy on tab {} ({}): {}",
                tab_id.0, record.item_kind, record.redacted_summary
            );
            services.record_audit(
                actor.clone(),
                actor_trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                summary.clone(),
            );
            record_mcp_action_log(
                &services.action_log,
                actor,
                ControlMode::HumanGui,
                actor_trust,
                Some(tab_id),
                "tab_context_selective_copy",
                Some(&record.item_kind),
                summary,
                correlation_id,
                None,
            );
        }
        Err(err) => {
            let summary = format!(
                "denied selective Human->Agent copy on tab {} (trust={actor_trust:?}): {err}",
                tab_id.0
            );
            services.record_audit(
                actor.clone(),
                actor_trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                audit_outcome_for_error(err),
                summary.clone(),
            );
            record_mcp_action_log(
                &services.action_log,
                actor,
                ControlMode::HumanGui,
                actor_trust,
                Some(tab_id),
                "tab_context_selective_copy",
                None,
                summary,
                correlation_id,
                Some(err),
            );
        }
    }
    result
}
