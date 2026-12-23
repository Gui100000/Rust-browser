use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, SelectiveCopyItem, TabContextMode, TabId,
    TrustLevel,
};
use serde_json::json;

use crate::protocol::{AgentError, McpToolResponse};

use super::super::GovernanceServices;
use super::inspection::inspect_tab_context_inner;
use super::mode_and_copy::{
    opt_in_unified_shared_inner, restore_dual_isolated_inner, selective_copy_human_to_agent_inner,
};

pub(crate) fn execute_tab_context_inspect(
    services: &GovernanceServices,
    tab_id: TabId,
) -> Result<McpToolResponse, AgentError> {
    let inspection = inspect_tab_context_inner(services, tab_id)?;
    Ok(McpToolResponse {
        success: true,
        payload: json!({ "tab_context": inspection }),
    })
}

pub(crate) fn execute_tab_context_set_mode(
    services: &GovernanceServices,
    tab_id: TabId,
    arguments: &serde_json::Value,
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
) -> Result<McpToolResponse, AgentError> {
    if caller_trust != TrustLevel::UserDirect {
        let deny_reason =
            "only UserDirect human callers may change per-tab context isolation mode".to_owned();
        services.record_audit(
            actor.clone(),
            caller_trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::SensitiveAction,
            AuditOutcome::Denied {
                reason: deny_reason.clone(),
            },
            format!(
                "denied MCP tab_context_set_mode on tab {}: trust {:?}",
                tab_id.0, caller_trust
            ),
        );
        return Err(AgentError::TaintDenied(deny_reason));
    }

    let mode_val = arguments
        .get("mode")
        .ok_or_else(|| AgentError::Protocol("tab_context_set_mode requires `mode`".to_owned()))?;
    let mode: TabContextMode = serde_json::from_value(mode_val.clone()).map_err(|err| {
        AgentError::Protocol(format!("invalid tab_context_set_mode `mode`: {err}"))
    })?;

    match mode {
        TabContextMode::UnifiedShared => {
            let risk_ack = arguments
                .get("risk_acknowledgment")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    AgentError::Protocol(
                        "switching to `unified_shared` requires non-empty string `risk_acknowledgment`"
                            .to_owned(),
                    )
                })?;
            let ack = opt_in_unified_shared_inner(
                services,
                tab_id,
                actor,
                caller_trust,
                correlation_id,
                risk_ack,
            )?;
            let inspection = inspect_tab_context_inner(services, tab_id)?;
            Ok(McpToolResponse {
                success: true,
                payload: json!({
                    "tab_id": tab_id,
                    "mode": mode,
                    "unified_risk_ack": ack,
                    "tab_context": inspection,
                }),
            })
        }
        TabContextMode::DualIsolated => {
            restore_dual_isolated_inner(services, tab_id, actor, caller_trust, correlation_id)?;
            let inspection = inspect_tab_context_inner(services, tab_id)?;
            Ok(McpToolResponse {
                success: true,
                payload: json!({
                    "tab_id": tab_id,
                    "mode": mode,
                    "tab_context": inspection,
                }),
            })
        }
    }
}

pub(crate) fn execute_tab_context_selective_copy(
    services: &GovernanceServices,
    tab_id: TabId,
    arguments: &serde_json::Value,
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
) -> Result<McpToolResponse, AgentError> {
    if caller_trust != TrustLevel::UserDirect {
        let deny_reason =
            "only UserDirect human callers may selectively copy items from Human to Agent context"
                .to_owned();
        services.record_audit(
            actor.clone(),
            caller_trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::SensitiveAction,
            AuditOutcome::Denied {
                reason: deny_reason.clone(),
            },
            format!(
                "denied MCP tab_context_selective_copy on tab {}: trust {:?}",
                tab_id.0, caller_trust
            ),
        );
        return Err(AgentError::TaintDenied(deny_reason));
    }

    let item_val = arguments.get("item").ok_or_else(|| {
        AgentError::Protocol("tab_context_selective_copy requires `item`".to_owned())
    })?;
    let item: SelectiveCopyItem = serde_json::from_value(item_val.clone()).map_err(|err| {
        AgentError::Protocol(format!("invalid tab_context_selective_copy `item`: {err}"))
    })?;

    let record = selective_copy_human_to_agent_inner(
        services,
        tab_id,
        actor,
        caller_trust,
        correlation_id,
        item,
    )?;
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "tab_id": tab_id,
            "copy_record": record,
            "secret_exposed": false,
        }),
    })
}
