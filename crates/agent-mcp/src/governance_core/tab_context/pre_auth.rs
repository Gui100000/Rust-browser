use browser_core::{
    ActionRiskLevel, ActorIdentity, AuditEventKind, AuditOutcome, ControlMode,
    HumanAuthorizationResponse, PreAuthorizationGrant, PreAuthorizationScope, TabId, TrustLevel,
    redact_sensitive_text, sanitize_optional_auth_message,
};
use serde_json::json;

use crate::protocol::{AgentError, McpToolResponse};

use super::super::{GovernanceServices, audit_outcome_for_error, record_mcp_action_log};
use super::inspection::map_tab_context_error;

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_human_authorization_response_inner(
    services: &GovernanceServices,
    tab_id: Option<TabId>,
    actor: &ActorIdentity,
    approver_trust: TrustLevel,
    correlation_id: Option<&str>,
    scope: PreAuthorizationScope,
    max_risk_level: ActionRiskLevel,
    human_rationale: &str,
    response: &HumanAuthorizationResponse,
) -> Result<Option<PreAuthorizationGrant>, AgentError> {
    let result = services
        .pre_auth_store
        .apply_human_response(
            approver_trust,
            scope.clone(),
            max_risk_level,
            human_rationale,
            response,
        )
        .map_err(map_tab_context_error);

    let redacted_msg = response
        .human_message
        .as_deref()
        .map(redact_sensitive_text)
        .unwrap_or_default();
    let redacted_rationale = redact_sensitive_text(human_rationale);

    match &result {
        Ok(Some(grant)) => {
            let summary = if redacted_msg.is_empty() {
                format!(
                    "human authorization {:?} granted `{}` for {}::{} (rationale={redacted_rationale})",
                    response.decision, grant.grant_id, scope.origin, scope.action_kind
                )
            } else {
                format!(
                    "human authorization {:?} granted `{}` for {}::{} (rationale={redacted_rationale}, human_message={redacted_msg})",
                    response.decision, grant.grant_id, scope.origin, scope.action_kind
                )
            };
            services.record_audit(
                actor.clone(),
                approver_trust,
                correlation_id,
                tab_id,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Approved,
                summary.clone(),
            );
            record_mcp_action_log(
                &services.action_log,
                actor,
                ControlMode::HumanGui,
                approver_trust,
                tab_id,
                "pre_auth_respond",
                Some(&scope.origin),
                summary,
                correlation_id,
                None,
            );
        }
        Ok(None) => {
            let summary = if redacted_msg.is_empty() {
                format!(
                    "human authorization {:?} denied {}::{} (rationale={redacted_rationale})",
                    response.decision, scope.origin, scope.action_kind
                )
            } else {
                format!(
                    "human authorization {:?} denied {}::{} (rationale={redacted_rationale}, human_message={redacted_msg})",
                    response.decision, scope.origin, scope.action_kind
                )
            };
            services.record_audit(
                actor.clone(),
                approver_trust,
                correlation_id,
                tab_id,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: if redacted_msg.is_empty() {
                        redacted_rationale
                    } else {
                        redacted_msg
                    },
                },
                summary.clone(),
            );
            record_mcp_action_log(
                &services.action_log,
                actor,
                ControlMode::HumanGui,
                approver_trust,
                tab_id,
                "pre_auth_respond",
                Some(&scope.origin),
                summary,
                correlation_id,
                None,
            );
        }
        Err(err) => {
            let summary = format!(
                "human authorization response failed for {}::{} (trust={approver_trust:?}): {err}",
                scope.origin, scope.action_kind
            );
            services.record_audit(
                actor.clone(),
                approver_trust,
                correlation_id,
                tab_id,
                AuditEventKind::SensitiveAction,
                audit_outcome_for_error(err),
                summary.clone(),
            );
            record_mcp_action_log(
                &services.action_log,
                actor,
                ControlMode::HumanGui,
                approver_trust,
                tab_id,
                "pre_auth_respond",
                Some(&scope.origin),
                summary,
                correlation_id,
                Some(err),
            );
        }
    }
    result
}

pub(crate) fn execute_pre_auth_respond(
    services: &GovernanceServices,
    tab_id: Option<TabId>,
    arguments: &serde_json::Value,
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
) -> Result<McpToolResponse, AgentError> {
    if caller_trust != TrustLevel::UserDirect {
        let deny_reason =
            "only UserDirect human callers may submit human authorization responses".to_owned();
        services.record_audit(
            actor.clone(),
            caller_trust,
            correlation_id,
            tab_id,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Denied {
                reason: deny_reason.clone(),
            },
            format!("denied MCP pre_auth_respond: trust {caller_trust:?}"),
        );
        return Err(AgentError::TaintDenied(deny_reason));
    }

    let scope = if let Some(scope_val) = arguments.get("scope")
        && !scope_val.is_null()
    {
        serde_json::from_value::<PreAuthorizationScope>(scope_val.clone()).map_err(|err| {
            AgentError::Protocol(format!("invalid pre_auth_respond `scope`: {err}"))
        })?
    } else {
        let origin = arguments
            .get("origin")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "pre_auth_respond requires `scope` or string argument `origin`".to_owned(),
                )
            })?;
        let action_kind = arguments
            .get("action_kind")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                AgentError::Protocol(
                    "pre_auth_respond requires `scope` or string argument `action_kind`".to_owned(),
                )
            })?;
        let scope_actor = match arguments.get("actor") {
            None | Some(serde_json::Value::Null) => None,
            Some(val) => Some(
                val.as_str()
                    .ok_or_else(|| AgentError::Protocol("`actor` must be a string".to_owned()))?
                    .to_owned(),
            ),
        };
        PreAuthorizationScope::new(origin, action_kind, scope_actor)?
    };

    let max_risk_level = match arguments.get("max_risk_level") {
        Some(val) if !val.is_null() => serde_json::from_value::<ActionRiskLevel>(val.clone())
            .map_err(|err| {
                AgentError::Protocol(format!("invalid pre_auth_respond `max_risk_level`: {err}"))
            })?,
        _ => {
            return Err(AgentError::Protocol(
                "pre_auth_respond requires `max_risk_level`".to_owned(),
            ));
        }
    };

    let human_rationale = arguments
        .get("human_rationale")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol(
                "pre_auth_respond requires string argument `human_rationale`".to_owned(),
            )
        })?;

    let response_val = arguments
        .get("response")
        .ok_or_else(|| AgentError::Protocol("pre_auth_respond requires `response`".to_owned()))?;
    let mut response: HumanAuthorizationResponse = serde_json::from_value(response_val.clone())
        .map_err(|err| {
            AgentError::Protocol(format!("invalid pre_auth_respond `response`: {err}"))
        })?;
    // Sanitize & validate human_message (<= 1,000 chars, strip bidi/control/zero-width chars).
    response.human_message = sanitize_optional_auth_message(response.human_message.as_deref())?;

    let grant = apply_human_authorization_response_inner(
        services,
        tab_id,
        actor,
        caller_trust,
        correlation_id,
        scope,
        max_risk_level,
        human_rationale,
        &response,
    )?;

    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "decision": response.decision,
            "human_message": response.human_message,
            "grant": grant,
        }),
    })
}
