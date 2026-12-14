use std::collections::BTreeMap;

use browser_core::{
    ActionRiskLevel, ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, CoreError,
    HumanAuthorizationResponse, PreAuthorizationGrant, PreAuthorizationScope, SecondaryTabContext,
    SelectiveCopyItem, SelectiveCopyRecord, StoragePartitionId, TabContextMode, TabId, TrustLevel,
    UnifiedSharedRiskAck, redact_sensitive_text, sanitize_auth_message,
    sanitize_optional_auth_message,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::protocol::{AgentError, McpToolResponse};

use super::{GovernanceServices, audit_outcome_for_error, record_mcp_action_log};

/// Metadata-only, redacted inspection snapshot of a tab's [`SecondaryTabContext`].
///
/// Never exposes raw secrets, OAuth handle values, or unredacted storage payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabContextInspection {
    /// Tab identifier owning this dual context.
    pub tab_id: TabId,
    /// Active [`TabContextMode`] (`DualIsolated` by default).
    pub mode: TabContextMode,
    /// Convenience flag indicating whether `mode == TabContextMode::DualIsolated`.
    pub is_dual_isolated: bool,
    /// Recorded human risk acknowledgment when opted into [`TabContextMode::UnifiedShared`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unified_risk_ack: Option<UnifiedSharedRiskAck>,
    /// Dedicated OAuth/cookie partition identifier for the tab's agent context.
    pub oauth_cookie_partition_id: String,
    /// Dedicated DOM/storage partition identifier for the tab's agent context.
    pub storage_partition_id: StoragePartitionId,
    /// Dedicated secret/vault partition identifier for the tab's agent context.
    pub vault_partition_id: String,
    /// Redacted view of isolated agent settings (every value passed through secret redaction).
    pub redacted_settings: BTreeMap<String, String>,
    /// Number of cookie partition entry references selectively copied from Human -> Agent.
    pub copied_cookies_count: usize,
    /// Number of OAuth handle references selectively copied from Human -> Agent.
    pub copied_oauth_handles_count: usize,
    /// Number of origin-scoped storage entries selectively copied from Human -> Agent.
    pub copied_storage_entries_count: usize,
    /// Redacted Human -> Agent selective-copy audit trail for this tab.
    pub copy_audit_log: Vec<SelectiveCopyRecord>,
    /// Un-bypassable security invariant: agent terminal sandboxing is always required (`true`).
    pub terminal_sandbox_required: bool,
    /// Un-bypassable security invariant: HITL gate before real-terminal promotion is always
    /// required (`true`).
    pub hitl_terminal_promotion_required: bool,
    /// Always `false`: inspection responses never expose raw secret values.
    pub secret_exposed: bool,
}

impl TabContextInspection {
    /// Projects a [`SecondaryTabContext`] into a redacted, metadata-only [`TabContextInspection`].
    #[must_use]
    pub fn from_context(ctx: &SecondaryTabContext) -> Self {
        let profile = ctx.agent_profile();
        let redacted_settings = profile
            .settings
            .iter()
            .map(|(k, v)| (k.clone(), redact_sensitive_text(v)))
            .collect();
        Self {
            tab_id: ctx.tab_id,
            mode: ctx.mode(),
            is_dual_isolated: ctx.is_dual_isolated(),
            unified_risk_ack: ctx.unified_risk_ack().cloned(),
            oauth_cookie_partition_id: profile.oauth_cookie_partition_id.clone(),
            storage_partition_id: profile.storage_partition_id.clone(),
            vault_partition_id: profile.vault_partition_id.clone(),
            redacted_settings,
            copied_cookies_count: profile.copied_cookies.len(),
            copied_oauth_handles_count: profile.copied_oauth_handles.len(),
            copied_storage_entries_count: profile.copied_storage_entries.len(),
            copy_audit_log: ctx.copy_audit_log().to_vec(),
            terminal_sandbox_required: ctx.is_terminal_sandbox_required(),
            hitl_terminal_promotion_required: ctx.is_hitl_terminal_promotion_required(),
            secret_exposed: false,
        }
    }
}

pub(crate) fn map_tab_context_error(err: CoreError) -> AgentError {
    match err {
        CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
        other => AgentError::Core(other),
    }
}

pub(crate) fn parse_optional_auth_message_arg(
    arguments: &serde_json::Value,
    key: &str,
) -> Result<Option<String>, AgentError> {
    match arguments.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(val) => {
            let raw = val
                .as_str()
                .ok_or_else(|| AgentError::Protocol(format!("`{key}` must be a string")))?;
            sanitize_auth_message(raw)
                .map(Some)
                .map_err(AgentError::Core)
        }
    }
}

pub(crate) fn inspect_tab_context_inner(
    services: &GovernanceServices,
    tab_id: TabId,
) -> Result<TabContextInspection, AgentError> {
    let ctx = services
        .tab_context_registry
        .get_tab_context(tab_id)
        .map_err(map_tab_context_error)?
        .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))?;
    Ok(TabContextInspection::from_context(&ctx))
}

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
