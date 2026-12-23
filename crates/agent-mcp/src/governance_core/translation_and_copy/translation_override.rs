//! Per-tab AI agent translation override governance and MCP tool executors.

use std::sync::PoisonError;

use browser_core::{ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, TabId, TrustLevel};
use serde_json::json;
use web_engine::{
    AgentTranslationOverride, AuthorizedAgentTranslationOverride, TranslationOverrideProvenance,
    TranslationTargetLanguage,
};

use crate::governance_core::{GovernanceServices, record_mcp_action_log};
use crate::protocol::{AgentError, McpToolResponse};

fn effective_target_language_json(override_mode: &AgentTranslationOverride) -> serde_json::Value {
    match override_mode {
        AgentTranslationOverride::DefaultEnglish => json!("en"),
        AgentTranslationOverride::OriginalLanguage => serde_json::Value::Null,
        AgentTranslationOverride::UserRequestedLanguage(lang) => json!(lang.as_str()),
    }
}

fn describe_override_mode(override_mode: &AgentTranslationOverride) -> String {
    match override_mode {
        AgentTranslationOverride::DefaultEnglish => "default_english (en)".to_owned(),
        AgentTranslationOverride::OriginalLanguage => "original_language".to_owned(),
        AgentTranslationOverride::UserRequestedLanguage(lang) => {
            format!("user_requested_language ({})", lang.as_str())
        }
    }
}

fn encode_translation_override_payload(
    tab_id: TabId,
    authorized: &AuthorizedAgentTranslationOverride,
) -> serde_json::Value {
    let mode = authorized.override_mode();
    json!({
        "tab_id": tab_id,
        "override": mode,
        "provenance": authorized.provenance(),
        "effective_target_language": effective_target_language_json(mode),
        "is_custom_override": mode.is_custom_override(),
    })
}

/// Returns the active [`AuthorizedAgentTranslationOverride`] for `tab_id`, defaulting fail-closed
/// to [`AuthorizedAgentTranslationOverride::default_english`].
pub(crate) fn agent_translation_override_inner(
    services: &GovernanceServices,
    tab_id: TabId,
) -> AuthorizedAgentTranslationOverride {
    services
        .agent_translation_overrides
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&tab_id)
        .cloned()
        .unwrap_or_else(AuthorizedAgentTranslationOverride::default_english)
}

/// Sets or updates the per-tab [`AgentTranslationOverride`] for AI agents.
///
/// Strictly requires [`TrustLevel::UserDirect`]; fails closed with [`AgentError::TaintDenied`]
/// for [`TrustLevel::UntrustedWebContent`], [`TrustLevel::ExternalToolOutput`], or any other
/// non-`UserDirect` provenance. Records redacted, non-pausable entries to both `AuditSink` and
/// `BrowserActionLogStore`.
pub(crate) fn set_agent_translation_override_inner(
    services: &GovernanceServices,
    tab_id: TabId,
    actor: &ActorIdentity,
    actor_trust: TrustLevel,
    correlation_id: Option<&str>,
    override_mode: AgentTranslationOverride,
) -> Result<AuthorizedAgentTranslationOverride, AgentError> {
    let mode_desc = describe_override_mode(&override_mode);
    if actor_trust != TrustLevel::UserDirect {
        let deny_reason =
            "only UserDirect human callers may set or change the AI agent translation override"
                .to_owned();
        let err = AgentError::TaintDenied(deny_reason.clone());
        services.record_audit(
            actor.clone(),
            actor_trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::SensitiveAction,
            AuditOutcome::Denied {
                reason: deny_reason,
            },
            format!(
                "denied agent translation override ({mode_desc}) for tab {}: trust {actor_trust:?}",
                tab_id.0
            ),
        );
        record_mcp_action_log(
            &services.action_log,
            actor,
            ControlMode::AutonomousAgent,
            actor_trust,
            Some(tab_id),
            "set_agent_translation_override",
            Some(&mode_desc),
            format!(
                "denied agent translation override ({mode_desc}) on tab {}: trust {actor_trust:?}",
                tab_id.0
            ),
            correlation_id,
            Some(&err),
        );
        return Err(err);
    }

    let authorized = if override_mode.is_custom_override() {
        override_mode
            .authorize(TranslationOverrideProvenance::ExplicitUserRequest)
            .map_err(AgentError::Engine)?
    } else {
        AuthorizedAgentTranslationOverride::default_english()
    };

    {
        let mut map = services
            .agent_translation_overrides
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if authorized.override_mode().is_custom_override() {
            map.insert(tab_id, authorized.clone());
        } else {
            map.remove(&tab_id);
        }
    }

    let summary = format!(
        "set agent translation override to {mode_desc} for tab {}",
        tab_id.0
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
        "set_agent_translation_override",
        Some(&mode_desc),
        summary,
        correlation_id,
        None,
    );

    Ok(authorized)
}

/// Clears any per-tab custom agent translation override, restoring the default English (`"en"`)
/// policy. Strictly requires [`TrustLevel::UserDirect`].
pub(crate) fn clear_agent_translation_override_inner(
    services: &GovernanceServices,
    tab_id: TabId,
    actor: &ActorIdentity,
    actor_trust: TrustLevel,
    correlation_id: Option<&str>,
) -> Result<AuthorizedAgentTranslationOverride, AgentError> {
    if actor_trust != TrustLevel::UserDirect {
        let deny_reason =
            "only UserDirect human callers may clear the AI agent translation override".to_owned();
        let err = AgentError::TaintDenied(deny_reason.clone());
        services.record_audit(
            actor.clone(),
            actor_trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::SensitiveAction,
            AuditOutcome::Denied {
                reason: deny_reason,
            },
            format!(
                "denied clearing agent translation override for tab {}: trust {actor_trust:?}",
                tab_id.0
            ),
        );
        record_mcp_action_log(
            &services.action_log,
            actor,
            ControlMode::AutonomousAgent,
            actor_trust,
            Some(tab_id),
            "set_agent_translation_override",
            Some("default_english"),
            format!(
                "denied clearing agent translation override on tab {}: trust {actor_trust:?}",
                tab_id.0
            ),
            correlation_id,
            Some(&err),
        );
        return Err(err);
    }

    services.clear_agent_translation_override_for_tab(tab_id);
    let default_override = AuthorizedAgentTranslationOverride::default_english();
    let summary = format!(
        "cleared agent translation override for tab {} (restored default_english)",
        tab_id.0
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
        "set_agent_translation_override",
        Some("default_english"),
        summary,
        correlation_id,
        None,
    );

    Ok(default_override)
}

fn parse_agent_translation_override_arguments(
    arguments: &serde_json::Value,
) -> Result<AgentTranslationOverride, AgentError> {
    let mode = arguments
        .get("mode")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol(
                "set_agent_translation_override requires string argument `mode` (`default_english`, `original_language`, or `user_requested_language`)"
                    .to_owned(),
            )
        })?;
    match mode {
        "default_english" => Ok(AgentTranslationOverride::DefaultEnglish),
        "original_language" => Ok(AgentTranslationOverride::OriginalLanguage),
        "user_requested_language" => {
            let raw_lang = arguments
                .get("language")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    AgentError::Protocol(
                        "set_agent_translation_override with mode `user_requested_language` requires string argument `language` (RFC 5646 BCP-47)"
                            .to_owned(),
                    )
                })?;
            let parsed = TranslationTargetLanguage::parse(raw_lang).map_err(AgentError::Engine)?;
            Ok(AgentTranslationOverride::UserRequestedLanguage(parsed))
        }
        other => Err(AgentError::Protocol(format!(
            "unsupported agent translation override mode `{other}`; expected `default_english`, `original_language`, or `user_requested_language`"
        ))),
    }
}

/// Executes the MCP `set_agent_translation_override` tool.
pub(crate) fn execute_set_agent_translation_override(
    services: &GovernanceServices,
    tab_id: TabId,
    arguments: &serde_json::Value,
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
) -> Result<McpToolResponse, AgentError> {
    let override_mode = parse_agent_translation_override_arguments(arguments)?;
    let authorized = set_agent_translation_override_inner(
        services,
        tab_id,
        actor,
        caller_trust,
        correlation_id,
        override_mode,
    )?;
    Ok(McpToolResponse {
        success: true,
        payload: encode_translation_override_payload(tab_id, &authorized),
    })
}

/// Executes the MCP `get_agent_translation_override` tool.
pub(crate) fn execute_get_agent_translation_override(
    services: &GovernanceServices,
    tab_id: TabId,
) -> McpToolResponse {
    let authorized = agent_translation_override_inner(services, tab_id);
    McpToolResponse {
        success: true,
        payload: encode_translation_override_payload(tab_id, &authorized),
    }
}
