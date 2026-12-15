use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, TabId, TrustLevel,
    redact_sensitive_text,
};
use serde_json::json;
use web_engine::{
    AgentTranslationOverride, AuthorizedAgentTranslationOverride, SemanticGraph,
    TranslationOverrideProvenance, TranslationTargetLanguage,
};

use crate::protocol::{AgentError, McpToolResponse};

use super::{GovernanceServices, agent_translation_override_inner};

fn matches_authorized_target(
    raw_target: &str,
    authorized: &AuthorizedAgentTranslationOverride,
) -> bool {
    let trimmed = raw_target.trim();
    match authorized.override_mode() {
        AgentTranslationOverride::DefaultEnglish => trimmed.eq_ignore_ascii_case("en"),
        AgentTranslationOverride::OriginalLanguage => {
            trimmed.eq_ignore_ascii_case("original_language")
        }
        AgentTranslationOverride::UserRequestedLanguage(lang) => {
            TranslationTargetLanguage::parse(trimmed)
                .is_ok_and(|parsed| parsed.as_str().eq_ignore_ascii_case(lang.as_str()))
        }
    }
}

fn resolve_effective_translation_override(
    services: &GovernanceServices,
    tab_id: TabId,
    arguments: &serde_json::Value,
    actor: &ActorIdentity,
    mode: ControlMode,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
) -> Result<AuthorizedAgentTranslationOverride, AgentError> {
    let tab_override = agent_translation_override_inner(services, tab_id);
    let Some(target_val) = arguments.get("target_language") else {
        return Ok(tab_override);
    };
    if target_val.is_null() {
        return Ok(tab_override);
    }
    let Some(raw_target) = target_val.as_str() else {
        return Err(AgentError::Protocol(
            "translate_page argument `target_language` must be a string".to_owned(),
        ));
    };
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return Err(AgentError::Protocol(
            "translate_page argument `target_language` must not be empty".to_owned(),
        ));
    }

    if caller_trust != TrustLevel::UserDirect {
        if matches_authorized_target(trimmed, &tab_override) {
            return Ok(tab_override);
        }
        let redacted_target = redact_sensitive_text(trimmed);
        let deny_reason = format!(
            "only UserDirect human callers may override translate_page target_language (`{redacted_target}`)"
        );
        let err = AgentError::TaintDenied(deny_reason.clone());
        let summary = format!(
            "denied translate_page target_language override (`{redacted_target}`) on tab {}: trust {caller_trust:?}",
            tab_id.0
        );
        services.record_audit(
            actor.clone(),
            caller_trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::SensitiveAction,
            AuditOutcome::Denied {
                reason: deny_reason,
            },
            summary.clone(),
        );
        services.record_browser_action(
            "mcp",
            actor,
            mode,
            caller_trust,
            Some(tab_id),
            "translate_page",
            Some(&redacted_target),
            summary,
            correlation_id,
            Some(&err),
        );
        return Err(err);
    }

    if trimmed.eq_ignore_ascii_case("original_language") {
        AgentTranslationOverride::OriginalLanguage
            .authorize(TranslationOverrideProvenance::ExplicitUserRequest)
            .map_err(AgentError::Engine)
    } else if trimmed.eq_ignore_ascii_case("en") {
        Ok(AuthorizedAgentTranslationOverride::default_english())
    } else {
        let parsed = TranslationTargetLanguage::parse(trimmed).map_err(AgentError::Engine)?;
        AgentTranslationOverride::UserRequestedLanguage(parsed)
            .authorize(TranslationOverrideProvenance::ExplicitUserRequest)
            .map_err(AgentError::Engine)
    }
}

/// Executes the MCP `translate_page` tool against an already-extracted [`SemanticGraph`].
///
/// Honors per-tab [`AuthorizedAgentTranslationOverride`] (defaulting fail-closed to exact
/// English `"en"`), rejects untrusted `target_language` override attempts with
/// [`AgentError::TaintDenied`], invokes [`web_engine::WebPageTranslationEngine::translate_graph_for_agent`]
/// without holding any lock, tags the returned payload as [`TrustLevel::UntrustedWebContent`],
/// and records redacted audit and browser action-log entries.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_translate_page_on_graph(
    services: &GovernanceServices,
    tab_id: TabId,
    graph: &SemanticGraph,
    arguments: &serde_json::Value,
    actor: &ActorIdentity,
    mode: ControlMode,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
) -> Result<McpToolResponse, AgentError> {
    let source_lang_hint = match arguments.get("source_language") {
        None | Some(serde_json::Value::Null) => None,
        Some(val) => match val.as_str() {
            Some(s) => Some(s.trim().to_owned()),
            None => {
                return Err(AgentError::Protocol(
                    "translate_page argument `source_language` must be a string".to_owned(),
                ));
            }
        },
    };

    let effective_override = resolve_effective_translation_override(
        services,
        tab_id,
        arguments,
        actor,
        mode,
        caller_trust,
        correlation_id,
    )?;

    let translation_engine = services.translation_engine();
    let result = translation_engine
        .translate_graph_for_agent(graph, &effective_override, source_lang_hint.as_deref())
        .map_err(AgentError::Engine)?;

    let redacted_url = redact_sensitive_text(&graph.url);
    let target_label = redact_sensitive_text(&result.target_language);
    let summary = format!(
        "translated page on tab {} ({redacted_url}) to `{target_label}` (translated={}, verbatim={}, cache_hit={})",
        tab_id.0, result.translated_count, result.preserved_verbatim_count, result.cache_hit
    );
    services.record_audit(
        actor.clone(),
        caller_trust,
        correlation_id,
        Some(tab_id),
        AuditEventKind::McpToolCall,
        AuditOutcome::Allowed,
        summary.clone(),
    );
    services.record_browser_action(
        "mcp",
        actor,
        mode,
        caller_trust,
        Some(tab_id),
        "translate_page",
        if redacted_url.is_empty() {
            None
        } else {
            Some(redacted_url.as_str())
        },
        summary,
        correlation_id,
        None,
    );

    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "tab_id": tab_id,
            "url": graph.url,
            "source_language": result.source_language,
            "target_language": result.target_language,
            "audience": result.audience,
            "override": effective_override.override_mode(),
            "provenance": effective_override.provenance(),
            "translated_count": result.translated_count,
            "preserved_verbatim_count": result.preserved_verbatim_count,
            "cache_hit": result.cache_hit,
            "translated_graph": result.translated_graph,
            "segments": result.segments,
            "trust": TrustLevel::UntrustedWebContent,
        }),
    })
}
