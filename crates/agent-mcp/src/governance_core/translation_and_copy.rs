use std::path::{Path, PathBuf};
use std::sync::PoisonError;

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, TabId, TrustLevel,
    redact_sensitive_text,
};
use file_normalizer::exact_copy::{
    AgentCopyPayload, DEFAULT_EXPORT_PREVIEW_CHARS, ExactCopyDocument, ExactCopyExportConfig,
    ExactCopyScope, ExportedCopyArtifact, MAX_INLINE_AGENT_COPY_CHARS, build_exact_copy,
    extract_exact_copy_from_html, prepare_agent_copy_payload,
};
use serde_json::json;
use web_engine::{
    AgentTranslationOverride, AuthorizedAgentTranslationOverride, TranslationOverrideProvenance,
    TranslationTargetLanguage,
};

use crate::protocol::{AgentError, McpToolResponse};
use crate::session_handoff::HandoffArtifactRef;

use super::{GovernanceServices, record_mcp_action_log};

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

fn register_exported_copy_artifacts(
    services: &GovernanceServices,
    artifact: &ExportedCopyArtifact,
) -> Vec<HandoffArtifactRef> {
    let short_hash = &artifact.sha256[..16.min(artifact.sha256.len())];
    let mut refs = Vec::new();
    let raw_ref = services
        .session_handoff_workspace
        .register_artifact(HandoffArtifactRef {
            kind: "exact_copy_raw".to_owned(),
            path_or_uri: artifact.raw_artifact_path.display().to_string(),
            summary: format!(
                "Untruncated exact copy raw text ({} chars, {} bytes, {} lines, sha256={short_hash})",
                artifact.stats.char_count, artifact.stats.byte_len, artifact.stats.line_count
            ),
        });
    refs.push(raw_ref);

    if let Some(ref marked_path) = artifact.marked_artifact_path {
        let marked_ref =
            services
                .session_handoff_workspace
                .register_artifact(HandoffArtifactRef {
                    kind: "exact_copy_marked".to_owned(),
                    path_or_uri: marked_path.display().to_string(),
                    summary: format!(
                        "Untruncated exact copy marked text ({} non-rendering chars, sha256={short_hash})",
                        artifact.non_rendering_summary.total_count
                    ),
                });
        refs.push(marked_ref);
    }

    refs
}

/// Prepares an [`AgentCopyPayload`] from an [`ExactCopyDocument`], automatically exporting
/// untruncated artifacts to `export_dir` (or the configured workspace export directory) and
/// registering exported [`HandoffArtifactRef`] entries in [`crate::SessionHandoffWorkspace`]
/// whenever `doc.stats.char_count > config.max_inline_chars`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_exact_copy_document_inner(
    services: &GovernanceServices,
    tab_id: Option<TabId>,
    actor: &ActorIdentity,
    trust: TrustLevel,
    correlation_id: Option<&str>,
    doc: ExactCopyDocument,
    export_dir_override: Option<&Path>,
    config: &ExactCopyExportConfig,
) -> Result<(AgentCopyPayload, Vec<HandoffArtifactRef>), AgentError> {
    let char_count = doc.stats.char_count;
    let payload = if char_count <= config.max_inline_chars {
        prepare_agent_copy_payload(doc, Path::new(""), config)
            .map_err(|err| AgentError::Protocol(err.to_string()))?
    } else {
        let resolved_dir: PathBuf = match export_dir_override {
            Some(dir) => dir.to_path_buf(),
            None => services
                .exact_copy_export_dir
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
                .ok_or_else(|| {
                    AgentError::Protocol(format!(
                        "exact_copy content ({char_count} chars) exceeds max_inline_chars ({}) and requires a configured export_dir",
                        config.max_inline_chars
                    ))
                })?,
        };
        prepare_agent_copy_payload(doc, &resolved_dir, config)
            .map_err(|err| AgentError::Protocol(err.to_string()))?
    };

    let (handoff_artifacts, summary) = match &payload {
        AgentCopyPayload::Inline(inline_doc) => (
            Vec::new(),
            format!(
                "prepared inline exact_copy payload ({} chars, {} non-rendering chars)",
                inline_doc.stats.char_count, inline_doc.non_rendering_summary.total_count
            ),
        ),
        AgentCopyPayload::ExportedArtifact(artifact) => {
            let refs = register_exported_copy_artifacts(services, artifact);
            let redacted_path =
                redact_sensitive_text(&artifact.raw_artifact_path.display().to_string());
            (
                refs,
                format!(
                    "exported untruncated exact_copy artifact ({} chars, truncated={}, path={redacted_path})",
                    artifact.stats.char_count, artifact.truncated
                ),
            )
        }
    };

    services.record_audit(
        actor.clone(),
        trust,
        correlation_id,
        tab_id,
        AuditEventKind::McpToolCall,
        AuditOutcome::Allowed,
        summary.clone(),
    );
    record_mcp_action_log(
        &services.action_log,
        actor,
        ControlMode::AutonomousAgent,
        trust,
        tab_id,
        "exact_copy_text",
        None,
        summary,
        correlation_id,
        None,
    );

    Ok((payload, handoff_artifacts))
}

fn parse_exact_copy_scope(arguments: &serde_json::Value) -> Result<ExactCopyScope, AgentError> {
    let Some(raw) = arguments.get("scope") else {
        return Ok(ExactCopyScope::Selection);
    };
    let scope_str = raw.as_str().ok_or_else(|| {
        AgentError::Protocol("exact_copy_text argument `scope` must be a string".to_owned())
    })?;
    match scope_str {
        "selection" => Ok(ExactCopyScope::Selection),
        "code_block" => Ok(ExactCopyScope::CodeBlock),
        "full_page_select_all" => Ok(ExactCopyScope::FullPageSelectAll),
        other => Err(AgentError::Protocol(format!(
            "unsupported exact_copy_text scope `{other}`; expected `selection`, `code_block`, or `full_page_select_all`"
        ))),
    }
}

fn parse_exact_copy_config(
    arguments: &serde_json::Value,
) -> Result<ExactCopyExportConfig, AgentError> {
    let max_inline_chars = match arguments.get("max_inline_chars") {
        None => MAX_INLINE_AGENT_COPY_CHARS,
        Some(val) => {
            let parsed = val.as_u64().ok_or_else(|| {
                AgentError::Protocol(
                    "exact_copy_text argument `max_inline_chars` must be a positive integer"
                        .to_owned(),
                )
            })?;
            let as_usize = usize::try_from(parsed).unwrap_or(MAX_INLINE_AGENT_COPY_CHARS);
            if as_usize == 0 || as_usize > MAX_INLINE_AGENT_COPY_CHARS {
                return Err(AgentError::Protocol(format!(
                    "exact_copy_text `max_inline_chars` must be within 1..={MAX_INLINE_AGENT_COPY_CHARS}"
                )));
            }
            as_usize
        }
    };

    let preview_chars = match arguments.get("preview_chars") {
        None => DEFAULT_EXPORT_PREVIEW_CHARS,
        Some(val) => {
            let parsed = val.as_u64().ok_or_else(|| {
                AgentError::Protocol(
                    "exact_copy_text argument `preview_chars` must be a non-negative integer"
                        .to_owned(),
                )
            })?;
            usize::try_from(parsed)
                .unwrap_or(DEFAULT_EXPORT_PREVIEW_CHARS)
                .min(MAX_INLINE_AGENT_COPY_CHARS)
        }
    };

    let include_marked_artifact = match arguments.get("include_marked_artifact") {
        None => true,
        Some(val) => val.as_bool().ok_or_else(|| {
            AgentError::Protocol(
                "exact_copy_text argument `include_marked_artifact` must be a boolean".to_owned(),
            )
        })?,
    };

    let artifact_prefix = match arguments.get("artifact_prefix") {
        None => "exact_copy".to_owned(),
        Some(val) => val
            .as_str()
            .ok_or_else(|| {
                AgentError::Protocol(
                    "exact_copy_text argument `artifact_prefix` must be a string".to_owned(),
                )
            })?
            .to_owned(),
    };

    Ok(ExactCopyExportConfig {
        max_inline_chars,
        preview_chars,
        include_marked_artifact,
        artifact_prefix,
    })
}

/// Executes the MCP `exact_copy_text` tool.
pub(crate) fn execute_exact_copy_text(
    services: &GovernanceServices,
    tab_id: TabId,
    arguments: &serde_json::Value,
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
) -> Result<McpToolResponse, AgentError> {
    let scope = parse_exact_copy_scope(arguments)?;
    let source_uri = match arguments.get("source_uri") {
        None | Some(serde_json::Value::Null) => None,
        Some(val) => Some(
            val.as_str()
                .ok_or_else(|| {
                    AgentError::Protocol(
                        "exact_copy_text argument `source_uri` must be a string".to_owned(),
                    )
                })?
                .to_owned(),
        ),
    };

    let export_dir_override: Option<PathBuf> = match arguments.get("export_dir") {
        None | Some(serde_json::Value::Null) => None,
        Some(val) => {
            if caller_trust == TrustLevel::UntrustedWebContent {
                let deny_reason =
                    "untrusted web content cannot override exact_copy_text `export_dir`".to_owned();
                services.record_audit(
                    actor.clone(),
                    caller_trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    "denied untrusted exact_copy_text export_dir override",
                );
                return Err(AgentError::TaintDenied(deny_reason));
            }
            let raw_dir = val.as_str().ok_or_else(|| {
                AgentError::Protocol(
                    "exact_copy_text argument `export_dir` must be a string".to_owned(),
                )
            })?;
            if raw_dir.trim().is_empty() || raw_dir.contains('\0') {
                return Err(AgentError::Protocol(
                    "exact_copy_text `export_dir` must be a non-empty valid path".to_owned(),
                ));
            }
            Some(PathBuf::from(raw_dir))
        }
    };

    let config = parse_exact_copy_config(arguments)?;

    let doc = if let Some(raw_val) = arguments.get("raw_text") {
        let raw_text = raw_val.as_str().ok_or_else(|| {
            AgentError::Protocol("exact_copy_text argument `raw_text` must be a string".to_owned())
        })?;
        build_exact_copy(raw_text, scope, source_uri)
    } else if let Some(html_val) = arguments.get("html") {
        let html = html_val.as_str().ok_or_else(|| {
            AgentError::Protocol("exact_copy_text argument `html` must be a string".to_owned())
        })?;
        extract_exact_copy_from_html(html, scope, source_uri)
    } else {
        return Err(AgentError::Protocol(
            "exact_copy_text requires string argument `raw_text` or `html`".to_owned(),
        ));
    };

    let (payload, handoff_artifacts) = prepare_exact_copy_document_inner(
        services,
        Some(tab_id),
        actor,
        caller_trust,
        correlation_id,
        doc,
        export_dir_override.as_deref(),
        &config,
    )?;

    let response_payload = match payload {
        AgentCopyPayload::Inline(inline_doc) => json!({
            "tab_id": tab_id,
            "delivery": "inline",
            "truncated": false,
            "max_inline_chars": config.max_inline_chars,
            "payload": inline_doc,
            "handoff_artifacts": handoff_artifacts,
        }),
        AgentCopyPayload::ExportedArtifact(artifact) => json!({
            "tab_id": tab_id,
            "delivery": "exported_artifact",
            "truncated": artifact.truncated,
            "max_inline_chars": config.max_inline_chars,
            "payload": artifact,
            "handoff_artifacts": handoff_artifacts,
        }),
    };

    Ok(McpToolResponse {
        success: true,
        payload: response_payload,
    })
}
