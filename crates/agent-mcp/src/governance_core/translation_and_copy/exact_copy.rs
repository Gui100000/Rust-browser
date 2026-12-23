//! Exact-copy document preparation, artifact registration, and MCP tool execution.

use std::path::{Path, PathBuf};
use std::sync::PoisonError;

use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, TabId, TrustLevel,
    redact_sensitive_text,
};
use file_normalizer::exact_copy::{
    AgentCopyPayload, ExactCopyDocument, ExactCopyExportConfig, ExportedCopyArtifact,
    build_exact_copy, extract_exact_copy_from_html, prepare_agent_copy_payload,
};
use serde_json::json;

use crate::governance_core::{
    GateOutcome, GovernanceCore, GovernanceServices, SansIoToolOutcome, extract_origin,
    record_mcp_action_log,
};
use crate::protocol::{AgentError, McpToolResponse};
use crate::session_handoff::HandoffArtifactRef;

use super::exact_copy_args::{
    parse_exact_copy_config, parse_exact_copy_scope, parse_include_marked_text,
    validate_and_confine_export_dir_override,
};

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

/// Executes the MCP `exact_copy_text` tool.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_exact_copy_text(
    core: &GovernanceCore,
    services: &GovernanceServices,
    tab_id: TabId,
    arguments: &serde_json::Value,
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
) -> SansIoToolOutcome {
    let scope = match parse_exact_copy_scope(arguments) {
        Ok(scope) => scope,
        Err(error) => {
            return SansIoToolOutcome::Reject {
                error,
                trigger_handoff: None,
            };
        }
    };
    let source_uri = match arguments.get("source_uri") {
        None | Some(serde_json::Value::Null) => None,
        Some(val) => match val.as_str() {
            Some(s) => Some(s.to_owned()),
            None => {
                return SansIoToolOutcome::Reject {
                    error: AgentError::Protocol(
                        "exact_copy_text argument `source_uri` must be a string".to_owned(),
                    ),
                    trigger_handoff: None,
                };
            }
        },
    };

    let export_dir_override: Option<PathBuf> = match arguments.get("export_dir") {
        None | Some(serde_json::Value::Null) => None,
        Some(val) => match validate_and_confine_export_dir_override(
            services,
            tab_id,
            actor,
            caller_trust,
            correlation_id,
            val,
        ) {
            Ok(dir) => Some(dir),
            Err(error) => {
                return SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                };
            }
        },
    };

    let config = match parse_exact_copy_config(arguments) {
        Ok(config) => config,
        Err(error) => {
            return SansIoToolOutcome::Reject {
                error,
                trigger_handoff: None,
            };
        }
    };

    let include_marked_text = match parse_include_marked_text(arguments) {
        Ok(flag) => flag,
        Err(error) => {
            return SansIoToolOutcome::Reject {
                error,
                trigger_handoff: None,
            };
        }
    };

    let doc = if let Some(raw_val) = arguments.get("raw_text") {
        let Some(raw_text) = raw_val.as_str() else {
            return SansIoToolOutcome::Reject {
                error: AgentError::Protocol(
                    "exact_copy_text argument `raw_text` must be a string".to_owned(),
                ),
                trigger_handoff: None,
            };
        };
        build_exact_copy(raw_text, scope, source_uri)
    } else if let Some(html_val) = arguments.get("html") {
        let Some(html) = html_val.as_str() else {
            return SansIoToolOutcome::Reject {
                error: AgentError::Protocol(
                    "exact_copy_text argument `html` must be a string".to_owned(),
                ),
                trigger_handoff: None,
            };
        };
        extract_exact_copy_from_html(html, scope, source_uri)
    } else {
        return SansIoToolOutcome::Reject {
            error: AgentError::Protocol(
                "exact_copy_text requires string argument `raw_text` or `html`".to_owned(),
            ),
            trigger_handoff: None,
        };
    };

    if doc.stats.char_count > config.max_inline_chars && caller_trust < TrustLevel::UserDirect {
        let origin = doc
            .source_uri
            .as_deref()
            .map(extract_origin)
            .filter(|o| !o.is_empty())
            .unwrap_or_else(|| "local://export".to_owned());
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = core.evaluate_taint_and_pre_auth(
            services,
            &origin,
            "exact_copy_text",
            ActionSensitivity::LocalFileUpload,
            caller_trust,
            tab_id,
            actor,
            correlation_id,
        ) {
            return SansIoToolOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
    }

    let (payload, handoff_artifacts) = match prepare_exact_copy_document_inner(
        services,
        Some(tab_id),
        actor,
        caller_trust,
        correlation_id,
        doc,
        export_dir_override.as_deref(),
        &config,
    ) {
        Ok(res) => res,
        Err(error) => {
            return SansIoToolOutcome::Reject {
                error,
                trigger_handoff: None,
            };
        }
    };

    let response_payload = match payload {
        AgentCopyPayload::Inline(inline_doc) => {
            let summary = &inline_doc.non_rendering_summary;
            let has_hidden_or_confusable = summary.has_hidden_security_chars()
                || summary.nbsp_count > 0
                || summary.other_invisible_count > 0;
            let marked_text_omitted = !include_marked_text && !has_hidden_or_confusable;
            let inline_payload = if marked_text_omitted {
                json!({
                    "source_uri": inline_doc.source_uri,
                    "scope": inline_doc.scope,
                    "raw_text": inline_doc.raw_text,
                    "stats": inline_doc.stats,
                    "non_rendering_summary": inline_doc.non_rendering_summary,
                })
            } else {
                json!(inline_doc)
            };
            json!({
                "tab_id": tab_id,
                "delivery": "inline",
                "truncated": false,
                "max_inline_chars": config.max_inline_chars,
                "marked_text_omitted": marked_text_omitted,
                "payload": inline_payload,
                "handoff_artifacts": handoff_artifacts,
            })
        }
        AgentCopyPayload::ExportedArtifact(artifact) => json!({
            "tab_id": tab_id,
            "delivery": "exported_artifact",
            "truncated": artifact.truncated,
            "max_inline_chars": config.max_inline_chars,
            "payload": artifact,
            "handoff_artifacts": handoff_artifacts,
        }),
    };

    SansIoToolOutcome::Response(McpToolResponse {
        success: true,
        payload: response_payload,
    })
}
