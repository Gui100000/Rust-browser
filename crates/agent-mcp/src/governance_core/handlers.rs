use browser_core::{
    ActionLogAnalyzer, ActionLogFileFormat, ActorIdentity, AuditEventKind, AuditOutcome,
    AuthorizationRequest, BrowserActionLogStore, CoreError, PreAuthorizationDecision,
    PreAuthorizationStore, TabId, TrustLevel, redact_sensitive_text,
};
use serde_json::json;

use crate::protocol::{AgentError, McpToolCall, McpToolResponse};
use crate::session_handoff::SessionHandoffWorkspace;

use super::{
    ActionLogDeleteTarget, GovernanceServices, PreAuthRevokeTarget,
    execute_get_agent_translation_override, execute_pre_auth_respond,
    execute_set_agent_translation_override, execute_tab_context_inspect,
    execute_tab_context_selective_copy, execute_tab_context_set_mode,
    parse_action_log_analyze_arguments, parse_action_log_delete_arguments,
    parse_action_log_export_arguments, parse_action_log_filter, parse_bridge_inspect_arguments,
    parse_bridge_intervene_arguments, parse_handoff_delete_arguments, parse_handoff_list_arguments,
    parse_handoff_load_arguments, parse_handoff_save_arguments, parse_pre_auth_check_arguments,
    parse_pre_auth_grant_arguments, parse_pre_auth_revoke_arguments,
};

pub(crate) fn execute_handoff_save(
    workspace: &SessionHandoffWorkspace,
    arguments: &serde_json::Value,
    caller_trust: TrustLevel,
) -> Result<McpToolResponse, AgentError> {
    let (packet, include_markdown) = parse_handoff_save_arguments(arguments)?;
    let saved = workspace.save_packet_with_trust(packet, caller_trust)?;
    let markdown = if include_markdown {
        Some(workspace.render_handoff_markdown(&saved))
    } else {
        None
    };
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "packet": saved,
            "effective_trust": saved.taint_watermark,
            "markdown": markdown,
        }),
    })
}

pub(crate) fn execute_handoff_load(
    workspace: &SessionHandoffWorkspace,
    arguments: &serde_json::Value,
    caller_trust: TrustLevel,
) -> Result<McpToolResponse, AgentError> {
    let (handoff_id, include_markdown) = parse_handoff_load_arguments(arguments)?;
    let loaded = match handoff_id {
        Some(ref id) => workspace.load_by_id(id),
        None => workspace.load_latest(),
    };
    match loaded {
        Some(packet) => {
            let effective_trust = packet.effective_load_trust(caller_trust);
            let markdown = if include_markdown {
                Some(workspace.render_handoff_markdown(&packet))
            } else {
                None
            };
            Ok(McpToolResponse {
                success: true,
                payload: json!({
                    "found": true,
                    "packet": packet,
                    "effective_trust": effective_trust,
                    "markdown": markdown,
                }),
            })
        }
        None => Ok(McpToolResponse {
            success: true,
            payload: json!({
                "found": false,
                "packet": null,
                "effective_trust": null,
                "markdown": null,
            }),
        }),
    }
}

pub(crate) fn execute_handoff_list(
    workspace: &SessionHandoffWorkspace,
    arguments: &serde_json::Value,
) -> Result<McpToolResponse, AgentError> {
    let limit = parse_handoff_list_arguments(arguments)?;
    let mut packets = workspace.list_packets();
    let total_count = packets.len();
    if let Some(max) = limit {
        packets.truncate(max);
    }
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "total_count": total_count,
            "count": packets.len(),
            "packets": packets,
        }),
    })
}

pub(crate) fn execute_handoff_delete(
    workspace: &SessionHandoffWorkspace,
    arguments: &serde_json::Value,
    caller_trust: TrustLevel,
) -> Result<McpToolResponse, AgentError> {
    if caller_trust == TrustLevel::UntrustedWebContent {
        return Err(AgentError::TaintDenied(
            "untrusted web content cannot delete session handoff packets".to_owned(),
        ));
    }
    let (handoff_id, clear_all) = parse_handoff_delete_arguments(arguments)?;
    if clear_all {
        let removed = workspace.clear_with_trust(caller_trust)?;
        return Ok(McpToolResponse {
            success: true,
            payload: json!({
                "deleted": removed > 0,
                "deleted_count": removed,
                "remaining_count": workspace.len(),
            }),
        });
    }
    let Some(id) = handoff_id else {
        return Err(AgentError::Protocol(
            "handoff_workspace_delete requires `handoff_id` or `clear_all: true`".to_owned(),
        ));
    };
    let deleted = workspace.delete_packet_with_trust(&id, caller_trust)?;
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "deleted": deleted,
            "deleted_count": usize::from(deleted),
            "handoff_id": id,
            "remaining_count": workspace.len(),
        }),
    })
}

pub(crate) fn execute_action_log_query(
    store: &BrowserActionLogStore,
    arguments: &serde_json::Value,
) -> Result<McpToolResponse, AgentError> {
    let filter = parse_action_log_filter(arguments)?;
    let (total_matching, entries) = store.query_with_total(&filter);
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "total_matching": total_matching,
            "count": entries.len(),
            "entries": entries,
        }),
    })
}

pub(crate) fn execute_action_log_analyze(
    store: &BrowserActionLogStore,
    arguments: &serde_json::Value,
) -> Result<McpToolResponse, AgentError> {
    let (filter, config) = parse_action_log_analyze_arguments(arguments)?;
    let report = ActionLogAnalyzer::with_config(config).analyze_store(store, &filter);
    let human_summary = report.to_human_summary();
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "report": report,
            "human_summary": human_summary,
        }),
    })
}

pub(crate) fn execute_action_log_export(
    store: &BrowserActionLogStore,
    arguments: &serde_json::Value,
) -> Result<McpToolResponse, AgentError> {
    let (format, filter) = parse_action_log_export_arguments(arguments)?;
    let payload = match format {
        ActionLogFileFormat::Json => store
            .export_json(&filter)
            .map_err(|err| AgentError::Protocol(format!("action log export failed: {err}")))?,
        ActionLogFileFormat::Ndjson => store
            .export_ndjson(&filter)
            .map_err(|err| AgentError::Protocol(format!("action log export failed: {err}")))?,
    };
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "format": format,
            "payload": payload,
        }),
    })
}

pub(crate) fn execute_action_log_delete(
    store: &BrowserActionLogStore,
    arguments: &serde_json::Value,
) -> Result<McpToolResponse, AgentError> {
    let target = parse_action_log_delete_arguments(arguments)?;
    let deleted_count = match target {
        ActionLogDeleteTarget::Ids(ids) => store.delete_by_ids(&ids),
        ActionLogDeleteTarget::Filter(filter) => store.delete_by_filter(&filter),
        ActionLogDeleteTarget::ClearAll => store.clear_all(),
    };
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "deleted_count": deleted_count,
            "remaining_count": store.len(),
        }),
    })
}

pub(crate) fn execute_pre_auth_check(
    services: &GovernanceServices,
    tab_id: TabId,
    arguments: &serde_json::Value,
    caller_actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
) -> Result<McpToolResponse, AgentError> {
    let req = parse_pre_auth_check_arguments(arguments)?;

    let (identity_violation, effective_actor): (Option<String>, Option<&str>) = match caller_actor {
        ActorIdentity::AnonymousUntrusted => {
            if let Some(ref claimed) = req.actor {
                (
                    Some(format!(
                        "anonymous untrusted actor cannot check pre-authorization as `{}`",
                        redact_sensitive_text(claimed)
                    )),
                    None,
                )
            } else {
                (None, None)
            }
        }
        ActorIdentity::Human => {
            if caller_trust != TrustLevel::UserDirect {
                (
                    Some(format!(
                        "human actor requires TrustLevel::UserDirect for pre_auth_check (got {caller_trust:?})"
                    )),
                    None,
                )
            } else {
                (None, req.actor.as_deref())
            }
        }
        ActorIdentity::AutonomousAgent { agent_id } => {
            if let Some(ref claimed) = req.actor
                && claimed != agent_id
            {
                (
                    Some(format!(
                        "autonomous agent `{}` cannot spoof pre_auth_check actor `{}`",
                        redact_sensitive_text(agent_id),
                        redact_sensitive_text(claimed)
                    )),
                    None,
                )
            } else {
                (None, Some(agent_id.as_str()))
            }
        }
        ActorIdentity::HeadlessGrounding { client_id } => {
            if let Some(ref claimed) = req.actor
                && claimed != client_id
            {
                (
                    Some(format!(
                        "headless grounding client `{}` cannot spoof pre_auth_check actor `{}`",
                        redact_sensitive_text(client_id),
                        redact_sensitive_text(claimed)
                    )),
                    None,
                )
            } else {
                (None, Some(client_id.as_str()))
            }
        }
    };

    if let Some(reason) = identity_violation {
        services.record_audit(
            caller_actor.clone(),
            caller_trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::TaintDecision,
            AuditOutcome::Denied {
                reason: reason.clone(),
            },
            format!("pre_auth_check actor identity denied: {reason}"),
        );
        return Err(AgentError::TaintDenied(reason));
    }

    let mut auth_req =
        AuthorizationRequest::new(&req.origin, &req.action_kind, req.sensitivity, caller_trust);
    if let Some(actor) = effective_actor {
        auth_req = auth_req.with_actor(actor);
    }
    if let Some(ref session_id) = req.session_id {
        auth_req = auth_req.with_session_id(session_id);
    }
    if let Some(ref agent_msg) = req.agent_message {
        auth_req = auth_req.with_agent_message(agent_msg)?;
    }
    let store = &services.pre_auth_store;
    let decision = store.evaluate_request(&auth_req)?;
    let human_message = if caller_trust == TrustLevel::UntrustedWebContent {
        None
    } else {
        match &decision {
            PreAuthorizationDecision::Allowed { grant_id, .. } => {
                store.list_grants().ok().and_then(|grants| {
                    grants
                        .into_iter()
                        .find(|g| g.grant_id == *grant_id)
                        .and_then(|g| g.human_message)
                })
            }
            PreAuthorizationDecision::RequiresHumanApproval { .. }
            | PreAuthorizationDecision::Denied { .. } => None,
        }
    };
    Ok(McpToolResponse {
        success: true,
        payload: json!({
            "decision": decision,
            "agent_message": auth_req.agent_message,
            "human_message": human_message,
        }),
    })
}

pub(crate) fn execute_pre_auth_grant(
    store: &PreAuthorizationStore,
    arguments: &serde_json::Value,
    caller_trust: TrustLevel,
) -> Result<McpToolResponse, AgentError> {
    let req = parse_pre_auth_grant_arguments(arguments)?;
    let grant = store.grant_with_message(
        caller_trust,
        req.scope,
        req.duration,
        req.max_risk_level,
        req.human_rationale,
        req.human_message.as_deref(),
    )?;
    Ok(McpToolResponse {
        success: true,
        payload: json!({ "grant": grant }),
    })
}

pub(crate) fn execute_pre_auth_revoke(
    store: &PreAuthorizationStore,
    arguments: &serde_json::Value,
) -> Result<McpToolResponse, AgentError> {
    match parse_pre_auth_revoke_arguments(arguments)? {
        PreAuthRevokeTarget::GrantId(grant_id) => {
            let revoked = store.revoke(&grant_id)?;
            Ok(McpToolResponse {
                success: true,
                payload: json!({
                    "revoked": revoked,
                    "revoked_count": usize::from(revoked),
                    "grant_id": grant_id,
                }),
            })
        }
        PreAuthRevokeTarget::SessionId(session_id) => {
            let revoked_count = store.revoke_session(&session_id)?;
            Ok(McpToolResponse {
                success: true,
                payload: json!({
                    "revoked": revoked_count > 0,
                    "revoked_count": revoked_count,
                    "session_id": session_id,
                }),
            })
        }
    }
}

/// Evaluates human-privileged MCP tools that bypass Zero-Token Sleep (`bridge_human_intervene`,
/// `bridge_inspect_stream` for `UserDirect`, `action_log_delete`, `pre_auth_grant`,
/// `pre_auth_revoke`, and `UserDirect` `action_log_*` read/export tools).
pub(crate) fn try_execute_privileged_mcp_tool(
    services: &GovernanceServices,
    target_tab: Option<TabId>,
    call: &McpToolCall,
    actor: &ActorIdentity,
    correlation_id: Option<&str>,
) -> Option<Result<McpToolResponse, AgentError>> {
    match call.tool_name.as_str() {
        "bridge_human_intervene" => {
            let (channel_id, action) = match parse_bridge_intervene_arguments(&call.arguments) {
                Ok(v) => v,
                Err(err) => return Some(Err(err)),
            };
            if call.trust != TrustLevel::UserDirect {
                let reason = match services.multi_agent_bridge.human_intervene(
                    &channel_id,
                    action,
                    actor.clone(),
                    call.trust,
                ) {
                    Err(err) => err.to_string(),
                    Ok(_) => {
                        "non-UserDirect caller cannot perform human bridge intervention".to_owned()
                    }
                };
                return Some(Err(AgentError::TaintDenied(reason)));
            }
            let outcome = match services.multi_agent_bridge.human_intervene(
                &channel_id,
                action,
                actor.clone(),
                call.trust,
            ) {
                Ok(o) => o,
                Err(err) => return Some(Err(AgentError::Bridge(err))),
            };
            Some(Ok(McpToolResponse {
                success: true,
                payload: json!({ "outcome": outcome }),
            }))
        }
        "bridge_inspect_stream" if call.trust == TrustLevel::UserDirect => {
            let (since_seq, limit) = match parse_bridge_inspect_arguments(&call.arguments) {
                Ok(v) => v,
                Err(err) => return Some(Err(err)),
            };
            let snapshot = services
                .multi_agent_bridge
                .inspect_live_stream(since_seq, limit);
            Some(Ok(McpToolResponse {
                success: true,
                payload: json!({ "snapshot": snapshot }),
            }))
        }
        "action_log_delete" => {
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "only UserDirect human callers may delete browser action log entries"
                        .to_owned();
                services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    target_tab,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!("denied MCP action_log_delete: trust {:?}", call.trust),
                );
                return Some(Err(AgentError::TaintDenied(deny_reason)));
            }
            Some(execute_action_log_delete(
                &services.action_log,
                &call.arguments,
            ))
        }
        "pre_auth_grant" => {
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "only UserDirect human callers may mint pre-authorization grants".to_owned();
                services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    target_tab,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!("denied MCP pre_auth_grant: trust {:?}", call.trust),
                );
                return Some(Err(AgentError::TaintDenied(deny_reason)));
            }
            let response =
                match execute_pre_auth_grant(&services.pre_auth_store, &call.arguments, call.trust)
                {
                    Ok(r) => r,
                    Err(err) => return Some(Err(err)),
                };
            let redacted_msg = response
                .payload
                .get("grant")
                .and_then(|g| g.get("human_message"))
                .and_then(serde_json::Value::as_str)
                .map(redact_sensitive_text);
            let summary = match redacted_msg {
                Some(msg) if !msg.is_empty() => {
                    format!("minted human pre-authorization grant via MCP (human_message={msg})")
                }
                _ => "minted human pre-authorization grant via MCP".to_owned(),
            };
            services.record_audit(
                actor.clone(),
                call.trust,
                correlation_id,
                target_tab,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                summary,
            );
            Some(Ok(response))
        }
        "pre_auth_respond" => Some(execute_pre_auth_respond(
            services,
            target_tab,
            &call.arguments,
            actor,
            call.trust,
            correlation_id,
        )),
        "tab_context_set_mode" => {
            let Some(tab_id) = target_tab else {
                return Some(Err(AgentError::Core(CoreError::TabNotFound(TabId(0)))));
            };
            Some(execute_tab_context_set_mode(
                services,
                tab_id,
                &call.arguments,
                actor,
                call.trust,
                correlation_id,
            ))
        }
        "tab_context_selective_copy" => {
            let Some(tab_id) = target_tab else {
                return Some(Err(AgentError::Core(CoreError::TabNotFound(TabId(0)))));
            };
            Some(execute_tab_context_selective_copy(
                services,
                tab_id,
                &call.arguments,
                actor,
                call.trust,
                correlation_id,
            ))
        }
        "tab_context_inspect" if call.trust == TrustLevel::UserDirect => {
            let Some(tab_id) = target_tab else {
                return Some(Err(AgentError::Core(CoreError::TabNotFound(TabId(0)))));
            };
            Some(execute_tab_context_inspect(services, tab_id))
        }
        "set_agent_translation_override" => {
            let Some(tab_id) = target_tab else {
                return Some(Err(AgentError::Core(CoreError::TabNotFound(TabId(0)))));
            };
            Some(execute_set_agent_translation_override(
                services,
                tab_id,
                &call.arguments,
                actor,
                call.trust,
                correlation_id,
            ))
        }
        "get_agent_translation_override" if call.trust == TrustLevel::UserDirect => {
            let Some(tab_id) = target_tab else {
                return Some(Err(AgentError::Core(CoreError::TabNotFound(TabId(0)))));
            };
            Some(Ok(execute_get_agent_translation_override(services, tab_id)))
        }
        "pre_auth_revoke" => {
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "only UserDirect human callers may revoke pre-authorization grants".to_owned();
                services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    target_tab,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!("denied MCP pre_auth_revoke: trust {:?}", call.trust),
                );
                return Some(Err(AgentError::TaintDenied(deny_reason)));
            }
            let response = match execute_pre_auth_revoke(&services.pre_auth_store, &call.arguments)
            {
                Ok(r) => r,
                Err(err) => return Some(Err(err)),
            };
            services.record_audit(
                actor.clone(),
                call.trust,
                correlation_id,
                target_tab,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                "revoked human pre-authorization grant via MCP".to_owned(),
            );
            Some(Ok(response))
        }
        "action_log_query" if call.trust == TrustLevel::UserDirect => Some(
            execute_action_log_query(&services.action_log, &call.arguments),
        ),
        "action_log_analyze" if call.trust == TrustLevel::UserDirect => Some(
            execute_action_log_analyze(&services.action_log, &call.arguments),
        ),
        "action_log_export" if call.trust == TrustLevel::UserDirect => Some(
            execute_action_log_export(&services.action_log, &call.arguments),
        ),
        _ => None,
    }
}
