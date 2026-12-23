//! Sans-I/O MCP tool dispatch and governance authorization helpers.

mod bridge;
mod download_and_skills;
mod terminal;
mod vault;

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, TabId, ValidatedUrl, redact_sensitive_text,
};

use crate::protocol::{AgentError, McpToolCall, McpToolResponse};

use super::{
    GovernanceCore, GovernanceServices, SansIoToolOutcome, execute_action_log_analyze,
    execute_action_log_export, execute_action_log_query, execute_edit_captured_media,
    execute_exact_copy_text, execute_get_agent_translation_override, execute_handoff_delete,
    execute_handoff_list, execute_handoff_load, execute_handoff_save,
    execute_inspect_file_metadata, execute_pre_auth_check, execute_tab_context_inspect,
    parse_optional_auth_message_arg,
};

impl GovernanceCore {
    /// Executes all pure sans-I/O MCP tools (everything except engine-backed `navigate`,
    /// `get_semantic_diff`, `noop_probe`, and tab-specific `list_action_checkpoints` /
    /// `rollback_agent_steps`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_sans_io_mcp_tool(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        can_emit: bool,
        validated_nav_url: Option<ValidatedUrl>,
        call: &McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> SansIoToolOutcome {
        match call.tool_name.as_str() {
            "navigate"
            | "get_semantic_diff"
            | "noop_probe"
            | "list_action_checkpoints"
            | "capture_page"
            | "translate_page" => SansIoToolOutcome::NeedsEngineOrTab,
            "download" => self.execute_download_tool(
                services,
                tab_id,
                can_emit,
                validated_nav_url,
                call,
                actor,
                correlation_id,
            ),
            "list_skills" => self.execute_list_skills_tool(),
            "get_skill" => self.execute_get_skill_tool(call),
            "list_byok_providers" => self.execute_list_byok_providers_tool(),
            "request_byok_credential" | "use_byok_key" => {
                self.execute_byok_tool(services, tab_id, call, actor, correlation_id)
            }
            "run_wasi_tool" => {
                let agent_message =
                    match parse_optional_auth_message_arg(&call.arguments, "agent_message") {
                        Ok(msg) => msg,
                        Err(error) => {
                            return SansIoToolOutcome::Reject {
                                error,
                                trigger_handoff: None,
                            };
                        }
                    };
                Self::execute_wasi_tool_unlocked(
                    services,
                    self.wasi_sandbox.as_ref(),
                    self.sandbox_policy,
                    self.device_form_factor,
                    &self.wasi_limits,
                    tab_id,
                    call,
                    actor,
                    correlation_id,
                    agent_message,
                )
            }
            "run_terminal_command" => self.execute_run_terminal_command_tool(
                services,
                tab_id,
                call,
                actor,
                correlation_id,
            ),
            "bridge_register_participant" => self.execute_bridge_register_participant_tool(
                services,
                tab_id,
                call,
                actor,
                correlation_id,
            ),
            "bridge_send_message" => {
                self.execute_bridge_send_message_tool(services, tab_id, call, actor, correlation_id)
            }
            "bridge_inspect_stream" => self.execute_bridge_inspect_stream_tool(services, call),
            "handoff_workspace_save" => result_to_sans_io(execute_handoff_save(
                &services.session_handoff_workspace,
                &call.arguments,
                call.trust,
            )),
            "handoff_workspace_load" => result_to_sans_io(execute_handoff_load(
                &services.session_handoff_workspace,
                &call.arguments,
                call.trust,
            )),
            "handoff_workspace_list" => result_to_sans_io(execute_handoff_list(
                &services.session_handoff_workspace,
                &call.arguments,
            )),
            "handoff_workspace_delete" => result_to_sans_io(execute_handoff_delete(
                &services.session_handoff_workspace,
                &call.arguments,
                call.trust,
            )),
            "action_log_query" => result_to_sans_io(execute_action_log_query(
                &services.action_log,
                &call.arguments,
            )),
            "action_log_analyze" => result_to_sans_io(execute_action_log_analyze(
                &services.action_log,
                &call.arguments,
            )),
            "action_log_export" => result_to_sans_io(execute_action_log_export(
                &services.action_log,
                &call.arguments,
            )),
            "pre_auth_check" => {
                match execute_pre_auth_check(
                    services,
                    tab_id,
                    &call.arguments,
                    actor,
                    call.trust,
                    correlation_id,
                ) {
                    Ok(resp) => {
                        if let Some(msg) = resp
                            .payload
                            .get("agent_message")
                            .and_then(serde_json::Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            services.record_audit(
                                actor.clone(),
                                call.trust,
                                correlation_id,
                                Some(tab_id),
                                AuditEventKind::McpToolCall,
                                AuditOutcome::Allowed,
                                format!(
                                    "pre_auth_check evaluated with agent_message={}",
                                    redact_sensitive_text(msg)
                                ),
                            );
                        }
                        SansIoToolOutcome::Response(resp)
                    }
                    Err(error) => SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "tab_context_inspect" => {
                result_to_sans_io(execute_tab_context_inspect(services, tab_id))
            }
            "get_agent_translation_override" => SansIoToolOutcome::Response(
                execute_get_agent_translation_override(services, tab_id),
            ),
            "exact_copy_text" => execute_exact_copy_text(
                self,
                services,
                tab_id,
                &call.arguments,
                actor,
                call.trust,
                correlation_id,
            ),
            "edit_captured_media" | "export_captured_media" => {
                result_to_sans_io(execute_edit_captured_media(
                    services,
                    self.device_form_factor,
                    tab_id,
                    call.tool_name.as_str(),
                    &call.arguments,
                    actor,
                    call.trust,
                    correlation_id,
                ))
            }
            "inspect_file_metadata" => result_to_sans_io(execute_inspect_file_metadata(
                services,
                tab_id,
                &call.arguments,
                actor,
                call.trust,
                correlation_id,
            )),
            other => SansIoToolOutcome::Reject {
                error: AgentError::Protocol(format!("unknown MCP tool: {other}")),
                trigger_handoff: None,
            },
        }
    }
}

fn result_to_sans_io(result: Result<McpToolResponse, AgentError>) -> SansIoToolOutcome {
    match result {
        Ok(resp) => SansIoToolOutcome::Response(resp),
        Err(error) => SansIoToolOutcome::Reject {
            error,
            trigger_handoff: None,
        },
    }
}
