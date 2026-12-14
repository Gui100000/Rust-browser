use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, ByokProviderRef, CoreError,
    DeviceFormFactor, HandoffReason, HandoffResolution, LifecycleEvent, LlmProviderId,
    SandboxDecision, SkillRegistry, TabId, TaintDecision, TerminalCommandRequest,
    TerminalCommandResult, TrustLevel, ValidatedUrl, redact_sensitive_text,
};
use serde_json::json;

use crate::multi_agent_bridge::{BridgeError, ParticipantRole};
use crate::protocol::{AgentError, McpToolCall, McpToolResponse};

use super::{
    GateOutcome, GovernanceCore, GovernanceServices, HandoffTriggerRequest, SansIoToolOutcome,
    audit_outcome_for_error, execute_action_log_analyze, execute_action_log_export,
    execute_action_log_query, execute_exact_copy_text, execute_get_agent_translation_override,
    execute_handoff_delete, execute_handoff_list, execute_handoff_load, execute_handoff_save,
    execute_pre_auth_check, execute_tab_context_inspect, parse_bridge_inspect_arguments,
    parse_bridge_register_arguments, parse_bridge_send_arguments, parse_optional_auth_message_arg,
    parse_terminal_command_arguments, parse_wasi_tool_arguments, redacted_terminal_command_summary,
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
            "navigate" | "get_semantic_diff" | "noop_probe" | "list_action_checkpoints" => {
                SansIoToolOutcome::NeedsEngineOrTab
            }
            "download" => {
                let Some(validated) = validated_nav_url else {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Protocol(
                            "download requires string argument `url`".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                };
                let filename = call
                    .arguments
                    .get("filename")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                if let GateOutcome::Reject {
                    error,
                    trigger_handoff,
                } = self.dispatch_hook(
                    services,
                    can_emit,
                    LifecycleEvent::OnDownload {
                        tab_id,
                        url: validated.as_str().to_owned(),
                        filename: filename.clone(),
                        trust: call.trust,
                    },
                    tab_id,
                    actor,
                    call.trust,
                    correlation_id,
                ) {
                    return SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff,
                    };
                }
                SansIoToolOutcome::Response(McpToolResponse {
                    success: true,
                    payload: json!({
                        "tab_id": tab_id,
                        "url": validated.as_str(),
                        "filename": filename,
                        "status": "accepted",
                    }),
                })
            }
            "list_skills" => {
                if !self.skills_enabled {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Protocol(
                            "skills are disabled by configuration".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                }
                let skills: Vec<serde_json::Value> = self
                    .skill_registry
                    .list()
                    .into_iter()
                    .map(|skill| {
                        json!({
                            "name": skill.name,
                            "description": skill.description,
                            "triggers": skill.triggers,
                            "tags": skill.tags,
                            "trust": skill.trust,
                        })
                    })
                    .collect();
                SansIoToolOutcome::Response(McpToolResponse {
                    success: true,
                    payload: json!({ "skills": skills }),
                })
            }
            "get_skill" => {
                if !self.skills_enabled {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Protocol(
                            "skills are disabled by configuration".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                }
                let Some(name) = call
                    .arguments
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                else {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Protocol(
                            "get_skill requires string argument `name`".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                };
                let Some(skill) = self.skill_registry.get(name) else {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Protocol(format!("skill `{name}` not found")),
                        trigger_handoff: None,
                    };
                };
                SansIoToolOutcome::Response(McpToolResponse {
                    success: true,
                    payload: json!({
                        "name": skill.name,
                        "description": skill.description,
                        "triggers": skill.triggers,
                        "tags": skill.tags,
                        "body": skill.body,
                        "trust": skill.trust,
                    }),
                })
            }
            "list_byok_providers" => {
                let providers: Vec<serde_json::Value> = self
                    .vault_config
                    .providers
                    .iter()
                    .map(|entry| {
                        let enabled = entry.validate().is_ok();
                        json!({
                            "provider": entry.provider.as_str(),
                            "key_handle": entry.key_handle.as_str(),
                            "endpoint_url": entry.endpoint_url,
                            "enabled": enabled,
                        })
                    })
                    .collect();
                SansIoToolOutcome::Response(McpToolResponse {
                    success: true,
                    payload: json!({ "providers": providers }),
                })
            }
            "request_byok_credential" | "use_byok_key" => {
                let Some(raw_provider) = call
                    .arguments
                    .get("provider")
                    .and_then(serde_json::Value::as_str)
                else {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Protocol(format!(
                            "{} requires string argument `provider`",
                            call.tool_name
                        )),
                        trigger_handoff: None,
                    };
                };
                let provider_id = match LlmProviderId::new(raw_provider) {
                    Ok(id) => id,
                    Err(err) => {
                        return SansIoToolOutcome::Reject {
                            error: AgentError::Core(err),
                            trigger_handoff: None,
                        };
                    }
                };
                let provider_ref = match self.resolve_byok_provider(&provider_id) {
                    Ok(r) => r,
                    Err(error) => {
                        return SansIoToolOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        };
                    }
                };
                services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!(
                        "BYOK vault credential access authorized for provider `{}` (handle={})",
                        provider_ref.provider, provider_ref.key_handle
                    ),
                );
                SansIoToolOutcome::Response(McpToolResponse {
                    success: true,
                    payload: json!({
                        "authorized": true,
                        "provider": provider_ref.provider.as_str(),
                        "key_handle": provider_ref.key_handle.as_str(),
                        "endpoint_url": provider_ref.endpoint_url,
                        "enabled": true,
                        "secret_exposed": false,
                    }),
                })
            }
            "run_wasi_tool" => {
                let (request, limits) = match parse_wasi_tool_arguments(&call.arguments, call.trust)
                {
                    Ok(v) => v,
                    Err(error) => {
                        return SansIoToolOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        };
                    }
                };
                let redacted_module_id = redact_sensitive_text(&request.module_id);
                let decision = match self.sandbox_policy.evaluate_wasi(
                    self.device_form_factor,
                    &request,
                    &limits,
                ) {
                    Ok(d) => d,
                    Err(err) => {
                        return SansIoToolOutcome::Reject {
                            error: AgentError::Core(err),
                            trigger_handoff: None,
                        };
                    }
                };
                match decision {
                    SandboxDecision::Allow => {
                        let result =
                            match self.wasi_sandbox.execute_wasi(&request, &limits).map_err(
                                |err| match err {
                                    CoreError::TaintBlocked(reason) => {
                                        AgentError::TaintDenied(reason)
                                    }
                                    CoreError::WaitingForHuman => AgentError::HumanApprovalRequired(
                                        format!(
                                            "WASI sandbox `{redacted_module_id}` requires human approval"
                                        ),
                                    ),
                                    other => AgentError::Core(other),
                                },
                            ) {
                                Ok(res) => res,
                                Err(error) => {
                                    return SansIoToolOutcome::Reject {
                                        error,
                                        trigger_handoff: None,
                                    };
                                }
                            };
                        services.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(tab_id),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::Allowed,
                            format!(
                                "WASI module `{redacted_module_id}` executed on {:?} (exit_code={}, fuel_consumed={}, truncated={})",
                                self.device_form_factor,
                                result.exit_code,
                                result.fuel_consumed,
                                result.truncated
                            ),
                        );
                        SansIoToolOutcome::Response(McpToolResponse {
                            success: true,
                            payload: json!({
                                "tab_id": tab_id,
                                "module_id": request.module_id,
                                "stdout": result.stdout,
                                "stderr": result.stderr,
                                "exit_code": result.exit_code,
                                "fuel_consumed": result.fuel_consumed,
                                "truncated": result.truncated,
                                "trust": TrustLevel::ExternalToolOutput,
                            }),
                        })
                    }
                    SandboxDecision::RequireHumanApproval { reason } => {
                        let agent_message =
                            match parse_optional_auth_message_arg(&call.arguments, "agent_message")
                            {
                                Ok(msg) => msg,
                                Err(error) => {
                                    return SansIoToolOutcome::Reject {
                                        error,
                                        trigger_handoff: None,
                                    };
                                }
                            };
                        let prompt = format!(
                            "Human approval required for WASI tool `{redacted_module_id}`: {reason}"
                        );
                        let audit_summary = match agent_message.as_deref() {
                            Some(msg) if !msg.is_empty() => format!(
                                "WASI module `{redacted_module_id}` paused for human approval: {reason} (agent_message={})",
                                redact_sensitive_text(msg)
                            ),
                            _ => format!(
                                "WASI module `{redacted_module_id}` paused for human approval: {reason}"
                            ),
                        };
                        services.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(tab_id),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::HumanApprovalRequired,
                            audit_summary,
                        );
                        SansIoToolOutcome::Reject {
                            error: AgentError::HumanApprovalRequired(reason),
                            trigger_handoff: Some(HandoffTriggerRequest {
                                tab_id,
                                reason: HandoffReason::UserRequested,
                                prompt,
                                actor: Some(actor.clone()),
                                correlation_id: correlation_id.map(str::to_owned),
                                agent_message,
                            }),
                        }
                    }
                    SandboxDecision::Deny { reason } => {
                        services.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(tab_id),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::Denied {
                                reason: reason.clone(),
                            },
                            format!("WASI module `{redacted_module_id}` denied: {reason}"),
                        );
                        SansIoToolOutcome::Reject {
                            error: AgentError::TaintDenied(reason),
                            trigger_handoff: None,
                        }
                    }
                }
            }
            "run_terminal_command" => {
                // Un-bypassable security invariant: terminal sandboxing and HITL promotion gates
                // remain strictly enforced in BOTH DualIsolated and UnifiedShared tab modes.
                let _sandbox_enforced = services
                    .tab_context_registry
                    .is_terminal_sandbox_required(tab_id);
                let _hitl_enforced = services
                    .tab_context_registry
                    .is_hitl_terminal_promotion_required(tab_id);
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
                let request = match parse_terminal_command_arguments(&call.arguments, call.trust) {
                    Ok(r) => r,
                    Err(error) => {
                        return SansIoToolOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        };
                    }
                };
                let cmd_summary = redacted_terminal_command_summary(&request);
                let decision = match self
                    .sandbox_policy
                    .evaluate_terminal(self.device_form_factor, &request)
                {
                    Ok(d) => d,
                    Err(err) => {
                        return SansIoToolOutcome::Reject {
                            error: AgentError::Core(err),
                            trigger_handoff: None,
                        };
                    }
                };
                match decision {
                    SandboxDecision::Deny { mut reason } => {
                        if matches!(
                            self.device_form_factor,
                            DeviceFormFactor::Tablet | DeviceFormFactor::Phone
                        ) && !reason.contains("run_wasi_tool")
                        {
                            reason.push_str(" (use MCP tool `run_wasi_tool` instead)");
                        }
                        services.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(tab_id),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::Denied {
                                reason: reason.clone(),
                            },
                            format!("terminal command denied ({cmd_summary}): {reason}"),
                        );
                        SansIoToolOutcome::Reject {
                            error: AgentError::TaintDenied(reason),
                            trigger_handoff: None,
                        }
                    }
                    SandboxDecision::RequireHumanApproval { .. } | SandboxDecision::Allow => {
                        if let TaintDecision::Deny { reason } = self
                            .taint_firewall
                            .evaluate(call.trust, ActionSensitivity::PaymentOrDestructive)
                        {
                            services.record_audit(
                                actor.clone(),
                                call.trust,
                                correlation_id,
                                Some(tab_id),
                                AuditEventKind::TaintDecision,
                                AuditOutcome::Denied {
                                    reason: reason.clone(),
                                },
                                format!("taint firewall denied {cmd_summary}: {reason}"),
                            );
                            return SansIoToolOutcome::Reject {
                                error: AgentError::TaintDenied(reason),
                                trigger_handoff: None,
                            };
                        }
                        let prompt =
                            format!("Human approval required to execute desktop {cmd_summary}");
                        let audit_summary = match agent_message.as_deref() {
                            Some(msg) if !msg.is_empty() => format!(
                                "desktop terminal command paused for human approval: {cmd_summary} (agent_message={})",
                                redact_sensitive_text(msg)
                            ),
                            _ => format!(
                                "desktop terminal command paused for human approval: {cmd_summary}"
                            ),
                        };
                        services.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(tab_id),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::HumanApprovalRequired,
                            audit_summary,
                        );
                        SansIoToolOutcome::Reject {
                            error: AgentError::HumanApprovalRequired(prompt.clone()),
                            trigger_handoff: Some(HandoffTriggerRequest {
                                tab_id,
                                reason: HandoffReason::UserRequested,
                                prompt,
                                actor: Some(actor.clone()),
                                correlation_id: correlation_id.map(str::to_owned),
                                agent_message,
                            }),
                        }
                    }
                }
            }
            "bridge_register_participant" => {
                let descriptor = match parse_bridge_register_arguments(&call.arguments, call.trust)
                {
                    Ok(d) => d,
                    Err(error) => {
                        if let AgentError::TaintDenied(ref reason) = error {
                            services.record_audit(
                                actor.clone(),
                                call.trust,
                                correlation_id,
                                Some(tab_id),
                                AuditEventKind::TaintDecision,
                                AuditOutcome::Denied {
                                    reason: reason.clone(),
                                },
                                format!(
                                    "bridge_register_participant denied: {}",
                                    redact_sensitive_text(reason)
                                ),
                            );
                        }
                        return SansIoToolOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        };
                    }
                };
                match services
                    .multi_agent_bridge
                    .register_participant_with_trust(descriptor, call.trust)
                {
                    Ok(registered) => SansIoToolOutcome::Response(McpToolResponse {
                        success: true,
                        payload: json!({ "participant": registered }),
                    }),
                    Err(err) => {
                        let error = match err {
                            BridgeError::HumanAuthorizationRequired(_)
                            | BridgeError::TaintEscalationDenied { .. } => {
                                AgentError::TaintDenied(err.to_string())
                            }
                            other => AgentError::Bridge(other),
                        };
                        SansIoToolOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        }
                    }
                }
            }
            "bridge_send_message" => {
                let request = match parse_bridge_send_arguments(&call.arguments, call.trust) {
                    Ok(r) => r,
                    Err(error) => {
                        if let AgentError::TaintDenied(ref reason) = error {
                            services.record_audit(
                                actor.clone(),
                                call.trust,
                                correlation_id,
                                Some(tab_id),
                                AuditEventKind::TaintDecision,
                                AuditOutcome::Denied {
                                    reason: reason.clone(),
                                },
                                format!(
                                    "bridge_send_message denied: {}",
                                    redact_sensitive_text(reason)
                                ),
                            );
                        }
                        return SansIoToolOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        };
                    }
                };
                let registered_role = services
                    .multi_agent_bridge
                    .participant_role(&request.sender_id);
                let identity_violation: Option<String> = match actor {
                    ActorIdentity::AnonymousUntrusted => Some(format!(
                        "anonymous untrusted actor cannot send bridge messages as `{}`",
                        redact_sensitive_text(&request.sender_id)
                    )),
                    ActorIdentity::Human => {
                        if call.trust != TrustLevel::UserDirect {
                            Some(format!(
                                "human actor requires TrustLevel::UserDirect to send as `{}` (got {:?})",
                                redact_sensitive_text(&request.sender_id),
                                call.trust
                            ))
                        } else if registered_role.is_some_and(|r| r != ParticipantRole::Human) {
                            Some(format!(
                                "human actor cannot spoof non-human participant `{}`",
                                redact_sensitive_text(&request.sender_id)
                            ))
                        } else {
                            None
                        }
                    }
                    ActorIdentity::AutonomousAgent { agent_id } => {
                        if agent_id != &request.sender_id {
                            Some(format!(
                                "autonomous agent `{}` cannot spoof sender_id `{}`",
                                redact_sensitive_text(agent_id),
                                redact_sensitive_text(&request.sender_id)
                            ))
                        } else if registered_role.is_some_and(|r| r != ParticipantRole::AiAgent) {
                            Some(format!(
                                "autonomous agent `{}` cannot send as non-AiAgent participant",
                                redact_sensitive_text(agent_id)
                            ))
                        } else {
                            None
                        }
                    }
                    ActorIdentity::HeadlessGrounding { client_id } => {
                        if client_id != &request.sender_id {
                            Some(format!(
                                "headless grounding client `{}` cannot spoof sender_id `{}`",
                                redact_sensitive_text(client_id),
                                redact_sensitive_text(&request.sender_id)
                            ))
                        } else if registered_role
                            .is_some_and(|r| r != ParticipantRole::NonAgenticLlm)
                        {
                            Some(format!(
                                "headless grounding client `{}` cannot send as non-NonAgenticLlm participant",
                                redact_sensitive_text(client_id)
                            ))
                        } else {
                            None
                        }
                    }
                };
                if let Some(reason) = identity_violation {
                    services.record_audit(
                        actor.clone(),
                        call.trust,
                        correlation_id,
                        Some(tab_id),
                        AuditEventKind::TaintDecision,
                        AuditOutcome::Denied {
                            reason: reason.clone(),
                        },
                        format!("bridge_send_message sender identity denied: {reason}"),
                    );
                    return SansIoToolOutcome::Reject {
                        error: AgentError::TaintDenied(reason),
                        trigger_handoff: None,
                    };
                }
                match services
                    .multi_agent_bridge
                    .send_message_with_trust(request, call.trust)
                {
                    Ok(message) => SansIoToolOutcome::Response(McpToolResponse {
                        success: true,
                        payload: json!({ "message": message }),
                    }),
                    Err(err) => {
                        let error = match err {
                            BridgeError::HumanAuthorizationRequired(_) => {
                                AgentError::TaintDenied(err.to_string())
                            }
                            other => AgentError::Bridge(other),
                        };
                        SansIoToolOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        }
                    }
                }
            }
            "bridge_inspect_stream" => match parse_bridge_inspect_arguments(&call.arguments) {
                Ok((since_seq, limit)) => {
                    let snapshot = services
                        .multi_agent_bridge
                        .inspect_live_stream(since_seq, limit);
                    SansIoToolOutcome::Response(McpToolResponse {
                        success: true,
                        payload: json!({ "snapshot": snapshot }),
                    })
                }
                Err(error) => SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                },
            },
            "handoff_workspace_save" => match execute_handoff_save(
                &services.session_handoff_workspace,
                &call.arguments,
                call.trust,
            ) {
                Ok(resp) => SansIoToolOutcome::Response(resp),
                Err(error) => SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                },
            },
            "handoff_workspace_load" => match execute_handoff_load(
                &services.session_handoff_workspace,
                &call.arguments,
                call.trust,
            ) {
                Ok(resp) => SansIoToolOutcome::Response(resp),
                Err(error) => SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                },
            },
            "handoff_workspace_list" => {
                match execute_handoff_list(&services.session_handoff_workspace, &call.arguments) {
                    Ok(resp) => SansIoToolOutcome::Response(resp),
                    Err(error) => SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "handoff_workspace_delete" => match execute_handoff_delete(
                &services.session_handoff_workspace,
                &call.arguments,
                call.trust,
            ) {
                Ok(resp) => SansIoToolOutcome::Response(resp),
                Err(error) => SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                },
            },
            "action_log_query" => {
                match execute_action_log_query(&services.action_log, &call.arguments) {
                    Ok(resp) => SansIoToolOutcome::Response(resp),
                    Err(error) => SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "action_log_analyze" => {
                match execute_action_log_analyze(&services.action_log, &call.arguments) {
                    Ok(resp) => SansIoToolOutcome::Response(resp),
                    Err(error) => SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "action_log_export" => {
                match execute_action_log_export(&services.action_log, &call.arguments) {
                    Ok(resp) => SansIoToolOutcome::Response(resp),
                    Err(error) => SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "pre_auth_check" => {
                match execute_pre_auth_check(&services.pre_auth_store, &call.arguments, call.trust)
                {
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
            "tab_context_inspect" => match execute_tab_context_inspect(services, tab_id) {
                Ok(resp) => SansIoToolOutcome::Response(resp),
                Err(error) => SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                },
            },
            "get_agent_translation_override" => SansIoToolOutcome::Response(
                execute_get_agent_translation_override(services, tab_id),
            ),
            "exact_copy_text" => match execute_exact_copy_text(
                services,
                tab_id,
                &call.arguments,
                actor,
                call.trust,
                correlation_id,
            ) {
                Ok(resp) => SansIoToolOutcome::Response(resp),
                Err(error) => SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                },
            },
            other => SansIoToolOutcome::Reject {
                error: AgentError::Protocol(format!("unknown MCP tool: {other}")),
                trigger_handoff: None,
            },
        }
    }

    /// Evaluates human-authorized desktop terminal execution through [`SandboxExecutionPolicy`]
    /// and [`TerminalBackend`], returning the [`TerminalCommandResult`] or mapped [`AgentError`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn authorize_and_execute_terminal_command<F>(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        resolution: HandoffResolution,
        actor: ActorIdentity,
        is_waiting: bool,
        mut resolve_waiting: F,
    ) -> Result<TerminalCommandResult, AgentError>
    where
        F: FnMut(HandoffResolution),
    {
        let cmd_summary = redacted_terminal_command_summary(request);

        let token = match self.sandbox_policy.authorize_terminal_with_human(
            self.device_form_factor,
            &resolution,
            tab_id,
            request,
        ) {
            Ok(token) => token,
            Err(err) => {
                if is_waiting
                    && matches!(
                        resolution,
                        HandoffResolution::Denied { .. } | HandoffResolution::Cancelled
                    )
                {
                    resolve_waiting(resolution);
                }
                let agent_err = match err {
                    CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                    other => AgentError::Core(other),
                };
                services.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&agent_err),
                    format!(
                        "desktop terminal command authorization rejected ({cmd_summary}): {agent_err}"
                    ),
                );
                return Err(agent_err);
            }
        };

        if is_waiting {
            resolve_waiting(HandoffResolution::Approved);
        }

        match self.terminal_backend.execute_command(request, &token) {
            Ok(result) => {
                services.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!(
                        "desktop terminal command executed ({cmd_summary}): exit_code={}, truncated={}",
                        result.exit_code, result.truncated
                    ),
                );
                Ok(result)
            }
            Err(err) => {
                let agent_err = match err {
                    CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                    other => AgentError::Core(other),
                };
                services.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&agent_err),
                    format!(
                        "desktop terminal command execution failed ({cmd_summary}): {agent_err}"
                    ),
                );
                Err(agent_err)
            }
        }
    }

    /// Evaluates fail-closed BYOK vault credential access for `provider` under `trust` and `actor`.
    pub(crate) fn evaluate_vault_access(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        trust: TrustLevel,
        provider: &LlmProviderId,
        actor: &ActorIdentity,
    ) -> GateOutcome<ByokProviderRef> {
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.evaluate_taint_policy(
            services,
            trust,
            ActionSensitivity::CredentialAccess,
            tab_id,
            actor,
            None,
        ) {
            services.record_audit(
                actor.clone(),
                trust,
                None,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                audit_outcome_for_error(&error),
                format!("BYOK vault credential access blocked for provider `{provider}`"),
            );
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }

        match self.resolve_byok_provider(provider) {
            Ok(provider_ref) => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!(
                        "BYOK vault credential access authorized for provider `{}` (handle={})",
                        provider_ref.provider, provider_ref.key_handle
                    ),
                );
                GateOutcome::Proceed(provider_ref)
            }
            Err(error) => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&error),
                    format!("BYOK vault credential access failed for provider `{provider}`"),
                );
                GateOutcome::Reject {
                    error,
                    trigger_handoff: None,
                }
            }
        }
    }
}
