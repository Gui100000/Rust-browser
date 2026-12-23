use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, TabId, TrustLevel, redact_sensitive_text,
};
use serde_json::json;

use crate::multi_agent_bridge::{BridgeError, ParticipantRole};
use crate::protocol::{AgentError, McpToolCall, McpToolResponse};

use super::super::{
    GovernanceCore, GovernanceServices, SansIoToolOutcome, parse_bridge_inspect_arguments,
    parse_bridge_register_arguments, parse_bridge_send_arguments,
};

impl GovernanceCore {
    pub(super) fn execute_bridge_register_participant_tool(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        call: &McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> SansIoToolOutcome {
        if call.trust == TrustLevel::UntrustedWebContent {
            let reason =
                "Untrusted web content is not allowed to register bridge participants.".to_owned();
            services.record_audit(
                actor.clone(),
                call.trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::TaintDecision,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!("bridge_register_participant denied: {reason}"),
            );
            return SansIoToolOutcome::Reject {
                error: AgentError::TaintDenied(reason),
                trigger_handoff: None,
            };
        }
        let descriptor = match parse_bridge_register_arguments(&call.arguments, call.trust) {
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
        if let Err(reason) = super::super::policy::validate_bridge_register_actor_policy(
            actor,
            call.trust,
            &descriptor.participant_id,
            descriptor.role,
        ) {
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
                    "bridge_register_participant actor identity denied: {}",
                    redact_sensitive_text(&reason)
                ),
            );
            return SansIoToolOutcome::Reject {
                error: AgentError::TaintDenied(reason),
                trigger_handoff: None,
            };
        }
        match services.multi_agent_bridge.register_participant_with_actor(
            descriptor,
            call.trust,
            actor.clone(),
        ) {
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

    pub(super) fn execute_bridge_send_message_tool(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        call: &McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> SansIoToolOutcome {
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
                } else if registered_role.is_some_and(|r| r != ParticipantRole::NonAgenticLlm) {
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
        if let Err(err) = services.multi_agent_bridge.ensure_channel_capacity(
            &request.channel_id,
            actor,
            call.trust,
        ) {
            return SansIoToolOutcome::Reject {
                error: AgentError::Bridge(err),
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

    pub(super) fn execute_bridge_inspect_stream_tool(
        &self,
        services: &GovernanceServices,
        call: &McpToolCall,
    ) -> SansIoToolOutcome {
        match parse_bridge_inspect_arguments(&call.arguments) {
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
        }
    }
}
