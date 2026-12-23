use browser_core::{ActorIdentity, LifecycleEvent, SkillRegistry, TabId, ValidatedUrl};
use serde_json::json;

use crate::protocol::{AgentError, McpToolCall, McpToolResponse};

use super::super::{GateOutcome, GovernanceCore, GovernanceServices, SansIoToolOutcome};

impl GovernanceCore {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn execute_download_tool(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        can_emit: bool,
        validated_nav_url: Option<ValidatedUrl>,
        call: &McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> SansIoToolOutcome {
        let Some(validated) = validated_nav_url else {
            return SansIoToolOutcome::Reject {
                error: AgentError::Protocol("download requires string argument `url`".to_owned()),
                trigger_handoff: None,
            };
        };
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.evaluate_download_gate(
            services,
            &validated,
            call.trust,
            tab_id,
            actor,
            correlation_id,
        ) {
            return SansIoToolOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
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

    pub(super) fn execute_list_skills_tool(&self) -> SansIoToolOutcome {
        if !self.skills_enabled {
            return SansIoToolOutcome::Reject {
                error: AgentError::Protocol("skills are disabled by configuration".to_owned()),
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

    pub(super) fn execute_get_skill_tool(&self, call: &McpToolCall) -> SansIoToolOutcome {
        if !self.skills_enabled {
            return SansIoToolOutcome::Reject {
                error: AgentError::Protocol("skills are disabled by configuration".to_owned()),
                trigger_handoff: None,
            };
        }
        let Some(name) = call
            .arguments
            .get("name")
            .and_then(serde_json::Value::as_str)
        else {
            return SansIoToolOutcome::Reject {
                error: AgentError::Protocol("get_skill requires string argument `name`".to_owned()),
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
}
