use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, ByokProviderRef, CoreError,
    HandoffReason, LlmProviderId, TabId, TrustLevel, VaultAccessOutcome,
};
use serde_json::json;

use crate::protocol::{AgentError, McpToolCall, McpToolResponse};

use super::super::{
    GateOutcome, GovernanceCore, GovernanceServices, HandoffTriggerRequest, SansIoToolOutcome,
};

impl GovernanceCore {
    /// Verifies live key presence against the injected [`browser_core::ByokCredentialVerifier`]
    /// without ever exposing raw secret bytes (`secret_exposed: false`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_byok_vault_key_present(
        &self,
        services: &GovernanceServices,
        provider_ref: &ByokProviderRef,
        trust: TrustLevel,
        tab_id: TabId,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        let Some(vault) = services.byok_vault() else {
            return GateOutcome::Proceed(());
        };
        let effective_trust = if trust == TrustLevel::ExternalToolOutput {
            TrustLevel::TrustedSystem
        } else {
            trust
        };
        match vault.verify_key_present(effective_trust, &provider_ref.key_handle) {
            Ok(VaultAccessOutcome::Allowed(true)) => GateOutcome::Proceed(()),
            Ok(VaultAccessOutcome::Allowed(false)) => {
                let reason = format!(
                    "BYOK key handle `{}` for provider `{}` is not present in the vault",
                    provider_ref.key_handle, provider_ref.provider
                );
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    reason.clone(),
                );
                GateOutcome::Reject {
                    error: AgentError::Protocol(reason),
                    trigger_handoff: None,
                }
            }
            Ok(VaultAccessOutcome::RequireHumanApproval { reason }) => GateOutcome::Reject {
                error: AgentError::HumanApprovalRequired(reason.clone()),
                trigger_handoff: Some(HandoffTriggerRequest {
                    tab_id,
                    reason: HandoffReason::TwoFactorAuth,
                    prompt: reason,
                    actor: Some(actor.clone()),
                    correlation_id: correlation_id.map(str::to_owned),
                    agent_message: None,
                    pending_terminal: None,
                }),
            },
            Err(CoreError::TaintBlocked(reason)) => GateOutcome::Reject {
                error: AgentError::TaintDenied(reason),
                trigger_handoff: None,
            },
            Err(err) => GateOutcome::Reject {
                error: AgentError::Core(err),
                trigger_handoff: None,
            },
        }
    }

    /// Executes `request_byok_credential` / `use_byok_key` with mandatory taint + pre-authorization
    /// gating and live BYOK vault key-presence verification (`secret_exposed: false`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_byok_tool(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        call: &McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> SansIoToolOutcome {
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
        let origin = format!("byok://{}", provider_id.as_str());
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.evaluate_taint_and_pre_auth(
            services,
            &origin,
            call.tool_name.as_str(),
            ActionSensitivity::CredentialAccess,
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
        let provider_ref = match self.resolve_byok_provider(&provider_id) {
            Ok(r) => r,
            Err(error) => {
                return SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                };
            }
        };
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.verify_byok_vault_key_present(
            services,
            &provider_ref,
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
}
