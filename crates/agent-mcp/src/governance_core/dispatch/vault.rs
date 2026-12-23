use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, ByokProviderRef, LlmProviderId,
    TabId, TrustLevel,
};
use serde_json::json;

use crate::protocol::McpToolResponse;

use super::super::{
    GateOutcome, GovernanceCore, GovernanceServices, SansIoToolOutcome, audit_outcome_for_error,
};

impl GovernanceCore {
    pub(super) fn execute_list_byok_providers_tool(&self) -> SansIoToolOutcome {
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
                if let GateOutcome::Reject {
                    error,
                    trigger_handoff,
                } = self.verify_byok_vault_key_present(
                    services,
                    &provider_ref,
                    trust,
                    tab_id,
                    actor,
                    None,
                ) {
                    return GateOutcome::Reject {
                        error,
                        trigger_handoff,
                    };
                }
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
