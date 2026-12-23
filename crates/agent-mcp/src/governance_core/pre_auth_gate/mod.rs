//! Pre-authorization, taint-firewall, BYOK vault, and WASI sandbox gating helpers for
//! [`GovernanceCore`].

mod byok;
mod evaluation;
mod wasi;

use browser_core::{ActionSensitivity, ActorIdentity, HandoffReason};

use super::GovernanceCore;

impl GovernanceCore {
    fn actor_scope_label(actor: &ActorIdentity) -> Option<&str> {
        match actor {
            ActorIdentity::Human => Some("human"),
            ActorIdentity::AutonomousAgent { agent_id } => Some(agent_id.as_str()),
            ActorIdentity::HeadlessGrounding { client_id } => Some(client_id.as_str()),
            ActorIdentity::AnonymousUntrusted => None,
        }
    }

    const fn handoff_reason_for_sensitivity(sensitivity: ActionSensitivity) -> HandoffReason {
        match sensitivity {
            ActionSensitivity::PaymentOrDestructive => HandoffReason::PaymentConfirmation,
            ActionSensitivity::CredentialAccess => HandoffReason::TwoFactorAuth,
            ActionSensitivity::ReadOnly
            | ActionSensitivity::Navigation
            | ActionSensitivity::FormSubmission
            | ActionSensitivity::LocalFileUpload => HandoffReason::UserRequested,
        }
    }

    /// Returns `true` for MCP tools whose mutating taint + pre-authorization gate is evaluated
    /// inside their dedicated dispatch path (after argument/URL parsing) rather than the generic
    /// pre-dispatch taint check.
    pub(crate) fn defers_taint_to_pre_auth_gate(tool_name: &str) -> bool {
        matches!(
            tool_name,
            "navigate"
                | "download"
                | "request_byok_credential"
                | "use_byok_key"
                | "run_terminal_command"
        )
    }
}
