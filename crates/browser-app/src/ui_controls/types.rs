//! Structured outcome types for [`BrowserApp`] translation override and multi-agent chat
//! moderation UI commands.

use agent_mcp::ParticipantRole;
use browser_ui::AgentTranslationOverrideMode;
use serde::{Deserialize, Serialize};

#[cfg(doc)]
use browser_core::TrustLevel;
#[cfg(doc)]
use browser_ui::{ChatModerationCommand, TranslationOverrideCommand};

#[cfg(doc)]
use crate::BrowserApp;

/// Structured outcome produced when executing a [`TranslationOverrideCommand`] in [`BrowserApp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TranslationOverrideOutcome {
    /// Active AI agent translation override was updated under [`TrustLevel::UserDirect`].
    Updated {
        /// UI-facing [`AgentTranslationOverrideMode`] synchronized into [`browser_ui::HeadlessUiShell`].
        mode: AgentTranslationOverrideMode,
    },
    /// Active AI agent translation override was reset to the fail-closed English default (`"en"`).
    ResetToDefaultEnglish,
}

/// Structured outcome produced when executing a [`ChatModerationCommand`] in [`BrowserApp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ChatModerationOutcome {
    /// Live moderation and stream state inspected for `participant_id`.
    Inspected {
        /// Inspected participant identifier.
        participant_id: String,
        /// Registered [`ParticipantRole`], if currently registered on [`agent_mcp::MultiAgentBridge`].
        role: Option<ParticipantRole>,
        /// Whether the participant is banned (either automatically for spam or manually by human).
        is_banned: bool,
        /// Whether the participant has been terminated on [`agent_mcp::MultiAgentBridge`].
        is_terminated: bool,
        /// Whether the participant's outbound chat messages are currently silenced.
        is_silenced: bool,
        /// Number of recent messages authored by `participant_id` in the live bridge stream.
        recent_message_count: usize,
    },
    /// Participant was banned (and terminated on [`agent_mcp::MultiAgentBridge`] if registered).
    Banned {
        /// Banned participant identifier.
        participant_id: String,
        /// Redacted moderation reason.
        reason: String,
        /// Whether `TerminateAgent` was executed on [`agent_mcp::MultiAgentBridge`].
        terminated_on_bridge: bool,
    },
    /// Manual human ban was revoked for `participant_id`.
    Unbanned {
        /// Unbanned participant identifier.
        participant_id: String,
        /// `true` if an automatic rate-limit permanent spam ban remains active on the bridge.
        bridge_permanent_ban_remains: bool,
    },
    /// Participant's outbound chat messages were silenced without terminating the agent session.
    Silenced {
        /// Silenced participant identifier.
        participant_id: String,
        /// Redacted moderation reason.
        reason: String,
    },
    /// Participant's outbound chat messages were unsilenced by a direct human operator.
    Unsilenced {
        /// Unsilenced participant identifier.
        participant_id: String,
        /// Whether the participant had been silenced prior to this request.
        was_silenced: bool,
    },
}
