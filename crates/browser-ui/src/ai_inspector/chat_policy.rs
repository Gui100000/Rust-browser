use std::fmt;

use browser_core::{CoreError, TrustLevel};
use serde::{Deserialize, Serialize};

/// Maximum Unicode character length enforced per inter-agent chat message
/// (matches `agent-mcp` `MAX_BRIDGE_CHAT_MESSAGE_CHARS`).
pub const MULTI_AGENT_CHAT_MAX_MESSAGE_CHARS: usize = 10_000;

/// Minimum interval in milliseconds enforced between consecutive messages from the same
/// non-human participant (`1` message/second; matches `agent-mcp` `MIN_AGENT_MESSAGE_INTERVAL_MS`).
pub const MULTI_AGENT_CHAT_MIN_INTERVAL_MS: u64 = 1_000;

/// Maximum permitted byte length for a chat participant identifier.
pub const MAX_CHAT_PARTICIPANT_ID_LEN: usize = 128;

/// Default human-readable summary of the enforced Multi-Agent Text Chat Controls policy.
pub const MULTI_AGENT_CHAT_POLICY_SUMMARY: &str =
    "Text-only chat | 10,000-char cap | 1 msg/sec rate limit | Permanent spam ban";

/// Active Multi-Agent Text Chat Controls policy summary surfaced in the Live AI Inspector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiAgentChatPolicySummary {
    /// Whether inter-agent chat is strictly restricted to plain UTF-8 text (no binary/media).
    #[serde(default = "default_true")]
    pub text_only_enforced: bool,
    /// Maximum Unicode character length per inter-agent message (`10,000` by default).
    #[serde(default = "default_chat_max_message_chars")]
    pub max_message_chars: usize,
    /// Minimum interval in milliseconds between consecutive non-human messages (`1,000` ms = 1 msg/sec).
    #[serde(default = "default_chat_min_interval_ms")]
    pub min_message_interval_ms: u64,
    /// Whether violating the rate limit automatically evicts and permanently bans the spammer.
    #[serde(default = "default_true")]
    pub permanent_spam_ban_enforced: bool,
}

const fn default_true() -> bool {
    true
}

const fn default_chat_max_message_chars() -> usize {
    MULTI_AGENT_CHAT_MAX_MESSAGE_CHARS
}

const fn default_chat_min_interval_ms() -> u64 {
    MULTI_AGENT_CHAT_MIN_INTERVAL_MS
}

impl Default for MultiAgentChatPolicySummary {
    fn default() -> Self {
        Self {
            text_only_enforced: true,
            max_message_chars: MULTI_AGENT_CHAT_MAX_MESSAGE_CHARS,
            min_message_interval_ms: MULTI_AGENT_CHAT_MIN_INTERVAL_MS,
            permanent_spam_ban_enforced: true,
        }
    }
}

impl MultiAgentChatPolicySummary {
    /// Returns a concise, screen-reader-friendly summary of the active chat policy.
    #[must_use]
    pub fn summary_label(&self) -> String {
        let mode = if self.text_only_enforced {
            "Text-only chat"
        } else {
            "Unrestricted chat"
        };
        let rate_str = if self.min_message_interval_ms == 1_000 {
            "1 msg/sec rate limit".to_owned()
        } else {
            format!("{} ms min interval", self.min_message_interval_ms)
        };
        let ban_str = if self.permanent_spam_ban_enforced {
            "Permanent spam ban"
        } else {
            "Spam ban disabled"
        };
        format!(
            "{mode} | {}-char cap | {rate_str} | {ban_str}",
            self.max_message_chars
        )
    }
}

/// Record of a participant permanently banned from multi-agent chat (for example, after violating
/// the 1 msg/sec anti-spam rate limit or via human moderation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BannedParticipantRecord {
    /// Unique identifier of the permanently banned participant.
    pub participant_id: String,
    /// Human-readable reason for the permanent ban.
    pub reason: String,
}

/// Moderation action requested by a human operator on a multi-agent chat participant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatModerationAction {
    /// Inspects the participant's live chat history, rate-limit status, and ban metadata.
    InspectParticipant,
    /// Permanently bans and evicts the participant from multi-agent chat.
    BanParticipant,
    /// Revokes a participant's permanent chat ban (explicit human override).
    UnbanParticipant,
    /// Silences the participant's outbound chat messages without terminating the agent session.
    SilenceParticipant,
    /// Restores outbound chat messages for a previously silenced participant.
    UnsilenceParticipant,
}

impl ChatModerationAction {
    /// Returns a concise plain-language label for user-facing status announcements and controls.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::InspectParticipant => "inspect participant",
            Self::BanParticipant => "ban participant",
            Self::UnbanParticipant => "unban participant",
            Self::SilenceParticipant => "silence participant",
            Self::UnsilenceParticipant => "unsilence participant",
        }
    }
}

impl fmt::Display for ChatModerationAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Structured summary of the most recently inspected multi-agent chat participant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectedParticipantSummary {
    /// Inspected participant identifier.
    pub participant_id: String,
    /// Registered bridge role label (e.g., `"Human"`, `"AI Agent"`, `"Non-Agentic LLM"`), if registered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Whether the participant is banned (automatically for spam or manually by human).
    pub is_banned: bool,
    /// Whether the participant has been terminated on the multi-agent bridge.
    pub is_terminated: bool,
    /// Whether the participant's outbound chat messages are currently silenced.
    pub is_silenced: bool,
    /// Number of recent messages authored by this participant in the live bridge stream.
    pub recent_message_count: usize,
}

/// Typed `UserDirect`-intended UI command emitted when the human operator moderates a
/// multi-agent chat participant from the Live AI Inspector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatModerationCommand {
    /// Validated identifier of the target participant.
    pub participant_id: String,
    /// Moderation action requested by the human operator.
    pub action: ChatModerationAction,
    /// Optional human-supplied moderation rationale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Provenance trust level intended by the human UI (`TrustLevel::UserDirect`).
    pub intended_trust: TrustLevel,
}

/// Accessible summary of Multi-Agent Text Chat Controls surfaced in [`crate::AccessibilitySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiAgentChatAccessibilitySummary {
    /// Screen-reader-friendly summary of the enforced text-only chat policy.
    pub policy_summary: String,
    /// Whether inter-agent chat is strictly text-only.
    pub text_only_enforced: bool,
    /// Maximum Unicode character length per inter-agent message.
    pub max_message_chars: usize,
    /// Minimum interval in milliseconds between consecutive non-human messages.
    pub min_message_interval_ms: u64,
    /// Whether automatic permanent spam bans are enforced.
    pub permanent_spam_ban_enforced: bool,
    /// Sorted list of permanently banned participant IDs.
    #[serde(default)]
    pub banned_participant_ids: Vec<String>,
    /// Sorted list of silenced participant IDs.
    #[serde(default)]
    pub silenced_participant_ids: Vec<String>,
}

const fn is_chat_bidi_or_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

pub(super) fn validate_chat_participant_id(raw: &str) -> Result<String, CoreError> {
    if raw
        .chars()
        .any(|c| c.is_control() || is_chat_bidi_or_format_char(c))
    {
        return Err(CoreError::ConfigError(
            "participant ID must not contain control or bidi characters".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ConfigError(
            "participant ID cannot be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_CHAT_PARTICIPANT_ID_LEN {
        return Err(CoreError::ConfigError(format!(
            "participant ID exceeds maximum length of {MAX_CHAT_PARTICIPANT_ID_LEN} bytes"
        )));
    }
    Ok(trimmed.to_owned())
}
