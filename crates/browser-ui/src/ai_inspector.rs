//! Live AI Inspector, multi-agent bridge stream, multi-agent text chat controls, and
//! step-by-step rollback UI models.

use std::fmt;

use browser_core::{CoreError, TrustLevel, default_ui_language};
use serde::{Deserialize, Serialize};

/// Default maximum number of live activity entries retained in [`AiInspectorModel`].
pub const DEFAULT_AI_INSPECTOR_MAX_ENTRIES: usize = 512;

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

/// Read-only anti-loop circuit-breaker telemetry surfaced in [`AiInspectorModel`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CircuitBreakerTelemetry {
    /// Whether the active tab's anti-loop circuit breaker is currently tripped.
    #[serde(default)]
    pub tripped: bool,
    /// Configured maximum consecutive non-mutating repeats before tripping.
    #[serde(default)]
    pub max_repeats: u32,
    /// Active tab identifier for which this telemetry was sampled, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<u64>,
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

impl fmt::Display for ChatModerationAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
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

fn validate_chat_participant_id(raw: &str) -> Result<String, CoreError> {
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

/// Category of activity surfaced in the live AI Inspector stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentActivityKind {
    /// Agent initiated or completed a page navigation.
    Navigation,
    /// Agent mutated the DOM or interacted with a page control.
    DomMutation,
    /// Agent invoked an MCP or browser tool.
    ToolCall,
    /// Cross-agent message exchanged over a multi-agent bridge channel.
    MultiAgentBridgeMessage,
    /// Rollback checkpoint was captured before a mutating step.
    CheckpointCreated,
    /// Human operator injected an inline steering directive.
    DirectiveInjected,
    /// Step-by-step rollback or checkpoint restoration completed.
    RollbackExecuted,
    /// Agent execution paused awaiting human supervision.
    PausedForHuman,
}

/// A single entry in the live AI Inspector and multi-agent bridge activity stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentActivityEntry {
    /// Monotonic identifier for this activity entry.
    pub entry_id: u64,
    /// UTC timestamp in milliseconds since Unix epoch.
    pub timestamp_ms: u64,
    /// Identifier of the agent emitting this event (e.g., `"planner-agent-1"`).
    pub agent_id: String,
    /// Optional multi-agent bridge channel identifier (e.g., `"mcp"`, `"cdp"`, `"a2a-bridge"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_channel: Option<String>,
    /// Semantic category of the activity.
    pub kind: AgentActivityKind,
    /// Human-readable activity summary (replaced with `"[REDACTED]"` when redacted).
    pub summary: String,
    /// Logical agent execution step index for step-by-step rollback.
    pub step_index: usize,
    /// Whether this entry has been redacted by the human operator.
    #[serde(default)]
    pub redacted: bool,
}

/// Summary metadata for a restorable agent execution checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCheckpointSummary {
    /// Unique checkpoint identifier.
    pub checkpoint_id: u64,
    /// Execution step index at which this checkpoint was captured.
    pub step_index: usize,
    /// Human-readable checkpoint label (e.g., `"Before checkout submit"`).
    pub label: String,
    /// UTC creation timestamp in milliseconds since Unix epoch.
    pub created_at_ms: u64,
    /// Active page URL when the checkpoint was captured.
    pub url: String,
}

/// Typed operator control commands produced by [`AiInspectorModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum AiInspectorCommand {
    /// Pauses autonomous agent execution with a human-supplied reason.
    PauseAgent {
        /// Reason for pausing the agent.
        reason: String,
    },
    /// Resumes paused autonomous agent execution.
    ResumeAgent,
    /// Redacts sensitive text from a specific activity entry.
    RedactEntry {
        /// Identifier of the activity entry to redact.
        entry_id: u64,
    },
    /// Injects a human steering directive into the active agent loop.
    InjectDirective {
        /// Trimmed steering directive text.
        directive: String,
    },
    /// Rolls back the agent by `steps` execution steps (`1` for single-step, `N` for multi-step).
    RollbackAgentSteps {
        /// Number of execution steps to roll back (always `>= 1`).
        steps: usize,
        /// Human operator rationale for the rollback.
        reason: String,
    },
    /// Restores browser/agent state to a specific named checkpoint.
    RestoreCheckpoint {
        /// Identifier of the target checkpoint to restore.
        checkpoint_id: u64,
        /// Human operator rationale for restoring the checkpoint.
        reason: String,
    },
}

/// Live AI Inspector panel view model supporting multi-agent bridge streams,
/// pause/resume/redact/inject-directive controls, and 1-step / N-step rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiInspectorModel {
    /// Whether autonomous agent execution is currently paused in the inspector view.
    pub is_paused: bool,
    /// Identifier of the currently active primary agent, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_agent_id: Option<String>,
    /// Currently selected multi-agent bridge channel identifier (e.g., `"a2a-bridge"`), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_bridge_channel: Option<String>,
    /// Bounded live stream of agent and multi-agent bridge activity entries.
    pub activity_stream: Vec<AgentActivityEntry>,
    /// Maximum number of retained entries in [`Self::activity_stream`].
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
    /// Restorable execution checkpoints captured during the session.
    pub checkpoints: Vec<AgentCheckpointSummary>,
    /// Draft text for the human directive injection input box.
    #[serde(default)]
    pub directive_draft: String,
    /// Currently selected activity entry ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_entry_id: Option<u64>,
    /// Currently selected checkpoint ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_checkpoint_id: Option<u64>,
    /// Active Multi-Agent Text Chat Controls policy summary.
    #[serde(default)]
    pub chat_policy: MultiAgentChatPolicySummary,
    /// Permanently banned multi-agent chat participants (sorted by `participant_id`).
    #[serde(default)]
    pub banned_participants: Vec<BannedParticipantRecord>,
    /// Silenced multi-agent chat participant IDs (sorted).
    #[serde(default)]
    pub silenced_participants: Vec<String>,
    /// Draft participant ID for the chat moderation controls.
    #[serde(default)]
    pub moderation_participant_draft: String,
    /// Draft human rationale for chat moderation actions (ban/unban/silence).
    #[serde(default)]
    pub moderation_reason_draft: String,
    /// Most recent participant moderation validation error surfaced inline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_moderation_error: Option<String>,
    /// Read-only anti-loop circuit-breaker telemetry for the active tab.
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerTelemetry,
    /// Most recent participant inspection summary produced by `InspectParticipant`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_inspected_participant: Option<InspectedParticipantSummary>,
    /// BCP 47 language tag for assistive technologies (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

const fn default_max_entries() -> usize {
    DEFAULT_AI_INSPECTOR_MAX_ENTRIES
}

impl Default for AiInspectorModel {
    fn default() -> Self {
        Self {
            is_paused: false,
            active_agent_id: None,
            selected_bridge_channel: None,
            activity_stream: Vec::new(),
            max_entries: DEFAULT_AI_INSPECTOR_MAX_ENTRIES,
            checkpoints: Vec::new(),
            directive_draft: String::new(),
            selected_entry_id: None,
            selected_checkpoint_id: None,
            chat_policy: MultiAgentChatPolicySummary::default(),
            banned_participants: Vec::new(),
            silenced_participants: Vec::new(),
            moderation_participant_draft: String::new(),
            moderation_reason_draft: String::new(),
            last_moderation_error: None,
            circuit_breaker: CircuitBreakerTelemetry::default(),
            last_inspected_participant: None,
            lang: default_ui_language(),
        }
    }
}

impl AiInspectorModel {
    /// Creates an [`AiInspectorModel`] with a custom bounded stream capacity.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ..Self::default()
        }
    }

    /// Appends a live activity entry, evicting the oldest entry if the stream is at capacity.
    pub fn record_activity(&mut self, entry: AgentActivityEntry) {
        self.active_agent_id = Some(entry.agent_id.clone());
        if self.selected_bridge_channel.is_none()
            && let Some(channel) = entry
                .bridge_channel
                .as_deref()
                .map(str::trim)
                .filter(|ch| !ch.is_empty())
        {
            self.selected_bridge_channel = Some(channel.to_owned());
        }
        let cap = self.max_entries.max(1);
        if self.activity_stream.len() >= cap {
            let overflow = self.activity_stream.len() - cap + 1;
            self.activity_stream.drain(..overflow);
        }
        self.activity_stream.push(entry);
    }

    /// Explicitly selects (or clears) the active multi-agent bridge channel identifier.
    pub fn set_selected_bridge_channel(&mut self, channel: Option<impl Into<String>>) {
        self.selected_bridge_channel = channel
            .map(Into::into)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
    }

    /// Returns the currently selected multi-agent bridge channel, falling back to the most recent
    /// non-empty `bridge_channel` recorded in [`Self::activity_stream`].
    #[must_use]
    pub fn active_bridge_channel(&self) -> Option<&str> {
        if let Some(selected) = self
            .selected_bridge_channel
            .as_deref()
            .map(str::trim)
            .filter(|ch| !ch.is_empty())
        {
            return Some(selected);
        }
        self.activity_stream
            .iter()
            .rev()
            .find_map(|entry| entry.bridge_channel.as_deref().map(str::trim))
            .filter(|ch| !ch.is_empty())
    }

    /// Returns a sorted, deduplicated list of known multi-agent bridge channel identifiers.
    #[must_use]
    pub fn available_bridge_channels(&self) -> Vec<String> {
        let mut channels: Vec<String> = self
            .activity_stream
            .iter()
            .filter_map(|entry| entry.bridge_channel.as_deref().map(str::trim))
            .filter(|ch| !ch.is_empty())
            .map(str::to_owned)
            .collect();
        if let Some(selected) = self
            .selected_bridge_channel
            .as_deref()
            .map(str::trim)
            .filter(|ch| !ch.is_empty())
        {
            channels.push(selected.to_owned());
        }
        channels.sort();
        channels.dedup();
        channels
    }

    /// Records or updates a restorable [`AgentCheckpointSummary`].
    pub fn record_checkpoint(&mut self, checkpoint: AgentCheckpointSummary) {
        if let Some(existing) = self
            .checkpoints
            .iter_mut()
            .find(|cp| cp.checkpoint_id == checkpoint.checkpoint_id)
        {
            *existing = checkpoint;
        } else {
            self.checkpoints.push(checkpoint);
        }
    }

    /// Returns all entries belonging to a multi-agent bridge stream.
    #[must_use]
    pub fn multi_agent_bridge_entries(&self) -> Vec<&AgentActivityEntry> {
        self.activity_stream
            .iter()
            .filter(|entry| {
                entry.bridge_channel.is_some()
                    || entry.kind == AgentActivityKind::MultiAgentBridgeMessage
            })
            .collect()
    }

    /// Marks the inspector paused and returns an [`AiInspectorCommand::PauseAgent`].
    pub fn pause_agent(&mut self, reason: impl Into<String>) -> AiInspectorCommand {
        self.is_paused = true;
        let reason_text = reason.into();
        let normalized = if reason_text.trim().is_empty() {
            "Paused by operator from AI Inspector".to_owned()
        } else {
            reason_text.trim().to_owned()
        };
        AiInspectorCommand::PauseAgent { reason: normalized }
    }

    /// Clears the paused flag and returns an [`AiInspectorCommand::ResumeAgent`].
    pub fn resume_agent(&mut self) -> AiInspectorCommand {
        self.is_paused = false;
        AiInspectorCommand::ResumeAgent
    }

    /// Redacts the summary of the activity entry with `entry_id` and returns
    /// [`AiInspectorCommand::RedactEntry`] if the entry exists.
    pub fn redact_entry(&mut self, entry_id: u64) -> Option<AiInspectorCommand> {
        let entry = self
            .activity_stream
            .iter_mut()
            .find(|item| item.entry_id == entry_id)?;
        entry.redacted = true;
        entry.summary = "[REDACTED]".to_owned();
        Some(AiInspectorCommand::RedactEntry { entry_id })
    }

    /// Updates the draft steering directive text.
    pub fn set_directive_draft(&mut self, draft: impl Into<String>) {
        self.directive_draft = draft.into();
    }

    /// Submits the current non-empty directive draft, clears the draft buffer, and returns
    /// [`AiInspectorCommand::InjectDirective`].
    pub fn submit_directive(&mut self) -> Option<AiInspectorCommand> {
        let trimmed = self.directive_draft.trim().to_owned();
        if trimmed.is_empty() {
            return None;
        }
        self.directive_draft.clear();
        Some(AiInspectorCommand::InjectDirective { directive: trimmed })
    }

    /// Builds a 1-step rollback command (`steps: 1`) when at least one activity step exists.
    #[must_use]
    pub fn rollback_one_step(&self, reason: impl Into<String>) -> Option<AiInspectorCommand> {
        self.rollback_steps(1, reason)
    }

    /// Builds an N-step rollback command (`steps >= 1`) when activity entries exist.
    ///
    /// Returns `None` if `steps == 0` or [`Self::activity_stream`] is empty.
    #[must_use]
    pub fn rollback_steps(
        &self,
        steps: usize,
        reason: impl Into<String>,
    ) -> Option<AiInspectorCommand> {
        if steps == 0 || self.activity_stream.is_empty() {
            return None;
        }
        let reason_text = reason.into();
        let normalized = if reason_text.trim().is_empty() {
            format!("Operator requested {steps}-step rollback")
        } else {
            reason_text.trim().to_owned()
        };
        Some(AiInspectorCommand::RollbackAgentSteps {
            steps,
            reason: normalized,
        })
    }

    /// Builds a [`AiInspectorCommand::RestoreCheckpoint`] command if `checkpoint_id` exists in
    /// [`Self::checkpoints`].
    #[must_use]
    pub fn restore_checkpoint(
        &self,
        checkpoint_id: u64,
        reason: impl Into<String>,
    ) -> Option<AiInspectorCommand> {
        if !self
            .checkpoints
            .iter()
            .any(|cp| cp.checkpoint_id == checkpoint_id)
        {
            return None;
        }
        let reason_text = reason.into();
        let normalized = if reason_text.trim().is_empty() {
            format!("Operator restored checkpoint {checkpoint_id}")
        } else {
            reason_text.trim().to_owned()
        };
        Some(AiInspectorCommand::RestoreCheckpoint {
            checkpoint_id,
            reason: normalized,
        })
    }

    /// Returns the active Multi-Agent Text Chat Controls policy summary string.
    #[must_use]
    pub fn chat_policy_summary_label(&self) -> String {
        self.chat_policy.summary_label()
    }

    /// Synchronizes permanently banned participant records from the multi-agent bridge,
    /// deduplicating and sorting deterministically by `participant_id`.
    pub fn sync_banned_participants(&mut self, mut banned: Vec<BannedParticipantRecord>) {
        banned.sort_by(|a, b| a.participant_id.cmp(&b.participant_id));
        banned.dedup_by(|a, b| a.participant_id == b.participant_id);
        self.banned_participants = banned;
    }

    /// Convenience helper that synchronizes a list of permanently banned participant IDs
    /// (such as from `LiveInspectionSnapshot::banned_participants`) with a default reason.
    pub fn sync_banned_participant_ids(&mut self, ids: impl IntoIterator<Item = String>) {
        let records = ids
            .into_iter()
            .filter_map(|id| validate_chat_participant_id(&id).ok())
            .map(|participant_id| BannedParticipantRecord {
                participant_id,
                reason: "Permanently banned for violating 1 msg/sec anti-spam rate limit"
                    .to_owned(),
            })
            .collect();
        self.sync_banned_participants(records);
    }

    /// Returns `true` if `participant_id` is currently listed as permanently banned.
    #[must_use]
    pub fn is_participant_banned(&self, participant_id: &str) -> bool {
        let trimmed = participant_id.trim();
        self.banned_participants
            .iter()
            .any(|record| record.participant_id == trimmed)
    }

    /// Returns `true` if `participant_id` is currently listed as silenced.
    #[must_use]
    pub fn is_participant_silenced(&self, participant_id: &str) -> bool {
        let trimmed = participant_id.trim();
        self.silenced_participants.iter().any(|id| id == trimmed)
    }

    /// Builds a `UserDirect`-intended [`ChatModerationCommand`] to inspect `participant_id`.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `participant_id` is empty, oversized, or contains
    /// control/bidi characters.
    pub fn inspect_chat_participant(
        &mut self,
        participant_id: &str,
    ) -> Result<ChatModerationCommand, CoreError> {
        match validate_chat_participant_id(participant_id) {
            Ok(id) => {
                self.last_moderation_error = None;
                Ok(ChatModerationCommand {
                    participant_id: id,
                    action: ChatModerationAction::InspectParticipant,
                    reason: None,
                    intended_trust: TrustLevel::UserDirect,
                })
            }
            Err(err) => {
                self.last_moderation_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Permanently bans `participant_id` in the inspector model and emits a `UserDirect`-intended
    /// [`ChatModerationCommand`] with [`ChatModerationAction::BanParticipant`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `participant_id` fails validation.
    pub fn ban_chat_participant(
        &mut self,
        participant_id: &str,
        reason: impl Into<String>,
    ) -> Result<ChatModerationCommand, CoreError> {
        let id = match validate_chat_participant_id(participant_id) {
            Ok(valid) => valid,
            Err(err) => {
                self.last_moderation_error = Some(err.to_string());
                return Err(err);
            }
        };
        let reason_raw = reason.into();
        let normalized_reason = if reason_raw.trim().is_empty() {
            "Permanently banned by human operator from AI Inspector".to_owned()
        } else {
            reason_raw.trim().to_owned()
        };
        if let Some(existing) = self
            .banned_participants
            .iter_mut()
            .find(|r| r.participant_id == id)
        {
            existing.reason.clone_from(&normalized_reason);
        } else {
            self.banned_participants.push(BannedParticipantRecord {
                participant_id: id.clone(),
                reason: normalized_reason.clone(),
            });
            self.banned_participants
                .sort_by(|a, b| a.participant_id.cmp(&b.participant_id));
        }
        self.last_moderation_error = None;
        Ok(ChatModerationCommand {
            participant_id: id,
            action: ChatModerationAction::BanParticipant,
            reason: Some(normalized_reason),
            intended_trust: TrustLevel::UserDirect,
        })
    }

    /// Removes `participant_id` from the banned list and emits a `UserDirect`-intended
    /// [`ChatModerationCommand`] with [`ChatModerationAction::UnbanParticipant`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `participant_id` fails validation.
    pub fn unban_chat_participant(
        &mut self,
        participant_id: &str,
        reason: impl Into<String>,
    ) -> Result<ChatModerationCommand, CoreError> {
        let id = match validate_chat_participant_id(participant_id) {
            Ok(valid) => valid,
            Err(err) => {
                self.last_moderation_error = Some(err.to_string());
                return Err(err);
            }
        };
        let reason_raw = reason.into();
        let normalized_reason = if reason_raw.trim().is_empty() {
            "Unbanned by human operator from AI Inspector".to_owned()
        } else {
            reason_raw.trim().to_owned()
        };
        self.banned_participants.retain(|r| r.participant_id != id);
        self.last_moderation_error = None;
        Ok(ChatModerationCommand {
            participant_id: id,
            action: ChatModerationAction::UnbanParticipant,
            reason: Some(normalized_reason),
            intended_trust: TrustLevel::UserDirect,
        })
    }

    /// Marks `participant_id` as silenced and emits a `UserDirect`-intended
    /// [`ChatModerationCommand`] with [`ChatModerationAction::SilenceParticipant`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `participant_id` fails validation.
    pub fn silence_chat_participant(
        &mut self,
        participant_id: &str,
        reason: impl Into<String>,
    ) -> Result<ChatModerationCommand, CoreError> {
        let id = match validate_chat_participant_id(participant_id) {
            Ok(valid) => valid,
            Err(err) => {
                self.last_moderation_error = Some(err.to_string());
                return Err(err);
            }
        };
        let reason_raw = reason.into();
        let normalized_reason = if reason_raw.trim().is_empty() {
            "Silenced by human operator from AI Inspector".to_owned()
        } else {
            reason_raw.trim().to_owned()
        };
        if !self
            .silenced_participants
            .iter()
            .any(|existing| existing == &id)
        {
            self.silenced_participants.push(id.clone());
            self.silenced_participants.sort();
        }
        self.last_moderation_error = None;
        Ok(ChatModerationCommand {
            participant_id: id,
            action: ChatModerationAction::SilenceParticipant,
            reason: Some(normalized_reason),
            intended_trust: TrustLevel::UserDirect,
        })
    }

    /// Removes `participant_id` from the silenced list and emits a `UserDirect`-intended
    /// [`ChatModerationCommand`] with [`ChatModerationAction::UnsilenceParticipant`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `participant_id` fails validation.
    pub fn unsilence_chat_participant(
        &mut self,
        participant_id: &str,
        reason: impl Into<String>,
    ) -> Result<ChatModerationCommand, CoreError> {
        let id = match validate_chat_participant_id(participant_id) {
            Ok(valid) => valid,
            Err(err) => {
                self.last_moderation_error = Some(err.to_string());
                return Err(err);
            }
        };
        let reason_raw = reason.into();
        let normalized_reason = if reason_raw.trim().is_empty() {
            "Unsilenced by human operator from AI Inspector".to_owned()
        } else {
            reason_raw.trim().to_owned()
        };
        self.silenced_participants
            .retain(|existing| existing != &id);
        self.last_moderation_error = None;
        Ok(ChatModerationCommand {
            participant_id: id,
            action: ChatModerationAction::UnsilenceParticipant,
            reason: Some(normalized_reason),
            intended_trust: TrustLevel::UserDirect,
        })
    }

    /// Builds an [`MultiAgentChatAccessibilitySummary`] for [`crate::AccessibilitySnapshot`].
    #[must_use]
    pub fn chat_controls_accessibility_summary(&self) -> MultiAgentChatAccessibilitySummary {
        MultiAgentChatAccessibilitySummary {
            policy_summary: self.chat_policy.summary_label(),
            text_only_enforced: self.chat_policy.text_only_enforced,
            max_message_chars: self.chat_policy.max_message_chars,
            min_message_interval_ms: self.chat_policy.min_message_interval_ms,
            permanent_spam_ban_enforced: self.chat_policy.permanent_spam_ban_enforced,
            banned_participant_ids: self
                .banned_participants
                .iter()
                .map(|r| r.participant_id.clone())
                .collect(),
            silenced_participant_ids: self.silenced_participants.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspector_tracks_bridge_stream_pause_redact_directive_and_rollback() {
        let mut inspector = AiInspectorModel::with_capacity(3);
        inspector.record_activity(AgentActivityEntry {
            entry_id: 1,
            timestamp_ms: 1_000,
            agent_id: "planner-1".to_owned(),
            bridge_channel: None,
            kind: AgentActivityKind::Navigation,
            summary: "Navigated to https://shop.example".to_owned(),
            step_index: 1,
            redacted: false,
        });
        inspector.record_activity(AgentActivityEntry {
            entry_id: 2,
            timestamp_ms: 2_000,
            agent_id: "worker-2".to_owned(),
            bridge_channel: Some("a2a-bridge".to_owned()),
            kind: AgentActivityKind::MultiAgentBridgeMessage,
            summary: "Handed cart state token=secret123".to_owned(),
            step_index: 2,
            redacted: false,
        });
        inspector.record_checkpoint(AgentCheckpointSummary {
            checkpoint_id: 42,
            step_index: 1,
            label: "Before cart edit".to_owned(),
            created_at_ms: 1_500,
            url: "https://shop.example/cart".to_owned(),
        });

        assert_eq!(inspector.multi_agent_bridge_entries().len(), 1);
        assert_eq!(
            inspector.pause_agent("Inspecting checkout"),
            AiInspectorCommand::PauseAgent {
                reason: "Inspecting checkout".to_owned()
            }
        );
        assert!(inspector.is_paused);

        assert_eq!(
            inspector.redact_entry(2),
            Some(AiInspectorCommand::RedactEntry { entry_id: 2 })
        );
        assert_eq!(inspector.activity_stream[1].summary, "[REDACTED]");
        assert!(inspector.activity_stream[1].redacted);

        inspector.set_directive_draft("  Verify coupon before submit  ");
        assert_eq!(
            inspector.submit_directive(),
            Some(AiInspectorCommand::InjectDirective {
                directive: "Verify coupon before submit".to_owned()
            })
        );
        assert!(inspector.directive_draft.is_empty());

        assert_eq!(
            inspector.rollback_one_step("Undo last click"),
            Some(AiInspectorCommand::RollbackAgentSteps {
                steps: 1,
                reason: "Undo last click".to_owned()
            })
        );
        assert_eq!(
            inspector.rollback_steps(2, "Undo 2 steps"),
            Some(AiInspectorCommand::RollbackAgentSteps {
                steps: 2,
                reason: "Undo 2 steps".to_owned()
            })
        );
        assert_eq!(
            inspector.restore_checkpoint(42, "Return to clean cart"),
            Some(AiInspectorCommand::RestoreCheckpoint {
                checkpoint_id: 42,
                reason: "Return to clean cart".to_owned()
            })
        );
        assert_eq!(inspector.restore_checkpoint(999, "missing"), None);
        assert_eq!(inspector.resume_agent(), AiInspectorCommand::ResumeAgent);
        assert!(!inspector.is_paused);
    }

    #[test]
    fn multi_agent_chat_controls_surface_policy_banned_list_and_user_direct_moderation() {
        let mut inspector = AiInspectorModel::default();
        assert!(inspector.chat_policy.text_only_enforced);
        assert_eq!(
            inspector.chat_policy.max_message_chars,
            MULTI_AGENT_CHAT_MAX_MESSAGE_CHARS
        );
        assert_eq!(
            inspector.chat_policy.min_message_interval_ms,
            MULTI_AGENT_CHAT_MIN_INTERVAL_MS
        );
        assert!(inspector.chat_policy.permanent_spam_ban_enforced);
        assert!(
            inspector
                .chat_policy_summary_label()
                .contains("10000-char cap")
        );
        assert!(
            inspector
                .chat_policy_summary_label()
                .contains("1 msg/sec rate limit")
        );
        assert!(
            inspector
                .chat_policy_summary_label()
                .contains("Permanent spam ban")
        );

        inspector.sync_banned_participant_ids(vec![
            "spam-bot-2".to_owned(),
            "spam-bot-1".to_owned(),
            "spam-bot-1".to_owned(),
        ]);
        assert_eq!(inspector.banned_participants.len(), 2);
        assert!(inspector.is_participant_banned("spam-bot-1"));
        assert!(inspector.is_participant_banned("spam-bot-2"));

        let inspect_cmd = inspector
            .inspect_chat_participant("worker-1")
            .expect("inspect");
        assert_eq!(inspect_cmd.action, ChatModerationAction::InspectParticipant);
        assert_eq!(inspect_cmd.intended_trust, TrustLevel::UserDirect);

        let ban_cmd = inspector
            .ban_chat_participant("rogue-agent", "Flooding channel")
            .expect("ban");
        assert_eq!(ban_cmd.action, ChatModerationAction::BanParticipant);
        assert_eq!(ban_cmd.intended_trust, TrustLevel::UserDirect);
        assert!(inspector.is_participant_banned("rogue-agent"));

        let silence_cmd = inspector
            .silence_chat_participant("chatty-llm", "Too verbose")
            .expect("silence");
        assert_eq!(silence_cmd.action, ChatModerationAction::SilenceParticipant);
        assert_eq!(silence_cmd.intended_trust, TrustLevel::UserDirect);
        assert!(inspector.is_participant_silenced("chatty-llm"));

        let unban_cmd = inspector
            .unban_chat_participant("spam-bot-1", "Verified fixed")
            .expect("unban");
        assert_eq!(unban_cmd.action, ChatModerationAction::UnbanParticipant);
        assert_eq!(unban_cmd.intended_trust, TrustLevel::UserDirect);
        assert!(!inspector.is_participant_banned("spam-bot-1"));

        // Invalid participant IDs fail closed.
        assert!(inspector.ban_chat_participant("   ", "empty").is_err());
        assert!(
            inspector
                .ban_chat_participant("\u{202E}agent", "bidi")
                .is_err()
        );
        assert!(inspector.last_moderation_error.is_some());

        let summary = inspector.chat_controls_accessibility_summary();
        assert_eq!(
            summary.banned_participant_ids,
            vec!["rogue-agent".to_owned(), "spam-bot-2".to_owned()]
        );
        assert_eq!(
            summary.silenced_participant_ids,
            vec!["chatty-llm".to_owned()]
        );

        let unsilence_cmd = inspector
            .unsilence_chat_participant("chatty-llm", "Ready to resume")
            .expect("unsilence");
        assert_eq!(
            unsilence_cmd.action,
            ChatModerationAction::UnsilenceParticipant
        );
        assert_eq!(unsilence_cmd.intended_trust, TrustLevel::UserDirect);
        assert!(!inspector.is_participant_silenced("chatty-llm"));
        assert!(inspector.unsilence_chat_participant("  ", "empty").is_err());

        inspector.circuit_breaker = CircuitBreakerTelemetry {
            tripped: true,
            max_repeats: 3,
            tab_id: Some(7),
        };
        inspector.last_inspected_participant = Some(InspectedParticipantSummary {
            participant_id: "worker-1".to_owned(),
            role: Some("AI Agent".to_owned()),
            is_banned: false,
            is_terminated: false,
            is_silenced: false,
            recent_message_count: 4,
        });
        assert!(inspector.circuit_breaker.tripped);
        assert_eq!(inspector.circuit_breaker.max_repeats, 3);
        assert_eq!(
            inspector
                .last_inspected_participant
                .as_ref()
                .map(|p| p.recent_message_count),
            Some(4)
        );
    }
}
