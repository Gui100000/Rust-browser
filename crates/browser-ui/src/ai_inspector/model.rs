use browser_core::default_ui_language;
use serde::{Deserialize, Serialize};

use super::activity::{
    AgentActivityEntry, AgentActivityKind, AgentCheckpointSummary, AiInspectorCommand,
    CircuitBreakerTelemetry,
};
use super::chat_policy::{
    BannedParticipantRecord, InspectedParticipantSummary, MultiAgentChatPolicySummary,
};

/// Default maximum number of live activity entries retained in [`AiInspectorModel`].
pub const DEFAULT_AI_INSPECTOR_MAX_ENTRIES: usize = 512;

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
}
