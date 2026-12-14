//! Live AI Inspector, multi-agent bridge stream, and step-by-step rollback UI models.

use browser_core::default_ui_language;
use serde::{Deserialize, Serialize};

/// Default maximum number of live activity entries retained in [`AiInspectorModel`].
pub const DEFAULT_AI_INSPECTOR_MAX_ENTRIES: usize = 512;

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
            activity_stream: Vec::new(),
            max_entries: DEFAULT_AI_INSPECTOR_MAX_ENTRIES,
            checkpoints: Vec::new(),
            directive_draft: String::new(),
            selected_entry_id: None,
            selected_checkpoint_id: None,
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
        let cap = self.max_entries.max(1);
        if self.activity_stream.len() >= cap {
            let overflow = self.activity_stream.len() - cap + 1;
            self.activity_stream.drain(..overflow);
        }
        self.activity_stream.push(entry);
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
}
