use serde::{Deserialize, Serialize};

#[cfg(doc)]
use super::AiInspectorModel;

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
