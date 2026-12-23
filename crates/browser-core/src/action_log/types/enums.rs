use std::fmt;

use serde::{Deserialize, Serialize};

/// High-level actor segment classifying who initiated a browser action.
///
/// # Examples
///
/// ```
/// use browser_core::ActionActorSegment;
///
/// assert_eq!(ActionActorSegment::Human.label(), "Human");
/// assert_eq!(ActionActorSegment::AiAgent.label(), "AI Agent");
/// assert_eq!(ActionActorSegment::NonAgenticLlm.label(), "Non-Agentic LLM");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionActorSegment {
    /// Interactive human user operating the browser directly.
    Human,
    /// Autonomous AI agent driving browser actions (e.g., via MCP or CDP).
    AiAgent,
    /// Non-agentic LLM integration (e.g., single-shot page grounding or summarization).
    NonAgenticLlm,
}

impl ActionActorSegment {
    /// All [`ActionActorSegment`] variants in canonical display order.
    pub const ALL: [Self; 3] = [Self::Human, Self::AiAgent, Self::NonAgenticLlm];

    /// Returns the human-readable display label for this segment.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Human => "Human",
            Self::AiAgent => "AI Agent",
            Self::NonAgenticLlm => "Non-Agentic LLM",
        }
    }

    /// Returns the canonical snake-case string identifier for serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::AiAgent => "ai_agent",
            Self::NonAgenticLlm => "non_agentic_llm",
        }
    }

    /// Parses a segment from either its snake-case identifier or human-readable label.
    #[must_use]
    pub fn parse_str(value: &str) -> Option<Self> {
        let normalized = value.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "human" => Some(Self::Human),
            "ai_agent" | "ai agent" | "ai-agent" => Some(Self::AiAgent),
            "non_agentic_llm" | "non-agentic llm" | "non_agentic llm" | "non-agentic-llm" => {
                Some(Self::NonAgenticLlm)
            }
            _ => None,
        }
    }
}

impl fmt::Display for ActionActorSegment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Diagnostic severity level for a logged browser action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionSeverity {
    /// Normal informational event.
    Info,
    /// Non-fatal anomaly, retry, or degraded condition.
    Warning,
    /// Action failed with an error.
    Error,
    /// Action was blocked by a security, taint, or user policy.
    Blocked,
}

impl ActionSeverity {
    /// Returns the human-readable label for this severity.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
            Self::Blocked => "Blocked",
        }
    }

    /// Returns the canonical snake-case identifier for serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Blocked => "blocked",
        }
    }

    /// Parses a severity from its snake-case or human-readable label.
    #[must_use]
    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

impl fmt::Display for ActionSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Execution outcome of a logged browser action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOutcome {
    /// Action completed successfully.
    Succeeded,
    /// Action failed during execution.
    Failed,
    /// Action was denied by a security, taint, URL, or lifecycle hook policy.
    DeniedByPolicy,
    /// Action was rolled back or reverted after a failure or conflict.
    RolledBack,
    /// Action was paused awaiting human-in-the-loop approval.
    WaitingForHuman,
}

impl ActionOutcome {
    /// Returns the human-readable label for this outcome.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Succeeded => "Succeeded",
            Self::Failed => "Failed",
            Self::DeniedByPolicy => "Denied by Policy",
            Self::RolledBack => "Rolled Back",
            Self::WaitingForHuman => "Waiting for Human",
        }
    }

    /// Returns the canonical snake-case identifier for serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::DeniedByPolicy => "denied_by_policy",
            Self::RolledBack => "rolled_back",
            Self::WaitingForHuman => "waiting_for_human",
        }
    }

    /// Parses an outcome from its snake-case or human-readable label.
    #[must_use]
    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "denied_by_policy" | "denied by policy" => Some(Self::DeniedByPolicy),
            "rolled_back" | "rolled back" => Some(Self::RolledBack),
            "waiting_for_human" | "waiting for human" => Some(Self::WaitingForHuman),
            _ => None,
        }
    }

    /// Returns `true` when this outcome represents an error, policy denial, or rollback.
    #[must_use]
    pub const fn is_error_like(self) -> bool {
        matches!(self, Self::Failed | Self::DeniedByPolicy | Self::RolledBack)
    }
}

impl fmt::Display for ActionOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}
