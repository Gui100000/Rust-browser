use browser_core::{TabId, TerminalCommandResult};
use serde::{Deserialize, Serialize};
use web_engine::SemanticDiff;

/// Category of event delivered over MCP `2026-07-28` `subscriptions/listen`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionEventKind {
    /// Single wakeup event emitted when human intervention completes and agent control resumes.
    HandoffResumed,
    /// Incremental semantic diff update available while agent emissions are active.
    SemanticDiffAvailable,
    /// Bounded result published after a human-approved desktop terminal command completes.
    TerminalCommandCompleted,
}

/// Filter validated by MCP `2026-07-28` `subscriptions/listen` (`accepted_subscription_filter`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionFilter {
    /// Optional `browser://` resource URI prefix filter.
    #[serde(default)]
    pub resource_uri_prefix: Option<String>,
    /// Optional [`TabId`] filter restricting delivery to a single tab.
    #[serde(default)]
    pub tab_id: Option<TabId>,
    /// Optional list of allowed [`SubscriptionEventKind`] values; empty matches all event kinds.
    #[serde(default)]
    pub event_kinds: Vec<SubscriptionEventKind>,
}

impl SubscriptionFilter {
    /// Returns `true` if `event` satisfies all configured filter predicates.
    #[must_use]
    pub fn matches(&self, event: &SubscriptionEvent) -> bool {
        if let Some(tab_id) = self.tab_id
            && event.tab_id() != tab_id
        {
            return false;
        }
        if !self.event_kinds.is_empty() && !self.event_kinds.contains(&event.kind()) {
            return false;
        }
        if let Some(ref prefix) = self.resource_uri_prefix
            && !event.resource_uri().starts_with(prefix)
        {
            return false;
        }
        true
    }
}

/// Event emitted over MCP `2026-07-28` `subscriptions/listen`.
///
/// Under Zero-Token Sleep, no events are ever drained while
/// `HandoffController::can_emit_agent_updates()` is `false`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SubscriptionEvent {
    /// Single wakeup event emitted when human intervention completes and agent control resumes.
    HandoffResumed {
        /// Identifier of the completed handoff ticket.
        handoff_id: String,
        /// Tab associated with the completed handoff.
        tab_id: TabId,
        /// Optional post-handoff [`SemanticDiff`] (untrusted web content provenance).
        semantic_diff: Option<SemanticDiff>,
    },
    /// Incremental [`SemanticDiff`] update available during active agent execution.
    SemanticDiffAvailable {
        /// Tab whose semantic graph changed.
        tab_id: TabId,
        /// Incremental semantic diff for the tab.
        diff: SemanticDiff,
    },
    /// Bounded [`TerminalCommandResult`] emitted when a human-approved desktop terminal handoff
    /// completes.
    TerminalCommandCompleted {
        /// Identifier of the completed handoff ticket.
        handoff_id: String,
        /// Tab associated with the approved terminal command.
        tab_id: TabId,
        /// Bounded output and exit status from the desktop terminal command.
        result: TerminalCommandResult,
    },
}

impl SubscriptionEvent {
    /// Returns the [`TabId`] associated with this subscription event.
    #[must_use]
    pub const fn tab_id(&self) -> TabId {
        match self {
            Self::HandoffResumed { tab_id, .. }
            | Self::SemanticDiffAvailable { tab_id, .. }
            | Self::TerminalCommandCompleted { tab_id, .. } => *tab_id,
        }
    }

    /// Returns the [`SubscriptionEventKind`] for this event.
    #[must_use]
    pub const fn kind(&self) -> SubscriptionEventKind {
        match self {
            Self::HandoffResumed { .. } => SubscriptionEventKind::HandoffResumed,
            Self::SemanticDiffAvailable { .. } => SubscriptionEventKind::SemanticDiffAvailable,
            Self::TerminalCommandCompleted { .. } => {
                SubscriptionEventKind::TerminalCommandCompleted
            }
        }
    }

    /// Returns the canonical `browser://` resource URI associated with this event.
    #[must_use]
    pub fn resource_uri(&self) -> String {
        match self {
            Self::HandoffResumed { handoff_id, .. }
            | Self::TerminalCommandCompleted { handoff_id, .. } => {
                format!("browser://session/handoff/{handoff_id}")
            }
            Self::SemanticDiffAvailable { tab_id, .. } => {
                format!("browser://session/semantic-diff/tab-{}", tab_id.0)
            }
        }
    }
}
