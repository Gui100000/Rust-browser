//! Live AI Inspector, Multi-Agent Bridge, and step-by-step rollback wiring for [`BrowserApp`].

mod audit;
mod bridge;
mod commands;
mod rollback;

use std::time::{SystemTime, UNIX_EPOCH};

use agent_mcp::{HumanInterventionOutcome, RollbackReceipt};
#[cfg(doc)]
use browser_ui::ai_inspector::AiInspectorCommand;
use serde::{Deserialize, Serialize};

use crate::BrowserApp;

pub(super) fn current_utc_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Structured result produced after executing an [`AiInspectorCommand`] inside [`BrowserApp`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum AiInspectorExecutionOutcome {
    /// Autonomous agent execution (and optional bridge channel) was paused.
    Paused {
        /// Redacted human reason for pausing.
        reason: String,
        /// Optional multi-agent bridge channel intervention outcome.
        bridge_outcome: Option<HumanInterventionOutcome>,
    },
    /// Autonomous agent execution (and optional bridge channel) was resumed.
    Resumed {
        /// Optional multi-agent bridge channel intervention outcome.
        bridge_outcome: Option<HumanInterventionOutcome>,
    },
    /// Sensitive activity entry was redacted in the inspector (and optionally on the bridge).
    Redacted {
        /// Activity entry or bridge sequence identifier redacted.
        entry_id: u64,
        /// Optional multi-agent bridge channel intervention outcome.
        bridge_outcome: Option<HumanInterventionOutcome>,
    },
    /// Human steering directive was injected into the live inspector (and optional bridge channel).
    DirectiveInjected {
        /// Redacted directive text injected by the human operator.
        directive: String,
        /// Optional multi-agent bridge channel intervention outcome.
        bridge_outcome: Option<HumanInterventionOutcome>,
    },
    /// Agent execution was rolled back by 1 or N steps.
    RolledBack {
        /// Structured receipt returned by [`agent_mcp::ActionRollbackJournal`].
        receipt: RollbackReceipt,
    },
    /// Agent execution was restored to a specific checkpoint.
    CheckpointRestored {
        /// Structured receipt returned by [`agent_mcp::ActionRollbackJournal`].
        receipt: RollbackReceipt,
    },
}

impl BrowserApp {
    pub(super) fn next_inspector_entry_id(&mut self) -> u64 {
        self.inspector_entry_seq = self.inspector_entry_seq.saturating_add(1);
        self.inspector_entry_seq
    }
}
