//! Bounded, deterministic action checkpointing and human-directed rollback/restore.
//!
//! Records mutating browser actions per [`browser_core::TabId`] inside a bounded ring buffer so a human
//! operator can roll back `1` or `N` agent/LLM/human steps (or restore to a specific
//! [`ActionCheckpointId`]) with a mandatory, validated [`RollbackReason`] while an agent
//! is actively working.
//!
//! All [`std::fmt::Debug`] implementations redact sensitive URLs, query credentials, tokens,
//! and metadata payloads via [`browser_core::redact_sensitive_text`].

mod journal;
mod receipt;
mod snapshot;
mod types;

pub use journal::ActionRollbackJournal;
pub use receipt::{
    ActionCheckpointSummary, RollbackNotice, RollbackReceipt, RollbackReceiptSummary,
};
pub use snapshot::{ActionCheckpoint, ActionSnapshot};
pub use types::{
    ActionActor, ActionCheckpointId, DEFAULT_CHECKPOINT_CAPACITY_PER_TAB,
    MAX_RETAINED_ENGINE_SNAPSHOT_BYTES, MAX_ROLLBACK_REASON_LEN, RollbackError, RollbackReason,
};

#[cfg(test)]
use std::sync::Arc;

#[cfg(test)]
use browser_core::TabId;
#[cfg(test)]
use web_engine::SemanticGraph;

#[cfg(test)]
#[path = "../rollback_tests.rs"]
mod tests;
