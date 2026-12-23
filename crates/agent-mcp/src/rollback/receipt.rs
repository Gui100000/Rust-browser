use std::fmt;

use browser_core::{TabId, redact_sensitive_text};
use serde::{Deserialize, Serialize};

use super::snapshot::{ActionCheckpoint, ActionSnapshot};
use super::types::{ActionActor, ActionCheckpointId, RollbackReason};

/// Structured receipt returned when one or more steps are rolled back on a tab.
///
/// Carries the rolled-back step IDs, restored checkpoint (if any remain in history),
/// restored snapshot state, target URL, and validated human reason so both callers
/// and the active agent receive complete correction context.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct RollbackReceipt {
    /// Tab whose state was rolled back.
    pub tab_id: TabId,
    /// Number of mutating steps rolled back (`>= 1`).
    pub rolled_back_steps: usize,
    /// Checkpoint identifiers rolled back, ordered from newest (most recent) to oldest.
    pub rolled_back_ids: Vec<ActionCheckpointId>,
    /// New latest checkpoint remaining on the tab after rollback, or `None` if rolled back
    /// to the pre-first-action baseline.
    pub restored_checkpoint: Option<ActionCheckpoint>,
    /// Pre-action snapshot of the oldest rolled-back step, representing the restored tab state.
    pub restored_snapshot: ActionSnapshot,
    /// Target URL restored on the tab.
    pub target_url: String,
    /// Target semantic Merkle root hash restored on the tab.
    pub target_semantic_root_hash: u64,
    /// Mandatory validated human explanation message for the rollback.
    pub human_reason: RollbackReason,
}

impl fmt::Debug for RollbackReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RollbackReceipt")
            .field("tab_id", &self.tab_id)
            .field("rolled_back_steps", &self.rolled_back_steps)
            .field("rolled_back_ids", &self.rolled_back_ids)
            .field(
                "restored_checkpoint_id",
                &self.restored_checkpoint.as_ref().map(|cp| cp.id),
            )
            .field("target_url", &redact_sensitive_text(&self.target_url))
            .field("target_semantic_root_hash", &self.target_semantic_root_hash)
            .field("human_reason", &self.human_reason)
            .finish()
    }
}

/// Lightweight metadata-only projection of an [`ActionCheckpoint`] that strictly omits
/// embedded [`SemanticGraph`](web_engine::SemanticGraph) payloads for compact MCP tool responses
/// and UI inspection.
///
/// URLs and action summaries are redacted via [`redact_sensitive_text`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionCheckpointSummary {
    /// Globally unique monotonically increasing checkpoint identifier.
    pub id: ActionCheckpointId,
    /// Per-tab 1-based step index of this mutating action.
    pub step_index: u64,
    /// Monotonically increasing deterministic journal sequence number.
    pub sequence: u64,
    /// Tab on which this action executed.
    pub tab_id: TabId,
    /// Actor category that initiated the action.
    pub actor: ActionActor,
    /// Redacted human-readable summary of the mutating action.
    pub action_summary: String,
    /// Redacted resulting URL observed after the action completed.
    pub url: String,
    /// Resulting DOM/ARIA semantic Merkle root hash after the action completed.
    pub semantic_root_hash: u64,
    /// Redacted pre-action URL captured before the action executed.
    pub pre_action_url: String,
    /// Redacted pre-action origin captured before the action executed.
    pub pre_action_origin: String,
    /// Pre-action DOM/ARIA semantic Merkle root hash.
    pub pre_action_semantic_root_hash: u64,
    /// Pre-action volatile-free stability root hash.
    pub pre_action_stability_root_hash: u64,
    /// Whether an in-memory [`SemanticGraph`](web_engine::SemanticGraph) baseline is retained for
    /// rollback.
    pub has_baseline_graph: bool,
}

impl ActionCheckpointSummary {
    /// Projects a full [`ActionCheckpoint`] into a metadata-only [`ActionCheckpointSummary`]
    /// without cloning any embedded [`SemanticGraph`](web_engine::SemanticGraph).
    #[must_use]
    pub fn from_checkpoint(cp: &ActionCheckpoint) -> Self {
        Self {
            id: cp.id,
            step_index: cp.step_index,
            sequence: cp.sequence,
            tab_id: cp.tab_id,
            actor: cp.actor,
            action_summary: redact_sensitive_text(&cp.action_summary),
            url: redact_sensitive_text(&cp.url),
            semantic_root_hash: cp.semantic_root_hash,
            pre_action_url: redact_sensitive_text(&cp.pre_action_snapshot.url),
            pre_action_origin: redact_sensitive_text(&cp.pre_action_snapshot.origin),
            pre_action_semantic_root_hash: cp.pre_action_snapshot.semantic_root_hash,
            pre_action_stability_root_hash: cp.pre_action_snapshot.stability_root_hash,
            has_baseline_graph: cp.pre_action_snapshot.semantic_graph.is_some(),
        }
    }
}

impl fmt::Debug for ActionCheckpointSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionCheckpointSummary")
            .field("id", &self.id)
            .field("step_index", &self.step_index)
            .field("sequence", &self.sequence)
            .field("tab_id", &self.tab_id)
            .field("actor", &self.actor)
            .field(
                "action_summary",
                &redact_sensitive_text(&self.action_summary),
            )
            .field("url", &redact_sensitive_text(&self.url))
            .field("semantic_root_hash", &self.semantic_root_hash)
            .field(
                "pre_action_url",
                &redact_sensitive_text(&self.pre_action_url),
            )
            .field(
                "pre_action_origin",
                &redact_sensitive_text(&self.pre_action_origin),
            )
            .field(
                "pre_action_semantic_root_hash",
                &self.pre_action_semantic_root_hash,
            )
            .field(
                "pre_action_stability_root_hash",
                &self.pre_action_stability_root_hash,
            )
            .field("has_baseline_graph", &self.has_baseline_graph)
            .finish()
    }
}

/// Compact metadata-only projection of a [`RollbackReceipt`] for MCP tool responses.
///
/// Strictly omits embedded [`SemanticGraph`](web_engine::SemanticGraph) payloads while preserving
/// all rollback step identifiers, restored target metadata, and the validated [`RollbackReason`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackReceiptSummary {
    /// Tab whose state was rolled back.
    pub tab_id: TabId,
    /// Number of mutating steps rolled back (`>= 1`).
    pub rolled_back_steps: usize,
    /// Checkpoint identifiers rolled back, ordered from newest (most recent) to oldest.
    pub rolled_back_ids: Vec<ActionCheckpointId>,
    /// Metadata-only summary of the new latest checkpoint remaining on the tab after rollback,
    /// or `None` if rolled back to the pre-first-action baseline.
    pub restored_checkpoint: Option<ActionCheckpointSummary>,
    /// Redacted target URL restored on the tab.
    pub target_url: String,
    /// Redacted target origin restored on the tab.
    pub target_origin: String,
    /// Target semantic Merkle root hash restored on the tab.
    pub target_semantic_root_hash: u64,
    /// Target volatile-free stability root hash restored on the tab.
    pub target_stability_root_hash: u64,
    /// Mandatory validated human explanation message for the rollback.
    pub human_reason: RollbackReason,
}

impl RollbackReceiptSummary {
    /// Projects a full [`RollbackReceipt`] into a compact metadata-only
    /// [`RollbackReceiptSummary`] without serializing any [`SemanticGraph`](web_engine::SemanticGraph).
    #[must_use]
    pub fn from_receipt(receipt: &RollbackReceipt) -> Self {
        Self {
            tab_id: receipt.tab_id,
            rolled_back_steps: receipt.rolled_back_steps,
            rolled_back_ids: receipt.rolled_back_ids.clone(),
            restored_checkpoint: receipt
                .restored_checkpoint
                .as_ref()
                .map(ActionCheckpointSummary::from_checkpoint),
            target_url: redact_sensitive_text(&receipt.target_url),
            target_origin: redact_sensitive_text(&receipt.restored_snapshot.origin),
            target_semantic_root_hash: receipt.target_semantic_root_hash,
            target_stability_root_hash: receipt.restored_snapshot.stability_root_hash,
            human_reason: receipt.human_reason.clone(),
        }
    }
}

impl fmt::Debug for RollbackReceiptSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RollbackReceiptSummary")
            .field("tab_id", &self.tab_id)
            .field("rolled_back_steps", &self.rolled_back_steps)
            .field("rolled_back_ids", &self.rolled_back_ids)
            .field(
                "restored_checkpoint_id",
                &self.restored_checkpoint.as_ref().map(|cp| cp.id),
            )
            .field("target_url", &redact_sensitive_text(&self.target_url))
            .field("target_origin", &redact_sensitive_text(&self.target_origin))
            .field("target_semantic_root_hash", &self.target_semantic_root_hash)
            .field(
                "target_stability_root_hash",
                &self.target_stability_root_hash,
            )
            .field("human_reason", &self.human_reason)
            .finish()
    }
}

/// Concise rollback correction context surfaced to the active agent on its next tool response.
///
/// Delivered once per rollback so the agent immediately understands why the human operator
/// undid its recent step(s) and what state/URL it should continue from.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackNotice {
    /// Tab that was rolled back by the human operator.
    pub tab_id: TabId,
    /// Number of steps rolled back.
    pub rolled_back_steps: usize,
    /// Checkpoint IDs undone (newest to oldest).
    pub rolled_back_ids: Vec<ActionCheckpointId>,
    /// Remaining latest checkpoint ID after rollback, if any.
    pub restored_checkpoint_id: Option<ActionCheckpointId>,
    /// URL restored on the tab.
    pub target_url: String,
    /// Semantic Merkle root hash restored on the tab.
    pub target_semantic_root_hash: u64,
    /// Validated human explanation message guiding the agent's next turn.
    pub human_reason: RollbackReason,
}

impl RollbackNotice {
    /// Builds a [`RollbackNotice`] from a [`RollbackReceipt`].
    #[must_use]
    pub fn from_receipt(receipt: &RollbackReceipt) -> Self {
        Self {
            tab_id: receipt.tab_id,
            rolled_back_steps: receipt.rolled_back_steps,
            rolled_back_ids: receipt.rolled_back_ids.clone(),
            restored_checkpoint_id: receipt.restored_checkpoint.as_ref().map(|cp| cp.id),
            target_url: receipt.target_url.clone(),
            target_semantic_root_hash: receipt.target_semantic_root_hash,
            human_reason: receipt.human_reason.clone(),
        }
    }
}

impl fmt::Debug for RollbackNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RollbackNotice")
            .field("tab_id", &self.tab_id)
            .field("rolled_back_steps", &self.rolled_back_steps)
            .field("rolled_back_ids", &self.rolled_back_ids)
            .field("restored_checkpoint_id", &self.restored_checkpoint_id)
            .field("target_url", &redact_sensitive_text(&self.target_url))
            .field("target_semantic_root_hash", &self.target_semantic_root_hash)
            .field("human_reason", &self.human_reason)
            .finish()
    }
}
