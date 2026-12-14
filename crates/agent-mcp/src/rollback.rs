//! Bounded, deterministic action checkpointing and human-directed rollback/restore.
//!
//! Records mutating browser actions per [`browser_core::TabId`] inside a bounded ring buffer so a human
//! operator can roll back `1` or `N` agent/LLM/human steps (or restore to a specific
//! [`ActionCheckpointId`]) with a mandatory, validated [`RollbackReason`] while an agent
//! is actively working.
//!
//! All [`std::fmt::Debug`] implementations redact sensitive URLs, query credentials, tokens,
//! and metadata payloads via [`browser_core::redact_sensitive_text`].

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::Arc;

use browser_core::{ActorIdentity, ControlMode, TabId, redact_sensitive_text};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use web_engine::SemanticGraph;

mod arc_option_serde {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S, T>(value: &Option<Arc<T>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Serialize,
    {
        match value {
            Some(arc) => arc.as_ref().serialize(serializer),
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D, T>(deserializer: D) -> Result<Option<Arc<T>>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        Option::<T>::deserialize(deserializer).map(|opt| opt.map(Arc::new))
    }
}

/// Default maximum number of action checkpoints retained per tab.
pub const DEFAULT_CHECKPOINT_CAPACITY_PER_TAB: usize = 128;

/// Maximum byte length allowed for a validated [`RollbackReason`].
pub const MAX_ROLLBACK_REASON_LEN: usize = 2048;

/// Monotonically assigned identifier for a recorded [`ActionCheckpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ActionCheckpointId(pub u64);

impl fmt::Display for ActionCheckpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "checkpoint-{}", self.0)
    }
}

/// High-level actor category recorded on an [`ActionCheckpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionActor {
    /// Autonomous AI agent driving the browser through MCP or CDP.
    AiAgent,
    /// Non-agentic headless LLM grounding client.
    NonAgenticLlm,
    /// Local interactive human operator.
    Human,
}

impl ActionActor {
    /// Classifies an [`ActorIdentity`] and active [`ControlMode`] into an [`ActionActor`].
    #[must_use]
    pub const fn from_actor_and_mode(actor: &ActorIdentity, mode: ControlMode) -> Self {
        match actor {
            ActorIdentity::Human => Self::Human,
            ActorIdentity::HeadlessGrounding { .. } => Self::NonAgenticLlm,
            ActorIdentity::AutonomousAgent { .. } => Self::AiAgent,
            ActorIdentity::AnonymousUntrusted => match mode {
                ControlMode::HumanGui => Self::Human,
                ControlMode::HeadlessGrounding => Self::NonAgenticLlm,
                ControlMode::AutonomousAgent | ControlMode::Collaborative => Self::AiAgent,
            },
        }
    }
}

/// Typed errors returned by [`ActionRollbackJournal`] operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RollbackError {
    /// Caller requested rolling back zero steps (`steps == 0`).
    #[error("rollback requires at least 1 step (got 0)")]
    ZeroSteps,

    /// Caller omitted or supplied a whitespace-only human rollback reason.
    #[error("human rollback reason must not be empty")]
    EmptyReason,

    /// Caller supplied a human rollback reason exceeding [`MAX_ROLLBACK_REASON_LEN`].
    #[error("human rollback reason length ({len} bytes) exceeds maximum ({max} bytes)")]
    ReasonTooLong {
        /// Byte length of the provided reason after trimming.
        len: usize,
        /// Maximum allowed byte length.
        max: usize,
    },

    /// Tab has no recorded checkpoints available to roll back.
    #[error("tab {} has no recorded action checkpoints to roll back", tab_id.0)]
    NoCheckpoints {
        /// Target tab with empty checkpoint history.
        tab_id: TabId,
    },

    /// Requested step count exceeds the number of retained checkpoints on the tab.
    #[error(
        "cannot roll back {requested} step(s) on tab {}: only {available} checkpoint(s) retained",
        tab_id.0
    )]
    StepsOutOfBounds {
        /// Target tab whose retained history was exceeded.
        tab_id: TabId,
        /// Number of rollback steps requested.
        requested: usize,
        /// Number of checkpoints currently retained for `tab_id`.
        available: usize,
    },

    /// Target [`ActionCheckpointId`] was not found in the tab's retained history.
    #[error("checkpoint {checkpoint_id} not found in tab {} history", tab_id.0)]
    CheckpointNotFound {
        /// Target tab searched.
        tab_id: TabId,
        /// Requested checkpoint identifier.
        checkpoint_id: ActionCheckpointId,
    },

    /// Target [`ActionCheckpointId`] is already the latest checkpoint on the tab.
    #[error(
        "tab {} is already at latest checkpoint {checkpoint_id}; no later steps to roll back",
        tab_id.0
    )]
    AlreadyAtCheckpoint {
        /// Target tab searched.
        tab_id: TabId,
        /// Latest checkpoint identifier on `tab_id`.
        checkpoint_id: ActionCheckpointId,
    },
}

/// Validated, non-empty human explanation message required for every rollback/restore.
///
/// [`fmt::Debug`] automatically redacts credentials, tokens, and URL userinfo via
/// [`redact_sensitive_text`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackReason(String);

impl RollbackReason {
    /// Validates and constructs a [`RollbackReason`], trimming surrounding whitespace.
    ///
    /// # Errors
    /// - Returns [`RollbackError::EmptyReason`] if `reason.trim().is_empty()`.
    /// - Returns [`RollbackError::ReasonTooLong`] if the trimmed reason exceeds
    ///   [`MAX_ROLLBACK_REASON_LEN`] bytes.
    pub fn new(reason: &str) -> Result<Self, RollbackError> {
        let trimmed = reason.trim();
        if trimmed.is_empty() {
            return Err(RollbackError::EmptyReason);
        }
        if trimmed.len() > MAX_ROLLBACK_REASON_LEN {
            return Err(RollbackError::ReasonTooLong {
                len: trimmed.len(),
                max: MAX_ROLLBACK_REASON_LEN,
            });
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Returns the validated human reason text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns a redacted copy of the reason suitable for logs and immutable compliance audits.
    #[must_use]
    pub fn redacted(&self) -> String {
        redact_sensitive_text(&self.0)
    }
}

impl fmt::Debug for RollbackReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RollbackReason")
            .field(&self.redacted())
            .finish()
    }
}

impl fmt::Display for RollbackReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Pre-action browser state snapshot captured immediately before a mutating action executes.
///
/// [`fmt::Debug`] redacts URL credentials and masks metadata values so sensitive payloads
/// never leak into diagnostic logs.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionSnapshot {
    /// URL active on the tab immediately before the action executed (empty if blank/unloaded).
    pub url: String,
    /// Canonical origin key derived from `url`.
    pub origin: String,
    /// Full DOM/ARIA semantic Merkle root hash before the action executed.
    pub semantic_root_hash: u64,
    /// Volatile-free stability root hash used to re-seed the anti-loop circuit breaker.
    pub stability_root_hash: u64,
    /// Optional full [`SemanticGraph`] captured before the action executed, stored behind an
    /// [`Arc`] so checkpoint commits and rollbacks share baselines in O(1) time.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arc_option_serde"
    )]
    pub semantic_graph: Option<Arc<SemanticGraph>>,
    /// Optional key-value snapshot metadata (values redacted in [`fmt::Debug`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

impl ActionSnapshot {
    /// Creates a new [`ActionSnapshot`] from a tab's pre-action URL, origin, and [`SemanticGraph`].
    #[must_use]
    pub fn from_graph(
        url: impl Into<String>,
        origin: impl Into<String>,
        graph: SemanticGraph,
    ) -> Self {
        let semantic_root_hash = graph.merkle_root_hash();
        let stability_root_hash = graph.stability_root_hash();
        Self {
            url: url.into(),
            origin: origin.into(),
            semantic_root_hash,
            stability_root_hash,
            semantic_graph: Some(Arc::new(graph)),
            metadata: BTreeMap::new(),
        }
    }

    /// Creates a new [`ActionSnapshot`] from a pre-action URL, origin, shared
    /// [`Arc<SemanticGraph>`], and precomputed semantic/stability root hashes without
    /// deep-cloning the graph or recomputing `stability_root_hash`.
    #[must_use]
    pub fn from_arc_graph_with_hashes(
        url: impl Into<String>,
        origin: impl Into<String>,
        semantic_root_hash: u64,
        stability_root_hash: u64,
        graph: Option<Arc<SemanticGraph>>,
    ) -> Self {
        Self {
            url: url.into(),
            origin: origin.into(),
            semantic_root_hash,
            stability_root_hash,
            semantic_graph: graph,
            metadata: BTreeMap::new(),
        }
    }

    /// Creates a lightweight metadata-only [`ActionSnapshot`] without an embedded [`SemanticGraph`].
    #[must_use]
    pub fn minimal(
        url: impl Into<String>,
        origin: impl Into<String>,
        semantic_root_hash: u64,
        stability_root_hash: u64,
    ) -> Self {
        Self {
            url: url.into(),
            origin: origin.into(),
            semantic_root_hash,
            stability_root_hash,
            semantic_graph: None,
            metadata: BTreeMap::new(),
        }
    }

    /// Attaches a metadata key-value entry to this snapshot.
    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }
}

impl fmt::Debug for ActionSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionSnapshot")
            .field("url", &redact_sensitive_text(&self.url))
            .field("origin", &redact_sensitive_text(&self.origin))
            .field("semantic_root_hash", &self.semantic_root_hash)
            .field("stability_root_hash", &self.stability_root_hash)
            .field("has_semantic_graph", &self.semantic_graph.is_some())
            .field(
                "metadata_keys",
                &self.metadata.keys().collect::<Vec<&String>>(),
            )
            .finish()
    }
}

/// Deterministic checkpoint recording a single mutating action and its pre-action state.
///
/// [`fmt::Debug`] redacts URLs, action summaries, and nested snapshot payloads.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionCheckpoint {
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
    /// Resulting URL observed after the action completed.
    pub url: String,
    /// Resulting DOM/ARIA semantic Merkle root hash after the action completed.
    pub semantic_root_hash: u64,
    /// Pre-action browser snapshot used to restore state if this step is rolled back.
    pub pre_action_snapshot: ActionSnapshot,
}

impl fmt::Debug for ActionCheckpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionCheckpoint")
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
            .field("pre_action_snapshot", &self.pre_action_snapshot)
            .finish()
    }
}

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
/// embedded [`SemanticGraph`] payloads for compact MCP tool responses and UI inspection.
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
    /// Whether an in-memory [`SemanticGraph`] baseline is retained for rollback.
    pub has_baseline_graph: bool,
}

impl ActionCheckpointSummary {
    /// Projects a full [`ActionCheckpoint`] into a metadata-only [`ActionCheckpointSummary`]
    /// without cloning any embedded [`SemanticGraph`].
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
/// Strictly omits embedded [`SemanticGraph`] payloads while preserving all rollback step
/// identifiers, restored target metadata, and the validated [`RollbackReason`].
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
    /// [`RollbackReceiptSummary`] without serializing any [`SemanticGraph`].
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

#[derive(Default)]
struct TabCheckpointHistory {
    checkpoints: VecDeque<ActionCheckpoint>,
    next_step_index: u64,
}

/// Bounded, deterministic per-tab ring journal of mutating agent, LLM, and human actions.
///
/// Retains at most `capacity_per_tab` checkpoints per [`TabId`] (default
/// [`DEFAULT_CHECKPOINT_CAPACITY_PER_TAB`], `128`), evicting the oldest checkpoint when full.
pub struct ActionRollbackJournal {
    capacity_per_tab: usize,
    next_checkpoint_id: u64,
    next_sequence: u64,
    tabs: BTreeMap<TabId, TabCheckpointHistory>,
}

impl fmt::Debug for ActionRollbackJournal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total_checkpoints: usize = self.tabs.values().map(|h| h.checkpoints.len()).sum();
        f.debug_struct("ActionRollbackJournal")
            .field("capacity_per_tab", &self.capacity_per_tab)
            .field("tab_count", &self.tabs.len())
            .field("total_checkpoints", &total_checkpoints)
            .field("next_sequence", &self.next_sequence)
            .finish()
    }
}

impl Default for ActionRollbackJournal {
    fn default() -> Self {
        Self::new()
    }
}

impl ActionRollbackJournal {
    /// Creates a new [`ActionRollbackJournal`] with the default per-tab ring capacity
    /// ([`DEFAULT_CHECKPOINT_CAPACITY_PER_TAB`] = `128`).
    #[must_use]
    pub const fn new() -> Self {
        Self::with_capacity(DEFAULT_CHECKPOINT_CAPACITY_PER_TAB)
    }

    /// Creates a new [`ActionRollbackJournal`] with a configurable per-tab ring capacity
    /// (clamped to at least `1`).
    #[must_use]
    pub const fn with_capacity(max_checkpoints_per_tab: usize) -> Self {
        let capacity = if max_checkpoints_per_tab == 0 {
            1
        } else {
            max_checkpoints_per_tab
        };
        Self {
            capacity_per_tab: capacity,
            next_checkpoint_id: 1,
            next_sequence: 1,
            tabs: BTreeMap::new(),
        }
    }

    /// Returns the configured maximum number of checkpoints retained per tab.
    #[must_use]
    pub const fn capacity_per_tab(&self) -> usize {
        self.capacity_per_tab
    }

    /// Records a mutating action checkpoint for `tab_id`, evicting the oldest entry if the
    /// tab's bounded ring buffer has reached [`Self::capacity_per_tab`].
    ///
    /// Moves `pre_action_snapshot` directly into the ring buffer without deep-cloning the
    /// checkpoint and returns its assigned [`ActionCheckpointId`].
    pub fn record_checkpoint(
        &mut self,
        tab_id: TabId,
        actor: ActionActor,
        action_summary: impl Into<String>,
        url: impl Into<String>,
        semantic_root_hash: u64,
        pre_action_snapshot: ActionSnapshot,
    ) -> ActionCheckpointId {
        let id = ActionCheckpointId(self.next_checkpoint_id);
        self.next_checkpoint_id = self.next_checkpoint_id.saturating_add(1);
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);

        let history = self.tabs.entry(tab_id).or_default();
        history.next_step_index = history.next_step_index.saturating_add(1);
        let step_index = history.next_step_index;

        let checkpoint = ActionCheckpoint {
            id,
            step_index,
            sequence,
            tab_id,
            actor,
            action_summary: redact_sensitive_text(&action_summary.into()),
            url: url.into(),
            semantic_root_hash,
            pre_action_snapshot,
        };

        if history.checkpoints.len() >= self.capacity_per_tab {
            history.checkpoints.pop_front();
        }
        history.checkpoints.push_back(checkpoint);
        id
    }

    /// Returns a chronological (oldest-to-newest) snapshot of retained checkpoints for `tab_id`.
    #[must_use]
    pub fn peek_history(&self, tab_id: TabId) -> Vec<ActionCheckpoint> {
        self.tabs
            .get(&tab_id)
            .map(|h| h.checkpoints.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns a chronological (oldest-to-newest) metadata-only projection of retained
    /// checkpoints for `tab_id`, strictly omitting embedded [`SemanticGraph`] payloads.
    ///
    /// Supports optional `offset` (number of oldest retained checkpoints to skip) and `limit`
    /// (maximum number of summaries to return) for bounded MCP pagination.
    #[must_use]
    pub fn peek_history_summaries(
        &self,
        tab_id: TabId,
        limit: Option<usize>,
        offset: Option<usize>,
    ) -> Vec<ActionCheckpointSummary> {
        let Some(history) = self.tabs.get(&tab_id) else {
            return Vec::new();
        };
        let skip = offset.unwrap_or(0);
        let iter = history.checkpoints.iter().skip(skip);
        match limit {
            Some(max) => iter
                .take(max)
                .map(ActionCheckpointSummary::from_checkpoint)
                .collect(),
            None => iter.map(ActionCheckpointSummary::from_checkpoint).collect(),
        }
    }

    /// Returns the number of checkpoints currently retained for `tab_id`.
    #[must_use]
    pub fn checkpoint_count(&self, tab_id: TabId) -> usize {
        self.tabs.get(&tab_id).map_or(0, |h| h.checkpoints.len())
    }

    /// Returns the most recent [`ActionCheckpoint`] recorded for `tab_id`, if any.
    #[must_use]
    pub fn latest_checkpoint(&self, tab_id: TabId) -> Option<&ActionCheckpoint> {
        self.tabs.get(&tab_id).and_then(|h| h.checkpoints.back())
    }

    /// Rolls back `steps` (`>= 1`) mutating actions on `tab_id` with a mandatory `human_reason`,
    /// returning a [`RollbackReceipt`] describing the restored state and undone checkpoint IDs.
    ///
    /// # Errors
    /// - [`RollbackError::ZeroSteps`] if `steps == 0`.
    /// - [`RollbackError::EmptyReason`] or [`RollbackError::ReasonTooLong`] if `human_reason`
    ///   fails validation.
    /// - [`RollbackError::NoCheckpoints`] if `tab_id` has no retained checkpoints.
    /// - [`RollbackError::StepsOutOfBounds`] if `steps` exceeds the retained history count.
    pub fn rollback_steps(
        &mut self,
        tab_id: TabId,
        steps: usize,
        human_reason: &str,
    ) -> Result<RollbackReceipt, RollbackError> {
        if steps == 0 {
            return Err(RollbackError::ZeroSteps);
        }
        let reason = RollbackReason::new(human_reason)?;

        let Some(history) = self.tabs.get_mut(&tab_id) else {
            return Err(RollbackError::NoCheckpoints { tab_id });
        };
        let available = history.checkpoints.len();
        if available == 0 {
            return Err(RollbackError::NoCheckpoints { tab_id });
        }
        if steps > available {
            return Err(RollbackError::StepsOutOfBounds {
                tab_id,
                requested: steps,
                available,
            });
        }

        let mut rolled_back_ids = Vec::with_capacity(steps);
        let mut oldest_popped: Option<ActionCheckpoint> = None;
        for _ in 0..steps {
            if let Some(cp) = history.checkpoints.pop_back() {
                rolled_back_ids.push(cp.id);
                oldest_popped = Some(cp);
            }
        }

        let Some(oldest) = oldest_popped else {
            return Err(RollbackError::NoCheckpoints { tab_id });
        };
        let restored_snapshot = oldest.pre_action_snapshot;
        let restored_checkpoint = history.checkpoints.back().cloned();
        let target_url = restored_snapshot.url.clone();
        let target_semantic_root_hash = restored_snapshot.semantic_root_hash;

        Ok(RollbackReceipt {
            tab_id,
            rolled_back_steps: rolled_back_ids.len(),
            rolled_back_ids,
            restored_checkpoint,
            restored_snapshot,
            target_url,
            target_semantic_root_hash,
            human_reason: reason,
        })
    }

    /// Rolls back all actions occurring *after* `checkpoint_id` on `tab_id` so the tab is
    /// restored to the state immediately following `checkpoint_id`.
    ///
    /// # Errors
    /// - [`RollbackError::EmptyReason`] or [`RollbackError::ReasonTooLong`] if `human_reason`
    ///   fails validation.
    /// - [`RollbackError::NoCheckpoints`] if `tab_id` has no retained checkpoints.
    /// - [`RollbackError::CheckpointNotFound`] if `checkpoint_id` is not present in `tab_id`'s
    ///   retained history.
    /// - [`RollbackError::AlreadyAtCheckpoint`] if `checkpoint_id` is already the latest
    ///   checkpoint on `tab_id`.
    pub fn restore_to_checkpoint(
        &mut self,
        tab_id: TabId,
        checkpoint_id: ActionCheckpointId,
        human_reason: &str,
    ) -> Result<RollbackReceipt, RollbackError> {
        let reason = RollbackReason::new(human_reason)?;

        let Some(history) = self.tabs.get(&tab_id) else {
            return Err(RollbackError::NoCheckpoints { tab_id });
        };
        if history.checkpoints.is_empty() {
            return Err(RollbackError::NoCheckpoints { tab_id });
        }

        let Some(target_pos) = history
            .checkpoints
            .iter()
            .position(|cp| cp.id == checkpoint_id)
        else {
            return Err(RollbackError::CheckpointNotFound {
                tab_id,
                checkpoint_id,
            });
        };

        let steps_to_undo = history.checkpoints.len() - 1 - target_pos;
        if steps_to_undo == 0 {
            return Err(RollbackError::AlreadyAtCheckpoint {
                tab_id,
                checkpoint_id,
            });
        }

        self.rollback_steps(tab_id, steps_to_undo, reason.as_str())
    }

    /// Removes all retained checkpoints for `tab_id` (e.g. when a tab is closed).
    pub fn clear_tab(&mut self, tab_id: TabId) {
        self.tabs.remove(&tab_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(url: &str, hash: u64) -> ActionSnapshot {
        ActionSnapshot::minimal(url, url, hash, hash)
    }

    #[test]
    fn one_step_and_n_step_rollback_restore_pre_action_state() {
        let mut journal = ActionRollbackJournal::new();
        let tab = TabId(1);

        let cp1 = journal.record_checkpoint(
            tab,
            ActionActor::AiAgent,
            "navigate step 1",
            "https://example.com/step1",
            101,
            snapshot("about:blank", 100),
        );
        let cp2 = journal.record_checkpoint(
            tab,
            ActionActor::AiAgent,
            "navigate step 2",
            "https://example.com/step2",
            102,
            snapshot("https://example.com/step1", 101),
        );
        let cp3 = journal.record_checkpoint(
            tab,
            ActionActor::NonAgenticLlm,
            "ground step 3",
            "https://example.com/step3",
            103,
            snapshot("https://example.com/step2", 102),
        );
        assert_eq!(journal.checkpoint_count(tab), 3);

        // 1-step rollback undoes cp3 and restores step 2 state.
        let r1 = journal
            .rollback_steps(tab, 1, "Wrong checkout button clicked")
            .expect("1-step rollback should succeed");
        assert_eq!(r1.rolled_back_steps, 1);
        assert_eq!(r1.rolled_back_ids, vec![cp3]);
        assert_eq!(r1.target_url, "https://example.com/step2");
        assert_eq!(r1.target_semantic_root_hash, 102);
        assert_eq!(r1.restored_checkpoint.as_ref().map(|c| c.id), Some(cp2));
        assert_eq!(r1.human_reason.as_str(), "Wrong checkout button clicked");
        assert_eq!(journal.checkpoint_count(tab), 2);

        // 2-step rollback undoes cp2 and cp1, returning to initial baseline.
        let r2 = journal
            .rollback_steps(tab, 2, "Start over from blank page")
            .expect("2-step rollback should succeed");
        assert_eq!(r2.rolled_back_steps, 2);
        assert_eq!(r2.rolled_back_ids, vec![cp2, cp1]);
        assert_eq!(r2.target_url, "about:blank");
        assert_eq!(r2.target_semantic_root_hash, 100);
        assert!(r2.restored_checkpoint.is_none());
        assert_eq!(journal.checkpoint_count(tab), 0);
    }

    #[test]
    fn restore_to_checkpoint_undoes_subsequent_steps() {
        let mut journal = ActionRollbackJournal::new();
        let tab = TabId(7);

        let cp1 = journal.record_checkpoint(
            tab,
            ActionActor::Human,
            "open search",
            "https://example.com/search",
            10,
            snapshot("about:blank", 0),
        );
        let cp2 = journal.record_checkpoint(
            tab,
            ActionActor::AiAgent,
            "click result A",
            "https://example.com/a",
            20,
            snapshot("https://example.com/search", 10),
        );
        let cp3 = journal.record_checkpoint(
            tab,
            ActionActor::AiAgent,
            "click result B",
            "https://example.com/b",
            30,
            snapshot("https://example.com/a", 20),
        );

        let receipt = journal
            .restore_to_checkpoint(tab, cp1, "Return to search results page")
            .expect("restore_to_checkpoint should succeed");
        assert_eq!(receipt.rolled_back_steps, 2);
        assert_eq!(receipt.rolled_back_ids, vec![cp3, cp2]);
        assert_eq!(receipt.target_url, "https://example.com/search");
        assert_eq!(
            receipt.restored_checkpoint.as_ref().map(|c| c.id),
            Some(cp1)
        );
        assert_eq!(journal.peek_history(tab).len(), 1);

        // Restoring to the already-latest checkpoint returns AlreadyAtCheckpoint.
        let err = journal
            .restore_to_checkpoint(tab, cp1, "No-op restore")
            .expect_err("already at checkpoint should error");
        assert_eq!(
            err,
            RollbackError::AlreadyAtCheckpoint {
                tab_id: tab,
                checkpoint_id: cp1,
            }
        );
    }

    #[test]
    fn validation_and_bounds_errors_are_typed() {
        let mut journal = ActionRollbackJournal::new();
        let tab = TabId(1);

        assert_eq!(
            journal.rollback_steps(tab, 0, "reason"),
            Err(RollbackError::ZeroSteps)
        );
        assert_eq!(
            journal.rollback_steps(tab, 1, "   "),
            Err(RollbackError::EmptyReason)
        );
        assert_eq!(
            journal.rollback_steps(tab, 1, "valid reason"),
            Err(RollbackError::NoCheckpoints { tab_id: tab })
        );

        journal.record_checkpoint(
            tab,
            ActionActor::AiAgent,
            "step 1",
            "https://example.com/1",
            1,
            snapshot("about:blank", 0),
        );
        assert_eq!(
            journal.rollback_steps(tab, 2, "too far"),
            Err(RollbackError::StepsOutOfBounds {
                tab_id: tab,
                requested: 2,
                available: 1,
            })
        );
        assert_eq!(
            journal.restore_to_checkpoint(tab, ActionCheckpointId(999), "missing"),
            Err(RollbackError::CheckpointNotFound {
                tab_id: tab,
                checkpoint_id: ActionCheckpointId(999),
            })
        );
    }

    #[test]
    fn ring_capacity_evicts_oldest_checkpoints_deterministically() {
        let mut journal = ActionRollbackJournal::with_capacity(3);
        let tab = TabId(2);

        for i in 1..=5u64 {
            journal.record_checkpoint(
                tab,
                ActionActor::AiAgent,
                format!("step {i}"),
                format!("https://example.com/{i}"),
                i,
                snapshot(&format!("https://example.com/{}", i - 1), i - 1),
            );
        }

        let history = journal.peek_history(tab);
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].step_index, 3);
        assert_eq!(history[1].step_index, 4);
        assert_eq!(history[2].step_index, 5);
    }

    #[test]
    fn debug_implementations_redact_sensitive_payloads() {
        let reason = RollbackReason::new(
            "Do not send api_key=sk-secret-12345 to https://alice:hunter2@example.com/hook",
        )
        .expect("reason should validate");
        let reason_dbg = format!("{reason:?}");
        assert!(!reason_dbg.contains("sk-secret-12345"));
        assert!(!reason_dbg.contains("hunter2"));

        let snap = ActionSnapshot::minimal(
            "https://bob:topsecret@example.com/login?token=abc999",
            "https://example.com",
            42,
            42,
        )
        .with_metadata("auth_header", "Bearer super-secret-jwt");
        let snap_dbg = format!("{snap:?}");
        assert!(!snap_dbg.contains("topsecret"));
        assert!(!snap_dbg.contains("abc999"));
        assert!(!snap_dbg.contains("super-secret-jwt"));
        assert!(snap_dbg.contains("auth_header"));
    }

    #[test]
    fn arc_snapshot_preserves_ptr_identity_and_serde_roundtrip() {
        let mut graph = SemanticGraph::new("https://example.com/page", "Page");
        graph.upsert_node(web_engine::SemanticNode::new(
            web_engine::NodeId(1),
            web_engine::AriaRole::Main,
            "Hello",
        ));
        let merkle = graph.merkle_root_hash();
        let stability = graph.stability_root_hash();
        let arc_graph = Arc::new(graph);
        let original_ptr = Arc::as_ptr(&arc_graph);

        let snap = ActionSnapshot::from_arc_graph_with_hashes(
            "https://example.com/page",
            "https://example.com",
            merkle,
            stability,
            Some(Arc::clone(&arc_graph)),
        );

        let mut journal = ActionRollbackJournal::new();
        let tab = TabId(9);
        let id = journal.record_checkpoint(
            tab,
            ActionActor::AiAgent,
            "navigate",
            "https://example.com/next",
            merkle.wrapping_add(1),
            snap,
        );
        assert_eq!(id, ActionCheckpointId(1));

        // Verify stored Arc points to the exact same allocation (no deep clone on insert).
        let stored_ptr = journal
            .latest_checkpoint(tab)
            .and_then(|cp| cp.pre_action_snapshot.semantic_graph.as_ref())
            .map(Arc::as_ptr);
        assert_eq!(stored_ptr, Some(original_ptr));

        // Rollback returns the exact same Arc allocation.
        let receipt = journal
            .rollback_steps(tab, 1, "verify arc pointer")
            .expect("rollback should succeed");
        let restored_ptr = receipt
            .restored_snapshot
            .semantic_graph
            .as_ref()
            .map(Arc::as_ptr);
        assert_eq!(restored_ptr, Some(original_ptr));

        // Serde roundtrip preserves Option<Arc<SemanticGraph>> transparently.
        let json_str = serde_json::to_string(&receipt.restored_snapshot).expect("serialize");
        let decoded: ActionSnapshot = serde_json::from_str(&json_str).expect("deserialize");
        assert_eq!(decoded, receipt.restored_snapshot);

        // RollbackReceiptSummary omits semantic_graph while preserving metadata.
        let summary = RollbackReceiptSummary::from_receipt(&receipt);
        let summary_json = serde_json::to_string(&summary).expect("serialize summary");
        assert!(!summary_json.contains("semantic_graph"));
        assert_eq!(summary.rolled_back_steps, 1);
        assert_eq!(summary.rolled_back_ids, vec![id]);
        assert_eq!(summary.target_url, "https://example.com/page");
        assert_eq!(summary.target_semantic_root_hash, merkle);
        assert_eq!(summary.human_reason.as_str(), "verify arc pointer");
    }

    #[test]
    fn peek_history_summaries_paginates_redacts_and_omits_semantic_graph() {
        let mut journal = ActionRollbackJournal::new();
        let tab = TabId(3);

        for i in 1..=5_u64 {
            let graph = SemanticGraph::new(
                format!("https://alice:pw{i}@example.com/pre/{i}?token=sec{i}"),
                format!("Title {i}"),
            );
            let snap = ActionSnapshot::from_graph(
                format!("https://alice:pw{i}@example.com/pre/{i}?token=sec{i}"),
                "https://example.com",
                graph,
            );
            journal.record_checkpoint(
                tab,
                ActionActor::AiAgent,
                format!("step {i} api_key=sk-secret-{i}"),
                format!("https://alice:pw{i}@example.com/post/{i}?token=sec{i}"),
                i * 100,
                snap,
            );
        }

        let all = journal.peek_history_summaries(tab, None, None);
        assert_eq!(all.len(), 5);
        assert!(all.iter().all(|s| s.has_baseline_graph));
        let all_json = serde_json::to_string(&all).expect("serialize summaries");
        assert!(!all_json.contains("semantic_graph"));
        assert!(!all_json.contains("pw1"));
        assert!(!all_json.contains("sec1"));
        assert!(!all_json.contains("sk-secret-1"));

        let page = journal.peek_history_summaries(tab, Some(2), Some(1));
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].step_index, 2);
        assert_eq!(page[1].step_index, 3);

        assert!(
            journal
                .peek_history_summaries(tab, Some(0), None)
                .is_empty()
        );
        assert!(
            journal
                .peek_history_summaries(tab, Some(5), Some(10))
                .is_empty()
        );
    }
}
