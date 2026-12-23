use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use browser_core::{TabId, redact_sensitive_text};
use web_engine::EngineStateSnapshot;

use super::receipt::{ActionCheckpointSummary, RollbackReceipt};
use super::snapshot::{ActionCheckpoint, ActionSnapshot};
use super::types::{
    ActionActor, ActionCheckpointId, DEFAULT_CHECKPOINT_CAPACITY_PER_TAB,
    MAX_RETAINED_ENGINE_SNAPSHOT_BYTES, RollbackError, RollbackReason,
};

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

        let mut retained_engine_bytes: usize = history
            .checkpoints
            .iter()
            .filter_map(|cp| cp.pre_action_snapshot.engine_state.as_deref())
            .map(EngineStateSnapshot::estimated_bytes)
            .sum();
        if retained_engine_bytes > MAX_RETAINED_ENGINE_SNAPSHOT_BYTES {
            let last_idx = history.checkpoints.len().saturating_sub(1);
            for (idx, cp) in history.checkpoints.iter_mut().enumerate() {
                if retained_engine_bytes <= MAX_RETAINED_ENGINE_SNAPSHOT_BYTES || idx == last_idx {
                    break;
                }
                if let Some(evicted) = cp.pre_action_snapshot.engine_state.take() {
                    retained_engine_bytes =
                        retained_engine_bytes.saturating_sub(evicted.estimated_bytes());
                }
            }
        }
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
    /// checkpoints for `tab_id`, strictly omitting embedded
    /// [`SemanticGraph`](web_engine::SemanticGraph) payloads.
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
