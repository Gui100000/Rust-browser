use std::fmt;

use browser_core::{ActorIdentity, ControlMode, TabId, redact_sensitive_text};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default maximum number of action checkpoints retained per tab.
pub const DEFAULT_CHECKPOINT_CAPACITY_PER_TAB: usize = 128;

/// Maximum byte length allowed for a validated [`RollbackReason`].
pub const MAX_ROLLBACK_REASON_LEN: usize = 2048;

/// Maximum total retained [`EngineStateSnapshot`](web_engine::EngineStateSnapshot) byte footprint
/// per tab (`4 MiB`).
///
/// When exceeded, [`ActionRollbackJournal::record_checkpoint`](super::ActionRollbackJournal::record_checkpoint)
/// evicts `engine_state` payloads from the oldest checkpoints first while retaining checkpoint
/// metadata and URL fallbacks.
pub const MAX_RETAINED_ENGINE_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

/// Monotonically assigned identifier for a recorded [`ActionCheckpoint`](super::ActionCheckpoint).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ActionCheckpointId(pub u64);

impl fmt::Display for ActionCheckpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "checkpoint-{}", self.0)
    }
}

/// High-level actor category recorded on an [`ActionCheckpoint`](super::ActionCheckpoint).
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

/// Typed errors returned by [`ActionRollbackJournal`](super::ActionRollbackJournal) operations.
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
