use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use browser_core::{TabId, redact_sensitive_text};
use serde::{Deserialize, Serialize};
use web_engine::{EngineStateSnapshot, SemanticGraph};

use super::types::{ActionActor, ActionCheckpointId};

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
    /// Optional bounded engine DOM and cookie-jar snapshot captured before the action executed.
    ///
    /// Redacted in [`fmt::Debug`] so URL credentials and cookie values never leak into logs.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arc_option_serde"
    )]
    pub engine_state: Option<Arc<EngineStateSnapshot>>,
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
            engine_state: None,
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
            engine_state: None,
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
            engine_state: None,
        }
    }

    /// Attaches a metadata key-value entry to this snapshot.
    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Attaches a bounded [`EngineStateSnapshot`] (DOM and cookie-jar state) to this snapshot.
    #[must_use]
    pub fn with_engine_state(mut self, engine_state: Option<EngineStateSnapshot>) -> Self {
        self.engine_state = engine_state.map(|state| Arc::new(state.into_bounded()));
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
            .field("engine_state", &self.engine_state)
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
