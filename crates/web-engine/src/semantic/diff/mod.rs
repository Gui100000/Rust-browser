//! Deterministic Merkle hashing, volatility-filtered stability roots, and incremental
//! [`SemanticDiff`] computation over [`SemanticGraph`] snapshots.

mod graph;
mod hash;
mod stability;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

use super::{NodeId, SemanticGraph, SemanticNode};

/// Incremental diff between two [`SemanticGraph`] snapshots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticDiff {
    /// Deterministic Merkle root hash of the previous [`SemanticGraph`].
    pub previous_root_hash: u64,
    /// Deterministic Merkle root hash of the current [`SemanticGraph`].
    pub current_root_hash: u64,
    /// Nodes present in the current graph that were absent in the previous graph.
    pub added: Vec<SemanticNode>,
    /// Identifiers of nodes present in the previous graph that were removed.
    pub removed: Vec<NodeId>,
    /// Nodes whose content, [`super::AriaStates`], or quantized [`super::BoundingBox`] changed.
    pub modified: Vec<SemanticNode>,
}

impl SemanticDiff {
    /// Returns `true` when no semantic nodes changed between snapshots.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
    }

    /// Estimates the serialized token count of this incremental diff.
    #[must_use]
    pub fn estimated_tokens(&self) -> usize {
        let added_tokens: usize = self.added.iter().map(SemanticNode::estimated_tokens).sum();
        let mod_tokens: usize = self
            .modified
            .iter()
            .map(SemanticNode::estimated_tokens)
            .sum();
        let rem_tokens = self.removed.len() * 2;
        8 + added_tokens + mod_tokens + rem_tokens
    }

    /// Computes percentage token reduction compared to transmitting the full `current_graph`.
    #[must_use]
    pub fn estimated_token_reduction_pct(&self, current_graph: &SemanticGraph) -> f32 {
        let full = current_graph.estimated_tokens();
        if full == 0 {
            return 0.0;
        }
        let diff_tokens = self.estimated_tokens();
        if diff_tokens >= full {
            return 0.0;
        }
        ((full - diff_tokens) as f32 / full as f32) * 100.0
    }
}
