use std::sync::Arc;

use browser_core::{AntiLoopCircuitBreaker, MerkleCircuitBreaker};
use web_engine::{SemanticDiff, SemanticGraph};

use crate::rollback::{ActionSnapshot, RollbackNotice, RollbackReceipt};

use super::super::extract_origin;

/// Maximum bounded navigation history entries retained per tab for `Page.navigateToHistoryEntry`.
const MAX_TAB_NAV_HISTORY: usize = 128;

/// Per-tab semantic baseline, circuit breaker, and rollback notice state shared by both
/// synchronous and asynchronous orchestrators.
pub(crate) struct TabGovernanceState {
    pub last_url: Option<String>,
    pub last_origin: Option<String>,
    pub last_graph: Option<Arc<SemanticGraph>>,
    pub last_merkle_root_hash: Option<u64>,
    pub last_stability_root_hash: Option<u64>,
    pub last_diff: Option<SemanticDiff>,
    pub nav_history: Vec<String>,
    pub circuit_breaker: MerkleCircuitBreaker,
    pub pending_rollback_notice: Option<RollbackNotice>,
}

impl TabGovernanceState {
    pub(crate) fn new_blank(max_repeats: u32) -> Self {
        let default_graph = SemanticGraph::default();
        let default_merkle = default_graph.merkle_root_hash();
        let default_stability = default_graph.stability_root_hash();
        let mut circuit_breaker = MerkleCircuitBreaker::new(max_repeats);
        let _ = circuit_breaker.record_action_hash(default_stability);
        Self {
            last_url: None,
            last_origin: None,
            last_graph: None,
            last_merkle_root_hash: Some(default_merkle),
            last_stability_root_hash: Some(default_stability),
            last_diff: None,
            nav_history: Vec::new(),
            circuit_breaker,
            pending_rollback_notice: None,
        }
    }

    pub(crate) fn with_initial(url: String, graph: SemanticGraph, max_repeats: u32) -> Self {
        let origin = extract_origin(&url);
        let merkle_hash = graph.merkle_root_hash();
        let stability_hash = graph.stability_root_hash();
        let mut circuit_breaker = MerkleCircuitBreaker::new(max_repeats);
        let _ = circuit_breaker.record_action_hash(stability_hash);
        let nav_history = if url.is_empty() {
            Vec::new()
        } else {
            vec![url.clone()]
        };
        Self {
            last_url: if url.is_empty() { None } else { Some(url) },
            last_origin: if origin.is_empty() {
                None
            } else {
                Some(origin)
            },
            last_graph: Some(Arc::new(graph)),
            last_merkle_root_hash: Some(merkle_hash),
            last_stability_root_hash: Some(stability_hash),
            last_diff: None,
            nav_history,
            circuit_breaker,
            pending_rollback_notice: None,
        }
    }

    pub(crate) fn url_str(&self) -> &str {
        self.last_url.as_deref().unwrap_or("")
    }

    pub(crate) fn origin_str(&self) -> &str {
        self.last_origin.as_deref().unwrap_or("")
    }

    pub(crate) fn graph_or_default(&self) -> SemanticGraph {
        self.last_graph.as_deref().cloned().unwrap_or_default()
    }

    pub(crate) fn set_graph(&mut self, graph: SemanticGraph) {
        let merkle_hash = graph.merkle_root_hash();
        let stability_hash = graph.stability_root_hash();
        self.last_graph = Some(Arc::new(graph));
        self.last_merkle_root_hash = Some(merkle_hash);
        self.last_stability_root_hash = Some(stability_hash);
    }

    pub(crate) fn compute_diff(&self, new_origin: &str, current: &SemanticGraph) -> SemanticDiff {
        let reset_baseline = self.last_origin.as_deref() != Some(new_origin)
            || self.last_origin.as_deref().is_none_or(str::is_empty);
        if reset_baseline {
            SemanticGraph::default().diff(current)
        } else {
            self.last_graph.as_deref().map_or_else(
                || SemanticGraph::default().diff(current),
                |g| g.diff(current),
            )
        }
    }

    pub(crate) fn compute_root_hash_change(
        &self,
        new_origin: &str,
        current: &SemanticGraph,
    ) -> (u64, bool) {
        let reset_baseline = self.last_origin.as_deref() != Some(new_origin)
            || self.last_origin.as_deref().is_none_or(str::is_empty);
        let previous_root_hash = if reset_baseline {
            SemanticGraph::default().merkle_root_hash()
        } else {
            self.last_merkle_root_hash.unwrap_or_else(|| {
                self.last_graph.as_deref().map_or_else(
                    || SemanticGraph::default().merkle_root_hash(),
                    SemanticGraph::merkle_root_hash,
                )
            })
        };
        let current_root_hash = current.merkle_root_hash();
        (current_root_hash, previous_root_hash != current_root_hash)
    }

    pub(crate) fn commit_navigation(
        &mut self,
        current_url: String,
        new_origin: String,
        current_graph: SemanticGraph,
        diff: Option<SemanticDiff>,
    ) -> ActionSnapshot {
        let current_merkle_hash = current_graph.merkle_root_hash();
        let current_stability_hash = current_graph.stability_root_hash();
        self.commit_navigation_with_hashes(
            current_url,
            new_origin,
            current_graph,
            current_merkle_hash,
            current_stability_hash,
            diff,
        )
    }

    pub(crate) fn commit_navigation_with_hashes(
        &mut self,
        current_url: String,
        new_origin: String,
        current_graph: SemanticGraph,
        current_merkle_hash: u64,
        current_stability_hash: u64,
        diff: Option<SemanticDiff>,
    ) -> ActionSnapshot {
        let prev_url = self.last_url.take().unwrap_or_default();
        let prev_origin = self.last_origin.take().unwrap_or_default();
        let prev_graph = self.last_graph.take();
        let prev_merkle_hash = self.last_merkle_root_hash.take().unwrap_or_else(|| {
            prev_graph.as_deref().map_or_else(
                || SemanticGraph::default().merkle_root_hash(),
                SemanticGraph::merkle_root_hash,
            )
        });
        let prev_stability_hash = self.last_stability_root_hash.take().unwrap_or_else(|| {
            prev_graph.as_deref().map_or_else(
                || SemanticGraph::default().stability_root_hash(),
                SemanticGraph::stability_root_hash,
            )
        });
        let pre_snapshot = ActionSnapshot::from_arc_graph_with_hashes(
            prev_url,
            prev_origin,
            prev_merkle_hash,
            prev_stability_hash,
            prev_graph,
        );

        if !current_url.is_empty()
            && self.nav_history.last().map(String::as_str) != Some(current_url.as_str())
        {
            if self.nav_history.len() >= MAX_TAB_NAV_HISTORY {
                self.nav_history.remove(0);
            }
            self.nav_history.push(current_url.clone());
        }
        self.last_url = if current_url.is_empty() {
            None
        } else {
            Some(current_url)
        };
        self.last_origin = if new_origin.is_empty() {
            None
        } else {
            Some(new_origin)
        };
        self.last_graph = Some(Arc::new(current_graph));
        self.last_merkle_root_hash = Some(current_merkle_hash);
        self.last_stability_root_hash = Some(current_stability_hash);
        self.last_diff = diff;
        pre_snapshot
    }

    pub(crate) fn apply_rollback_receipt(&mut self, receipt: &RollbackReceipt) {
        let restored_graph = receipt
            .restored_snapshot
            .semantic_graph
            .as_ref()
            .map(Arc::clone)
            .unwrap_or_else(|| Arc::new(SemanticGraph::new(&receipt.target_url, "")));
        let restored_merkle_hash = receipt.restored_snapshot.semantic_root_hash;
        let restored_stability_hash = receipt.restored_snapshot.stability_root_hash;
        let notice = RollbackNotice::from_receipt(receipt);

        self.last_url = if receipt.target_url.is_empty() {
            None
        } else {
            Some(receipt.target_url.clone())
        };
        self.last_origin = if receipt.restored_snapshot.origin.is_empty() {
            None
        } else {
            Some(receipt.restored_snapshot.origin.clone())
        };
        self.last_graph = Some(restored_graph);
        self.last_merkle_root_hash = Some(restored_merkle_hash);
        self.last_stability_root_hash = Some(restored_stability_hash);
        self.last_diff = None;
        self.circuit_breaker.reset();
        let _ = self
            .circuit_breaker
            .record_action_hash(restored_stability_hash);
        self.pending_rollback_notice = Some(notice);
    }

    pub(crate) fn clear_document_state_to_blank(&mut self) {
        let default_graph = SemanticGraph::default();
        self.last_url = Some("about:blank".to_owned());
        self.last_origin = None;
        self.last_graph = None;
        self.last_merkle_root_hash = Some(default_graph.merkle_root_hash());
        self.last_stability_root_hash = Some(default_graph.stability_root_hash());
        self.last_diff = None;
    }

    pub(crate) fn reset_circuit_breaker(&mut self) {
        let seed_hash = self.last_stability_root_hash.unwrap_or_else(|| {
            self.last_graph.as_deref().map_or_else(
                || SemanticGraph::default().stability_root_hash(),
                SemanticGraph::stability_root_hash,
            )
        });
        self.circuit_breaker.reset();
        let _ = self.circuit_breaker.record_action_hash(seed_hash);
        self.last_diff = None;
    }
}
