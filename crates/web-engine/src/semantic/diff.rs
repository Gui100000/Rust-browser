use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::dom::MAX_DOM_DEPTH;

use super::aria::is_animation_class_token;
use super::{
    AriaStates, DiffStats, NodeId, SemanticGraph, SemanticNode, SubtreeHashView, VolatilityFilter,
    fnv_mix, mix_opt_bool, quantize_px,
};

fn mix_opt_str(hash: &mut u64, value: Option<&str>) {
    match value {
        Some(s) => {
            fnv_mix(hash, &[1]);
            fnv_mix(hash, s.as_bytes());
        }
        None => fnv_mix(hash, &[0]),
    }
}

fn mix_opt_f64(hash: &mut u64, value: Option<f64>) {
    match value.filter(|v| v.is_finite()) {
        Some(v) => {
            let normalized = if v == 0.0 { 0.0_f64 } else { v };
            fnv_mix(hash, &[1]);
            fnv_mix(hash, &normalized.to_bits().to_le_bytes());
        }
        None => fnv_mix(hash, &[0]),
    }
}

fn mix_opt_usize(hash: &mut u64, value: Option<usize>) {
    match value {
        Some(v) => {
            fnv_mix(hash, &[1]);
            fnv_mix(hash, &(v as u64).to_le_bytes());
        }
        None => fnv_mix(hash, &[0]),
    }
}

fn mix_str_slice(hash: &mut u64, values: &[String]) {
    fnv_mix(hash, &(values.len() as u64).to_le_bytes());
    for item in values {
        fnv_mix(hash, item.as_bytes());
        fnv_mix(hash, &[0xff]);
    }
}

fn mix_aria_states(hash: &mut u64, states: &AriaStates) {
    mix_opt_bool(hash, states.checked);
    fnv_mix(hash, &[u8::from(states.checked_mixed)]);
    mix_opt_bool(hash, states.pressed);
    fnv_mix(hash, &[u8::from(states.pressed_mixed)]);
    mix_opt_bool(hash, states.expanded);
    fnv_mix(hash, &[u8::from(states.disabled)]);
    fnv_mix(hash, &[u8::from(states.focused)]);
    mix_opt_bool(hash, states.selected);
    fnv_mix(hash, &[u8::from(states.required)]);
    fnv_mix(hash, &[u8::from(states.hidden)]);
    match states.level {
        Some(lvl) => fnv_mix(hash, &[1, lvl]),
        None => fnv_mix(hash, &[0]),
    }
    mix_opt_str(hash, states.value.as_deref());
    fnv_mix(hash, states.live.as_str().as_bytes());
    mix_opt_str(hash, states.current.as_deref());
    mix_opt_str(hash, states.invalid.as_deref());
    fnv_mix(hash, &[u8::from(states.multiline)]);
    fnv_mix(hash, &[u8::from(states.read_only)]);
    fnv_mix(hash, &[u8::from(states.modal)]);
    mix_opt_str(hash, states.has_popup.as_deref());
    mix_opt_f64(hash, states.value_min);
    mix_opt_f64(hash, states.value_max);
    mix_opt_str(hash, states.value_text.as_deref());
    mix_opt_usize(hash, states.pos_in_set);
    mix_opt_usize(hash, states.set_size);
    fnv_mix(hash, &[u8::from(states.live_atomic)]);
    mix_opt_str(hash, states.active_descendant.as_deref());
    mix_str_slice(hash, &states.controls);
    mix_str_slice(hash, &states.owns);
}

fn default_volatility_filter() -> &'static VolatilityFilter {
    static DEFAULT_FILTER: OnceLock<VolatilityFilter> = OnceLock::new();
    DEFAULT_FILTER.get_or_init(VolatilityFilter::default)
}

enum StabilityFrame {
    Enter { id: NodeId, depth: usize },
    Exit { id: NodeId, descend: bool },
}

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

impl SemanticGraph {
    /// Computes a deterministic pure-Rust FNV-1a 64-bit hash for a single node's own content,
    /// incorporating typed [`super::AriaStates`] and quantized logical-pixel [`super::BoundingBox`] coordinates
    /// so layout shifts and ARIA state mutations invalidate the Merkle hash while sub-pixel float
    /// jitter is ignored.
    #[must_use]
    pub fn node_hash(node: &SemanticNode) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        fnv_mix(&mut hash, &node.id.0.to_le_bytes());
        fnv_mix(&mut hash, node.role.as_str().as_bytes());
        fnv_mix(&mut hash, node.text.as_bytes());
        for (k, v) in &node.attributes {
            fnv_mix(&mut hash, k.as_bytes());
            fnv_mix(&mut hash, b"=");
            fnv_mix(&mut hash, v.as_bytes());
        }
        let states = node.aria_states();
        mix_aria_states(&mut hash, &states);
        match node.bounds {
            Some(b) => {
                fnv_mix(&mut hash, &[1]);
                fnv_mix(&mut hash, &quantize_px(b.x).to_le_bytes());
                fnv_mix(&mut hash, &quantize_px(b.y).to_le_bytes());
                fnv_mix(&mut hash, &quantize_px(b.width).to_le_bytes());
                fnv_mix(&mut hash, &quantize_px(b.height).to_le_bytes());
            }
            None => fnv_mix(&mut hash, &[0]),
        }
        for child in &node.children {
            fnv_mix(&mut hash, &child.0.to_le_bytes());
        }
        hash
    }

    /// Computes the recursive Merkle hash for the subtree rooted at `root_id`,
    /// incorporating the node's content hash and the Merkle hashes of all descendant subtrees.
    #[must_use]
    pub fn subtree_hash(&self, root_id: NodeId) -> Option<u64> {
        let mut cache = BTreeMap::new();
        let mut visiting = HashSet::new();
        self.compute_subtree_hash(root_id, &mut cache, &mut visiting)
    }

    /// Computes recursive Merkle hashes for every node in the graph.
    #[must_use]
    pub fn subtree_hashes(&self) -> BTreeMap<NodeId, u64> {
        let mut cache = BTreeMap::new();
        let mut visiting = HashSet::new();
        for &id in self.nodes.keys() {
            let _ = self.compute_subtree_hash(id, &mut cache, &mut visiting);
        }
        cache
    }

    pub(super) fn compute_all_subtree_hashes_map(&self) -> HashMap<NodeId, u64> {
        enum HashFrame {
            Enter { id: NodeId, depth: usize },
            Exit { id: NodeId, descend: bool },
        }

        let mut cache: HashMap<NodeId, u64> = HashMap::with_capacity(self.nodes.len());
        let mut visiting = HashSet::new();
        let mut stack = Vec::new();

        for &root_id in self.nodes.keys() {
            if cache.contains_key(&root_id) {
                continue;
            }
            stack.push(HashFrame::Enter {
                id: root_id,
                depth: 0,
            });
            while let Some(frame) = stack.pop() {
                match frame {
                    HashFrame::Enter { id, depth } => {
                        if cache.contains_key(&id) {
                            continue;
                        }
                        let Some(node) = self.nodes.get(&id) else {
                            continue;
                        };
                        if !visiting.insert(id) {
                            continue;
                        }
                        let descend = depth < MAX_DOM_DEPTH;
                        stack.push(HashFrame::Exit { id, descend });
                        if descend {
                            for &child_id in node.children.iter().rev() {
                                if !cache.contains_key(&child_id) {
                                    stack.push(HashFrame::Enter {
                                        id: child_id,
                                        depth: depth + 1,
                                    });
                                }
                            }
                        }
                    }
                    HashFrame::Exit { id, descend } => {
                        let Some(node) = self.nodes.get(&id) else {
                            visiting.remove(&id);
                            continue;
                        };
                        let mut hash = self.cached_node_hash(id, node);
                        if descend {
                            for &child_id in &node.children {
                                if let Some(&child_hash) = cache.get(&child_id) {
                                    fnv_mix(&mut hash, &child_hash.to_le_bytes());
                                } else if let Some(child_node) = self.nodes.get(&child_id) {
                                    fnv_mix(
                                        &mut hash,
                                        &self.cached_node_hash(child_id, child_node).to_le_bytes(),
                                    );
                                }
                            }
                        }
                        visiting.remove(&id);
                        cache.insert(id, hash);
                    }
                }
            }
        }
        cache
    }

    fn compute_subtree_hash(
        &self,
        root_id: NodeId,
        cache: &mut BTreeMap<NodeId, u64>,
        visiting: &mut HashSet<NodeId>,
    ) -> Option<u64> {
        enum HashFrame {
            Enter { id: NodeId, depth: usize },
            Exit { id: NodeId, descend: bool },
        }

        if let Some(&cached) = cache.get(&root_id) {
            return Some(cached);
        }
        if !self.nodes.contains_key(&root_id) {
            return None;
        }

        let mut stack = vec![HashFrame::Enter {
            id: root_id,
            depth: 0,
        }];

        while let Some(frame) = stack.pop() {
            match frame {
                HashFrame::Enter { id, depth } => {
                    if cache.contains_key(&id) {
                        continue;
                    }
                    let Some(node) = self.nodes.get(&id) else {
                        continue;
                    };
                    if !visiting.insert(id) {
                        // Guard against cycles in malformed graphs.
                        continue;
                    }
                    let descend = depth < MAX_DOM_DEPTH;
                    stack.push(HashFrame::Exit { id, descend });
                    if descend {
                        for &child_id in node.children.iter().rev() {
                            stack.push(HashFrame::Enter {
                                id: child_id,
                                depth: depth + 1,
                            });
                        }
                    }
                }
                HashFrame::Exit { id, descend } => {
                    let Some(node) = self.nodes.get(&id) else {
                        visiting.remove(&id);
                        continue;
                    };
                    let mut hash = self.cached_node_hash(id, node);
                    if descend {
                        for &child_id in &node.children {
                            if let Some(&child_hash) = cache.get(&child_id) {
                                fnv_mix(&mut hash, &child_hash.to_le_bytes());
                            } else if let Some(child_node) = self.nodes.get(&child_id) {
                                fnv_mix(
                                    &mut hash,
                                    &self.cached_node_hash(child_id, child_node).to_le_bytes(),
                                );
                            }
                        }
                    }
                    visiting.remove(&id);
                    cache.insert(id, hash);
                }
            }
        }

        cache.get(&root_id).copied()
    }

    fn merkle_root_hash_from_subtrees(&self, subtree_hashes: &SubtreeHashView<'_>) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        fnv_mix(&mut hash, self.url.as_bytes());
        fnv_mix(&mut hash, b"|");
        fnv_mix(&mut hash, self.title.as_bytes());

        if self.is_single_rooted_tree()
            && let Some(root) = self.root_id
            && let Some(root_sh) = subtree_hashes.get(root)
        {
            fnv_mix(&mut hash, &root.0.to_le_bytes());
            fnv_mix(&mut hash, &root_sh.to_le_bytes());
            return hash;
        }

        let mut has_parent = HashSet::with_capacity(self.nodes.len());
        for node in self.nodes.values() {
            for &child_id in &node.children {
                has_parent.insert(child_id);
            }
        }

        // Mix root nodes (nodes without a parent in the graph) by their recursive Merkle subtree
        // hashes in deterministic NodeId order.
        let mut mixed_any = false;
        for &id in self.nodes.keys() {
            if !has_parent.contains(&id)
                && let Some(sh) = subtree_hashes.get(id)
            {
                fnv_mix(&mut hash, &id.0.to_le_bytes());
                fnv_mix(&mut hash, &sh.to_le_bytes());
                mixed_any = true;
            }
        }
        if !mixed_any {
            for &id in self.nodes.keys() {
                if let Some(sh) = subtree_hashes.get(id) {
                    fnv_mix(&mut hash, &id.0.to_le_bytes());
                    fnv_mix(&mut hash, &sh.to_le_bytes());
                }
            }
        }
        hash
    }

    /// Computes a deterministic Merkle root hash over the entire semantic graph.
    #[must_use]
    pub fn merkle_root_hash(&self) -> u64 {
        let subtree_hashes = self.resolved_subtree_hashes();
        self.merkle_root_hash_from_subtrees(&subtree_hashes)
    }

    /// Computes a volatility-filtered deterministic FNV-1a 64-bit Merkle stability root hash
    /// using [`VolatilityFilter::default()`].
    ///
    /// Volatile attributes (`style`, `nonce`, `data-timestamp`, `data-request-id`, animation
    /// classes) and volatile subtrees (`role="timer"`, `aria-live="polite"`, `<canvas>`) are
    /// excluded so dynamic page noise cannot defeat anti-loop circuit breakers.
    #[must_use]
    pub fn stability_root_hash(&self) -> u64 {
        if self.node_hashes.len() != self.nodes.len() {
            return self.stability_root_hash_with_filter(default_volatility_filter());
        }
        *self
            .stability_root_hash_cache
            .get_or_init(|| self.stability_root_hash_with_filter(default_volatility_filter()))
    }

    /// Computes a volatility-filtered deterministic FNV-1a 64-bit Merkle stability root hash
    /// using an explicit [`VolatilityFilter`].
    #[must_use]
    pub fn stability_root_hash_with_filter(&self, filter: &VolatilityFilter) -> u64 {
        #[cfg(test)]
        super::record_stability_hash_compute();

        // Identify all volatile root nodes and their descendants so excluded subtrees are skipped
        // completely (including from their parents' child lists).
        let mut excluded = HashSet::new();
        let mut mark_stack = Vec::new();
        for (&id, node) in &self.nodes {
            if filter.is_volatile_node(node) {
                mark_stack.push((id, 0usize));
            }
        }
        while let Some((id, depth)) = mark_stack.pop() {
            if depth > MAX_DOM_DEPTH || !excluded.insert(id) {
                continue;
            }
            if let Some(node) = self.nodes.get(&id) {
                for &child_id in &node.children {
                    mark_stack.push((child_id, depth + 1));
                }
            }
        }

        let mut cache = BTreeMap::new();
        let mut visiting = HashSet::new();
        let mut stack = Vec::new();
        for &id in self.nodes.keys() {
            if !excluded.contains(&id) {
                let _ = self.compute_stability_subtree_hash(
                    id,
                    filter,
                    &excluded,
                    &mut cache,
                    &mut visiting,
                    &mut stack,
                );
            }
        }

        let mut has_parent = HashSet::with_capacity(self.nodes.len());
        for (&id, node) in &self.nodes {
            if excluded.contains(&id) {
                continue;
            }
            for &child_id in &node.children {
                if !excluded.contains(&child_id) {
                    has_parent.insert(child_id);
                }
            }
        }

        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        fnv_mix(&mut hash, self.url.as_bytes());
        fnv_mix(&mut hash, b"|");
        fnv_mix(&mut hash, self.title.as_bytes());

        let mut mixed_any = false;
        for (&id, &sh) in &cache {
            if !has_parent.contains(&id) {
                fnv_mix(&mut hash, &id.0.to_le_bytes());
                fnv_mix(&mut hash, &sh.to_le_bytes());
                mixed_any = true;
            }
        }
        if !mixed_any {
            for (&id, &sh) in &cache {
                fnv_mix(&mut hash, &id.0.to_le_bytes());
                fnv_mix(&mut hash, &sh.to_le_bytes());
            }
        }
        hash
    }

    fn stability_node_hash(
        node: &SemanticNode,
        filter: &VolatilityFilter,
        excluded: &HashSet<NodeId>,
    ) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        fnv_mix(&mut hash, &node.id.0.to_le_bytes());
        fnv_mix(&mut hash, node.role.as_str().as_bytes());
        fnv_mix(&mut hash, node.text.as_bytes());
        for (k, v) in &node.attributes {
            if filter.is_volatile_attribute(k) {
                continue;
            }
            if k.eq_ignore_ascii_case("class") && filter.exclude_animation_classes {
                let mut wrote_any = false;
                for tok in v.split_whitespace() {
                    if is_animation_class_token(tok) {
                        continue;
                    }
                    if !wrote_any {
                        fnv_mix(&mut hash, k.as_bytes());
                        fnv_mix(&mut hash, b"=");
                        wrote_any = true;
                    } else {
                        fnv_mix(&mut hash, b" ");
                    }
                    fnv_mix(&mut hash, tok.as_bytes());
                }
                continue;
            }
            fnv_mix(&mut hash, k.as_bytes());
            fnv_mix(&mut hash, b"=");
            fnv_mix(&mut hash, v.as_bytes());
        }
        let states = node.aria_states();
        mix_aria_states(&mut hash, &states);
        match node.bounds {
            Some(b) => {
                fnv_mix(&mut hash, &[1]);
                fnv_mix(&mut hash, &quantize_px(b.x).to_le_bytes());
                fnv_mix(&mut hash, &quantize_px(b.y).to_le_bytes());
                fnv_mix(&mut hash, &quantize_px(b.width).to_le_bytes());
                fnv_mix(&mut hash, &quantize_px(b.height).to_le_bytes());
            }
            None => fnv_mix(&mut hash, &[0]),
        }
        for &child in &node.children {
            if !excluded.contains(&child) {
                fnv_mix(&mut hash, &child.0.to_le_bytes());
            }
        }
        hash
    }

    fn compute_stability_subtree_hash(
        &self,
        root_id: NodeId,
        filter: &VolatilityFilter,
        excluded: &HashSet<NodeId>,
        cache: &mut BTreeMap<NodeId, u64>,
        visiting: &mut HashSet<NodeId>,
        stack: &mut Vec<StabilityFrame>,
    ) -> Option<u64> {
        if excluded.contains(&root_id) {
            return None;
        }
        if let Some(&cached) = cache.get(&root_id) {
            return Some(cached);
        }
        if !self.nodes.contains_key(&root_id) {
            return None;
        }

        stack.clear();
        stack.push(StabilityFrame::Enter {
            id: root_id,
            depth: 0,
        });

        while let Some(frame) = stack.pop() {
            match frame {
                StabilityFrame::Enter { id, depth } => {
                    if excluded.contains(&id) || cache.contains_key(&id) {
                        continue;
                    }
                    let Some(node) = self.nodes.get(&id) else {
                        continue;
                    };
                    if !visiting.insert(id) {
                        continue;
                    }
                    let descend = depth < MAX_DOM_DEPTH;
                    stack.push(StabilityFrame::Exit { id, descend });
                    if descend {
                        for &child_id in node.children.iter().rev() {
                            if !excluded.contains(&child_id) && !cache.contains_key(&child_id) {
                                stack.push(StabilityFrame::Enter {
                                    id: child_id,
                                    depth: depth + 1,
                                });
                            }
                        }
                    }
                }
                StabilityFrame::Exit { id, descend } => {
                    let Some(node) = self.nodes.get(&id) else {
                        visiting.remove(&id);
                        continue;
                    };
                    let mut hash = Self::stability_node_hash(node, filter, excluded);
                    if descend {
                        for &child_id in &node.children {
                            if excluded.contains(&child_id) {
                                continue;
                            }
                            if let Some(&child_hash) = cache.get(&child_id) {
                                fnv_mix(&mut hash, &child_hash.to_le_bytes());
                            } else if let Some(child_node) = self.nodes.get(&child_id) {
                                fnv_mix(
                                    &mut hash,
                                    &Self::stability_node_hash(child_node, filter, excluded)
                                        .to_le_bytes(),
                                );
                            }
                        }
                    }
                    visiting.remove(&id);
                    cache.insert(id, hash);
                }
            }
        }

        cache.get(&root_id).copied()
    }

    fn is_single_rooted_tree(&self) -> bool {
        let Some(root) = self.root_id else {
            return false;
        };
        self.nodes.contains_key(&root)
            && self.node_hashes.len() == self.nodes.len()
            && self.parent_links.len() + 1 == self.nodes.len()
            && !self.parent_links.contains_key(&root)
    }

    /// Computes an incremental [`SemanticDiff`] from `self` (previous) to `next` (current),
    /// walking top-down from `root_id` and pruning unchanged subtrees in O(1) using cached
    /// Merkle subtree hashes.
    #[must_use]
    pub fn diff(&self, next: &Self) -> SemanticDiff {
        self.diff_with_stats(next).0
    }

    /// Computes an incremental [`SemanticDiff`] alongside [`DiffStats`] reporting how many nodes
    /// were visited and how many unchanged subtrees were pruned in O(1).
    #[must_use]
    pub fn diff_with_stats(&self, next: &Self) -> (SemanticDiff, DiffStats) {
        let prev_subtrees = self.resolved_subtree_hashes();
        let next_subtrees = next.resolved_subtree_hashes();
        let prev_root_hash = self.merkle_root_hash_from_subtrees(&prev_subtrees);
        let next_root_hash = next.merkle_root_hash_from_subtrees(&next_subtrees);

        if prev_root_hash == next_root_hash && self.nodes.len() == next.nodes.len() {
            let pruned = usize::from(!self.nodes.is_empty());
            return (
                SemanticDiff {
                    previous_root_hash: prev_root_hash,
                    current_root_hash: next_root_hash,
                    added: Vec::new(),
                    removed: Vec::new(),
                    modified: Vec::new(),
                },
                DiffStats {
                    visited_nodes: 0,
                    pruned_subtrees: pruned,
                },
            );
        }

        // Fast top-down tree diff when both graphs are valid single-rooted trees with the same root.
        if self.is_single_rooted_tree()
            && next.is_single_rooted_tree()
            && self.root_id == next.root_id
            && let Some(root) = self.root_id
        {
            let mut stats = DiffStats::default();
            let mut added_ids = Vec::new();
            let mut removed_ids = Vec::new();
            let mut modified_ids = Vec::new();
            let mut visited = HashSet::new();
            let mut stack = vec![(root, 0usize)];

            while let Some((id, depth)) = stack.pop() {
                if depth > MAX_DOM_DEPTH || !visited.insert(id) {
                    continue;
                }
                let Some(prev_node) = self.nodes.get(&id) else {
                    continue;
                };
                let Some(next_node) = next.nodes.get(&id) else {
                    continue;
                };
                let prev_sh = prev_subtrees.get(id);
                let next_sh = next_subtrees.get(id);
                if prev_sh.is_some() && prev_sh == next_sh {
                    stats.pruned_subtrees += 1;
                    continue;
                }

                stats.visited_nodes += 1;
                if self.cached_node_hash(id, prev_node) != next.cached_node_hash(id, next_node) {
                    modified_ids.push(id);
                }

                let child_depth = depth + 1;
                for &cid in &next_node.children {
                    match (prev_subtrees.get(cid), next_subtrees.get(cid)) {
                        (Some(prev_child_sh), Some(next_child_sh)) => {
                            if prev_child_sh == next_child_sh {
                                if child_depth <= MAX_DOM_DEPTH && visited.insert(cid) {
                                    stats.pruned_subtrees += 1;
                                }
                            } else if child_depth <= MAX_DOM_DEPTH {
                                stack.push((cid, child_depth));
                            }
                        }
                        (Some(_), None) => {}
                        (None, _) => {
                            self.collect_subtree_ids_not_in(
                                next,
                                cid,
                                &mut added_ids,
                                child_depth,
                                Some(&mut stack),
                            );
                        }
                    }
                }

                if prev_node.children != next_node.children {
                    for &cid in &prev_node.children {
                        if !next_subtrees.contains_key(cid) {
                            next.collect_subtree_ids_not_in(
                                self,
                                cid,
                                &mut removed_ids,
                                child_depth,
                                None,
                            );
                        }
                    }
                }
            }

            added_ids.sort_unstable();
            added_ids.dedup();
            removed_ids.sort_unstable();
            removed_ids.dedup();
            modified_ids.sort_unstable();
            modified_ids.dedup();

            let added = added_ids
                .into_iter()
                .filter_map(|id| next.nodes.get(&id).cloned())
                .collect();
            let removed = removed_ids;
            let modified = modified_ids
                .into_iter()
                .filter_map(|id| next.nodes.get(&id).cloned())
                .collect();

            return (
                SemanticDiff {
                    previous_root_hash: prev_root_hash,
                    current_root_hash: next_root_hash,
                    added,
                    removed,
                    modified,
                },
                stats,
            );
        }

        // General fallback for forests, unrooted graphs, or graphs with direct `nodes` edits.
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut modified = Vec::new();
        let mut stats = DiffStats::default();

        let mut prev_iter = self.nodes.iter().peekable();
        let mut next_iter = next.nodes.iter().peekable();

        while let (Some(&(prev_id, prev_node)), Some(&(next_id, next_node))) =
            (prev_iter.peek(), next_iter.peek())
        {
            match prev_id.cmp(next_id) {
                Ordering::Less => {
                    stats.visited_nodes += 1;
                    removed.push(*prev_id);
                    prev_iter.next();
                }
                Ordering::Greater => {
                    stats.visited_nodes += 1;
                    added.push(next_node.clone());
                    next_iter.next();
                }
                Ordering::Equal => {
                    let prev_sh = prev_subtrees.get(*prev_id);
                    let next_sh = next_subtrees.get(*next_id);
                    if prev_sh.is_some() && prev_sh == next_sh {
                        stats.pruned_subtrees += 1;
                    } else {
                        stats.visited_nodes += 1;
                        if self.cached_node_hash(*prev_id, prev_node)
                            != next.cached_node_hash(*next_id, next_node)
                        {
                            modified.push(next_node.clone());
                        }
                    }
                    prev_iter.next();
                    next_iter.next();
                }
            }
        }

        for (prev_id, _) in prev_iter {
            stats.visited_nodes += 1;
            removed.push(*prev_id);
        }
        for (_, next_node) in next_iter {
            stats.visited_nodes += 1;
            added.push(next_node.clone());
        }

        (
            SemanticDiff {
                previous_root_hash: prev_root_hash,
                current_root_hash: next_root_hash,
                added,
                removed,
                modified,
            },
            stats,
        )
    }

    fn collect_subtree_ids_not_in(
        &self,
        source: &Self,
        root_id: NodeId,
        out: &mut Vec<NodeId>,
        start_depth: usize,
        mut reparented: Option<&mut Vec<(NodeId, usize)>>,
    ) {
        if start_depth > MAX_DOM_DEPTH {
            return;
        }
        if self.nodes.contains_key(&root_id) {
            if let Some(queue) = reparented.as_deref_mut() {
                queue.push((root_id, start_depth));
            }
            return;
        }
        out.push(root_id);
        let Some(root_node) = source.nodes.get(&root_id) else {
            return;
        };
        if root_node.children.is_empty() {
            return;
        }

        let mut seen = HashSet::new();
        seen.insert(root_id);
        let mut stack: Vec<(NodeId, usize)> = root_node
            .children
            .iter()
            .map(|&child_id| (child_id, start_depth + 1))
            .collect();
        while let Some((id, depth)) = stack.pop() {
            if depth > MAX_DOM_DEPTH {
                continue;
            }
            if self.nodes.contains_key(&id) {
                if let Some(queue) = reparented.as_deref_mut() {
                    queue.push((id, depth));
                }
                continue;
            }
            if !seen.insert(id) {
                continue;
            }
            out.push(id);
            if let Some(node) = source.nodes.get(&id) {
                for &child_id in &node.children {
                    stack.push((child_id, depth + 1));
                }
            }
        }
    }
}
