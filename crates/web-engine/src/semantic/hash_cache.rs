use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use crate::dom::MAX_DOM_DEPTH;

use super::{NodeId, SemanticGraph, SemanticNode};

/// Internal read-only view over resolved subtree Merkle hashes, avoiding full-map clones when
/// the cache is warm or only a small dirty ancestor chain needs recomputation.
pub(crate) enum SubtreeHashView<'a> {
    Borrowed(&'a HashMap<NodeId, u64>),
    Overlay {
        base: &'a HashMap<NodeId, u64>,
        overlay: HashMap<NodeId, u64>,
    },
    Owned(HashMap<NodeId, u64>),
}

impl SubtreeHashView<'_> {
    #[inline]
    pub(super) fn get(&self, id: NodeId) -> Option<u64> {
        match self {
            Self::Borrowed(map) => map.get(&id).copied(),
            Self::Overlay { base, overlay } => base.get(&id).or_else(|| overlay.get(&id)).copied(),
            Self::Owned(map) => map.get(&id).copied(),
        }
    }

    #[inline]
    pub(super) fn contains_key(&self, id: NodeId) -> bool {
        match self {
            Self::Borrowed(map) => map.contains_key(&id),
            Self::Overlay { base, overlay } => base.contains_key(&id) || overlay.contains_key(&id),
            Self::Owned(map) => map.contains_key(&id),
        }
    }
}

impl SemanticGraph {
    /// Marks `id` and all of its ancestors dirty so only that ancestor chain is re-hashed on
    /// [`Self::recompute_dirty_hashes`].
    pub fn mark_dirty(&mut self, id: NodeId) {
        self.stability_root_hash_cache = OnceLock::new();
        let mut cursor = Some(id);
        let mut steps = 0usize;
        let mut visited = HashSet::new();
        while let Some(curr) = cursor {
            if steps > MAX_DOM_DEPTH || !visited.insert(curr) {
                break;
            }
            if self.nodes.contains_key(&curr) {
                self.dirty_nodes.insert(curr);
                self.subtree_hash_cache.remove(&curr);
            }
            cursor = self.parent_links.get(&curr).copied();
            steps += 1;
        }
    }

    /// Returns `true` if `id` is currently marked dirty and awaiting subtree hash recomputation.
    #[must_use]
    pub fn is_dirty(&self, id: NodeId) -> bool {
        self.dirty_nodes.contains(&id)
    }

    /// Returns the number of nodes currently marked dirty.
    #[must_use]
    pub fn dirty_len(&self) -> usize {
        self.dirty_nodes.len()
    }

    /// Recomputes cached subtree hashes exclusively for dirty nodes and their ancestors,
    /// clearing the dirty set and returning the number of nodes re-hashed.
    pub fn recompute_dirty_hashes(&mut self) -> usize {
        self.stability_root_hash_cache = OnceLock::new();
        if self.node_hashes.len() != self.nodes.len() {
            self.rebuild_hash_cache();
            return self.nodes.len();
        }
        if self.dirty_nodes.is_empty() && self.subtree_hash_cache.len() == self.nodes.len() {
            return 0;
        }

        // Ensure any uncached nodes are also included in the dirty set.
        if self.subtree_hash_cache.len() + self.dirty_nodes.len() < self.nodes.len() {
            for &id in self.nodes.keys() {
                if !self.subtree_hash_cache.contains_key(&id) {
                    self.dirty_nodes.insert(id);
                }
            }
        }

        let dirty_targets: Vec<NodeId> = self.dirty_nodes.iter().copied().collect();
        let mut computed = 0usize;
        let mut visiting = HashSet::new();

        for target in dirty_targets {
            if !self.nodes.contains_key(&target) || self.subtree_hash_cache.contains_key(&target) {
                continue;
            }
            computed += self.compute_subtree_hash_into_cache(target, &mut visiting);
        }

        self.dirty_nodes.clear();
        computed
    }

    fn compute_subtree_hash_into_cache(
        &mut self,
        root_id: NodeId,
        visiting: &mut HashSet<NodeId>,
    ) -> usize {
        enum Frame {
            Enter { id: NodeId, depth: usize },
            Exit { id: NodeId, descend: bool },
        }

        let mut stack = vec![Frame::Enter {
            id: root_id,
            depth: 0,
        }];
        let mut computed = 0usize;

        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter { id, depth } => {
                    if self.subtree_hash_cache.contains_key(&id) {
                        continue;
                    }
                    let Some(node) = self.nodes.get(&id) else {
                        continue;
                    };
                    if !visiting.insert(id) {
                        continue;
                    }
                    let descend = depth < MAX_DOM_DEPTH;
                    stack.push(Frame::Exit { id, descend });
                    if descend {
                        for &child_id in node.children.iter().rev() {
                            if !self.subtree_hash_cache.contains_key(&child_id) {
                                stack.push(Frame::Enter {
                                    id: child_id,
                                    depth: depth + 1,
                                });
                            }
                        }
                    }
                }
                Frame::Exit { id, descend } => {
                    let Some(node) = self.nodes.get(&id) else {
                        visiting.remove(&id);
                        continue;
                    };
                    let mut hash = self.cached_node_hash(id, node);
                    if descend {
                        for &child_id in &node.children {
                            if let Some(&child_hash) = self.subtree_hash_cache.get(&child_id) {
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
                    self.subtree_hash_cache.insert(id, hash);
                    computed += 1;
                }
            }
        }
        computed
    }

    /// Recomputes the internal per-node hash cache, parent links, and subtree hash cache from
    /// `self.nodes`, clearing all dirty flags.
    pub fn rebuild_hash_cache(&mut self) {
        #[cfg(test)]
        super::record_rebuild_hash_cache();

        let node_count = self.nodes.len();
        self.node_hashes.clear();
        self.node_hashes.reserve(node_count);
        self.parent_links.clear();
        self.parent_links.reserve(node_count);
        self.subtree_hash_cache.clear();
        self.subtree_hash_cache.reserve(node_count);
        self.dirty_nodes.clear();
        self.stability_root_hash_cache = OnceLock::new();

        let mut non_leaf_ids = Vec::new();
        for (&id, node) in &self.nodes {
            let nh = Self::node_hash(node);
            self.node_hashes.insert(id, nh);
            if node.children.is_empty() {
                self.subtree_hash_cache.insert(id, nh);
            } else {
                non_leaf_ids.push(id);
                for &child_id in &node.children {
                    self.parent_links.insert(child_id, id);
                }
            }
        }

        let mut visiting = HashSet::new();
        for id in non_leaf_ids {
            if !self.subtree_hash_cache.contains_key(&id) {
                let _ = self.compute_subtree_hash_into_cache(id, &mut visiting);
            }
        }
    }

    #[inline]
    pub(super) fn cached_node_hash(&self, id: NodeId, node: &SemanticNode) -> u64 {
        if self.node_hashes.len() == self.nodes.len()
            && let Some(&hash) = self.node_hashes.get(&id)
        {
            return hash;
        }
        Self::node_hash(node)
    }

    #[inline]
    pub(super) fn has_fresh_subtree_cache(&self) -> bool {
        self.dirty_nodes.is_empty()
            && self.node_hashes.len() == self.nodes.len()
            && self.subtree_hash_cache.len() == self.nodes.len()
    }

    fn compute_subtree_hash_into_overlay(
        &self,
        root_id: NodeId,
        overlay: &mut HashMap<NodeId, u64>,
        visiting: &mut HashSet<NodeId>,
        stack: &mut Vec<(NodeId, usize, bool, bool)>,
    ) {
        let Some(root_node) = self.nodes.get(&root_id) else {
            return;
        };
        if root_node.children.is_empty() {
            overlay.insert(root_id, self.cached_node_hash(root_id, root_node));
            return;
        }

        // Stack entry: (id, depth, is_exit, descend)
        stack.clear();
        stack.push((root_id, 0, false, false));

        while let Some((id, depth, is_exit, descend)) = stack.pop() {
            if !is_exit {
                if overlay.contains_key(&id) || self.subtree_hash_cache.contains_key(&id) {
                    continue;
                }
                let Some(node) = self.nodes.get(&id) else {
                    continue;
                };
                if node.children.is_empty() {
                    overlay.insert(id, self.cached_node_hash(id, node));
                    continue;
                }
                if !visiting.insert(id) {
                    continue;
                }
                let should_descend = depth < MAX_DOM_DEPTH;
                stack.push((id, depth, true, should_descend));
                if should_descend {
                    for &child_id in node.children.iter().rev() {
                        if !overlay.contains_key(&child_id)
                            && !self.subtree_hash_cache.contains_key(&child_id)
                        {
                            stack.push((child_id, depth + 1, false, false));
                        }
                    }
                }
            } else {
                let Some(node) = self.nodes.get(&id) else {
                    visiting.remove(&id);
                    continue;
                };
                let mut hash = self.cached_node_hash(id, node);
                if descend {
                    for &child_id in &node.children {
                        if let Some(&child_hash) = self
                            .subtree_hash_cache
                            .get(&child_id)
                            .or_else(|| overlay.get(&child_id))
                        {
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
                overlay.insert(id, hash);
            }
        }
    }

    pub(super) fn resolved_subtree_hashes(&self) -> SubtreeHashView<'_> {
        if self.has_fresh_subtree_cache() {
            return SubtreeHashView::Borrowed(&self.subtree_hash_cache);
        }
        if !self.dirty_nodes.is_empty() && self.node_hashes.len() == self.nodes.len() {
            let mut overlay = HashMap::with_capacity(self.dirty_nodes.len());
            let mut visiting = HashSet::new();
            let mut stack = Vec::new();
            for &target in &self.dirty_nodes {
                if !overlay.contains_key(&target) && !self.subtree_hash_cache.contains_key(&target)
                {
                    self.compute_subtree_hash_into_overlay(
                        target,
                        &mut overlay,
                        &mut visiting,
                        &mut stack,
                    );
                }
            }
            if self.subtree_hash_cache.len() + overlay.len() < self.nodes.len() {
                for &id in self.nodes.keys() {
                    if !self.subtree_hash_cache.contains_key(&id) && !overlay.contains_key(&id) {
                        self.compute_subtree_hash_into_overlay(
                            id,
                            &mut overlay,
                            &mut visiting,
                            &mut stack,
                        );
                    }
                }
            }
            return SubtreeHashView::Overlay {
                base: &self.subtree_hash_cache,
                overlay,
            };
        }
        SubtreeHashView::Owned(self.compute_all_subtree_hashes_map())
    }
}

pub(super) fn quantize_px(v: f32) -> i32 {
    if !v.is_finite() {
        return 0;
    }
    v.round().clamp(i32::MIN as f32, i32::MAX as f32) as i32
}

#[inline]
pub(super) fn mix_opt_bool(hash: &mut u64, value: Option<bool>) {
    let tag = match value {
        None => 0u8,
        Some(false) => 1u8,
        Some(true) => 2u8,
    };
    fnv_mix(hash, &[tag]);
}

#[inline]
pub(super) fn fnv_mix(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
}
