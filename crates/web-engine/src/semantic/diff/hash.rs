use std::collections::{BTreeMap, HashMap, HashSet};

use crate::dom::MAX_DOM_DEPTH;

use super::super::{
    AriaStates, NodeId, SemanticGraph, SemanticNode, SubtreeHashView, fnv_mix, mix_opt_bool,
    quantize_px,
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

pub(super) fn mix_aria_states(hash: &mut u64, states: &AriaStates) {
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

impl SemanticGraph {
    /// Computes a deterministic pure-Rust FNV-1a 64-bit hash for a single node's own content,
    /// incorporating typed [`crate::semantic::AriaStates`] and quantized logical-pixel
    /// [`crate::semantic::BoundingBox`] coordinates so layout shifts and ARIA state mutations
    /// invalidate the Merkle hash while sub-pixel float jitter is ignored.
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

    pub(in crate::semantic) fn compute_all_subtree_hashes_map(&self) -> HashMap<NodeId, u64> {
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

    pub(super) fn merkle_root_hash_from_subtrees(
        &self,
        subtree_hashes: &SubtreeHashView<'_>,
    ) -> u64 {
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

    pub(super) fn is_single_rooted_tree(&self) -> bool {
        let Some(root) = self.root_id else {
            return false;
        };
        self.nodes.contains_key(&root)
            && self.node_hashes.len() == self.nodes.len()
            && self.parent_links.len() + 1 == self.nodes.len()
            && !self.parent_links.contains_key(&root)
    }
}
