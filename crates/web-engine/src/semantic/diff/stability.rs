use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use crate::dom::MAX_DOM_DEPTH;

use super::super::aria::is_animation_class_token;
use super::super::{NodeId, SemanticGraph, SemanticNode, VolatilityFilter, fnv_mix, quantize_px};
use super::hash::mix_aria_states;

fn default_volatility_filter() -> &'static VolatilityFilter {
    static DEFAULT_FILTER: OnceLock<VolatilityFilter> = OnceLock::new();
    DEFAULT_FILTER.get_or_init(VolatilityFilter::default)
}

enum StabilityFrame {
    Enter { id: NodeId, depth: usize },
    Exit { id: NodeId, descend: bool },
}

impl SemanticGraph {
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
        super::super::record_stability_hash_compute();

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
}
