use std::cmp::Ordering;
use std::collections::HashSet;

use crate::dom::MAX_DOM_DEPTH;

use super::super::{DiffStats, NodeId, SemanticGraph};
use super::SemanticDiff;

impl SemanticGraph {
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
