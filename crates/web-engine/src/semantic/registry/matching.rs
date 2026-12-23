//! Multi-pass topological node matching and reconciliation planning for [`super::NodeIdRegistry`].

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::dom::DomNodeId;

use super::super::{NodeId, SemanticGraph, SemanticNode};
use super::NodeIdRegistry;
use super::signatures::{ExactSignatureKey, NamedSignatureKey};

pub(super) struct ReconciliationPlan {
    pub(super) mapping: HashMap<NodeId, NodeId>,
    pub(super) parents: HashMap<NodeId, NodeId>,
    pub(super) sibling_indices: HashMap<NodeId, usize>,
}

impl NodeIdRegistry {
    pub(super) fn compute_reconciliation_plan(
        &mut self,
        extracted: &SemanticGraph,
        extracted_to_dom: &BTreeMap<NodeId, DomNodeId>,
    ) -> ReconciliationPlan {
        let mut next_id = self.next_id;
        let plan = self.compute_reconciliation_plan_with_next_id(
            extracted,
            extracted_to_dom,
            &mut next_id,
        );
        self.next_id = next_id;
        plan
    }

    pub(super) fn compute_reconciliation_plan_with_next_id(
        &self,
        extracted: &SemanticGraph,
        extracted_to_dom: &BTreeMap<NodeId, DomNodeId>,
        next_id: &mut u64,
    ) -> ReconciliationPlan {
        let node_count = extracted.nodes.len();
        let mut parents = HashMap::with_capacity(node_count);
        let mut sibling_indices = HashMap::with_capacity(node_count);
        for (&parent_id, node) in &extracted.nodes {
            let mut valid_idx = 0usize;
            for &child_id in &node.children {
                if extracted.nodes.contains_key(&child_id) {
                    parents.insert(child_id, parent_id);
                    sibling_indices.insert(child_id, valid_idx);
                    valid_idx += 1;
                }
            }
        }

        // Compute topological top-down order so parent IDs are resolved before their children.
        let mut ordered_nodes: Vec<(NodeId, &SemanticNode)> = Vec::with_capacity(node_count);
        let mut visited = HashSet::with_capacity(node_count);
        let mut queued = HashSet::with_capacity(node_count);
        let mut queue = Vec::with_capacity(node_count);
        if let Some(root) = extracted.root_id
            && extracted.nodes.contains_key(&root)
            && queued.insert(root)
        {
            queue.push(root);
        }
        for &id in extracted.nodes.keys() {
            if !parents.contains_key(&id) && queued.insert(id) {
                queue.push(id);
            }
        }
        let mut head = 0;
        while head < queue.len() {
            let id = queue[head];
            head += 1;
            if !visited.insert(id) {
                continue;
            }
            if let Some(node) = extracted.nodes.get(&id) {
                ordered_nodes.push((id, node));
                for &child_id in &node.children {
                    if extracted.nodes.contains_key(&child_id) && !visited.contains(&child_id) {
                        queue.push(child_id);
                    }
                }
            }
        }
        for (&id, node) in &extracted.nodes {
            if visited.insert(id) {
                ordered_nodes.push((id, node));
            }
        }

        let mut mapping: HashMap<NodeId, NodeId> = HashMap::with_capacity(node_count);
        let mut claimed: HashSet<NodeId> = HashSet::with_capacity(node_count);

        // Pass 0: Exact DomNodeId match for in-place mutations and layout/media recomputes.
        if !extracted_to_dom.is_empty() && !self.dom_to_semantic.is_empty() {
            for &(old_id, _) in &ordered_nodes {
                if let Some(&dom_id) = extracted_to_dom.get(&old_id)
                    && let Some(&prev_id) = self.dom_to_semantic.get(&dom_id)
                    && claimed.insert(prev_id)
                {
                    mapping.insert(old_id, prev_id);
                }
            }
        }

        // Pass 1: Match by stable HTML `id`.
        if mapping.len() < node_count && !self.by_html_id.is_empty() {
            for &(old_id, node) in &ordered_nodes {
                if mapping.contains_key(&old_id) {
                    continue;
                }
                if let Some(html_id) = node.attributes.get("id").filter(|s| !s.trim().is_empty())
                    && let Some(&prev_id) = self.by_html_id.get(html_id.as_str())
                    && claimed.insert(prev_id)
                {
                    mapping.insert(old_id, prev_id);
                }
            }
        }

        // Pass 2: Match by `data-testid`.
        if mapping.len() < node_count && !self.by_test_id.is_empty() {
            for &(old_id, node) in &ordered_nodes {
                if mapping.contains_key(&old_id) {
                    continue;
                }
                if let Some(test_id) = node
                    .attributes
                    .get("data-testid")
                    .filter(|s| !s.trim().is_empty())
                    && let Some(&prev_id) = self.by_test_id.get(test_id.as_str())
                    && claimed.insert(prev_id)
                {
                    mapping.insert(old_id, prev_id);
                }
            }
        }

        // Pass 3: Match by exact `(parent_id, role, text, sibling_index)` using borrowed `&str`.
        if mapping.len() < node_count && !self.by_exact_signature.is_empty() {
            for &(old_id, node) in &ordered_nodes {
                if mapping.contains_key(&old_id) {
                    continue;
                }
                let mapped_parent = parents.get(&old_id).and_then(|p| mapping.get(p).copied());
                let sib_idx = sibling_indices.get(&old_id).copied().unwrap_or(0);
                let lookup_tuple = (
                    mapped_parent,
                    node.role.as_str(),
                    node.text.as_str(),
                    sib_idx,
                );
                let lookup: &(dyn ExactSignatureKey + '_) = &lookup_tuple;
                if let Some(&prev_id) = self.by_exact_signature.get(lookup)
                    && claimed.insert(prev_id)
                {
                    mapping.insert(old_id, prev_id);
                }
            }
        }

        // Pass 4: Match by `(parent_id, role, text)` for non-empty accessible names using borrowed `&str`.
        if mapping.len() < node_count && !self.by_named_signature.is_empty() {
            for &(old_id, node) in &ordered_nodes {
                if mapping.contains_key(&old_id) || node.text.is_empty() {
                    continue;
                }
                let mapped_parent = parents.get(&old_id).and_then(|p| mapping.get(p).copied());
                let lookup_tuple = (mapped_parent, node.role.as_str(), node.text.as_str());
                let lookup: &(dyn NamedSignatureKey + '_) = &lookup_tuple;
                if let Some(candidates) = self.by_named_signature.get(lookup)
                    && let Some(&prev_id) = candidates.iter().find(|id| !claimed.contains(id))
                {
                    claimed.insert(prev_id);
                    mapping.insert(old_id, prev_id);
                }
            }
        }

        // Pass 5: Match by `(parent_id, role, sibling_index)` (handles in-place text/label updates)
        // or allocate a fresh monotonic `NodeId`.
        if mapping.len() < node_count {
            for &(old_id, node) in &ordered_nodes {
                if mapping.contains_key(&old_id) {
                    continue;
                }
                let mapped_parent = parents.get(&old_id).and_then(|p| mapping.get(p).copied());
                let sib_idx = sibling_indices.get(&old_id).copied().unwrap_or(0);
                let key = (mapped_parent, node.role.as_str(), sib_idx);
                let assigned = if let Some(&prev_id) = self.by_positional_signature.get(&key) {
                    if claimed.insert(prev_id) {
                        prev_id
                    } else {
                        Self::allocate_id_from(next_id)
                    }
                } else {
                    Self::allocate_id_from(next_id)
                };
                claimed.insert(assigned);
                mapping.insert(old_id, assigned);
            }
        }

        ReconciliationPlan {
            mapping,
            parents,
            sibling_indices,
        }
    }
}
