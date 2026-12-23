//! Semantic signature index maintenance for [`super::NodeIdRegistry`].

use std::collections::HashMap;

use super::super::{NodeId, SemanticGraph, SemanticNode};
use super::NodeIdRegistry;
use super::signatures::{ExactSignature, NamedSignature};

impl NodeIdRegistry {
    pub(super) fn reset_semantic_indices(&mut self, expected_nodes: usize) {
        self.by_html_id.clear();
        self.by_test_id.clear();
        self.by_exact_signature.clear();
        self.by_named_signature.clear();
        self.by_positional_signature.clear();
        self.by_exact_signature.reserve(expected_nodes);
        self.by_named_signature.reserve(expected_nodes);
        self.by_positional_signature.reserve(expected_nodes);
    }

    pub(super) fn insert_node_into_indices(
        &mut self,
        id: NodeId,
        node: &SemanticNode,
        parent_id: Option<NodeId>,
        sib_idx: usize,
    ) {
        if id.0 >= self.next_id {
            self.next_id = id.0.saturating_add(1);
        }
        if let Some(html_id) = node.attributes.get("id").filter(|s| !s.trim().is_empty()) {
            self.by_html_id
                .entry(html_id.clone())
                .and_modify(|existing| {
                    if id < *existing {
                        *existing = id;
                    }
                })
                .or_insert(id);
        }
        if let Some(test_id) = node
            .attributes
            .get("data-testid")
            .filter(|s| !s.trim().is_empty())
        {
            self.by_test_id
                .entry(test_id.clone())
                .and_modify(|existing| {
                    if id < *existing {
                        *existing = id;
                    }
                })
                .or_insert(id);
        }
        let role_key = node.role.as_str();
        self.by_exact_signature
            .entry(ExactSignature {
                parent: parent_id,
                role: role_key,
                text: node.text.clone(),
                sibling_index: sib_idx,
            })
            .and_modify(|existing| {
                if id < *existing {
                    *existing = id;
                }
            })
            .or_insert(id);
        if !node.text.is_empty() {
            let candidates = self
                .by_named_signature
                .entry(NamedSignature {
                    parent: parent_id,
                    role: role_key,
                    text: node.text.clone(),
                })
                .or_default();
            if candidates.last().is_none_or(|&last| last < id) {
                candidates.push(id);
            } else {
                let pos = candidates.partition_point(|&existing| existing < id);
                candidates.insert(pos, id);
            }
        }
        self.by_positional_signature
            .entry((parent_id, role_key, sib_idx))
            .and_modify(|existing| {
                if id < *existing {
                    *existing = id;
                }
            })
            .or_insert(id);
    }

    pub(super) fn index_graph(&mut self, graph: &SemanticGraph) {
        self.reset_semantic_indices(graph.nodes.len());

        let mut parents = HashMap::with_capacity(graph.nodes.len());
        let mut sibling_indices = HashMap::with_capacity(graph.nodes.len());
        for (&parent_id, node) in &graph.nodes {
            for (idx, &child_id) in node.children.iter().enumerate() {
                parents.insert(child_id, parent_id);
                sibling_indices.insert(child_id, idx);
            }
        }

        for (&id, node) in &graph.nodes {
            let parent_id = parents.get(&id).copied();
            let sib_idx = sibling_indices.get(&id).copied().unwrap_or(0);
            self.insert_node_into_indices(id, node, parent_id, sib_idx);
        }
    }
}
