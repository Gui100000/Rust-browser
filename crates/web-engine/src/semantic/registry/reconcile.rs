//! Graph reconciliation and [`NodeId`] remapping entrypoints for [`super::NodeIdRegistry`].

use std::collections::BTreeMap;

use crate::dom::DomNodeId;

use super::super::{NodeId, SemanticGraph};
use super::NodeIdRegistry;

impl NodeIdRegistry {
    /// Reconciles a freshly extracted [`SemanticGraph`] against previously seen identities,
    /// returning a remapped graph with stable [`NodeId`] values and updating this registry.
    #[must_use]
    pub fn reconcile_graph(&mut self, extracted: &SemanticGraph) -> SemanticGraph {
        let empty_dom_map = BTreeMap::new();
        self.reconcile_graph_with_dom_map(extracted, &empty_dom_map)
    }

    /// Owning counterpart to [`Self::reconcile_graph`] that moves [`SemanticNode`](super::super::SemanticNode)
    /// values into the reconciled [`SemanticGraph`] without cloning them.
    #[must_use]
    pub fn reconcile_graph_owned(&mut self, extracted: SemanticGraph) -> SemanticGraph {
        let empty_dom_map = BTreeMap::new();
        self.reconcile_graph_with_dom_map_owned(extracted, &empty_dom_map)
    }

    /// Reconciles a freshly extracted [`SemanticGraph`] together with its [`NodeId`] -> [`DomNodeId`]
    /// map, matching existing [`DomNodeId`] bindings first so mutated, reparented, or unhidden DOM
    /// nodes always retain their original [`NodeId`].
    #[must_use]
    pub fn reconcile_graph_with_dom_map(
        &mut self,
        extracted: &SemanticGraph,
        extracted_to_dom: &BTreeMap<NodeId, DomNodeId>,
    ) -> SemanticGraph {
        if self.is_unseeded() {
            self.index_graph(extracted);
            for (&node_id, &dom_id) in extracted_to_dom {
                self.bind_dom_node_to_id(dom_id, node_id);
            }
            return extracted.clone();
        }

        let plan = self.compute_reconciliation_plan(extracted, extracted_to_dom);
        let mut reconciled = SemanticGraph::new(extracted.url.clone(), extracted.title.clone());
        reconciled.root_id = extracted
            .root_id
            .and_then(|id| plan.mapping.get(&id).copied());
        reconciled.focused_id = extracted
            .focused_id
            .and_then(|id| plan.mapping.get(&id).copied());

        self.reset_semantic_indices(extracted.nodes.len());
        for (&old_id, node) in &extracted.nodes {
            let Some(&new_id) = plan.mapping.get(&old_id) else {
                continue;
            };
            let mut remapped = node.clone();
            remapped.id = new_id;
            remapped.children = node
                .children
                .iter()
                .filter_map(|cid| plan.mapping.get(cid).copied())
                .collect();
            let mapped_parent = plan
                .parents
                .get(&old_id)
                .and_then(|p| plan.mapping.get(p).copied());
            let sib_idx = plan.sibling_indices.get(&old_id).copied().unwrap_or(0);
            self.insert_node_into_indices(new_id, &remapped, mapped_parent, sib_idx);
            reconciled.nodes.insert(new_id, remapped);
            if let Some(&style) = extracted.visual_style(old_id) {
                reconciled.set_visual_style(new_id, style);
            }
            if let Some(direct) = extracted.direct_text(old_id) {
                reconciled.set_direct_text(new_id, direct);
            }
            if let Some(&dom_id) = extracted_to_dom.get(&old_id) {
                self.bind_dom_node_to_id(dom_id, new_id);
            }
        }
        reconciled.rebuild_hash_cache();
        reconciled
    }

    /// Owning counterpart to [`Self::reconcile_graph_with_dom_map`] that moves
    /// [`SemanticNode`](super::super::SemanticNode) values and updates registry indices in a single
    /// pass without cloning nodes.
    #[must_use]
    pub fn reconcile_graph_with_dom_map_owned(
        &mut self,
        mut extracted: SemanticGraph,
        extracted_to_dom: &BTreeMap<NodeId, DomNodeId>,
    ) -> SemanticGraph {
        if self.is_unseeded() {
            self.index_graph(&extracted);
            for (&node_id, &dom_id) in extracted_to_dom {
                self.bind_dom_node_to_id(dom_id, node_id);
            }
            if !extracted.has_fresh_subtree_cache() {
                extracted.rebuild_hash_cache();
            }
            return extracted;
        }

        let plan = self.compute_reconciliation_plan(&extracted, extracted_to_dom);
        let mut reconciled = SemanticGraph::new(extracted.url, extracted.title);
        reconciled.root_id = extracted
            .root_id
            .and_then(|id| plan.mapping.get(&id).copied());
        reconciled.focused_id = extracted
            .focused_id
            .and_then(|id| plan.mapping.get(&id).copied());

        self.reset_semantic_indices(extracted.nodes.len());
        let mut extracted_styles = extracted.visual_styles;
        let mut extracted_direct_texts = extracted.direct_texts;
        for (old_id, mut node) in extracted.nodes {
            let Some(&new_id) = plan.mapping.get(&old_id) else {
                continue;
            };
            node.id = new_id;
            let mut write = 0;
            for read in 0..node.children.len() {
                if let Some(&mapped_cid) = plan.mapping.get(&node.children[read]) {
                    node.children[write] = mapped_cid;
                    write += 1;
                }
            }
            node.children.truncate(write);
            let mapped_parent = plan
                .parents
                .get(&old_id)
                .and_then(|p| plan.mapping.get(p).copied());
            let sib_idx = plan.sibling_indices.get(&old_id).copied().unwrap_or(0);
            self.insert_node_into_indices(new_id, &node, mapped_parent, sib_idx);
            reconciled.nodes.insert(new_id, node);
            if let Some(style) = extracted_styles.remove(&old_id) {
                reconciled.set_visual_style(new_id, style);
            }
            if let Some(direct) = extracted_direct_texts.remove(&old_id) {
                reconciled.set_direct_text(new_id, direct);
            }
            if let Some(&dom_id) = extracted_to_dom.get(&old_id) {
                self.bind_dom_node_to_id(dom_id, new_id);
            }
        }
        reconciled.rebuild_hash_cache();
        reconciled
    }

    /// Read-only owning counterpart to [`Self::reconcile_graph_with_dom_map_owned`] that remaps
    /// an extracted [`SemanticGraph`] against existing [`DomNodeId`] bindings and semantic
    /// indices without mutating this registry.
    ///
    /// Nodes not yet present in the registry receive non-colliding provisional [`NodeId`] values
    /// starting from the registry's next monotonic ID.
    #[must_use]
    pub fn reconcile_graph_with_dom_map_readonly_owned(
        &self,
        mut extracted: SemanticGraph,
        extracted_to_dom: &BTreeMap<NodeId, DomNodeId>,
    ) -> SemanticGraph {
        if self.is_unseeded() {
            if !extracted.has_fresh_subtree_cache() {
                extracted.rebuild_hash_cache();
            }
            return extracted;
        }

        let mut next_id = self.next_id;
        let plan = self.compute_reconciliation_plan_with_next_id(
            &extracted,
            extracted_to_dom,
            &mut next_id,
        );
        let mut reconciled = SemanticGraph::new(extracted.url, extracted.title);
        reconciled.root_id = extracted
            .root_id
            .and_then(|id| plan.mapping.get(&id).copied());
        reconciled.focused_id = extracted
            .focused_id
            .and_then(|id| plan.mapping.get(&id).copied());

        let mut extracted_styles = extracted.visual_styles;
        let mut extracted_direct_texts = extracted.direct_texts;
        for (old_id, mut node) in extracted.nodes {
            let Some(&new_id) = plan.mapping.get(&old_id) else {
                continue;
            };
            node.id = new_id;
            let mut write = 0;
            for read in 0..node.children.len() {
                if let Some(&mapped_cid) = plan.mapping.get(&node.children[read]) {
                    node.children[write] = mapped_cid;
                    write += 1;
                }
            }
            node.children.truncate(write);
            reconciled.nodes.insert(new_id, node);
            if let Some(style) = extracted_styles.remove(&old_id) {
                reconciled.set_visual_style(new_id, style);
            }
            if let Some(direct) = extracted_direct_texts.remove(&old_id) {
                reconciled.set_direct_text(new_id, direct);
            }
        }
        reconciled.rebuild_hash_cache();
        reconciled
    }
}
