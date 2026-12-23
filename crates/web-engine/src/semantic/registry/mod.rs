//! Persistent hybrid [`NodeId`] registry and DOM-to-semantic identity binding management.

mod index;
mod matching;
mod reconcile;
mod signatures;

use std::collections::{BTreeMap, HashMap};

use crate::dom::DomNodeId;

use self::signatures::{ExactSignature, NamedSignature};
use super::{NodeId, SemanticGraph};

/// Persistent hybrid `NodeId` registry that reconciles re-extracted [`SemanticGraph`] snapshots
/// so unchanged or updated nodes preserve stable [`NodeId`] values across volatile DOM updates.
///
/// Reconciliation matches nodes in priority order:
/// 1. Non-empty HTML `id` attribute.
/// 2. Non-empty `data-testid` attribute.
/// 3. `(parent_id, role, accessible_name, sibling_index)`.
/// 4. `(parent_id, role, accessible_name)` for non-empty names (preserves IDs across sibling insertions).
/// 5. `(parent_id, role, sibling_index)` (preserves IDs across in-place text/label updates).
#[derive(Debug, Clone, Default)]
pub struct NodeIdRegistry {
    next_id: u64,
    dom_to_semantic: HashMap<DomNodeId, NodeId>,
    semantic_to_dom: HashMap<NodeId, DomNodeId>,
    by_html_id: HashMap<String, NodeId>,
    by_test_id: HashMap<String, NodeId>,
    by_exact_signature: HashMap<ExactSignature, NodeId>,
    by_named_signature: HashMap<NamedSignature, Vec<NodeId>>,
    by_positional_signature: HashMap<(Option<NodeId>, &'static str, usize), NodeId>,
}

impl NodeIdRegistry {
    /// Creates an empty [`NodeIdRegistry`] starting at `NodeId(1)`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_id: 1,
            ..Self::default()
        }
    }

    /// Seeds a [`NodeIdRegistry`] from an existing [`SemanticGraph`].
    #[must_use]
    pub fn from_graph(graph: &SemanticGraph) -> Self {
        let mut reg = Self::new();
        reg.index_graph(graph);
        reg
    }

    /// Seeds a [`NodeIdRegistry`] from an existing [`SemanticGraph`] and its exact
    /// [`NodeId`] -> [`DomNodeId`] extraction map.
    #[must_use]
    pub fn from_graph_with_dom_map(
        graph: &SemanticGraph,
        extracted_to_dom: &BTreeMap<NodeId, DomNodeId>,
    ) -> Self {
        let mut reg = Self::from_graph(graph);
        for (&node_id, &dom_id) in extracted_to_dom {
            reg.bind_dom_node_to_id(dom_id, node_id);
        }
        reg
    }

    /// Binds a [`DomNodeId`] handle to a persistent [`NodeId`], allocating a new monotonic ID if unseen.
    pub fn bind_dom_node(&mut self, dom_id: DomNodeId) -> NodeId {
        if let Some(&existing) = self.dom_to_semantic.get(&dom_id) {
            return existing;
        }
        let assigned = self.allocate_id();
        self.bind_dom_node_to_id(dom_id, assigned);
        assigned
    }

    /// Explicitly binds a [`DomNodeId`] and [`NodeId`] bidirectionally, cleaning up any stale
    /// prior association on either side and advancing the monotonic allocator past `node_id`.
    pub fn bind_dom_node_to_id(&mut self, dom_id: DomNodeId, node_id: NodeId) {
        if let Some(prev_semantic) = self.dom_to_semantic.insert(dom_id, node_id)
            && prev_semantic != node_id
        {
            self.semantic_to_dom.remove(&prev_semantic);
        }
        if let Some(prev_dom) = self.semantic_to_dom.insert(node_id, dom_id)
            && prev_dom != dom_id
        {
            self.dom_to_semantic.remove(&prev_dom);
        }
        if node_id.0 >= self.next_id {
            self.next_id = node_id.0.saturating_add(1);
        }
    }

    /// Removes any bidirectional binding associated with `dom_id`, returning its prior [`NodeId`].
    pub fn unbind_dom_node(&mut self, dom_id: DomNodeId) -> Option<NodeId> {
        let semantic_id = self.dom_to_semantic.remove(&dom_id)?;
        self.semantic_to_dom.remove(&semantic_id);
        Some(semantic_id)
    }

    /// Removes any bidirectional binding associated with `node_id`, returning its prior [`DomNodeId`].
    pub fn unbind_semantic_node(&mut self, node_id: NodeId) -> Option<DomNodeId> {
        let dom_id = self.semantic_to_dom.remove(&node_id)?;
        self.dom_to_semantic.remove(&dom_id);
        Some(dom_id)
    }

    /// Clears all `DomNodeId <-> NodeId` bindings while retaining semantic reconciliation indices.
    ///
    /// Call this before reconciling a freshly parsed [`crate::dom::DomDocument`] on a same-URL
    /// reload where arena indices may have shifted.
    pub fn clear_dom_bindings(&mut self) {
        self.dom_to_semantic.clear();
        self.semantic_to_dom.clear();
    }

    /// Returns the persistent [`NodeId`] bound to `dom_id`, if any.
    #[must_use]
    pub fn lookup_dom_node(&self, dom_id: DomNodeId) -> Option<NodeId> {
        self.dom_to_semantic.get(&dom_id).copied()
    }

    /// Returns the [`DomNodeId`] bound to `node_id`, if any.
    #[must_use]
    pub fn lookup_semantic_node(&self, node_id: NodeId) -> Option<DomNodeId> {
        self.semantic_to_dom.get(&node_id).copied()
    }

    fn allocate_id(&mut self) -> NodeId {
        Self::allocate_id_from(&mut self.next_id)
    }

    fn allocate_id_from(next_id: &mut u64) -> NodeId {
        if *next_id == 0 {
            *next_id = 1;
        }
        let id = NodeId(*next_id);
        *next_id = next_id.saturating_add(1);
        id
    }

    fn is_unseeded(&self) -> bool {
        self.by_html_id.is_empty()
            && self.by_test_id.is_empty()
            && self.by_exact_signature.is_empty()
            && self.by_positional_signature.is_empty()
            && self.dom_to_semantic.is_empty()
    }
}
