use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};

use crate::dom::DomNodeId;

use super::{NodeId, SemanticGraph, SemanticNode};

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExactSignature {
    parent: Option<NodeId>,
    role: &'static str,
    text: String,
    sibling_index: usize,
}

trait ExactSignatureKey {
    fn key(&self) -> (Option<NodeId>, &'static str, &str, usize);
}

impl ExactSignatureKey for ExactSignature {
    #[inline]
    fn key(&self) -> (Option<NodeId>, &'static str, &str, usize) {
        (
            self.parent,
            self.role,
            self.text.as_str(),
            self.sibling_index,
        )
    }
}

impl ExactSignatureKey for (Option<NodeId>, &'static str, &str, usize) {
    #[inline]
    fn key(&self) -> (Option<NodeId>, &'static str, &str, usize) {
        *self
    }
}

impl<'a> Borrow<dyn ExactSignatureKey + 'a> for ExactSignature {
    #[inline]
    fn borrow(&self) -> &(dyn ExactSignatureKey + 'a) {
        self
    }
}

impl Hash for ExactSignature {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

impl PartialEq for dyn ExactSignatureKey + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for dyn ExactSignatureKey + '_ {}

impl Hash for dyn ExactSignatureKey + '_ {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NamedSignature {
    parent: Option<NodeId>,
    role: &'static str,
    text: String,
}

trait NamedSignatureKey {
    fn key(&self) -> (Option<NodeId>, &'static str, &str);
}

impl NamedSignatureKey for NamedSignature {
    #[inline]
    fn key(&self) -> (Option<NodeId>, &'static str, &str) {
        (self.parent, self.role, self.text.as_str())
    }
}

impl NamedSignatureKey for (Option<NodeId>, &'static str, &str) {
    #[inline]
    fn key(&self) -> (Option<NodeId>, &'static str, &str) {
        *self
    }
}

impl<'a> Borrow<dyn NamedSignatureKey + 'a> for NamedSignature {
    #[inline]
    fn borrow(&self) -> &(dyn NamedSignatureKey + 'a) {
        self
    }
}

impl Hash for NamedSignature {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

impl PartialEq for dyn NamedSignatureKey + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for dyn NamedSignatureKey + '_ {}

impl Hash for dyn NamedSignatureKey + '_ {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

struct ReconciliationPlan {
    mapping: HashMap<NodeId, NodeId>,
    parents: HashMap<NodeId, NodeId>,
    sibling_indices: HashMap<NodeId, usize>,
}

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

    fn reset_semantic_indices(&mut self, expected_nodes: usize) {
        self.by_html_id.clear();
        self.by_test_id.clear();
        self.by_exact_signature.clear();
        self.by_named_signature.clear();
        self.by_positional_signature.clear();
        self.by_exact_signature.reserve(expected_nodes);
        self.by_named_signature.reserve(expected_nodes);
        self.by_positional_signature.reserve(expected_nodes);
    }

    fn insert_node_into_indices(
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

    fn index_graph(&mut self, graph: &SemanticGraph) {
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

    fn compute_reconciliation_plan(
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

    fn compute_reconciliation_plan_with_next_id(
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

    /// Reconciles a freshly extracted [`SemanticGraph`] against previously seen identities,
    /// returning a remapped graph with stable [`NodeId`] values and updating this registry.
    #[must_use]
    pub fn reconcile_graph(&mut self, extracted: &SemanticGraph) -> SemanticGraph {
        let empty_dom_map = BTreeMap::new();
        self.reconcile_graph_with_dom_map(extracted, &empty_dom_map)
    }

    /// Owning counterpart to [`Self::reconcile_graph`] that moves [`SemanticNode`] values into the
    /// reconciled [`SemanticGraph`] without cloning them.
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

    /// Owning counterpart to [`Self::reconcile_graph_with_dom_map`] that moves [`SemanticNode`]
    /// values and updates registry indices in a single pass without cloning nodes.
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
