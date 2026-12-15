use std::collections::{BTreeMap, HashSet};

use crate::dom::DomNodeId;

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
    dom_to_semantic: BTreeMap<DomNodeId, NodeId>,
    by_html_id: BTreeMap<String, NodeId>,
    by_test_id: BTreeMap<String, NodeId>,
    by_exact_signature: BTreeMap<(Option<NodeId>, &'static str, String, usize), NodeId>,
    by_named_signature: BTreeMap<(Option<NodeId>, &'static str, String), Vec<NodeId>>,
    by_positional_signature: BTreeMap<(Option<NodeId>, &'static str, usize), NodeId>,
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

    /// Binds a [`DomNodeId`] handle to a persistent [`NodeId`], allocating a new monotonic ID if unseen.
    pub fn bind_dom_node(&mut self, dom_id: DomNodeId) -> NodeId {
        if let Some(&existing) = self.dom_to_semantic.get(&dom_id) {
            return existing;
        }
        let assigned = self.allocate_id();
        self.dom_to_semantic.insert(dom_id, assigned);
        assigned
    }

    /// Returns the persistent [`NodeId`] bound to `dom_id`, if any.
    #[must_use]
    pub fn lookup_dom_node(&self, dom_id: DomNodeId) -> Option<NodeId> {
        self.dom_to_semantic.get(&dom_id).copied()
    }

    fn allocate_id(&mut self) -> NodeId {
        if self.next_id == 0 {
            self.next_id = 1;
        }
        let id = NodeId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn index_graph(&mut self, graph: &SemanticGraph) {
        self.by_html_id.clear();
        self.by_test_id.clear();
        self.by_exact_signature.clear();
        self.by_named_signature.clear();
        self.by_positional_signature.clear();

        let parents = graph.parent_map();
        let mut sibling_indices = BTreeMap::new();
        for node in graph.nodes.values() {
            for (idx, &child_id) in node.children.iter().enumerate() {
                sibling_indices.insert(child_id, idx);
            }
        }

        for (&id, node) in &graph.nodes {
            if id.0 >= self.next_id {
                self.next_id = id.0.saturating_add(1);
            }
            if let Some(html_id) = node.attributes.get("id").filter(|s| !s.trim().is_empty()) {
                self.by_html_id.entry(html_id.clone()).or_insert(id);
            }
            if let Some(test_id) = node
                .attributes
                .get("data-testid")
                .filter(|s| !s.trim().is_empty())
            {
                self.by_test_id.entry(test_id.clone()).or_insert(id);
            }
            let parent_id = parents.get(&id).copied();
            let sib_idx = sibling_indices.get(&id).copied().unwrap_or(0);
            let role_key = node.role.as_str();
            self.by_exact_signature
                .entry((parent_id, role_key, node.text.clone(), sib_idx))
                .or_insert(id);
            if !node.text.is_empty() {
                self.by_named_signature
                    .entry((parent_id, role_key, node.text.clone()))
                    .or_default()
                    .push(id);
            }
            self.by_positional_signature
                .entry((parent_id, role_key, sib_idx))
                .or_insert(id);
        }
    }

    /// Reconciles a freshly extracted [`SemanticGraph`] against previously seen identities,
    /// returning a remapped graph with stable [`NodeId`] values and updating this registry.
    #[must_use]
    pub fn reconcile_graph(&mut self, extracted: &SemanticGraph) -> SemanticGraph {
        if self.by_html_id.is_empty()
            && self.by_test_id.is_empty()
            && self.by_exact_signature.is_empty()
            && self.by_positional_signature.is_empty()
        {
            self.index_graph(extracted);
            return extracted.clone();
        }

        let parents = extracted.parent_map();
        let mut sibling_indices = BTreeMap::new();
        for node in extracted.nodes.values() {
            for (idx, &child_id) in node.children.iter().enumerate() {
                sibling_indices.insert(child_id, idx);
            }
        }

        // Compute topological top-down order so parent IDs are resolved before their children.
        let mut ordered_ids = Vec::with_capacity(extracted.nodes.len());
        let mut visited = HashSet::with_capacity(extracted.nodes.len());
        let mut queue = Vec::new();
        if let Some(root) = extracted.root_id
            && extracted.nodes.contains_key(&root)
        {
            queue.push(root);
        }
        for &id in extracted.nodes.keys() {
            if !parents.contains_key(&id) && !queue.contains(&id) {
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
            ordered_ids.push(id);
            if let Some(node) = extracted.nodes.get(&id) {
                for &child_id in &node.children {
                    if extracted.nodes.contains_key(&child_id) && !visited.contains(&child_id) {
                        queue.push(child_id);
                    }
                }
            }
        }
        for &id in extracted.nodes.keys() {
            if visited.insert(id) {
                ordered_ids.push(id);
            }
        }

        let mut mapping: BTreeMap<NodeId, NodeId> = BTreeMap::new();
        let mut claimed: HashSet<NodeId> = HashSet::with_capacity(extracted.nodes.len());

        // Pass 1: Match by stable HTML `id`.
        for &old_id in &ordered_ids {
            if let Some(node) = extracted.nodes.get(&old_id)
                && let Some(html_id) = node.attributes.get("id").filter(|s| !s.trim().is_empty())
                && let Some(&prev_id) = self.by_html_id.get(html_id)
                && claimed.insert(prev_id)
            {
                mapping.insert(old_id, prev_id);
            }
        }

        // Pass 2: Match by `data-testid`.
        for &old_id in &ordered_ids {
            if mapping.contains_key(&old_id) {
                continue;
            }
            if let Some(node) = extracted.nodes.get(&old_id)
                && let Some(test_id) = node
                    .attributes
                    .get("data-testid")
                    .filter(|s| !s.trim().is_empty())
                && let Some(&prev_id) = self.by_test_id.get(test_id)
                && claimed.insert(prev_id)
            {
                mapping.insert(old_id, prev_id);
            }
        }

        // Pass 3: Match by exact `(parent_id, role, text, sibling_index)`.
        for &old_id in &ordered_ids {
            if mapping.contains_key(&old_id) {
                continue;
            }
            if let Some(node) = extracted.nodes.get(&old_id) {
                let mapped_parent = parents.get(&old_id).and_then(|p| mapping.get(p).copied());
                let sib_idx = sibling_indices.get(&old_id).copied().unwrap_or(0);
                let key = (
                    mapped_parent,
                    node.role.as_str(),
                    node.text.clone(),
                    sib_idx,
                );
                if let Some(&prev_id) = self.by_exact_signature.get(&key)
                    && claimed.insert(prev_id)
                {
                    mapping.insert(old_id, prev_id);
                }
            }
        }

        // Pass 4: Match by `(parent_id, role, text)` for non-empty accessible names (handles sibling insertions).
        for &old_id in &ordered_ids {
            if mapping.contains_key(&old_id) {
                continue;
            }
            if let Some(node) = extracted.nodes.get(&old_id) {
                if node.text.is_empty() {
                    continue;
                }
                let mapped_parent = parents.get(&old_id).and_then(|p| mapping.get(p).copied());
                let key = (mapped_parent, node.role.as_str(), node.text.clone());
                if let Some(candidates) = self.by_named_signature.get(&key)
                    && let Some(&prev_id) = candidates.iter().find(|id| !claimed.contains(id))
                {
                    claimed.insert(prev_id);
                    mapping.insert(old_id, prev_id);
                }
            }
        }

        // Pass 5: Match by `(parent_id, role, sibling_index)` (handles in-place text/label updates)
        // or allocate a fresh monotonic `NodeId`.
        for &old_id in &ordered_ids {
            if mapping.contains_key(&old_id) {
                continue;
            }
            let assigned = if let Some(node) = extracted.nodes.get(&old_id) {
                let mapped_parent = parents.get(&old_id).and_then(|p| mapping.get(p).copied());
                let sib_idx = sibling_indices.get(&old_id).copied().unwrap_or(0);
                let key = (mapped_parent, node.role.as_str(), sib_idx);
                if let Some(&prev_id) = self.by_positional_signature.get(&key) {
                    if claimed.insert(prev_id) {
                        prev_id
                    } else {
                        self.allocate_id()
                    }
                } else {
                    self.allocate_id()
                }
            } else {
                self.allocate_id()
            };
            claimed.insert(assigned);
            mapping.insert(old_id, assigned);
        }

        let mut reconciled = SemanticGraph::new(extracted.url.clone(), extracted.title.clone());
        reconciled.root_id = extracted.root_id.and_then(|id| mapping.get(&id).copied());
        reconciled.focused_id = extracted
            .focused_id
            .and_then(|id| mapping.get(&id).copied());

        for (&old_id, node) in &extracted.nodes {
            let new_id = mapping[&old_id];
            let mut remapped = node.clone();
            remapped.id = new_id;
            remapped.children = node
                .children
                .iter()
                .filter_map(|cid| mapping.get(cid).copied())
                .collect();
            reconciled.nodes.insert(new_id, remapped);
            if let Some(&style) = extracted.visual_style(old_id) {
                reconciled.set_visual_style(new_id, style);
            }
        }
        reconciled.rebuild_hash_cache();
        self.index_graph(&reconciled);
        reconciled
    }
}
