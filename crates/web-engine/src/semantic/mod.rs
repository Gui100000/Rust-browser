//! AI-native DOM/ARIA semantic graph, canonical [`AriaStates`], quantized bounds hashing,
//! deterministic recursive Merkle [`SemanticDiff`], and token-budgeted [`SemanticGraph::project_compact`]
//! views.

mod aria;
mod diff;
mod extract;
mod registry;

#[cfg(test)]
mod tests;

#[cfg(test)]
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::dom::{MAX_DOM_DEPTH, NodeVisualStyle};

pub use self::aria::{
    AriaLive, AriaRole, AriaStates, BoundingBox, DiffStats, NavigationLink, NodeId,
    VolatilityFilter,
};
pub use self::diff::SemanticDiff;
pub(crate) use self::extract::extract_semantic_graph_with_dom_map_unhashed;
pub use self::extract::{extract_semantic_graph_from_dom, extract_semantic_graph_with_dom_map};
pub use self::registry::NodeIdRegistry;

#[cfg(test)]
thread_local! {
    static REBUILD_HASH_CACHE_CALLS: Cell<usize> = const { Cell::new(0) };
    static STABILITY_HASH_COMPUTE_CALLS: Cell<usize> = const { Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_rebuild_hash_cache_count() {
    REBUILD_HASH_CACHE_CALLS.with(|calls| calls.set(0));
}

#[cfg(test)]
pub(crate) fn rebuild_hash_cache_count() -> usize {
    REBUILD_HASH_CACHE_CALLS.with(Cell::get)
}

#[cfg(test)]
pub(crate) fn reset_stability_hash_compute_count() {
    STABILITY_HASH_COMPUTE_CALLS.with(|calls| calls.set(0));
}

#[cfg(test)]
pub(crate) fn stability_hash_compute_count() -> usize {
    STABILITY_HASH_COMPUTE_CALLS.with(Cell::get)
}

#[cfg(test)]
pub(super) fn record_stability_hash_compute() {
    STABILITY_HASH_COMPUTE_CALLS.with(|calls| calls.set(calls.get().saturating_add(1)));
}

/// Internal read-only view over resolved subtree Merkle hashes, avoiding full-map clones when
/// the cache is warm or only a small dirty ancestor chain needs recomputation.
pub(super) enum SubtreeHashView<'a> {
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

/// Filter & token-budget policy for extracting compact LLM-ready views of a [`SemanticGraph`].
#[derive(Debug, Clone, Default)]
pub struct TokenBudgetFilter {
    /// Approximate token cap (`~4 chars/token`); `None` means unbounded.
    pub max_tokens: Option<usize>,
    /// When `true`, retain only interactive controls and their ancestor path.
    pub interactive_only: bool,
    /// Optional whitelist of ARIA roles to retain.
    pub allowed_roles: Option<Vec<AriaRole>>,
    /// When `false`, strip non-essential attributes to save tokens.
    pub include_attributes: bool,
}

impl TokenBudgetFilter {
    /// Creates a filter capped at `max_tokens` approximate tokens.
    #[must_use]
    pub fn with_max_tokens(max_tokens: usize) -> Self {
        Self {
            max_tokens: Some(max_tokens),
            interactive_only: false,
            allowed_roles: None,
            include_attributes: true,
        }
    }
}

/// Compact semantic node containing ARIA role, text, essential attributes, and children.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticNode {
    /// Stable identifier of this node within its owning [`SemanticGraph`].
    pub id: NodeId,
    /// Canonical [`AriaRole`] inferred from HTML semantics or explicit `role` attributes.
    pub role: AriaRole,
    /// Accessible name, label, or preserved code text of this node.
    pub text: String,
    /// Essential HTML and canonical ARIA attributes retained for agents and accessibility.
    pub attributes: BTreeMap<String, String>,
    /// Ordered child [`NodeId`] references.
    pub children: Vec<NodeId>,
    /// Optional logical layout [`BoundingBox`] for Set-of-Mark visual grounding.
    pub bounds: Option<BoundingBox>,
}

impl SemanticNode {
    /// Creates a new [`SemanticNode`] with empty attributes, no children, and no bounds.
    #[must_use]
    pub fn new(id: NodeId, role: AriaRole, text: impl Into<String>) -> Self {
        Self {
            id,
            role,
            text: text.into(),
            attributes: BTreeMap::new(),
            children: Vec::new(),
            bounds: None,
        }
    }

    /// Attaches a layout [`BoundingBox`] to this node.
    #[must_use]
    pub fn with_bounds(mut self, bounds: BoundingBox) -> Self {
        self.bounds = Some(bounds);
        self
    }

    /// Applies typed [`AriaStates`] to this node's canonical ARIA attributes.
    #[must_use]
    pub fn with_aria_states(mut self, states: &AriaStates) -> Self {
        self.set_aria_states(states);
        self
    }

    /// Extracts typed [`AriaStates`] from this node's role and attributes.
    #[must_use]
    pub fn aria_states(&self) -> AriaStates {
        AriaStates::from_attributes(&self.role, &self.attributes)
    }

    /// Updates this node's canonical ARIA state attributes from `states`, omitting default values.
    pub fn set_aria_states(&mut self, states: &AriaStates) {
        let attrs = &mut self.attributes;
        let tri = |mixed: bool, val: Option<bool>| {
            if mixed {
                Some("mixed".to_owned())
            } else {
                val.map(|v| v.to_string())
            }
        };
        set_opt_attr(
            attrs,
            "aria-checked",
            tri(states.checked_mixed, states.checked),
        );
        attrs.remove("checked");
        set_opt_attr(
            attrs,
            "aria-pressed",
            tri(states.pressed_mixed, states.pressed),
        );
        set_opt_attr(
            attrs,
            "aria-expanded",
            states.expanded.map(|v| v.to_string()),
        );
        set_bool_attr(attrs, "aria-disabled", "disabled", states.disabled);
        set_bool_attr(attrs, "aria-focused", "focused", states.focused);
        set_opt_attr(
            attrs,
            "aria-selected",
            states.selected.map(|v| v.to_string()),
        );
        set_bool_attr(attrs, "aria-required", "required", states.required);
        set_bool_attr(attrs, "aria-hidden", "hidden", states.hidden);
        set_opt_attr(attrs, "aria-level", states.level.map(|lvl| lvl.to_string()));
        set_opt_attr(attrs, "aria-valuenow", states.value.clone());
        if states.value.is_none() {
            attrs.remove("value");
        }
        set_opt_attr(
            attrs,
            "aria-live",
            (!states.live.is_off()).then(|| states.live.as_str().to_owned()),
        );
        let trim_lower = |opt: &Option<String>| {
            opt.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
        };
        set_opt_attr(attrs, "aria-current", trim_lower(&states.current));
        set_opt_attr(attrs, "aria-invalid", trim_lower(&states.invalid));
    }

    /// Returns `true` if this node is marked hidden via ARIA or HTML `hidden` state.
    #[must_use]
    pub fn is_hidden(&self) -> bool {
        aria::is_hidden_from_attributes(&self.attributes)
    }

    /// Estimates the LLM token cost of serializing this node (~4 characters per token).
    #[must_use]
    pub fn estimated_tokens(&self) -> usize {
        let mut chars = 24 + self.text.len() + self.children.len() * 4;
        for (k, v) in &self.attributes {
            chars += k.len() + v.len() + 4;
        }
        chars.div_ceil(4)
    }
}

/// Semantic graph representation with deterministic pure-Rust recursive Merkle subtree hashing.
///
/// Prefer [`SemanticGraph::upsert_node`] and [`SemanticGraph::remove_node`] when mutating nodes so
/// the internal per-node hash cache stays synchronized. After direct mutations to `nodes`, call
/// [`SemanticGraph::rebuild_hash_cache`] to refresh cached hashes.
///
/// # Examples
///
/// ```rust
/// use web_engine::{AriaRole, NodeId, SemanticGraph, SemanticNode};
///
/// let mut v1 = SemanticGraph::new("https://example.org", "Inbox");
/// v1.upsert_node(SemanticNode::new(NodeId(1), AriaRole::Button, "Refresh"));
///
/// let mut v2 = v1.clone();
/// v2.upsert_node(SemanticNode::new(NodeId(1), AriaRole::Button, "Refreshing..."));
///
/// let diff = v1.diff(&v2);
/// assert!(!diff.is_empty());
/// assert_eq!(diff.modified.len(), 1);
/// assert_eq!(diff.modified[0].text, "Refreshing...");
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SemanticGraph {
    /// Active page URL associated with this semantic snapshot.
    pub url: String,
    /// Document title associated with this semantic snapshot.
    pub title: String,
    /// Optional root [`NodeId`] of the extracted semantic tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_id: Option<NodeId>,
    /// Optional [`NodeId`] of the currently focused semantic node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focused_id: Option<NodeId>,
    /// All semantic nodes in deterministic [`NodeId`] order.
    pub nodes: BTreeMap<NodeId, SemanticNode>,
    #[serde(skip)]
    visual_styles: BTreeMap<NodeId, NodeVisualStyle>,
    #[serde(skip)]
    direct_texts: BTreeMap<NodeId, String>,
    #[serde(skip)]
    node_hashes: HashMap<NodeId, u64>,
    #[serde(skip)]
    subtree_hash_cache: HashMap<NodeId, u64>,
    #[serde(skip)]
    parent_links: HashMap<NodeId, NodeId>,
    #[serde(skip)]
    dirty_nodes: BTreeSet<NodeId>,
    #[serde(skip)]
    stability_root_hash_cache: OnceLock<u64>,
}

impl PartialEq for SemanticGraph {
    fn eq(&self, other: &Self) -> bool {
        self.url == other.url
            && self.title == other.title
            && self.root_id == other.root_id
            && self.focused_id == other.focused_id
            && self.nodes == other.nodes
    }
}

impl SemanticGraph {
    /// Creates an empty [`SemanticGraph`] for a page.
    #[must_use]
    pub fn new(url: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            title: title.into(),
            root_id: None,
            focused_id: None,
            nodes: BTreeMap::new(),
            visual_styles: BTreeMap::new(),
            direct_texts: BTreeMap::new(),
            node_hashes: HashMap::new(),
            subtree_hash_cache: HashMap::new(),
            parent_links: HashMap::new(),
            dirty_nodes: BTreeSet::new(),
            stability_root_hash_cache: OnceLock::new(),
        }
    }

    /// Inserts or replaces a semantic node in the graph, updates parent links and its cached
    /// content hash, and marks the node and its ancestor chain dirty for incremental Merkle hashing.
    pub fn upsert_node(&mut self, node: SemanticNode) {
        let id = node.id;
        let hash = Self::node_hash(&node);
        if let Some(old) = self.nodes.get(&id) {
            for &old_child in &old.children {
                if self.parent_links.get(&old_child) == Some(&id) {
                    self.parent_links.remove(&old_child);
                }
            }
        }
        for &child_id in &node.children {
            self.parent_links.insert(child_id, id);
        }
        self.nodes.insert(id, node);
        self.node_hashes.insert(id, hash);
        self.stability_root_hash_cache = OnceLock::new();
        self.mark_dirty(id);
    }

    /// Returns the extracted [`NodeVisualStyle`] for `id`, if visual style metadata was recorded.
    #[must_use]
    pub fn visual_style(&self, id: NodeId) -> Option<&NodeVisualStyle> {
        self.visual_styles.get(&id)
    }

    /// Associates a [`NodeVisualStyle`] with `id` for CSS-styled vector/software rendering.
    pub fn set_visual_style(&mut self, id: NodeId, style: NodeVisualStyle) {
        self.visual_styles.insert(id, style);
    }

    /// Returns the direct text owned by element `id` (excluding descendant element text), if recorded.
    #[must_use]
    pub fn direct_text(&self, id: NodeId) -> Option<&str> {
        self.direct_texts.get(&id).map(String::as_str)
    }

    /// Records the direct text owned by element `id` without altering [`SemanticNode::text`],
    /// JSON serialization, equality, or Merkle hashing.
    pub fn set_direct_text(&mut self, id: NodeId, text: impl Into<String>) {
        self.direct_texts.insert(id, text.into());
    }

    /// Removes a semantic node from the graph, prunes its reference from its parent's children,
    /// clears matching `root_id`/`focused_id` pointers, invalidates cached content hashes, and
    /// marks its former parent chain dirty.
    pub fn remove_node(&mut self, id: NodeId) -> Option<SemanticNode> {
        let parent = self.parent_links.remove(&id);
        self.visual_styles.remove(&id);
        self.direct_texts.remove(&id);
        self.node_hashes.remove(&id);
        self.subtree_hash_cache.remove(&id);
        self.dirty_nodes.remove(&id);
        self.stability_root_hash_cache = OnceLock::new();
        if self.root_id == Some(id) {
            self.root_id = None;
        }
        if self.focused_id == Some(id) {
            self.focused_id = None;
        }
        let removed = self.nodes.remove(&id);
        if let Some(ref node) = removed {
            for &child_id in &node.children {
                if self.parent_links.get(&child_id) == Some(&id) {
                    self.parent_links.remove(&child_id);
                }
            }
        }
        if let Some(parent_id) = parent {
            self.node_hashes.remove(&parent_id);
            let remaining_nodes = self.nodes.len();
            if let Some(parent_node) = self.nodes.get_mut(&parent_id) {
                parent_node.children.retain(|&cid| cid != id);
                if self.node_hashes.len() + 1 == remaining_nodes {
                    let parent_hash = Self::node_hash(parent_node);
                    self.node_hashes.insert(parent_id, parent_hash);
                }
            }
            self.mark_dirty(parent_id);
        }
        removed
    }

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

    /// Returns the parent [`NodeId`] of `id` from the maintained parent index, if known.
    #[must_use]
    pub fn parent_of(&self, id: NodeId) -> Option<NodeId> {
        self.parent_links.get(&id).copied()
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
        REBUILD_HASH_CACHE_CALLS.with(|calls| calls.set(calls.get().saturating_add(1)));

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

    /// Reconciles `next`'s [`NodeId`] values against `self` using [`NodeIdRegistry`] so unchanged
    /// and updated nodes preserve stable identifiers across re-extractions.
    #[must_use]
    pub fn reconcile_node_ids(&self, next: &Self) -> Self {
        let mut registry = NodeIdRegistry::from_graph(self);
        registry.reconcile_graph(next)
    }

    #[inline]
    fn cached_node_hash(&self, id: NodeId, node: &SemanticNode) -> u64 {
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

    /// Returns a map from child [`NodeId`] to its parent [`NodeId`].
    #[must_use]
    pub fn parent_map(&self) -> BTreeMap<NodeId, NodeId> {
        let mut parents = BTreeMap::new();
        for (parent_id, node) in &self.nodes {
            for &child_id in &node.children {
                parents.insert(child_id, *parent_id);
            }
        }
        parents
    }

    /// Extracts all navigation links (`role == Link` with an `href` attribute).
    #[must_use]
    pub fn navigation_links(&self) -> Vec<NavigationLink> {
        self.nodes
            .values()
            .filter_map(|node| {
                let href = node.attributes.get("href")?;
                if node.role == AriaRole::Link || !href.is_empty() {
                    Some(NavigationLink {
                        node_id: node.id,
                        href: href.clone(),
                        text: node.text.clone(),
                        rel: node.attributes.get("rel").cloned(),
                    })
                } else {
                    None
                }
            })
            .collect()
    }

    /// Estimates the total LLM token cost of this full semantic graph.
    #[must_use]
    pub fn estimated_tokens(&self) -> usize {
        let header = (self.url.len() + self.title.len() + 16).div_ceil(4);
        header
            + self
                .nodes
                .values()
                .map(SemanticNode::estimated_tokens)
                .sum::<usize>()
    }

    /// Produces a filtered / token-budgeted view of this [`SemanticGraph`] for LLM consumption.
    #[must_use]
    pub fn filtered_view(&self, filter: &TokenBudgetFilter) -> Self {
        let mut view = Self::new(self.url.clone(), self.title.clone());
        let mut used_tokens = (self.url.len() + self.title.len() + 16).div_ceil(4);
        let fallback_parents = self.parent_links.is_empty().then(|| self.parent_map());
        let parent_of = |id: NodeId| {
            self.parent_of(id)
                .or_else(|| fallback_parents.as_ref().and_then(|m| m.get(&id).copied()))
        };

        let mut matched_ids = Vec::new();
        for (&id, node) in &self.nodes {
            if filter.interactive_only && !node.role.is_interactive() {
                continue;
            }
            if let Some(ref allowed) = filter.allowed_roles
                && !allowed.contains(&node.role)
            {
                continue;
            }
            matched_ids.push(id);
        }

        for matched_id in matched_ids {
            let mut chain = Vec::new();
            let mut visited = HashSet::new();
            let mut cursor = Some(matched_id);
            while let Some(curr) = cursor {
                if chain.len() > MAX_DOM_DEPTH
                    || !visited.insert(curr)
                    || !self.nodes.contains_key(&curr)
                {
                    break;
                }
                chain.push(curr);
                if self.root_id == Some(curr) {
                    break;
                }
                cursor = parent_of(curr);
            }

            let mut pending: Vec<(NodeId, SemanticNode)> = Vec::new();
            let mut chain_cost = 0usize;
            for cid in chain.into_iter().rev() {
                if view.nodes.contains_key(&cid) {
                    continue;
                }
                if let Some(node) = self.nodes.get(&cid) {
                    let mut cloned = node.clone();
                    if !filter.include_attributes {
                        cloned.attributes.clear();
                    }
                    chain_cost = chain_cost.saturating_add(cloned.estimated_tokens());
                    pending.push((cid, cloned));
                }
            }

            if let Some(budget) = filter.max_tokens
                && used_tokens.saturating_add(chain_cost) > budget
                && !view.nodes.is_empty()
            {
                continue;
            }

            used_tokens = used_tokens.saturating_add(chain_cost);
            for (cid, cloned) in pending {
                view.nodes.insert(cid, cloned);
                if let Some(&style) = self.visual_styles.get(&cid) {
                    view.visual_styles.insert(cid, style);
                }
            }
        }

        // Prune child pointers to nodes excluded by the filter/budget.
        let retained: BTreeSet<NodeId> = view.nodes.keys().copied().collect();
        for node in view.nodes.values_mut() {
            node.children.retain(|cid| retained.contains(cid));
        }
        view.root_id = self.root_id.filter(|id| retained.contains(id));
        view.focused_id = self.focused_id.filter(|id| retained.contains(id));
        view.rebuild_hash_cache();
        view
    }

    /// Projects a compact, token-budgeted [`SemanticGraph`] by omitting hidden nodes, stripping
    /// default ARIA attributes, and pruning low-priority non-interactive subtrees when over
    /// `budget_tokens`.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use web_engine::{AriaRole, AriaStates, NodeId, SemanticGraph, SemanticNode};
    ///
    /// let mut graph = SemanticGraph::new("https://example.org", "Checkout");
    /// graph.upsert_node(SemanticNode::new(NodeId(1), AriaRole::Button, "Pay Now"));
    /// graph.upsert_node(
    ///     SemanticNode::new(NodeId(2), AriaRole::Generic, "Hidden helper")
    ///         .with_aria_states(&AriaStates { hidden: true, ..AriaStates::default() }),
    /// );
    ///
    /// let compact = graph.project_compact(256);
    /// assert!(compact.nodes.contains_key(&NodeId(1)));
    /// assert!(!compact.nodes.contains_key(&NodeId(2)));
    /// ```
    #[must_use]
    pub fn project_compact(&self, budget_tokens: usize) -> Self {
        let mut view = Self::new(self.url.clone(), self.title.clone());
        if budget_tokens == 0 {
            return view;
        }

        let header_tokens = (self.url.len() + self.title.len() + 16).div_ceil(4);
        let mut used_tokens = header_tokens;

        // Rank visible nodes by semantic priority so interactive controls, live regions, and
        // landmarks are retained before low-priority static/generic subtrees.
        let mut candidates: Vec<(u8, NodeId, SemanticNode)> = self
            .nodes
            .values()
            .filter(|node| !node.is_hidden())
            .map(|node| {
                let states = node.aria_states();
                let is_focused = self.focused_id == Some(node.id) || states.focused;
                let priority = if node.role == AriaRole::Document {
                    0
                } else if is_focused || node.role.is_live_region() || !states.live.is_off() {
                    1
                } else if node.role.is_interactive() {
                    2
                } else if node.role == AriaRole::Heading
                    || node.role == AriaRole::Dialog
                    || node.role.is_landmark()
                {
                    3
                } else if node.role != AriaRole::Generic {
                    4
                } else {
                    5
                };
                let mut compact_node = node.clone();
                strip_default_aria_attrs(&mut compact_node.attributes);
                (priority, node.id, compact_node)
            })
            .collect();

        candidates.sort_by_key(|(priority, id, _)| (*priority, *id));

        for (_, id, node) in candidates {
            let cost = node.estimated_tokens();
            if used_tokens.saturating_add(cost) > budget_tokens {
                continue;
            }
            used_tokens += cost;
            view.nodes.insert(id, node);
            if let Some(&style) = self.visual_styles.get(&id) {
                view.visual_styles.insert(id, style);
            }
        }

        let retained: BTreeSet<NodeId> = view.nodes.keys().copied().collect();
        for node in view.nodes.values_mut() {
            node.children.retain(|cid| retained.contains(cid));
        }
        view.root_id = self.root_id.filter(|id| retained.contains(id));
        view.focused_id = self.focused_id.filter(|id| retained.contains(id));
        view.rebuild_hash_cache();
        view
    }
}

fn set_opt_attr(attrs: &mut BTreeMap<String, String>, key: &str, value: Option<String>) {
    if let Some(v) = value {
        attrs.insert(key.to_owned(), v);
    } else {
        attrs.remove(key);
    }
}

fn set_bool_attr(attrs: &mut BTreeMap<String, String>, aria_key: &str, html_key: &str, set: bool) {
    if set {
        attrs.insert(aria_key.to_owned(), "true".to_owned());
    } else {
        attrs.remove(aria_key);
        attrs.remove(html_key);
    }
}

fn strip_default_aria_attrs(attrs: &mut BTreeMap<String, String>) {
    attrs.retain(|k, v| {
        let lower = v.trim().to_ascii_lowercase();
        !matches!(
            (k.as_str(), lower.as_str()),
            ("aria-disabled", "false")
                | ("aria-focused", "false")
                | ("aria-required", "false")
                | ("aria-hidden", "false")
                | ("aria-live", "off")
        )
    });
}

fn quantize_px(v: f32) -> i32 {
    if !v.is_finite() {
        return 0;
    }
    v.round().clamp(i32::MIN as f32, i32::MAX as f32) as i32
}

#[inline]
fn mix_opt_bool(hash: &mut u64, value: Option<bool>) {
    let tag = match value {
        None => 0u8,
        Some(false) => 1u8,
        Some(true) => 2u8,
    };
    fnv_mix(hash, &[tag]);
}

#[inline]
fn fnv_mix(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
}
