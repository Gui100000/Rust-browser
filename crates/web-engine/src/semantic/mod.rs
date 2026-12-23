//! AI-native DOM/ARIA semantic graph, canonical [`AriaStates`], quantized bounds hashing,
//! deterministic recursive Merkle [`SemanticDiff`], and token-budgeted [`SemanticGraph::project_compact`]
//! views.

mod aria;
mod diff;
mod extract;
mod find;
mod hash_cache;
mod projection;
mod registry;

#[cfg(test)]
mod tests;

#[cfg(test)]
use std::cell::Cell;
#[cfg(test)]
use std::collections::HashSet;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

use serde::{Deserialize, Deserializer, Serialize};

use crate::dom::NodeVisualStyle;

pub use self::aria::{
    AriaLive, AriaRole, AriaStates, BoundingBox, DiffStats, NavigationLink, NodeId,
    VolatilityFilter,
};
pub use self::diff::SemanticDiff;
pub(crate) use self::extract::extract_semantic_graph_with_dom_map_unhashed;
pub use self::extract::{extract_semantic_graph_from_dom, extract_semantic_graph_with_dom_map};
pub use self::find::{
    FindInPageMatch, FindInPageOptions, FindInPageResult, MAX_FIND_MATCHES, MAX_FIND_QUERY_CHARS,
    sanitize_find_query,
};
pub(super) use self::hash_cache::SubtreeHashView;
use self::hash_cache::{fnv_mix, mix_opt_bool, quantize_px};
pub use self::projection::TokenBudgetFilter;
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
pub(super) fn record_rebuild_hash_cache() {
    REBUILD_HASH_CACHE_CALLS.with(|calls| calls.set(calls.get().saturating_add(1)));
}

#[cfg(test)]
pub(super) fn record_stability_hash_compute() {
    STABILITY_HASH_COMPUTE_CALLS.with(|calls| calls.set(calls.get().saturating_add(1)));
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
        states.apply_to_attributes(&mut self.attributes);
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
#[derive(Debug, Clone, Serialize, Default)]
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

#[derive(Deserialize)]
struct SemanticGraphRaw {
    url: String,
    title: String,
    #[serde(default)]
    root_id: Option<NodeId>,
    #[serde(default)]
    focused_id: Option<NodeId>,
    nodes: BTreeMap<NodeId, SemanticNode>,
}

impl<'de> Deserialize<'de> for SemanticGraph {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = SemanticGraphRaw::deserialize(deserializer)?;
        let mut graph = Self {
            url: raw.url,
            title: raw.title,
            root_id: raw.root_id,
            focused_id: raw.focused_id,
            nodes: raw.nodes,
            visual_styles: BTreeMap::new(),
            direct_texts: BTreeMap::new(),
            node_hashes: HashMap::new(),
            subtree_hash_cache: HashMap::new(),
            parent_links: HashMap::new(),
            dirty_nodes: BTreeSet::new(),
            stability_root_hash_cache: OnceLock::new(),
        };
        graph.rebuild_parent_links();
        Ok(graph)
    }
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

    /// Returns the parent [`NodeId`] of `id` from the maintained parent index, if known.
    #[must_use]
    pub fn parent_of(&self, id: NodeId) -> Option<NodeId> {
        self.parent_links.get(&id).copied()
    }

    fn rebuild_parent_links(&mut self) {
        self.parent_links.clear();
        if self.nodes.is_empty() {
            return;
        }
        self.parent_links.reserve(self.nodes.len());
        for (&id, node) in &self.nodes {
            for &child_id in &node.children {
                if child_id != id && self.nodes.contains_key(&child_id) {
                    self.parent_links.entry(child_id).or_insert(id);
                }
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
}
