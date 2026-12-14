use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};

use crate::dom::{DomDocument, DomNodeData, DomNodeId, ElementData, MAX_DOM_DEPTH};
use crate::layout::LayoutBoundsMap;

/// Stable semantic node identifier within a [`SemanticGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub u64);

/// Compact ARIA / semantic role for AI-native DOM representation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AriaRole {
    Document,
    Heading,
    Paragraph,
    Link,
    Button,
    TextBox,
    CodeBlock,
    Image,
    Navigation,
    Region,
    #[default]
    Generic,
    List,
    ListItem,
    Checkbox,
    Radio,
    ComboBox,
    Table,
    Form,
    Main,
    Banner,
    ContentInfo,
    Article,
    Dialog,
    Tab,
    TabList,
}

impl AriaRole {
    /// Returns the exact static variant name of this role for zero-allocation hashing and display.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Document => "Document",
            Self::Heading => "Heading",
            Self::Paragraph => "Paragraph",
            Self::Link => "Link",
            Self::Button => "Button",
            Self::TextBox => "TextBox",
            Self::CodeBlock => "CodeBlock",
            Self::Image => "Image",
            Self::Navigation => "Navigation",
            Self::Region => "Region",
            Self::Generic => "Generic",
            Self::List => "List",
            Self::ListItem => "ListItem",
            Self::Checkbox => "Checkbox",
            Self::Radio => "Radio",
            Self::ComboBox => "ComboBox",
            Self::Table => "Table",
            Self::Form => "Form",
            Self::Main => "Main",
            Self::Banner => "Banner",
            Self::ContentInfo => "ContentInfo",
            Self::Article => "Article",
            Self::Dialog => "Dialog",
            Self::Tab => "Tab",
            Self::TabList => "TabList",
        }
    }

    /// Returns the static ASCII byte representation of this role for zero-allocation hashing.
    #[must_use]
    pub const fn as_hash_bytes(&self) -> &'static [u8] {
        self.as_str().as_bytes()
    }

    /// Returns `true` if this role represents an interactive UI control for Set-of-Mark grounding.
    #[must_use]
    pub const fn is_interactive(&self) -> bool {
        matches!(
            self,
            Self::Button
                | Self::Link
                | Self::TextBox
                | Self::Checkbox
                | Self::Radio
                | Self::ComboBox
                | Self::Tab
        )
    }

    /// Parses an explicit ARIA `role="..."` attribute value.
    #[must_use]
    pub fn from_aria_attr(role: &str) -> Option<Self> {
        match role.trim().to_ascii_lowercase().as_str() {
            "document" => Some(Self::Document),
            "heading" => Some(Self::Heading),
            "paragraph" => Some(Self::Paragraph),
            "link" => Some(Self::Link),
            "button" => Some(Self::Button),
            "textbox" | "searchbox" => Some(Self::TextBox),
            "code" => Some(Self::CodeBlock),
            "img" | "image" => Some(Self::Image),
            "navigation" => Some(Self::Navigation),
            "region" => Some(Self::Region),
            "list" => Some(Self::List),
            "listitem" => Some(Self::ListItem),
            "checkbox" | "switch" => Some(Self::Checkbox),
            "radio" => Some(Self::Radio),
            "combobox" | "listbox" => Some(Self::ComboBox),
            "table" | "grid" => Some(Self::Table),
            "form" => Some(Self::Form),
            "main" => Some(Self::Main),
            "banner" => Some(Self::Banner),
            "contentinfo" => Some(Self::ContentInfo),
            "article" => Some(Self::Article),
            "dialog" | "alertdialog" => Some(Self::Dialog),
            "tab" => Some(Self::Tab),
            "tablist" => Some(Self::TabList),
            "generic" | "presentation" | "none" => Some(Self::Generic),
            _ => None,
        }
    }

    /// Infers the implicit HTML5 ARIA role from an element's tag name and attributes.
    #[must_use]
    pub fn from_html_element(el: &ElementData) -> Self {
        if let Some(explicit) = el.attr("role").and_then(Self::from_aria_attr) {
            return explicit;
        }
        match el.tag_name.as_str() {
            "body" | "html" => Self::Document,
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => Self::Heading,
            "p" => Self::Paragraph,
            "a" if el.attr("href").is_some() => Self::Link,
            "button" => Self::Button,
            "input" => match el
                .attr("type")
                .unwrap_or("text")
                .to_ascii_lowercase()
                .as_str()
            {
                "button" | "submit" | "reset" => Self::Button,
                "checkbox" => Self::Checkbox,
                "radio" => Self::Radio,
                _ => Self::TextBox,
            },
            "textarea" => Self::TextBox,
            "select" => Self::ComboBox,
            "pre" | "code" => Self::CodeBlock,
            "img" => Self::Image,
            "nav" => Self::Navigation,
            "section" | "aside" => Self::Region,
            "ul" | "ol" => Self::List,
            "li" => Self::ListItem,
            "table" => Self::Table,
            "form" => Self::Form,
            "main" => Self::Main,
            "header" => Self::Banner,
            "footer" => Self::ContentInfo,
            "article" => Self::Article,
            "dialog" => Self::Dialog,
            _ => Self::Generic,
        }
    }
}

/// Logical layout bounding box used for Set-of-Mark visual grounding.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BoundingBox {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

/// Extracted navigation hyperlink from a [`SemanticGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavigationLink {
    pub node_id: NodeId,
    pub href: String,
    pub text: String,
    pub rel: Option<String>,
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
    pub id: NodeId,
    pub role: AriaRole,
    pub text: String,
    pub attributes: BTreeMap<String, String>,
    pub children: Vec<NodeId>,
    pub bounds: Option<BoundingBox>,
}

impl SemanticNode {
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

/// Incremental diff between two [`SemanticGraph`] snapshots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticDiff {
    pub previous_root_hash: u64,
    pub current_root_hash: u64,
    pub added: Vec<SemanticNode>,
    pub removed: Vec<NodeId>,
    pub modified: Vec<SemanticNode>,
}

impl SemanticDiff {
    /// Returns `true` when no semantic nodes changed between snapshots.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
    }

    /// Estimates the serialized token count of this incremental diff.
    #[must_use]
    pub fn estimated_tokens(&self) -> usize {
        let added_tokens: usize = self.added.iter().map(SemanticNode::estimated_tokens).sum();
        let mod_tokens: usize = self
            .modified
            .iter()
            .map(SemanticNode::estimated_tokens)
            .sum();
        let rem_tokens = self.removed.len() * 2;
        8 + added_tokens + mod_tokens + rem_tokens
    }

    /// Computes percentage token reduction compared to transmitting the full `current_graph`.
    #[must_use]
    pub fn estimated_token_reduction_pct(&self, current_graph: &SemanticGraph) -> f32 {
        let full = current_graph.estimated_tokens();
        if full == 0 {
            return 0.0;
        }
        let diff_tokens = self.estimated_tokens();
        if diff_tokens >= full {
            return 0.0;
        }
        ((full - diff_tokens) as f32 / full as f32) * 100.0
    }
}

/// Semantic graph representation with deterministic pure-Rust recursive Merkle subtree hashing.
///
/// Prefer [`SemanticGraph::upsert_node`] and [`SemanticGraph::remove_node`] when mutating nodes so
/// the internal per-node hash cache stays synchronized. After direct mutations to `nodes`, call
/// [`SemanticGraph::rebuild_hash_cache`] to refresh cached hashes.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SemanticGraph {
    pub url: String,
    pub title: String,
    pub nodes: BTreeMap<NodeId, SemanticNode>,
    #[serde(skip)]
    node_hashes: BTreeMap<NodeId, u64>,
}

impl PartialEq for SemanticGraph {
    fn eq(&self, other: &Self) -> bool {
        self.url == other.url && self.title == other.title && self.nodes == other.nodes
    }
}

impl SemanticGraph {
    /// Creates an empty [`SemanticGraph`] for a page.
    #[must_use]
    pub fn new(url: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            title: title.into(),
            nodes: BTreeMap::new(),
            node_hashes: BTreeMap::new(),
        }
    }

    /// Inserts or replaces a semantic node in the graph and updates its cached content hash.
    pub fn upsert_node(&mut self, node: SemanticNode) {
        let id = node.id;
        let hash = Self::node_hash(&node);
        self.nodes.insert(id, node);
        self.node_hashes.insert(id, hash);
    }

    /// Removes a semantic node from the graph and invalidates its cached content hash.
    pub fn remove_node(&mut self, id: NodeId) -> Option<SemanticNode> {
        self.node_hashes.remove(&id);
        self.nodes.remove(&id)
    }

    /// Recomputes the internal per-node hash cache from `self.nodes`.
    pub fn rebuild_hash_cache(&mut self) {
        self.node_hashes = self
            .nodes
            .iter()
            .map(|(&id, node)| (id, Self::node_hash(node)))
            .collect();
    }

    #[inline]
    fn cached_node_hash(&self, id: NodeId, node: &SemanticNode) -> u64 {
        if self.node_hashes.len() == self.nodes.len() {
            if let Some(&hash) = self.node_hashes.get(&id) {
                return hash;
            }
        }
        Self::node_hash(node)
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

    /// Computes a deterministic pure-Rust FNV-1a 64-bit hash for a single node's own content.
    #[must_use]
    pub fn node_hash(node: &SemanticNode) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        fnv_mix(&mut hash, &node.id.0.to_le_bytes());
        fnv_mix(&mut hash, node.role.as_str().as_bytes());
        fnv_mix(&mut hash, node.text.as_bytes());
        for (k, v) in &node.attributes {
            fnv_mix(&mut hash, k.as_bytes());
            fnv_mix(&mut hash, b"=");
            fnv_mix(&mut hash, v.as_bytes());
        }
        for child in &node.children {
            fnv_mix(&mut hash, &child.0.to_le_bytes());
        }
        hash
    }

    /// Computes the recursive Merkle hash for the subtree rooted at `root_id`,
    /// incorporating the node's content hash and the Merkle hashes of all descendant subtrees.
    #[must_use]
    pub fn subtree_hash(&self, root_id: NodeId) -> Option<u64> {
        let mut cache = BTreeMap::new();
        let mut visiting = HashSet::new();
        self.compute_subtree_hash(root_id, &mut cache, &mut visiting)
    }

    /// Computes recursive Merkle hashes for every node in the graph.
    #[must_use]
    pub fn subtree_hashes(&self) -> BTreeMap<NodeId, u64> {
        let mut cache = BTreeMap::new();
        let mut visiting = HashSet::new();
        for &id in self.nodes.keys() {
            let _ = self.compute_subtree_hash(id, &mut cache, &mut visiting);
        }
        cache
    }

    fn compute_subtree_hash(
        &self,
        root_id: NodeId,
        cache: &mut BTreeMap<NodeId, u64>,
        visiting: &mut HashSet<NodeId>,
    ) -> Option<u64> {
        enum HashFrame {
            Enter { id: NodeId, depth: usize },
            Exit { id: NodeId, descend: bool },
        }

        if let Some(&cached) = cache.get(&root_id) {
            return Some(cached);
        }
        if !self.nodes.contains_key(&root_id) {
            return None;
        }

        let mut stack = vec![HashFrame::Enter {
            id: root_id,
            depth: 0,
        }];

        while let Some(frame) = stack.pop() {
            match frame {
                HashFrame::Enter { id, depth } => {
                    if cache.contains_key(&id) {
                        continue;
                    }
                    let Some(node) = self.nodes.get(&id) else {
                        continue;
                    };
                    if !visiting.insert(id) {
                        // Guard against cycles in malformed graphs.
                        continue;
                    }
                    let descend = depth < MAX_DOM_DEPTH;
                    stack.push(HashFrame::Exit { id, descend });
                    if descend {
                        for &child_id in node.children.iter().rev() {
                            stack.push(HashFrame::Enter {
                                id: child_id,
                                depth: depth + 1,
                            });
                        }
                    }
                }
                HashFrame::Exit { id, descend } => {
                    let Some(node) = self.nodes.get(&id) else {
                        visiting.remove(&id);
                        continue;
                    };
                    let mut hash = self.cached_node_hash(id, node);
                    if descend {
                        for &child_id in &node.children {
                            if let Some(&child_hash) = cache.get(&child_id) {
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
                    cache.insert(id, hash);
                }
            }
        }

        cache.get(&root_id).copied()
    }

    fn merkle_root_hash_from_subtrees(&self, subtree_hashes: &BTreeMap<NodeId, u64>) -> u64 {
        let mut has_parent = HashSet::with_capacity(self.nodes.len());
        for node in self.nodes.values() {
            for &child_id in &node.children {
                has_parent.insert(child_id);
            }
        }

        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        fnv_mix(&mut hash, self.url.as_bytes());
        fnv_mix(&mut hash, b"|");
        fnv_mix(&mut hash, self.title.as_bytes());

        // Mix root nodes (nodes without a parent in the graph) by their recursive Merkle subtree hashes.
        let mut mixed_any = false;
        for (&id, &sh) in subtree_hashes {
            if !has_parent.contains(&id) {
                fnv_mix(&mut hash, &id.0.to_le_bytes());
                fnv_mix(&mut hash, &sh.to_le_bytes());
                mixed_any = true;
            }
        }
        if !mixed_any {
            for (&id, &sh) in subtree_hashes {
                fnv_mix(&mut hash, &id.0.to_le_bytes());
                fnv_mix(&mut hash, &sh.to_le_bytes());
            }
        }
        hash
    }

    /// Computes a deterministic Merkle root hash over the entire semantic graph.
    #[must_use]
    pub fn merkle_root_hash(&self) -> u64 {
        let subtree_hashes = self.subtree_hashes();
        self.merkle_root_hash_from_subtrees(&subtree_hashes)
    }

    /// Computes an incremental [`SemanticDiff`] from `self` (previous) to `next` (current),
    /// using recursive Merkle subtree hashes to skip unchanged subtrees in a single pass.
    #[must_use]
    pub fn diff(&self, next: &Self) -> SemanticDiff {
        let prev_subtrees = self.subtree_hashes();
        let next_subtrees = next.subtree_hashes();
        let prev_root_hash = self.merkle_root_hash_from_subtrees(&prev_subtrees);
        let next_root_hash = next.merkle_root_hash_from_subtrees(&next_subtrees);

        if prev_root_hash == next_root_hash && self.nodes.len() == next.nodes.len() {
            return SemanticDiff {
                previous_root_hash: prev_root_hash,
                current_root_hash: next_root_hash,
                added: Vec::new(),
                removed: Vec::new(),
                modified: Vec::new(),
            };
        }

        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut modified = Vec::new();

        let mut prev_iter = self.nodes.iter().zip(prev_subtrees.values()).peekable();
        let mut next_iter = next.nodes.iter().zip(next_subtrees.values()).peekable();

        while let (Some(&((prev_id, prev_node), prev_sh)), Some(&((next_id, next_node), next_sh))) =
            (prev_iter.peek(), next_iter.peek())
        {
            match prev_id.cmp(next_id) {
                Ordering::Less => {
                    removed.push(*prev_id);
                    prev_iter.next();
                }
                Ordering::Greater => {
                    added.push(next_node.clone());
                    next_iter.next();
                }
                Ordering::Equal => {
                    if prev_sh != next_sh
                        && self.cached_node_hash(*prev_id, prev_node)
                            != next.cached_node_hash(*next_id, next_node)
                    {
                        modified.push(next_node.clone());
                    }
                    prev_iter.next();
                    next_iter.next();
                }
            }
        }

        for ((prev_id, _), _) in prev_iter {
            removed.push(*prev_id);
        }
        for ((_, next_node), _) in next_iter {
            added.push(next_node.clone());
        }

        SemanticDiff {
            previous_root_hash: prev_root_hash,
            current_root_hash: next_root_hash,
            added,
            removed,
            modified,
        }
    }

    /// Produces a filtered / token-budgeted view of this [`SemanticGraph`] for LLM consumption.
    #[must_use]
    pub fn filtered_view(&self, filter: &TokenBudgetFilter) -> Self {
        let mut view = Self::new(self.url.clone(), self.title.clone());
        let mut used_tokens = (self.url.len() + self.title.len() + 16).div_ceil(4);

        for (id, node) in &self.nodes {
            if filter.interactive_only
                && !node.role.is_interactive()
                && node.role != AriaRole::Document
            {
                continue;
            }
            if let Some(ref allowed) = filter.allowed_roles {
                if !allowed.contains(&node.role) {
                    continue;
                }
            }

            let mut cloned = node.clone();
            if !filter.include_attributes {
                cloned.attributes.clear();
            }

            let cost = cloned.estimated_tokens();
            if let Some(budget) = filter.max_tokens {
                if used_tokens + cost > budget && !view.nodes.is_empty() {
                    break;
                }
            }
            used_tokens += cost;
            view.nodes.insert(*id, cloned);
        }

        // Prune child pointers to nodes excluded by the filter/budget.
        let retained: BTreeSet<NodeId> = view.nodes.keys().copied().collect();
        for node in view.nodes.values_mut() {
            node.children.retain(|cid| retained.contains(cid));
        }

        view.rebuild_hash_cache();
        view
    }
}

/// Essential interactive & ARIA attributes retained in the compact semantic graph.
const ESSENTIAL_ATTRS: &[&str] = &[
    "href",
    "value",
    "checked",
    "disabled",
    "placeholder",
    "type",
    "name",
    "src",
    "alt",
    "rel",
    "id",
    "role",
    "title",
    "tabindex",
];

/// Extracts a compact [`SemanticGraph`] with ARIA roles, accessible names, essential attributes,
/// parent-child relationships, and optional layout bounding boxes from a parsed [`DomDocument`].
#[must_use]
pub fn extract_semantic_graph_from_dom(
    url: &str,
    doc: &DomDocument,
    bounds: &LayoutBoundsMap,
) -> SemanticGraph {
    let title = doc.title().unwrap_or_else(|| format!("Page: {url}"));
    let mut graph = SemanticGraph::new(url, title);

    let root_dom_id = doc.body_or_root();
    let mut next_id = 1_u64;
    let _ = extract_subtree(doc, root_dom_id, bounds, &mut next_id, &mut graph);
    graph
}

fn extract_subtree(
    doc: &DomDocument,
    root_dom_id: DomNodeId,
    bounds: &LayoutBoundsMap,
    next_id: &mut u64,
    graph: &mut SemanticGraph,
) -> Vec<NodeId> {
    enum ExtractFrame {
        Enter {
            dom_id: DomNodeId,
            depth: usize,
        },
        FinishDocument {
            dom_id: DomNodeId,
            my_id: NodeId,
        },
        FinishElement {
            dom_id: DomNodeId,
            my_id: NodeId,
            role: AriaRole,
            direct_text: String,
        },
    }

    let mut accum: Vec<Vec<NodeId>> = vec![Vec::new()];
    let mut stack = vec![ExtractFrame::Enter {
        dom_id: root_dom_id,
        depth: 0,
    }];

    while let Some(frame) = stack.pop() {
        match frame {
            ExtractFrame::Enter { dom_id, depth } => {
                if depth > MAX_DOM_DEPTH {
                    continue;
                }
                let Some(node) = doc.node(dom_id) else {
                    continue;
                };
                if node.computed_style.is_hidden() {
                    continue;
                }

                match &node.data {
                    DomNodeData::Document => {
                        let my_id = NodeId(*next_id);
                        *next_id += 1;
                        accum.push(Vec::new());
                        stack.push(ExtractFrame::FinishDocument { dom_id, my_id });
                        if depth < MAX_DOM_DEPTH {
                            for &c in node.children.iter().rev() {
                                stack.push(ExtractFrame::Enter {
                                    dom_id: c,
                                    depth: depth + 1,
                                });
                            }
                        }
                    }
                    DomNodeData::Element(el) => {
                        if matches!(
                            el.tag_name.as_str(),
                            "script" | "style" | "head" | "meta" | "link" | "noscript" | "template"
                        ) || el.attr("aria-hidden") == Some("true")
                        {
                            continue;
                        }

                        let role = AriaRole::from_html_element(el);
                        let is_semantic = role != AriaRole::Generic
                            || el.attr("aria-label").is_some()
                            || el.attr("id").is_some()
                            || el.attr("tabindex").is_some();

                        // Collect direct text owned by this element (not descendant elements).
                        let direct_text =
                            direct_element_text(doc, dom_id, role == AriaRole::CodeBlock);

                        if !is_semantic && direct_text.is_empty() {
                            // Transparent structural wrapper (`<div>`/`<span>` with no semantics or direct text):
                            // hoist semantic children to keep the graph compact.
                            if depth < MAX_DOM_DEPTH {
                                for &c in node.children.iter().rev() {
                                    stack.push(ExtractFrame::Enter {
                                        dom_id: c,
                                        depth: depth + 1,
                                    });
                                }
                            }
                            continue;
                        }

                        let my_id = NodeId(*next_id);
                        *next_id += 1;
                        accum.push(Vec::new());
                        let should_descend = role != AriaRole::CodeBlock && depth < MAX_DOM_DEPTH;
                        stack.push(ExtractFrame::FinishElement {
                            dom_id,
                            my_id,
                            role,
                            direct_text,
                        });
                        // For CodeBlock (`<pre>`/`<code>`), keep code intact in `text` without fragmenting into span children.
                        if should_descend {
                            for &c in node.children.iter().rev() {
                                stack.push(ExtractFrame::Enter {
                                    dom_id: c,
                                    depth: depth + 1,
                                });
                            }
                        }
                    }
                    DomNodeData::Text(_)
                    | DomNodeData::Doctype { .. }
                    | DomNodeData::Comment(_) => {}
                }
            }
            ExtractFrame::FinishDocument { dom_id, my_id } => {
                let child_ids = accum.pop().unwrap_or_default();
                graph.upsert_node(SemanticNode {
                    id: my_id,
                    role: AriaRole::Document,
                    text: doc.title().unwrap_or_default(),
                    attributes: BTreeMap::new(),
                    children: child_ids,
                    bounds: bounds.get(&dom_id).copied(),
                });
                if let Some(parent_children) = accum.last_mut() {
                    parent_children.push(my_id);
                }
            }
            ExtractFrame::FinishElement {
                dom_id,
                my_id,
                role,
                direct_text,
            } => {
                let child_ids = accum.pop().unwrap_or_default();
                if let Some(DomNodeData::Element(el)) = doc.node(dom_id).map(|n| &n.data) {
                    let accessible_text = accessible_name(doc, dom_id, el, &role, &direct_text);
                    let attributes = extract_essential_attributes(el);
                    graph.upsert_node(SemanticNode {
                        id: my_id,
                        role,
                        text: accessible_text,
                        attributes,
                        children: child_ids,
                        bounds: bounds.get(&dom_id).copied(),
                    });
                    if let Some(parent_children) = accum.last_mut() {
                        parent_children.push(my_id);
                    }
                }
            }
        }
    }

    accum.pop().unwrap_or_default()
}

fn direct_element_text(doc: &DomDocument, dom_id: DomNodeId, preserve_ws: bool) -> String {
    let Some(node) = doc.node(dom_id) else {
        return String::new();
    };
    let mut buf = String::new();
    for &c in &node.children {
        if let Some(DomNodeData::Text(t)) = doc.node(c).map(|n| &n.data) {
            buf.push_str(t);
        }
    }
    if preserve_ws || node.computed_style.white_space.preserves_indentation() {
        buf
    } else {
        collapse_whitespace(&buf)
    }
}

fn accessible_name(
    doc: &DomDocument,
    dom_id: DomNodeId,
    el: &ElementData,
    role: &AriaRole,
    direct_text: &str,
) -> String {
    if let Some(aria_label) = el.attr("aria-label").filter(|s| !s.trim().is_empty()) {
        return aria_label.trim().to_owned();
    }
    if *role == AriaRole::CodeBlock {
        return doc.collect_text(dom_id);
    }
    if *role == AriaRole::Image {
        if let Some(alt) = el.attr("alt") {
            return alt.trim().to_owned();
        }
    }
    if matches!(
        role,
        AriaRole::Button | AriaRole::Link | AriaRole::Heading | AriaRole::Paragraph
    ) {
        let full = collapse_whitespace(&doc.collect_text(dom_id));
        if !full.is_empty() {
            return full;
        }
    }
    if !direct_text.is_empty() {
        return direct_text.to_owned();
    }
    if let Some(placeholder) = el.attr("placeholder") {
        return placeholder.trim().to_owned();
    }
    if let Some(val) = el.attr("value") {
        return val.trim().to_owned();
    }
    String::new()
}

fn extract_essential_attributes(el: &ElementData) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    for (k, v) in &el.attributes {
        if ESSENTIAL_ATTRS.contains(&k.as_str()) || k.starts_with("aria-") {
            attrs.insert(k.clone(), v.clone());
        }
    }
    attrs
}

fn collapse_whitespace(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[inline]
fn fnv_mix(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::compute_layout;

    fn sample_node(id: u64, role: AriaRole, text: &str) -> SemanticNode {
        SemanticNode {
            id: NodeId(id),
            role,
            text: text.to_owned(),
            attributes: BTreeMap::new(),
            children: Vec::new(),
            bounds: Some(BoundingBox {
                x: 0.0,
                y: 0.0,
                width: 120.0,
                height: 32.0,
            }),
        }
    }

    #[test]
    fn merkle_diff_detects_added_modified_and_removed_nodes() {
        let mut prev = SemanticGraph::new("https://example.org", "Example");
        prev.upsert_node(sample_node(1, AriaRole::Heading, "Hello"));
        prev.upsert_node(sample_node(2, AriaRole::Button, "Submit"));

        let mut next = prev.clone();
        next.upsert_node(sample_node(2, AriaRole::Button, "Submitted"));
        next.upsert_node(sample_node(3, AriaRole::Paragraph, "Done"));
        assert!(next.remove_node(NodeId(1)).is_some());

        let diff = prev.diff(&next);
        assert_ne!(diff.previous_root_hash, diff.current_root_hash);
        assert_eq!(diff.previous_root_hash, prev.merkle_root_hash());
        assert_eq!(diff.current_root_hash, next.merkle_root_hash());
        assert_eq!(diff.removed, vec![NodeId(1)]);
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].text, "Submitted");
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].id, NodeId(3));
    }

    #[test]
    fn aria_role_as_hash_bytes_matches_debug_for_all_variants() {
        let all_roles = [
            AriaRole::Document,
            AriaRole::Heading,
            AriaRole::Paragraph,
            AriaRole::Link,
            AriaRole::Button,
            AriaRole::TextBox,
            AriaRole::CodeBlock,
            AriaRole::Image,
            AriaRole::Navigation,
            AriaRole::Region,
            AriaRole::Generic,
            AriaRole::List,
            AriaRole::ListItem,
            AriaRole::Checkbox,
            AriaRole::Radio,
            AriaRole::ComboBox,
            AriaRole::Table,
            AriaRole::Form,
            AriaRole::Main,
            AriaRole::Banner,
            AriaRole::ContentInfo,
            AriaRole::Article,
            AriaRole::Dialog,
            AriaRole::Tab,
            AriaRole::TabList,
        ];

        for (idx, role) in all_roles.into_iter().enumerate() {
            let debug_name = format!("{role:?}");
            assert_eq!(role.as_str(), debug_name);
            assert_eq!(role.as_hash_bytes(), debug_name.as_bytes());

            let node = sample_node(idx as u64 + 1, role.clone(), "Role parity");
            let mut expected: u64 = 0xcbf2_9ce4_8422_2325;
            fnv_mix(&mut expected, &node.id.0.to_le_bytes());
            fnv_mix(&mut expected, debug_name.as_bytes());
            fnv_mix(&mut expected, node.text.as_bytes());
            assert_eq!(SemanticGraph::node_hash(&node), expected);
        }
    }

    #[test]
    fn diff_preserves_ordering_cache_invalidation_and_uncached_fallback() {
        let mut prev = SemanticGraph::new("https://example.org/app", "App");
        prev.upsert_node(SemanticNode {
            id: NodeId(1),
            role: AriaRole::Document,
            text: "App".to_owned(),
            attributes: BTreeMap::new(),
            children: vec![NodeId(2), NodeId(3), NodeId(4)],
            bounds: None,
        });
        prev.upsert_node(sample_node(2, AriaRole::Heading, "Title"));
        prev.upsert_node(sample_node(3, AriaRole::Button, "Old Action"));
        prev.upsert_node(sample_node(4, AriaRole::Paragraph, "Keep"));

        let mut next = prev.clone();
        assert!(next.remove_node(NodeId(2)).is_some());
        assert_eq!(next.node_hashes.len(), next.nodes.len());
        assert!(!next.node_hashes.contains_key(&NodeId(2)));
        next.upsert_node(sample_node(3, AriaRole::Button, "New Action"));
        next.upsert_node(sample_node(5, AriaRole::Link, "Details"));
        next.upsert_node(sample_node(6, AriaRole::Tab, "Settings"));

        let cached_diff = prev.diff(&next);
        assert_eq!(cached_diff.previous_root_hash, prev.merkle_root_hash());
        assert_eq!(cached_diff.current_root_hash, next.merkle_root_hash());
        assert_eq!(cached_diff.removed, vec![NodeId(2)]);
        assert_eq!(
            cached_diff
                .modified
                .iter()
                .map(|n| n.id)
                .collect::<Vec<_>>(),
            vec![NodeId(3)]
        );
        assert_eq!(
            cached_diff.added.iter().map(|n| n.id).collect::<Vec<_>>(),
            vec![NodeId(5), NodeId(6)]
        );

        // Simulate a deserialized graph whose `#[serde(skip)] node_hashes` map is empty.
        let uncached_prev = SemanticGraph {
            url: prev.url.clone(),
            title: prev.title.clone(),
            nodes: prev.nodes.clone(),
            node_hashes: BTreeMap::new(),
        };
        let mut uncached_next = SemanticGraph {
            url: next.url.clone(),
            title: next.title.clone(),
            nodes: next.nodes.clone(),
            node_hashes: BTreeMap::new(),
        };
        assert_eq!(prev, uncached_prev);
        assert_eq!(next, uncached_next);
        assert_eq!(prev.merkle_root_hash(), uncached_prev.merkle_root_hash());
        assert_eq!(next.merkle_root_hash(), uncached_next.merkle_root_hash());
        assert_eq!(uncached_prev.diff(&uncached_next), cached_diff);

        // Rebuild cache and confirm parity.
        uncached_next.rebuild_hash_cache();
        assert_eq!(uncached_next.node_hashes.len(), uncached_next.nodes.len());
        assert_eq!(prev.diff(&uncached_next), cached_diff);

        // Direct removal from `nodes` (bypassing `remove_node`) falls back safely.
        let mut direct_removed = prev.clone();
        direct_removed.nodes.remove(&NodeId(4));
        let direct_diff = prev.diff(&direct_removed);
        assert_eq!(direct_diff.removed, vec![NodeId(4)]);
        assert_eq!(
            direct_diff.current_root_hash,
            direct_removed.merkle_root_hash()
        );
    }

    #[cfg(feature = "js")]
    #[test]
    fn serde_round_trip_preserves_equality_hashes_and_diffs() {
        let mut prev = SemanticGraph::new("https://example.org/serde", "Serde");
        prev.upsert_node(SemanticNode {
            id: NodeId(1),
            role: AriaRole::Document,
            text: "Serde".to_owned(),
            attributes: BTreeMap::new(),
            children: vec![NodeId(2), NodeId(3)],
            bounds: None,
        });
        prev.upsert_node(sample_node(2, AriaRole::Heading, "Section"));
        prev.upsert_node(sample_node(3, AriaRole::Button, "Run"));

        let mut next = prev.clone();
        next.upsert_node(sample_node(3, AriaRole::Button, "Running"));
        next.upsert_node(sample_node(4, AriaRole::Paragraph, "Status"));

        let prev_json = serde_json::to_string(&prev).expect("serialize prev graph");
        let next_json = serde_json::to_string(&next).expect("serialize next graph");
        let prev_de: SemanticGraph =
            serde_json::from_str(&prev_json).expect("deserialize prev graph");
        let next_de: SemanticGraph =
            serde_json::from_str(&next_json).expect("deserialize next graph");

        assert!(prev_de.node_hashes.is_empty());
        assert!(next_de.node_hashes.is_empty());
        assert_eq!(prev, prev_de);
        assert_eq!(next, next_de);
        assert_eq!(prev.merkle_root_hash(), prev_de.merkle_root_hash());
        assert_eq!(next.merkle_root_hash(), next_de.merkle_root_hash());
        assert_eq!(prev.subtree_hashes(), prev_de.subtree_hashes());
        assert_eq!(prev.diff(&next), prev_de.diff(&next_de));
    }

    #[test]
    fn merkle_diff_achieves_high_token_reduction_on_large_page() {
        let mut prev = SemanticGraph::new("https://docs.example.org", "Docs");
        let mut children = Vec::new();
        for i in 2..=60 {
            children.push(NodeId(i));
            prev.upsert_node(sample_node(
                i,
                AriaRole::Paragraph,
                &format!("Documentation paragraph number {i} with detailed technical content."),
            ));
        }
        prev.upsert_node(SemanticNode {
            id: NodeId(1),
            role: AriaRole::Document,
            text: "Docs".to_owned(),
            attributes: BTreeMap::new(),
            children,
            bounds: None,
        });

        let mut next = prev.clone();
        next.upsert_node(sample_node(
            42,
            AriaRole::Paragraph,
            "Updated paragraph 42 after user click.",
        ));

        let diff = prev.diff(&next);
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].id, NodeId(42));
        let reduction = diff.estimated_token_reduction_pct(&next);
        assert!(
            reduction >= 85.0,
            "expected >= 85% token reduction, got {reduction:.1}%"
        );
    }

    #[test]
    fn extracts_aria_roles_links_attributes_and_respects_token_budget() {
        let html = r#"<html><head><title>Portal</title></head><body>
            <nav><a href="/home" rel="home">Home</a><a href="/docs">Docs</a></nav>
            <main>
                <h1>Welcome</h1>
                <input type="email" placeholder="you@example.com" aria-label="Email Address" />
                <button disabled="disabled">Save</button>
                <div style="display:none"><button>Hidden Button</button></div>
            </main>
        </body></html>"#;

        let doc = DomDocument::parse_html(html);
        let bounds = compute_layout(&doc, 1280, 720);
        let graph = extract_semantic_graph_from_dom("https://portal.test", &doc, &bounds);

        assert_eq!(graph.title, "Portal");
        let links = graph.navigation_links();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].href, "/home");

        assert!(graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::TextBox && n.text == "Email Address"));
        assert!(graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::Button && n.attributes.contains_key("disabled")));
        assert!(!graph
            .nodes
            .values()
            .any(|n| n.text.contains("Hidden Button")));

        let interactive_only = graph.filtered_view(&TokenBudgetFilter {
            max_tokens: Some(80),
            interactive_only: true,
            allowed_roles: None,
            include_attributes: true,
        });
        assert!(interactive_only.nodes.len() < graph.nodes.len());
    }

    #[test]
    fn deeply_nested_html_and_semantic_graph_do_not_overflow_stack() {
        let depth = 5000;
        let mut html = String::with_capacity(depth * 17 + 64);
        html.push_str("<html><body>");
        for _ in 0..depth {
            html.push_str("<section>");
        }
        html.push_str("<button>Deep</button>");
        for _ in 0..depth {
            html.push_str("</section>");
        }
        html.push_str("</body></html>");

        let doc = DomDocument::parse_html(&html);
        let bounds = compute_layout(&doc, 1280, 720);
        let graph = extract_semantic_graph_from_dom("https://deep.test", &doc, &bounds);
        assert!(!graph.nodes.is_empty());
        assert!(graph.nodes.len() <= MAX_DOM_DEPTH + 1);
        let _ = graph.merkle_root_hash();

        // Also test a 5000-node deep semantic graph directly for compute_subtree_hash.
        let mut deep_graph = SemanticGraph::new("https://deep-graph.test", "Deep");
        for i in 1..=depth as u64 {
            let children = if i < depth as u64 {
                vec![NodeId(i + 1)]
            } else {
                Vec::new()
            };
            deep_graph.upsert_node(SemanticNode {
                id: NodeId(i),
                role: AriaRole::Region,
                text: String::new(),
                attributes: BTreeMap::new(),
                children,
                bounds: None,
            });
        }
        let hashes = deep_graph.subtree_hashes();
        assert_eq!(hashes.len(), depth);
        assert_ne!(deep_graph.merkle_root_hash(), 0);
    }
}
