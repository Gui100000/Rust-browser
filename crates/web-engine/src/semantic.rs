use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::dom::{DomDocument, DomNodeData, DomNodeId, ElementData};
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
            "input" => match el.attr("type").unwrap_or("text").to_ascii_lowercase().as_str() {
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
        let mod_tokens: usize = self.modified.iter().map(SemanticNode::estimated_tokens).sum();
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SemanticGraph {
    pub url: String,
    pub title: String,
    pub nodes: BTreeMap<NodeId, SemanticNode>,
}

impl SemanticGraph {
    /// Creates an empty [`SemanticGraph`] for a page.
    #[must_use]
    pub fn new(url: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            title: title.into(),
            nodes: BTreeMap::new(),
        }
    }

    /// Inserts or replaces a semantic node in the graph.
    pub fn upsert_node(&mut self, node: SemanticNode) {
        self.nodes.insert(node.id, node);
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
        header + self.nodes.values().map(SemanticNode::estimated_tokens).sum::<usize>()
    }

    /// Computes a deterministic pure-Rust FNV-1a 64-bit hash for a single node's own content.
    #[must_use]
    pub fn node_hash(node: &SemanticNode) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        fnv_mix(&mut hash, &node.id.0.to_le_bytes());
        fnv_mix(&mut hash, format!("{:?}", node.role).as_bytes());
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
        let mut visiting = BTreeSet::new();
        self.compute_subtree_hash(root_id, &mut cache, &mut visiting)
    }

    /// Computes recursive Merkle hashes for every node in the graph.
    #[must_use]
    pub fn subtree_hashes(&self) -> BTreeMap<NodeId, u64> {
        let mut cache = BTreeMap::new();
        let mut visiting = BTreeSet::new();
        for &id in self.nodes.keys() {
            let _ = self.compute_subtree_hash(id, &mut cache, &mut visiting);
        }
        cache
    }

    fn compute_subtree_hash(
        &self,
        id: NodeId,
        cache: &mut BTreeMap<NodeId, u64>,
        visiting: &mut BTreeSet<NodeId>,
    ) -> Option<u64> {
        if let Some(&cached) = cache.get(&id) {
            return Some(cached);
        }
        let node = self.nodes.get(&id)?;
        if !visiting.insert(id) {
            // Guard against cycles in malformed graphs.
            return Some(Self::node_hash(node));
        }

        let mut hash = Self::node_hash(node);
        for &child_id in &node.children {
            if let Some(child_hash) = self.compute_subtree_hash(child_id, cache, visiting) {
                fnv_mix(&mut hash, &child_hash.to_le_bytes());
            }
        }
        visiting.remove(&id);
        cache.insert(id, hash);
        Some(hash)
    }

    /// Computes a deterministic Merkle root hash over the entire semantic graph.
    #[must_use]
    pub fn merkle_root_hash(&self) -> u64 {
        let subtree_hashes = self.subtree_hashes();
        let parent_map = self.parent_map();

        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        fnv_mix(&mut hash, self.url.as_bytes());
        fnv_mix(&mut hash, b"|");
        fnv_mix(&mut hash, self.title.as_bytes());

        // Mix root nodes (nodes without a parent in the graph) by their recursive Merkle subtree hashes.
        let mut mixed_any = false;
        for (&id, &sh) in &subtree_hashes {
            if !parent_map.contains_key(&id) {
                fnv_mix(&mut hash, &id.0.to_le_bytes());
                fnv_mix(&mut hash, &sh.to_le_bytes());
                mixed_any = true;
            }
        }
        if !mixed_any {
            for (&id, &sh) in &subtree_hashes {
                fnv_mix(&mut hash, &id.0.to_le_bytes());
                fnv_mix(&mut hash, &sh.to_le_bytes());
            }
        }
        hash
    }

    /// Computes an incremental [`SemanticDiff`] from `self` (previous) to `next` (current),
    /// using recursive Merkle subtree hashes to skip unchanged subtrees cleanly.
    #[must_use]
    pub fn diff(&self, next: &Self) -> SemanticDiff {
        let prev_root_hash = self.merkle_root_hash();
        let next_root_hash = next.merkle_root_hash();

        if prev_root_hash == next_root_hash && self.nodes.len() == next.nodes.len() {
            return SemanticDiff {
                previous_root_hash: prev_root_hash,
                current_root_hash: next_root_hash,
                added: Vec::new(),
                removed: Vec::new(),
                modified: Vec::new(),
            };
        }

        let prev_subtrees = self.subtree_hashes();
        let next_subtrees = next.subtree_hashes();

        // Collect all nodes whose subtrees are 100% identical so we can skip comparing their internals.
        let mut unchanged_ids = BTreeSet::new();
        for (&id, &next_sh) in &next_subtrees {
            if prev_subtrees.get(&id) == Some(&next_sh) {
                unchanged_ids.insert(id);
            }
        }

        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut modified = Vec::new();

        for (id, next_node) in &next.nodes {
            if unchanged_ids.contains(id) {
                continue;
            }
            match self.nodes.get(id) {
                None => added.push(next_node.clone()),
                Some(prev_node) if Self::node_hash(prev_node) != Self::node_hash(next_node) => {
                    modified.push(next_node.clone());
                }
                Some(_) => {}
            }
        }

        for id in self.nodes.keys() {
            if !next.nodes.contains_key(id) {
                removed.push(*id);
            }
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
    let title = doc
        .title()
        .unwrap_or_else(|| format!("Page: {url}"));
    let mut graph = SemanticGraph::new(url, title);

    let root_dom_id = doc.body_or_root();
    let mut next_id = 1_u64;
    let _ = extract_subtree(doc, root_dom_id, bounds, &mut next_id, &mut graph);
    graph
}

fn extract_subtree(
    doc: &DomDocument,
    dom_id: DomNodeId,
    bounds: &LayoutBoundsMap,
    next_id: &mut u64,
    graph: &mut SemanticGraph,
) -> Vec<NodeId> {
    let Some(node) = doc.node(dom_id) else {
        return Vec::new();
    };
    if node.computed_style.is_hidden() {
        return Vec::new();
    }

    match &node.data {
        DomNodeData::Document => {
            let my_id = NodeId(*next_id);
            *next_id += 1;
            let mut child_ids = Vec::new();
            for &c in &node.children {
                child_ids.extend(extract_subtree(doc, c, bounds, next_id, graph));
            }
            graph.upsert_node(SemanticNode {
                id: my_id,
                role: AriaRole::Document,
                text: doc.title().unwrap_or_default(),
                attributes: BTreeMap::new(),
                children: child_ids,
                bounds: bounds.get(&dom_id).copied(),
            });
            vec![my_id]
        }
        DomNodeData::Element(el) => {
            if matches!(
                el.tag_name.as_str(),
                "script" | "style" | "head" | "meta" | "link" | "noscript" | "template"
            ) || el.attr("aria-hidden") == Some("true")
            {
                return Vec::new();
            }

            let role = AriaRole::from_html_element(el);
            let is_semantic = role != AriaRole::Generic
                || el.attr("aria-label").is_some()
                || el.attr("id").is_some()
                || el.attr("tabindex").is_some();

            // Collect direct text owned by this element (not descendant elements).
            let direct_text = direct_element_text(doc, dom_id, role == AriaRole::CodeBlock);

            if !is_semantic && direct_text.is_empty() {
                // Transparent structural wrapper (`<div>`/`<span>` with no semantics or direct text):
                // hoist semantic children to keep the graph compact.
                let mut hoisted = Vec::new();
                for &c in &node.children {
                    hoisted.extend(extract_subtree(doc, c, bounds, next_id, graph));
                }
                return hoisted;
            }

            let my_id = NodeId(*next_id);
            *next_id += 1;

            let mut child_ids = Vec::new();
            // For CodeBlock (`<pre>`/`<code>`), keep code intact in `text` without fragmenting into span children.
            if role != AriaRole::CodeBlock {
                for &c in &node.children {
                    child_ids.extend(extract_subtree(doc, c, bounds, next_id, graph));
                }
            }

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
            vec![my_id]
        }
        DomNodeData::Text(_) | DomNodeData::Doctype { .. } | DomNodeData::Comment(_) => Vec::new(),
    }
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
        next.nodes.remove(&NodeId(1));

        let diff = prev.diff(&next);
        assert_ne!(diff.previous_root_hash, diff.current_root_hash);
        assert_eq!(diff.removed, vec![NodeId(1)]);
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].text, "Submitted");
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].id, NodeId(3));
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
}
