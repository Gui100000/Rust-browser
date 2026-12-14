//! AI-native DOM/ARIA semantic graph, canonical [`AriaStates`], quantized bounds hashing,
//! deterministic recursive Merkle [`SemanticDiff`], and token-budgeted [`SemanticGraph::project_compact`]
//! views.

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
    /// Root document or page body (`<html>`, `<body>`, `role="document"`).
    Document,
    /// Section heading (`<h1>`–`<h6>`, `role="heading"`).
    Heading,
    /// Paragraph text block (`<p>`, `role="paragraph"`).
    Paragraph,
    /// Hyperlink (`<a href="...">`, `role="link"`).
    Link,
    /// Interactive push button (`<button>`, `<input type="submit">`, `role="button"`).
    Button,
    /// Editable text input (`<input type="text">`, `<textarea>`, `role="textbox"`).
    TextBox,
    /// Preformatted or inline source code block (`<pre>`, `<code>`, `role="code"`).
    CodeBlock,
    /// Graphical image (`<img>`, `role="img"`).
    Image,
    /// Navigation landmark (`<nav>`, `role="navigation"`).
    Navigation,
    /// Generic landmark region (`<section>`, `<aside>`, `role="region"`).
    Region,
    /// Generic structural container with no stronger semantic role (`<div>`, `<span>`).
    #[default]
    Generic,
    /// Ordered or unordered list container (`<ul>`, `<ol>`, `role="list"`).
    List,
    /// Single item within a list (`<li>`, `role="listitem"`).
    ListItem,
    /// Two-state or tri-state checkable control (`<input type="checkbox">`, `role="checkbox"`).
    #[serde(alias = "checkbox")]
    CheckBox,
    /// Mutually exclusive radio button (`<input type="radio">`, `role="radio"`).
    Radio,
    /// Dropdown or composite selection control (`<select>`, `role="combobox"`, `role="listbox"`).
    ComboBox,
    /// Tabular data container (`<table>`, `role="table"`, `role="grid"`).
    Table,
    /// Row within a table or grid (`<tr>`, `role="row"`).
    Row,
    /// Data or header cell within a table row (`<td>`, `<th>`, `role="cell"`).
    Cell,
    /// Form landmark container (`<form>`, `role="form"`).
    Form,
    /// Primary content landmark (`<main>`, `role="main"`).
    Main,
    /// Site-wide header landmark (`<header>`, `role="banner"`).
    Banner,
    /// Site-wide footer landmark (`<footer>`, `role="contentinfo"`).
    ContentInfo,
    /// Search landmark (`<search>`, `role="search"`).
    Search,
    /// Self-contained composition (`<article>`, `role="article"`).
    Article,
    /// Modal or non-modal dialog (`<dialog>`, `role="dialog"`, `role="alertdialog"`).
    Dialog,
    /// Assertive live alert message (`role="alert"`).
    Alert,
    /// Polite live status message (`<output>`, `role="status"`).
    Status,
    /// Interactive tab header within a tab list (`role="tab"`).
    Tab,
    /// Container of [`AriaRole::Tab`] controls (`role="tablist"`).
    TabList,
    /// Content panel associated with an active tab (`role="tabpanel"`).
    TabPanel,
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
            Self::CheckBox => "CheckBox",
            Self::Radio => "Radio",
            Self::ComboBox => "ComboBox",
            Self::Table => "Table",
            Self::Row => "Row",
            Self::Cell => "Cell",
            Self::Form => "Form",
            Self::Main => "Main",
            Self::Banner => "Banner",
            Self::ContentInfo => "ContentInfo",
            Self::Search => "Search",
            Self::Article => "Article",
            Self::Dialog => "Dialog",
            Self::Alert => "Alert",
            Self::Status => "Status",
            Self::Tab => "Tab",
            Self::TabList => "TabList",
            Self::TabPanel => "TabPanel",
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
                | Self::CheckBox
                | Self::Radio
                | Self::ComboBox
                | Self::Tab
        )
    }

    /// Returns `true` if this role is an ARIA live region role (`Alert` or `Status`).
    #[must_use]
    pub const fn is_live_region(&self) -> bool {
        matches!(self, Self::Alert | Self::Status)
    }

    /// Returns `true` if this role is an ARIA landmark role.
    #[must_use]
    pub const fn is_landmark(&self) -> bool {
        matches!(
            self,
            Self::Navigation
                | Self::Main
                | Self::Form
                | Self::Banner
                | Self::ContentInfo
                | Self::Search
                | Self::Region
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
            "checkbox" | "switch" => Some(Self::CheckBox),
            "radio" => Some(Self::Radio),
            "combobox" | "listbox" => Some(Self::ComboBox),
            "table" | "grid" => Some(Self::Table),
            "row" => Some(Self::Row),
            "cell" | "gridcell" | "columnheader" | "rowheader" => Some(Self::Cell),
            "form" => Some(Self::Form),
            "main" => Some(Self::Main),
            "banner" => Some(Self::Banner),
            "contentinfo" => Some(Self::ContentInfo),
            "search" => Some(Self::Search),
            "article" => Some(Self::Article),
            "dialog" | "alertdialog" => Some(Self::Dialog),
            "alert" => Some(Self::Alert),
            "status" => Some(Self::Status),
            "tab" => Some(Self::Tab),
            "tablist" => Some(Self::TabList),
            "tabpanel" => Some(Self::TabPanel),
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
                "checkbox" => Self::CheckBox,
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
            "tr" => Self::Row,
            "td" | "th" => Self::Cell,
            "form" => Self::Form,
            "main" => Self::Main,
            "header" => Self::Banner,
            "footer" => Self::ContentInfo,
            "search" => Self::Search,
            "article" => Self::Article,
            "dialog" => Self::Dialog,
            "output" => Self::Status,
            _ => Self::Generic,
        }
    }
}

/// Politeness setting for WAI-ARIA live regions (WCAG 2.2 SC 4.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AriaLive {
    /// Updates are not announced automatically (`aria-live="off"`).
    #[default]
    Off,
    /// Updates are announced at the next graceful pause (`aria-live="polite"`).
    Polite,
    /// Updates interrupt immediately to alert the user (`aria-live="assertive"`).
    Assertive,
}

impl AriaLive {
    /// Returns `true` when live announcements are disabled (`AriaLive::Off`).
    #[must_use]
    pub const fn is_off(&self) -> bool {
        matches!(self, Self::Off)
    }

    /// Returns the canonical lowercase ARIA attribute string for this politeness level.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Polite => "polite",
            Self::Assertive => "assertive",
        }
    }

    /// Parses an `aria-live` attribute value.
    #[must_use]
    pub fn from_aria_attr(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "assertive" => Self::Assertive,
            "polite" => Self::Polite,
            _ => Self::Off,
        }
    }
}

const fn is_false(value: &bool) -> bool {
    !*value
}

/// Typed WAI-ARIA states and properties for a [`SemanticNode`] (WCAG 2.2 SC 4.1.2 & 4.1.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct AriaStates {
    /// Checked state for checkboxes, switches, or radio buttons (`aria-checked` / `checked`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
    /// Expansion state for collapsible controls (`aria-expanded`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expanded: Option<bool>,
    /// Whether the control is disabled (`aria-disabled` / `disabled`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub disabled: bool,
    /// Whether the node currently holds keyboard focus (`aria-focused` / `focused`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub focused: bool,
    /// Selection state for tabs, options, or grid cells (`aria-selected`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<bool>,
    /// Whether user input is required before form submission (`aria-required` / `required`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub required: bool,
    /// Whether the node is hidden from assistive technologies (`aria-hidden` / `hidden`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub hidden: bool,
    /// Hierarchical heading or tree level (`aria-level`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<u8>,
    /// Current control value (`aria-valuenow` / `value`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Live region politeness level (`aria-live`, or implicit from [`AriaRole::Alert`]/[`AriaRole::Status`]).
    #[serde(default, skip_serializing_if = "AriaLive::is_off")]
    pub live: AriaLive,
}

impl AriaStates {
    /// Returns `true` when all state fields are at their default / unset values.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.checked.is_none()
            && self.expanded.is_none()
            && !self.disabled
            && !self.focused
            && self.selected.is_none()
            && !self.required
            && !self.hidden
            && self.level.is_none()
            && self.value.is_none()
            && self.live.is_off()
    }

    /// Parses canonical [`AriaStates`] from a node's [`AriaRole`] and attribute map.
    #[must_use]
    pub fn from_attributes(role: &AriaRole, attrs: &BTreeMap<String, String>) -> Self {
        let checked = attrs
            .get("aria-checked")
            .and_then(|v| parse_aria_bool(v))
            .or_else(|| attrs.get("checked").map(|v| parse_html_bool(v)));
        let expanded = attrs.get("aria-expanded").and_then(|v| parse_aria_bool(v));
        let disabled = attrs
            .get("aria-disabled")
            .and_then(|v| parse_aria_bool(v))
            .unwrap_or_else(|| attrs.get("disabled").is_some_and(|v| parse_html_bool(v)));
        let focused = attrs
            .get("aria-focused")
            .and_then(|v| parse_aria_bool(v))
            .unwrap_or_else(|| attrs.get("focused").is_some_and(|v| parse_html_bool(v)));
        let selected = attrs.get("aria-selected").and_then(|v| parse_aria_bool(v));
        let required = attrs
            .get("aria-required")
            .and_then(|v| parse_aria_bool(v))
            .unwrap_or_else(|| attrs.get("required").is_some_and(|v| parse_html_bool(v)));
        let hidden = attrs
            .get("aria-hidden")
            .and_then(|v| parse_aria_bool(v))
            .unwrap_or_else(|| attrs.get("hidden").is_some_and(|v| parse_html_bool(v)));
        let level = attrs
            .get("aria-level")
            .and_then(|v| v.trim().parse::<u8>().ok());
        let value = attrs
            .get("aria-valuenow")
            .or_else(|| attrs.get("value"))
            .cloned();
        let live = attrs.get("aria-live").map_or_else(
            || match role {
                AriaRole::Alert => AriaLive::Assertive,
                AriaRole::Status => AriaLive::Polite,
                _ => AriaLive::Off,
            },
            |v| AriaLive::from_aria_attr(v),
        );

        Self {
            checked,
            expanded,
            disabled,
            focused,
            selected,
            required,
            hidden,
            level,
            value,
            live,
        }
    }
}

fn parse_aria_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "mixed" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn parse_html_bool(value: &str) -> bool {
    !value.trim().eq_ignore_ascii_case("false")
}

/// Logical layout bounding box used for Set-of-Mark visual grounding.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BoundingBox {
    /// Horizontal offset from the viewport origin in CSS pixels.
    pub x: f32,
    /// Vertical offset from the viewport origin in CSS pixels.
    pub y: f32,
    /// Box width in CSS pixels.
    pub width: f32,
    /// Box height in CSS pixels.
    pub height: f32,
}

/// Extracted navigation hyperlink from a [`SemanticGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavigationLink {
    /// Stable [`NodeId`] of the link node in the [`SemanticGraph`].
    pub node_id: NodeId,
    /// Target `href` attribute value.
    pub href: String,
    /// Accessible link text.
    pub text: String,
    /// Optional `rel` link relationship attribute.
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
        match states.checked {
            Some(v) => {
                self.attributes
                    .insert("aria-checked".to_owned(), v.to_string());
                self.attributes.remove("checked");
            }
            None => {
                self.attributes.remove("aria-checked");
                self.attributes.remove("checked");
            }
        }
        match states.expanded {
            Some(v) => {
                self.attributes
                    .insert("aria-expanded".to_owned(), v.to_string());
            }
            None => {
                self.attributes.remove("aria-expanded");
            }
        }
        if states.disabled {
            self.attributes
                .insert("aria-disabled".to_owned(), "true".to_owned());
        } else {
            self.attributes.remove("aria-disabled");
            self.attributes.remove("disabled");
        }
        if states.focused {
            self.attributes
                .insert("aria-focused".to_owned(), "true".to_owned());
        } else {
            self.attributes.remove("aria-focused");
            self.attributes.remove("focused");
        }
        match states.selected {
            Some(v) => {
                self.attributes
                    .insert("aria-selected".to_owned(), v.to_string());
            }
            None => {
                self.attributes.remove("aria-selected");
            }
        }
        if states.required {
            self.attributes
                .insert("aria-required".to_owned(), "true".to_owned());
        } else {
            self.attributes.remove("aria-required");
            self.attributes.remove("required");
        }
        if states.hidden {
            self.attributes
                .insert("aria-hidden".to_owned(), "true".to_owned());
        } else {
            self.attributes.remove("aria-hidden");
            self.attributes.remove("hidden");
        }
        match states.level {
            Some(lvl) => {
                self.attributes
                    .insert("aria-level".to_owned(), lvl.to_string());
            }
            None => {
                self.attributes.remove("aria-level");
            }
        }
        match &states.value {
            Some(val) => {
                self.attributes
                    .insert("aria-valuenow".to_owned(), val.clone());
            }
            None => {
                self.attributes.remove("aria-valuenow");
                self.attributes.remove("value");
            }
        }
        if !states.live.is_off() {
            self.attributes
                .insert("aria-live".to_owned(), states.live.as_str().to_owned());
        } else {
            self.attributes.remove("aria-live");
        }
    }

    /// Returns `true` if this node is marked hidden via ARIA or HTML `hidden` state.
    #[must_use]
    pub fn is_hidden(&self) -> bool {
        self.aria_states().hidden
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

/// Incremental diff between two [`SemanticGraph`] snapshots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticDiff {
    /// Deterministic Merkle root hash of the previous [`SemanticGraph`].
    pub previous_root_hash: u64,
    /// Deterministic Merkle root hash of the current [`SemanticGraph`].
    pub current_root_hash: u64,
    /// Nodes present in the current graph that were absent in the previous graph.
    pub added: Vec<SemanticNode>,
    /// Identifiers of nodes present in the previous graph that were removed.
    pub removed: Vec<NodeId>,
    /// Nodes whose content, [`AriaStates`], or quantized [`BoundingBox`] changed.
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
    node_hashes: BTreeMap<NodeId, u64>,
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

    /// Computes a deterministic pure-Rust FNV-1a 64-bit hash for a single node's own content,
    /// incorporating typed [`AriaStates`] and quantized logical-pixel [`BoundingBox`] coordinates
    /// so layout shifts and ARIA state mutations invalidate the Merkle hash while sub-pixel float
    /// jitter is ignored.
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
        let states = node.aria_states();
        mix_opt_bool(&mut hash, states.checked);
        mix_opt_bool(&mut hash, states.expanded);
        fnv_mix(&mut hash, &[u8::from(states.disabled)]);
        fnv_mix(&mut hash, &[u8::from(states.focused)]);
        mix_opt_bool(&mut hash, states.selected);
        fnv_mix(&mut hash, &[u8::from(states.required)]);
        fnv_mix(&mut hash, &[u8::from(states.hidden)]);
        match states.level {
            Some(lvl) => fnv_mix(&mut hash, &[1, lvl]),
            None => fnv_mix(&mut hash, &[0]),
        }
        match &states.value {
            Some(val) => {
                fnv_mix(&mut hash, &[1]);
                fnv_mix(&mut hash, val.as_bytes());
            }
            None => fnv_mix(&mut hash, &[0]),
        }
        fnv_mix(&mut hash, states.live.as_str().as_bytes());
        match node.bounds {
            Some(b) => {
                fnv_mix(&mut hash, &[1]);
                fnv_mix(&mut hash, &quantize_px(b.x).to_le_bytes());
                fnv_mix(&mut hash, &quantize_px(b.y).to_le_bytes());
                fnv_mix(&mut hash, &quantize_px(b.width).to_le_bytes());
                fnv_mix(&mut hash, &quantize_px(b.height).to_le_bytes());
            }
            None => fnv_mix(&mut hash, &[0]),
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

/// Essential interactive & ARIA attributes retained in the compact semantic graph.
const ESSENTIAL_ATTRS: &[&str] = &[
    "href",
    "value",
    "checked",
    "disabled",
    "required",
    "hidden",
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
    let roots = extract_subtree(doc, root_dom_id, bounds, &mut next_id, &mut graph);
    graph.root_id = roots.first().copied();
    graph.focused_id = graph
        .nodes
        .values()
        .find(|n| n.aria_states().focused)
        .map(|n| n.id);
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
        AriaRole::Button
            | AriaRole::Link
            | AriaRole::Heading
            | AriaRole::Paragraph
            | AriaRole::Alert
            | AriaRole::Status
            | AriaRole::Tab
            | AriaRole::Cell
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
    if !attrs.contains_key("aria-level") {
        if let Some(level) = match el.tag_name.as_str() {
            "h1" => Some("1"),
            "h2" => Some("2"),
            "h3" => Some("3"),
            "h4" => Some("4"),
            "h5" => Some("5"),
            "h6" => Some("6"),
            _ => None,
        } {
            attrs.insert("aria-level".to_owned(), level.to_owned());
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
            AriaRole::CheckBox,
            AriaRole::Radio,
            AriaRole::ComboBox,
            AriaRole::Table,
            AriaRole::Row,
            AriaRole::Cell,
            AriaRole::Form,
            AriaRole::Main,
            AriaRole::Banner,
            AriaRole::ContentInfo,
            AriaRole::Search,
            AriaRole::Article,
            AriaRole::Dialog,
            AriaRole::Alert,
            AriaRole::Status,
            AriaRole::Tab,
            AriaRole::TabList,
            AriaRole::TabPanel,
        ];

        for (idx, role) in all_roles.into_iter().enumerate() {
            let debug_name = format!("{role:?}");
            assert_eq!(role.as_str(), debug_name);
            assert_eq!(role.as_hash_bytes(), debug_name.as_bytes());

            let node = SemanticNode::new(NodeId(idx as u64 + 1), role.clone(), "Role parity");
            assert_ne!(SemanticGraph::node_hash(&node), 0);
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
            root_id: prev.root_id,
            focused_id: prev.focused_id,
            nodes: prev.nodes.clone(),
            node_hashes: BTreeMap::new(),
        };
        let mut uncached_next = SemanticGraph {
            url: next.url.clone(),
            title: next.title.clone(),
            root_id: next.root_id,
            focused_id: next.focused_id,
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

    #[test]
    fn quantized_bounds_and_aria_states_update_merkle_hash_and_ignore_subpixel_jitter() {
        let mut base = SemanticGraph::new("https://example.org/form", "Form");
        let node = SemanticNode::new(NodeId(1), AriaRole::CheckBox, "Accept Terms")
            .with_bounds(BoundingBox {
                x: 10.1,
                y: 20.2,
                width: 100.3,
                height: 24.4,
            })
            .with_aria_states(&AriaStates {
                checked: Some(false),
                required: true,
                ..AriaStates::default()
            });
        base.upsert_node(node.clone());

        // Sub-pixel jitter that rounds to the same whole logical pixels must NOT change hash.
        let mut jittered = base.clone();
        let mut jittered_node = node.clone();
        jittered_node.bounds = Some(BoundingBox {
            x: 10.4,
            y: 19.8,
            width: 99.6,
            height: 24.1,
        });
        jittered.upsert_node(jittered_node);
        assert_eq!(base.merkle_root_hash(), jittered.merkle_root_hash());
        assert!(base.diff(&jittered).is_empty());

        // A real >= 1px layout shift MUST change merkle_root_hash and populate SemanticDiff::modified.
        let mut shifted = base.clone();
        let mut shifted_node = node.clone();
        shifted_node.bounds = Some(BoundingBox {
            x: 12.0,
            y: 20.0,
            width: 100.0,
            height: 24.0,
        });
        shifted.upsert_node(shifted_node);
        assert_ne!(base.merkle_root_hash(), shifted.merkle_root_hash());
        let shift_diff = base.diff(&shifted);
        assert_eq!(shift_diff.modified.len(), 1);
        assert_eq!(shift_diff.modified[0].id, NodeId(1));

        // Mutating an ARIA state (checked: false -> true) MUST change merkle_root_hash and diff.
        let mut toggled = base.clone();
        let mut toggled_node = node;
        toggled_node.set_aria_states(&AriaStates {
            checked: Some(true),
            required: true,
            ..AriaStates::default()
        });
        toggled.upsert_node(toggled_node);
        assert_ne!(base.merkle_root_hash(), toggled.merkle_root_hash());
        let state_diff = base.diff(&toggled);
        assert_eq!(state_diff.modified.len(), 1);
        assert_eq!(state_diff.modified[0].aria_states().checked, Some(true));
    }

    #[test]
    fn expanded_aria_roles_and_live_regions_extract_from_html() {
        let html = r#"<html><head><title>ARIA IR</title></head><body>
            <header>Top Banner</header>
            <search><input type="search" aria-label="Search Docs" /></search>
            <main>
                <h2>Section Heading</h2>
                <div role="tablist">
                    <button role="tab" aria-selected="true">Overview</button>
                    <button role="tab" aria-selected="false">Settings</button>
                </div>
                <div role="tabpanel">Panel Content</div>
                <table><tr><th>Name</th><td>Value</td></tr></table>
                <div role="alert">Invalid email address</div>
                <div role="status">Saved draft</div>
                <input type="checkbox" checked="checked" aria-label="Subscribe" />
            </main>
            <footer>Site Footer</footer>
        </body></html>"#;

        let doc = DomDocument::parse_html(html);
        let bounds = compute_layout(&doc, 1280, 720);
        let graph = extract_semantic_graph_from_dom("https://aria.example.org", &doc, &bounds);

        assert!(graph.root_id.is_some());
        assert!(graph.nodes.values().any(|n| n.role == AriaRole::Banner));
        assert!(graph.nodes.values().any(|n| n.role == AriaRole::Search));
        assert!(graph.nodes.values().any(|n| n.role == AriaRole::TabList));
        assert!(graph.nodes.values().any(|n| n.role == AriaRole::TabPanel));
        assert!(graph.nodes.values().any(|n| n.role == AriaRole::Row));
        assert!(graph.nodes.values().any(|n| n.role == AriaRole::Cell));
        assert!(graph.nodes.values().any(|n| n.role == AriaRole::ContentInfo));

        let heading = graph
            .nodes
            .values()
            .find(|n| n.role == AriaRole::Heading)
            .expect("heading should exist");
        assert_eq!(heading.aria_states().level, Some(2));

        let alert = graph
            .nodes
            .values()
            .find(|n| n.role == AriaRole::Alert)
            .expect("alert node should exist");
        assert_eq!(alert.text, "Invalid email address");
        assert_eq!(alert.aria_states().live, AriaLive::Assertive);

        let status = graph
            .nodes
            .values()
            .find(|n| n.role == AriaRole::Status)
            .expect("status node should exist");
        assert_eq!(status.text, "Saved draft");
        assert_eq!(status.aria_states().live, AriaLive::Polite);

        let checkbox = graph
            .nodes
            .values()
            .find(|n| n.role == AriaRole::CheckBox)
            .expect("checkbox node should exist");
        assert_eq!(checkbox.aria_states().checked, Some(true));
        assert!(checkbox.role.is_interactive());
    }

    #[test]
    fn project_compact_prunes_low_priority_nodes_and_preserves_interactive_within_budget() {
        let mut graph = SemanticGraph::new("https://example.org/compact", "Compact");
        let mut children = Vec::new();
        graph.upsert_node(SemanticNode::new(NodeId(2), AriaRole::Button, "Submit"));
        children.push(NodeId(2));
        graph.upsert_node(SemanticNode::new(NodeId(3), AriaRole::Alert, "Error: required"));
        children.push(NodeId(3));

        for id in 4..=40 {
            children.push(NodeId(id));
            graph.upsert_node(SemanticNode::new(
                NodeId(id),
                AriaRole::Paragraph,
                format!("Low priority boilerplate paragraph number {id} with extra filler text."),
            ));
        }

        let mut hidden_btn = SemanticNode::new(NodeId(41), AriaRole::Button, "Hidden");
        hidden_btn.set_aria_states(&AriaStates {
            hidden: true,
            ..AriaStates::default()
        });
        children.push(NodeId(41));
        graph.upsert_node(hidden_btn);

        let mut root = SemanticNode::new(NodeId(1), AriaRole::Document, "Compact");
        root.children = children;
        graph.root_id = Some(NodeId(1));
        graph.upsert_node(root);

        let budget = 80;
        let compact = graph.project_compact(budget);
        assert!(
            compact.estimated_tokens() <= budget,
            "projected tokens {} exceeded budget {budget}",
            compact.estimated_tokens()
        );
        assert!(compact.nodes.len() < graph.nodes.len());
        assert!(compact.nodes.contains_key(&NodeId(1)));
        assert!(compact.nodes.contains_key(&NodeId(2)));
        assert!(compact.nodes.contains_key(&NodeId(3)));
        assert!(!compact.nodes.contains_key(&NodeId(41)));
    }
}
