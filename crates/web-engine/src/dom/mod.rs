//! Pure-Rust HTML5 DOM tree backed by `html5ever` plus CSS computed-style cascade.
//!
//! Designed to be 100% `Send + Sync` after parsing finishes, with zero C/C++ or
//! `MPL-2.0` CSS parser dependencies.

mod css;
mod sink;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use html5ever::parse_document;
use html5ever::tendril::TendrilSink;
use serde::{Deserialize, Serialize};

use self::css::{
    ParsedCompoundSelector, ParsedSelector, SelectorIndex, apply_css_declaration, apply_ua_defaults,
};
use self::sink::ArenaTreeSink;

pub use self::css::{parse_css_declarations, parse_css_rules};

/// Index into [`DomDocument::nodes`].
pub type DomNodeId = usize;

/// Maximum DOM/graph traversal depth enforced across iterative tree walks.
pub const MAX_DOM_DEPTH: usize = 512;

/// CSS `white-space` computed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CssWhiteSpace {
    /// Collapse whitespace sequences and wrap lines normally (`normal`).
    #[default]
    Normal,
    /// Collapse whitespace sequences without wrapping lines (`nowrap`).
    Nowrap,
    /// Preserve whitespace and line breaks literally without wrapping (`pre`).
    Pre,
    /// Preserve whitespace and line breaks while allowing line wrapping (`pre-wrap`).
    PreWrap,
    /// Collapse horizontal spaces while preserving explicit line breaks (`pre-line`).
    PreLine,
    /// Preserve all whitespace and allow line breaks after any space (`break-spaces`).
    BreakSpaces,
}

impl CssWhiteSpace {
    /// Returns `true` if this `white-space` mode preserves leading/trailing spaces and indentation.
    #[must_use]
    pub const fn preserves_indentation(self) -> bool {
        matches!(self, Self::Pre | Self::PreWrap | Self::BreakSpaces)
    }

    /// Parses a CSS `white-space` property value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "normal" => Some(Self::Normal),
            "nowrap" => Some(Self::Nowrap),
            "pre" => Some(Self::Pre),
            "pre-wrap" => Some(Self::PreWrap),
            "pre-line" => Some(Self::PreLine),
            "break-spaces" => Some(Self::BreakSpaces),
            _ => None,
        }
    }
}

/// CSS `display` computed value (subset relevant to layout & semantic visibility).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CssDisplay {
    /// Block-level box (`block`, `list-item`, `table`, etc.).
    #[default]
    Block,
    /// Inline box (`inline`).
    Inline,
    /// Inline-level block container (`inline-block`).
    InlineBlock,
    /// Flexible box container (`flex`, `inline-flex`).
    Flex,
    /// CSS Grid container (`grid`, `inline-grid`).
    Grid,
    /// Element and subtree are omitted from layout and semantic trees (`none`).
    None,
}

impl CssDisplay {
    /// Parses a CSS `display` property value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "block" | "list-item" | "table" | "table-row" | "table-cell" => Some(Self::Block),
            "inline" => Some(Self::Inline),
            "inline-block" => Some(Self::InlineBlock),
            "flex" | "inline-flex" => Some(Self::Flex),
            "grid" | "inline-grid" => Some(Self::Grid),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// Computed CSS properties for a DOM element.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComputedStyle {
    /// Computed `display` box mode.
    pub display: CssDisplay,
    /// Whether `visibility: hidden` or `visibility: collapse` is active.
    pub visibility_hidden: bool,
    /// Computed `white-space` handling mode (inherited).
    pub white_space: CssWhiteSpace,
    /// Computed `font-family` stack, if specified or inherited.
    pub font_family: Option<String>,
    /// Explicit computed `width` in CSS pixels, if specified.
    pub width_px: Option<f32>,
    /// Explicit computed `height` in CSS pixels, if specified.
    pub height_px: Option<f32>,
    /// `true` for row flex direction; `false` for column flex direction.
    pub flex_direction_row: bool,
    /// Uniform computed `padding` in CSS pixels.
    pub padding_px: f32,
    /// Uniform computed `margin` in CSS pixels.
    pub margin_px: f32,
}

impl Default for ComputedStyle {
    fn default() -> Self {
        Self {
            display: CssDisplay::Block,
            visibility_hidden: false,
            white_space: CssWhiteSpace::Normal,
            font_family: None,
            width_px: None,
            height_px: None,
            flex_direction_row: true,
            padding_px: 0.0,
            margin_px: 0.0,
        }
    }
}

impl ComputedStyle {
    /// Returns `true` when `font-family` indicates a monospace/code font.
    #[must_use]
    pub fn is_monospace(&self) -> bool {
        let Some(ref fam) = self.font_family else {
            return false;
        };
        let lower = fam.to_ascii_lowercase();
        const MONOSPACE_HINTS: &[&str] = &[
            "monospace",
            "ui-monospace",
            "fira code",
            "firacode",
            "jetbrains mono",
            "consolas",
            "menlo",
            "monaco",
            "courier",
            "sfmono",
            "sf mono",
            "source code pro",
            "roboto mono",
            "ubuntu mono",
            "cascadia",
            "inconsolata",
            "dejavu sans mono",
            "liberation mono",
            "hack",
        ];
        MONOSPACE_HINTS.iter().any(|hint| lower.contains(hint))
    }

    /// Returns `true` if this element is hidden via `display: none` or `visibility: hidden`.
    #[must_use]
    pub const fn is_hidden(&self) -> bool {
        matches!(self.display, CssDisplay::None) || self.visibility_hidden
    }
}

/// Element payload inside a [`DomNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementData {
    /// Lowercased HTML tag name (e.g., `"div"`, `"button"`, `"a"`).
    pub tag_name: String,
    /// Element attributes keyed by lowercased attribute name.
    pub attributes: BTreeMap<String, String>,
    /// Optional document-fragment root ID for `<template>` elements.
    pub template_contents: Option<DomNodeId>,
}

impl ElementData {
    /// Returns an attribute value by lowercase name.
    #[must_use]
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attributes.get(name).map(String::as_str)
    }

    /// Returns whitespace-separated CSS class tokens from `class="..."`.
    pub fn classes(&self) -> impl Iterator<Item = &str> {
        self.attr("class")
            .unwrap_or_default()
            .split_ascii_whitespace()
    }

    /// Returns `true` if the element has the given CSS class token.
    #[must_use]
    pub fn has_class(&self, class_name: &str) -> bool {
        self.classes().any(|c| c == class_name)
    }
}

/// Kind of node stored in [`DomDocument`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomNodeData {
    /// Root document container node.
    Document,
    /// HTML DOCTYPE declaration node.
    Doctype {
        /// Declared document type name (e.g., `"html"`).
        name: String,
    },
    /// HTML element node with tag name and attributes.
    Element(ElementData),
    /// Character data text node.
    Text(String),
    /// HTML comment node.
    Comment(String),
}

/// Arena-allocated DOM node.
#[derive(Debug, Clone, PartialEq)]
pub struct DomNode {
    /// Unique arena index of this node within [`DomDocument::nodes`].
    pub id: DomNodeId,
    /// Parent node index, or `None` for the document root.
    pub parent: Option<DomNodeId>,
    /// Ordered child node indices.
    pub children: Vec<DomNodeId>,
    /// Node payload distinguishing elements, text, comments, and document roots.
    pub data: DomNodeData,
    /// Cascaded and inherited CSS [`ComputedStyle`] for this node.
    pub computed_style: ComputedStyle,
}

/// Simple parsed CSS rule (`selector { prop: val; ... }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CssRule {
    /// Raw CSS selector list preceding the declaration block.
    pub selector: String,
    /// Ordered `(property, value)` declarations parsed from the rule body.
    pub declarations: Vec<(String, String)>,
}

/// Arena-backed Pure-Rust HTML5 document with computed CSS styles.
#[derive(Debug, Clone)]
pub struct DomDocument {
    /// Arena index of the root [`DomNodeData::Document`] node.
    pub root: DomNodeId,
    /// Flat arena storage of all parsed [`DomNode`] instances.
    pub nodes: Vec<DomNode>,
    /// Raw CSS text collected from `<style>` elements.
    pub stylesheets: Vec<String>,
    /// Raw JavaScript source text collected from inline `<script>` elements.
    pub scripts: Vec<String>,
    /// Non-fatal HTML5 parse errors reported by `html5ever`.
    pub parse_errors: Vec<String>,
}

impl DomDocument {
    /// Parses an HTML document string using `html5ever` and computes CSS styles.
    #[must_use]
    pub fn parse_html(html: &str) -> Self {
        let sink = ArenaTreeSink::new();
        let mut doc = parse_document(sink, Default::default())
            .from_utf8()
            .one(html.as_bytes());
        doc.collect_styles_and_scripts();
        doc.compute_styles();
        doc
    }

    /// Returns a node by ID.
    #[must_use]
    pub fn node(&self, id: DomNodeId) -> Option<&DomNode> {
        self.nodes.get(id)
    }

    /// Returns the document `<title>` text if present.
    #[must_use]
    pub fn title(&self) -> Option<String> {
        for node in &self.nodes {
            if let DomNodeData::Element(el) = &node.data
                && el.tag_name == "title"
            {
                let t = self.collect_text(node.id).trim().to_owned();
                if !t.is_empty() {
                    return Some(t);
                }
            }
        }
        None
    }

    /// Returns the raw concatenated text inside a subtree without collapsing whitespace.
    #[must_use]
    pub fn collect_text(&self, id: DomNodeId) -> String {
        let mut out = String::new();
        self.collect_text_into(id, &mut out);
        out
    }

    fn collect_text_into(&self, id: DomNodeId, out: &mut String) {
        let mut stack = vec![(id, 0usize)];
        while let Some((curr_id, depth)) = stack.pop() {
            let Some(node) = self.nodes.get(curr_id) else {
                continue;
            };
            match &node.data {
                DomNodeData::Text(t) => out.push_str(t),
                DomNodeData::Element(el) if matches!(el.tag_name.as_str(), "script" | "style") => {}
                DomNodeData::Element(_) | DomNodeData::Document => {
                    if depth < MAX_DOM_DEPTH {
                        for &child in node.children.iter().rev() {
                            stack.push((child, depth + 1));
                        }
                    }
                }
                DomNodeData::Doctype { .. } | DomNodeData::Comment(_) => {}
            }
        }
    }

    /// Returns the `<body>` element ID if present, otherwise the document root.
    #[must_use]
    pub fn body_or_root(&self) -> DomNodeId {
        for node in &self.nodes {
            if let DomNodeData::Element(el) = &node.data
                && el.tag_name == "body"
            {
                return node.id;
            }
        }
        self.root
    }

    /// Returns the computed style of a node.
    #[must_use]
    pub fn computed_style(&self, id: DomNodeId) -> ComputedStyle {
        self.nodes
            .get(id)
            .map(|n| n.computed_style.clone())
            .unwrap_or_default()
    }

    fn collect_styles_and_scripts(&mut self) {
        let mut styles = Vec::new();
        let mut scripts = Vec::new();
        for node in &self.nodes {
            if let DomNodeData::Element(el) = &node.data {
                if el.tag_name == "style" {
                    let mut css = String::new();
                    for &c in &node.children {
                        if let Some(DomNode {
                            data: DomNodeData::Text(t),
                            ..
                        }) = self.nodes.get(c)
                        {
                            css.push_str(t);
                        }
                    }
                    if !css.trim().is_empty() {
                        styles.push(css);
                    }
                } else if el.tag_name == "script" {
                    let mut js = String::new();
                    for &c in &node.children {
                        if let Some(DomNode {
                            data: DomNodeData::Text(t),
                            ..
                        }) = self.nodes.get(c)
                        {
                            js.push_str(t);
                        }
                    }
                    if !js.trim().is_empty() {
                        scripts.push(js);
                    }
                }
            }
        }
        self.stylesheets = styles;
        self.scripts = scripts;
    }

    fn compute_styles(&mut self) {
        let mut rules = Vec::new();
        for css in &self.stylesheets {
            rules.extend(parse_css_rules(css));
        }

        let selector_index = SelectorIndex::build(&rules);

        // Top-down cascade so inherited properties (`white-space`, `font-family`, `visibility`)
        // propagate naturally from ancestors to descendants.
        let root = self.root;
        self.compute_subtree_styles(root, &ComputedStyle::default(), &rules, &selector_index);
    }

    fn compute_subtree_styles(
        &mut self,
        root_id: DomNodeId,
        root_parent_style: &ComputedStyle,
        rules: &[CssRule],
        selector_index: &SelectorIndex,
    ) {
        let mut stack: Vec<(DomNodeId, ComputedStyle, usize)> =
            vec![(root_id, root_parent_style.clone(), 0)];
        let mut matched: Vec<(u32, usize)> = Vec::new();

        while let Some((node_id, parent_style, depth)) = stack.pop() {
            let mut style = ComputedStyle {
                display: CssDisplay::Block,
                visibility_hidden: parent_style.visibility_hidden,
                white_space: parent_style.white_space,
                font_family: parent_style.font_family.clone(),
                width_px: None,
                height_px: None,
                flex_direction_row: true,
                padding_px: 0.0,
                margin_px: 0.0,
            };

            if let Some(DomNode {
                data: DomNodeData::Element(el),
                ..
            }) = self.nodes.get(node_id)
            {
                // Apply UA defaults based on HTML tag.
                apply_ua_defaults(el, &mut style);

                // Apply matching stylesheet rules in specificity order using indexed buckets.
                if !rules.is_empty() {
                    matched.clear();
                    self.collect_matching_rules(node_id, el, selector_index, &mut matched);
                    matched.sort_unstable_by_key(|&(spec, order)| (spec, order));
                    for &(_, order) in &matched {
                        for (prop, val) in &rules[order].declarations {
                            apply_css_declaration(prop, val, &mut style);
                        }
                    }
                }

                // Apply inline `style="..."` with highest specificity.
                if let Some(inline) = el.attr("style") {
                    for (prop, val) in parse_css_declarations(inline) {
                        apply_css_declaration(&prop, &val, &mut style);
                    }
                }
            }

            if let Some(node) = self.nodes.get_mut(node_id) {
                if depth < MAX_DOM_DEPTH {
                    for &child in node.children.iter().rev() {
                        stack.push((child, style.clone(), depth + 1));
                    }
                }
                node.computed_style = style;
            }
        }
    }

    fn collect_matching_rules(
        &self,
        node_id: DomNodeId,
        el: &ElementData,
        selector_index: &SelectorIndex,
        matched: &mut Vec<(u32, usize)>,
    ) {
        if let Some(id) = el.attr("id")
            && let Some(bucket) = selector_index.by_id.get(id)
        {
            self.match_selector_bucket(node_id, el, bucket, matched);
        }

        for cls in el.classes() {
            if let Some(bucket) = selector_index.by_class.get(cls) {
                self.match_selector_bucket(node_id, el, bucket, matched);
            }
        }

        if el.tag_name.bytes().all(|b| !b.is_ascii_uppercase()) {
            if let Some(bucket) = selector_index.by_tag.get(el.tag_name.as_str()) {
                self.match_selector_bucket(node_id, el, bucket, matched);
            }
        } else {
            let lower = el.tag_name.to_ascii_lowercase();
            if let Some(bucket) = selector_index.by_tag.get(lower.as_str()) {
                self.match_selector_bucket(node_id, el, bucket, matched);
            }
        }

        if !selector_index.fallback.is_empty() {
            self.match_selector_bucket(node_id, el, &selector_index.fallback, matched);
        }
    }

    fn match_selector_bucket(
        &self,
        node_id: DomNodeId,
        el: &ElementData,
        bucket: &[ParsedSelector],
        matched: &mut Vec<(u32, usize)>,
    ) {
        for sel in bucket {
            if !sel.rightmost.matches_element(el) {
                continue;
            }
            if !sel.ancestors.is_empty() && !self.ancestors_match(node_id, &sel.ancestors) {
                continue;
            }
            if let Some(existing) = matched.iter_mut().find(|(_, order)| *order == sel.rule_idx) {
                if sel.specificity > existing.0 {
                    existing.0 = sel.specificity;
                }
            } else {
                matched.push((sel.specificity, sel.rule_idx));
            }
        }
    }

    fn ancestors_match(&self, node_id: DomNodeId, ancestors: &[ParsedCompoundSelector]) -> bool {
        let mut current = self.nodes.get(node_id).and_then(|n| n.parent);
        for part in ancestors.iter().rev() {
            let mut found = None;
            while let Some(anc_id) = current {
                if let Some(DomNode {
                    data: DomNodeData::Element(anc_el),
                    ..
                }) = self.nodes.get(anc_id)
                    && part.matches_element(anc_el)
                {
                    found = Some(anc_id);
                    break;
                }
                current = self.nodes.get(anc_id).and_then(|n| n.parent);
            }
            let Some(matched_anc) = found else {
                return false;
            };
            current = self.nodes.get(matched_anc).and_then(|n| n.parent);
        }
        true
    }
}
