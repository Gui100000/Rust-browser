//! Pure-Rust HTML5 DOM tree backed by `html5ever` plus CSS computed-style cascade.
//!
//! Designed to be 100% `Send + Sync` after parsing finishes, with zero C/C++ or
//! `MPL-2.0` CSS parser dependencies.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use html5ever::interface::{ElemName, ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::tendril::{StrTendril, TendrilSink};
use html5ever::{Attribute, LocalName, Namespace, QualName, parse_document};
use serde::{Deserialize, Serialize};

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
            if let DomNodeData::Element(el) = &node.data {
                if el.tag_name == "title" {
                    let t = self.collect_text(node.id).trim().to_owned();
                    if !t.is_empty() {
                        return Some(t);
                    }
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
            if let DomNodeData::Element(el) = &node.data {
                if el.tag_name == "body" {
                    return node.id;
                }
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
        if let Some(id) = el.attr("id") {
            if let Some(bucket) = selector_index.by_id.get(id) {
                self.match_selector_bucket(node_id, el, bucket, matched);
            }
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
                {
                    if part.matches_element(anc_el) {
                        found = Some(anc_id);
                        break;
                    }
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

#[derive(Debug, Clone)]
struct ParsedCompoundSelector {
    tag: Option<String>,
    classes: Vec<String>,
    ids: Vec<String>,
    attrs: Vec<(String, Option<String>)>,
    specificity: u32,
}

impl ParsedCompoundSelector {
    fn parse(compound: &str) -> Option<Self> {
        // Strip pseudo-classes like :hover, :first-child for static matching,
        // ignoring colons inside `[...]` attribute selectors or quoted strings.
        let base = strip_pseudo_classes(compound);
        if base.is_empty() || base == "*" {
            return Some(Self {
                tag: None,
                classes: Vec::new(),
                ids: Vec::new(),
                attrs: Vec::new(),
                specificity: 0,
            });
        }

        let mut tag = None;
        let mut classes = Vec::new();
        let mut ids = Vec::new();
        let mut attrs = Vec::new();
        let mut specificity: u32 = 0;

        let bytes = base.as_bytes();
        let mut i = 0;

        // Optional leading tag name.
        if !matches!(bytes[0], b'.' | b'#' | b'[') {
            let start = i;
            while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[') {
                i += 1;
            }
            let raw_tag = &base[start..i];
            if raw_tag != "*" {
                tag = Some(raw_tag.to_ascii_lowercase());
                specificity += 1;
            }
        }

        while i < bytes.len() {
            match bytes[i] {
                b'.' => {
                    i += 1;
                    let start = i;
                    while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[') {
                        i += 1;
                    }
                    classes.push(base[start..i].to_owned());
                    specificity += 10;
                }
                b'#' => {
                    i += 1;
                    let start = i;
                    while i < bytes.len() && !matches!(bytes[i], b'.' | b'#' | b'[') {
                        i += 1;
                    }
                    ids.push(base[start..i].to_owned());
                    specificity += 100;
                }
                b'[' => {
                    i += 1;
                    let start = i;
                    let mut quote: Option<u8> = None;
                    let mut escaped = false;
                    while i < bytes.len() {
                        let b = bytes[i];
                        if let Some(q) = quote {
                            if escaped {
                                escaped = false;
                            } else if b == b'\\' {
                                escaped = true;
                            } else if b == q {
                                quote = None;
                            }
                        } else if b == b'"' || b == b'\'' {
                            quote = Some(b);
                        } else if b == b']' {
                            break;
                        }
                        i += 1;
                    }
                    let expr = &base[start..i];
                    if i < bytes.len() && bytes[i] == b']' {
                        i += 1;
                    }
                    if let Some((attr_name, expected)) = expr.split_once('=') {
                        let attr_name = attr_name.trim().to_ascii_lowercase();
                        let expected = unquote_attr_value(expected.trim()).to_owned();
                        attrs.push((attr_name, Some(expected)));
                    } else {
                        attrs.push((expr.trim().to_ascii_lowercase(), None));
                    }
                    specificity += 10;
                }
                _ => return None,
            }
        }

        Some(Self {
            tag,
            classes,
            ids,
            attrs,
            specificity,
        })
    }

    fn matches_element(&self, el: &ElementData) -> bool {
        if let Some(tag) = &self.tag {
            if !el.tag_name.eq_ignore_ascii_case(tag) {
                return false;
            }
        }
        for id in &self.ids {
            if el.attr("id") != Some(id.as_str()) {
                return false;
            }
        }
        for cls in &self.classes {
            if !el.has_class(cls) {
                return false;
            }
        }
        for (attr_name, expected) in &self.attrs {
            match expected {
                Some(exp) => {
                    if el.attr(attr_name) != Some(exp.as_str()) {
                        return false;
                    }
                }
                None => {
                    if el.attr(attr_name).is_none() {
                        return false;
                    }
                }
            }
        }
        true
    }
}

#[derive(Debug, Clone)]
struct ParsedSelector {
    rule_idx: usize,
    specificity: u32,
    rightmost: ParsedCompoundSelector,
    ancestors: Vec<ParsedCompoundSelector>,
}

#[derive(Debug, Default)]
struct SelectorIndex {
    by_id: HashMap<String, Vec<ParsedSelector>>,
    by_class: HashMap<String, Vec<ParsedSelector>>,
    by_tag: HashMap<String, Vec<ParsedSelector>>,
    fallback: Vec<ParsedSelector>,
}

impl SelectorIndex {
    fn build(rules: &[CssRule]) -> Self {
        let mut index = Self::default();
        for (rule_idx, rule) in rules.iter().enumerate() {
            for raw_sel in split_selector_list(&rule.selector) {
                let sel = raw_sel.trim();
                if sel.is_empty() {
                    continue;
                }
                let parts = split_combinator_parts(sel);
                if parts.is_empty() {
                    continue;
                }
                let mut parsed_parts = Vec::with_capacity(parts.len());
                let mut total_spec = 0u32;
                let mut valid = true;
                for part in parts {
                    if let Some(parsed) = ParsedCompoundSelector::parse(part) {
                        total_spec += parsed.specificity;
                        parsed_parts.push(parsed);
                    } else {
                        valid = false;
                        break;
                    }
                }
                if !valid {
                    continue;
                }
                let Some(rightmost) = parsed_parts.pop() else {
                    continue;
                };
                let parsed_selector = ParsedSelector {
                    rule_idx,
                    specificity: total_spec,
                    rightmost,
                    ancestors: parsed_parts,
                };
                index.insert(parsed_selector);
            }
        }
        index
    }

    fn insert(&mut self, selector: ParsedSelector) {
        if let Some(id) = selector.rightmost.ids.first() {
            self.by_id.entry(id.clone()).or_default().push(selector);
        } else if let Some(cls) = selector.rightmost.classes.first() {
            self.by_class.entry(cls.clone()).or_default().push(selector);
        } else if let Some(tag) = selector.rightmost.tag.as_ref() {
            self.by_tag.entry(tag.clone()).or_default().push(selector);
        } else {
            self.fallback.push(selector);
        }
    }
}

fn split_selector_list(selector_list: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = selector_list.as_bytes();
    let mut start = 0usize;
    let mut bracket_depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'[' {
            bracket_depth += 1;
        } else if b == b']' {
            bracket_depth = bracket_depth.saturating_sub(1);
        } else if b == b',' && bracket_depth == 0 {
            out.push(&selector_list[start..i]);
            start = i + 1;
        }
    }
    out.push(&selector_list[start..]);
    out
}

fn split_combinator_parts(selector: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = selector.as_bytes();
    let mut start: Option<usize> = None;
    let mut bracket_depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            if start.is_none() {
                start = Some(i);
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
            if start.is_none() {
                start = Some(i);
            }
        } else if b == b'[' {
            bracket_depth += 1;
            if start.is_none() {
                start = Some(i);
            }
        } else if b == b']' {
            bracket_depth = bracket_depth.saturating_sub(1);
            if start.is_none() {
                start = Some(i);
            }
        } else if bracket_depth == 0 && b.is_ascii_whitespace() {
            if let Some(s) = start.take() {
                let part = &selector[s..i];
                if part != ">" {
                    out.push(part);
                }
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }

    if let Some(s) = start {
        let part = &selector[s..];
        if part != ">" {
            out.push(part);
        }
    }
    out
}

fn apply_ua_defaults(el: &ElementData, style: &mut ComputedStyle) {
    match el.tag_name.as_str() {
        "head" | "script" | "style" | "meta" | "link" | "title" | "template" | "noscript" => {
            style.display = CssDisplay::None;
        }
        "span" | "a" | "strong" | "em" | "b" | "i" | "small" | "label" | "abbr" | "sub" | "sup" => {
            style.display = CssDisplay::Inline;
        }
        "button" | "input" | "select" | "textarea" | "img" => {
            style.display = CssDisplay::InlineBlock;
        }
        "pre" | "xmp" | "plaintext" => {
            style.display = CssDisplay::Block;
            style.white_space = CssWhiteSpace::Pre;
            if style.font_family.is_none() {
                style.font_family = Some("monospace".to_owned());
            }
        }
        "code" | "kbd" | "samp" | "tt" => {
            style.display = CssDisplay::Inline;
            if style.font_family.is_none() {
                style.font_family = Some("monospace".to_owned());
            }
        }
        _ => {
            style.display = CssDisplay::Block;
        }
    }

    if el.attr("hidden").is_some() {
        style.display = CssDisplay::None;
    }
}

fn apply_css_declaration(prop: &str, value: &str, style: &mut ComputedStyle) {
    let val = value
        .split("!important")
        .next()
        .unwrap_or(value)
        .trim();
    match prop {
        "display" => {
            if let Some(d) = CssDisplay::parse(val) {
                style.display = d;
            }
        }
        "visibility" => {
            let lower = val.to_ascii_lowercase();
            if lower == "hidden" || lower == "collapse" {
                style.visibility_hidden = true;
            } else if lower == "visible" {
                style.visibility_hidden = false;
            }
        }
        "white-space" => {
            if let Some(ws) = CssWhiteSpace::parse(val) {
                style.white_space = ws;
            }
        }
        "font-family" => {
            if !val.is_empty() {
                style.font_family = Some(val.to_owned());
            }
        }
        "width" => {
            if let Some(px) = parse_px(val) {
                style.width_px = Some(px);
            }
        }
        "height" => {
            if let Some(px) = parse_px(val) {
                style.height_px = Some(px);
            }
        }
        "flex-direction" => {
            style.flex_direction_row = !val.to_ascii_lowercase().starts_with("column");
        }
        "padding" => {
            if let Some(px) = parse_px(val.split_ascii_whitespace().next().unwrap_or(val)) {
                style.padding_px = px;
            }
        }
        "margin" => {
            if let Some(px) = parse_px(val.split_ascii_whitespace().next().unwrap_or(val)) {
                style.margin_px = px;
            }
        }
        _ => {}
    }
}

fn parse_px(value: &str) -> Option<f32> {
    let trimmed = value.trim().to_ascii_lowercase();
    if let Some(num) = trimmed.strip_suffix("px") {
        num.trim().parse::<f32>().ok().filter(|v| *v >= 0.0)
    } else if trimmed == "0" {
        Some(0.0)
    } else {
        None
    }
}

/// Parses CSS stylesheet text into [`CssRule`] entries (ignoring `/* ... */` comments and `@` rules).
#[must_use]
pub fn parse_css_rules(css: &str) -> Vec<CssRule> {
    let cleaned = strip_css_comments(css);
    let mut rules = Vec::new();
    let mut chars = cleaned.chars().peekable();
    let mut current_selector = String::new();

    while let Some(ch) = chars.next() {
        if ch == '{' {
            let selector = current_selector.trim().to_owned();
            current_selector.clear();
            let mut body = String::new();
            let mut depth = 1usize;
            for bch in chars.by_ref() {
                if bch == '{' {
                    depth += 1;
                    body.push(bch);
                } else if bch == '}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                    body.push(bch);
                } else {
                    body.push(bch);
                }
            }
            if !selector.is_empty() && !selector.starts_with('@') {
                let declarations = parse_css_declarations(&body);
                if !declarations.is_empty() {
                    rules.push(CssRule {
                        selector,
                        declarations,
                    });
                }
            }
        } else if ch == ';' && current_selector.trim_start().starts_with('@') {
            current_selector.clear();
        } else {
            current_selector.push(ch);
        }
    }

    rules
}

/// Parses `prop: value; prop2: value2` declarations into lowercase property pairs.
#[must_use]
pub fn parse_css_declarations(decls: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for item in decls.split(';') {
        if let Some((prop, val)) = item.split_once(':') {
            let p = prop.trim().to_ascii_lowercase();
            let v = val.trim().to_owned();
            if !p.is_empty() && !v.is_empty() {
                out.push((p, v));
            }
        }
    }
    out
}

fn strip_pseudo_classes(compound: &str) -> &str {
    let bytes = compound.as_bytes();
    let mut bracket_depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'[' {
            bracket_depth += 1;
        } else if b == b']' {
            bracket_depth = bracket_depth.saturating_sub(1);
        } else if b == b':' && bracket_depth == 0 {
            return compound[..i].trim();
        }
    }

    compound.trim()
}

fn unquote_attr_value(value: &str) -> &str {
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn strip_css_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find("*/") {
            rest = &after_open[end + 2..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// html5ever::interface::TreeSink implementation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct OwnedElemName(QualName);

impl ElemName for OwnedElemName {
    fn ns(&self) -> &Namespace {
        &self.0.ns
    }

    fn local_name(&self) -> &LocalName {
        &self.0.local
    }
}

struct SinkState {
    nodes: Vec<DomNode>,
    qual_names: Vec<Option<QualName>>,
    parse_errors: Vec<String>,
}

struct ArenaTreeSink {
    state: RefCell<SinkState>,
}

impl ArenaTreeSink {
    fn new() -> Self {
        let root_node = DomNode {
            id: 0,
            parent: None,
            children: Vec::new(),
            data: DomNodeData::Document,
            computed_style: ComputedStyle::default(),
        };
        Self {
            state: RefCell::new(SinkState {
                nodes: vec![root_node],
                qual_names: vec![None],
                parse_errors: Vec::new(),
            }),
        }
    }

    fn alloc_node(&self, data: DomNodeData, qual_name: Option<QualName>) -> DomNodeId {
        let mut st = self.state.borrow_mut();
        let id = st.nodes.len();
        st.nodes.push(DomNode {
            id,
            parent: None,
            children: Vec::new(),
            data,
            computed_style: ComputedStyle::default(),
        });
        st.qual_names.push(qual_name);
        id
    }

    fn detach_from_parent(st: &mut SinkState, target: DomNodeId) {
        if let Some(parent_id) = st.nodes[target].parent.take() {
            if let Some(parent) = st.nodes.get_mut(parent_id) {
                parent.children.retain(|&c| c != target);
            }
        }
    }

    fn append_child_node(st: &mut SinkState, parent: DomNodeId, child: DomNodeId) {
        Self::detach_from_parent(st, child);
        st.nodes[child].parent = Some(parent);
        st.nodes[parent].children.push(child);
    }
}

impl TreeSink for ArenaTreeSink {
    type Handle = DomNodeId;
    type Output = DomDocument;
    type ElemName<'a> = OwnedElemName;

    fn finish(self) -> Self::Output {
        let st = self.state.into_inner();
        DomDocument {
            root: 0,
            nodes: st.nodes,
            stylesheets: Vec::new(),
            scripts: Vec::new(),
            parse_errors: st.parse_errors,
        }
    }

    fn parse_error(&self, msg: Cow<'static, str>) {
        self.state.borrow_mut().parse_errors.push(msg.into_owned());
    }

    fn get_document(&self) -> Self::Handle {
        0
    }

    fn elem_name<'a>(&'a self, target: &'a Self::Handle) -> Self::ElemName<'a> {
        let st = self.state.borrow();
        let qn = st
            .qual_names
            .get(*target)
            .and_then(Clone::clone)
            .unwrap_or_else(|| QualName::new(None, Namespace::from(""), LocalName::from("")));
        OwnedElemName(qn)
    }

    fn create_element(
        &self,
        name: QualName,
        attrs: Vec<Attribute>,
        flags: ElementFlags,
    ) -> Self::Handle {
        let template_contents = if flags.template {
            Some(self.alloc_node(DomNodeData::Document, None))
        } else {
            None
        };
        let mut attr_map = BTreeMap::new();
        for attr in attrs {
            attr_map.insert(
                str::to_ascii_lowercase(&attr.name.local),
                attr.value.to_string(),
            );
        }
        let tag_name = str::to_ascii_lowercase(&name.local);
        self.alloc_node(
            DomNodeData::Element(ElementData {
                tag_name,
                attributes: attr_map,
                template_contents,
            }),
            Some(name),
        )
    }

    fn create_comment(&self, text: StrTendril) -> Self::Handle {
        self.alloc_node(DomNodeData::Comment(text.to_string()), None)
    }

    fn create_pi(&self, _target: StrTendril, data: StrTendril) -> Self::Handle {
        self.alloc_node(DomNodeData::Comment(data.to_string()), None)
    }

    fn append(&self, parent: &Self::Handle, child: NodeOrText<Self::Handle>) {
        let mut st = self.state.borrow_mut();
        match child {
            NodeOrText::AppendNode(id) => Self::append_child_node(&mut st, *parent, id),
            NodeOrText::AppendText(text) => {
                // Merge consecutive text nodes for clean DOM traversal.
                if let Some(&last_id) = st.nodes[*parent].children.last() {
                    if let DomNodeData::Text(ref mut existing) = st.nodes[last_id].data {
                        existing.push_str(&text);
                        return;
                    }
                }
                let id = st.nodes.len();
                st.nodes.push(DomNode {
                    id,
                    parent: Some(*parent),
                    children: Vec::new(),
                    data: DomNodeData::Text(text.to_string()),
                    computed_style: ComputedStyle::default(),
                });
                st.qual_names.push(None);
                st.nodes[*parent].children.push(id);
            }
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &Self::Handle,
        prev_element: &Self::Handle,
        child: NodeOrText<Self::Handle>,
    ) {
        let has_parent = self.state.borrow().nodes[*element].parent.is_some();
        if has_parent {
            self.append_before_sibling(element, child);
        } else {
            self.append(prev_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        name: StrTendril,
        _public_id: StrTendril,
        _system_id: StrTendril,
    ) {
        let id = self.alloc_node(
            DomNodeData::Doctype {
                name: name.to_string(),
            },
            None,
        );
        let mut st = self.state.borrow_mut();
        Self::append_child_node(&mut st, 0, id);
    }

    fn get_template_contents(&self, target: &Self::Handle) -> Self::Handle {
        let st = self.state.borrow();
        if let DomNodeData::Element(el) = &st.nodes[*target].data {
            if let Some(tc) = el.template_contents {
                return tc;
            }
        }
        *target
    }

    fn same_node(&self, x: &Self::Handle, y: &Self::Handle) -> bool {
        x == y
    }

    fn set_quirks_mode(&self, _mode: QuirksMode) {}

    fn append_before_sibling(&self, sibling: &Self::Handle, new_node: NodeOrText<Self::Handle>) {
        let mut st = self.state.borrow_mut();
        let Some(parent) = st.nodes[*sibling].parent else {
            return;
        };
        let new_id = match new_node {
            NodeOrText::AppendNode(id) => {
                Self::detach_from_parent(&mut st, id);
                st.nodes[id].parent = Some(parent);
                id
            }
            NodeOrText::AppendText(text) => {
                let id = st.nodes.len();
                st.nodes.push(DomNode {
                    id,
                    parent: Some(parent),
                    children: Vec::new(),
                    data: DomNodeData::Text(text.to_string()),
                    computed_style: ComputedStyle::default(),
                });
                st.qual_names.push(None);
                id
            }
        };
        if let Some(pos) = st.nodes[parent].children.iter().position(|&c| c == *sibling) {
            st.nodes[parent].children.insert(pos, new_id);
        } else {
            st.nodes[parent].children.push(new_id);
        }
    }

    fn add_attrs_if_missing(&self, target: &Self::Handle, attrs: Vec<Attribute>) {
        let mut st = self.state.borrow_mut();
        if let DomNodeData::Element(el) = &mut st.nodes[*target].data {
            for attr in attrs {
                el.attributes
                    .entry(str::to_ascii_lowercase(&attr.name.local))
                    .or_insert_with(|| attr.value.to_string());
            }
        }
    }

    fn remove_from_parent(&self, target: &Self::Handle) {
        let mut st = self.state.borrow_mut();
        Self::detach_from_parent(&mut st, *target);
    }

    fn reparent_children(&self, node: &Self::Handle, new_parent: &Self::Handle) {
        let mut st = self.state.borrow_mut();
        let children = std::mem::take(&mut st.nodes[*node].children);
        for child in children {
            st.nodes[child].parent = Some(*new_parent);
            st.nodes[*new_parent].children.push(child);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_html5_and_cascades_css_computed_styles() {
        let html = r#"<!doctype html>
        <html>
          <head>
            <title>Style Test</title>
            <style>
              .editor { white-space: pre-wrap; font-family: "JetBrains Mono", monospace; }
              #hidden-box { display: none; }
            </style>
          </head>
          <body>
            <div class="editor"><span class="line">    fn main() {}</span></div>
            <div id="hidden-box">Secret</div>
          </body>
        </html>"#;

        let doc = DomDocument::parse_html(html);
        assert_eq!(doc.title().as_deref(), Some("Style Test"));

        let span = doc
            .nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.has_class("line")))
            .expect("line span should exist");
        assert_eq!(span.computed_style.white_space, CssWhiteSpace::PreWrap);
        assert!(span.computed_style.white_space.preserves_indentation());
        assert!(span.computed_style.is_monospace());
        assert_eq!(doc.collect_text(span.id), "    fn main() {}");

        let hidden = doc
            .nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("hidden-box")))
            .expect("hidden-box should exist");
        assert!(hidden.computed_style.is_hidden());
    }

    #[test]
    fn strip_css_comments_preserves_multibyte_utf8_and_handles_unclosed_comments() {
        let css = r#"
            /* コメント café 🚀 */
            .café { font-family: "Noto Sans JP", "Fira Code", monospace; /* 日本語 */ }
            .emoji-🚀 { display: none; }
            /* unclosed comment with UTF-8 漢字 🎉
        "#;
        let rules = parse_css_rules(css);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].selector, ".café");
        assert_eq!(
            rules[0].declarations[0].1,
            "\"Noto Sans JP\", \"Fira Code\", monospace"
        );
        assert_eq!(rules[1].selector, ".emoji-🚀");
        assert_eq!(rules[1].declarations[0], ("display".to_owned(), "none".to_owned()));
    }

    #[test]
    fn compound_selector_matches_colons_and_brackets_inside_attribute_selectors() {
        let html = r#"<html><head><style>
            a[href="https://example.com"] { display: none; }
            div[data-url="http://foo:8080"]:hover { white-space: pre; }
            span[data-expr="a]b:c"] { visibility: hidden; }
        </style></head><body>
            <a id="ext" href="https://example.com">External</a>
            <div id="api" data-url="http://foo:8080">  code</div>
            <span id="expr" data-expr="a]b:c">secret</span>
        </body></html>"#;

        let doc = DomDocument::parse_html(html);

        let ext = doc
            .nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("ext")))
            .expect("ext link should exist");
        assert_eq!(ext.computed_style.display, CssDisplay::None);

        let api = doc
            .nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("api")))
            .expect("api div should exist");
        assert_eq!(api.computed_style.white_space, CssWhiteSpace::Pre);

        let expr = doc
            .nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("expr")))
            .expect("expr span should exist");
        assert!(expr.computed_style.visibility_hidden);
    }

    #[test]
    fn deeply_nested_html_does_not_overflow_stack_during_parse_or_text_collection() {
        let depth = 5000;
        let mut html = String::with_capacity(depth * 11 + 64);
        html.push_str("<html><body>");
        for _ in 0..depth {
            html.push_str("<div>");
        }
        html.push_str("deep leaf");
        for _ in 0..depth {
            html.push_str("</div>");
        }
        html.push_str("</body></html>");

        let doc = DomDocument::parse_html(&html);
        assert!(doc.nodes.len() > depth);
        let _ = doc.collect_text(doc.body_or_root());
    }

    #[test]
    fn indexed_css_selectors_match_buckets_fallbacks_and_combinators() {
        let html = r#"<html><head><style>
            * { margin: 4px; }
            [data-flag] { padding: 6px; }
            p { width: 100px; }
            .card { width: 200px; }
            #hero { width: 300px; }
            main > section .nested { display: flex; flex-direction: column; }
            div, .multi { height: 50px; }
            div { height: 25px; }
        </style></head><body>
            <main>
                <section>
                    <p id="plain">Plain paragraph</p>
                    <p id="classed" class="card card" data-flag="1">Classed paragraph</p>
                    <p id="hero" class="card">Hero paragraph</p>
                    <div id="nested" class="nested">Nested flex</div>
                    <div id="multi" class="multi">Multi specificity</div>
                </section>
            </main>
        </body></html>"#;

        let doc = DomDocument::parse_html(html);
        let find_by_id = |target: &str| {
            doc.nodes
                .iter()
                .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(target)))
                .unwrap_or_else(|| panic!("missing element #{target}"))
        };

        // Universal fallback + tag bucket
        let plain = find_by_id("plain");
        assert_eq!(plain.computed_style.margin_px, 4.0);
        assert_eq!(plain.computed_style.padding_px, 0.0);
        assert_eq!(plain.computed_style.width_px, Some(100.0));

        // Attribute fallback + class bucket overriding tag bucket (including duplicate class token)
        let classed = find_by_id("classed");
        assert_eq!(classed.computed_style.margin_px, 4.0);
        assert_eq!(classed.computed_style.padding_px, 6.0);
        assert_eq!(classed.computed_style.width_px, Some(200.0));

        // ID bucket overriding class & tag buckets
        let hero = find_by_id("hero");
        assert_eq!(hero.computed_style.width_px, Some(300.0));

        // Descendant / child combinator
        let nested = find_by_id("nested");
        assert_eq!(nested.computed_style.display, CssDisplay::Flex);
        assert!(!nested.computed_style.flex_direction_row);

        // Comma-separated selector takes highest matching specificity (.multi = 10 > div = 1)
        let multi = find_by_id("multi");
        assert_eq!(multi.computed_style.height_px, Some(50.0));
    }
}
