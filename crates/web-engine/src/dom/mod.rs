//! Pure-Rust HTML5 DOM tree backed by `html5ever` plus CSS computed-style cascade.
//!
//! Designed to be 100% `Send + Sync` after parsing finishes, with zero C/C++ or
//! `MPL-2.0` CSS parser dependencies.

mod css;
mod media;
mod mutation;
mod parser;
mod style;
mod values;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use html5ever::parse_document;
use html5ever::tendril::TendrilSink;

pub use self::css::{
    MAX_CSS_SERIALIZED_VALUE_BYTES, MAX_CSS_VALUE_NESTING_DEPTH, MAX_INLINE_STYLE_BYTES,
    parse_css_declarations, parse_css_rules, parse_stylesheet_for_media,
};
pub use self::media::{
    DEFAULT_ROOT_FONT_SIZE_PX, MAX_MEDIA_CSS_BYTES, MAX_MEDIA_NESTING_DEPTH,
    MAX_MEDIA_QUERY_CLAUSES, MAX_MEDIA_QUERY_LENGTH, MediaOrientation, MediaQueryContext,
    PreferredColorScheme, PreferredContrast, PreferredReducedMotion, evaluate_media_query_list,
};
pub use self::mutation::{apply_dom_mutation, apply_dom_mutations};
pub use self::style::{
    ComputedStyle, CssDisplay, CssPosition, CssRule, CssTextAlign, CssWhiteSpace,
    DEFAULT_FONT_WEIGHT, DEFAULT_OPACITY, NodeVisualStyle,
};
pub use self::values::{parse_css_color, parse_css_length_px, parse_font_weight, parse_opacity};

use self::css::{
    Combinator, ParsedCompoundSelector, ParsedSelector, SelectorIndex, apply_css_declaration,
    apply_ua_defaults, split_important_value,
};
use self::media::truncate_utf8;
use self::parser::ArenaTreeSink;

/// Index into [`DomDocument::nodes`].
pub type DomNodeId = usize;

/// Maximum DOM/graph traversal depth enforced across iterative tree walks.
pub const MAX_DOM_DEPTH: usize = 512;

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

impl DomNode {
    /// Returns `true` if this node is hidden from agent text extraction and semantic channels.
    ///
    /// Treats a node as hidden when its computed CSS style is hidden (`display: none` or
    /// `visibility: hidden`), when it is an element with the `hidden` attribute present, when
    /// `aria-hidden` equals `"true"` (case-insensitive), or when the tag is `script`, `style`,
    /// `noscript`, or `template`.
    #[must_use]
    pub fn is_hidden_for_agent(&self) -> bool {
        if self.computed_style.is_hidden() {
            return true;
        }
        if let DomNodeData::Element(el) = &self.data {
            return is_element_hidden(el);
        }
        false
    }
}

/// Returns `true` if an HTML element's tag or attributes mark it hidden from agent channels
/// (`script`, `style`, `noscript`, `template`, `hidden` attribute, or case-insensitive
/// `aria-hidden="true"`).
#[must_use]
pub fn is_element_hidden(el: &ElementData) -> bool {
    matches!(
        el.tag_name.as_str(),
        "script" | "style" | "noscript" | "template"
    ) || el.attr("hidden").is_some()
        || el
            .attr("aria-hidden")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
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
    /// Parses an HTML document string using `html5ever` and computes CSS styles using the
    /// default desktop [`MediaQueryContext`].
    #[must_use]
    pub fn parse_html(html: &str) -> Self {
        Self::parse_html_with_media(html, &MediaQueryContext::default())
    }

    /// Parses an HTML document string using `html5ever` and computes CSS styles with `@media`
    /// rules evaluated against `media`.
    #[must_use]
    pub fn parse_html_with_media(html: &str, media: &MediaQueryContext) -> Self {
        let sink = ArenaTreeSink::new();
        let mut doc = parse_document(sink, Default::default())
            .from_utf8()
            .one(html.as_bytes());
        doc.collect_styles_and_scripts();
        doc.compute_styles_with_media(media);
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

    /// Returns the concatenated visible text inside a subtree without collapsing whitespace,
    /// skipping any hidden subtrees as determined by [`DomNode::is_hidden_for_agent`].
    #[must_use]
    pub fn collect_visible_text(&self, id: DomNodeId) -> String {
        let mut out = String::new();
        self.collect_visible_text_into(id, &mut out);
        out
    }

    /// Appends visible text from the subtree rooted at `id` into `out`, skipping hidden subtrees
    /// via iterative traversal bounded by [`MAX_DOM_DEPTH`].
    pub fn collect_visible_text_into(&self, id: DomNodeId, out: &mut String) {
        let mut stack = vec![(id, 0usize)];
        while let Some((curr_id, depth)) = stack.pop() {
            let Some(node) = self.nodes.get(curr_id) else {
                continue;
            };
            if node.is_hidden_for_agent() {
                continue;
            }
            match &node.data {
                DomNodeData::Text(t) => out.push_str(t),
                DomNodeData::Element(el) if el.tag_name == "br" => {
                    out.push('\n');
                }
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

    /// Extracts full-page select-all text from the document body (or root) while preserving
    /// 100% exact indentation, tabs, spaces, and line endings without collapsing or stripping
    /// whitespace.
    ///
    /// Inserts a single `\n` boundary between adjacent block-level elements only when the
    /// accumulated output does not already end with `\n`, leaving every text node and `<pre>` /
    /// `<code>` block 100% verbatim.
    #[must_use]
    pub fn select_all_exact_text(&self) -> String {
        let root = self.body_or_root();
        let mut out = String::new();
        self.collect_exact_copy_into(root, &mut out, false);
        out
    }

    /// Extracts exact text for a selected DOM subtree (`node_id`) without collapsing or
    /// stripping whitespace, returning `None` if `node_id` does not exist in this document.
    #[must_use]
    pub fn select_subtree_exact_text(&self, node_id: DomNodeId) -> Option<String> {
        let root_node = self.nodes.get(node_id)?;
        let mut out = String::new();
        let suppress_root_block_exit = is_raw_whitespace_node(root_node);
        self.collect_exact_copy_into(node_id, &mut out, suppress_root_block_exit);
        Some(out)
    }

    /// Extracts exact text across an ordered slice of selected DOM node IDs without collapsing
    /// or stripping whitespace.
    #[must_use]
    pub fn select_range_exact_text(&self, node_ids: &[DomNodeId]) -> String {
        let mut out = String::new();
        for &node_id in node_ids {
            if let Some(chunk) = self.select_subtree_exact_text(node_id) {
                out.push_str(&chunk);
            }
        }
        out
    }

    fn collect_exact_copy_into(
        &self,
        id: DomNodeId,
        out: &mut String,
        suppress_root_block_exit: bool,
    ) {
        enum Frame {
            Enter(DomNodeId, usize),
            ExitBlock(bool),
        }

        let mut stack = vec![Frame::Enter(id, 0)];
        while let Some(frame) = stack.pop() {
            match frame {
                Frame::ExitBlock(should_separate) => {
                    if should_separate && !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                }
                Frame::Enter(curr_id, depth) => {
                    let Some(node) = self.nodes.get(curr_id) else {
                        continue;
                    };
                    if node.is_hidden_for_agent() {
                        continue;
                    }
                    match &node.data {
                        DomNodeData::Text(t) => out.push_str(t),
                        DomNodeData::Element(el) if el.tag_name == "br" => {
                            out.push('\n');
                        }
                        DomNodeData::Element(el) => {
                            let is_block = is_exact_copy_block_element(&el.tag_name)
                                && !matches!(node.computed_style.display, CssDisplay::Inline);
                            if is_block && !out.is_empty() && !out.ends_with('\n') {
                                out.push('\n');
                            }
                            if depth < MAX_DOM_DEPTH {
                                let emit_exit =
                                    is_block && !(depth == 0 && suppress_root_block_exit);
                                if emit_exit {
                                    stack.push(Frame::ExitBlock(true));
                                }
                                for &child in node.children.iter().rev() {
                                    stack.push(Frame::Enter(child, depth + 1));
                                }
                            }
                        }
                        DomNodeData::Document => {
                            if depth < MAX_DOM_DEPTH {
                                for &child in node.children.iter().rev() {
                                    stack.push(Frame::Enter(child, depth + 1));
                                }
                            }
                        }
                        DomNodeData::Doctype { .. } | DomNodeData::Comment(_) => {}
                    }
                }
            }
        }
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

    /// Recomputes CSS styles across the entire document with `@media` rules evaluated against
    /// `media`.
    ///
    /// Matching `@media` rules participate in the cascade in source order, while non-matching
    /// `@media` blocks are skipped.
    pub fn compute_styles_with_media(&mut self, media: &MediaQueryContext) {
        let mut rules = Vec::new();
        for css in &self.stylesheets {
            rules.extend(parse_stylesheet_for_media(css, media));
        }

        let selector_index = SelectorIndex::build(&rules);
        let prev_element_siblings = if rules.is_empty() {
            Vec::new()
        } else {
            self.build_prev_element_sibling_table()
        };

        // Top-down cascade so inherited properties (`white-space`, `font-family`, `visibility`)
        // propagate naturally from ancestors to descendants.
        let root = self.root;
        self.compute_subtree_styles(
            root,
            &ComputedStyle::default(),
            &rules,
            &selector_index,
            &prev_element_siblings,
        );
    }

    fn build_prev_element_sibling_table(&self) -> Vec<Option<DomNodeId>> {
        let mut prev_element_siblings = vec![None; self.nodes.len()];
        for node in &self.nodes {
            let mut last_element: Option<DomNodeId> = None;
            for &child_id in &node.children {
                if let Some(child) = self.nodes.get(child_id)
                    && matches!(child.data, DomNodeData::Element(_))
                {
                    if let Some(slot) = prev_element_siblings.get_mut(child_id) {
                        *slot = last_element;
                    }
                    last_element = Some(child_id);
                }
            }
        }
        prev_element_siblings
    }

    fn compute_subtree_styles(
        &mut self,
        root_id: DomNodeId,
        root_parent_style: &ComputedStyle,
        rules: &[CssRule],
        selector_index: &SelectorIndex,
        prev_element_siblings: &[Option<DomNodeId>],
    ) {
        let mut stack: Vec<(DomNodeId, ComputedStyle, f32, usize)> = vec![(
            root_id,
            root_parent_style.clone(),
            DEFAULT_ROOT_FONT_SIZE_PX,
            0,
        )];
        let mut matched: Vec<(u32, usize)> = Vec::new();

        while let Some((node_id, parent_style, root_font_size_px, depth)) = stack.pop() {
            let parent_font_size_px = parent_style.font_size.unwrap_or(DEFAULT_ROOT_FONT_SIZE_PX);
            let parent_font_weight = parent_style.font_weight;
            let mut style = ComputedStyle {
                display: CssDisplay::Block,
                visibility_hidden: parent_style.visibility_hidden,
                white_space: parent_style.white_space,
                font_family: parent_style.font_family.clone(),
                color: parent_style.color,
                font_size: parent_style.font_size,
                font_weight: parent_style.font_weight,
                text_align: parent_style.text_align,
                ..ComputedStyle::default()
            };
            let mut next_root_font_size_px = root_font_size_px;

            if let Some(DomNode {
                data: DomNodeData::Element(el),
                ..
            }) = self.nodes.get(node_id)
            {
                // Apply UA defaults based on HTML tag.
                apply_ua_defaults(el, &mut style);

                // Apply matching stylesheet rules in specificity order using indexed buckets,
                // honoring CSS Cascade Level 4 `!important` precedence:
                // normal stylesheet -> normal inline -> !important stylesheet -> !important inline.
                let inline_decls = el
                    .attr("style")
                    .map(|raw| parse_css_declarations(truncate_utf8(raw, MAX_INLINE_STYLE_BYTES)));

                if !rules.is_empty() {
                    matched.clear();
                    self.collect_matching_rules(
                        node_id,
                        el,
                        selector_index,
                        prev_element_siblings,
                        &mut matched,
                    );
                    matched.sort_unstable_by_key(|&(spec, order)| (spec, order));
                    for &(_, order) in &matched {
                        for (prop, val) in &rules[order].declarations {
                            let (_, is_important) = split_important_value(val);
                            if !is_important {
                                apply_css_declaration(
                                    prop,
                                    val,
                                    &mut style,
                                    parent_font_size_px,
                                    root_font_size_px,
                                    parent_font_weight,
                                );
                            }
                        }
                    }
                }

                // Normal inline `style="..."` overrides normal stylesheet declarations.
                if let Some(ref decls) = inline_decls {
                    for (prop, val) in decls {
                        let (_, is_important) = split_important_value(val);
                        if !is_important {
                            apply_css_declaration(
                                prop,
                                val,
                                &mut style,
                                parent_font_size_px,
                                root_font_size_px,
                                parent_font_weight,
                            );
                        }
                    }
                }

                // `!important` stylesheet declarations override normal inline styles.
                if !rules.is_empty() {
                    for &(_, order) in &matched {
                        for (prop, val) in &rules[order].declarations {
                            let (_, is_important) = split_important_value(val);
                            if is_important {
                                apply_css_declaration(
                                    prop,
                                    val,
                                    &mut style,
                                    parent_font_size_px,
                                    root_font_size_px,
                                    parent_font_weight,
                                );
                            }
                        }
                    }
                }

                // `!important` inline declarations have the highest author precedence.
                if let Some(ref decls) = inline_decls {
                    for (prop, val) in decls {
                        let (_, is_important) = split_important_value(val);
                        if is_important {
                            apply_css_declaration(
                                prop,
                                val,
                                &mut style,
                                parent_font_size_px,
                                root_font_size_px,
                                parent_font_weight,
                            );
                        }
                    }
                }

                if el.tag_name == "html"
                    && let Some(root_fs) = style.font_size
                {
                    next_root_font_size_px = root_fs;
                }
            }

            if let Some(node) = self.nodes.get_mut(node_id) {
                if depth < MAX_DOM_DEPTH {
                    for &child in node.children.iter().rev() {
                        stack.push((child, style.clone(), next_root_font_size_px, depth + 1));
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
        prev_element_siblings: &[Option<DomNodeId>],
        matched: &mut Vec<(u32, usize)>,
    ) {
        if let Some(id) = el.attr("id")
            && let Some(bucket) = selector_index.by_id.get(id)
        {
            self.match_selector_bucket(node_id, el, bucket, prev_element_siblings, matched);
        }

        for cls in el.classes() {
            if let Some(bucket) = selector_index.by_class.get(cls) {
                self.match_selector_bucket(node_id, el, bucket, prev_element_siblings, matched);
            }
        }

        if el.tag_name.bytes().all(|b| !b.is_ascii_uppercase()) {
            if let Some(bucket) = selector_index.by_tag.get(el.tag_name.as_str()) {
                self.match_selector_bucket(node_id, el, bucket, prev_element_siblings, matched);
            }
        } else {
            let lower = el.tag_name.to_ascii_lowercase();
            if let Some(bucket) = selector_index.by_tag.get(lower.as_str()) {
                self.match_selector_bucket(node_id, el, bucket, prev_element_siblings, matched);
            }
        }

        if !selector_index.fallback.is_empty() {
            self.match_selector_bucket(
                node_id,
                el,
                &selector_index.fallback,
                prev_element_siblings,
                matched,
            );
        }
    }

    fn match_selector_bucket(
        &self,
        node_id: DomNodeId,
        el: &ElementData,
        bucket: &[ParsedSelector],
        prev_element_siblings: &[Option<DomNodeId>],
        matched: &mut Vec<(u32, usize)>,
    ) {
        for sel in bucket {
            if !sel.rightmost.matches_element(el) {
                continue;
            }
            if !sel.combinators.is_empty()
                && !self.combinators_match(node_id, &sel.combinators, prev_element_siblings)
            {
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

    fn combinators_match(
        &self,
        node_id: DomNodeId,
        combinators: &[(Combinator, ParsedCompoundSelector)],
        prev_element_siblings: &[Option<DomNodeId>],
    ) -> bool {
        // Iterative right-to-left matcher bounded by MAX_DOM_DEPTH to avoid stack overflow.
        let mut stack: Vec<(DomNodeId, usize)> = vec![(node_id, combinators.len())];
        let mut steps = 0usize;
        const MAX_MATCH_STEPS: usize = MAX_DOM_DEPTH * 8;

        while let Some((curr_id, remaining)) = stack.pop() {
            if remaining == 0 {
                return true;
            }
            steps += 1;
            if steps > MAX_MATCH_STEPS {
                return false;
            }

            let (comb, expected) = &combinators[remaining - 1];
            match comb {
                Combinator::Child => {
                    if let Some(parent_id) = self.parent_element(curr_id)
                        && self.element_matches(parent_id, expected)
                    {
                        if remaining == 1 {
                            return true;
                        }
                        stack.push((parent_id, remaining - 1));
                    }
                }
                Combinator::Descendant => {
                    let mut anc = self.parent_element(curr_id);
                    let mut depth = 0usize;
                    while let Some(anc_id) = anc {
                        if depth >= MAX_DOM_DEPTH {
                            break;
                        }
                        if self.element_matches(anc_id, expected) {
                            if remaining == 1 {
                                return true;
                            }
                            stack.push((anc_id, remaining - 1));
                        }
                        anc = self.parent_element(anc_id);
                        depth += 1;
                    }
                }
                Combinator::AdjacentSibling => {
                    if let Some(prev_id) = prev_element_siblings.get(curr_id).copied().flatten()
                        && self.element_matches(prev_id, expected)
                    {
                        if remaining == 1 {
                            return true;
                        }
                        stack.push((prev_id, remaining - 1));
                    }
                }
                Combinator::GeneralSibling => {
                    let mut prev = prev_element_siblings.get(curr_id).copied().flatten();
                    let mut depth = 0usize;
                    while let Some(prev_id) = prev {
                        if depth >= MAX_DOM_DEPTH {
                            break;
                        }
                        if self.element_matches(prev_id, expected) {
                            if remaining == 1 {
                                return true;
                            }
                            stack.push((prev_id, remaining - 1));
                        }
                        prev = prev_element_siblings.get(prev_id).copied().flatten();
                        depth += 1;
                    }
                }
            }
        }
        false
    }

    fn element_matches(&self, id: DomNodeId, expected: &ParsedCompoundSelector) -> bool {
        matches!(
            self.nodes.get(id),
            Some(DomNode {
                data: DomNodeData::Element(el),
                ..
            }) if expected.matches_element(el)
        )
    }

    fn parent_element(&self, id: DomNodeId) -> Option<DomNodeId> {
        let mut curr = self.nodes.get(id).and_then(|n| n.parent);
        while let Some(pid) = curr {
            if matches!(
                self.nodes.get(pid),
                Some(DomNode {
                    data: DomNodeData::Element(_),
                    ..
                })
            ) {
                return Some(pid);
            }
            curr = self.nodes.get(pid).and_then(|n| n.parent);
        }
        None
    }
}

fn is_raw_whitespace_node(node: &DomNode) -> bool {
    if node.computed_style.white_space.preserves_indentation() {
        return true;
    }
    matches!(
        &node.data,
        DomNodeData::Element(el) if matches!(el.tag_name.as_str(), "pre" | "code" | "textarea")
    )
}

fn is_exact_copy_block_element(tag_name: &str) -> bool {
    matches!(
        tag_name,
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "dd"
            | "details"
            | "div"
            | "dl"
            | "dt"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hr"
            | "li"
            | "main"
            | "nav"
            | "ol"
            | "p"
            | "pre"
            | "section"
            | "summary"
            | "table"
            | "tr"
            | "ul"
    )
}
