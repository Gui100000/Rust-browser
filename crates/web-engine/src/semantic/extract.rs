use std::collections::{BTreeMap, HashMap, HashSet};

use crate::dom::{DomDocument, DomNodeData, DomNodeId, ElementData, MAX_DOM_DEPTH};
use crate::layout::LayoutBoundsMap;
use crate::style_rules::{
    has_only_phrasing_element_children, is_mixed_inline_text_block, is_text_block_tag,
    resolve_element_base_font_size,
};

use super::{AriaRole, NodeId, SemanticGraph, SemanticNode};

/// Maximum recursion depth for resolving `aria-labelledby` / `aria-describedby` IDREF chains.
const MAX_IDREF_DEPTH: usize = 16;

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
    "data-testid",
    "role",
    "title",
    "tabindex",
    "lang",
    "open",
    "selected",
    "readonly",
    "min",
    "max",
    "scope",
    "headers",
];

/// Precomputed per-document indices for W3C AccName IDREF and `<label for="...">` lookups.
struct AccNameIndex<'a> {
    by_id: HashMap<&'a str, DomNodeId>,
    labels_for: HashMap<&'a str, String>,
}

impl<'a> AccNameIndex<'a> {
    fn build(doc: &'a DomDocument) -> Self {
        let mut by_id = HashMap::new();
        let mut label_targets: Vec<(&'a str, DomNodeId)> = Vec::new();

        for node in &doc.nodes {
            let DomNodeData::Element(el) = &node.data else {
                continue;
            };
            if let Some(id) = el.attr("id").map(str::trim).filter(|s| !s.is_empty()) {
                by_id.entry(id).or_insert(node.id);
            }
            if el.tag_name == "label"
                && !node.is_hidden_for_agent()
                && let Some(target_id) = el.attr("for").map(str::trim).filter(|s| !s.is_empty())
            {
                label_targets.push((target_id, node.id));
            }
        }

        let mut labels_for: HashMap<&'a str, String> = HashMap::new();
        for (target_id, label_dom_id) in label_targets {
            let exclude_dom_id = by_id.get(target_id).copied();
            let text = collect_accname_from_content(doc, label_dom_id, exclude_dom_id);
            if text.is_empty() {
                continue;
            }
            labels_for
                .entry(target_id)
                .and_modify(|existing| {
                    if !existing.is_empty() {
                        existing.push(' ');
                    }
                    existing.push_str(&text);
                })
                .or_insert(text);
        }

        Self { by_id, labels_for }
    }
}

/// Extracts a compact [`SemanticGraph`] with ARIA roles, accessible names, essential attributes,
/// parent-child relationships, and optional layout bounding boxes from a parsed [`DomDocument`].
#[must_use]
pub fn extract_semantic_graph_from_dom(
    url: &str,
    doc: &DomDocument,
    bounds: &LayoutBoundsMap,
) -> SemanticGraph {
    extract_semantic_graph_with_dom_map(url, doc, bounds).0
}

/// Extracts a compact [`SemanticGraph`] together with the exact [`NodeId`] -> [`DomNodeId`]
/// mapping for every extracted node in `doc`.
#[must_use]
pub fn extract_semantic_graph_with_dom_map(
    url: &str,
    doc: &DomDocument,
    bounds: &LayoutBoundsMap,
) -> (SemanticGraph, BTreeMap<NodeId, DomNodeId>) {
    let (mut graph, dom_map) = extract_semantic_graph_with_dom_map_unhashed(url, doc, bounds);
    graph.rebuild_hash_cache();
    (graph, dom_map)
}

/// Internal extraction path that builds the [`SemanticGraph`] and [`NodeId`] -> [`DomNodeId`] map
/// without populating Merkle hash caches, avoiding wasted work when the graph is immediately
/// reconciled into persistent [`NodeId`] values.
#[must_use]
pub(crate) fn extract_semantic_graph_with_dom_map_unhashed(
    url: &str,
    doc: &DomDocument,
    bounds: &LayoutBoundsMap,
) -> (SemanticGraph, BTreeMap<NodeId, DomNodeId>) {
    let title = doc.title().unwrap_or_else(|| format!("Page: {url}"));
    let mut graph = SemanticGraph::new(url, title);
    let mut dom_map = BTreeMap::new();
    let acc_index = AccNameIndex::build(doc);

    let root_dom_id = doc.body_or_root();
    let mut next_id = 1_u64;
    let roots = extract_subtree(
        doc,
        &acc_index,
        root_dom_id,
        bounds,
        &mut next_id,
        &mut graph,
        &mut dom_map,
    );
    graph.root_id = roots.first().copied();
    if let Some(root_id) = graph.root_id
        && let Some(root_node) = graph.nodes.get_mut(&root_id)
        && root_node
            .attributes
            .get("lang")
            .is_none_or(|v| v.trim().is_empty())
        && let Some(html_lang) = html_document_lang(doc)
    {
        root_node
            .attributes
            .insert("lang".to_owned(), html_lang.to_owned());
    }
    graph.focused_id = graph
        .nodes
        .values()
        .find(|n| n.aria_states().focused)
        .map(|n| n.id);
    (graph, dom_map)
}

fn html_document_lang(doc: &DomDocument) -> Option<&str> {
    for node in &doc.nodes {
        if let DomNodeData::Element(el) = &node.data
            && el.tag_name == "html"
        {
            return el.attr("lang").map(str::trim).filter(|s| !s.is_empty());
        }
    }
    None
}

fn is_presentational_role(el: &ElementData) -> bool {
    el.attr("role").is_some_and(|r| {
        let trimmed = r.trim();
        trimmed.eq_ignore_ascii_case("presentation") || trimmed.eq_ignore_ascii_case("none")
    })
}

fn has_global_aria_property(el: &ElementData) -> bool {
    el.attributes
        .iter()
        .any(|(k, v)| k.starts_with("aria-") && !v.trim().is_empty())
}

fn has_focusable_tabindex(el: &ElementData) -> bool {
    el.attr("tabindex")
        .and_then(|v| v.trim().parse::<i32>().ok())
        .is_some_and(|idx| idx >= 0)
}

fn is_semantic(el: &ElementData, role: &AriaRole) -> bool {
    if is_presentational_role(el) {
        return has_global_aria_property(el) || has_focusable_tabindex(el);
    }
    *role != AriaRole::Generic
        || matches!(el.tag_name.as_str(), "canvas" | "fieldset")
        || el.attr("aria-label").is_some()
        || el
            .attr("aria-labelledby")
            .is_some_and(|v| !v.trim().is_empty())
        || el
            .attr("aria-describedby")
            .is_some_and(|v| !v.trim().is_empty())
        || el.attr("aria-live").is_some()
        || el.attr("role").is_some()
        || el.attr("id").is_some()
        || el.attr("data-testid").is_some()
        || el.attr("tabindex").is_some()
        || el.attr("lang").is_some_and(|v| !v.trim().is_empty())
}

fn element_translate_directive(el: &ElementData) -> Option<bool> {
    if el
        .attr("translate")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("no"))
    {
        return Some(false);
    }
    if el.attr("class").is_some_and(|cls| {
        cls.split_ascii_whitespace()
            .any(|tok| tok.eq_ignore_ascii_case("notranslate"))
    }) {
        return Some(false);
    }
    if el.attr("translate").is_some_and(|v| {
        let trimmed = v.trim();
        trimmed.is_empty() || trimmed.eq_ignore_ascii_case("yes")
    }) {
        return Some(true);
    }
    None
}

fn initial_dom_translatable(doc: &DomDocument, root_dom_id: DomNodeId) -> bool {
    let mut ancestors = Vec::new();
    let mut cursor = doc.node(root_dom_id).and_then(|n| n.parent);
    let mut steps = 0usize;
    while let Some(anc_id) = cursor {
        if steps >= MAX_DOM_DEPTH {
            break;
        }
        steps += 1;
        ancestors.push(anc_id);
        cursor = doc.node(anc_id).and_then(|n| n.parent);
    }
    let mut translatable = true;
    for anc_id in ancestors.into_iter().rev() {
        if let Some(DomNodeData::Element(el)) = doc.node(anc_id).map(|n| &n.data)
            && let Some(dir) = element_translate_directive(el)
        {
            translatable = dir;
        }
    }
    translatable
}

fn extract_subtree(
    doc: &DomDocument,
    acc_index: &AccNameIndex<'_>,
    root_dom_id: DomNodeId,
    bounds: &LayoutBoundsMap,
    next_id: &mut u64,
    graph: &mut SemanticGraph,
    dom_map: &mut BTreeMap<NodeId, DomNodeId>,
) -> Vec<NodeId> {
    let initial_translatable = initial_dom_translatable(doc, root_dom_id);
    enum ExtractFrame {
        Enter {
            dom_id: DomNodeId,
            depth: usize,
            inherited_translatable: bool,
            emitted_parent_translatable: bool,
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
            composed_inline_block: bool,
            own_translate: Option<bool>,
            effective_translatable: bool,
            emitted_parent_translatable: bool,
        },
    }

    let mut accum: Vec<Vec<NodeId>> = vec![Vec::new()];
    let mut stack = vec![ExtractFrame::Enter {
        dom_id: root_dom_id,
        depth: 0,
        inherited_translatable: initial_translatable,
        emitted_parent_translatable: true,
    }];

    while let Some(frame) = stack.pop() {
        match frame {
            ExtractFrame::Enter {
                dom_id,
                depth,
                inherited_translatable,
                emitted_parent_translatable,
            } => {
                if depth > MAX_DOM_DEPTH {
                    continue;
                }
                let Some(node) = doc.node(dom_id) else {
                    continue;
                };
                if node.is_hidden_for_agent() {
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
                                    inherited_translatable,
                                    emitted_parent_translatable: true,
                                });
                            }
                        }
                    }
                    DomNodeData::Element(el) => {
                        if matches!(el.tag_name.as_str(), "head" | "meta" | "link") {
                            continue;
                        }

                        let own_translate = element_translate_directive(el);
                        let effective_translatable =
                            own_translate.unwrap_or(inherited_translatable);
                        let role = AriaRole::from_html_element(el);
                        let semantic = is_semantic(el, &role);
                        let composed_inline_block = is_mixed_inline_text_block(doc, dom_id);

                        let is_closed_details =
                            el.tag_name == "details" && el.attr("open").is_none();

                        // Collect direct text owned by this element (not descendant elements).
                        let direct_text = if is_closed_details {
                            String::new()
                        } else {
                            direct_element_text(doc, dom_id, role == AriaRole::CodeBlock)
                        };

                        if !semantic && direct_text.is_empty() && !composed_inline_block {
                            // Transparent structural wrapper (`<div>`/`<span>` with no semantics or direct text):
                            // hoist semantic children to keep the graph compact while propagating
                            // effective HTML 3.2.6.4 translation state.
                            if depth < MAX_DOM_DEPTH {
                                for &c in node.children.iter().rev() {
                                    stack.push(ExtractFrame::Enter {
                                        dom_id: c,
                                        depth: depth + 1,
                                        inherited_translatable: effective_translatable,
                                        emitted_parent_translatable,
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
                            composed_inline_block,
                            own_translate,
                            effective_translatable,
                            emitted_parent_translatable,
                        });
                        // For CodeBlock (`<pre>`/`<code>`), keep code intact in `text` without fragmenting into span children.
                        if should_descend {
                            if is_closed_details {
                                if let Some(summary_id) =
                                    first_direct_child_element_id(doc, dom_id, "summary")
                                {
                                    stack.push(ExtractFrame::Enter {
                                        dom_id: summary_id,
                                        depth: depth + 1,
                                        inherited_translatable: effective_translatable,
                                        emitted_parent_translatable: effective_translatable,
                                    });
                                }
                            } else {
                                for &c in node.children.iter().rev() {
                                    stack.push(ExtractFrame::Enter {
                                        dom_id: c,
                                        depth: depth + 1,
                                        inherited_translatable: effective_translatable,
                                        emitted_parent_translatable: effective_translatable,
                                    });
                                }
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
                graph.nodes.insert(
                    my_id,
                    SemanticNode {
                        id: my_id,
                        role: AriaRole::Document,
                        text: doc.title().unwrap_or_default(),
                        attributes: BTreeMap::new(),
                        children: child_ids,
                        bounds: bounds.get(&dom_id).copied(),
                    },
                );
                dom_map.insert(my_id, dom_id);
                if let Some(dom_node) = doc.node(dom_id) {
                    graph.set_visual_style(my_id, dom_node.computed_style.visual_style());
                }
                if let Some(parent_children) = accum.last_mut() {
                    parent_children.push(my_id);
                }
            }
            ExtractFrame::FinishElement {
                dom_id,
                my_id,
                role,
                direct_text,
                composed_inline_block,
                own_translate,
                effective_translatable,
                emitted_parent_translatable,
            } => {
                let child_ids = accum.pop().unwrap_or_default();
                if let Some(dom_node) = doc.node(dom_id)
                    && let DomNodeData::Element(el) = &dom_node.data
                {
                    let accessible_text =
                        accessible_name(doc, acc_index, dom_id, el, &role, &direct_text);
                    let attributes = extract_essential_attributes(
                        doc,
                        acc_index,
                        dom_id,
                        el,
                        own_translate,
                        effective_translatable,
                        emitted_parent_translatable,
                    );
                    let mut visual = dom_node.computed_style.visual_style();
                    visual.font_size = Some(resolve_element_base_font_size(
                        &dom_node.computed_style,
                        &el.tag_name,
                        Some(&role),
                    ));
                    visual.composed_inline_block = composed_inline_block;
                    graph.nodes.insert(
                        my_id,
                        SemanticNode {
                            id: my_id,
                            role,
                            text: accessible_text,
                            attributes,
                            children: child_ids,
                            bounds: bounds.get(&dom_id).copied(),
                        },
                    );
                    dom_map.insert(my_id, dom_id);
                    graph.set_visual_style(my_id, visual);
                    graph.set_direct_text(my_id, direct_text);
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
    acc_index: &AccNameIndex<'_>,
    dom_id: DomNodeId,
    el: &ElementData,
    role: &AriaRole,
    direct_text: &str,
) -> String {
    let mut visited = HashSet::new();
    visited.insert(dom_id);
    if let Some(labelled_by) = el.attr("aria-labelledby") {
        let resolved = resolve_idref_text(doc, acc_index, labelled_by, &mut visited, 1);
        if !resolved.is_empty() {
            return resolved;
        }
    }
    if let Some(aria_label) = el.attr("aria-label").filter(|s| !s.trim().is_empty()) {
        return aria_label.trim().to_owned();
    }
    if let Some(id) = el.attr("id").map(str::trim).filter(|s| !s.is_empty())
        && let Some(label_text) = acc_index.labels_for.get(id)
        && !label_text.is_empty()
    {
        return label_text.clone();
    }
    if is_labelable_control(el, role)
        && let Some(label_text) = wrapping_label_text(doc, dom_id, el)
    {
        return label_text;
    }
    if el.tag_name == "fieldset"
        && let Some(legend) = first_child_element_text(doc, dom_id, "legend")
    {
        return legend;
    }
    if (el.tag_name == "table" || *role == AriaRole::Table)
        && let Some(caption) = first_child_element_text(doc, dom_id, "caption")
    {
        return caption;
    }
    if *role == AriaRole::CodeBlock {
        return doc.collect_visible_text(dom_id);
    }
    if *role == AriaRole::Image {
        if let Some(alt) = el.attr("alt") {
            return alt.trim().to_owned();
        }
        if el.tag_name == "svg"
            && let Some(title) = first_svg_title_text(doc, dom_id)
        {
            return title;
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
            | AriaRole::ColumnHeader
            | AriaRole::RowHeader
            | AriaRole::Option
            | AriaRole::DisclosureTriangle
    ) || (is_text_block_tag(&el.tag_name) && has_only_phrasing_element_children(doc, dom_id))
    {
        let full = collect_accname_from_content(doc, dom_id, None);
        if !full.is_empty() {
            return full;
        }
    }
    if !direct_text.is_empty() {
        return direct_text.to_owned();
    }
    if let Some(placeholder) = el.attr("placeholder").filter(|s| !s.trim().is_empty()) {
        return placeholder.trim().to_owned();
    }
    if is_input_button_type(el)
        && let Some(val) = el.attr("value").filter(|s| !s.trim().is_empty())
    {
        return val.trim().to_owned();
    }
    if let Some(title) = el.attr("title").filter(|s| !s.trim().is_empty()) {
        return title.trim().to_owned();
    }
    String::new()
}

fn is_input_button_type(el: &ElementData) -> bool {
    el.tag_name == "input"
        && el.attr("type").is_some_and(|t| {
            let trimmed = t.trim();
            trimmed.eq_ignore_ascii_case("button")
                || trimmed.eq_ignore_ascii_case("submit")
                || trimmed.eq_ignore_ascii_case("reset")
        })
}

fn resolve_aria_describedby(
    doc: &DomDocument,
    acc_index: &AccNameIndex<'_>,
    dom_id: DomNodeId,
    el: &ElementData,
) -> Option<String> {
    let described_by = el.attr("aria-describedby")?;
    let mut visited = HashSet::new();
    visited.insert(dom_id);
    let resolved = resolve_idref_text(doc, acc_index, described_by, &mut visited, 1);
    if resolved.is_empty() {
        None
    } else {
        Some(resolved)
    }
}

fn resolve_idref_text(
    doc: &DomDocument,
    acc_index: &AccNameIndex<'_>,
    idrefs: &str,
    visited: &mut HashSet<DomNodeId>,
    depth: usize,
) -> String {
    if depth > MAX_IDREF_DEPTH {
        return String::new();
    }
    let mut parts = Vec::new();
    for id in idrefs.split_whitespace() {
        let Some(&target_id) = acc_index.by_id.get(id) else {
            continue;
        };
        if !visited.insert(target_id) {
            continue;
        }
        let text = referenced_node_text(doc, acc_index, target_id, visited, depth);
        if !text.is_empty() {
            parts.push(text);
        }
    }
    parts.join(" ")
}

fn referenced_node_text(
    doc: &DomDocument,
    acc_index: &AccNameIndex<'_>,
    target_id: DomNodeId,
    visited: &mut HashSet<DomNodeId>,
    depth: usize,
) -> String {
    let Some(node) = doc.node(target_id) else {
        return String::new();
    };
    let DomNodeData::Element(el) = &node.data else {
        return String::new();
    };
    if matches!(
        el.tag_name.as_str(),
        "script" | "style" | "noscript" | "template"
    ) {
        return String::new();
    }
    if depth < MAX_IDREF_DEPTH
        && let Some(nested_labelled_by) = el.attr("aria-labelledby")
    {
        let resolved = resolve_idref_text(doc, acc_index, nested_labelled_by, visited, depth + 1);
        if !resolved.is_empty() {
            return resolved;
        }
    }
    if let Some(aria_label) = el.attr("aria-label").filter(|s| !s.trim().is_empty()) {
        return aria_label.trim().to_owned();
    }
    if el.tag_name == "img"
        && let Some(alt) = el.attr("alt").filter(|s| !s.trim().is_empty())
    {
        return alt.trim().to_owned();
    }
    let collapsed = if node.is_hidden_for_agent() {
        collapse_whitespace(&doc.collect_text(target_id))
    } else {
        collect_accname_from_content(doc, target_id, None)
    };
    if !collapsed.is_empty() {
        return collapsed;
    }
    if let Some(placeholder) = el.attr("placeholder").filter(|s| !s.trim().is_empty()) {
        return placeholder.trim().to_owned();
    }
    if let Some(val) = el.attr("value").filter(|s| !s.trim().is_empty()) {
        return val.trim().to_owned();
    }
    if let Some(title) = el.attr("title").filter(|s| !s.trim().is_empty()) {
        return title.trim().to_owned();
    }
    String::new()
}

fn is_labelable_control(el: &ElementData, role: &AriaRole) -> bool {
    if el.tag_name == "input"
        && el
            .attr("type")
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("hidden"))
    {
        return false;
    }
    matches!(
        el.tag_name.as_str(),
        "input" | "textarea" | "select" | "button" | "meter" | "output" | "progress"
    ) || matches!(
        role,
        AriaRole::TextBox
            | AriaRole::CheckBox
            | AriaRole::Radio
            | AriaRole::ComboBox
            | AriaRole::Slider
            | AriaRole::SpinButton
    )
}

fn wrapping_label_text(
    doc: &DomDocument,
    control_dom_id: DomNodeId,
    control_el: &ElementData,
) -> Option<String> {
    let control_id = control_el
        .attr("id")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut cursor = doc.node(control_dom_id).and_then(|n| n.parent);
    let mut steps = 0usize;
    while let Some(anc_id) = cursor {
        if steps >= MAX_DOM_DEPTH {
            break;
        }
        steps += 1;
        let Some(anc_node) = doc.node(anc_id) else {
            break;
        };
        if let DomNodeData::Element(anc_el) = &anc_node.data
            && anc_el.tag_name == "label"
            && !anc_node.is_hidden_for_agent()
        {
            let for_matches = anc_el
                .attr("for")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none_or(|target| control_id == Some(target));
            if for_matches {
                let text = collect_accname_from_content(doc, anc_id, Some(control_dom_id));
                if !text.is_empty() {
                    return Some(text);
                }
            }
        }
        cursor = anc_node.parent;
    }
    None
}

fn first_direct_child_element_id(
    doc: &DomDocument,
    parent_dom_id: DomNodeId,
    child_tag: &str,
) -> Option<DomNodeId> {
    let parent = doc.node(parent_dom_id)?;
    for &child_id in &parent.children {
        let Some(child_node) = doc.node(child_id) else {
            continue;
        };
        if child_node.is_hidden_for_agent() {
            continue;
        }
        if let DomNodeData::Element(child_el) = &child_node.data
            && child_el.tag_name == child_tag
        {
            return Some(child_id);
        }
    }
    None
}

fn first_svg_title_text(doc: &DomDocument, svg_dom_id: DomNodeId) -> Option<String> {
    let parent = doc.node(svg_dom_id)?;
    for &child_id in &parent.children {
        let Some(child_node) = doc.node(child_id) else {
            continue;
        };
        if let DomNodeData::Element(child_el) = &child_node.data
            && child_el.tag_name == "title"
        {
            if child_el.attr("hidden").is_some()
                || child_el
                    .attr("aria-hidden")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
            {
                continue;
            }
            let text = collapse_whitespace(&doc.collect_text(child_id));
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}

fn first_child_element_text(
    doc: &DomDocument,
    parent_dom_id: DomNodeId,
    child_tag: &str,
) -> Option<String> {
    let parent = doc.node(parent_dom_id)?;
    for &child_id in &parent.children {
        let Some(child_node) = doc.node(child_id) else {
            continue;
        };
        if child_node.is_hidden_for_agent() {
            continue;
        }
        if let DomNodeData::Element(child_el) = &child_node.data
            && child_el.tag_name == child_tag
        {
            let text = collect_accname_from_content(doc, child_id, None);
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}

/// Dedicated W3C AccName 1.2 name-from-content traversal that collects visible text,
/// descendant `<img alt>`, and descendant `aria-label` attributes, bounded by `MAX_DOM_DEPTH`
/// and cycle guards, without altering [`DomDocument::collect_visible_text`].
fn collect_accname_from_content(
    doc: &DomDocument,
    root_id: DomNodeId,
    exclude_id: Option<DomNodeId>,
) -> String {
    let mut out = String::new();
    let mut visited = HashSet::new();
    let mut stack = vec![(root_id, 0usize)];
    while let Some((curr_id, depth)) = stack.pop() {
        if exclude_id == Some(curr_id) || !visited.insert(curr_id) {
            continue;
        }
        let Some(node) = doc.node(curr_id) else {
            continue;
        };
        if node.is_hidden_for_agent() {
            continue;
        }
        match &node.data {
            DomNodeData::Text(t) => out.push_str(t),
            DomNodeData::Element(el) => {
                if el.tag_name == "br" {
                    out.push(' ');
                    continue;
                }
                if curr_id != root_id {
                    if let Some(aria_label) = el
                        .attr("aria-label")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if !out.is_empty() && !out.ends_with(char::is_whitespace) {
                            out.push(' ');
                        }
                        out.push_str(aria_label);
                        out.push(' ');
                        continue;
                    }
                    if el.tag_name == "img" {
                        if let Some(alt) = el.attr("alt").map(str::trim).filter(|s| !s.is_empty()) {
                            if !out.is_empty() && !out.ends_with(char::is_whitespace) {
                                out.push(' ');
                            }
                            out.push_str(alt);
                            out.push(' ');
                        }
                        continue;
                    }
                }
                if depth < MAX_DOM_DEPTH {
                    if el.tag_name == "details" && el.attr("open").is_none() {
                        if let Some(summary_id) =
                            first_direct_child_element_id(doc, curr_id, "summary")
                        {
                            stack.push((summary_id, depth + 1));
                        }
                    } else {
                        for &child in node.children.iter().rev() {
                            stack.push((child, depth + 1));
                        }
                    }
                }
            }
            DomNodeData::Document => {
                if depth < MAX_DOM_DEPTH {
                    for &child in node.children.iter().rev() {
                        stack.push((child, depth + 1));
                    }
                }
            }
            DomNodeData::Doctype { .. } | DomNodeData::Comment(_) => {}
        }
    }
    collapse_whitespace(&out)
}

fn extract_essential_attributes(
    doc: &DomDocument,
    acc_index: &AccNameIndex<'_>,
    dom_id: DomNodeId,
    el: &ElementData,
    own_translate: Option<bool>,
    effective_translatable: bool,
    emitted_parent_translatable: bool,
) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    for (k, v) in &el.attributes {
        if k == "lang" {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                attrs.insert(k.clone(), trimmed.to_owned());
            }
        } else if ESSENTIAL_ATTRS.contains(&k.as_str()) || k.starts_with("aria-") {
            attrs.insert(k.clone(), v.clone());
        }
    }
    if !effective_translatable {
        attrs.insert("translate".to_owned(), "no".to_owned());
    } else if own_translate == Some(true) || !emitted_parent_translatable {
        attrs.insert("translate".to_owned(), "yes".to_owned());
    }
    if let Some(description) = resolve_aria_describedby(doc, acc_index, dom_id, el) {
        attrs.insert("aria-description".to_owned(), description);
    }
    if matches!(el.tag_name.as_str(), "canvas" | "kbd" | "samp" | "var") {
        attrs.insert("data-tag".to_owned(), el.tag_name.clone());
    }
    if el.tag_name == "textarea" && !attrs.contains_key("aria-multiline") {
        attrs.insert("aria-multiline".to_owned(), "true".to_owned());
    }
    if el.tag_name == "summary"
        && !attrs.contains_key("aria-expanded")
        && let Some(parent_id) = doc.node(dom_id).and_then(|n| n.parent)
        && let Some(DomNodeData::Element(parent_el)) = doc.node(parent_id).map(|n| &n.data)
        && parent_el.tag_name == "details"
    {
        let expanded = if parent_el.attr("open").is_some() {
            "true"
        } else {
            "false"
        };
        attrs.insert("aria-expanded".to_owned(), expanded.to_owned());
    }
    if !attrs.contains_key("aria-level")
        && let Some(level) = match el.tag_name.as_str() {
            "h1" => Some("1"),
            "h2" => Some("2"),
            "h3" => Some("3"),
            "h4" => Some("4"),
            "h5" => Some("5"),
            "h6" => Some("6"),
            _ => None,
        }
    {
        attrs.insert("aria-level".to_owned(), level.to_owned());
    }
    attrs
}

fn collapse_whitespace(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}
