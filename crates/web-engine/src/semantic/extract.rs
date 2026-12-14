use std::collections::BTreeMap;

use crate::dom::{DomDocument, DomNodeData, DomNodeId, ElementData, MAX_DOM_DEPTH};
use crate::layout::LayoutBoundsMap;

use super::{AriaRole, NodeId, SemanticGraph, SemanticNode};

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
    graph.rebuild_hash_cache();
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
                            || el.tag_name == "canvas"
                            || el.attr("aria-label").is_some()
                            || el.attr("aria-live").is_some()
                            || el.attr("role").is_some()
                            || el.attr("id").is_some()
                            || el.attr("data-testid").is_some()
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
    if *role == AriaRole::Image
        && let Some(alt) = el.attr("alt")
    {
        return alt.trim().to_owned();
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
    if el.tag_name == "canvas" {
        attrs.insert("data-tag".to_owned(), "canvas".to_owned());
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
