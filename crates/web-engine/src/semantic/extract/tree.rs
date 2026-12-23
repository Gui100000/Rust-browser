//! Iterative DOM subtree traversal, semantic filtering, and translation-state propagation.

use std::collections::BTreeMap;

use crate::dom::{DomDocument, DomNodeData, DomNodeId, ElementData, MAX_DOM_DEPTH};
use crate::layout::LayoutBoundsMap;
use crate::style_rules::{is_mixed_inline_text_block, resolve_element_base_font_size};

use super::super::{AriaRole, NodeId, SemanticGraph, SemanticNode};
use super::accname::{AccNameIndex, accessible_name, collapse_whitespace};
use super::attributes::extract_essential_attributes;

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
        .is_some()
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

pub(super) fn extract_subtree(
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

pub(super) fn first_direct_child_element_id(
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
