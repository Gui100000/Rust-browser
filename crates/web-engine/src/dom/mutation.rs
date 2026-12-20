//! Direct application of [`DomMutation`] entries onto a [`DomDocument`] with
//! bidirectional [`NodeIdRegistry`] synchronization, cycle detection, and [`MAX_DOM_DEPTH`]
//! enforcement.

use std::collections::{BTreeMap, HashSet};

use crate::backend::DomMutation;
use crate::semantic::{AriaRole, NodeIdRegistry, SemanticNode};

use super::{
    ComputedStyle, DomDocument, DomNode, DomNodeData, DomNodeId, ElementData, MAX_DOM_DEPTH,
};

/// Applies a batch of [`DomMutation`] entries directly to `doc` in FIFO order, keeping
/// `registry` synchronized with inserted and removed [`DomNodeId`] handles.
///
/// Returns the number of mutations that modified `doc`.
pub fn apply_dom_mutations(
    doc: &mut DomDocument,
    registry: &mut NodeIdRegistry,
    mutations: &[DomMutation],
) -> usize {
    let mut applied = 0usize;
    for mutation in mutations {
        if apply_dom_mutation(doc, registry, mutation) {
            applied += 1;
        }
    }
    applied
}

/// Applies a single [`DomMutation`] directly to `doc` and updates `registry` bindings.
///
/// Returns `true` if `doc` was modified, or `false` if the target node was missing, invalid,
/// would violate [`MAX_DOM_DEPTH`], or would introduce a cycle.
pub fn apply_dom_mutation(
    doc: &mut DomDocument,
    registry: &mut NodeIdRegistry,
    mutation: &DomMutation,
) -> bool {
    match mutation {
        DomMutation::SetText { node_id, text } => {
            let Some(dom_id) = registry.lookup_semantic_node(*node_id) else {
                return false;
            };
            apply_set_text(doc, dom_id, text)
        }
        DomMutation::SetAttribute {
            node_id,
            name,
            value,
        } => {
            let Some(dom_id) = registry.lookup_semantic_node(*node_id) else {
                return false;
            };
            apply_set_attribute(doc, dom_id, name, value.as_deref())
        }
        DomMutation::InsertNode {
            parent_id,
            index,
            node,
        } => apply_insert_node(doc, registry, *parent_id, *index, node),
        DomMutation::RemoveNode { node_id } => {
            let Some(dom_id) = registry.lookup_semantic_node(*node_id) else {
                return false;
            };
            apply_remove_node(doc, registry, dom_id)
        }
        DomMutation::MoveNode {
            node_id,
            new_parent_id,
            index,
        } => {
            let Some(dom_id) = registry.lookup_semantic_node(*node_id) else {
                return false;
            };
            let Some(new_parent_dom_id) = registry.lookup_semantic_node(*new_parent_id) else {
                return false;
            };
            apply_move_node(doc, dom_id, new_parent_dom_id, *index)
        }
    }
}

fn apply_set_text(doc: &mut DomDocument, dom_id: DomNodeId, text: &str) -> bool {
    let Some(node) = doc.nodes.get(dom_id) else {
        return false;
    };

    match &node.data {
        DomNodeData::Text(_) => {
            if let Some(DomNode {
                data: DomNodeData::Text(existing),
                ..
            }) = doc.nodes.get_mut(dom_id)
            {
                existing.clear();
                existing.push_str(text);
                return true;
            }
            false
        }
        DomNodeData::Element(_) => {
            let children = node.children.clone();
            let mut first_text_child: Option<DomNodeId> = None;
            let mut extra_text_children: Vec<DomNodeId> = Vec::new();

            for child_id in children {
                if matches!(
                    doc.nodes.get(child_id).map(|n| &n.data),
                    Some(DomNodeData::Text(_))
                ) {
                    if first_text_child.is_none() {
                        first_text_child = Some(child_id);
                    } else {
                        extra_text_children.push(child_id);
                    }
                }
            }

            if let Some(text_id) = first_text_child {
                if let Some(DomNode {
                    data: DomNodeData::Text(existing),
                    ..
                }) = doc.nodes.get_mut(text_id)
                {
                    existing.clear();
                    existing.push_str(text);
                }
                if !extra_text_children.is_empty() {
                    if let Some(parent) = doc.nodes.get_mut(dom_id) {
                        parent.children.retain(|c| !extra_text_children.contains(c));
                    }
                    for extra_id in extra_text_children {
                        if let Some(extra_node) = doc.nodes.get_mut(extra_id) {
                            extra_node.parent = None;
                        }
                    }
                }
            } else {
                let text_id = doc.nodes.len();
                doc.nodes.push(DomNode {
                    id: text_id,
                    parent: Some(dom_id),
                    children: Vec::new(),
                    data: DomNodeData::Text(text.to_owned()),
                    computed_style: ComputedStyle::default(),
                });
                if let Some(parent) = doc.nodes.get_mut(dom_id) {
                    parent.children.push(text_id);
                }
            }
            true
        }
        DomNodeData::Document | DomNodeData::Doctype { .. } | DomNodeData::Comment(_) => false,
    }
}

fn apply_set_attribute(
    doc: &mut DomDocument,
    dom_id: DomNodeId,
    name: &str,
    value: Option<&str>,
) -> bool {
    let attr_name = name.trim().to_ascii_lowercase();
    if attr_name.is_empty() {
        return false;
    }
    let Some(DomNode {
        data: DomNodeData::Element(el),
        ..
    }) = doc.nodes.get_mut(dom_id)
    else {
        return false;
    };

    match value {
        Some(v) => {
            el.attributes.insert(attr_name, v.to_owned());
        }
        None => {
            el.attributes.remove(&attr_name);
        }
    }
    true
}

fn apply_insert_node(
    doc: &mut DomDocument,
    registry: &mut NodeIdRegistry,
    parent_id: Option<crate::semantic::NodeId>,
    index: Option<usize>,
    node: &SemanticNode,
) -> bool {
    if registry.lookup_semantic_node(node.id).is_some() {
        return false;
    }

    let parent_dom_id = match parent_id {
        Some(pid) => match registry.lookup_semantic_node(pid) {
            Some(dom_id) => dom_id,
            None => return false,
        },
        None => doc.body_or_root(),
    };

    if !is_container_node(doc, parent_dom_id) {
        return false;
    }

    let Some(parent_depth) = node_depth(doc, parent_dom_id) else {
        return false;
    };
    if parent_depth.saturating_add(1) > MAX_DOM_DEPTH {
        return false;
    }

    let element_data = synthesize_element_data(node);
    let new_dom_id = doc.nodes.len();
    let mut children = Vec::new();

    doc.nodes.push(DomNode {
        id: new_dom_id,
        parent: Some(parent_dom_id),
        children: Vec::new(),
        data: DomNodeData::Element(element_data),
        computed_style: ComputedStyle::default(),
    });

    if !node.text.is_empty() && node.role != AriaRole::Image {
        let text_dom_id = doc.nodes.len();
        doc.nodes.push(DomNode {
            id: text_dom_id,
            parent: Some(new_dom_id),
            children: Vec::new(),
            data: DomNodeData::Text(node.text.clone()),
            computed_style: ComputedStyle::default(),
        });
        children.push(text_dom_id);
        if let Some(inserted) = doc.nodes.get_mut(new_dom_id) {
            inserted.children = children;
        }
    }

    if let Some(parent) = doc.nodes.get_mut(parent_dom_id) {
        let pos = index
            .map(|i| i.min(parent.children.len()))
            .unwrap_or(parent.children.len());
        parent.children.insert(pos, new_dom_id);
    }

    registry.bind_dom_node_to_id(new_dom_id, node.id);
    true
}

fn apply_remove_node(
    doc: &mut DomDocument,
    registry: &mut NodeIdRegistry,
    dom_id: DomNodeId,
) -> bool {
    if dom_id == doc.root {
        return false;
    }
    let Some(parent_id) = doc.nodes.get(dom_id).map(|n| n.parent) else {
        return false;
    };

    if let Some(pid) = parent_id
        && let Some(parent) = doc.nodes.get_mut(pid)
    {
        parent.children.retain(|&c| c != dom_id);
    }

    let mut stack = vec![(dom_id, 0usize)];
    let mut visited = HashSet::new();
    while let Some((curr_id, depth)) = stack.pop() {
        if depth > MAX_DOM_DEPTH || !visited.insert(curr_id) {
            continue;
        }
        let _ = registry.unbind_dom_node(curr_id);
        if let Some(curr_node) = doc.nodes.get_mut(curr_id) {
            curr_node.parent = None;
            let children = std::mem::take(&mut curr_node.children);
            for child_id in children {
                stack.push((child_id, depth + 1));
            }
        }
    }

    true
}

fn apply_move_node(
    doc: &mut DomDocument,
    dom_id: DomNodeId,
    new_parent_dom_id: DomNodeId,
    index: Option<usize>,
) -> bool {
    if dom_id == new_parent_dom_id || dom_id == doc.root {
        return false;
    }
    if doc.nodes.get(dom_id).is_none() || !is_container_node(doc, new_parent_dom_id) {
        return false;
    }
    if is_dom_ancestor(doc, dom_id, new_parent_dom_id) {
        return false;
    }

    let Some(new_parent_depth) = node_depth(doc, new_parent_dom_id) else {
        return false;
    };
    let height = subtree_height(doc, dom_id);
    if new_parent_depth.saturating_add(1).saturating_add(height) > MAX_DOM_DEPTH {
        return false;
    }

    let old_parent_id = doc.nodes.get(dom_id).and_then(|n| n.parent);
    if let Some(old_pid) = old_parent_id
        && old_pid != new_parent_dom_id
        && let Some(old_parent) = doc.nodes.get_mut(old_pid)
    {
        old_parent.children.retain(|&c| c != dom_id);
    }

    if let Some(new_parent) = doc.nodes.get_mut(new_parent_dom_id) {
        new_parent.children.retain(|&c| c != dom_id);
        let pos = index
            .map(|i| i.min(new_parent.children.len()))
            .unwrap_or(new_parent.children.len());
        new_parent.children.insert(pos, dom_id);
    }

    if let Some(moved) = doc.nodes.get_mut(dom_id) {
        moved.parent = Some(new_parent_dom_id);
    }

    true
}

fn is_container_node(doc: &DomDocument, dom_id: DomNodeId) -> bool {
    matches!(
        doc.nodes.get(dom_id).map(|n| &n.data),
        Some(DomNodeData::Element(_) | DomNodeData::Document)
    )
}

fn is_dom_ancestor(doc: &DomDocument, potential_ancestor: DomNodeId, target: DomNodeId) -> bool {
    let mut cursor = Some(target);
    let mut visited = HashSet::new();
    let mut steps = 0usize;

    while let Some(curr) = cursor {
        if curr == potential_ancestor {
            return true;
        }
        if steps > MAX_DOM_DEPTH || !visited.insert(curr) {
            return true;
        }
        cursor = doc.nodes.get(curr).and_then(|n| n.parent);
        steps += 1;
    }
    false
}

fn node_depth(doc: &DomDocument, dom_id: DomNodeId) -> Option<usize> {
    let mut cursor = doc.nodes.get(dom_id)?.parent;
    let mut depth = 0usize;
    let mut visited = HashSet::new();
    visited.insert(dom_id);

    while let Some(curr) = cursor {
        if depth >= MAX_DOM_DEPTH || !visited.insert(curr) {
            return None;
        }
        depth += 1;
        cursor = doc.nodes.get(curr).and_then(|n| n.parent);
    }
    Some(depth)
}

fn subtree_height(doc: &DomDocument, root_id: DomNodeId) -> usize {
    let mut max_depth = 0usize;
    let mut stack = vec![(root_id, 0usize)];
    let mut visited = HashSet::new();

    while let Some((curr_id, depth)) = stack.pop() {
        if !visited.insert(curr_id) {
            continue;
        }
        if depth > max_depth {
            max_depth = depth;
        }
        if depth >= MAX_DOM_DEPTH {
            continue;
        }
        if let Some(node) = doc.nodes.get(curr_id) {
            for &child_id in &node.children {
                stack.push((child_id, depth + 1));
            }
        }
    }
    max_depth
}

fn synthesize_element_data(node: &SemanticNode) -> ElementData {
    let mut attributes = BTreeMap::new();
    for (k, v) in &node.attributes {
        let lower = k.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            attributes.insert(lower, v.clone());
        }
    }

    let (tag_name, explicit_role): (&str, Option<&str>) = match node.role {
        AriaRole::Document => ("div", Some("document")),
        AriaRole::Heading => {
            let tag = match attributes.get("aria-level").map(String::as_str) {
                Some("1") => "h1",
                Some("3") => "h3",
                Some("4") => "h4",
                Some("5") => "h5",
                Some("6") => "h6",
                _ => "h2",
            };
            (tag, None)
        }
        AriaRole::Paragraph => ("p", None),
        AriaRole::Link => {
            let role = (!attributes.contains_key("href")).then_some("link");
            ("a", role)
        }
        AriaRole::Button => ("button", None),
        AriaRole::TextBox => ("input", None),
        AriaRole::CodeBlock => ("pre", None),
        AriaRole::Image => {
            if !node.text.is_empty() && !attributes.contains_key("alt") {
                attributes.insert("alt".to_owned(), node.text.clone());
            }
            ("img", None)
        }
        AriaRole::Navigation => ("nav", None),
        AriaRole::Region => ("section", None),
        AriaRole::Generic => {
            let needs_role = node.text.is_empty()
                && !attributes.contains_key("id")
                && !attributes.contains_key("data-testid")
                && !attributes.contains_key("role")
                && !attributes.contains_key("aria-label")
                && !attributes.contains_key("aria-labelledby")
                && !attributes.contains_key("aria-describedby")
                && !attributes.contains_key("aria-live")
                && !attributes.contains_key("tabindex")
                && !attributes.contains_key("lang");
            ("div", needs_role.then_some("generic"))
        }
        AriaRole::List => ("ul", None),
        AriaRole::ListItem => ("li", None),
        AriaRole::CheckBox => {
            attributes
                .entry("type".to_owned())
                .or_insert_with(|| "checkbox".to_owned());
            ("input", None)
        }
        AriaRole::Radio => {
            attributes
                .entry("type".to_owned())
                .or_insert_with(|| "radio".to_owned());
            ("input", None)
        }
        AriaRole::ComboBox => ("select", None),
        AriaRole::Table => ("table", None),
        AriaRole::Row => ("tr", None),
        AriaRole::Cell => ("td", None),
        AriaRole::Form => ("form", None),
        AriaRole::Main => ("main", None),
        AriaRole::Banner => ("header", None),
        AriaRole::ContentInfo => ("footer", None),
        AriaRole::Search => ("search", None),
        AriaRole::Article => ("article", None),
        AriaRole::Dialog => ("dialog", None),
        AriaRole::Alert => ("div", Some("alert")),
        AriaRole::Status => ("output", None),
        AriaRole::Tab => ("button", Some("tab")),
        AriaRole::TabList => ("div", Some("tablist")),
        AriaRole::TabPanel => ("div", Some("tabpanel")),
        AriaRole::Group => ("fieldset", None),
        AriaRole::Slider => {
            attributes
                .entry("type".to_owned())
                .or_insert_with(|| "range".to_owned());
            ("input", None)
        }
        AriaRole::SpinButton => {
            attributes
                .entry("type".to_owned())
                .or_insert_with(|| "number".to_owned());
            ("input", None)
        }
        AriaRole::ProgressBar => ("progress", None),
        AriaRole::Meter => ("meter", None),
        AriaRole::Option => ("option", None),
        AriaRole::ColumnHeader => ("th", None),
        AriaRole::RowHeader => {
            attributes
                .entry("scope".to_owned())
                .or_insert_with(|| "row".to_owned());
            ("th", None)
        }
        AriaRole::DisclosureTriangle => ("summary", None),
        AriaRole::Details => ("details", None),
    };

    if let Some(role_val) = explicit_role {
        attributes
            .entry("role".to_owned())
            .or_insert_with(|| role_val.to_owned());
    }

    ElementData {
        tag_name: tag_name.to_owned(),
        attributes,
        template_contents: None,
    }
}
