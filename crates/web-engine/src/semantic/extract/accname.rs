//! W3C AccName 1.2 accessible name & description computation and IDREF chain resolution.

use std::collections::{HashMap, HashSet};

use crate::dom::{DomDocument, DomNodeData, DomNodeId, ElementData, MAX_DOM_DEPTH};
use crate::style_rules::{has_only_phrasing_element_children, is_text_block_tag};

use super::super::AriaRole;
use super::tree::first_direct_child_element_id;

/// Maximum recursion depth for resolving `aria-labelledby` / `aria-describedby` IDREF chains.
const MAX_IDREF_DEPTH: usize = 16;

/// Precomputed per-document indices for W3C AccName IDREF and `<label for="...">` lookups.
pub(super) struct AccNameIndex<'a> {
    by_id: HashMap<&'a str, DomNodeId>,
    labels_for: HashMap<&'a str, String>,
}

impl<'a> AccNameIndex<'a> {
    pub(super) fn build(doc: &'a DomDocument) -> Self {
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

pub(super) fn accessible_name(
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

pub(super) fn resolve_aria_describedby(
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

pub(super) fn collapse_whitespace(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}
