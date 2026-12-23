//! Essential HTML and canonical ARIA attribute extraction for compact semantic nodes.

use std::collections::BTreeMap;

use crate::dom::{DomDocument, DomNodeData, DomNodeId, ElementData};

use super::accname::{AccNameIndex, resolve_aria_describedby};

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

pub(super) fn extract_essential_attributes(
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
