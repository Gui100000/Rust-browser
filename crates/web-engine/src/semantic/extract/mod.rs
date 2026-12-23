//! Semantic graph extraction from a parsed [`DomDocument`] into a compact [`SemanticGraph`].

mod accname;
mod attributes;
mod tree;

use std::collections::BTreeMap;

use crate::dom::{DomDocument, DomNodeData, DomNodeId};
use crate::layout::LayoutBoundsMap;

use self::accname::AccNameIndex;
use self::tree::extract_subtree;
use super::{NodeId, SemanticGraph};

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
