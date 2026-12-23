//! Private `<head>` rights, TDM, copyright, and license metadata extraction helpers for
//! [`super::HtmlNormalizer`].

use browser_core::RightsMetadata;
use web_engine::dom::MAX_DOM_DEPTH;
use web_engine::{DomDocument, DomNodeData};

/// Extracts rights, TDM, copyright, and license metadata from the document `<head>` subtree
/// without altering `<body>` traversal.
pub(super) fn extract_head_rights_metadata(doc: &DomDocument, user_agent: &str) -> RightsMetadata {
    let mut meta = RightsMetadata::default();

    let head_id = doc.nodes.iter().find_map(|node| match &node.data {
        DomNodeData::Element(el) if el.tag_name == "head" => Some(node.id),
        _ => None,
    });

    let Some(head_id) = head_id else {
        return meta;
    };

    let mut stack = vec![(head_id, 0usize)];
    while let Some((node_id, depth)) = stack.pop() {
        if depth > MAX_DOM_DEPTH {
            continue;
        }
        let Some(node) = doc.node(node_id) else {
            continue;
        };
        if let DomNodeData::Element(el) = &node.data {
            match el.tag_name.as_str() {
                "meta" => {
                    if let (Some(name), Some(content)) = (el.attr("name"), el.attr("content")) {
                        meta.apply_meta_tag(name, content, user_agent);
                    }
                }
                "link" => {
                    if let (Some(rel), Some(href)) = (el.attr("rel"), el.attr("href")) {
                        let is_license = rel
                            .split_whitespace()
                            .any(|tok| tok.eq_ignore_ascii_case("license"));
                        let trimmed_href = href.trim();
                        if is_license && !trimmed_href.is_empty() {
                            meta.license_url = Some(trimmed_href.to_owned());
                        }
                    }
                }
                _ => {}
            }
        }
        if depth < MAX_DOM_DEPTH {
            for &child in node.children.iter().rev() {
                stack.push((child, depth + 1));
            }
        }
    }

    meta
}
