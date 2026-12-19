//! Shared internal layout, typography, padding, and mixed-inline-block style rules.
//!
//! Serves as the single source of truth across `dom/css.rs`, `layout.rs`, `semantic/extract.rs`,
//! and `render/vector.rs` without introducing any `parley` or `vello_cpu` dependency so
//! `--no-default-features` builds remain dependency-free.

use crate::dom::{ComputedStyle, DomDocument, DomNodeData, DomNodeId, MAX_DOM_DEPTH};
use crate::semantic::AriaRole;

/// Maximum character count shaped per single semantic node to keep frame rendering bounded on
/// extreme or adversarial documents.
pub(crate) const MAX_NODE_TEXT_CHARS: usize = 512;

/// Returns `true` for the 27 HTML phrasing/inline tags that flow inside a text-bearing block.
#[must_use]
pub(crate) fn is_phrasing_inline_tag(tag: &str) -> bool {
    matches!(
        tag,
        "span"
            | "strong"
            | "em"
            | "b"
            | "i"
            | "u"
            | "s"
            | "code"
            | "small"
            | "mark"
            | "abbr"
            | "cite"
            | "kbd"
            | "samp"
            | "sub"
            | "sup"
            | "time"
            | "var"
            | "q"
            | "a"
            | "del"
            | "ins"
            | "bdi"
            | "bdo"
            | "wbr"
            | "data"
            | "dfn"
    )
}

/// Returns `true` for the 16 text-bearing block tags that may contain mixed direct text and
/// phrasing inline children.
#[must_use]
pub(crate) fn is_text_block_tag(tag: &str) -> bool {
    matches!(
        tag,
        "p" | "li"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "blockquote"
            | "figcaption"
            | "dt"
            | "dd"
            | "td"
            | "th"
            | "summary"
            | "legend"
    )
}

/// Returns `true` when a text-bearing block wraps only a single `<a>` element with no surrounding
/// direct text (e.g., `<h2><a href="...">Title</a></h2>`), exempting it from mixed-inline
/// composition so the link retains its own interactive box and link styling.
#[must_use]
pub(crate) const fn is_single_child_link_exempt(
    has_direct_text: bool,
    visible_elem_children: usize,
    single_child_is_link: bool,
) -> bool {
    !has_direct_text && visible_elem_children == 1 && single_child_is_link
}

/// Returns `true` when `dom_id` is a text-bearing block containing mixed direct text + phrasing
/// inline children (or phrasing inline children not exempted by [`is_single_child_link_exempt`])
/// that should be laid out and painted as a single flowing text block rather than vertically
/// stacked rows.
#[must_use]
pub(crate) fn is_mixed_inline_text_block(doc: &DomDocument, dom_id: DomNodeId) -> bool {
    let Some(node) = doc.node(dom_id) else {
        return false;
    };
    let DomNodeData::Element(el) = &node.data else {
        return false;
    };
    if !is_text_block_tag(&el.tag_name) {
        return false;
    }

    let mut has_direct_text = false;
    let mut visible_elem_children = 0usize;
    let mut single_child_is_link = false;
    let mut stack: Vec<(DomNodeId, usize)> = Vec::new();

    for &child_id in &node.children {
        let Some(child) = doc.node(child_id) else {
            continue;
        };
        if child.computed_style.is_hidden() {
            continue;
        }
        match &child.data {
            DomNodeData::Text(t) => {
                if !t.trim().is_empty() {
                    has_direct_text = true;
                }
            }
            DomNodeData::Element(child_el) => {
                if !is_phrasing_inline_tag(&child_el.tag_name) {
                    return false;
                }
                visible_elem_children += 1;
                single_child_is_link = visible_elem_children == 1 && child_el.tag_name == "a";
                stack.push((child_id, 1));
            }
            DomNodeData::Document | DomNodeData::Doctype { .. } | DomNodeData::Comment(_) => {}
        }
    }

    if visible_elem_children == 0
        || is_single_child_link_exempt(has_direct_text, visible_elem_children, single_child_is_link)
    {
        return false;
    }

    // Ensure no nested non-phrasing block/control elements exist inside the phrasing descendants.
    while let Some((curr_id, depth)) = stack.pop() {
        if depth >= MAX_DOM_DEPTH {
            return false;
        }
        let Some(curr) = doc.node(curr_id) else {
            continue;
        };
        for &c in &curr.children {
            let Some(cn) = doc.node(c) else {
                continue;
            };
            if cn.computed_style.is_hidden() {
                continue;
            }
            if let DomNodeData::Element(cel) = &cn.data {
                if !is_phrasing_inline_tag(&cel.tag_name) {
                    return false;
                }
                stack.push((c, depth + 1));
            }
        }
    }

    true
}

/// Returns `true` when every visible element descendant of `dom_id` is a phrasing inline tag.
#[must_use]
pub(crate) fn has_only_phrasing_element_children(doc: &DomDocument, dom_id: DomNodeId) -> bool {
    let Some(root) = doc.node(dom_id) else {
        return false;
    };
    let mut stack: Vec<(DomNodeId, usize)> = root.children.iter().map(|&c| (c, 1)).collect();
    while let Some((curr_id, depth)) = stack.pop() {
        if depth > MAX_DOM_DEPTH {
            return false;
        }
        let Some(node) = doc.node(curr_id) else {
            continue;
        };
        if node.is_hidden_for_agent() {
            continue;
        }
        if let DomNodeData::Element(el) = &node.data {
            if !is_phrasing_inline_tag(&el.tag_name) {
                return false;
            }
            for &c in &node.children {
                stack.push((c, depth + 1));
            }
        }
    }
    true
}

/// Default UA heading font size in logical CSS pixels (`h1`–`h6`).
#[must_use]
pub(crate) fn heading_ua_font_size(tag: &str) -> Option<f32> {
    match tag {
        "h1" => Some(28.0),
        "h2" => Some(22.0),
        "h3" => Some(18.0),
        "h4" => Some(16.0),
        "h5" => Some(14.0),
        "h6" => Some(13.0),
        _ => None,
    }
}

/// Default logical base font size in CSS pixels for an [`AriaRole`] when no explicit CSS or
/// tag-level font size is available (such as synthetic [`crate::SemanticGraph`] nodes).
#[must_use]
pub(crate) const fn default_role_font_size(role: &AriaRole) -> f32 {
    match role {
        AriaRole::Heading => 20.0,
        AriaRole::CodeBlock => 12.5,
        AriaRole::Button | AriaRole::Tab | AriaRole::Link => 13.5,
        AriaRole::TextBox | AriaRole::ComboBox => 13.0,
        _ => 14.0,
    }
}

/// Resolves the canonical base font size in logical CSS pixels (before `font_scale`) for a DOM
/// element using its computed style, HTML tag name, and optional inferred [`AriaRole`].
#[must_use]
pub(crate) fn resolve_element_base_font_size(
    style: &ComputedStyle,
    tag: &str,
    role: Option<&AriaRole>,
) -> f32 {
    if let Some(fs) = style.font_size.filter(|fs| fs.is_finite() && *fs > 0.0) {
        return fs;
    }
    if let Some(heading_fs) = heading_ua_font_size(tag) {
        return heading_fs;
    }
    match tag {
        "pre" | "code" => 12.5,
        "button" | "a" => 13.5,
        "input" | "select" | "textarea" => 13.0,
        _ => role.map_or(14.0, default_role_font_size),
    }
}

/// Default `(pad_x, pad_y)` inner padding in logical CSS pixels for an [`AriaRole`], shared
/// between layout sizing and vector text rendering.
#[must_use]
pub(crate) const fn default_inner_padding(role: &AriaRole) -> (f32, f32) {
    match role {
        AriaRole::Button | AriaRole::Tab => (10.0, 6.0),
        AriaRole::TextBox | AriaRole::ComboBox => (8.0, 6.0),
        AriaRole::CodeBlock => (12.0, 8.0),
        AriaRole::Dialog | AriaRole::Alert => (10.0, 8.0),
        _ => (2.0, 2.0),
    }
}

/// Truncates `text` cleanly at a UTF-8 character boundary to at most [`MAX_NODE_TEXT_CHARS`].
#[must_use]
pub(crate) fn truncate_node_text(text: &str) -> &str {
    let trimmed = text.trim();
    match trimmed.char_indices().nth(MAX_NODE_TEXT_CHARS) {
        Some((byte_idx, _)) => &trimmed[..byte_idx],
        None => trimmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dom::DomDocument;
    use crate::layout::compute_layout;
    use crate::semantic::extract_semantic_graph_from_dom;

    #[test]
    fn shared_font_sizes_and_inner_padding_match_across_controls_and_headings() {
        let html = r#"<html><body>
            <h1 id="h1">H1</h1>
            <h2 id="h2">H2</h2>
            <h3 id="h3">H3</h3>
            <h4 id="h4">H4</h4>
            <h5 id="h5">H5</h5>
            <h6 id="h6">H6</h6>
            <input id="tb" type="text" value="Email" />
            <select id="cb"><option>One</option></select>
            <dialog open id="dlg">Confirm action</dialog>
            <div id="alrt" role="alert">Warning banner</div>
            <div id="tab" role="tab">Overview</div>
        </body></html>"#;

        let doc = DomDocument::parse_html(html);
        let bounds = compute_layout(&doc, 640, 480);
        let graph = extract_semantic_graph_from_dom("https://example.org/parity", &doc, &bounds);

        let expected_fonts = [
            ("h1", 28.0),
            ("h2", 22.0),
            ("h3", 18.0),
            ("h4", 16.0),
            ("h5", 14.0),
            ("h6", 13.0),
            ("tb", 13.0),
            ("cb", 13.0),
            ("dlg", 14.0),
            ("alrt", 14.0),
            ("tab", 13.5),
        ];

        for (id, expected_fs) in expected_fonts {
            let node = graph
                .nodes
                .values()
                .find(|n| n.attributes.get("id").map(String::as_str) == Some(id))
                .unwrap_or_else(|| panic!("expected node #{id}"));
            let visual = graph
                .visual_style(node.id)
                .unwrap_or_else(|| panic!("expected visual style for #{id}"));
            assert_eq!(
                visual.font_size,
                Some(expected_fs),
                "resolved base font size for #{id} ({:?}) must match layout",
                node.role
            );
        }

        assert_eq!(default_inner_padding(&AriaRole::TextBox), (8.0, 6.0));
        assert_eq!(default_inner_padding(&AriaRole::ComboBox), (8.0, 6.0));
        assert_eq!(default_inner_padding(&AriaRole::Dialog), (10.0, 8.0));
        assert_eq!(default_inner_padding(&AriaRole::Alert), (10.0, 8.0));
        assert_eq!(default_inner_padding(&AriaRole::Tab), (10.0, 6.0));
        assert_eq!(default_inner_padding(&AriaRole::Heading), (2.0, 2.0));
    }

    #[test]
    fn truncate_node_text_respects_utf8_boundaries_and_cap() {
        let long = format!("  {}  ", "é".repeat(MAX_NODE_TEXT_CHARS + 50));
        let truncated = truncate_node_text(&long);
        assert_eq!(truncated.chars().count(), MAX_NODE_TEXT_CHARS);
    }
}
