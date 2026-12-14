//! Pure-Rust CSS box layout engine producing `(x, y, width, height)` bounding boxes
//! for Set-of-Mark visual grounding.
//!
//! Uses `taffy` when the `layout` feature is enabled (default), and falls back to a
//! deterministic Pure-Rust block/inline flow layout when built with `--no-default-features`.

use std::collections::BTreeMap;

#[cfg(feature = "layout")]
use crate::dom::CssDisplay;
use crate::dom::{DomDocument, DomNodeData, DomNodeId};
use crate::semantic::BoundingBox;

/// Map from [`DomNodeId`] to absolute viewport-relative [`BoundingBox`].
pub type LayoutBoundsMap = BTreeMap<DomNodeId, BoundingBox>;

/// Computes layout bounding boxes for all visible elements in `doc` within `(viewport_width, viewport_height)`.
#[must_use]
pub fn compute_layout(
    doc: &DomDocument,
    viewport_width: u32,
    viewport_height: u32,
) -> LayoutBoundsMap {
    #[cfg(feature = "layout")]
    {
        compute_taffy_layout(doc, viewport_width as f32, viewport_height as f32)
    }
    #[cfg(not(feature = "layout"))]
    {
        compute_fallback_layout(doc, viewport_width as f32, viewport_height as f32)
    }
}

fn intrinsic_size(doc: &DomDocument, node_id: DomNodeId, max_width: f32) -> (f32, f32) {
    let Some(node) = doc.node(node_id) else {
        return (0.0, 0.0);
    };
    let style = &node.computed_style;
    let default_w = style.width_px.unwrap_or_else(|| match &node.data {
        DomNodeData::Element(el) => match el.tag_name.as_str() {
            "button" | "a" => {
                let chars = doc.collect_text(node_id).trim().chars().count().max(4) as f32;
                (chars * 8.5 + 24.0).min(max_width)
            }
            "input" | "select" => 220.0_f32.min(max_width),
            "textarea" => 320.0_f32.min(max_width),
            "img" => el
                .attr("width")
                .and_then(|v| v.parse::<f32>().ok())
                .unwrap_or(160.0)
                .min(max_width),
            _ => max_width,
        },
        _ => max_width,
    });

    let default_h = style.height_px.unwrap_or_else(|| match &node.data {
        DomNodeData::Element(el) => match el.tag_name.as_str() {
            "h1" => 40.0,
            "h2" => 34.0,
            "h3" | "h4" | "h5" | "h6" => 28.0,
            "button" | "input" | "select" => 36.0,
            "textarea" => 96.0,
            "a" => 24.0,
            "img" => el
                .attr("height")
                .and_then(|v| v.parse::<f32>().ok())
                .unwrap_or(120.0),
            "pre" => {
                let lines = doc.collect_text(node_id).lines().count().max(1) as f32;
                lines * 20.0 + 16.0
            }
            _ => {
                let text = doc.collect_text(node_id);
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    0.0
                } else {
                    let chars_per_line = (default_w / 8.0).max(16.0);
                    let lines = (trimmed.chars().count() as f32 / chars_per_line).ceil().max(1.0);
                    lines * 22.0
                }
            }
        },
        _ => 0.0,
    });

    (default_w.max(0.0), default_h.max(0.0))
}

#[cfg(feature = "layout")]
fn compute_taffy_layout(
    doc: &DomDocument,
    viewport_width: f32,
    viewport_height: f32,
) -> LayoutBoundsMap {
    use taffy::prelude::*;

    let mut taffy: TaffyTree<DomNodeId> = TaffyTree::new();
    let mut dom_to_taffy: BTreeMap<DomNodeId, taffy::NodeId> = BTreeMap::new();

    fn build_node(
        doc: &DomDocument,
        dom_id: DomNodeId,
        viewport_width: f32,
        taffy: &mut TaffyTree<DomNodeId>,
        dom_to_taffy: &mut BTreeMap<DomNodeId, taffy::NodeId>,
    ) -> Option<taffy::NodeId> {
        let node = doc.node(dom_id)?;
        if node.computed_style.is_hidden() {
            return None;
        }
        let is_element_or_doc = matches!(
            node.data,
            DomNodeData::Document | DomNodeData::Element(_)
        );
        if !is_element_or_doc {
            return None;
        }

        let mut child_taffy_ids = Vec::new();
        for &child_id in &node.children {
            if let Some(tid) = build_node(doc, child_id, viewport_width, taffy, dom_to_taffy) {
                child_taffy_ids.push(tid);
            }
        }

        let cs = &node.computed_style;
        let mut style = Style {
            display: match cs.display {
                CssDisplay::None => Display::None,
                CssDisplay::Flex => Display::Flex,
                _ => Display::Flex,
            },
            flex_direction: match cs.display {
                CssDisplay::Flex if cs.flex_direction_row => FlexDirection::Row,
                CssDisplay::Inline | CssDisplay::InlineBlock => FlexDirection::Row,
                _ => FlexDirection::Column,
            },
            padding: Rect::length(cs.padding_px),
            margin: Rect::length(cs.margin_px),
            ..Default::default()
        };

        if child_taffy_ids.is_empty() {
            let (w, h) = intrinsic_size(doc, dom_id, viewport_width);
            style.size = Size {
                width: Dimension::length(w),
                height: Dimension::length(h),
            };
        } else {
            if let Some(w) = cs.width_px {
                style.size.width = Dimension::length(w);
            }
            if let Some(h) = cs.height_px {
                style.size.height = Dimension::length(h);
            }
        }

        let tid = taffy
            .new_with_children(style, &child_taffy_ids)
            .ok()?;
        let _ = taffy.set_node_context(tid, Some(dom_id));
        dom_to_taffy.insert(dom_id, tid);
        Some(tid)
    }

    let body_id = doc.body_or_root();
    let Some(root_tid) = build_node(doc, body_id, viewport_width, &mut taffy, &mut dom_to_taffy)
    else {
        return LayoutBoundsMap::new();
    };

    let available = Size {
        width: AvailableSpace::Definite(viewport_width),
        height: AvailableSpace::Definite(viewport_height),
    };
    let _ = taffy.compute_layout(root_tid, available);

    let mut bounds = LayoutBoundsMap::new();
    fn collect_bounds(
        taffy: &TaffyTree<DomNodeId>,
        tid: taffy::NodeId,
        offset_x: f32,
        offset_y: f32,
        out: &mut LayoutBoundsMap,
    ) {
        let Ok(layout) = taffy.layout(tid) else {
            return;
        };
        let x = offset_x + layout.location.x;
        let y = offset_y + layout.location.y;
        if let Some(&dom_id) = taffy.get_node_context(tid) {
            out.insert(
                dom_id,
                BoundingBox {
                    x,
                    y,
                    width: layout.size.width,
                    height: layout.size.height,
                },
            );
        }
        if let Ok(children) = taffy.children(tid) {
            for child in children {
                collect_bounds(taffy, child, x, y, out);
            }
        }
    }

    collect_bounds(&taffy, root_tid, 0.0, 0.0, &mut bounds);
    bounds
}

#[cfg(not(feature = "layout"))]
fn compute_fallback_layout(
    doc: &DomDocument,
    viewport_width: f32,
    _viewport_height: f32,
) -> LayoutBoundsMap {
    let mut bounds = LayoutBoundsMap::new();
    let mut cursor_y = 0.0_f32;

    fn walk(
        doc: &DomDocument,
        dom_id: DomNodeId,
        viewport_width: f32,
        cursor_y: &mut f32,
        bounds: &mut LayoutBoundsMap,
    ) {
        let Some(node) = doc.node(dom_id) else {
            return;
        };
        if node.computed_style.is_hidden() {
            return;
        }
        if matches!(node.data, DomNodeData::Element(_) | DomNodeData::Document) {
            let start_y = *cursor_y;
            let has_elem_children = node.children.iter().any(|&c| {
                matches!(
                    doc.node(c).map(|n| &n.data),
                    Some(DomNodeData::Element(_))
                )
            });
            if has_elem_children {
                for &child in &node.children {
                    walk(doc, child, viewport_width, cursor_y, bounds);
                }
                let height = (*cursor_y - start_y).max(24.0);
                bounds.insert(
                    dom_id,
                    BoundingBox {
                        x: 0.0,
                        y: start_y,
                        width: node.computed_style.width_px.unwrap_or(viewport_width),
                        height,
                    },
                );
            } else {
                let (w, h) = intrinsic_size(doc, dom_id, viewport_width);
                bounds.insert(
                    dom_id,
                    BoundingBox {
                        x: 0.0,
                        y: start_y,
                        width: w,
                        height: h,
                    },
                );
                *cursor_y += h;
            }
        }
    }

    let body_id = doc.body_or_root();
    walk(doc, body_id, viewport_width, &mut cursor_y, &mut bounds);
    bounds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_non_zero_bounding_boxes_for_interactive_elements() {
        let html = r#"<html><body>
            <h1>Dashboard</h1>
            <button style="width: 140px; height: 42px;">Submit</button>
            <a href="/docs">Documentation</a>
        </body></html>"#;
        let doc = DomDocument::parse_html(html);
        let bounds = compute_layout(&doc, 1280, 720);

        let button = doc
            .nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == "button"))
            .expect("button should exist");
        let bbox = bounds.get(&button.id).expect("button should have layout bounds");
        assert!((bbox.width - 140.0).abs() < 0.01);
        assert!((bbox.height - 42.0).abs() < 0.01);
    }
}
