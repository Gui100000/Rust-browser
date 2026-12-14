//! Pure-Rust CSS box layout engine producing `(x, y, width, height)` bounding boxes
//! for Set-of-Mark visual grounding.
//!
//! Uses `taffy` when the `layout` feature is enabled (default), and falls back to a
//! deterministic Pure-Rust block/inline flow layout when built with `--no-default-features`.

use std::collections::BTreeMap;

#[cfg(feature = "layout")]
use crate::dom::CssDisplay;
use crate::dom::{DomDocument, DomNodeData, DomNodeId, MAX_DOM_DEPTH};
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
const MAX_TAFFY_LAYOUT_DEPTH: usize = 64;

#[cfg(feature = "layout")]
fn compute_taffy_layout(
    doc: &DomDocument,
    viewport_width: f32,
    viewport_height: f32,
) -> LayoutBoundsMap {
    use taffy::prelude::*;

    let mut taffy: TaffyTree<DomNodeId> = TaffyTree::new();
    let mut dom_to_taffy: Vec<Option<taffy::NodeId>> = vec![None; doc.nodes.len()];

    let body_id = doc.body_or_root();

    // Iterative pre-order walk to collect visible nodes up to MAX_DOM_DEPTH,
    // then build Taffy nodes bottom-up in reverse pre-order.
    // Taffy's internal flexbox solver recurses on the call stack, so if the visible tree
    // exceeds MAX_TAFFY_LAYOUT_DEPTH we delegate to the 100% iterative fallback layout engine
    // (capped at MAX_DOM_DEPTH) to guarantee zero stack overflow even on small debug stacks.
    let mut visit_order: Vec<(DomNodeId, usize)> = Vec::new();
    let mut stack: Vec<(DomNodeId, usize)> = vec![(body_id, 0)];
    while let Some((dom_id, depth)) = stack.pop() {
        if depth > MAX_TAFFY_LAYOUT_DEPTH {
            return compute_fallback_layout(doc, viewport_width, viewport_height);
        }
        let Some(node) = doc.node(dom_id) else {
            continue;
        };
        if node.computed_style.is_hidden() {
            continue;
        }
        let is_element_or_doc = matches!(
            node.data,
            DomNodeData::Document | DomNodeData::Element(_)
        );
        if !is_element_or_doc {
            continue;
        }

        visit_order.push((dom_id, depth));
        if depth < MAX_DOM_DEPTH {
            for &child_id in node.children.iter().rev() {
                stack.push((child_id, depth + 1));
            }
        }
    }

    for (dom_id, depth) in visit_order.into_iter().rev() {
        let Some(node) = doc.node(dom_id) else {
            continue;
        };

        let mut child_taffy_ids = Vec::new();
        if depth < MAX_DOM_DEPTH {
            for &child_id in &node.children {
                if let Some(tid) = dom_to_taffy.get(child_id).copied().flatten() {
                    child_taffy_ids.push(tid);
                }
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

        if let Ok(tid) = taffy.new_with_children(style, &child_taffy_ids) {
            let _ = taffy.set_node_context(tid, Some(dom_id));
            if let Some(slot) = dom_to_taffy.get_mut(dom_id) {
                *slot = Some(tid);
            }
        }
    }

    let Some(root_tid) = dom_to_taffy.get(body_id).copied().flatten() else {
        return LayoutBoundsMap::new();
    };

    let available = Size {
        width: AvailableSpace::Definite(viewport_width),
        height: AvailableSpace::Definite(viewport_height),
    };
    let _ = taffy.compute_layout(root_tid, available);

    let mut bounds = LayoutBoundsMap::new();
    let mut collect_stack: Vec<(taffy::NodeId, f32, f32, usize)> = vec![(root_tid, 0.0, 0.0, 0)];
    while let Some((tid, offset_x, offset_y, depth)) = collect_stack.pop() {
        let Ok(layout) = taffy.layout(tid) else {
            continue;
        };
        let x = offset_x + layout.location.x;
        let y = offset_y + layout.location.y;
        if let Some(&dom_id) = taffy.get_node_context(tid) {
            bounds.insert(
                dom_id,
                BoundingBox {
                    x,
                    y,
                    width: layout.size.width,
                    height: layout.size.height,
                },
            );
        }
        if depth < MAX_DOM_DEPTH {
            if let Ok(children) = taffy.children(tid) {
                for child in children.into_iter().rev() {
                    collect_stack.push((child, x, y, depth + 1));
                }
            }
        }
    }

    bounds
}

fn compute_fallback_layout(
    doc: &DomDocument,
    viewport_width: f32,
    _viewport_height: f32,
) -> LayoutBoundsMap {
    enum FallbackFrame {
        Enter {
            dom_id: DomNodeId,
            depth: usize,
        },
        Exit {
            dom_id: DomNodeId,
            start_y: f32,
            width: f32,
        },
    }

    let mut bounds = LayoutBoundsMap::new();
    let mut cursor_y = 0.0_f32;
    let body_id = doc.body_or_root();
    let mut stack = vec![FallbackFrame::Enter {
        dom_id: body_id,
        depth: 0,
    }];

    while let Some(frame) = stack.pop() {
        match frame {
            FallbackFrame::Enter { dom_id, depth } => {
                let Some(node) = doc.node(dom_id) else {
                    continue;
                };
                if node.computed_style.is_hidden() {
                    continue;
                }
                if !matches!(node.data, DomNodeData::Element(_) | DomNodeData::Document) {
                    continue;
                }

                let start_y = cursor_y;
                let has_elem_children = depth < MAX_DOM_DEPTH
                    && node.children.iter().any(|&c| {
                        matches!(doc.node(c).map(|n| &n.data), Some(DomNodeData::Element(_)))
                    });

                if has_elem_children {
                    stack.push(FallbackFrame::Exit {
                        dom_id,
                        start_y,
                        width: node.computed_style.width_px.unwrap_or(viewport_width),
                    });
                    for &child in node.children.iter().rev() {
                        stack.push(FallbackFrame::Enter {
                            dom_id: child,
                            depth: depth + 1,
                        });
                    }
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
                    cursor_y += h;
                }
            }
            FallbackFrame::Exit {
                dom_id,
                start_y,
                width,
            } => {
                let height = (cursor_y - start_y).max(24.0);
                bounds.insert(
                    dom_id,
                    BoundingBox {
                        x: 0.0,
                        y: start_y,
                        width,
                        height,
                    },
                );
            }
        }
    }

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

    #[test]
    fn compute_layout_handles_deeply_nested_html_without_stack_overflow() {
        let depth = 5000;
        let mut html = String::with_capacity(depth * 11 + 64);
        html.push_str("<html><body>");
        for _ in 0..depth {
            html.push_str("<div>");
        }
        html.push_str("<button>Click</button>");
        for _ in 0..depth {
            html.push_str("</div>");
        }
        html.push_str("</body></html>");

        let doc = DomDocument::parse_html(&html);
        let bounds = compute_layout(&doc, 1280, 720);
        assert!(bounds.contains_key(&doc.body_or_root()));
        assert!(bounds.len() <= MAX_DOM_DEPTH + 1);
    }
}
