//! Pure-Rust CSS box layout engine producing `(x, y, width, height)` bounding boxes
//! for Set-of-Mark visual grounding.
//!
//! Uses `taffy` when the `layout` feature is enabled (default), and falls back to a
//! deterministic Pure-Rust block/inline flow layout when built with `--no-default-features`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[cfg(feature = "layout")]
use crate::dom::CssDisplay;
use crate::dom::{DomDocument, DomNodeData, DomNodeId, MAX_DOM_DEPTH};
use crate::semantic::BoundingBox;

/// Minimum interactive control height in logical CSS pixels (WCAG 2.2 SC 2.5.8).
const WCAG_MIN_CONTROL_HEIGHT_PX: f32 = 24.0;

/// Map from [`DomNodeId`] to absolute viewport-relative [`BoundingBox`].
pub type LayoutBoundsMap = BTreeMap<DomNodeId, BoundingBox>;

/// Sanitizes a display pixel density scale factor to `[1.0, 10.0]`, replacing non-finite values with `1.0`.
#[must_use]
fn sanitize_scale_factor(scale_factor: f32) -> f32 {
    if scale_factor.is_finite() {
        scale_factor.clamp(1.0, 10.0)
    } else {
        1.0
    }
}

/// Sanitizes a text zoom / accessibility font scale to `[0.5, 3.0]`, replacing non-finite values with `1.0`.
#[must_use]
fn sanitize_font_scale(font_scale: f32) -> f32 {
    if font_scale.is_finite() {
        font_scale.clamp(0.5, 3.0)
    } else {
        1.0
    }
}

/// Snaps a logical CSS coordinate to the physical pixel grid defined by `scale_factor`.
#[must_use]
fn snap_to_pixel_grid(value: f32, scale_factor: f32) -> f32 {
    if !value.is_finite() {
        return 0.0;
    }
    (value * scale_factor).round() / scale_factor
}

/// Snaps all coordinates of a [`BoundingBox`] to the physical pixel grid defined by `scale_factor`.
#[must_use]
fn snap_bounding_box(bbox: BoundingBox, scale_factor: f32) -> BoundingBox {
    BoundingBox {
        x: snap_to_pixel_grid(bbox.x, scale_factor),
        y: snap_to_pixel_grid(bbox.y, scale_factor),
        width: snap_to_pixel_grid(bbox.width, scale_factor).max(0.0),
        height: snap_to_pixel_grid(bbox.height, scale_factor).max(0.0),
    }
}

/// Standalone logical viewport dimensions and explicit scale metrics for [`compute_layout_with_scale`].
///
/// Kept independent of `browser-core` so `web-engine` builds remain completely standalone.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LayoutViewport {
    /// Logical viewport width in CSS pixels (clamped to at least `1` by [`Self::new`]).
    pub width: u32,
    /// Logical viewport height in CSS pixels (clamped to at least `1` by [`Self::new`]).
    pub height: u32,
    /// Display pixel density scale factor (sanitized to `[1.0, 10.0]`).
    pub scale_factor: f32,
    /// Text zoom / accessibility font scaling factor (sanitized to `[0.5, 3.0]`).
    pub font_scale: f32,
}

impl Default for LayoutViewport {
    fn default() -> Self {
        Self::new(1280, 720, 1.0, 1.0)
    }
}

impl LayoutViewport {
    /// Creates a new [`LayoutViewport`] with `width`/`height` clamped to at least `1`,
    /// `scale_factor` sanitized to `[1.0, 10.0]`, and `font_scale` sanitized to `[0.5, 3.0]`.
    #[must_use]
    pub fn new(width: u32, height: u32, scale_factor: f32, font_scale: f32) -> Self {
        Self {
            width: width.max(1),
            height: height.max(1),
            scale_factor: sanitize_scale_factor(scale_factor),
            font_scale: sanitize_font_scale(font_scale),
        }
    }

    /// Creates a [`LayoutViewport`] from logical `(width, height)` with default `1.0` scale and font zoom.
    #[must_use]
    pub fn from_dimensions(width: u32, height: u32) -> Self {
        Self::new(width, height, 1.0, 1.0)
    }

    /// Returns a sanitized copy of this viewport with all fields clamped to valid ranges.
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self::new(self.width, self.height, self.scale_factor, self.font_scale)
    }
}

/// Computes layout bounding boxes for all visible elements in `doc` within `(viewport_width, viewport_height)`
/// using default `scale_factor = 1.0` and `font_scale = 1.0`.
#[must_use]
pub fn compute_layout(
    doc: &DomDocument,
    viewport_width: u32,
    viewport_height: u32,
) -> LayoutBoundsMap {
    compute_layout_with_scale(
        doc,
        LayoutViewport::from_dimensions(viewport_width, viewport_height),
    )
}

/// Computes layout bounding boxes for all visible elements in `doc` using explicit display DPI
/// (`scale_factor`) and text zoom (`font_scale`) metrics.
///
/// Scales intrinsic character width, line height, heading heights, and interactive control
/// dimensions by `font_scale` in both the `taffy` (`feature = "layout"`) and fallback layout
/// engines, and snaps all output coordinates to the `scale_factor` physical pixel grid.
#[must_use]
pub fn compute_layout_with_scale(doc: &DomDocument, viewport: LayoutViewport) -> LayoutBoundsMap {
    let viewport = viewport.sanitized();
    #[cfg(feature = "layout")]
    {
        compute_taffy_layout(doc, viewport)
    }
    #[cfg(not(feature = "layout"))]
    {
        compute_fallback_layout(doc, viewport)
    }
}

fn intrinsic_size(
    doc: &DomDocument,
    node_id: DomNodeId,
    max_width: f32,
    font_scale: f32,
) -> (f32, f32) {
    let Some(node) = doc.node(node_id) else {
        return (0.0, 0.0);
    };
    let style = &node.computed_style;
    let default_w = style.width_px.unwrap_or_else(|| match &node.data {
        DomNodeData::Element(el) => match el.tag_name.as_str() {
            "button" | "a" => {
                let chars = doc
                    .collect_visible_text(node_id)
                    .trim()
                    .chars()
                    .count()
                    .max(4) as f32;
                (chars * (8.5 * font_scale) + (24.0 * font_scale)).min(max_width)
            }
            "input" | "select" => (220.0 * font_scale).min(max_width),
            "textarea" => (320.0 * font_scale).min(max_width),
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
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                let min_h = match el.tag_name.as_str() {
                    "h1" => 40.0 * font_scale,
                    "h2" => 34.0 * font_scale,
                    _ => 28.0 * font_scale,
                };
                let text = doc.collect_visible_text(node_id);
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    min_h
                } else {
                    let char_width = 11.5 * font_scale;
                    let line_height = 26.0 * font_scale;
                    let inner_w = (default_w - 10.0).max(char_width);
                    let chars_per_line = (inner_w / char_width).max(1.0);
                    let lines = (trimmed.chars().count() as f32 / chars_per_line)
                        .ceil()
                        .max(1.0);
                    (lines * line_height + (8.0 * font_scale)).max(min_h)
                }
            }
            "button" => {
                let text = doc.collect_visible_text(node_id);
                let chars = text.trim().chars().count().max(1) as f32;
                let char_width = 8.5 * font_scale;
                let inner_w = (default_w - (24.0 * font_scale)).max(char_width);
                let chars_per_line = (inner_w / char_width).max(1.0);
                let lines = (chars / chars_per_line).ceil().max(1.0);
                let wrapped_h = lines * (20.0 * font_scale) + (16.0 * font_scale);
                wrapped_h
                    .max(36.0 * font_scale)
                    .max(WCAG_MIN_CONTROL_HEIGHT_PX)
            }
            "input" | "select" => (36.0 * font_scale).max(WCAG_MIN_CONTROL_HEIGHT_PX),
            "textarea" => (96.0 * font_scale).max(WCAG_MIN_CONTROL_HEIGHT_PX),
            "a" => {
                let text = doc.collect_visible_text(node_id);
                let chars = text.trim().chars().count().max(1) as f32;
                let char_width = 8.5 * font_scale;
                let inner_w = (default_w - (24.0 * font_scale)).max(char_width);
                let chars_per_line = (inner_w / char_width).max(1.0);
                let lines = (chars / chars_per_line).ceil().max(1.0);
                let wrapped_h = lines * (20.0 * font_scale) + (4.0 * font_scale);
                wrapped_h
                    .max(24.0 * font_scale)
                    .max(WCAG_MIN_CONTROL_HEIGHT_PX)
            }
            "img" => el
                .attr("height")
                .and_then(|v| v.parse::<f32>().ok())
                .unwrap_or(120.0),
            "pre" => {
                let lines = doc.collect_visible_text(node_id).lines().count().max(1) as f32;
                lines * (20.0 * font_scale) + (16.0 * font_scale)
            }
            _ => {
                let text = doc.collect_visible_text(node_id);
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    0.0
                } else {
                    let char_width = 8.0 * font_scale;
                    let line_height = 22.0 * font_scale;
                    let inner_w = (default_w - 10.0).max(char_width);
                    let chars_per_line = (inner_w / char_width).max(1.0);
                    let lines = (trimmed.chars().count() as f32 / chars_per_line)
                        .ceil()
                        .max(1.0);
                    lines * line_height + (6.0 * font_scale)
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
fn compute_taffy_layout(doc: &DomDocument, viewport: LayoutViewport) -> LayoutBoundsMap {
    use taffy::prelude::*;

    let viewport_width = viewport.width as f32;

    let mut taffy: TaffyTree<DomNodeId> = TaffyTree::new();
    taffy.disable_rounding();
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
            return compute_fallback_layout(doc, viewport);
        }
        let Some(node) = doc.node(dom_id) else {
            continue;
        };
        if node.computed_style.is_hidden() {
            continue;
        }
        let is_element_or_doc =
            matches!(node.data, DomNodeData::Document | DomNodeData::Element(_));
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
        let flex_direction = match cs.display {
            CssDisplay::Flex if cs.flex_direction_row => FlexDirection::Row,
            CssDisplay::Inline | CssDisplay::InlineBlock => FlexDirection::Row,
            _ => FlexDirection::Column,
        };
        let flex_wrap = if flex_direction == FlexDirection::Row {
            FlexWrap::Wrap
        } else {
            FlexWrap::NoWrap
        };
        let mut style = Style {
            display: match cs.display {
                CssDisplay::None => Display::None,
                CssDisplay::Flex => Display::Flex,
                _ => Display::Flex,
            },
            flex_direction,
            flex_wrap,
            flex_shrink: 0.0,
            padding: Rect::length(cs.padding_px),
            margin: Rect::length(cs.margin_px),
            ..Default::default()
        };
        if flex_direction == FlexDirection::Row && cs.width_px.is_none() {
            style.max_size.width = LengthPercentageAuto::length(viewport_width);
        }

        if child_taffy_ids.is_empty() {
            let (w, h) = intrinsic_size(doc, dom_id, viewport_width, viewport.font_scale);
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
        height: AvailableSpace::MaxContent,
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
                snap_bounding_box(
                    BoundingBox {
                        x,
                        y,
                        width: layout.size.width,
                        height: layout.size.height,
                    },
                    viewport.scale_factor,
                ),
            );
        }
        if depth < MAX_DOM_DEPTH
            && let Ok(children) = taffy.children(tid)
        {
            for child in children.into_iter().rev() {
                collect_stack.push((child, x, y, depth + 1));
            }
        }
    }

    bounds
}

fn compute_fallback_layout(doc: &DomDocument, viewport: LayoutViewport) -> LayoutBoundsMap {
    enum FallbackFrame {
        Enter {
            dom_id: DomNodeId,
            depth: usize,
        },
        Exit {
            dom_id: DomNodeId,
            start_y: f32,
            width: f32,
            explicit_height: Option<f32>,
        },
    }

    let viewport_width = viewport.width as f32;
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
                        doc.node(c).is_some_and(|n| {
                            !n.computed_style.is_hidden()
                                && matches!(n.data, DomNodeData::Element(_))
                        })
                    });

                if has_elem_children {
                    stack.push(FallbackFrame::Exit {
                        dom_id,
                        start_y,
                        width: node.computed_style.width_px.unwrap_or(viewport_width),
                        explicit_height: node.computed_style.height_px,
                    });
                    for &child in node.children.iter().rev() {
                        stack.push(FallbackFrame::Enter {
                            dom_id: child,
                            depth: depth + 1,
                        });
                    }
                } else {
                    let (w, h) = intrinsic_size(doc, dom_id, viewport_width, viewport.font_scale);
                    bounds.insert(
                        dom_id,
                        snap_bounding_box(
                            BoundingBox {
                                x: 0.0,
                                y: start_y,
                                width: w,
                                height: h,
                            },
                            viewport.scale_factor,
                        ),
                    );
                    cursor_y += h;
                }
            }
            FallbackFrame::Exit {
                dom_id,
                start_y,
                width,
                explicit_height,
            } => {
                let content_height = (cursor_y - start_y).max(24.0 * viewport.font_scale);
                let height = explicit_height
                    .filter(|h| h.is_finite() && *h > 0.0)
                    .map_or(content_height, |h| content_height.max(h));
                cursor_y = cursor_y.max(start_y + height);
                bounds.insert(
                    dom_id,
                    snap_bounding_box(
                        BoundingBox {
                            x: 0.0,
                            y: start_y,
                            width,
                            height,
                        },
                        viewport.scale_factor,
                    ),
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
        let bbox = bounds
            .get(&button.id)
            .expect("button should have layout bounds");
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

    #[test]
    fn layout_viewport_clamps_dimensions_scale_factor_and_font_scale() {
        let clamped_low = LayoutViewport::new(0, 0, -2.0, 0.1);
        assert_eq!(clamped_low.width, 1);
        assert_eq!(clamped_low.height, 1);
        assert!((clamped_low.scale_factor - 1.0).abs() < f32::EPSILON);
        assert!((clamped_low.font_scale - 0.5).abs() < f32::EPSILON);

        let clamped_high = LayoutViewport::new(1920, 1080, 50.0, 10.0);
        assert!((clamped_high.scale_factor - 10.0).abs() < f32::EPSILON);
        assert!((clamped_high.font_scale - 3.0).abs() < f32::EPSILON);

        for non_finite in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let vp = LayoutViewport::new(1280, 720, non_finite, non_finite);
            assert!((vp.scale_factor - 1.0).abs() < f32::EPSILON);
            assert!((vp.font_scale - 1.0).abs() < f32::EPSILON);
        }
    }

    #[test]
    fn compute_layout_with_scale_increases_heading_button_and_wrapped_paragraph_heights_at_200_percent()
     {
        let html = r#"<html><body>
            <h1>Cross-Device Architecture</h1>
            <p>Modern desktop browser shells decouple rendering pipelines from host window chrome so that high-DPI scaling and 200 percent accessibility text zoom never clip navigation controls or distort page layout across displays.</p>
            <button>Submit Feedback</button>
            <a href="/docs">Documentation</a>
        </body></html>"#;
        let doc = DomDocument::parse_html(html);

        let base = compute_layout_with_scale(&doc, LayoutViewport::new(640, 800, 1.0, 1.0));
        let zoomed = compute_layout_with_scale(&doc, LayoutViewport::new(640, 800, 2.0, 2.0));
        let shrunk = compute_layout_with_scale(&doc, LayoutViewport::new(640, 800, 1.0, 0.5));

        let find_tag = |tag: &str| {
            doc.nodes
                .iter()
                .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == tag))
                .expect("tag should exist")
                .id
        };

        let h1_id = find_tag("h1");
        let p_id = find_tag("p");
        let btn_id = find_tag("button");
        let link_id = find_tag("a");

        assert!(zoomed[&h1_id].height > base[&h1_id].height);
        assert!(zoomed[&p_id].height > base[&p_id].height * 2.0);
        assert!(zoomed[&btn_id].height > base[&btn_id].height);
        assert!(zoomed[&btn_id].width > base[&btn_id].width);
        assert!(zoomed[&link_id].height > base[&link_id].height);

        // Interactive controls maintain WCAG 2.2 SC 2.5.8 >= 24px height even at 0.5x zoom.
        assert!(shrunk[&btn_id].height >= 24.0);
        assert!(shrunk[&link_id].height >= 24.0);

        // All output coordinates are snapped to the scale_factor pixel grid.
        for bbox in zoomed.values() {
            for val in [bbox.x, bbox.y, bbox.width, bbox.height] {
                let scaled = val * 2.0;
                assert!(
                    (scaled - scaled.round()).abs() < 1e-4,
                    "expected {val} to be snapped to 2.0x pixel grid"
                );
            }
        }
    }

    #[cfg(feature = "layout")]
    #[test]
    fn taffy_and_fallback_engines_have_scale_and_snapping_parity() {
        let html = r#"<html><body>
            <h1>Heading</h1>
            <p>Long paragraph text that wraps across multiple lines when text zoom reaches two hundred percent on a narrow viewport.</p>
            <button>Continue</button>
            <a href="/next">Next Page</a>
        </body></html>"#;
        let doc = DomDocument::parse_html(html);

        for vp in [
            LayoutViewport::new(400, 800, 1.0, 1.0),
            LayoutViewport::new(400, 800, 2.0, 2.0),
            LayoutViewport::new(400, 800, 3.0, 1.5),
        ] {
            let taffy_bounds = compute_taffy_layout(&doc, vp);
            let fallback_bounds = compute_fallback_layout(&doc, vp);

            for tag in ["h1", "p", "button", "a"] {
                let id = doc
                    .nodes
                    .iter()
                    .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == tag))
                    .expect("tag should exist")
                    .id;
                let tb = taffy_bounds.get(&id).expect("taffy bounds");
                let fb = fallback_bounds.get(&id).expect("fallback bounds");
                assert!(
                    (tb.width - fb.width).abs() < 1e-3,
                    "width mismatch for <{tag}> at {vp:?}: taffy={} fallback={}",
                    tb.width,
                    fb.width
                );
                assert!(
                    (tb.height - fb.height).abs() < 1e-3,
                    "height mismatch for <{tag}> at {vp:?}: taffy={} fallback={}",
                    tb.height,
                    fb.height
                );
                assert!(
                    (tb.y - fb.y).abs() < 1e-3,
                    "y mismatch for <{tag}> at {vp:?}: taffy={} fallback={}",
                    tb.y,
                    fb.y
                );
            }
        }
    }

    #[test]
    fn fallback_layout_honors_explicit_container_height_and_advances_cursor() {
        let html = r#"<html><body>
            <header style="width: 800px; height: 80px;"><h1>Header</h1></header>
            <main style="width: 800px; height: 1800px;">
                <input type="text" style="width: 400px; height: 40px;" />
                <button style="width: 120px; height: 36px;">Search</button>
            </main>
            <footer style="width: 800px; height: 60px;"><p>Footer</p></footer>
        </body></html>"#;
        let doc = DomDocument::parse_html(html);
        let bounds = compute_fallback_layout(&doc, LayoutViewport::from_dimensions(1280, 720));

        let find_tag = |tag: &str| {
            doc.nodes
                .iter()
                .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == tag))
                .expect("tag should exist")
                .id
        };

        let header = bounds
            .get(&find_tag("header"))
            .expect("header should have layout bounds");
        let main = bounds
            .get(&find_tag("main"))
            .expect("main should have layout bounds");
        let footer = bounds
            .get(&find_tag("footer"))
            .expect("footer should have layout bounds");
        let body = bounds
            .get(&doc.body_or_root())
            .expect("body should have layout bounds");

        assert!((header.height - 80.0).abs() < 0.01);
        assert!(
            (main.y - 80.0).abs() < 0.01,
            "main should start after header, got y={}",
            main.y
        );
        assert!(
            (main.height - 1800.0).abs() < 0.01,
            "main should honor explicit 1800px height, got {}",
            main.height
        );
        assert!(
            footer.y >= main.y + main.height - 0.01,
            "footer (y={}) must not overlap main (bottom={})",
            footer.y,
            main.y + main.height
        );
        assert!((footer.height - 60.0).abs() < 0.01);
        assert!(
            (body.height - 1940.0).abs() < 0.01,
            "body height should span all containers, got {}",
            body.height
        );
    }

    #[test]
    fn tall_mobile_page_expands_beyond_viewport_without_vertical_overlap() {
        let mut html = String::from("<html><body>");
        for i in 1..=12 {
            html.push_str(&format!(
                "<section><h2>Section {i}: Mobile Layout Verification</h2>\
                 <p>This paragraph contains enough text to wrap across multiple lines on a 390px \
                 logical mobile viewport so the document naturally exceeds 700px in total height.</p>\
                 <button>Action {i}</button></section>"
            ));
        }
        html.push_str("</body></html>");

        let doc = DomDocument::parse_html(&html);
        let vp = LayoutViewport::new(390, 700, 3.0, 1.0);
        let bounds = compute_layout_with_scale(&doc, vp);

        let body = bounds
            .get(&doc.body_or_root())
            .expect("body should have layout bounds");
        assert!(
            body.height > 700.0,
            "tall mobile page must expand beyond 700px viewport height instead of crushing, got {}",
            body.height
        );

        let mut leaf_boxes: Vec<(&str, BoundingBox)> = doc
            .nodes
            .iter()
            .filter_map(|n| {
                let DomNodeData::Element(el) = &n.data else {
                    return None;
                };
                if !matches!(el.tag_name.as_str(), "h2" | "p" | "button") {
                    return None;
                }
                let bbox = bounds.get(&n.id).copied()?;
                Some((el.tag_name.as_str(), bbox))
            })
            .collect();
        assert_eq!(leaf_boxes.len(), 36);
        leaf_boxes.sort_by(|a, b| a.1.y.total_cmp(&b.1.y));

        for window in leaf_boxes.windows(2) {
            let (tag_a, a) = window[0];
            let (tag_b, b) = window[1];
            assert!(
                a.height >= 24.0,
                "<{tag_a}> height was crushed: {}",
                a.height
            );
            assert!(
                a.y + a.height <= b.y + 0.01,
                "overlapping vertical intervals: <{tag_a}> ({:?}) overlaps <{tag_b}> ({:?})",
                a,
                b
            );
        }
    }

    #[cfg(feature = "layout")]
    #[test]
    fn row_and_inline_links_wrap_cleanly_on_narrow_mobile_viewport_without_overlap() {
        let html = r#"<html><body>
            <nav style="display: flex; flex-direction: row;">
                <a href="/home">Home Page</a>
                <a href="/news">Latest News</a>
                <a href="/docs">Documentation</a>
                <a href="/guides">Developer Guides</a>
                <a href="/community">Community Forum</a>
                <a href="/settings">Account Settings</a>
            </nav>
        </body></html>"#;
        let doc = DomDocument::parse_html(html);
        let vp = LayoutViewport::new(390, 700, 3.0, 1.0);
        let bounds = compute_layout_with_scale(&doc, vp);

        let link_boxes: Vec<BoundingBox> = doc
            .nodes
            .iter()
            .filter_map(|n| match &n.data {
                DomNodeData::Element(el) if el.tag_name == "a" => bounds.get(&n.id).copied(),
                _ => None,
            })
            .collect();
        assert_eq!(link_boxes.len(), 6);

        let min_y = link_boxes.iter().map(|b| b.y).fold(f32::INFINITY, f32::min);
        let max_y = link_boxes
            .iter()
            .map(|b| b.y)
            .fold(f32::NEG_INFINITY, f32::max);
        assert!(
            max_y > min_y,
            "row links should wrap onto multiple lines on a 390px viewport, got boxes: {link_boxes:?}"
        );

        let snap_eps = (1.0 / vp.scale_factor) + 0.01;
        for (i, a) in link_boxes.iter().enumerate() {
            assert!(
                a.x + a.width <= 390.0 + snap_eps,
                "link {i} overflowed 390px viewport: {a:?}"
            );
            for (j, b) in link_boxes.iter().enumerate().skip(i + 1) {
                let overlaps_x = a.x < b.x + b.width - snap_eps && a.x + a.width > b.x + snap_eps;
                let overlaps_y = a.y < b.y + b.height - snap_eps && a.y + a.height > b.y + snap_eps;
                assert!(
                    !(overlaps_x && overlaps_y),
                    "links {i} ({a:?}) and {j} ({b:?}) must not overlap"
                );
            }
        }
    }

    #[test]
    fn long_link_and_button_labels_compute_multiline_heights_on_narrow_viewport() {
        let html = r#"<html><body>
            <a href="/long">This is a very long hyperlink label that definitely exceeds three hundred ninety pixels on a mobile viewport</a>
            <button>This is a very long button call to action label that must wrap onto multiple lines cleanly</button>
        </body></html>"#;
        let doc = DomDocument::parse_html(html);
        let bounds = compute_layout_with_scale(&doc, LayoutViewport::new(390, 700, 3.0, 1.0));

        let find_tag = |tag: &str| {
            doc.nodes
                .iter()
                .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == tag))
                .expect("tag should exist")
                .id
        };

        let link = bounds[&find_tag("a")];
        let button = bounds[&find_tag("button")];
        assert!(
            link.height > 24.0,
            "wrapped link height should exceed single-line 24px, got {}",
            link.height
        );
        assert!(
            button.height > 36.0,
            "wrapped button height should exceed single-line 36px, got {}",
            button.height
        );
    }
}
