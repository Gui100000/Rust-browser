//! Pure-Rust CSS box layout engine producing `(x, y, width, height)` bounding boxes
//! for Set-of-Mark visual grounding.
//!
//! Uses `taffy` (with native CSS Grid and `calc()` resolution) when the `layout` feature is
//! enabled (default), and falls back to a deterministic Pure-Rust block/inline flow layout
//! when built with `--no-default-features`.

#[cfg(feature = "layout")]
mod grid;
#[cfg(test)]
mod grid_calc_tests;
#[cfg(feature = "layout")]
mod taffy_engine;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::dom::{ComputedStyle, CssPosition, DomDocument, DomNodeData, DomNodeId, MAX_DOM_DEPTH};
use crate::semantic::{AriaRole, BoundingBox};
use crate::style_rules::{
    default_inner_padding, is_mixed_inline_text_block, resolve_element_base_font_size,
    truncate_node_text,
};

#[cfg(feature = "layout")]
use self::taffy_engine::compute_taffy_layout;

/// Minimum interactive control height in logical CSS pixels (WCAG 2.2 SC 2.5.8).
const WCAG_MIN_CONTROL_HEIGHT_PX: f32 = 24.0;

/// Maximum finite CSS dimension (in logical pixels) accepted from HTML attributes or style
/// lengths to prevent `f32` overflow in Taffy and fallback layout engines.
pub(super) const MAX_LAYOUT_DIMENSION_PX: f32 = 1_000_000.0;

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
///
/// Computes intermediate scaling in `f64` and clamps the result to finite `f32` values so large
/// finite coordinates never overflow to `f32::INFINITY` at high display scale factors.
#[must_use]
fn snap_to_pixel_grid(value: f32, scale_factor: f32) -> f32 {
    if !value.is_finite() {
        return 0.0;
    }
    let scale = f64::from(sanitize_scale_factor(scale_factor));
    let snapped = (f64::from(value) * scale).round() / scale;
    if !snapped.is_finite() {
        return 0.0;
    }
    snapped.clamp(f64::from(-f32::MAX), f64::from(f32::MAX)) as f32
}

/// Parses an optional HTML dimension attribute (such as `<img width>` / `<img height>`),
/// rejecting non-finite or negative values and clamping finite values to
/// `[0.0, MAX_LAYOUT_DIMENSION_PX]`.
#[must_use]
fn parse_img_dimension(raw: Option<&str>, fallback: f32) -> f32 {
    raw.and_then(|v| v.trim().parse::<f32>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map_or(fallback, |v| v.min(MAX_LAYOUT_DIMENSION_PX))
}

/// Advances `cursor_y` by `delta` in `f64` and clamps to finite non-negative `f32` coordinates so
/// `--no-default-features` fallback layout never overflows to `f32::INFINITY` or `NaN`.
#[must_use]
fn advance_cursor_y(cursor_y: f32, delta: f32) -> f32 {
    if !cursor_y.is_finite() {
        return 0.0;
    }
    if !delta.is_finite() || delta <= 0.0 {
        return cursor_y;
    }
    (f64::from(cursor_y) + f64::from(delta)).clamp(0.0, f64::from(f32::MAX)) as f32
}

/// Adds a non-negative `extent` to `origin` in `f64` and clamps to finite `f32` coordinates.
#[must_use]
fn add_finite_coord(origin: f32, extent: f32) -> f32 {
    if !origin.is_finite() {
        return 0.0;
    }
    let safe_ext = if extent.is_finite() && extent > 0.0 {
        extent
    } else {
        0.0
    };
    (f64::from(origin) + f64::from(safe_ext)).clamp(f64::from(-f32::MAX), f64::from(f32::MAX))
        as f32
}

/// Snaps all edges of a [`BoundingBox`] (`left`, `top`, `right`, `bottom`) to the physical pixel
/// grid defined by `scale_factor` and derives `width`/`height` from the snapped edges.
///
/// Edge-based snapping guarantees that adjacent non-overlapping siblings (`a.y + a.height <= b.y`)
/// never produce `1px` seam overlaps from independent `y` and `height` rounding.
#[must_use]
pub(super) fn snap_bounding_box(bbox: BoundingBox, scale_factor: f32) -> BoundingBox {
    let left = snap_to_pixel_grid(bbox.x, scale_factor);
    let top = snap_to_pixel_grid(bbox.y, scale_factor);
    let right = snap_to_pixel_grid(add_finite_coord(bbox.x, bbox.width), scale_factor);
    let bottom = snap_to_pixel_grid(add_finite_coord(bbox.y, bbox.height), scale_factor);
    let mut width = (right - left).max(0.0);
    let mut height = (bottom - top).max(0.0);
    // Guard against 1-ULP IEEE-754 `f32` rounding overshoot at non-power-of-two scale factors
    // (such as `3.0x` on mobile viewports) so `x + width <= right` and `y + height <= bottom`.
    if width > 0.0 && left + width > right {
        width = width.next_down().max(0.0);
    }
    if height > 0.0 && top + height > bottom {
        height = height.next_down().max(0.0);
    }
    BoundingBox {
        x: left,
        y: top,
        width,
        height,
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

/// Propagates `parent_bbox` to visible phrasing inline element descendants of a mixed inline block
/// so Set-of-Mark hit-testing on inline links still receives valid viewport bounds.
pub(super) fn propagate_inline_descendant_bounds(
    doc: &DomDocument,
    root_id: DomNodeId,
    parent_bbox: BoundingBox,
    bounds: &mut LayoutBoundsMap,
) {
    let Some(root) = doc.node(root_id) else {
        return;
    };
    let mut stack: Vec<(DomNodeId, usize)> = root.children.iter().map(|&c| (c, 1)).collect();
    while let Some((curr_id, depth)) = stack.pop() {
        if depth > MAX_DOM_DEPTH {
            continue;
        }
        let Some(node) = doc.node(curr_id) else {
            continue;
        };
        if node.computed_style.is_hidden() {
            continue;
        }
        if matches!(node.data, DomNodeData::Element(_)) {
            bounds.insert(curr_id, parent_bbox);
            for &c in &node.children {
                stack.push((c, depth + 1));
            }
        }
    }
}

/// Estimates the wrapped line count of `text` within `max_line_width` using word-boundary wrapping
/// so long headings and links on narrow mobile viewports do not clip their final word.
fn estimate_wrapped_lines(text: &str, max_line_width: f32, char_width: f32) -> f32 {
    let safe_w = max_line_width.max(char_width.max(1.0));
    let safe_cw = char_width.max(1.0);
    let space_w = safe_cw * 0.55;
    let mut total_lines = 0usize;

    for raw_line in text.split('\n') {
        let mut line_w = 0.0_f32;
        let mut has_words = false;
        let mut lines_in_para = 1usize;

        for word in raw_line.split_whitespace() {
            let word_w = (word.chars().count() as f32) * safe_cw;
            if !has_words {
                has_words = true;
                if word_w > safe_w {
                    let extra = (word_w / safe_w).ceil().max(1.0) as usize;
                    lines_in_para += extra.saturating_sub(1);
                    line_w = word_w % safe_w;
                } else {
                    line_w = word_w;
                }
            } else if line_w + space_w + word_w <= safe_w {
                line_w += space_w + word_w;
            } else {
                lines_in_para += 1;
                if word_w > safe_w {
                    let extra = (word_w / safe_w).ceil().max(1.0) as usize;
                    lines_in_para += extra.saturating_sub(1);
                    line_w = word_w % safe_w;
                } else {
                    line_w = word_w;
                }
            }
        }

        total_lines += lines_in_para;
    }

    (total_lines.max(1)) as f32
}

/// Computes `(node_avail_w, child_avail_w)` from a node's [`ComputedStyle`] and its parent's
/// available width, shared between `compute_taffy_layout` and `compute_fallback_layout`.
#[must_use]
pub(super) fn compute_available_widths(cs: &ComputedStyle, parent_avail_w: f32) -> (f32, f32) {
    let (_, margin_r_len, _, margin_l_len) = cs.effective_margin_lengths();
    let (_, pad_r_len, _, pad_l_len) = cs.effective_padding_lengths();
    let margin_h = (margin_l_len.resolve(parent_avail_w, false)
        + margin_r_len.resolve(parent_avail_w, false))
    .max(0.0);
    let resolved_w = cs
        .effective_width()
        .map(|len| len.resolve(parent_avail_w, true))
        .filter(|w| w.is_finite() && *w > 0.0);
    let node_avail_w = resolved_w.map_or((parent_avail_w - margin_h).max(24.0), |w| {
        w.min(parent_avail_w).max(24.0)
    });
    let pad_h = pad_l_len.resolve(node_avail_w, true) + pad_r_len.resolve(node_avail_w, true);
    let child_avail_w = (node_avail_w - pad_h).max(24.0);
    (node_avail_w, child_avail_w)
}

pub(super) fn intrinsic_size(
    doc: &DomDocument,
    node_id: DomNodeId,
    max_width: f32,
    font_scale: f32,
) -> (f32, f32) {
    let Some(node) = doc.node(node_id) else {
        return (0.0, 0.0);
    };
    if let DomNodeData::Element(el) = &node.data
        && el.tag_name == "input"
        && el
            .attr("type")
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("hidden"))
    {
        return (0.0, 0.0);
    }
    let style = &node.computed_style;
    let (pad_t_len, pad_r_len, pad_b_len, pad_l_len) = style.effective_padding_lengths();
    let pad_t = pad_t_len.resolve(max_width, true);
    let pad_r = pad_r_len.resolve(max_width, true);
    let pad_b = pad_b_len.resolve(max_width, true);
    let pad_l = pad_l_len.resolve(max_width, true);
    let css_pad_v = (pad_t + pad_b) * 0.5;
    let (tag, role) = match &node.data {
        DomNodeData::Element(el) => (el.tag_name.as_str(), Some(AriaRole::from_html_element(el))),
        _ => ("", None),
    };
    let (default_pad_x, default_pad_y) = role.as_ref().map_or((2.0, 2.0), default_inner_padding);
    let pad_x = pad_l.max(default_pad_x) + pad_r.max(default_pad_x);
    let pad_y = pad_t.max(default_pad_y) + pad_b.max(default_pad_y);
    let font_size =
        (resolve_element_base_font_size(style, tag, role.as_ref()) * font_scale).clamp(6.0, 256.0);
    let char_width = font_size * if style.font_weight >= 600 { 0.60 } else { 0.56 };
    let line_height = font_size * 1.4;
    let is_out_of_flow = matches!(style.position, CssPosition::Absolute | CssPosition::Fixed);
    let visible_text: std::cell::OnceCell<String> = std::cell::OnceCell::new();
    let get_visible_text = || -> &str {
        visible_text
            .get_or_init(|| doc.collect_visible_text(node_id))
            .as_str()
    };

    let default_w = style
        .effective_width()
        .map(|len| len.resolve(max_width, true))
        .filter(|w| w.is_finite() && *w >= 0.0)
        .map(|w| w.min(MAX_LAYOUT_DIMENSION_PX))
        .unwrap_or_else(|| match &node.data {
            DomNodeData::Element(el) => match el.tag_name.as_str() {
                "button" => {
                    let chars = get_visible_text().trim().chars().count().max(4) as f32;
                    (chars * char_width + pad_x + (8.0 * font_scale)).min(max_width)
                }
                "a" => {
                    let chars = get_visible_text().trim().chars().count().max(4) as f32;
                    (chars * char_width + pad_x + (8.0 * font_scale)).min(max_width)
                }
                "input" | "select" => (220.0 * font_scale).min(max_width),
                "textarea" => (320.0 * font_scale).min(max_width),
                "img" => {
                    let fallback_w = doc
                        .image_intrinsic_sizes
                        .get(&node.id)
                        .map_or(160.0, |(w, _)| (*w as f32).min(MAX_LAYOUT_DIMENSION_PX));
                    parse_img_dimension(el.attr("width"), fallback_w).min(max_width)
                }
                _ if is_out_of_flow => {
                    // Shrink-to-fit width for out-of-flow positioned badges/overlays so they do
                    // not span 100% of their containing block and collide with in-flow headings.
                    let chars = get_visible_text().trim().chars().count().max(1) as f32;
                    (chars * char_width + pad_x + (8.0 * font_scale)).min(max_width)
                }
                _ => max_width,
            },
            _ => max_width,
        });

    let default_h = style
        .effective_height()
        .map(|len| len.resolve(max_width, true))
        .filter(|h| h.is_finite() && *h >= 0.0)
        .map(|h| h.min(MAX_LAYOUT_DIMENSION_PX))
        .unwrap_or_else(|| match &node.data {
            DomNodeData::Element(el) => match el.tag_name.as_str() {
                "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                    let min_h = match el.tag_name.as_str() {
                        "h1" => 40.0 * font_scale,
                        "h2" => 34.0 * font_scale,
                        _ => 28.0 * font_scale,
                    };
                    let text = get_visible_text();
                    let trimmed = truncate_node_text(text);
                    if trimmed.is_empty() {
                        min_h + pad_y
                    } else {
                        let inner_w = (default_w - pad_x).max(char_width);
                        let lines = estimate_wrapped_lines(trimmed, inner_w, char_width);
                        (lines * line_height + pad_y + (4.0 * font_scale)).max(min_h)
                    }
                }
                "button" => {
                    let text = get_visible_text();
                    let trimmed = truncate_node_text(text);
                    let inner_w = (default_w - pad_x).max(char_width);
                    let lines = estimate_wrapped_lines(trimmed, inner_w, char_width);
                    let wrapped_h = lines * line_height + pad_y + (4.0 * font_scale);
                    wrapped_h
                        .max(36.0 * font_scale)
                        .max(WCAG_MIN_CONTROL_HEIGHT_PX)
                }
                "input" | "select" => (line_height + pad_y + (4.0 * font_scale))
                    .max(36.0 * font_scale + css_pad_v * 2.0)
                    .max(WCAG_MIN_CONTROL_HEIGHT_PX),
                "textarea" => (line_height + pad_y + (4.0 * font_scale))
                    .max(96.0 * font_scale + css_pad_v * 2.0)
                    .max(WCAG_MIN_CONTROL_HEIGHT_PX),
                "a" => {
                    let text = get_visible_text();
                    let trimmed = truncate_node_text(text);
                    let inner_w = (default_w - pad_x).max(char_width);
                    let lines = estimate_wrapped_lines(trimmed, inner_w, char_width);
                    let wrapped_h = lines * line_height + pad_y + (4.0 * font_scale);
                    wrapped_h
                        .max(24.0 * font_scale)
                        .max(WCAG_MIN_CONTROL_HEIGHT_PX)
                }
                "img" => {
                    let fallback_h = doc
                        .image_intrinsic_sizes
                        .get(&node.id)
                        .map_or(120.0, |(_, h)| (*h as f32).min(MAX_LAYOUT_DIMENSION_PX));
                    parse_img_dimension(el.attr("height"), fallback_h)
                }
                "pre" => {
                    let text = get_visible_text();
                    let inner_w = (default_w - pad_x).max(char_width);
                    let lines = estimate_wrapped_lines(text, inner_w, char_width);
                    lines * line_height + pad_y + (4.0 * font_scale)
                }
                _ => {
                    let text = get_visible_text();
                    let trimmed = truncate_node_text(text);
                    if trimmed.is_empty() {
                        0.0
                    } else {
                        let inner_w = (default_w - pad_x).max(char_width);
                        let lines = estimate_wrapped_lines(trimmed, inner_w, char_width);
                        lines * line_height + pad_y + (4.0 * font_scale)
                    }
                }
            },
            _ => 0.0,
        });

    let safe_w = if default_w.is_finite() {
        default_w.clamp(0.0, MAX_LAYOUT_DIMENSION_PX)
    } else {
        0.0
    };
    let safe_h = if default_h.is_finite() {
        default_h.clamp(0.0, MAX_LAYOUT_DIMENSION_PX)
    } else {
        0.0
    };
    (safe_w, safe_h)
}

pub(super) fn compute_fallback_layout(
    doc: &DomDocument,
    viewport: LayoutViewport,
) -> LayoutBoundsMap {
    enum FallbackFrame {
        Enter {
            dom_id: DomNodeId,
            depth: usize,
            avail_w: f32,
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
        avail_w: viewport_width,
    }];

    while let Some(frame) = stack.pop() {
        match frame {
            FallbackFrame::Enter {
                dom_id,
                depth,
                avail_w,
            } => {
                let Some(node) = doc.node(dom_id) else {
                    continue;
                };
                if node.computed_style.is_hidden() {
                    continue;
                }
                if !matches!(node.data, DomNodeData::Element(_) | DomNodeData::Document) {
                    continue;
                }

                let (node_avail_w, child_avail_w) =
                    compute_available_widths(&node.computed_style, avail_w);

                let start_y = cursor_y;
                let is_mixed_block = is_mixed_inline_text_block(doc, dom_id);
                let has_elem_children = !is_mixed_block
                    && depth < MAX_DOM_DEPTH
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
                        width: node
                            .computed_style
                            .effective_width()
                            .map(|len| len.resolve(avail_w, true))
                            .filter(|w| w.is_finite() && *w >= 0.0)
                            .map_or(node_avail_w, |w| w.min(MAX_LAYOUT_DIMENSION_PX)),
                        explicit_height: node
                            .computed_style
                            .effective_height()
                            .map(|len| len.resolve(avail_w, true)),
                    });
                    for &child in node.children.iter().rev() {
                        stack.push(FallbackFrame::Enter {
                            dom_id: child,
                            depth: depth + 1,
                            avail_w: child_avail_w,
                        });
                    }
                } else {
                    let (w, h) = intrinsic_size(doc, dom_id, node_avail_w, viewport.font_scale);
                    let snapped = snap_bounding_box(
                        BoundingBox {
                            x: 0.0,
                            y: start_y,
                            width: w,
                            height: h,
                        },
                        viewport.scale_factor,
                    );
                    bounds.insert(dom_id, snapped);
                    if is_mixed_block {
                        propagate_inline_descendant_bounds(doc, dom_id, snapped, &mut bounds);
                    }
                    cursor_y = advance_cursor_y(cursor_y, h);
                }
            }
            FallbackFrame::Exit {
                dom_id,
                start_y,
                width,
                explicit_height,
            } => {
                let raw_delta = if cursor_y.is_finite() && start_y.is_finite() {
                    (cursor_y - start_y).max(0.0)
                } else {
                    0.0
                };
                let content_height = raw_delta.max(24.0 * viewport.font_scale);
                let height = explicit_height
                    .filter(|h| h.is_finite() && *h > 0.0)
                    .map(|h| h.min(MAX_LAYOUT_DIMENSION_PX))
                    .map_or(content_height, |h| content_height.max(h));
                cursor_y = cursor_y.max(advance_cursor_y(start_y, height));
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
