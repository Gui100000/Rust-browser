//! Pure-Rust CSS box layout engine producing `(x, y, width, height)` bounding boxes
//! for Set-of-Mark visual grounding.
//!
//! Uses `taffy` when the `layout` feature is enabled (default), and falls back to a
//! deterministic Pure-Rust block/inline flow layout when built with `--no-default-features`.

use std::collections::BTreeMap;
#[cfg(feature = "layout")]
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[cfg(feature = "layout")]
use crate::dom::CssDisplay;
use crate::dom::{ComputedStyle, CssPosition, DomDocument, DomNodeData, DomNodeId, MAX_DOM_DEPTH};
use crate::semantic::{AriaRole, BoundingBox};
use crate::style_rules::{
    default_inner_padding, is_mixed_inline_text_block, resolve_element_base_font_size,
    truncate_node_text,
};

/// Minimum interactive control height in logical CSS pixels (WCAG 2.2 SC 2.5.8).
const WCAG_MIN_CONTROL_HEIGHT_PX: f32 = 24.0;

/// Maximum finite CSS dimension (in logical pixels) accepted from HTML attributes or style
/// lengths to prevent `f32` overflow in Taffy and fallback layout engines.
const MAX_LAYOUT_DIMENSION_PX: f32 = 1_000_000.0;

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
fn snap_bounding_box(bbox: BoundingBox, scale_factor: f32) -> BoundingBox {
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
fn propagate_inline_descendant_bounds(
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
fn compute_available_widths(cs: &ComputedStyle, parent_avail_w: f32) -> (f32, f32) {
    let (_, margin_r, _, margin_l) = cs.effective_margin_sides();
    let (_, pad_r, _, pad_l) = cs.effective_padding_sides();
    let margin_h = margin_l + margin_r;
    let pad_h = pad_l + pad_r;
    let node_avail_w = cs
        .width_px
        .filter(|w| w.is_finite() && *w > 0.0)
        .map_or((parent_avail_w - margin_h).max(24.0), |w| {
            w.min(parent_avail_w).max(24.0)
        });
    let child_avail_w = (node_avail_w - pad_h).max(24.0);
    (node_avail_w, child_avail_w)
}

/// Minimum readable column width in logical CSS pixels used to responsively collapse dense
/// multi-column CSS grids on narrow mobile viewports so cards and badges do not collide.
#[cfg(feature = "layout")]
const MIN_RESPONSIVE_GRID_COLUMN_PX: f32 = 180.0;

/// Parses a CSS `grid-template-columns` declaration into `(requested_columns, min_track_px)`.
#[cfg(feature = "layout")]
#[must_use]
fn parse_grid_template_columns_count(spec: Option<&str>) -> (usize, Option<f32>) {
    let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return (1, None);
    };
    let lower = raw.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("repeat(")
        && let Some(inner) = rest.strip_suffix(')')
        && let Some((count_part, track_part)) = inner.split_once(',')
    {
        let count_trimmed = count_part.trim();
        let min_px = parse_minmax_min_px(track_part.trim());
        if let Ok(n) = count_trimmed.parse::<usize>() {
            return (n.clamp(1, 24), min_px);
        }
        if matches!(count_trimmed, "auto-fill" | "auto-fit") {
            return (24, min_px);
        }
    }
    // Count top-level whitespace-separated track tokens (without splitting inside parentheses).
    let mut tracks = 0usize;
    let mut depth = 0usize;
    let mut in_token = false;
    for b in lower.bytes() {
        match b {
            b'(' => {
                if !in_token {
                    tracks += 1;
                    in_token = true;
                }
                depth += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
            }
            b if b.is_ascii_whitespace() && depth == 0 => {
                in_token = false;
            }
            _ => {
                if !in_token {
                    tracks += 1;
                    in_token = true;
                }
            }
        }
    }
    (tracks.clamp(1, 24), None)
}

#[cfg(feature = "layout")]
#[must_use]
fn parse_minmax_min_px(track: &str) -> Option<f32> {
    let inner = track.strip_prefix("minmax(")?.strip_suffix(')')?;
    let (min_part, _) = inner.split_once(',')?;
    let px = min_part
        .trim()
        .strip_suffix("px")?
        .trim()
        .parse::<f32>()
        .ok()?;
    (px.is_finite() && px > 0.0).then_some(px)
}

/// Resolves the effective CSS Grid column count for `inner_width` so desktop/tablet viewports
/// preserve multi-column grids while narrow phone viewports gracefully collapse columns.
#[cfg(feature = "layout")]
#[must_use]
fn resolve_responsive_grid_columns(cs: &ComputedStyle, inner_width: f32, font_scale: f32) -> usize {
    let (requested, explicit_min_px) =
        parse_grid_template_columns_count(cs.grid_template_columns.as_deref());
    if requested <= 1 {
        return 1;
    }
    let col_gap = cs.effective_column_gap();
    let min_col = explicit_min_px
        .unwrap_or(MIN_RESPONSIVE_GRID_COLUMN_PX * font_scale)
        .max(120.0);
    let max_fitting = (((inner_width + col_gap) / (min_col + col_gap)).floor() as usize).max(1);
    requested.min(max_fitting).max(1)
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
    if let DomNodeData::Element(el) = &node.data
        && el.tag_name == "input"
        && el
            .attr("type")
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("hidden"))
    {
        return (0.0, 0.0);
    }
    let style = &node.computed_style;
    let (pad_t, pad_r, pad_b, pad_l) = style.effective_padding_sides();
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
        .width_px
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
        .height_px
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

#[cfg(feature = "layout")]
const MAX_TAFFY_LAYOUT_DEPTH: usize = 64;

#[cfg(feature = "layout")]
fn compute_taffy_layout(doc: &DomDocument, viewport: LayoutViewport) -> LayoutBoundsMap {
    use taffy::prelude::*;

    let viewport_width = viewport.width as f32;

    let mut taffy: TaffyTree<DomNodeId> = TaffyTree::new();
    taffy.disable_rounding();
    let mut dom_to_taffy: Vec<Option<taffy::NodeId>> = vec![None; doc.nodes.len()];
    let mut avail_widths: Vec<f32> = vec![viewport_width; doc.nodes.len()];
    let mut grid_columns: Vec<usize> = vec![1; doc.nodes.len()];
    let mut grid_item_widths: Vec<Option<f32>> = vec![None; doc.nodes.len()];
    let mut abs_top_clearance: Vec<f32> = vec![0.0; doc.nodes.len()];
    let mut mixed_inline_blocks: Vec<bool> = vec![false; doc.nodes.len()];
    let mut intrinsic_cache: HashMap<(DomNodeId, u32), (f32, f32)> = HashMap::new();

    let body_id = doc.body_or_root();

    // Iterative pre-order walk to collect visible nodes up to MAX_DOM_DEPTH,
    // then build Taffy nodes bottom-up in reverse pre-order.
    // Taffy's internal flexbox solver recurses on the call stack, so if the visible tree
    // exceeds MAX_TAFFY_LAYOUT_DEPTH we delegate to the 100% iterative fallback layout engine
    // (capped at MAX_DOM_DEPTH) to guarantee zero stack overflow even on small debug stacks.
    let mut visit_order: Vec<(DomNodeId, usize)> = Vec::new();
    let mut stack: Vec<(DomNodeId, usize, f32)> = vec![(body_id, 0, viewport_width)];
    while let Some((dom_id, depth, parent_avail_w)) = stack.pop() {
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

        let (node_avail_w, mut child_avail_w) =
            compute_available_widths(&node.computed_style, parent_avail_w);
        if let Some(slot) = avail_widths.get_mut(dom_id) {
            *slot = node_avail_w;
        }

        let mut assigned_grid_col_width: Option<f32> = None;
        if node.computed_style.display == CssDisplay::Grid {
            let cols = resolve_responsive_grid_columns(
                &node.computed_style,
                child_avail_w,
                viewport.font_scale,
            );
            if let Some(slot) = grid_columns.get_mut(dom_id) {
                *slot = cols;
            }
            if cols > 1 {
                let col_gap = node.computed_style.effective_column_gap();
                let total_gap = col_gap * ((cols - 1) as f32);
                let col_w = ((child_avail_w - total_gap) / (cols as f32)).max(24.0);
                child_avail_w = col_w;
                assigned_grid_col_width = Some(col_w);
            }
        }

        // If this container has both out-of-flow top-positioned badges (e.g. `position: absolute;
        // top: 4px; right: 4px;`) and in-flow children, reserve top clearance when the badge's
        // vertical band intersects the container's top padding so long headings/paragraphs never
        // collide with corner badges on either desktop or phone viewports.
        let (pad_t, _, _, _) = node.computed_style.effective_padding_sides();
        let mut required_top_clearance = 0.0_f32;
        let mut has_in_flow_child = false;
        for &cid in &node.children {
            let Some(cnode) = doc.node(cid) else {
                continue;
            };
            if cnode.computed_style.is_hidden() || !matches!(cnode.data, DomNodeData::Element(_)) {
                continue;
            }
            if matches!(
                cnode.computed_style.position,
                CssPosition::Absolute | CssPosition::Fixed
            ) {
                if let Some(top_px) = cnode.computed_style.top_px {
                    let (_, badge_h) = *intrinsic_cache
                        .entry((cid, child_avail_w.to_bits()))
                        .or_insert_with(|| {
                            intrinsic_size(doc, cid, child_avail_w, viewport.font_scale)
                        });
                    let badge_bottom = top_px + badge_h + 4.0;
                    if badge_bottom > pad_t {
                        required_top_clearance = required_top_clearance.max(badge_bottom);
                    }
                }
            } else {
                has_in_flow_child = true;
                if let Some(col_w) = assigned_grid_col_width
                    && let Some(slot) = grid_item_widths.get_mut(cid)
                {
                    *slot = Some(col_w);
                }
            }
        }
        if has_in_flow_child
            && required_top_clearance > pad_t
            && let Some(slot) = abs_top_clearance.get_mut(dom_id)
        {
            *slot = required_top_clearance;
        }

        let is_mixed_block = is_mixed_inline_text_block(doc, dom_id);
        if let Some(slot) = mixed_inline_blocks.get_mut(dom_id) {
            *slot = is_mixed_block;
        }

        visit_order.push((dom_id, depth));
        if !is_mixed_block && depth < MAX_DOM_DEPTH {
            for &child_id in node.children.iter().rev() {
                stack.push((child_id, depth + 1, child_avail_w));
            }
        }
    }

    for (dom_id, depth) in visit_order.into_iter().rev() {
        let Some(node) = doc.node(dom_id) else {
            continue;
        };

        let is_mixed_block = mixed_inline_blocks.get(dom_id).copied().unwrap_or(false);
        let mut child_taffy_ids = Vec::new();
        if !is_mixed_block && depth < MAX_DOM_DEPTH {
            for &child_id in &node.children {
                if let Some(tid) = dom_to_taffy.get(child_id).copied().flatten() {
                    child_taffy_ids.push(tid);
                }
            }
        }

        let cs = &node.computed_style;
        let (pad_t, pad_r, pad_b, pad_l) = cs.effective_padding_sides();
        let effective_pad_t = pad_t.max(abs_top_clearance.get(dom_id).copied().unwrap_or(0.0));
        let (margin_t, margin_r, margin_b, margin_l) = cs.effective_margin_sides();
        let row_gap = cs.effective_row_gap();
        let col_gap = cs.effective_column_gap();
        let is_multi_col_grid =
            cs.display == CssDisplay::Grid && grid_columns.get(dom_id).copied().unwrap_or(1) > 1;

        let flex_direction = match cs.display {
            CssDisplay::Grid if is_multi_col_grid => FlexDirection::Row,
            CssDisplay::Flex if cs.flex_direction_row => FlexDirection::Row,
            CssDisplay::Inline | CssDisplay::InlineBlock => FlexDirection::Row,
            _ => FlexDirection::Column,
        };
        let flex_wrap = if flex_direction == FlexDirection::Row {
            FlexWrap::Wrap
        } else {
            FlexWrap::NoWrap
        };
        let taffy_position = match cs.position {
            CssPosition::Absolute | CssPosition::Fixed => Position::Absolute,
            CssPosition::Static | CssPosition::Relative | CssPosition::Sticky => Position::Relative,
        };
        let inset = if taffy_position == Position::Absolute {
            Rect {
                left: cs
                    .left_px
                    .map_or(LengthPercentageAuto::auto(), LengthPercentageAuto::length),
                right: cs
                    .right_px
                    .map_or(LengthPercentageAuto::auto(), LengthPercentageAuto::length),
                top: cs
                    .top_px
                    .map_or(LengthPercentageAuto::auto(), LengthPercentageAuto::length),
                bottom: cs
                    .bottom_px
                    .map_or(LengthPercentageAuto::auto(), LengthPercentageAuto::length),
            }
        } else {
            Rect::auto()
        };

        let mut style = Style {
            display: match cs.display {
                CssDisplay::None => Display::None,
                _ => Display::Flex,
            },
            position: taffy_position,
            inset,
            flex_direction,
            flex_wrap,
            flex_shrink: 0.0,
            gap: Size {
                width: LengthPercentage::length(col_gap),
                height: LengthPercentage::length(row_gap),
            },
            padding: Rect {
                top: LengthPercentage::length(effective_pad_t),
                right: LengthPercentage::length(pad_r),
                bottom: LengthPercentage::length(pad_b),
                left: LengthPercentage::length(pad_l),
            },
            margin: Rect {
                top: LengthPercentageAuto::length(margin_t),
                right: LengthPercentageAuto::length(margin_r),
                bottom: LengthPercentageAuto::length(margin_b),
                left: LengthPercentageAuto::length(margin_l),
            },
            ..Default::default()
        };

        let node_avail_w = avail_widths.get(dom_id).copied().unwrap_or(viewport_width);
        if flex_direction == FlexDirection::Row && cs.width_px.is_none() {
            style.max_size.width = LengthPercentageAuto::length(node_avail_w);
        }

        if child_taffy_ids.is_empty() {
            let (w, h) = intrinsic_cache
                .get(&(dom_id, node_avail_w.to_bits()))
                .copied()
                .unwrap_or_else(|| intrinsic_size(doc, dom_id, node_avail_w, viewport.font_scale));
            let final_w = grid_item_widths.get(dom_id).copied().flatten().unwrap_or(w);
            style.size = Size {
                width: Dimension::length(final_w),
                height: Dimension::length(h),
            };
        } else {
            if let Some(w) = cs.width_px.filter(|w| w.is_finite() && *w >= 0.0) {
                style.size.width = Dimension::length(w.min(MAX_LAYOUT_DIMENSION_PX));
            } else if let Some(col_w) = grid_item_widths.get(dom_id).copied().flatten() {
                style.size.width = Dimension::length(col_w);
            }
            if let Some(h) = cs.height_px.filter(|h| h.is_finite() && *h >= 0.0) {
                style.size.height = Dimension::length(h.min(MAX_LAYOUT_DIMENSION_PX));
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
            let snapped = snap_bounding_box(
                BoundingBox {
                    x,
                    y,
                    width: layout.size.width,
                    height: layout.size.height,
                },
                viewport.scale_factor,
            );
            bounds.insert(dom_id, snapped);
            if mixed_inline_blocks.get(dom_id).copied().unwrap_or(false) {
                propagate_inline_descendant_bounds(doc, dom_id, snapped, &mut bounds);
            }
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
                            .width_px
                            .filter(|w| w.is_finite() && *w >= 0.0)
                            .map_or(node_avail_w, |w| w.min(MAX_LAYOUT_DIMENSION_PX)),
                        explicit_height: node.computed_style.height_px,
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

    #[test]
    fn mobile_wrapped_heading_link_computes_multiline_height() {
        let html = r#"<html><body>
            <article style="padding: 16px;">
                <h2><a href="https://example.org/repo">Rust-browser: Pure-Rust AI-Native Browser</a></h2>
            </article>
        </body></html>"#;
        let doc = DomDocument::parse_html(html);

        let find_tag = |tag: &str| {
            doc.nodes
                .iter()
                .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == tag))
                .expect("tag should exist")
                .id
        };
        let h2_id = find_tag("h2");
        let a_id = find_tag("a");

        // <a> nested inside <h2> inherits heading font_size (22px UA default).
        assert_eq!(doc.computed_style(a_id).font_size, Some(22.0));

        let bounds_1x = compute_layout_with_scale(&doc, LayoutViewport::new(390, 700, 3.0, 1.0));
        let bounds_13x = compute_layout_with_scale(&doc, LayoutViewport::new(390, 700, 3.0, 1.3));

        let a_1x = bounds_1x[&a_id];
        let h2_1x = bounds_1x[&h2_id];
        let a_13x = bounds_13x[&a_id];

        assert!(
            a_1x.height >= 56.0,
            "wrapped <h2><a> heading link on 390px mobile viewport must have multi-line height (>= 56px), got {}",
            a_1x.height
        );
        assert!(
            h2_1x.height >= a_1x.height - 0.01,
            "<h2> height ({}) must enclose wrapped <a> ({})",
            h2_1x.height,
            a_1x.height
        );
        assert!(
            a_13x.height > a_1x.height,
            "1.3x font scale heading link height ({}) must exceed 1.0x height ({})",
            a_13x.height,
            a_1x.height
        );
    }

    #[test]
    fn mixed_inline_paragraph_flows_as_single_block_without_vertical_stacking() {
        let mixed_html = r#"<html><body>
            <p>A <span>memory-safe</span>, <strong>cross-platform</strong> browser engineered in <em>Rust 2024</em> with desktop and Android shells.</p>
        </body></html>"#;
        let plain_html = r#"<html><body>
            <p>A memory-safe, cross-platform browser engineered in Rust 2024 with desktop and Android shells.</p>
        </body></html>"#;

        let doc_mixed = DomDocument::parse_html(mixed_html);
        let doc_plain = DomDocument::parse_html(plain_html);

        let find_p = |doc: &DomDocument| {
            doc.nodes
                .iter()
                .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == "p"))
                .expect("p should exist")
                .id
        };

        for vp in [
            LayoutViewport::from_dimensions(1280, 800),
            LayoutViewport::new(390, 700, 3.0, 1.3),
        ] {
            let b_mixed = compute_layout_with_scale(&doc_mixed, vp);
            let b_plain = compute_layout_with_scale(&doc_plain, vp);
            let p_mixed = b_mixed[&find_p(&doc_mixed)];
            let p_plain = b_plain[&find_p(&doc_plain)];
            assert!(
                (p_mixed.height - p_plain.height).abs() < 0.01,
                "mixed inline <p> height ({}) should match plain <p> height ({}) at {vp:?}",
                p_mixed.height,
                p_plain.height
            );
        }
    }

    #[test]
    fn img_non_finite_and_oversized_dimensions_stay_finite_and_bounded() {
        let html = r#"<html><body>
            <img id="bad-inf" width="NaN" height="inf" alt="Non-finite image" />
            <img id="bad-neg" width="-40" height="-10" alt="Negative image" />
            <img id="huge" width="9999999999" height="9999999999" alt="Oversized image" />
            <button>After Images</button>
        </body></html>"#;
        let doc = DomDocument::parse_html(html);
        let vp = LayoutViewport::new(390, 700, 3.0, 1.0);
        let bounds = compute_layout_with_scale(&doc, vp);

        for (dom_id, bbox) in &bounds {
            assert!(
                bbox.x.is_finite()
                    && bbox.y.is_finite()
                    && bbox.width.is_finite()
                    && bbox.height.is_finite(),
                "node {dom_id} produced non-finite bounds: {bbox:?}"
            );
            assert!(
                bbox.width >= 0.0 && bbox.height >= 0.0,
                "node {dom_id} produced negative dimensions: {bbox:?}"
            );
        }

        let find_by_id = |attr_id: &str| {
            doc.nodes
                .iter()
                .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(attr_id)))
                .expect("element with id should exist")
                .id
        };
        let bad_inf = bounds[&find_by_id("bad-inf")];
        assert!(
            (bad_inf.width - 160.0).abs() < 1.0 && (bad_inf.height - 120.0).abs() < 1.0,
            "width=\"NaN\" height=\"inf\" should fall back to default 160x120, got {bad_inf:?}"
        );

        let bad_neg = bounds[&find_by_id("bad-neg")];
        assert!(
            (bad_neg.width - 160.0).abs() < 1.0 && (bad_neg.height - 120.0).abs() < 1.0,
            "negative img dimensions should fall back to default 160x120, got {bad_neg:?}"
        );

        let huge = bounds[&find_by_id("huge")];
        assert!(
            huge.width <= 390.0 + 1.0 && huge.height <= MAX_LAYOUT_DIMENSION_PX + 1.0,
            "oversized img dimensions should be clamped, got {huge:?}"
        );

        let button = doc
            .nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == "button"))
            .expect("button should exist");
        let btn_bbox = bounds[&button.id];
        assert!(
            btn_bbox.y.is_finite() && btn_bbox.y > 0.0 && btn_bbox.height >= 24.0,
            "subsequent button must remain finite after adversarial img elements: {btn_bbox:?}"
        );
    }

    #[test]
    fn snap_to_pixel_grid_and_cursor_y_guard_large_finite_coordinates_at_3x_scale() {
        for value in [f32::MAX, f32::MAX * 0.5, -f32::MAX, 2.0e38_f32] {
            let snapped = snap_to_pixel_grid(value, 3.0);
            assert!(
                snapped.is_finite(),
                "snap_to_pixel_grid({value}, 3.0) overflowed to {snapped}"
            );
        }
        assert_eq!(snap_to_pixel_grid(f32::NAN, 3.0), 0.0);
        assert_eq!(snap_to_pixel_grid(f32::INFINITY, 3.0), 0.0);
        assert_eq!(snap_to_pixel_grid(f32::NEG_INFINITY, 3.0), 0.0);

        let huge_bbox = snap_bounding_box(
            BoundingBox {
                x: 2.0e38_f32,
                y: f32::MAX,
                width: 2.0e38_f32,
                height: f32::MAX,
            },
            3.0,
        );
        assert!(
            huge_bbox.x.is_finite()
                && huge_bbox.y.is_finite()
                && huge_bbox.width.is_finite()
                && huge_bbox.height.is_finite(),
            "snap_bounding_box overflowed on large finite coordinates at 3.0x: {huge_bbox:?}"
        );

        let next_cursor = advance_cursor_y(f32::MAX, 120.0);
        assert!(
            next_cursor.is_finite(),
            "advance_cursor_y overflowed to {next_cursor}"
        );
        assert_eq!(advance_cursor_y(100.0, f32::INFINITY), 100.0);
        assert_eq!(advance_cursor_y(100.0, f32::NAN), 100.0);
    }

    #[test]
    fn edge_based_snap_bounding_box_prevents_1px_sibling_overlaps_across_scales() {
        for scale in [1.0_f32, 1.5, 2.0, 3.0] {
            let mut y = 10.3_f32;
            let mut snapped_boxes = Vec::new();
            for i in 0..24 {
                let h = 19.4 + (i % 5) as f32 * 0.13;
                let bbox = snap_bounding_box(
                    BoundingBox {
                        x: 12.4,
                        y,
                        width: 300.6,
                        height: h,
                    },
                    scale,
                );
                snapped_boxes.push(bbox);
                y += h;
            }

            for pair in snapped_boxes.windows(2) {
                let prev = pair[0];
                let next = pair[1];
                assert!(
                    prev.y + prev.height <= next.y,
                    "edge-snapped siblings overlapped at scale {scale}: prev={prev:?} (bottom={}) > next={next:?}",
                    prev.y + prev.height
                );
            }
        }
    }

    #[test]
    fn responsive_css_grid_and_absolute_badges_layout_across_desktop_and_phone() {
        let html = r#"<!doctype html>
<html>
<head>
<style>
  .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; padding: 12px; }
  .tile { position: relative; padding: 12px; }
  .badge { position: absolute; top: 4px; right: 4px; }
</style>
</head>
<body>
  <section class="grid">
    <article id="t1" class="tile"><span id="b1" class="badge">LIVE</span><h3 id="h1">Tile One</h3></article>
    <article id="t2" class="tile"><span id="b2" class="badge">HD</span><h3 id="h2">Tile Two</h3></article>
    <article id="t3" class="tile"><span id="b3" class="badge">4K</span><h3 id="h3">Tile Three</h3></article>
  </section>
</body>
</html>"#;
        let doc = crate::dom::DomDocument::parse_html(html);

        let find_id = |id: &str| {
            doc.nodes
                .iter()
                .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(id)))
                .expect("element id must exist")
                .id
        };

        // Desktop: 3 columns side-by-side horizontally when the `layout` feature is enabled,
        // or clean non-overlapping vertical stacking in the minimal fallback layout.
        let desktop_bounds = compute_layout(&doc, 1280, 800);
        let t1 = desktop_bounds[&find_id("t1")];
        let t2 = desktop_bounds[&find_id("t2")];
        let t3 = desktop_bounds[&find_id("t3")];
        #[cfg(feature = "layout")]
        {
            assert!(
                (t1.y - t2.y).abs() <= 1.0 && (t2.y - t3.y).abs() <= 1.0,
                "Desktop 3-column grid should place tiles on the same row: t1={t1:?}, t2={t2:?}, t3={t3:?}"
            );
            assert!(
                t1.x + t1.width <= t2.x && t2.x + t2.width <= t3.x,
                "Desktop 3-column grid tiles must not horizontally overlap: t1={t1:?}, t2={t2:?}, t3={t3:?}"
            );
        }
        #[cfg(not(feature = "layout"))]
        {
            assert!(
                t1.y + t1.height <= t2.y && t2.y + t2.height <= t3.y,
                "Fallback layout tiles must stack cleanly without overlap: t1={t1:?}, t2={t2:?}, t3={t3:?}"
            );
        }

        let b1 = desktop_bounds[&find_id("b1")];
        let h1 = desktop_bounds[&find_id("h1")];
        assert!(
            b1.y + b1.height <= h1.y || b1.x + b1.width <= h1.x || h1.x + h1.width <= b1.x,
            "Absolute badge must not overlap tile heading on Desktop: badge={b1:?}, heading={h1:?}"
        );

        // Phone: collapses cleanly to 1 column without vertical overlaps.
        let phone_bounds = compute_layout_with_scale(&doc, LayoutViewport::new(390, 844, 3.0, 1.0));
        let pt1 = phone_bounds[&find_id("t1")];
        let pt2 = phone_bounds[&find_id("t2")];
        let pt3 = phone_bounds[&find_id("t3")];
        assert!(
            pt1.y + pt1.height <= pt2.y && pt2.y + pt2.height <= pt3.y,
            "Phone collapsed grid tiles must stack cleanly without overlap: pt1={pt1:?}, pt2={pt2:?}, pt3={pt3:?}"
        );
    }

    #[test]
    fn intrinsic_size_and_cached_positioned_badges_preserve_control_and_fixed_geometry() {
        let html = r#"<!doctype html>
<html>
<head>
<style>
  .card { position: relative; padding: 8px; }
  .badge-abs { position: absolute; top: 4px; right: 4px; }
  .badge-fixed { position: fixed; top: 6px; left: 6px; }
  .btn { padding: 6px 12px; }
</style>
</head>
<body>
  <div id="card" class="card">
    <span id="abs" class="badge-abs">NEW</span>
    <span id="fixed" class="badge-fixed">PINNED</span>
    <h2 id="heading">Control Parity</h2>
    <button id="btn" class="btn">Submit Order</button>
    <a id="link" href="https://example.com">Read Documentation</a>
    <pre id="code">fn main() {
    println!("hi");
}</pre>
  </div>
</body>
</html>"#;
        let doc = crate::dom::DomDocument::parse_html(html);
        let bounds = compute_layout(&doc, 1280, 800);

        let find_box = |id: &str| {
            let node_id = doc
                .nodes
                .iter()
                .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(id)))
                .expect("element id must exist")
                .id;
            bounds[&node_id]
        };

        let abs = find_box("abs");
        let fixed = find_box("fixed");
        let heading = find_box("heading");
        let btn = find_box("btn");
        let link = find_box("link");
        let code = find_box("code");

        assert!(abs.width > 0.0 && abs.height > 0.0);
        assert!(fixed.width > 0.0 && fixed.height > 0.0);
        assert!(
            abs.y + abs.height <= heading.y && fixed.y + fixed.height <= heading.y,
            "Top-positioned badges must clear in-flow heading: abs={abs:?}, fixed={fixed:?}, heading={heading:?}"
        );
        assert!(btn.height >= WCAG_MIN_CONTROL_HEIGHT_PX && btn.width > 40.0);
        assert!(link.height >= WCAG_MIN_CONTROL_HEIGHT_PX && link.width > 40.0);
        assert!(
            code.height >= 40.0,
            "multi-line <pre> must size vertically: {code:?}"
        );
    }

    #[test]
    fn styled_wide_sibling_and_badge_document_cascade_and_layout_regression() {
        let mut cards = String::new();
        for i in 0..90 {
            cards.push_str(&format!(
                r#"<!-- card {i} --><article class="tile"><span class="badge">B{i}</span><h3>Card {i}</h3><button>Action {i}</button><a href="https://example.com/{i}">Details {i}</a></article>"#
            ));
        }
        let html = format!(
            r##"<!doctype html>
<html><head><style>
  .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; padding: 12px; color: #222222; font-family: sans-serif; }}
  .tile {{ position: relative; padding: 10px; background-color: #f8f8f8; }}
  .tile + .tile {{ border-width: 1px; }}
  .tile ~ .tile {{ color: #111111 !IMPORTANT; }}
  .badge {{ position: absolute; top: 4px; right: 4px; }}
</style></head>
<body><section class="grid">{cards}</section></body></html>"##
        );

        let start = std::time::Instant::now();
        let doc = crate::dom::DomDocument::parse_html(&html);
        let style_elapsed = start.elapsed();

        let layout_start = std::time::Instant::now();
        let bounds = compute_layout(&doc, 1280, 800);
        let layout_elapsed = layout_start.elapsed();

        assert!(
            bounds.len() >= 90 * 4,
            "expected layout bounds for all cards and controls, got {}",
            bounds.len()
        );
        // Generous sanity bound so debug/CI runs stay rock-solid while catching quadratic regressions.
        assert!(
            style_elapsed.as_secs() < 5 && layout_elapsed.as_secs() < 5,
            "style/layout regression: style={style_elapsed:?}, layout={layout_elapsed:?}"
        );
    }
}
