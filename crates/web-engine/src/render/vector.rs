//! Pure-Rust anti-aliased vector and shaped text rasterizer powered by `vello_cpu` and `parley`
//! with an embedded permissive sans-serif TTF font (`LiberationSans-Regular.ttf`, SIL OFL 1.1).
//!
//! Operates strictly in-memory with `system_fonts = false` (zero filesystem or Fontconfig calls)
//! and deterministic single-threaded rasterization.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use parley::fontique::{Collection, CollectionOptions, SourceCache};
use parley::{FontContext, GenericFamily, Layout, LayoutContext, PositionedLayoutItem};
use vello_cpu::color::{AlphaColor, Srgb};
use vello_cpu::kurbo::{Rect, RoundedRect, Shape, Stroke};
use vello_cpu::peniko::Blob;
use vello_cpu::{Glyph, Pixmap, RenderContext, Resources};

use crate::backend::{SetOfMarkItem, SetOfMarkOverlay};
use crate::dom::{CssTextAlign, DEFAULT_FONT_WEIGHT, NodeVisualStyle};
use crate::layout::LayoutViewport;
use crate::semantic::{AriaRole, BoundingBox, NodeId, SemanticGraph, SemanticNode};
use crate::style_rules::{default_inner_padding, default_role_font_size, truncate_node_text};

use super::role_palette;
use super::vector_cache::BoundedLayoutCache;

/// Embedded Liberation Sans Regular TTF font (SIL Open Font License 1.1; see
/// `crates/web-engine/assets/LiberationSans-LICENSE.txt`).
static EMBEDDED_SANS_FONT: &[u8] = include_bytes!("../../assets/LiberationSans-Regular.ttf");

/// Default light canvas background color (`#F8FAFC`).
const CANVAS_BG_RGBA: [u8; 4] = [248, 250, 252, 255];
/// High-contrast crimson Set-of-Mark accent color (`#DC2626`).
const SOM_ACCENT_RGBA: [u8; 4] = [220, 38, 38, 255];
/// Subtle translucent crimson fill for Set-of-Mark regions.
const SOM_TINT_RGBA: [u8; 4] = [239, 68, 68, 36];
/// Pure white ink for Set-of-Mark badge digits.
const WHITE_RGBA: [u8; 4] = [255, 255, 255, 255];

/// Maximum viewport pixel area (`2048x2048` = 4 Mi pixels) for which a [`RenderContext`] and
/// [`Pixmap`] are retained in thread-local scratch across frames. Larger one-off captures render
/// normally without retaining oversized tile buffers indefinitely.
const MAX_CACHED_RENDER_CONTEXT_PIXELS: u32 = 2048 * 2048;

thread_local! {
    static VECTOR_RENDER_SCRATCH: RefCell<VectorRenderScratch> =
        RefCell::new(VectorRenderScratch::new());
}

/// Reusable flat buffers for single-pass O(N) iterative [`SemanticGraph`] analysis.
#[derive(Default)]
struct GraphAnalysisScratch {
    id_to_idx: HashMap<NodeId, usize>,
    hidden: Vec<bool>,
    has_text: Vec<bool>,
    visit_state: Vec<u8>,
    has_visible_text_descendant: Vec<bool>,
    composed_inline: Vec<bool>,
    suppressed: Vec<bool>,
    dfs_stack: Vec<(usize, usize)>,
    worklist: Vec<usize>,
    visited_epoch: Vec<u32>,
    epoch: u32,
    fallback_stack: Vec<usize>,
    descendant_text_indices: Vec<usize>,
}

impl GraphAnalysisScratch {
    /// Runs a single cycle-safe O(N) iterative post-order pass over `graph` to precompute
    /// per-node hidden state, visible text descendant flags, composed inline block eligibility
    /// (from [`NodeVisualStyle::composed_inline_block`]), and suppressed inline descendants
    /// without per-node `HashSet` allocations or child clones.
    fn analyze<'a>(&mut self, graph: &'a SemanticGraph, nodes: &mut Vec<&'a SemanticNode>) {
        nodes.clear();
        nodes.extend(graph.nodes.values());
        let n = nodes.len();

        self.id_to_idx.clear();
        if self.id_to_idx.capacity() < n {
            self.id_to_idx.reserve(n - self.id_to_idx.capacity());
        }
        self.hidden.clear();
        self.has_text.clear();
        self.composed_inline.clear();
        self.worklist.clear();
        for (idx, &node) in nodes.iter().enumerate() {
            self.id_to_idx.insert(node.id, idx);
            let is_hidden = node.is_hidden();
            let has_text = !node.text.trim().is_empty();
            self.hidden.push(is_hidden);
            self.has_text.push(has_text);
            let is_composed = !is_hidden
                && !node.children.is_empty()
                && has_text
                && graph
                    .visual_style(node.id)
                    .is_some_and(|v| v.composed_inline_block);
            self.composed_inline.push(is_composed);
            if is_composed {
                self.worklist.push(idx);
            }
        }

        self.visit_state.clear();
        self.visit_state.resize(n, 0);
        self.has_visible_text_descendant.clear();
        self.has_visible_text_descendant.resize(n, false);
        self.suppressed.clear();
        self.suppressed.resize(n, false);
        self.dfs_stack.clear();

        for start in 0..n {
            if self.visit_state[start] != 0 || self.hidden[start] {
                continue;
            }
            self.visit_state[start] = 1;
            self.dfs_stack.push((start, 0));

            while let Some((u, child_pos)) = self.dfs_stack.last_mut() {
                let u = *u;
                if *child_pos < nodes[u].children.len() {
                    let child_id = nodes[u].children[*child_pos];
                    *child_pos += 1;
                    let Some(&c) = self.id_to_idx.get(&child_id) else {
                        continue;
                    };
                    if !self.hidden[c] && self.visit_state[c] == 0 {
                        self.visit_state[c] = 1;
                        self.dfs_stack.push((c, 0));
                    }
                    continue;
                }

                self.dfs_stack.pop();
                self.visit_state[u] = 2;

                let mut has_text_desc = false;
                for &child_id in &nodes[u].children {
                    let Some(&c) = self.id_to_idx.get(&child_id) else {
                        continue;
                    };
                    if c == u || self.hidden[c] {
                        continue;
                    }
                    if self.has_text[c]
                        || (self.visit_state[c] == 2 && self.has_visible_text_descendant[c])
                    {
                        has_text_desc = true;
                        break;
                    }
                }
                self.has_visible_text_descendant[u] = has_text_desc;
            }
        }

        // Expand composed inline block roots to mark all descendants suppressed in O(N).
        let mut expand_idx = 0usize;
        while expand_idx < self.worklist.len() {
            let curr = self.worklist[expand_idx];
            expand_idx += 1;
            for &child_id in &nodes[curr].children {
                let Some(&c) = self.id_to_idx.get(&child_id) else {
                    continue;
                };
                if !self.composed_inline[c] && !self.suppressed[c] {
                    self.suppressed[c] = true;
                    self.worklist.push(c);
                }
            }
        }
    }

    /// Cycle-safe fallback for synthetic [`SemanticGraph`]s without `direct_texts` metadata,
    /// reusing dense epoch markers instead of per-call `HashSet` allocations.
    fn parent_text_equals_visible_descendants(
        &mut self,
        nodes: &[&SemanticNode],
        root_idx: usize,
    ) -> bool {
        if self.visited_epoch.len() < nodes.len() {
            self.visited_epoch.resize(nodes.len(), 0);
        }
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.visited_epoch.fill(0);
            self.epoch = 1;
        }
        let mark = self.epoch;
        self.visited_epoch[root_idx] = mark;

        self.fallback_stack.clear();
        self.descendant_text_indices.clear();
        for &child_id in nodes[root_idx].children.iter().rev() {
            if let Some(&c) = self.id_to_idx.get(&child_id) {
                self.fallback_stack.push(c);
            }
        }

        while let Some(child_idx) = self.fallback_stack.pop() {
            if self.visited_epoch[child_idx] == mark {
                continue;
            }
            self.visited_epoch[child_idx] = mark;
            if self.hidden[child_idx] {
                continue;
            }
            if self.has_text[child_idx] {
                self.descendant_text_indices.push(child_idx);
            } else {
                for &grandchild_id in nodes[child_idx].children.iter().rev() {
                    if let Some(&gc) = self.id_to_idx.get(&grandchild_id) {
                        self.fallback_stack.push(gc);
                    }
                }
            }
        }

        nodes[root_idx].text.split_whitespace().eq(self
            .descendant_text_indices
            .iter()
            .flat_map(|&idx| nodes[idx].text.split_whitespace()))
    }
}

/// Thread-local reusable rendering state for [`rasterize_rgba_vector`].
struct VectorRenderScratch {
    font_cx: FontContext,
    layout_cx: LayoutContext<()>,
    render_ctx: Option<RenderContext>,
    pixmap: Option<Pixmap>,
    resources: Resources,
    glyph_buf: Vec<Glyph>,
    bold_glyph_buf: Vec<Glyph>,
    layout_cache: BoundedLayoutCache,
    graph_analysis: GraphAnalysisScratch,
}

impl VectorRenderScratch {
    fn new() -> Self {
        Self {
            font_cx: create_embedded_font_context(),
            layout_cx: LayoutContext::new(),
            render_ctx: None,
            pixmap: None,
            resources: Resources::new(),
            glyph_buf: Vec::new(),
            bold_glyph_buf: Vec::new(),
            layout_cache: BoundedLayoutCache::default(),
            graph_analysis: GraphAnalysisScratch::default(),
        }
    }

    fn take_or_create_render_ctx(&mut self, width: u16, height: u16) -> RenderContext {
        match self.render_ctx.take() {
            Some(mut ctx) if ctx.width() == width && ctx.height() == height => {
                ctx.reset();
                ctx
            }
            _ => RenderContext::new(width, height),
        }
    }

    fn restore_render_ctx(&mut self, ctx: RenderContext) {
        if u32::from(ctx.width()) * u32::from(ctx.height()) <= MAX_CACHED_RENDER_CONTEXT_PIXELS {
            self.render_ctx = Some(ctx);
        }
    }

    fn take_or_create_pixmap(&mut self, width: u16, height: u16) -> Pixmap {
        match self.pixmap.take() {
            Some(mut pixmap) if pixmap.width() == width && pixmap.height() == height => {
                pixmap.data_as_u8_slice_mut().fill(0);
                pixmap.set_may_have_transparency(true);
                pixmap
            }
            _ => Pixmap::new(width, height),
        }
    }

    fn restore_pixmap(&mut self, pixmap: Pixmap) {
        if u32::from(pixmap.width()) * u32::from(pixmap.height())
            <= MAX_CACHED_RENDER_CONTEXT_PIXELS
        {
            self.pixmap = Some(pixmap);
        }
    }
}

/// Rasterizes `graph` and optional Set-of-Mark `som` overlay directly into `out_rgba`, reusing its
/// existing heap allocation whenever its capacity covers `width * height * 4` bytes.
#[allow(clippy::too_many_arguments)]
pub(super) fn rasterize_rgba_vector_into(
    max_dimension: u32,
    graph: &SemanticGraph,
    som: Option<&SetOfMarkOverlay>,
    viewport: LayoutViewport,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
    out_rgba: &mut Vec<u8>,
) -> (u32, u32, usize) {
    VECTOR_RENDER_SCRATCH.with(|cell| {
        if let Ok(mut scratch) = cell.try_borrow_mut() {
            rasterize_rgba_vector_with_scratch_into(
                max_dimension,
                graph,
                som,
                viewport,
                scroll_x,
                scroll_y,
                viewport_zoom,
                &mut scratch,
                out_rgba,
            )
        } else {
            let mut fallback = VectorRenderScratch::new();
            rasterize_rgba_vector_with_scratch_into(
                max_dimension,
                graph,
                som,
                viewport,
                scroll_x,
                scroll_y,
                viewport_zoom,
                &mut fallback,
                out_rgba,
            )
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn rasterize_rgba_vector_with_scratch_into(
    max_dimension: u32,
    graph: &SemanticGraph,
    som: Option<&SetOfMarkOverlay>,
    viewport: LayoutViewport,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
    scratch: &mut VectorRenderScratch,
    out_rgba: &mut Vec<u8>,
) -> (u32, u32, usize) {
    let sanitized = viewport.sanitized();
    let width = sanitized.width.clamp(1, max_dimension);
    let height = sanitized.height.clamp(1, max_dimension);
    let width_u16 = u16::try_from(width).unwrap_or(u16::MAX);
    let height_u16 = u16::try_from(height).unwrap_or(u16::MAX);
    let viewport_w = f64::from(width_u16);
    let viewport_h = f64::from(height_u16);
    let sx = if scroll_x.is_finite() { scroll_x } else { 0.0 };
    let sy = if scroll_y.is_finite() { scroll_y } else { 0.0 };
    let zoom = if viewport_zoom.is_finite() && viewport_zoom > 0.0 {
        viewport_zoom
    } else {
        1.0
    };

    let mut ctx = scratch.take_or_create_render_ctx(width_u16, height_u16);

    // Clear framebuffer with deterministic light background.
    ctx.set_paint(rgba_to_color(CANVAS_BG_RGBA));
    ctx.fill_rect(&Rect::new(0.0, 0.0, viewport_w, viewport_h));

    // Precompute hidden state, visible text descendants, composed inline blocks, and suppressed
    // descendants in a single cycle-safe O(N) iterative pass.
    let mut nodes: Vec<&SemanticNode> = Vec::with_capacity(graph.nodes.len());
    scratch.graph_analysis.analyze(graph, &mut nodes);

    // Draw semantic nodes in deterministic NodeId order with early visibility/bounds/opacity culling.
    for (idx, &node) in nodes.iter().enumerate() {
        if scratch.graph_analysis.suppressed[idx] || scratch.graph_analysis.hidden[idx] {
            continue;
        }
        let Some(raw_bounds) = node.bounds else {
            continue;
        };
        let bounds = BoundingBox {
            x: raw_bounds.x * zoom - sx,
            y: raw_bounds.y * zoom - sy,
            width: raw_bounds.width * zoom,
            height: raw_bounds.height * zoom,
        };
        let Some((rect, clip_rect)) = project_visible_bounds(bounds, viewport_w, viewport_h) else {
            continue;
        };
        let visual = graph.visual_style(node.id).copied().unwrap_or_default();
        let opacity = if visual.opacity.is_finite() {
            visual.opacity.clamp(0.0, 1.0)
        } else {
            1.0
        };
        if opacity <= 0.0 {
            continue;
        }

        let text_to_paint = if scratch.graph_analysis.composed_inline[idx] {
            Some(node.text.as_str())
        } else {
            select_node_display_text(graph, &nodes, idx, &mut scratch.graph_analysis)
        };
        draw_semantic_node_vector(
            &mut ctx,
            scratch,
            node,
            &visual,
            opacity,
            rect,
            clip_rect,
            text_to_paint,
            sanitized,
            zoom,
        );
    }

    // Draw optional Set-of-Mark overlays on top of semantic nodes and text.
    let mut som_marker_count = 0usize;
    if let Some(overlay) = som {
        for item in &overlay.items {
            if draw_som_item_vector(&mut ctx, scratch, item, viewport_w, viewport_h) {
                som_marker_count += 1;
            }
        }
    }

    ctx.flush();
    let mut pixmap = scratch.take_or_create_pixmap(width_u16, height_u16);
    ctx.render(&mut pixmap, &mut scratch.resources);
    let src_bytes = pixmap.data_as_u8_slice();
    out_rgba.clear();
    out_rgba.extend_from_slice(src_bytes);
    if pixmap.may_have_transparency() {
        unpremultiply_rgba8_in_place(out_rgba);
    }
    scratch.restore_pixmap(pixmap);
    scratch.restore_render_ctx(ctx);

    (
        u32::from(width_u16),
        u32::from(height_u16),
        som_marker_count,
    )
}

/// Constructs an isolated in-memory [`FontContext`] populated solely with the embedded
/// `LiberationSans-Regular.ttf` font (zero filesystem or Fontconfig lookups).
fn create_embedded_font_context() -> FontContext {
    let mut collection = Collection::new(CollectionOptions {
        shared: false,
        system_fonts: false,
    });
    let registered = collection.register_fonts(Blob::new(Arc::new(EMBEDDED_SANS_FONT)), None);
    let family_ids: Vec<_> = registered.into_iter().map(|(id, _)| id).collect();
    if !family_ids.is_empty() {
        for generic in [
            GenericFamily::SansSerif,
            GenericFamily::SystemUi,
            GenericFamily::Serif,
            GenericFamily::Monospace,
        ] {
            collection.set_generic_families(generic, family_ids.iter().copied());
        }
    }
    FontContext {
        collection,
        source_cache: SourceCache::default(),
    }
}

/// Converts premultiplied RGBA8 pixels to straight-alpha RGBA8 in place.
fn unpremultiply_rgba8_in_place(rgba: &mut [u8]) {
    for pixel in rgba.as_chunks_mut::<4>().0 {
        let a = pixel[3];
        if a == 255 {
            continue;
        }
        if a == 0 {
            pixel[0] = 0;
            pixel[1] = 0;
            pixel[2] = 0;
        } else {
            let alpha = u16::from(a);
            for channel in &mut pixel[..3] {
                let unpremul = (u16::from(*channel) * 255 + alpha / 2) / alpha;
                *channel = unpremul.min(255) as u8;
            }
        }
    }
}

/// Converts an `[r, g, b, a]` tuple into a `vello_cpu` sRGB color.
#[inline]
fn rgba_to_color(rgba: [u8; 4]) -> AlphaColor<Srgb> {
    AlphaColor::from_rgba8(rgba[0], rgba[1], rgba[2], rgba[3])
}

/// Scales the alpha channel of `rgba` by `opacity` (clamped to `0.0..=1.0`).
#[inline]
fn apply_opacity(rgba: [u8; 4], opacity: f32) -> [u8; 4] {
    let clamped = if opacity.is_finite() {
        opacity.clamp(0.0, 1.0)
    } else {
        1.0
    };
    let alpha = (f32::from(rgba[3]) * clamped).round().clamp(0.0, 255.0) as u8;
    [rgba[0], rgba[1], rgba[2], alpha]
}

/// Validates a projected [`BoundingBox`], culls it if it does not intersect
/// `[0, viewport_w] x [0, viewport_h]`, and returns `(unclipped_rect, viewport_clip_rect)`.
fn project_visible_bounds(
    bounds: BoundingBox,
    viewport_w: f64,
    viewport_h: f64,
) -> Option<(Rect, Rect)> {
    if !bounds.x.is_finite()
        || !bounds.y.is_finite()
        || !bounds.width.is_finite()
        || !bounds.height.is_finite()
        || bounds.width <= 0.0
        || bounds.height <= 0.0
    {
        return None;
    }
    let x0 = f64::from(bounds.x);
    let y0 = f64::from(bounds.y);
    let x1 = x0 + f64::from(bounds.width);
    let y1 = y0 + f64::from(bounds.height);
    if !x1.is_finite() || !y1.is_finite() {
        return None;
    }
    let clip_x0 = x0.clamp(0.0, viewport_w);
    let clip_y0 = y0.clamp(0.0, viewport_h);
    let clip_x1 = x1.clamp(0.0, viewport_w);
    let clip_y1 = y1.clamp(0.0, viewport_h);
    (clip_x1 > clip_x0 && clip_y1 > clip_y0).then_some((
        Rect::new(x0, y0, x1, y1),
        Rect::new(clip_x0, clip_y0, clip_x1, clip_y1),
    ))
}

/// Sanitizes a viewport-space [`BoundingBox`] and clips it to `[0, viewport_w] x [0, viewport_h]`.
fn sanitize_bounds(bounds: BoundingBox, viewport_w: f64, viewport_h: f64) -> Option<Rect> {
    project_visible_bounds(bounds, viewport_w, viewport_h).map(|(_, clip_rect)| clip_rect)
}

const fn role_text_color(role: &AriaRole) -> [u8; 4] {
    match role {
        AriaRole::Heading => [15, 23, 42, 255],
        AriaRole::Button | AriaRole::Tab => [30, 58, 138, 255],
        AriaRole::Link => [3, 105, 161, 255],
        AriaRole::CodeBlock => [49, 46, 129, 255],
        AriaRole::Dialog | AriaRole::Alert | AriaRole::Status => [146, 64, 14, 255],
        _ => [30, 41, 59, 255],
    }
}

const fn role_has_default_box_paint(role: &AriaRole) -> bool {
    matches!(
        role,
        AriaRole::Button
            | AriaRole::TextBox
            | AriaRole::ComboBox
            | AriaRole::CheckBox
            | AriaRole::Radio
            | AriaRole::Tab
            | AriaRole::CodeBlock
            | AriaRole::Dialog
            | AriaRole::Alert
    )
}

const fn role_corner_radius(role: &AriaRole) -> f64 {
    match role {
        AriaRole::Button
        | AriaRole::Tab
        | AriaRole::TextBox
        | AriaRole::ComboBox
        | AriaRole::CheckBox
        | AriaRole::Radio => 4.0,
        AriaRole::CodeBlock | AriaRole::Dialog | AriaRole::Alert | AriaRole::Status => 3.0,
        _ => 0.0,
    }
}

/// Selects the display text slice to paint for `nodes[idx]`, if any.
fn select_node_display_text<'a>(
    graph: &'a SemanticGraph,
    nodes: &[&'a SemanticNode],
    idx: usize,
    analysis: &mut GraphAnalysisScratch,
) -> Option<&'a str> {
    let node = nodes[idx];
    if node.role == AriaRole::Document {
        return None;
    }
    if node.role == AriaRole::CodeBlock
        || node.children.is_empty()
        || !analysis.has_visible_text_descendant[idx]
    {
        return Some(node.text.as_str());
    }
    if let Some(direct) = graph.direct_text(node.id) {
        return (!direct.trim().is_empty()).then_some(direct);
    }
    if !analysis.has_text[idx] || analysis.parent_text_equals_visible_descendants(nodes, idx) {
        None
    } else {
        Some(node.text.as_str())
    }
}

/// Draws every glyph run in `layout` translated by `(origin_x, origin_y)` with `color`, reusing
/// `glyph_buf` and `bold_glyph_buf` across runs and frames.
#[allow(clippy::too_many_arguments)]
fn draw_shaped_layout(
    ctx: &mut RenderContext,
    resources: &mut Resources,
    glyph_buf: &mut Vec<Glyph>,
    bold_glyph_buf: &mut Vec<Glyph>,
    layout: &Layout<()>,
    origin_x: f32,
    origin_y: f32,
    color: [u8; 4],
    synthetic_bold_offset_px: f32,
    underline: bool,
) {
    if color[3] == 0 {
        return;
    }
    ctx.set_paint(rgba_to_color(color));
    for line in layout.lines() {
        for item in line.items() {
            let PositionedLayoutItem::GlyphRun(glyph_run) = item else {
                continue;
            };
            let run = glyph_run.run();
            let run_start_x = origin_x + glyph_run.offset();
            let mut pen_x = run_start_x;
            let baseline_y = origin_y + glyph_run.baseline();
            glyph_buf.clear();
            glyph_buf.extend(glyph_run.glyphs().map(|g| {
                let gx = pen_x + g.x;
                let gy = baseline_y - g.y;
                pen_x += g.advance;
                Glyph {
                    id: g.id,
                    x: gx,
                    y: gy,
                }
            }));
            if glyph_buf.is_empty() {
                continue;
            }
            let _ = ctx
                .glyph_run(resources, run.font())
                .font_size(run.font_size())
                .hint(true)
                .fill_glyphs(glyph_buf.iter().copied());
            if synthetic_bold_offset_px > 0.0 {
                bold_glyph_buf.clear();
                bold_glyph_buf.extend(glyph_buf.iter().map(|g| Glyph {
                    id: g.id,
                    x: g.x + synthetic_bold_offset_px,
                    y: g.y,
                }));
                let _ = ctx
                    .glyph_run(resources, run.font())
                    .font_size(run.font_size())
                    .hint(true)
                    .fill_glyphs(bold_glyph_buf.iter().copied());
            }
            if underline && pen_x > run_start_x {
                let fs = f64::from(run.font_size());
                let thickness = (fs * 0.075).clamp(1.0, 2.0);
                let underline_y = f64::from(baseline_y) + (fs * 0.14).max(1.5);
                ctx.fill_rect(&Rect::new(
                    f64::from(run_start_x),
                    underline_y,
                    f64::from(pen_x),
                    underline_y + thickness,
                ));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_semantic_node_vector(
    ctx: &mut RenderContext,
    scratch: &mut VectorRenderScratch,
    node: &SemanticNode,
    visual: &NodeVisualStyle,
    opacity: f32,
    rect: Rect,
    clip_rect: Rect,
    text_to_paint: Option<&str>,
    viewport: LayoutViewport,
    zoom: f32,
) {
    let zoom_f64 = f64::from(zoom);
    let (role_fill, role_border) = role_palette(&node.role);
    let use_default_box =
        !visual.has_explicit_box_paint() && role_has_default_box_paint(&node.role);

    let fill_rgba = if let Some(bg) = visual.background_color {
        Some(apply_opacity(bg, opacity))
    } else if use_default_box {
        Some(apply_opacity(role_fill, opacity))
    } else {
        None
    };

    let border_paint = if visual.border_width.is_finite() && visual.border_width > 0.0 {
        let stroke_w = (f64::from(visual.border_width) * zoom_f64).clamp(0.5, 128.0);
        let color = visual.border_color.or(visual.color).unwrap_or(role_border);
        Some((apply_opacity(color, opacity), stroke_w))
    } else if let Some(bc) = visual.border_color {
        Some((apply_opacity(bc, opacity), zoom_f64.clamp(0.5, 128.0)))
    } else if use_default_box {
        Some((
            apply_opacity(role_border, opacity),
            zoom_f64.clamp(0.5, 128.0),
        ))
    } else {
        None
    };

    let raw_radius = if visual.border_radius.is_finite() && visual.border_radius > 0.0 {
        f64::from(visual.border_radius) * zoom_f64
    } else if use_default_box {
        role_corner_radius(&node.role) * zoom_f64
    } else {
        0.0
    };
    let corner_radius = raw_radius.min(rect.width() * 0.5).min(rect.height() * 0.5);

    if corner_radius > 0.25 {
        let path = RoundedRect::from_rect(rect, corner_radius).to_path(0.1);
        if let Some(fill) = fill_rgba
            && fill[3] > 0
        {
            ctx.set_paint(rgba_to_color(fill));
            ctx.fill_path(&path);
        }
        if let Some((border, stroke_w)) = border_paint
            && border[3] > 0
        {
            ctx.set_paint(rgba_to_color(border));
            ctx.set_stroke(Stroke::new(stroke_w));
            ctx.stroke_path(&path);
        }
    } else {
        if let Some(fill) = fill_rgba
            && fill[3] > 0
        {
            ctx.set_paint(rgba_to_color(fill));
            ctx.fill_rect(&rect);
        }
        if let Some((border, stroke_w)) = border_paint
            && border[3] > 0
        {
            ctx.set_paint(rgba_to_color(border));
            ctx.set_stroke(Stroke::new(stroke_w));
            ctx.stroke_rect(&rect);
        }
    }

    let Some(raw_text) = text_to_paint else {
        return;
    };

    let display_text = truncate_node_text(raw_text);
    if display_text.is_empty() || rect.width() < 4.0 || rect.height() < 4.0 {
        return;
    }

    let border_inset = border_paint.map_or(0.0, |(_, w)| w * 0.5);
    let css_pad = if visual.padding.is_finite() && visual.padding > 0.0 {
        f64::from(visual.padding) * zoom_f64
    } else {
        0.0
    };
    let (role_pad_x, role_pad_y) = default_inner_padding(&node.role);
    let pad_x =
        (css_pad.max(f64::from(role_pad_x) * zoom_f64) + border_inset).min(rect.width() * 0.35);
    let pad_y =
        (css_pad.max(f64::from(role_pad_y) * zoom_f64) + border_inset).min(rect.height() * 0.35);
    let inner_w = (rect.width() - pad_x * 2.0).max(1.0) as f32;
    let base_font_size = visual
        .font_size
        .filter(|fs| fs.is_finite() && *fs > 0.0)
        .unwrap_or_else(|| default_role_font_size(&node.role));
    let font_size = (base_font_size * viewport.font_scale * zoom).clamp(6.0, 256.0);
    let text_color = apply_opacity(
        visual.color.unwrap_or_else(|| role_text_color(&node.role)),
        opacity,
    );
    let synthetic_bold = if visual.font_weight >= 600 {
        (0.55 * zoom).clamp(0.1, 8.0)
    } else {
        0.0
    };
    let underline = node.role == AriaRole::Link;

    if let Some(layout) = scratch.layout_cache.get_or_shape(
        &mut scratch.font_cx,
        &mut scratch.layout_cx,
        display_text,
        font_size,
        visual.font_weight,
        visual.text_align,
        Some(inner_w),
    ) {
        ctx.push_clip_rect(&clip_rect);
        draw_shaped_layout(
            ctx,
            &mut scratch.resources,
            &mut scratch.glyph_buf,
            &mut scratch.bold_glyph_buf,
            layout,
            (rect.x0 + pad_x) as f32,
            (rect.y0 + pad_y) as f32,
            text_color,
            synthetic_bold,
            underline,
        );
        ctx.pop_clip();
    }
}

fn draw_som_item_vector(
    ctx: &mut RenderContext,
    scratch: &mut VectorRenderScratch,
    item: &SetOfMarkItem,
    viewport_w: f64,
    viewport_h: f64,
) -> bool {
    let Some(rect) = sanitize_bounds(item.bounds, viewport_w, viewport_h) else {
        return false;
    };

    ctx.set_paint(rgba_to_color(SOM_TINT_RGBA));
    ctx.fill_rect(&rect);
    ctx.set_paint(rgba_to_color(SOM_ACCENT_RGBA));
    ctx.set_stroke(Stroke::new(2.0));
    ctx.stroke_rect(&rect);

    let label = item.mark_id.to_string();
    let badge_font_size = 11.0_f32;
    let Some(layout) = scratch.layout_cache.get_or_shape(
        &mut scratch.font_cx,
        &mut scratch.layout_cx,
        &label,
        badge_font_size,
        DEFAULT_FONT_WEIGHT,
        CssTextAlign::Left,
        None,
    ) else {
        return true;
    };

    let text_w = f64::from(layout.width()).max(f64::from(badge_font_size) * 0.6);
    let text_h = f64::from(layout.height()).max(f64::from(badge_font_size));
    let (pad_x, pad_y) = (4.0, 2.0);
    let badge_w = (text_w + pad_x * 2.0).min(viewport_w);
    let badge_h = (text_h + pad_y * 2.0).min(viewport_h);

    let bx0 = rect.x0.clamp(0.0, (viewport_w - badge_w).max(0.0));
    let by0 = rect.y0.clamp(0.0, (viewport_h - badge_h).max(0.0));
    let badge_rect = Rect::new(
        bx0,
        by0,
        (bx0 + badge_w).min(viewport_w),
        (by0 + badge_h).min(viewport_h),
    );
    let pill_radius = 3.5_f64
        .min(badge_rect.width() * 0.5)
        .min(badge_rect.height() * 0.5);

    ctx.set_paint(rgba_to_color(SOM_ACCENT_RGBA));
    if pill_radius > 0.25 {
        let pill = RoundedRect::from_rect(badge_rect, pill_radius).to_path(0.1);
        ctx.fill_path(&pill);
    } else {
        ctx.fill_rect(&badge_rect);
    }

    ctx.push_clip_rect(&badge_rect);
    draw_shaped_layout(
        ctx,
        &mut scratch.resources,
        &mut scratch.glyph_buf,
        &mut scratch.bold_glyph_buf,
        layout,
        (badge_rect.x0 + pad_x) as f32,
        (badge_rect.y0 + pad_y) as f32,
        WHITE_RGBA,
        0.0,
        false,
    );
    ctx.pop_clip();

    true
}

#[cfg(test)]
pub(super) fn test_scratch_stats() -> (Option<(u16, u16)>, usize) {
    VECTOR_RENDER_SCRATCH.with(|cell| {
        let scratch = cell.borrow();
        let dims = scratch.render_ctx.as_ref().map(|c| (c.width(), c.height()));
        (dims, scratch.layout_cache.len())
    })
}

#[cfg(test)]
pub(super) fn test_pixmap_dims() -> Option<(u16, u16)> {
    VECTOR_RENDER_SCRATCH.with(|cell| {
        let scratch = cell.borrow();
        scratch.pixmap.as_ref().map(|p| (p.width(), p.height()))
    })
}

#[cfg(test)]
pub(super) fn test_with_borrowed_scratch<F: FnOnce()>(f: F) {
    VECTOR_RENDER_SCRATCH.with(|cell| {
        let _guard = cell.borrow_mut();
        f();
    });
}
