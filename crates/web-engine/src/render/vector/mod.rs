//! Pure-Rust anti-aliased vector and shaped text scene recorder powered by `anyrender 0.15.1`,
//! `anyrender_vello_cpu 0.19.0` (`vello_cpu 0.4.0`), and `parley 0.13.0` with an embedded
//! permissive sans-serif TTF font (`LiberationSans-Regular.ttf`, SIL OFL 1.1).
//!
//! Operates strictly in-memory with `system_fonts = false` (zero filesystem or Fontconfig calls)
//! and deterministic single-threaded rasterization. The shared [`paint_scene_vector`] routine
//! records semantic node geometry, clips, glyph runs, and Set-of-Mark overlays once against any
//! [`anyrender::PaintScene`], serving both the CPU (`anyrender_vello_cpu`) and optional GPU
//! (`anyrender_vello` + `vello 0.12.0`) backends.

mod analysis;
mod node_paint;
mod scratch;

use anyrender::{AntiAliasing, ImageRenderer, PaintScene};
use vello_cpu::kurbo::{Affine, Rect};
use vello_cpu::peniko::Fill;

use crate::backend::SetOfMarkOverlay;
pub(super) use crate::dom::DEFAULT_FONT_WEIGHT;
use crate::layout::LayoutViewport;
use crate::semantic::{BoundingBox, SemanticGraph, SemanticNode};

use super::vector_paint::draw_som_item_scene;

use analysis::select_node_display_text;
use node_paint::{draw_semantic_node_scene, project_visible_bounds};
pub(super) use node_paint::{rgba_to_color, sanitize_bounds};
pub(super) use scratch::VectorRenderScratch;
use scratch::with_vector_render_scratch;
#[cfg(test)]
pub(super) use scratch::{test_pixmap_dims, test_scratch_stats, test_with_borrowed_scratch};

/// Default light canvas background color (`#F8FAFC`).
pub(super) const CANVAS_BG_RGBA: [u8; 4] = [248, 250, 252, 255];
/// High-contrast crimson Set-of-Mark accent color (`#DC2626`).
pub(super) const SOM_ACCENT_RGBA: [u8; 4] = [220, 38, 38, 255];
/// Subtle translucent crimson fill for Set-of-Mark regions.
pub(super) const SOM_TINT_RGBA: [u8; 4] = [239, 68, 68, 36];
/// Pure white ink for Set-of-Mark badge digits.
pub(super) const WHITE_RGBA: [u8; 4] = [255, 255, 255, 255];

/// Records `graph` and optional Set-of-Mark `som` overlay into any [`anyrender::PaintScene`]
/// (CPU `anyrender_vello_cpu`, GPU `anyrender_vello`, or an `anyrender::Scene` recording).
///
/// Returns `(width, height, som_marker_count)`.
#[allow(clippy::too_many_arguments)]
pub fn paint_scene_vector<S: PaintScene>(
    scene: &mut S,
    max_dimension: u32,
    graph: &SemanticGraph,
    som: Option<&SetOfMarkOverlay>,
    viewport: LayoutViewport,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
) -> (u32, u32, usize) {
    with_vector_render_scratch(|scratch| {
        paint_scene_vector_with_scratch(
            scene,
            max_dimension,
            graph,
            som,
            viewport,
            scroll_x,
            scroll_y,
            viewport_zoom,
            scratch,
        )
    })
}

/// Rasterizes `graph` and optional Set-of-Mark `som` overlay directly into `out_rgba` via
/// `anyrender_vello_cpu 0.19.0`, reusing `out_rgba`'s heap allocation whenever its capacity
/// covers `width * height * 4` bytes.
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
    with_vector_render_scratch(|scratch| {
        rasterize_rgba_vector_with_scratch_into(
            max_dimension,
            graph,
            som,
            viewport,
            scroll_x,
            scroll_y,
            viewport_zoom,
            scratch,
            out_rgba,
        )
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

    let mut renderer = scratch.take_or_create_cpu_renderer(width_u16, height_u16);
    let mut som_marker_count = 0usize;
    out_rgba.clear();
    renderer.render_to_vec(
        |painter| {
            let (_, _, count) = paint_scene_vector_with_scratch(
                painter,
                max_dimension,
                graph,
                som,
                viewport,
                scroll_x,
                scroll_y,
                viewport_zoom,
                scratch,
            );
            som_marker_count = count;
        },
        out_rgba,
    );
    unpremultiply_rgba8_in_place(out_rgba);
    scratch.restore_cpu_renderer(renderer, width_u16, height_u16);

    (
        u32::from(width_u16),
        u32::from(height_u16),
        som_marker_count,
    )
}

#[allow(clippy::too_many_arguments)]
fn paint_scene_vector_with_scratch<S: PaintScene>(
    scene: &mut S,
    max_dimension: u32,
    graph: &SemanticGraph,
    som: Option<&SetOfMarkOverlay>,
    viewport: LayoutViewport,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
    scratch: &mut VectorRenderScratch,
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

    // Clear framebuffer with deterministic light background.
    scene.fill(
        Fill::NonZero,
        Affine::IDENTITY,
        rgba_to_color(CANVAS_BG_RGBA),
        None,
        &Rect::new(0.0, 0.0, viewport_w, viewport_h),
        AntiAliasing::Enabled,
    );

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
        draw_semantic_node_scene(
            scene,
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
            if draw_som_item_scene(scene, scratch, item, viewport_w, viewport_h) {
                som_marker_count += 1;
            }
        }
    }

    (
        u32::from(width_u16),
        u32::from(height_u16),
        som_marker_count,
    )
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
