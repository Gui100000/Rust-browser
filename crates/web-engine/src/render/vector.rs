//! Pure-Rust anti-aliased vector and shaped text rasterizer powered by `vello_cpu` and `parley`
//! with an embedded permissive sans-serif TTF font (`LiberationSans-Regular.ttf`, SIL OFL 1.1).
//!
//! Operates strictly in-memory with `system_fonts = false` (zero filesystem or Fontconfig calls)
//! and deterministic single-threaded rasterization.

use std::cell::RefCell;
use std::collections::HashSet;
use std::sync::Arc;

use parley::fontique::{Collection, CollectionOptions, SourceCache};
use parley::{
    Alignment, AlignmentOptions, FontContext, FontFamily, FontFamilyName, FontWeight,
    GenericFamily, Layout, LayoutContext, LineHeight, PositionedLayoutItem, StyleProperty,
};
use vello_cpu::color::{AlphaColor, Srgb};
use vello_cpu::kurbo::{Rect, RoundedRect, Shape, Stroke};
use vello_cpu::peniko::{Blob, ImageAlphaType};
use vello_cpu::{Glyph, Pixmap, RenderContext, Resources};

use crate::backend::{SetOfMarkItem, SetOfMarkOverlay};
use crate::dom::{CssTextAlign, DEFAULT_FONT_WEIGHT, NodeVisualStyle};
use crate::layout::LayoutViewport;
use crate::semantic::{AriaRole, BoundingBox, NodeId, SemanticGraph, SemanticNode};

use super::role_palette;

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

/// Maximum character count shaped per single semantic node to keep frame rendering bounded on
/// extreme or adversarial documents.
const MAX_NODE_TEXT_CHARS: usize = 512;

thread_local! {
    static TEXT_SHAPING_CACHE: RefCell<(FontContext, LayoutContext<()>)> =
        RefCell::new((create_embedded_font_context(), LayoutContext::new()));
}

/// Rasterizes `graph` and optional Set-of-Mark `som` overlay into a bounded RGBA8 buffer using
/// Pure-Rust `vello_cpu` anti-aliased vector shapes and `parley` shaped text.
pub(super) fn rasterize_rgba_vector(
    max_dimension: u32,
    graph: &SemanticGraph,
    som: Option<&SetOfMarkOverlay>,
    viewport: LayoutViewport,
) -> (u32, u32, Vec<u8>, usize) {
    TEXT_SHAPING_CACHE.with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            let (font_cx, layout_cx) = &mut *guard;
            rasterize_rgba_vector_with_contexts(
                max_dimension,
                graph,
                som,
                viewport,
                font_cx,
                layout_cx,
            )
        } else {
            let mut font_cx = create_embedded_font_context();
            let mut layout_cx: LayoutContext<()> = LayoutContext::new();
            rasterize_rgba_vector_with_contexts(
                max_dimension,
                graph,
                som,
                viewport,
                &mut font_cx,
                &mut layout_cx,
            )
        }
    })
}

fn rasterize_rgba_vector_with_contexts(
    max_dimension: u32,
    graph: &SemanticGraph,
    som: Option<&SetOfMarkOverlay>,
    viewport: LayoutViewport,
    font_cx: &mut FontContext,
    layout_cx: &mut LayoutContext<()>,
) -> (u32, u32, Vec<u8>, usize) {
    let sanitized = viewport.sanitized();
    let width = sanitized.width.clamp(1, max_dimension);
    let height = sanitized.height.clamp(1, max_dimension);
    let width_u16 = u16::try_from(width).unwrap_or(u16::MAX);
    let height_u16 = u16::try_from(height).unwrap_or(u16::MAX);
    let viewport_w = f64::from(width_u16);
    let viewport_h = f64::from(height_u16);

    let mut ctx = RenderContext::new(width_u16, height_u16);
    let mut resources = Resources::new();

    // Clear framebuffer with deterministic light background.
    ctx.set_paint(rgba_to_color(CANVAS_BG_RGBA));
    ctx.fill_rect(&Rect::new(0.0, 0.0, viewport_w, viewport_h));

    // Draw semantic nodes in deterministic NodeId order.
    for node in graph.nodes.values() {
        let visual = graph.visual_style(node.id).copied().unwrap_or_default();
        let paint_text = should_paint_node_text(graph, node);
        draw_semantic_node_vector(
            &mut ctx,
            &mut resources,
            font_cx,
            layout_cx,
            node,
            &visual,
            paint_text,
            sanitized,
            viewport_w,
            viewport_h,
        );
    }

    // Draw optional Set-of-Mark overlays on top of semantic nodes and text.
    let mut som_marker_count = 0usize;
    if let Some(overlay) = som {
        for item in &overlay.items {
            if draw_som_item_vector(
                &mut ctx,
                &mut resources,
                font_cx,
                layout_cx,
                item,
                viewport_w,
                viewport_h,
            ) {
                som_marker_count += 1;
            }
        }
    }

    ctx.flush();
    let mut pixmap = Pixmap::new(width_u16, height_u16);
    ctx.render(&mut pixmap, &mut resources);
    let rgba = pixmap.take_rgba8(ImageAlphaType::Alpha);

    (
        u32::from(width_u16),
        u32::from(height_u16),
        rgba,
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

/// Maps [`CssTextAlign`] to Parley [`Alignment`].
#[inline]
const fn map_text_align(align: CssTextAlign) -> Alignment {
    match align {
        CssTextAlign::Left => Alignment::Start,
        CssTextAlign::Center => Alignment::Center,
        CssTextAlign::Right => Alignment::End,
    }
}

/// Sanitizes a [`BoundingBox`] and clips it to `[0, viewport_w] x [0, viewport_h]`.
///
/// Rejects non-finite or non-positive coordinates before any `vello_cpu` draw calls.
fn sanitize_bounds(bounds: BoundingBox, viewport_w: f64, viewport_h: f64) -> Option<Rect> {
    if !bounds.x.is_finite()
        || !bounds.y.is_finite()
        || !bounds.width.is_finite()
        || !bounds.height.is_finite()
        || bounds.width <= 0.0
        || bounds.height <= 0.0
    {
        return None;
    }

    let x0 = f64::from(bounds.x).clamp(0.0, viewport_w);
    let y0 = f64::from(bounds.y).clamp(0.0, viewport_h);
    let x1 = (f64::from(bounds.x) + f64::from(bounds.width)).clamp(0.0, viewport_w);
    let y1 = (f64::from(bounds.y) + f64::from(bounds.height)).clamp(0.0, viewport_h);

    if x1 <= x0 || y1 <= y0 {
        return None;
    }
    Some(Rect::new(x0, y0, x1, y1))
}

/// Returns the base logical CSS font size in pixels for a semantic node's [`AriaRole`].
const fn role_base_font_size(role: &AriaRole) -> f32 {
    match role {
        AriaRole::Heading => 20.0,
        AriaRole::CodeBlock => 12.5,
        AriaRole::Button | AriaRole::Tab | AriaRole::Link => 13.5,
        AriaRole::TextBox | AriaRole::ComboBox => 13.0,
        _ => 14.0,
    }
}

/// Returns high-contrast foreground text ink color for a semantic node's [`AriaRole`].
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

/// Returns the logical CSS corner radius for a semantic node's vector box.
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

/// Returns `true` if `root` has at least one non-hidden descendant semantic node with non-empty
/// visible text. Uses an iterative traversal with a visited set to stay safe on cyclic graphs.
fn has_visible_text_descendant(graph: &SemanticGraph, root: &SemanticNode) -> bool {
    let mut visited = HashSet::new();
    visited.insert(root.id);
    let mut stack: Vec<NodeId> = root.children.clone();
    while let Some(child_id) = stack.pop() {
        if !visited.insert(child_id) {
            continue;
        }
        let Some(child) = graph.nodes.get(&child_id) else {
            continue;
        };
        if child.is_hidden() {
            continue;
        }
        if !child.text.trim().is_empty() {
            return true;
        }
        stack.extend(child.children.iter().copied());
    }
    false
}

/// Decides whether `node.text` should be painted onto the canvas.
///
/// - Never paints `AriaRole::Document` (which stores the HTML `<title>` over `(0, 0)`).
/// - Always allows `AriaRole::CodeBlock` and leaf nodes (`node.children.is_empty()`).
/// - Skips aggregated container text when a visible descendant semantic node already carries text,
///   avoiding duplicate parent + child text overpainting while keeping `SemanticGraph` intact.
fn should_paint_node_text(graph: &SemanticGraph, node: &SemanticNode) -> bool {
    if node.role == AriaRole::Document {
        return false;
    }
    if node.role == AriaRole::CodeBlock || node.children.is_empty() {
        return true;
    }
    !has_visible_text_descendant(graph, node)
}

/// Truncates `text` cleanly at a UTF-8 character boundary to at most `MAX_NODE_TEXT_CHARS`.
fn truncate_display_text(text: &str) -> &str {
    let trimmed = text.trim();
    match trimmed.char_indices().nth(MAX_NODE_TEXT_CHARS) {
        Some((byte_idx, _)) => &trimmed[..byte_idx],
        None => trimmed,
    }
}

/// Shapes `text` into a Parley [`Layout`] using the embedded sans-serif font, applying CSS
/// `font-size`, `font-weight`, and `text-align`.
fn shape_text(
    font_cx: &mut FontContext,
    layout_cx: &mut LayoutContext<()>,
    text: &str,
    font_size: f32,
    font_weight: u16,
    text_align: CssTextAlign,
    max_advance: Option<f32>,
) -> Layout<()> {
    let mut builder = layout_cx.ranged_builder(font_cx, text, 1.0, true);
    builder.push_default(StyleProperty::FontSize(font_size));
    builder.push_default(StyleProperty::FontWeight(FontWeight::new(f32::from(
        font_weight.clamp(100, 900),
    ))));
    builder.push_default(StyleProperty::FontFamily(FontFamily::Single(
        FontFamilyName::Generic(GenericFamily::SansSerif),
    )));
    builder.push_default(StyleProperty::LineHeight(LineHeight::FontSizeRelative(1.2)));
    let mut layout = builder.build(text);
    layout.set_alignment(map_text_align(text_align), AlignmentOptions::default());
    layout.break_all_lines(max_advance);
    layout
}

/// Draws every glyph run in `layout` translated by `(origin_x, origin_y)` with `color`.
///
/// When `synthetic_bold_offset_px > 0.0`, renders a slight horizontal emboldening pass so
/// `font-weight: bold` (`>= 600`) remains visually distinct with the single embedded regular TTF.
fn draw_shaped_layout(
    ctx: &mut RenderContext,
    resources: &mut Resources,
    layout: &Layout<()>,
    origin_x: f32,
    origin_y: f32,
    color: [u8; 4],
    synthetic_bold_offset_px: f32,
) {
    if color[3] == 0 {
        return;
    }
    ctx.set_paint(rgba_to_color(color));
    for line in layout.lines() {
        for item in line.items() {
            if let PositionedLayoutItem::GlyphRun(glyph_run) = item {
                let run = glyph_run.run();
                let mut pen_x = origin_x + glyph_run.offset();
                let baseline_y = origin_y + glyph_run.baseline();
                let glyphs: Vec<Glyph> = glyph_run
                    .glyphs()
                    .map(|g| {
                        let gx = pen_x + g.x;
                        let gy = baseline_y - g.y;
                        pen_x += g.advance;
                        Glyph {
                            id: g.id,
                            x: gx,
                            y: gy,
                        }
                    })
                    .collect();
                if !glyphs.is_empty() {
                    if synthetic_bold_offset_px > 0.0 {
                        let shifted: Vec<Glyph> = glyphs
                            .iter()
                            .map(|g| Glyph {
                                id: g.id,
                                x: g.x + synthetic_bold_offset_px,
                                y: g.y,
                            })
                            .collect();
                        let _ = ctx
                            .glyph_run(resources, run.font())
                            .font_size(run.font_size())
                            .hint(true)
                            .fill_glyphs(glyphs.into_iter());
                        let _ = ctx
                            .glyph_run(resources, run.font())
                            .font_size(run.font_size())
                            .hint(true)
                            .fill_glyphs(shifted.into_iter());
                    } else {
                        let _ = ctx
                            .glyph_run(resources, run.font())
                            .font_size(run.font_size())
                            .hint(true)
                            .fill_glyphs(glyphs.into_iter());
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_semantic_node_vector(
    ctx: &mut RenderContext,
    resources: &mut Resources,
    font_cx: &mut FontContext,
    layout_cx: &mut LayoutContext<()>,
    node: &SemanticNode,
    visual: &NodeVisualStyle,
    paint_text: bool,
    viewport: LayoutViewport,
    viewport_w: f64,
    viewport_h: f64,
) {
    if node.is_hidden() {
        return;
    }
    let opacity = if visual.opacity.is_finite() {
        visual.opacity.clamp(0.0, 1.0)
    } else {
        1.0
    };
    if opacity <= 0.0 {
        return;
    }
    let Some(bounds) = node.bounds else {
        return;
    };
    let Some(rect) = sanitize_bounds(bounds, viewport_w, viewport_h) else {
        return;
    };

    let (role_fill, role_border) = role_palette(&node.role);
    let explicit_box = visual.has_explicit_box_paint();

    let fill_rgba = if let Some(bg) = visual.background_color {
        Some(apply_opacity(bg, opacity))
    } else if !explicit_box {
        Some(apply_opacity(role_fill, opacity))
    } else {
        None
    };

    let border_paint = if visual.border_width.is_finite() && visual.border_width > 0.0 {
        let stroke_w = f64::from(visual.border_width).clamp(0.5, 128.0);
        let color = visual.border_color.or(visual.color).unwrap_or(role_border);
        Some((apply_opacity(color, opacity), stroke_w))
    } else if let Some(bc) = visual.border_color {
        Some((apply_opacity(bc, opacity), 1.0))
    } else if !explicit_box {
        Some((apply_opacity(role_border, opacity), 1.0))
    } else {
        None
    };

    let raw_radius = if visual.border_radius.is_finite() && visual.border_radius > 0.0 {
        f64::from(visual.border_radius)
    } else if !explicit_box {
        role_corner_radius(&node.role)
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

    if !paint_text {
        return;
    }

    let display_text = truncate_display_text(&node.text);
    if display_text.is_empty() || rect.width() < 4.0 || rect.height() < 4.0 {
        return;
    }

    let border_inset = border_paint.map_or(0.0, |(_, w)| w * 0.5);
    let pad_x = (4.0 + border_inset).min(rect.width() * 0.25);
    let pad_y = (2.0 + border_inset).min(rect.height() * 0.25);
    let inner_w = (rect.width() - pad_x * 2.0).max(1.0) as f32;
    let base_font_size = visual
        .font_size
        .filter(|fs| fs.is_finite() && *fs > 0.0)
        .unwrap_or_else(|| role_base_font_size(&node.role));
    let font_size = (base_font_size * viewport.font_scale).clamp(6.0, 256.0);
    let text_color = apply_opacity(
        visual.color.unwrap_or_else(|| role_text_color(&node.role)),
        opacity,
    );
    let synthetic_bold = if visual.font_weight >= 600 { 0.55 } else { 0.0 };

    let layout = shape_text(
        font_cx,
        layout_cx,
        display_text,
        font_size,
        visual.font_weight,
        visual.text_align,
        Some(inner_w),
    );
    ctx.push_clip_rect(&rect);
    draw_shaped_layout(
        ctx,
        resources,
        &layout,
        (rect.x0 + pad_x) as f32,
        (rect.y0 + pad_y) as f32,
        text_color,
        synthetic_bold,
    );
    ctx.pop_clip();
}

#[allow(clippy::too_many_arguments)]
fn draw_som_item_vector(
    ctx: &mut RenderContext,
    resources: &mut Resources,
    font_cx: &mut FontContext,
    layout_cx: &mut LayoutContext<()>,
    item: &SetOfMarkItem,
    viewport_w: f64,
    viewport_h: f64,
) -> bool {
    let Some(rect) = sanitize_bounds(item.bounds, viewport_w, viewport_h) else {
        return false;
    };

    // Subtle translucent crimson tint + anti-aliased high-contrast Set-of-Mark bounding box.
    ctx.set_paint(rgba_to_color(SOM_TINT_RGBA));
    ctx.fill_rect(&rect);
    ctx.set_paint(rgba_to_color(SOM_ACCENT_RGBA));
    ctx.set_stroke(Stroke::new(2.0));
    ctx.stroke_rect(&rect);

    // Anti-aliased Set-of-Mark numeric pill badge in logical CSS pixels.
    let label = item.mark_id.to_string();
    let badge_font_size = 11.0_f32;
    let layout = shape_text(
        font_cx,
        layout_cx,
        &label,
        badge_font_size,
        DEFAULT_FONT_WEIGHT,
        CssTextAlign::Left,
        None,
    );

    let text_w = f64::from(layout.width()).max(f64::from(badge_font_size) * 0.6);
    let text_h = f64::from(layout.height()).max(f64::from(badge_font_size));
    let pad_x = 4.0;
    let pad_y = 2.0;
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
        resources,
        &layout,
        (badge_rect.x0 + pad_x) as f32,
        (badge_rect.y0 + pad_y) as f32,
        WHITE_RGBA,
        0.0,
    );
    ctx.pop_clip();

    true
}
