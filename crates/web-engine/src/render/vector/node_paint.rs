//! Semantic node box/border/text painting, color conversion, bounds projection, and role styling
//! helpers for [`anyrender::PaintScene`] recording.

use anyrender::{AntiAliasing, PaintScene};
use vello_cpu::color::{AlphaColor, Srgb};
use vello_cpu::kurbo::{Affine, Rect, RoundedRect, Stroke};
use vello_cpu::peniko::Fill;

use crate::dom::NodeVisualStyle;
use crate::layout::LayoutViewport;
use crate::render::role_palette;
use crate::render::vector_paint::draw_shaped_layout;
use crate::semantic::{AriaRole, BoundingBox, SemanticNode};
use crate::style_rules::{default_inner_padding, default_role_font_size, truncate_node_text};

use super::scratch::VectorRenderScratch;

/// Converts an `[r, g, b, a]` tuple into a `vello_cpu` sRGB color.
#[inline]
pub(in crate::render) fn rgba_to_color(rgba: [u8; 4]) -> AlphaColor<Srgb> {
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
pub(super) fn project_visible_bounds(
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
pub(in crate::render) fn sanitize_bounds(
    bounds: BoundingBox,
    viewport_w: f64,
    viewport_h: f64,
) -> Option<Rect> {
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

/// Paints a single semantic node's background box, border, and shaped display text onto `scene`.
#[allow(clippy::too_many_arguments)]
pub(super) fn draw_semantic_node_scene<S: PaintScene>(
    scene: &mut S,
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
        let rrect = RoundedRect::from_rect(rect, corner_radius);
        if let Some(fill) = fill_rgba
            && fill[3] > 0
        {
            scene.fill(
                Fill::NonZero,
                Affine::IDENTITY,
                rgba_to_color(fill),
                None,
                &rrect,
                AntiAliasing::Enabled,
            );
        }
        if let Some((border, stroke_w)) = border_paint
            && border[3] > 0
        {
            scene.stroke(
                &Stroke::new(stroke_w),
                Affine::IDENTITY,
                rgba_to_color(border),
                None,
                &rrect,
                AntiAliasing::Enabled,
            );
        }
    } else {
        if let Some(fill) = fill_rgba
            && fill[3] > 0
        {
            scene.fill(
                Fill::NonZero,
                Affine::IDENTITY,
                rgba_to_color(fill),
                None,
                &rect,
                AntiAliasing::Enabled,
            );
        }
        if let Some((border, stroke_w)) = border_paint
            && border[3] > 0
        {
            scene.stroke(
                &Stroke::new(stroke_w),
                Affine::IDENTITY,
                rgba_to_color(border),
                None,
                &rect,
                AntiAliasing::Enabled,
            );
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
        scene.push_clip_layer(Fill::NonZero, Affine::IDENTITY, &clip_rect);
        draw_shaped_layout(
            scene,
            &mut scratch.glyph_buf,
            &mut scratch.bold_glyph_buf,
            layout,
            (rect.x0 + pad_x) as f32,
            (rect.y0 + pad_y) as f32,
            text_color,
            synthetic_bold,
            underline,
        );
        scene.pop_layer();
    }
}
