//! `anyrender::PaintScene` glyph-run and Set-of-Mark badge painting helpers extracted from
//! [`super::vector`] to keep every production module strictly under 1,000 lines.

use anyrender::{AntiAliasing, Glyph, PaintScene};
use parley::{Layout, PositionedLayoutItem};
use vello_cpu::kurbo::{Affine, Rect, RoundedRect, Stroke, Vec2};
use vello_cpu::peniko::Fill;

use crate::backend::SetOfMarkItem;
use crate::dom::CssTextAlign;

use super::vector::{
    DEFAULT_FONT_WEIGHT, SOM_ACCENT_RGBA, SOM_TINT_RGBA, VectorRenderScratch, WHITE_RGBA,
    rgba_to_color, sanitize_bounds,
};

/// Draws every glyph run in `layout` translated by `(origin_x, origin_y)` with `color`, reusing
/// `glyph_buf` and `bold_glyph_buf` across runs and frames.
#[allow(clippy::too_many_arguments)]
pub(super) fn draw_shaped_layout<S: PaintScene>(
    scene: &mut S,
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
    let paint_color = rgba_to_color(color);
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
            scene.draw_glyphs(
                run.font(),
                run.font_size(),
                true,
                &[],
                Vec2::ZERO,
                Fill::NonZero,
                paint_color,
                1.0,
                Affine::IDENTITY,
                None,
                glyph_buf.iter().copied(),
                AntiAliasing::Enabled,
            );
            if synthetic_bold_offset_px > 0.0 {
                bold_glyph_buf.clear();
                bold_glyph_buf.extend(glyph_buf.iter().map(|g| Glyph {
                    id: g.id,
                    x: g.x + synthetic_bold_offset_px,
                    y: g.y,
                }));
                scene.draw_glyphs(
                    run.font(),
                    run.font_size(),
                    true,
                    &[],
                    Vec2::ZERO,
                    Fill::NonZero,
                    paint_color,
                    1.0,
                    Affine::IDENTITY,
                    None,
                    bold_glyph_buf.iter().copied(),
                    AntiAliasing::Enabled,
                );
            }
            if underline && pen_x > run_start_x {
                let fs = f64::from(run.font_size());
                let thickness = (fs * 0.075).clamp(1.0, 2.0);
                let underline_y = f64::from(baseline_y) + (fs * 0.14).max(1.5);
                scene.fill(
                    Fill::NonZero,
                    Affine::IDENTITY,
                    paint_color,
                    None,
                    &Rect::new(
                        f64::from(run_start_x),
                        underline_y,
                        f64::from(pen_x),
                        underline_y + thickness,
                    ),
                    AntiAliasing::Enabled,
                );
            }
        }
    }
}

/// Paints a single Set-of-Mark bounding box highlight and numeric badge pill onto `scene`.
pub(super) fn draw_som_item_scene<S: PaintScene>(
    scene: &mut S,
    scratch: &mut VectorRenderScratch,
    item: &SetOfMarkItem,
    viewport_w: f64,
    viewport_h: f64,
) -> bool {
    let Some(rect) = sanitize_bounds(item.bounds, viewport_w, viewport_h) else {
        return false;
    };

    scene.fill(
        Fill::NonZero,
        Affine::IDENTITY,
        rgba_to_color(SOM_TINT_RGBA),
        None,
        &rect,
        AntiAliasing::Enabled,
    );
    scene.stroke(
        &Stroke::new(2.0),
        Affine::IDENTITY,
        rgba_to_color(SOM_ACCENT_RGBA),
        None,
        &rect,
        AntiAliasing::Enabled,
    );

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

    if pill_radius > 0.25 {
        let pill = RoundedRect::from_rect(badge_rect, pill_radius);
        scene.fill(
            Fill::NonZero,
            Affine::IDENTITY,
            rgba_to_color(SOM_ACCENT_RGBA),
            None,
            &pill,
            AntiAliasing::Enabled,
        );
    } else {
        scene.fill(
            Fill::NonZero,
            Affine::IDENTITY,
            rgba_to_color(SOM_ACCENT_RGBA),
            None,
            &badge_rect,
            AntiAliasing::Enabled,
        );
    }

    scene.push_clip_layer(Fill::NonZero, Affine::IDENTITY, &badge_rect);
    draw_shaped_layout(
        scene,
        &mut scratch.glyph_buf,
        &mut scratch.bold_glyph_buf,
        layout,
        (badge_rect.x0 + pad_x) as f32,
        (badge_rect.y0 + pad_y) as f32,
        WHITE_RGBA,
        0.0,
        false,
    );
    scene.pop_layer();

    true
}
