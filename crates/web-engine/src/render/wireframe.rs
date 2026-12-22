//! Zero-dependency wireframe RGBA8 software rasterizer fallback for `--no-default-features`
//! minimal and mobile builds.

use crate::backend::{SetOfMarkItem, SetOfMarkOverlay};
use crate::layout::LayoutViewport;
use crate::semantic::{BoundingBox, SemanticGraph, SemanticNode};

use super::role_palette;

/// Rasterizes `graph` and optional Set-of-Mark `som` overlay directly into `out_rgba` using the
/// zero-dependency wireframe canvas, reusing `out_rgba`'s allocation whenever its capacity suffices.
#[allow(clippy::too_many_arguments)]
pub(super) fn rasterize_rgba_wireframe_into(
    max_dimension: u32,
    graph: &SemanticGraph,
    som: Option<&SetOfMarkOverlay>,
    viewport: LayoutViewport,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
    out_rgba: &mut Vec<u8>,
) -> (u32, u32, usize) {
    let sanitized = viewport.sanitized();
    let width = sanitized.width.clamp(1, max_dimension);
    let height = sanitized.height.clamp(1, max_dimension);
    let sx = if scroll_x.is_finite() { scroll_x } else { 0.0 };
    let sy = if scroll_y.is_finite() { scroll_y } else { 0.0 };
    let zoom = if viewport_zoom.is_finite() && viewport_zoom > 0.0 {
        viewport_zoom
    } else {
        1.0
    };

    let mut canvas = RgbaCanvas::new_in(width, height, [248, 250, 252, 255], out_rgba);

    // Draw semantic nodes in deterministic NodeId order.
    for node in graph.nodes.values() {
        draw_semantic_node(&mut canvas, node, sx, sy, zoom);
    }

    // Draw optional Set-of-Mark overlays on top of semantic boxes.
    let mut som_marker_count = 0usize;
    if let Some(overlay) = som {
        for item in &overlay.items {
            if draw_som_item(&mut canvas, item) {
                som_marker_count += 1;
            }
        }
    }

    (width, height, som_marker_count)
}

/// Canvas-clipped pixel bounds paired with edge-clipping flags so borders on off-screen edges
/// are omitted instead of painting phantom strokes along viewport boundaries.
#[derive(Debug, Clone, Copy)]
struct ClippedBounds {
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
    clipped_left: bool,
    clipped_top: bool,
    clipped_right: bool,
    clipped_bottom: bool,
}

/// Bounded RGBA8 pixel framebuffer for Pure-Rust 2D rasterization borrowing a reusable buffer.
struct RgbaCanvas<'a> {
    width: u32,
    height: u32,
    pixels: &'a mut Vec<u8>,
}

impl<'a> RgbaCanvas<'a> {
    fn new_in(width: u32, height: u32, clear: [u8; 4], pixels: &'a mut Vec<u8>) -> Self {
        let pixel_count = (width as usize).saturating_mul(height as usize);
        let byte_len = pixel_count.saturating_mul(4);
        pixels.clear();
        pixels.resize(byte_len, 0);
        for px in pixels.as_chunks_mut::<4>().0 {
            *px = clear;
        }
        Self {
            width,
            height,
            pixels,
        }
    }

    /// Clips a [`BoundingBox`] to canvas pixel bounds `(x0, y0, x1, y1)` where `x0 < x1` and
    /// `y0 < y1`, recording which edges were clipped by canvas boundaries.
    fn clip_bounds(&self, bounds: BoundingBox) -> Option<ClippedBounds> {
        if !bounds.x.is_finite()
            || !bounds.y.is_finite()
            || !bounds.width.is_finite()
            || !bounds.height.is_finite()
            || bounds.width <= 0.0
            || bounds.height <= 0.0
        {
            return None;
        }
        let max_w = self.width as f32;
        let max_h = self.height as f32;
        let raw_x0 = bounds.x;
        let raw_y0 = bounds.y;
        let raw_x1 = bounds.x + bounds.width;
        let raw_y1 = bounds.y + bounds.height;
        if !raw_x1.is_finite() || !raw_y1.is_finite() {
            return None;
        }
        let x0_f = raw_x0.clamp(0.0, max_w);
        let y0_f = raw_y0.clamp(0.0, max_h);
        let x1_f = raw_x1.clamp(0.0, max_w);
        let y1_f = raw_y1.clamp(0.0, max_h);

        let x0 = (x0_f.floor() as u32).min(self.width);
        let y0 = (y0_f.floor() as u32).min(self.height);
        let x1 = (x1_f.ceil() as u32).min(self.width);
        let y1 = (y1_f.ceil() as u32).min(self.height);

        if x1 <= x0 || y1 <= y0 {
            return None;
        }
        Some(ClippedBounds {
            x0,
            y0,
            x1,
            y1,
            clipped_left: raw_x0 < 0.0,
            clipped_top: raw_y0 < 0.0,
            clipped_right: raw_x1 > max_w,
            clipped_bottom: raw_y1 > max_h,
        })
    }

    #[inline]
    fn blend_pixel(&mut self, x: u32, y: u32, rgba: [u8; 4]) {
        if x >= self.width || y >= self.height {
            return;
        }
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        let alpha = u16::from(rgba[3]);
        if alpha == 0 {
            return;
        }
        if alpha == 255 {
            self.pixels[idx..idx + 4].copy_from_slice(&rgba);
            return;
        }
        let inv = 255 - alpha;
        for channel in 0..3 {
            let src = u16::from(rgba[channel]);
            let dst = u16::from(self.pixels[idx + channel]);
            self.pixels[idx + channel] = ((src * alpha + dst * inv + 127) / 255) as u8;
        }
        self.pixels[idx + 3] = 255;
    }

    fn fill_rect(&mut self, x0: u32, y0: u32, x1: u32, y1: u32, rgba: [u8; 4]) {
        let x0 = x0.min(self.width);
        let y0 = y0.min(self.height);
        let x1 = x1.min(self.width);
        let y1 = y1.min(self.height);
        for y in y0..y1 {
            for x in x0..x1 {
                self.blend_pixel(x, y, rgba);
            }
        }
    }

    fn stroke_rect(&mut self, x0: u32, y0: u32, x1: u32, y1: u32, thickness: u32, rgba: [u8; 4]) {
        self.stroke_rect_edges(
            ClippedBounds {
                x0,
                y0,
                x1,
                y1,
                clipped_left: false,
                clipped_top: false,
                clipped_right: false,
                clipped_bottom: false,
            },
            thickness,
            rgba,
        );
    }

    fn stroke_rect_edges(&mut self, bounds: ClippedBounds, thickness: u32, rgba: [u8; 4]) {
        let ClippedBounds {
            x0,
            y0,
            x1,
            y1,
            clipped_left,
            clipped_top,
            clipped_right,
            clipped_bottom,
        } = bounds;
        if x1 <= x0 || y1 <= y0 || thickness == 0 {
            return;
        }
        let t = thickness;
        let top_end = if clipped_top {
            y0
        } else {
            let end = y0.saturating_add(t).min(y1);
            self.fill_rect(x0, y0, x1, end, rgba);
            end
        };
        let bot_start = if clipped_bottom {
            y1
        } else {
            let start = y1.saturating_sub(t).max(top_end);
            self.fill_rect(x0, start, x1, y1, rgba);
            start
        };
        if !clipped_left {
            let left_end = x0.saturating_add(t).min(x1);
            self.fill_rect(x0, top_end, left_end, bot_start, rgba);
        }
        if !clipped_right {
            let right_start = x1.saturating_sub(t).max(x0);
            self.fill_rect(right_start, top_end, x1, bot_start, rgba);
        }
    }

    /// Draws a deterministic numeric badge (e.g. `1`, `12`) at `(origin_x, origin_y)` using a
    /// built-in 3x5 pixel bitmap font.
    fn draw_marker_badge(&mut self, origin_x: u32, origin_y: u32, mark_id: u32) {
        let label = mark_id.to_string();
        let digit_count = label.len() as u32;
        let glyph_w = 3u32;
        let glyph_h = 5u32;
        let spacing = 1u32;
        let pad_x = 3u32;
        let pad_y = 2u32;

        let text_w = digit_count
            .saturating_mul(glyph_w)
            .saturating_add(digit_count.saturating_sub(1).saturating_mul(spacing));
        let badge_w = text_w.saturating_add(pad_x.saturating_mul(2));
        let badge_h = glyph_h.saturating_add(pad_y.saturating_mul(2));

        let bx0 = origin_x.min(self.width.saturating_sub(badge_w.min(self.width)));
        let by0 = origin_y.min(self.height.saturating_sub(badge_h.min(self.height)));
        let bx1 = bx0.saturating_add(badge_w).min(self.width);
        let by1 = by0.saturating_add(badge_h).min(self.height);

        // High-contrast crimson badge background with white crisp bitmap digits.
        self.fill_rect(bx0, by0, bx1, by1, [220, 38, 38, 255]);

        let mut cursor_x = bx0.saturating_add(pad_x);
        let cursor_y = by0.saturating_add(pad_y);
        for byte in label.bytes() {
            if byte.is_ascii_digit() {
                let glyph = DIGIT_FONT_3X5[(byte - b'0') as usize];
                for (row_idx, &row_bits) in glyph.iter().enumerate() {
                    for col_idx in 0..3u32 {
                        if (row_bits & (1 << (2 - col_idx))) != 0 {
                            self.blend_pixel(
                                cursor_x.saturating_add(col_idx),
                                cursor_y.saturating_add(row_idx as u32),
                                [255, 255, 255, 255],
                            );
                        }
                    }
                }
            }
            cursor_x = cursor_x.saturating_add(glyph_w + spacing);
        }
    }
}

/// Crisp 3x5 bitmap glyphs for ASCII digits `'0'..='9'`.
const DIGIT_FONT_3X5: [[u8; 5]; 10] = [
    [0b111, 0b101, 0b101, 0b101, 0b111], // 0
    [0b010, 0b110, 0b010, 0b010, 0b111], // 1
    [0b111, 0b001, 0b111, 0b100, 0b111], // 2
    [0b111, 0b001, 0b111, 0b001, 0b111], // 3
    [0b101, 0b101, 0b111, 0b001, 0b001], // 4
    [0b111, 0b100, 0b111, 0b001, 0b111], // 5
    [0b111, 0b100, 0b111, 0b101, 0b111], // 6
    [0b111, 0b001, 0b001, 0b010, 0b010], // 7
    [0b111, 0b101, 0b111, 0b101, 0b111], // 8
    [0b111, 0b101, 0b111, 0b001, 0b111], // 9
];

fn draw_semantic_node(
    canvas: &mut RgbaCanvas<'_>,
    node: &SemanticNode,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
) {
    if node.is_hidden() {
        return;
    }
    let Some(raw_bounds) = node.bounds else {
        return;
    };
    let bounds = BoundingBox {
        x: raw_bounds.x * viewport_zoom - scroll_x,
        y: raw_bounds.y * viewport_zoom - scroll_y,
        width: raw_bounds.width * viewport_zoom,
        height: raw_bounds.height * viewport_zoom,
    };
    let Some(clipped) = canvas.clip_bounds(bounds) else {
        return;
    };
    let (fill, border) = role_palette(&node.role);
    let border_thickness = viewport_zoom.round().clamp(1.0, 16.0) as u32;
    canvas.fill_rect(clipped.x0, clipped.y0, clipped.x1, clipped.y1, fill);
    canvas.stroke_rect_edges(clipped, border_thickness, border);
}

fn draw_som_item(canvas: &mut RgbaCanvas<'_>, item: &SetOfMarkItem) -> bool {
    let Some(clipped) = canvas.clip_bounds(item.bounds) else {
        return false;
    };
    // Subtle translucent crimson tint + 2px high-contrast Set-of-Mark bounding box.
    canvas.fill_rect(
        clipped.x0,
        clipped.y0,
        clipped.x1,
        clipped.y1,
        [239, 68, 68, 36],
    );
    canvas.stroke_rect(
        clipped.x0,
        clipped.y0,
        clipped.x1,
        clipped.y1,
        2,
        [220, 38, 38, 255],
    );
    canvas.draw_marker_badge(clipped.x0, clipped.y0, item.mark_id);
    true
}
