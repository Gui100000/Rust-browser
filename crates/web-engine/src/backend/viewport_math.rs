//! Viewport scroll-extent and canonical viewport frame-hash helpers for [`super`].

use crate::semantic::SemanticGraph;

use super::{MAX_VIEWPORT_ZOOM, MIN_VIEWPORT_ZOOM};

/// Computes maximum `(max_scroll_x, max_scroll_y)` scroll extents in logical CSS pixels for
/// `graph` relative to `(viewport_width, viewport_height)` at `viewport_zoom`.
pub(super) fn compute_max_scroll_offset_with_zoom(
    graph: &SemanticGraph,
    viewport_width: u32,
    viewport_height: u32,
    viewport_zoom: f32,
) -> (f32, f32) {
    let zoom = if viewport_zoom.is_finite() && viewport_zoom > 0.0 {
        viewport_zoom.clamp(MIN_VIEWPORT_ZOOM, MAX_VIEWPORT_ZOOM)
    } else {
        1.0
    };
    let (mut max_right, mut max_bottom) = (viewport_width as f32, viewport_height as f32);
    for node in graph.nodes.values() {
        if let Some(bbox) = node.bounds {
            let right = (bbox.x + bbox.width) * zoom;
            let bottom = (bbox.y + bbox.height) * zoom;
            if right.is_finite() && right > max_right {
                max_right = right;
            }
            if bottom.is_finite() && bottom > max_bottom {
                max_bottom = bottom;
            }
        }
    }
    (
        (max_right - viewport_width as f32).max(0.0),
        (max_bottom - viewport_height as f32).max(0.0),
    )
}

/// Converts a viewport scroll offset into canonical IEEE-754 `u32` bits, normalizing `-0.0` and
/// non-finite values (`NaN`, `±inf`) to `0.0`.
#[must_use]
pub(super) fn canonical_scroll_bits(offset: f32) -> u32 {
    if !offset.is_finite() || offset == 0.0 {
        0.0_f32.to_bits()
    } else {
        offset.to_bits()
    }
}

/// Converts a viewport zoom factor into canonical IEEE-754 `u32` bits, normalizing non-finite or
/// non-positive values to `1.0` and clamping finite positive values to
/// `[MIN_VIEWPORT_ZOOM, MAX_VIEWPORT_ZOOM]`.
#[must_use]
pub(super) fn canonical_zoom_bits(zoom: f32) -> u32 {
    let normalized = if zoom.is_finite() && zoom > 0.0 {
        zoom.clamp(MIN_VIEWPORT_ZOOM, MAX_VIEWPORT_ZOOM)
    } else {
        1.0
    };
    normalized.to_bits()
}

/// Folds canonical `scroll_x`, `scroll_y`, and `viewport_zoom` bits into `semantic_root_hash`
/// using deterministic FNV-1a mixing so scrolled or zoomed static pages produce distinct viewport
/// frame hashes while stationary (including `-0.0` / non-finite normalized) frames stay identical.
#[must_use]
pub(super) fn fold_viewport_frame_hash(
    semantic_root_hash: u64,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
) -> u64 {
    let sx = canonical_scroll_bits(scroll_x);
    let sy = canonical_scroll_bits(scroll_y);
    let zoom = canonical_zoom_bits(viewport_zoom);
    if sx == 0.0_f32.to_bits() && sy == 0.0_f32.to_bits() && zoom == 1.0_f32.to_bits() {
        return semantic_root_hash;
    }
    let mut hash = semantic_root_hash ^ 0x9E37_79B9_7F4A_7C15_u64;
    for bytes in [sx.to_le_bytes(), sy.to_le_bytes(), zoom.to_le_bytes()] {
        for byte in bytes {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01B3_u64);
        }
    }
    hash
}
