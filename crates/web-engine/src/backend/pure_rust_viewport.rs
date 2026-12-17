//! Viewport zoom, scroll, and RGBA rasterization methods for [`PureRustWebEngine`].

use crate::render::CpuSoftwareRenderer;

use super::{
    MAX_VIEWPORT_ZOOM, MIN_VIEWPORT_ZOOM, PureRustWebEngine, WebEngineBackend,
    build_set_of_mark_overlay, compute_max_scroll_offset_with_zoom, transform_graph_for_viewport,
};

impl PureRustWebEngine {
    /// Returns the current viewport zoom factor (clamped to `[0.5, 4.0]`).
    #[must_use]
    pub const fn viewport_zoom(&self) -> f32 {
        self.viewport_zoom
    }

    /// Sets the viewport zoom factor clamped to `[0.5, 4.0]`, re-clamping scroll offsets to the
    /// scaled document bounds. Non-finite or non-positive values are ignored.
    pub fn set_viewport_zoom(&mut self, zoom: f32) -> f32 {
        if zoom.is_finite() && zoom > 0.0 {
            self.viewport_zoom = zoom.clamp(MIN_VIEWPORT_ZOOM, MAX_VIEWPORT_ZOOM);
            let (max_x, max_y) = self.max_scroll_offset();
            self.scroll_x = self.scroll_x.clamp(0.0, max_x);
            self.scroll_y = self.scroll_y.clamp(0.0, max_y);
        }
        self.viewport_zoom
    }

    /// Returns the current `(scroll_x, scroll_y)` viewport scroll offset in logical CSS pixels.
    #[must_use]
    pub const fn scroll_offset(&self) -> (f32, f32) {
        (self.scroll_x, self.scroll_y)
    }

    /// Returns the maximum `(max_scroll_x, max_scroll_y)` scroll extents in logical CSS pixels.
    #[must_use]
    pub fn max_scroll_offset(&self) -> (f32, f32) {
        compute_max_scroll_offset_with_zoom(
            &self.graph,
            self.viewport_width,
            self.viewport_height,
            self.viewport_zoom,
        )
    }

    /// Adjusts the viewport scroll offset by `(delta_x, delta_y)` in logical CSS pixels (positive
    /// `delta_y` scrolls down), clamped to content bounds. Non-finite deltas are ignored.
    pub fn scroll_by(&mut self, delta_x: f32, delta_y: f32) -> (f32, f32) {
        let (max_scroll_x, max_scroll_y) = self.max_scroll_offset();
        if delta_x.is_finite() {
            self.scroll_x = (self.scroll_x + delta_x).clamp(0.0, max_scroll_x);
        }
        if delta_y.is_finite() {
            self.scroll_y = (self.scroll_y + delta_y).clamp(0.0, max_scroll_y);
        }
        (self.scroll_x, self.scroll_y)
    }

    /// Rasterizes the active page's [`crate::SemanticGraph`] into tightly packed RGBA8 pixels
    /// `(width, height, rgba_bytes)` for direct presentation to a GUI viewport surface.
    #[must_use]
    pub fn render_viewport_rgba(&self, include_som: bool) -> (u32, u32, Vec<u8>) {
        let viewport = self.viewport_metrics();
        let renderer = CpuSoftwareRenderer::new();
        let is_identity = (self.viewport_zoom - 1.0).abs() <= f32::EPSILON
            && self.scroll_x.abs() <= f32::EPSILON
            && self.scroll_y.abs() <= f32::EPSILON;
        if is_identity {
            let som =
                include_som.then(|| self.capture_set_of_mark(viewport.width, viewport.height));
            let (width, height, rgba, _) =
                renderer.rasterize_rgba(&self.graph, som.as_ref(), viewport);
            return (width, height, rgba);
        }
        let transformed = transform_graph_for_viewport(
            &self.graph,
            self.scroll_x,
            self.scroll_y,
            self.viewport_zoom,
        );
        let som = include_som
            .then(|| build_set_of_mark_overlay(&transformed, viewport.width, viewport.height));
        let (width, height, rgba, _) =
            renderer.rasterize_rgba(&transformed, som.as_ref(), viewport);
        (width, height, rgba)
    }
}
