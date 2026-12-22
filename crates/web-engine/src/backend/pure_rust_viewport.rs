//! Viewport zoom, scroll, and RGBA rasterization methods for [`PureRustWebEngine`].

use crate::layout::{LayoutViewport, compute_layout_with_scale};
use crate::render::CpuSoftwareRenderer;
use crate::semantic::{
    FindInPageOptions, FindInPageResult, SemanticGraph,
    extract_semantic_graph_with_dom_map_unhashed,
};

use super::{
    MAX_VIEWPORT_ZOOM, MIN_VIEWPORT_ZOOM, PureRustWebEngine, WebEngineBackend,
    compute_max_scroll_offset_with_zoom,
};

impl PureRustWebEngine {
    /// Performs deterministic, bounded Pure-Rust in-page text search against the active page's
    /// [`SemanticGraph`] in document order.
    #[must_use]
    pub fn find_in_page(&self, query: &str, options: FindInPageOptions) -> FindInPageResult {
        self.graph.find_in_page(query, options)
    }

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
        let mut rgba = Vec::new();
        let (width, height) = self.render_viewport_rgba_into(include_som, &mut rgba);
        (width, height, rgba)
    }

    /// Rasterizes the active page's [`crate::SemanticGraph`] directly into the caller-supplied
    /// `out_rgba` buffer, reusing its heap allocation whenever capacity is sufficient.
    ///
    /// Returns the rendered `(width, height)` pixel dimensions; on return, `out_rgba.len()`
    /// equals `(width as usize) * (height as usize) * 4`.
    pub fn render_viewport_rgba_into(
        &self,
        include_som: bool,
        out_rgba: &mut Vec<u8>,
    ) -> (u32, u32) {
        let viewport = self.viewport_metrics();
        let renderer = CpuSoftwareRenderer::new();
        let som = include_som.then(|| self.capture_set_of_mark(viewport.width, viewport.height));
        let (width, height, _) = renderer.rasterize_rgba_into_with_scroll(
            &self.graph,
            som.as_ref(),
            viewport,
            self.scroll_x,
            self.scroll_y,
            self.viewport_zoom,
            out_rgba,
        );
        (width, height)
    }

    /// Extracts a [`SemanticGraph`] for an alternate `viewport` without mutating engine state,
    /// reconciling [`crate::semantic::NodeId`] values read-only against `self.node_id_registry`.
    pub(super) fn extract_graph_for_viewport(&self, viewport: LayoutViewport) -> SemanticGraph {
        let (extracted, dom_map) = if self.dom.stylesheets.is_empty() {
            let bounds = compute_layout_with_scale(&self.dom, viewport);
            extract_semantic_graph_with_dom_map_unhashed(&self.url, &self.dom, &bounds)
        } else {
            let target_media = Self::media_context_for_viewport(
                viewport,
                self.media_query_context.prefers_color_scheme,
                self.media_query_context.prefers_contrast,
                self.media_query_context.prefers_reduced_motion,
            )
            .with_print(self.media_query_context.is_print);
            let mut temp_dom = self.dom.clone();
            temp_dom.compute_styles_with_media(&target_media);
            let bounds = compute_layout_with_scale(&temp_dom, viewport);
            extract_semantic_graph_with_dom_map_unhashed(&self.url, &temp_dom, &bounds)
        };
        self.node_id_registry
            .reconcile_graph_with_dom_map_readonly_owned(extracted, &dom_map)
    }

    /// Extracts a reconciled [`SemanticGraph`] for an alternate `viewport` and clamps the
    /// engine's active `(scroll_x, scroll_y)` offsets to that viewport's scrollable extents.
    pub(super) fn extract_graph_and_clamped_scroll_for_viewport(
        &self,
        viewport: LayoutViewport,
    ) -> (SemanticGraph, f32, f32) {
        let graph = self.extract_graph_for_viewport(viewport);
        let (max_scroll_x, max_scroll_y) = compute_max_scroll_offset_with_zoom(
            &graph,
            viewport.width,
            viewport.height,
            self.viewport_zoom,
        );
        let scroll_x = if self.scroll_x.is_finite() {
            self.scroll_x.clamp(0.0, max_scroll_x)
        } else {
            0.0
        };
        let scroll_y = if self.scroll_y.is_finite() {
            self.scroll_y.clamp(0.0, max_scroll_y)
        } else {
            0.0
        };
        (graph, scroll_x, scroll_y)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_viewport_rgba_into_reuses_buffer_allocation_and_matches_owned_render() {
        let mut engine = PureRustWebEngine::new();
        engine.set_viewport(320, 200);
        engine.load_html(
            "https://example.org/pool-test",
            r#"<html><body><main style="height: 900px;"><button style="width: 120px; height: 36px;">Action</button><p>Scrollable content</p></main></body></html>"#,
        );

        let mut pooled = Vec::new();
        let (w1, h1) = engine.render_viewport_rgba_into(false, &mut pooled);
        assert_eq!((w1, h1), (320, 200));
        assert_eq!(pooled.len(), 320 * 200 * 4);

        let ptr_after_first = pooled.as_ptr();
        let cap_after_first = pooled.capacity();

        // Repeated render at identical dimensions (including after scroll) must reuse the exact
        // same heap allocation pointer and capacity.
        engine.scroll_by(0.0, 80.0);
        let (w2, h2) = engine.render_viewport_rgba_into(false, &mut pooled);
        assert_eq!((w2, h2), (320, 200));
        assert_eq!(pooled.as_ptr(), ptr_after_first);
        assert_eq!(pooled.capacity(), cap_after_first);

        let (owned_w, owned_h, owned_rgba) = engine.render_viewport_rgba(false);
        assert_eq!((owned_w, owned_h), (w2, h2));
        assert_eq!(pooled, owned_rgba);

        // Shrinking viewport reuses existing capacity without reallocating; growing expands cleanly.
        engine.set_viewport(160, 100);
        let (w3, h3) = engine.render_viewport_rgba_into(false, &mut pooled);
        assert_eq!((w3, h3), (160, 100));
        assert_eq!(pooled.len(), 160 * 100 * 4);
        assert_eq!(pooled.as_ptr(), ptr_after_first);
        assert_eq!(pooled.capacity(), cap_after_first);
    }
}
