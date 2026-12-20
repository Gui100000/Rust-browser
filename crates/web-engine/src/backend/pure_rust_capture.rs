//! Recording and granular screenshot/video capture methods for [`PureRustWebEngine`].

use crate::capture::{
    CaptureError, GranularScreenshotRequest, GranularScreenshotResult, GranularVideoRequest,
    PixelCropRect, ResolvedCaptureGeometry, render_granular_screenshot_with_scroll,
};
use crate::layout::LayoutViewport;
use crate::recorder::{CaptureOutcome, RecordingError, VideoRecordingConfig, ViewportRecording};
use crate::render::{CpuSoftwareRenderer, RenderedFrame};

use super::capture_helpers::{compute_full_page_height, render_region_png_with_scroll};
use super::{
    EngineError, PureRustWebEngine, WebEngineBackend, build_set_of_mark_overlay_with_scroll,
    canonical_scroll_bits, canonical_zoom_bits, fold_viewport_frame_hash,
};

/// Cached granular video capture key enabling zero-layout static-frame deduplication.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct GranularCaptureCacheKey {
    pub(super) dom_revision: u64,
    pub(super) geometry: ResolvedCaptureGeometry,
    pub(super) include_set_of_mark: bool,
    pub(super) scroll_x_bits: u32,
    pub(super) scroll_y_bits: u32,
    pub(super) viewport_zoom_bits: u32,
    pub(super) semantic_root_hash: u64,
}

impl PureRustWebEngine {
    /// Starts an agent-requested GPU-free viewport video recording session on this engine.
    pub fn start_viewport_recording(
        &mut self,
        config: VideoRecordingConfig,
    ) -> Result<(), RecordingError> {
        self.viewport_recorder.start(config)?;
        self.last_granular_capture = None;
        Ok(())
    }

    /// Returns `true` if a viewport video recording session is currently active on this engine.
    #[must_use]
    pub const fn is_recording_viewport(&self) -> bool {
        self.viewport_recorder.is_active()
    }

    /// Captures the current viewport state as a video frame at `elapsed_ms` milliseconds into the
    /// engine's active recording session.
    pub fn capture_recording_frame(
        &mut self,
        elapsed_ms: u64,
    ) -> Result<CaptureOutcome, RecordingError> {
        let include_som = self
            .viewport_recorder
            .active_config()
            .ok_or(RecordingError::NotActive)?
            .include_set_of_mark;
        let (width, height) = self.viewport_dimensions();
        let viewport_frame_hash = self.viewport_frame_hash();
        if let Some(outcome) = self.viewport_recorder.try_deduplicate_before_render(
            &self.url,
            viewport_frame_hash,
            width,
            height,
            elapsed_ms,
        )? {
            return Ok(outcome);
        }
        let frame = self.render_viewport_png(include_som)?;
        self.viewport_recorder.capture_rendered_frame(
            &self.url,
            viewport_frame_hash,
            frame,
            elapsed_ms,
        )
    }

    /// Stops the active viewport video recording session and returns the finalized
    /// [`ViewportRecording`].
    pub fn stop_viewport_recording(&mut self) -> Result<ViewportRecording, RecordingError> {
        let recording = self.viewport_recorder.stop()?;
        self.active_granular_video = None;
        self.last_granular_capture = None;
        Ok(recording)
    }

    /// Captures a granular Pure-Rust PNG screenshot with the requested device profile,
    /// orientation, aspect ratio, dimensions, quality, optional Set-of-Mark overlay, crop region,
    /// and zoom scale without mutating the engine's active viewport metrics.
    pub fn capture_granular_screenshot(
        &self,
        request: &GranularScreenshotRequest,
    ) -> Result<GranularScreenshotResult, CaptureError> {
        let geometry = request.resolve_geometry()?;
        let (screenshot, _frame_hash) =
            self.render_granular_for_geometry(&geometry, request.include_set_of_mark)?;
        Ok(screenshot)
    }

    /// Starts a granular viewport video recording session configured with device profile,
    /// orientation, aspect ratio, quality, crop, zoom, FPS (`1..=60`), and container format.
    pub fn start_granular_video_recording(
        &mut self,
        request: GranularVideoRequest,
    ) -> Result<ResolvedCaptureGeometry, CaptureError> {
        let geometry = request.resolve_geometry()?;
        let config = request.to_recording_config()?;
        self.viewport_recorder.start(config)?;
        self.active_granular_video = Some(request);
        self.last_granular_capture = None;
        Ok(geometry)
    }

    /// Captures a single granular video frame at `elapsed_ms` milliseconds using the active
    /// [`GranularVideoRequest`] started via [`Self::start_granular_video_recording`].
    pub fn record_granular_video_frame(
        &mut self,
        elapsed_ms: u64,
    ) -> Result<CaptureOutcome, CaptureError> {
        let request = self
            .active_granular_video
            .ok_or(RecordingError::NotActive)?;
        let geometry = request.resolve_geometry()?;
        let scroll_x_bits = canonical_scroll_bits(self.scroll_x);
        let scroll_y_bits = canonical_scroll_bits(self.scroll_y);
        let viewport_zoom_bits = canonical_zoom_bits(self.viewport_zoom);
        if let Some(cached) = self.last_granular_capture
            && cached.dom_revision == self.dom_revision
            && cached.geometry == geometry
            && cached.include_set_of_mark == request.include_set_of_mark
            && cached.scroll_x_bits == scroll_x_bits
            && cached.scroll_y_bits == scroll_y_bits
            && cached.viewport_zoom_bits == viewport_zoom_bits
            && let Some(outcome) = self.viewport_recorder.try_deduplicate_before_render(
                &self.url,
                cached.semantic_root_hash,
                geometry.output_width,
                geometry.output_height,
                elapsed_ms,
            )?
        {
            return Ok(outcome);
        }

        let (screenshot, semantic_root_hash) =
            self.render_granular_for_geometry(&geometry, request.include_set_of_mark)?;
        let outcome = self.viewport_recorder.capture_granular_screenshot(
            &self.url,
            semantic_root_hash,
            screenshot,
            elapsed_ms,
        )?;
        self.last_granular_capture = Some(GranularCaptureCacheKey {
            dom_revision: self.dom_revision,
            geometry,
            include_set_of_mark: request.include_set_of_mark,
            scroll_x_bits,
            scroll_y_bits,
            viewport_zoom_bits,
            semantic_root_hash,
        });
        Ok(outcome)
    }

    /// Stops the active granular video recording session and returns the encoded
    /// [`ViewportRecording`].
    pub fn stop_granular_video_recording(&mut self) -> Result<ViewportRecording, RecordingError> {
        self.stop_viewport_recording()
    }

    /// Returns the active [`GranularVideoRequest`] if a granular video recording is running.
    #[must_use]
    pub const fn active_granular_video_request(&self) -> Option<&GranularVideoRequest> {
        self.active_granular_video.as_ref()
    }

    fn render_granular_for_geometry(
        &self,
        geometry: &ResolvedCaptureGeometry,
        include_som: bool,
    ) -> Result<(GranularScreenshotResult, u64), CaptureError> {
        let renderer = CpuSoftwareRenderer::new();
        if geometry.viewport == self.viewport_metrics() {
            let som = include_som.then(|| {
                build_set_of_mark_overlay_with_scroll(
                    &self.graph,
                    geometry.viewport.width,
                    geometry.viewport.height,
                    self.scroll_x,
                    self.scroll_y,
                    self.viewport_zoom,
                )
            });
            let result = render_granular_screenshot_with_scroll(
                &renderer,
                &self.graph,
                som.as_ref(),
                geometry,
                self.scroll_x,
                self.scroll_y,
                self.viewport_zoom,
            )?;
            let frame_hash = fold_viewport_frame_hash(
                self.graph.merkle_root_hash(),
                self.scroll_x,
                self.scroll_y,
                self.viewport_zoom,
            );
            Ok((result, frame_hash))
        } else {
            let (graph, scroll_x, scroll_y) =
                self.extract_graph_and_clamped_scroll_for_viewport(geometry.viewport);
            let som = include_som.then(|| {
                build_set_of_mark_overlay_with_scroll(
                    &graph,
                    geometry.viewport.width,
                    geometry.viewport.height,
                    scroll_x,
                    scroll_y,
                    self.viewport_zoom,
                )
            });
            let result = render_granular_screenshot_with_scroll(
                &renderer,
                &graph,
                som.as_ref(),
                geometry,
                scroll_x,
                scroll_y,
                self.viewport_zoom,
            )?;
            let frame_hash = fold_viewport_frame_hash(
                graph.merkle_root_hash(),
                scroll_x,
                scroll_y,
                self.viewport_zoom,
            );
            Ok((result, frame_hash))
        }
    }

    pub(super) fn render_viewport_png_for_size_inner(
        &self,
        viewport_width: u32,
        viewport_height: u32,
        include_som: bool,
    ) -> Result<RenderedFrame, EngineError> {
        let metrics = self.viewport_metrics();
        let target_viewport = LayoutViewport::new(
            viewport_width,
            viewport_height,
            metrics.scale_factor,
            metrics.font_scale,
        );
        if target_viewport == metrics {
            let som = include_som.then(|| {
                build_set_of_mark_overlay_with_scroll(
                    &self.graph,
                    target_viewport.width,
                    target_viewport.height,
                    self.scroll_x,
                    self.scroll_y,
                    self.viewport_zoom,
                )
            });
            return CpuSoftwareRenderer::new().render_png_with_scroll(
                &self.graph,
                som.as_ref(),
                target_viewport,
                self.scroll_x,
                self.scroll_y,
                self.viewport_zoom,
            );
        }
        let (graph, scroll_x, scroll_y) =
            self.extract_graph_and_clamped_scroll_for_viewport(target_viewport);
        let som = include_som.then(|| {
            build_set_of_mark_overlay_with_scroll(
                &graph,
                target_viewport.width,
                target_viewport.height,
                scroll_x,
                scroll_y,
                self.viewport_zoom,
            )
        });
        CpuSoftwareRenderer::new().render_png_with_scroll(
            &graph,
            som.as_ref(),
            target_viewport,
            scroll_x,
            scroll_y,
            self.viewport_zoom,
        )
    }

    pub(super) fn render_region_png_for_size_inner(
        &self,
        viewport_width: u32,
        viewport_height: u32,
        crop_rect: PixelCropRect,
        include_som: bool,
    ) -> Result<RenderedFrame, CaptureError> {
        let metrics = self.viewport_metrics();
        let target_viewport = LayoutViewport::new(
            viewport_width,
            viewport_height,
            metrics.scale_factor,
            metrics.font_scale,
        );
        if target_viewport == metrics {
            let som = include_som.then(|| {
                build_set_of_mark_overlay_with_scroll(
                    &self.graph,
                    target_viewport.width,
                    target_viewport.height,
                    self.scroll_x,
                    self.scroll_y,
                    self.viewport_zoom,
                )
            });
            return render_region_png_with_scroll(
                &self.graph,
                som.as_ref(),
                target_viewport,
                crop_rect,
                self.scroll_x,
                self.scroll_y,
                self.viewport_zoom,
            );
        }
        let (graph, scroll_x, scroll_y) =
            self.extract_graph_and_clamped_scroll_for_viewport(target_viewport);
        let som = include_som.then(|| {
            build_set_of_mark_overlay_with_scroll(
                &graph,
                target_viewport.width,
                target_viewport.height,
                scroll_x,
                scroll_y,
                self.viewport_zoom,
            )
        });
        render_region_png_with_scroll(
            &graph,
            som.as_ref(),
            target_viewport,
            crop_rect,
            scroll_x,
            scroll_y,
            self.viewport_zoom,
        )
    }

    pub(super) fn full_page_height_for_width_inner(
        &self,
        viewport_width: u32,
        min_height: u32,
    ) -> u32 {
        let metrics = self.viewport_metrics();
        let probe_viewport = LayoutViewport::new(
            viewport_width,
            min_height,
            metrics.scale_factor,
            metrics.font_scale,
        );
        if probe_viewport.width == metrics.width && probe_viewport.height == metrics.height {
            return compute_full_page_height(&self.graph, min_height, self.viewport_zoom);
        }
        let graph = self.extract_graph_for_viewport(probe_viewport);
        compute_full_page_height(&graph, min_height, self.viewport_zoom)
    }
}
