//! Granular Screenshot & Video Capture integration (synchronized with UI orientation)
//! for [`BrowserApp`].

use browser_core::DeviceFormFactor;
use browser_ui::{UiShell, ViewportOrientation as UiViewportOrientation};
use web_engine::capture::{
    CaptureDeviceProfile, CaptureError, GranularScreenshotRequest, GranularScreenshotResult,
    GranularVideoRequest, ResolvedCaptureGeometry, ViewportOrientation as CaptureOrientation,
};
use web_engine::recorder::{CaptureOutcome, RecordingError, ViewportRecording};

use crate::BrowserApp;

/// Maps a [`browser_ui::ViewportOrientation`] to [`web_engine::capture::ViewportOrientation`].
#[must_use]
pub const fn map_ui_orientation_to_capture(
    orientation: UiViewportOrientation,
) -> CaptureOrientation {
    match orientation {
        UiViewportOrientation::Landscape => CaptureOrientation::Landscape,
        UiViewportOrientation::Portrait => CaptureOrientation::Portrait,
    }
}

/// Maps a [`DeviceFormFactor`] to the corresponding [`CaptureDeviceProfile`].
#[must_use]
pub const fn map_form_factor_to_capture_profile(
    form_factor: DeviceFormFactor,
) -> CaptureDeviceProfile {
    match form_factor {
        DeviceFormFactor::Desktop => CaptureDeviceProfile::Desktop,
        DeviceFormFactor::Tablet => CaptureDeviceProfile::Tablet,
        DeviceFormFactor::Phone => CaptureDeviceProfile::Phone,
    }
}

impl BrowserApp {
    /// Returns the active [`web_engine::capture::ViewportOrientation`] synchronized with
    /// [`browser_ui::ResponsiveLayout::orientation`] (`browser_ui::ViewportOrientation`).
    #[must_use]
    pub fn capture_orientation(&self) -> CaptureOrientation {
        map_ui_orientation_to_capture(self.ui.layout().orientation)
    }

    /// Builds a [`GranularScreenshotRequest`] pre-populated with the active
    /// [`CaptureDeviceProfile`], synchronized [`CaptureOrientation`], and logical viewport
    /// dimensions.
    #[must_use]
    pub fn default_granular_screenshot_request(&self) -> GranularScreenshotRequest {
        let layout = self.ui.layout();
        let profile = map_form_factor_to_capture_profile(layout.form_factor);
        let orientation = map_ui_orientation_to_capture(layout.orientation);
        GranularScreenshotRequest::for_device(profile)
            .with_orientation(orientation)
            .with_dimensions(layout.viewport.width, layout.viewport.height)
    }

    /// Builds a [`GranularVideoRequest`] pre-populated with the active
    /// [`CaptureDeviceProfile`], synchronized [`CaptureOrientation`], and logical viewport
    /// dimensions.
    #[must_use]
    pub fn default_granular_video_request(&self) -> GranularVideoRequest {
        let layout = self.ui.layout();
        let profile = map_form_factor_to_capture_profile(layout.form_factor);
        let orientation = map_ui_orientation_to_capture(layout.orientation);
        GranularVideoRequest::for_device(profile)
            .with_orientation(orientation)
            .with_dimensions(layout.viewport.width, layout.viewport.height)
    }

    /// Captures a granular Pure-Rust PNG screenshot with caller-specified device profile,
    /// orientation, aspect ratio, quality, Set-of-Mark overlay, and zoomed region crop.
    ///
    /// # Errors
    /// Returns [`CaptureError`] if geometry, aspect ratio, crop bounds, or zoom scale are invalid.
    pub fn capture_granular_screenshot(
        &self,
        request: &GranularScreenshotRequest,
    ) -> Result<GranularScreenshotResult, CaptureError> {
        self.orchestrator
            .engine()
            .capture_granular_screenshot(request)
    }

    /// Captures a Pure-Rust PNG screenshot matching the current UI device profile, orientation,
    /// and logical viewport dimensions.
    ///
    /// # Errors
    /// Returns [`CaptureError`] if the active viewport dimensions are invalid.
    pub fn capture_viewport_screenshot(&self) -> Result<GranularScreenshotResult, CaptureError> {
        let request = self.default_granular_screenshot_request();
        self.orchestrator
            .engine()
            .capture_granular_screenshot(&request)
    }

    /// Starts a granular Pure-Rust viewport video recording session (`FPS`, device profile,
    /// orientation, aspect ratio, quality, zoomed region crop, and container format).
    ///
    /// # Errors
    /// Returns [`CaptureError`] if the video request or recording configuration is invalid.
    pub fn start_granular_video_recording(
        &mut self,
        request: GranularVideoRequest,
    ) -> Result<ResolvedCaptureGeometry, CaptureError> {
        self.orchestrator
            .engine_mut()
            .start_granular_video_recording(request)
    }

    /// Captures a single video frame at `elapsed_ms` milliseconds into the active granular
    /// recording session.
    ///
    /// # Errors
    /// Returns [`CaptureError`] if no recording is active or frame capture fails.
    pub fn record_granular_video_frame(
        &mut self,
        elapsed_ms: u64,
    ) -> Result<CaptureOutcome, CaptureError> {
        self.orchestrator
            .engine_mut()
            .record_granular_video_frame(elapsed_ms)
    }

    /// Stops the active granular video recording session, stores non-empty recordings in the
    /// bounded capture buffer registry (and loads them into
    /// [`browser_ui::HeadlessUiShell::media_editor`]), and returns the finalized
    /// [`ViewportRecording`].
    ///
    /// # Errors
    /// Returns [`RecordingError`] if no recording session is active.
    pub fn stop_granular_video_recording(&mut self) -> Result<ViewportRecording, RecordingError> {
        let recording = self
            .orchestrator
            .engine_mut()
            .stop_granular_video_recording()?;
        if recording.frame_count > 0 && !recording.container_bytes.is_empty() {
            let _ = self.register_viewport_recording(&recording);
        }
        Ok(recording)
    }
}
