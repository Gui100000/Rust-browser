use std::fmt;

use serde::{Deserialize, Serialize};

use crate::layout::LayoutViewport;
use crate::recorder::{
    DEFAULT_MAX_RECORDING_BYTES, DEFAULT_MAX_RECORDING_DURATION_MS, DEFAULT_MAX_RECORDING_FRAMES,
    DEFAULT_RECORDING_FPS, MAX_RECORDING_FPS, MIN_RECORDING_FPS, VideoContainerFormat,
    VideoRecordingConfig,
};
use crate::render::{RenderMode, RenderedFrame};

use super::{
    AspectRatioPreset, CaptureCropSpec, CaptureDeviceProfile, CaptureError, CaptureQuality,
    MAX_CAPTURE_DIMENSION, MAX_CAPTURE_TOTAL_PIXELS, MAX_CAPTURE_ZOOM_SCALE,
    MIN_CAPTURE_ZOOM_SCALE, PixelCropRect, ResolvedCaptureGeometry, ViewportOrientation, clamp_u8,
    validate_dimensions,
};

/// Granular screenshot request configuring device profile, orientation, aspect ratio, optional
/// explicit dimensions, quality, Set-of-Mark overlay, crop region, and zoom scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GranularScreenshotRequest {
    /// Target device profile providing baseline logical dimensions and DPR scale factor.
    pub device_profile: CaptureDeviceProfile,
    /// Target horizontal (`Landscape`) or vertical (`Portrait`) viewport orientation.
    pub orientation: ViewportOrientation,
    /// Optional aspect ratio preset applied to resolved viewport dimensions.
    pub aspect_ratio: Option<AspectRatioPreset>,
    /// Optional explicit `(width, height)` override in logical CSS pixels (normalized by `orientation`).
    pub explicit_dimensions: Option<(u32, u32)>,
    /// Output quality / compression / downscale policy.
    pub quality: CaptureQuality,
    /// Whether to render Set-of-Mark visual grounding overlays onto the frame before cropping.
    pub include_set_of_mark: bool,
    /// Crop specification (full viewport, exact AI pixel bounds, or Human spatial preset).
    pub crop: CaptureCropSpec,
    /// Integer zoom scale factor applied to the cropped region (`1..=4`).
    pub zoom_scale: u8,
}

impl Default for GranularScreenshotRequest {
    fn default() -> Self {
        Self::for_device(CaptureDeviceProfile::Desktop)
    }
}

impl GranularScreenshotRequest {
    /// Creates a default [`GranularScreenshotRequest`] for [`CaptureDeviceProfile::Desktop`].
    #[must_use]
    pub const fn new() -> Self {
        Self::for_device(CaptureDeviceProfile::Desktop)
    }

    /// Creates a [`GranularScreenshotRequest`] initialized with `profile` and its natural
    /// [`CaptureDeviceProfile::default_orientation`].
    #[must_use]
    pub const fn for_device(profile: CaptureDeviceProfile) -> Self {
        Self {
            device_profile: profile,
            orientation: profile.default_orientation(),
            aspect_ratio: None,
            explicit_dimensions: None,
            quality: CaptureQuality::Lossless,
            include_set_of_mark: false,
            crop: CaptureCropSpec::Full,
            zoom_scale: MIN_CAPTURE_ZOOM_SCALE,
        }
    }

    /// Sets the [`CaptureDeviceProfile`].
    #[must_use]
    pub const fn with_device_profile(mut self, profile: CaptureDeviceProfile) -> Self {
        self.device_profile = profile;
        self
    }

    /// Sets the [`ViewportOrientation`].
    #[must_use]
    pub const fn with_orientation(mut self, orientation: ViewportOrientation) -> Self {
        self.orientation = orientation;
        self
    }

    /// Sets an [`AspectRatioPreset`] to apply during viewport dimension resolution.
    #[must_use]
    pub const fn with_aspect_ratio(mut self, aspect_ratio: AspectRatioPreset) -> Self {
        self.aspect_ratio = Some(aspect_ratio);
        self
    }

    /// Clears any configured aspect ratio preset.
    #[must_use]
    pub const fn without_aspect_ratio(mut self) -> Self {
        self.aspect_ratio = None;
        self
    }

    /// Sets an explicit `(width, height)` override in logical CSS pixels.
    #[must_use]
    pub const fn with_dimensions(mut self, width: u32, height: u32) -> Self {
        self.explicit_dimensions = Some((width, height));
        self
    }

    /// Sets the [`CaptureQuality`] policy.
    #[must_use]
    pub const fn with_quality(mut self, quality: CaptureQuality) -> Self {
        self.quality = quality;
        self
    }

    /// Enables or disables Set-of-Mark visual grounding overlays.
    #[must_use]
    pub const fn with_set_of_mark(mut self, include_set_of_mark: bool) -> Self {
        self.include_set_of_mark = include_set_of_mark;
        self
    }

    /// Sets the [`CaptureCropSpec`].
    #[must_use]
    pub const fn with_crop(mut self, crop: CaptureCropSpec) -> Self {
        self.crop = crop;
        self
    }

    /// Sets the integer region zoom scale, clamped to `MIN_CAPTURE_ZOOM_SCALE..=MAX_CAPTURE_ZOOM_SCALE`.
    #[must_use]
    pub const fn with_zoom_scale(mut self, zoom_scale: u8) -> Self {
        self.zoom_scale = clamp_u8(zoom_scale, MIN_CAPTURE_ZOOM_SCALE, MAX_CAPTURE_ZOOM_SCALE);
        self
    }

    /// Validates all parameters and resolves deterministic viewport, crop, and final output geometry.
    pub fn resolve_geometry(&self) -> Result<ResolvedCaptureGeometry, CaptureError> {
        if !(MIN_CAPTURE_ZOOM_SCALE..=MAX_CAPTURE_ZOOM_SCALE).contains(&self.zoom_scale) {
            return Err(CaptureError::InvalidZoomScale {
                requested: self.zoom_scale,
                min: MIN_CAPTURE_ZOOM_SCALE,
                max: MAX_CAPTURE_ZOOM_SCALE,
            });
        }

        let (base_w, base_h) = match self.explicit_dimensions {
            Some((w, h)) => {
                validate_dimensions(w, h)?;
                (w, h)
            }
            None => self.device_profile.default_dimensions(),
        };

        let (viewport_w, viewport_h) = match self.aspect_ratio {
            Some(preset) => preset.resolve_dimensions(base_w, base_h, self.orientation)?,
            None => {
                let (ow, oh) = self.orientation.apply(base_w, base_h);
                validate_dimensions(ow, oh)?;
                (ow, oh)
            }
        };

        let crop_rect = self.crop.resolve_rect(viewport_w, viewport_h)?;

        let zoom_u64 = u64::from(self.zoom_scale);
        let zoomed_w_u64 = u64::from(crop_rect.width).saturating_mul(zoom_u64);
        let zoomed_h_u64 = u64::from(crop_rect.height).saturating_mul(zoom_u64);
        if zoomed_w_u64 > u64::from(MAX_CAPTURE_DIMENSION)
            || zoomed_h_u64 > u64::from(MAX_CAPTURE_DIMENSION)
            || zoomed_w_u64.saturating_mul(zoomed_h_u64) > MAX_CAPTURE_TOTAL_PIXELS
        {
            return Err(CaptureError::DimensionsExceedLimit {
                width: u32::try_from(zoomed_w_u64).unwrap_or(u32::MAX),
                height: u32::try_from(zoomed_h_u64).unwrap_or(u32::MAX),
                max_dimension: MAX_CAPTURE_DIMENSION,
                max_pixels: MAX_CAPTURE_TOTAL_PIXELS,
            });
        }

        let (output_width, output_height) = self
            .quality
            .apply_dimensions(zoomed_w_u64 as u32, zoomed_h_u64 as u32);
        validate_dimensions(output_width, output_height)?;

        let viewport = LayoutViewport::new(
            viewport_w,
            viewport_h,
            self.device_profile.default_scale_factor(),
            1.0,
        );

        Ok(ResolvedCaptureGeometry {
            device_profile: self.device_profile,
            orientation: self.orientation,
            aspect_ratio: self.aspect_ratio,
            viewport,
            crop_rect,
            zoom_scale: self.zoom_scale,
            quality: self.quality,
            output_width,
            output_height,
        })
    }
}

/// Encoded PNG screenshot and resolved capture metadata produced by granular screenshot capture.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GranularScreenshotResult {
    /// Final PNG image width in pixels (matches the PNG IHDR width).
    pub width: u32,
    /// Final PNG image height in pixels (matches the PNG IHDR height).
    pub height: u32,
    /// Resolved viewport width in pixels before cropping/zooming.
    pub viewport_width: u32,
    /// Resolved viewport height in pixels before cropping/zooming.
    pub viewport_height: u32,
    /// Device profile used for capture.
    pub device_profile: CaptureDeviceProfile,
    /// Applied viewport orientation.
    pub orientation: ViewportOrientation,
    /// Optional aspect ratio preset applied during capture.
    pub aspect_ratio: Option<AspectRatioPreset>,
    /// Validated crop rectangle applied in resolved viewport coordinates.
    pub applied_crop: PixelCropRect,
    /// Applied integer zoom scale factor (`1..=4`).
    pub zoom_scale: u8,
    /// Applied quality policy.
    pub quality: CaptureQuality,
    /// Rendering backend mode used to rasterize the frame.
    pub mode_used: RenderMode,
    /// Number of Set-of-Mark visual grounding badges drawn onto the viewport before cropping.
    pub som_marker_count: usize,
    /// Valid RGBA8 PNG-encoded image bytes.
    pub png_bytes: Vec<u8>,
}

impl GranularScreenshotResult {
    /// Converts this granular screenshot into a [`RenderedFrame`] compatible with
    /// [`crate::recorder::ViewportRecorder`].
    #[must_use]
    pub fn to_rendered_frame(self) -> RenderedFrame {
        RenderedFrame {
            width: self.width,
            height: self.height,
            mode_used: self.mode_used,
            png_bytes: self.png_bytes,
            som_marker_count: self.som_marker_count,
        }
    }
}

impl fmt::Debug for GranularScreenshotResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GranularScreenshotResult")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("viewport_width", &self.viewport_width)
            .field("viewport_height", &self.viewport_height)
            .field("device_profile", &self.device_profile)
            .field("orientation", &self.orientation)
            .field("aspect_ratio", &self.aspect_ratio)
            .field("applied_crop", &self.applied_crop)
            .field("zoom_scale", &self.zoom_scale)
            .field("quality", &self.quality)
            .field("mode_used", &self.mode_used)
            .field("som_marker_count", &self.som_marker_count)
            .field("png_bytes_len", &self.png_bytes.len())
            .finish()
    }
}

/// Granular video recording request combining device/orientation/aspect-ratio/crop/zoom/quality
/// capture settings with FPS (`1..=60`), resource budgets, and container format selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GranularVideoRequest {
    /// Target device profile providing baseline logical dimensions and DPR scale factor.
    pub device_profile: CaptureDeviceProfile,
    /// Target horizontal (`Landscape`) or vertical (`Portrait`) viewport orientation.
    pub orientation: ViewportOrientation,
    /// Optional aspect ratio preset applied to resolved viewport dimensions.
    pub aspect_ratio: Option<AspectRatioPreset>,
    /// Optional explicit `(width, height)` override in logical CSS pixels.
    pub explicit_dimensions: Option<(u32, u32)>,
    /// Output quality / compression / downscale policy per frame.
    pub quality: CaptureQuality,
    /// Whether to render Set-of-Mark overlays onto each recorded frame.
    pub include_set_of_mark: bool,
    /// Crop specification applied to every frame.
    pub crop: CaptureCropSpec,
    /// Integer zoom scale factor applied to the cropped region (`1..=4`).
    pub zoom_scale: u8,
    /// Target video frame rate in frames per second (`1..=60`).
    pub fps: u8,
    /// Hard cap on unique stored frames.
    pub max_frames: usize,
    /// Hard cap on recording duration in milliseconds.
    pub max_duration_ms: u64,
    /// Hard byte budget on the encoded container payload.
    pub max_bytes: usize,
    /// Whether consecutive identical frames are deduplicated by extending frame duration.
    pub deduplicate_unchanged_frames: bool,
    /// Output container format (`AviPng` or `PngFrameSequence`).
    pub format: VideoContainerFormat,
}

impl Default for GranularVideoRequest {
    fn default() -> Self {
        Self::for_device(CaptureDeviceProfile::Desktop)
    }
}

impl GranularVideoRequest {
    /// Creates a default [`GranularVideoRequest`] for [`CaptureDeviceProfile::Desktop`].
    #[must_use]
    pub const fn new() -> Self {
        Self::for_device(CaptureDeviceProfile::Desktop)
    }

    /// Creates a [`GranularVideoRequest`] initialized with `profile` and its natural orientation.
    #[must_use]
    pub const fn for_device(profile: CaptureDeviceProfile) -> Self {
        Self {
            device_profile: profile,
            orientation: profile.default_orientation(),
            aspect_ratio: None,
            explicit_dimensions: None,
            quality: CaptureQuality::Lossless,
            include_set_of_mark: false,
            crop: CaptureCropSpec::Full,
            zoom_scale: MIN_CAPTURE_ZOOM_SCALE,
            fps: DEFAULT_RECORDING_FPS,
            max_frames: DEFAULT_MAX_RECORDING_FRAMES,
            max_duration_ms: DEFAULT_MAX_RECORDING_DURATION_MS,
            max_bytes: DEFAULT_MAX_RECORDING_BYTES,
            deduplicate_unchanged_frames: true,
            format: VideoContainerFormat::AviPng,
        }
    }

    /// Sets the [`CaptureDeviceProfile`].
    #[must_use]
    pub const fn with_device_profile(mut self, profile: CaptureDeviceProfile) -> Self {
        self.device_profile = profile;
        self
    }

    /// Sets the [`ViewportOrientation`].
    #[must_use]
    pub const fn with_orientation(mut self, orientation: ViewportOrientation) -> Self {
        self.orientation = orientation;
        self
    }

    /// Sets an [`AspectRatioPreset`].
    #[must_use]
    pub const fn with_aspect_ratio(mut self, aspect_ratio: AspectRatioPreset) -> Self {
        self.aspect_ratio = Some(aspect_ratio);
        self
    }

    /// Sets explicit `(width, height)` override dimensions.
    #[must_use]
    pub const fn with_dimensions(mut self, width: u32, height: u32) -> Self {
        self.explicit_dimensions = Some((width, height));
        self
    }

    /// Sets the [`CaptureQuality`] policy.
    #[must_use]
    pub const fn with_quality(mut self, quality: CaptureQuality) -> Self {
        self.quality = quality;
        self
    }

    /// Enables or disables Set-of-Mark overlays on recorded frames.
    #[must_use]
    pub const fn with_set_of_mark(mut self, include_set_of_mark: bool) -> Self {
        self.include_set_of_mark = include_set_of_mark;
        self
    }

    /// Sets the [`CaptureCropSpec`].
    #[must_use]
    pub const fn with_crop(mut self, crop: CaptureCropSpec) -> Self {
        self.crop = crop;
        self
    }

    /// Sets the integer region zoom scale, clamped to `MIN_CAPTURE_ZOOM_SCALE..=MAX_CAPTURE_ZOOM_SCALE`.
    #[must_use]
    pub const fn with_zoom_scale(mut self, zoom_scale: u8) -> Self {
        self.zoom_scale = clamp_u8(zoom_scale, MIN_CAPTURE_ZOOM_SCALE, MAX_CAPTURE_ZOOM_SCALE);
        self
    }

    /// Sets the target video frame rate, clamped to `MIN_RECORDING_FPS..=MAX_RECORDING_FPS` (`1..=60`).
    #[must_use]
    pub const fn with_fps(mut self, fps: u8) -> Self {
        self.fps = clamp_u8(fps, MIN_RECORDING_FPS, MAX_RECORDING_FPS);
        self
    }

    /// Sets the hard maximum number of unique stored frames.
    #[must_use]
    pub const fn with_max_frames(mut self, max_frames: usize) -> Self {
        self.max_frames = max_frames;
        self
    }

    /// Sets the hard maximum recording duration in milliseconds.
    #[must_use]
    pub const fn with_max_duration_ms(mut self, max_duration_ms: u64) -> Self {
        self.max_duration_ms = max_duration_ms;
        self
    }

    /// Sets the hard byte budget for the encoded video container.
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Enables or disables static-frame deduplication.
    #[must_use]
    pub const fn with_deduplicate_unchanged_frames(mut self, deduplicate: bool) -> Self {
        self.deduplicate_unchanged_frames = deduplicate;
        self
    }

    /// Sets the output [`VideoContainerFormat`].
    #[must_use]
    pub const fn with_format(mut self, format: VideoContainerFormat) -> Self {
        self.format = format;
        self
    }

    /// Projects this video request's per-frame capture settings into a [`GranularScreenshotRequest`].
    #[must_use]
    pub const fn to_screenshot_request(&self) -> GranularScreenshotRequest {
        GranularScreenshotRequest {
            device_profile: self.device_profile,
            orientation: self.orientation,
            aspect_ratio: self.aspect_ratio,
            explicit_dimensions: self.explicit_dimensions,
            quality: self.quality,
            include_set_of_mark: self.include_set_of_mark,
            crop: self.crop,
            zoom_scale: self.zoom_scale,
        }
    }

    /// Validates all video and geometry parameters and returns the resolved geometry.
    pub fn resolve_geometry(&self) -> Result<ResolvedCaptureGeometry, CaptureError> {
        self.validate_fps()?;
        self.to_screenshot_request().resolve_geometry()
    }

    /// Validates FPS and converts this request into a sanitized [`VideoRecordingConfig`].
    pub fn to_recording_config(&self) -> Result<VideoRecordingConfig, CaptureError> {
        self.validate_fps()?;
        Ok(VideoRecordingConfig {
            fps: self.fps,
            max_frames: self.max_frames,
            max_duration_ms: self.max_duration_ms,
            max_bytes: self.max_bytes,
            include_set_of_mark: self.include_set_of_mark,
            deduplicate_unchanged_frames: self.deduplicate_unchanged_frames,
            format: self.format,
        }
        .sanitized())
    }

    const fn validate_fps(&self) -> Result<(), CaptureError> {
        if self.fps < MIN_RECORDING_FPS || self.fps > MAX_RECORDING_FPS {
            return Err(CaptureError::InvalidFps {
                requested: self.fps,
                min: MIN_RECORDING_FPS,
                max: MAX_RECORDING_FPS,
            });
        }
        Ok(())
    }
}
