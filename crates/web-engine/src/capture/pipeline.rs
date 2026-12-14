use std::fmt;

use serde::{Deserialize, Serialize};

use crate::backend::SetOfMarkOverlay;
use crate::layout::LayoutViewport;
use crate::recorder::{
    DEFAULT_MAX_RECORDING_BYTES, DEFAULT_MAX_RECORDING_DURATION_MS, DEFAULT_MAX_RECORDING_FRAMES,
    DEFAULT_RECORDING_FPS, MAX_RECORDING_FPS, MIN_RECORDING_FPS, VideoContainerFormat,
    VideoRecordingConfig,
};
use crate::render::{CpuSoftwareRenderer, RenderMode, RenderedFrame, encode_rgba_png};
use crate::semantic::SemanticGraph;

use super::types::{
    AspectRatioPreset, CaptureCropSpec, CaptureDeviceProfile, CaptureError, CaptureQuality,
    MAX_CAPTURE_DIMENSION, MAX_CAPTURE_TOTAL_PIXELS, MAX_CAPTURE_ZOOM_SCALE,
    MIN_CAPTURE_ZOOM_SCALE, PixelCropRect, ViewportOrientation,
};

/// Fully validated and resolved geometry for a granular screenshot or video capture request.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ResolvedCaptureGeometry {
    /// Device profile used as baseline.
    pub device_profile: CaptureDeviceProfile,
    /// Resolved viewport orientation.
    pub orientation: ViewportOrientation,
    /// Optional aspect ratio preset applied during resolution.
    pub aspect_ratio: Option<AspectRatioPreset>,
    /// Resolved [`LayoutViewport`] passed to layout and software rasterization.
    pub viewport: LayoutViewport,
    /// Validated crop rectangle in resolved viewport pixel coordinates.
    pub crop_rect: PixelCropRect,
    /// Validated integer zoom scale factor (`1..=4`).
    pub zoom_scale: u8,
    /// Applied [`CaptureQuality`] policy.
    pub quality: CaptureQuality,
    /// Final encoded PNG width in pixels (after crop, zoom, and quality scaling).
    pub output_width: u32,
    /// Final encoded PNG height in pixels (after crop, zoom, and quality scaling).
    pub output_height: u32,
}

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

/// Validates that `(width, height)` are non-zero and within hard OOM safety caps.
pub(crate) const fn validate_dimensions(width: u32, height: u32) -> Result<(), CaptureError> {
    if width == 0 || height == 0 {
        return Err(CaptureError::InvalidDimensions { width, height });
    }
    let total_pixels = (width as u64) * (height as u64);
    if width > MAX_CAPTURE_DIMENSION
        || height > MAX_CAPTURE_DIMENSION
        || total_pixels > MAX_CAPTURE_TOTAL_PIXELS
    {
        return Err(CaptureError::DimensionsExceedLimit {
            width,
            height,
            max_dimension: MAX_CAPTURE_DIMENSION,
            max_pixels: MAX_CAPTURE_TOTAL_PIXELS,
        });
    }
    Ok(())
}

/// Pure-Rust RGBA8 crop + nearest-neighbor zoom + quality scaling/quantization.
///
/// Maps each destination pixel `(ox, oy)` directly to its source pixel inside `crop_rect` without
/// allocating an intermediate zoomed buffer.
pub fn crop_and_zoom_rgba(
    src_rgba: &[u8],
    src_width: u32,
    src_height: u32,
    crop_rect: PixelCropRect,
    zoom_scale: u8,
    quality: CaptureQuality,
) -> Result<(u32, u32, Vec<u8>), CaptureError> {
    validate_dimensions(src_width, src_height)?;
    if !(MIN_CAPTURE_ZOOM_SCALE..=MAX_CAPTURE_ZOOM_SCALE).contains(&zoom_scale) {
        return Err(CaptureError::InvalidZoomScale {
            requested: zoom_scale,
            min: MIN_CAPTURE_ZOOM_SCALE,
            max: MAX_CAPTURE_ZOOM_SCALE,
        });
    }
    let crop = crop_rect.validate_within(src_width, src_height)?;

    let expected_src_len = (src_width as usize)
        .saturating_mul(src_height as usize)
        .saturating_mul(4);
    if src_rgba.len() < expected_src_len {
        return Err(CaptureError::InvalidDimensions {
            width: src_width,
            height: src_height,
        });
    }

    let zoomed_w_u64 = u64::from(crop.width).saturating_mul(u64::from(zoom_scale));
    let zoomed_h_u64 = u64::from(crop.height).saturating_mul(u64::from(zoom_scale));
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

    let (out_w, out_h) = quality.apply_dimensions(zoomed_w_u64 as u32, zoomed_h_u64 as u32);
    validate_dimensions(out_w, out_h)?;

    let mask = quality.channel_mask();
    let out_len = (out_w as usize)
        .saturating_mul(out_h as usize)
        .saturating_mul(4);
    let mut out = vec![0u8; out_len];

    let src_stride = (src_width as usize) * 4;
    let dst_stride = (out_w as usize) * 4;

    for oy in 0..out_h {
        let sy = crop.y + ((u64::from(oy) * u64::from(crop.height)) / u64::from(out_h)) as u32;
        let src_row = (sy as usize) * src_stride;
        let dst_row = (oy as usize) * dst_stride;

        for ox in 0..out_w {
            let sx = crop.x + ((u64::from(ox) * u64::from(crop.width)) / u64::from(out_w)) as u32;
            let sidx = src_row + (sx as usize) * 4;
            let didx = dst_row + (ox as usize) * 4;

            out[didx] = src_rgba[sidx] & mask;
            out[didx + 1] = src_rgba[sidx + 1] & mask;
            out[didx + 2] = src_rgba[sidx + 2] & mask;
            out[didx + 3] = src_rgba[sidx + 3];
        }
    }

    Ok((out_w, out_h, out))
}

/// Renders a granular screenshot from `graph` and optional `som` overlay using `geometry` and
/// [`CpuSoftwareRenderer`], applying RGBA crop, zoom, quality policy, and Pure-Rust PNG encoding.
pub fn render_granular_screenshot(
    renderer: &CpuSoftwareRenderer,
    graph: &SemanticGraph,
    som: Option<&SetOfMarkOverlay>,
    geometry: &ResolvedCaptureGeometry,
) -> Result<GranularScreenshotResult, CaptureError> {
    let (vw, vh, rgba, som_marker_count) = renderer.rasterize_rgba(graph, som, geometry.viewport);
    let (out_w, out_h, processed_rgba) = crop_and_zoom_rgba(
        &rgba,
        vw,
        vh,
        geometry.crop_rect,
        geometry.zoom_scale,
        geometry.quality,
    )?;
    let png_bytes = encode_rgba_png(out_w, out_h, &processed_rgba);

    Ok(GranularScreenshotResult {
        width: out_w,
        height: out_h,
        viewport_width: vw,
        viewport_height: vh,
        device_profile: geometry.device_profile,
        orientation: geometry.orientation,
        aspect_ratio: geometry.aspect_ratio,
        applied_crop: geometry.crop_rect,
        zoom_scale: geometry.zoom_scale,
        quality: geometry.quality,
        mode_used: RenderMode::CpuSoftware,
        som_marker_count,
        png_bytes,
    })
}

const fn clamp_u8(val: u8, min: u8, max: u8) -> u8 {
    if val < min {
        min
    } else if val > max {
        max
    } else {
        val
    }
}
