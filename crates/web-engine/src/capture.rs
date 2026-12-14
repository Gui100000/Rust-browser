#![forbid(unsafe_code)]
//! Granular Pure-Rust screenshot and video capture controls.
//!
//! Provides deterministic device profiles ([`CaptureDeviceProfile`]), horizontal/vertical
//! viewport orientation ([`ViewportOrientation`]), aspect ratio presets ([`AspectRatioPreset`]),
//! quality policies ([`CaptureQuality`]), exact AI pixel crop rectangles ([`PixelCropRect`]),
//! named Human spatial zoom presets ([`HumanZoomRegion`]), zoomed RGBA crop rasterization, and
//! granular screenshot/video request contracts ([`GranularScreenshotRequest`],
//! [`GranularVideoRequest`]) built directly on [`CpuSoftwareRenderer`] and
//! [`crate::recorder::ViewportRecorder`] with strict OOM safety caps.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::backend::{EngineError, SetOfMarkOverlay};
use crate::layout::LayoutViewport;
use crate::recorder::{
    DEFAULT_MAX_RECORDING_BYTES, DEFAULT_MAX_RECORDING_DURATION_MS, DEFAULT_MAX_RECORDING_FRAMES,
    DEFAULT_RECORDING_FPS, MAX_RECORDING_FPS, MIN_RECORDING_FPS, RecordingError,
    VideoContainerFormat, VideoRecordingConfig,
};
use crate::render::{
    CpuSoftwareRenderer, MAX_RENDER_DIMENSION, RenderMode, RenderedFrame, encode_rgba_png,
};
use crate::semantic::SemanticGraph;

/// Hard upper bound for any single capture dimension (width or height) in pixels (`4096px`).
pub const MAX_CAPTURE_DIMENSION: u32 = MAX_RENDER_DIMENSION;

/// Hard upper bound for total capture pixels (`4096 * 4096` = 16,777,216 pixels = 64 MiB RGBA8)
/// to prevent out-of-memory allocations.
pub const MAX_CAPTURE_TOTAL_PIXELS: u64 =
    (MAX_CAPTURE_DIMENSION as u64) * (MAX_CAPTURE_DIMENSION as u64);

/// Minimum supported integer zoom scale factor for region crops (`1x`).
pub const MIN_CAPTURE_ZOOM_SCALE: u8 = 1;

/// Maximum supported integer zoom scale factor for region crops (`4x`).
pub const MAX_CAPTURE_ZOOM_SCALE: u8 = 4;

/// Target device profile supplying default logical viewport dimensions, device pixel ratio (DPR),
/// and natural orientation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureDeviceProfile {
    /// Standard desktop/laptop viewport (`1280x720`, DPR `1.0`, Landscape).
    #[default]
    Desktop,
    /// Tablet viewport (`1024x768`, DPR `2.0`, Landscape).
    Tablet,
    /// Mobile phone viewport (`390x844`, DPR `3.0`, Portrait).
    Phone,
}

impl CaptureDeviceProfile {
    /// Returns the default logical `(width, height)` dimensions in CSS pixels for this device.
    #[must_use]
    pub const fn default_dimensions(self) -> (u32, u32) {
        match self {
            Self::Desktop => (1280, 720),
            Self::Tablet => (1024, 768),
            Self::Phone => (390, 844),
        }
    }

    /// Returns the default display pixel density scale factor (DPR) for this device.
    #[must_use]
    pub const fn default_scale_factor(self) -> f32 {
        match self {
            Self::Desktop => 1.0,
            Self::Tablet => 2.0,
            Self::Phone => 3.0,
        }
    }

    /// Returns the natural default [`ViewportOrientation`] for this device profile.
    #[must_use]
    pub const fn default_orientation(self) -> ViewportOrientation {
        match self {
            Self::Desktop | Self::Tablet => ViewportOrientation::Landscape,
            Self::Phone => ViewportOrientation::Portrait,
        }
    }

    /// Builds the default [`LayoutViewport`] for this device profile.
    #[must_use]
    pub fn default_viewport(self) -> LayoutViewport {
        let (w, h) = self.default_dimensions();
        LayoutViewport::new(w, h, self.default_scale_factor(), 1.0)
    }
}

/// Horizontal (`Landscape`) or vertical (`Portrait`) viewport orientation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewportOrientation {
    /// Horizontal orientation where `width >= height`.
    #[default]
    Landscape,
    /// Vertical orientation where `height >= width`.
    Portrait,
}

impl ViewportOrientation {
    /// Deterministically normalizes `(width, height)` to match this orientation:
    /// - [`Self::Landscape`] guarantees `out_width >= out_height`.
    /// - [`Self::Portrait`] guarantees `out_height >= out_width`.
    #[must_use]
    pub const fn apply(self, width: u32, height: u32) -> (u32, u32) {
        match self {
            Self::Landscape => {
                if width >= height {
                    (width, height)
                } else {
                    (height, width)
                }
            }
            Self::Portrait => {
                if height >= width {
                    (width, height)
                } else {
                    (height, width)
                }
            }
        }
    }

    /// Infers the orientation of `(width, height)` (`Landscape` when `width >= height`, else `Portrait`).
    #[must_use]
    pub const fn from_dimensions(width: u32, height: u32) -> Self {
        if width >= height {
            Self::Landscape
        } else {
            Self::Portrait
        }
    }

    /// Returns `true` if this orientation is [`Self::Landscape`].
    #[must_use]
    pub const fn is_landscape(self) -> bool {
        matches!(self, Self::Landscape)
    }

    /// Returns `true` if this orientation is [`Self::Portrait`].
    #[must_use]
    pub const fn is_portrait(self) -> bool {
        matches!(self, Self::Portrait)
    }

    /// Returns the opposite orientation (`Landscape <-> Portrait`).
    #[must_use]
    pub const fn rotated(self) -> Self {
        match self {
            Self::Landscape => Self::Portrait,
            Self::Portrait => Self::Landscape,
        }
    }
}

/// Standard and custom aspect ratio presets for granular viewport capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AspectRatioPreset {
    /// Widescreen 16:9 ratio.
    Ratio16x9,
    /// Classic 4:3 ratio.
    Ratio4x3,
    /// Widescreen 16:10 ratio.
    Ratio16x10,
    /// Photographic 3:2 ratio.
    Ratio3x2,
    /// Vertical 9:16 mobile ratio.
    Ratio9x16,
    /// Vertical 3:4 tablet/portrait ratio.
    Ratio3x4,
    /// Square 1:1 ratio.
    Ratio1x1,
    /// Custom positive integer aspect ratio (`width:height`). Zero components are rejected.
    Custom {
        /// Horizontal ratio component (must be `>= 1`).
        width: u32,
        /// Vertical ratio component (must be `>= 1`).
        height: u32,
    },
}

impl AspectRatioPreset {
    /// Returns the validated positive `(ratio_width, ratio_height)` pair for this preset.
    ///
    /// Returns [`CaptureError::InvalidAspectRatio`] if a [`Self::Custom`] preset has a zero width
    /// or height.
    pub const fn ratio_components(self) -> Result<(u32, u32), CaptureError> {
        match self {
            Self::Ratio16x9 => Ok((16, 9)),
            Self::Ratio4x3 => Ok((4, 3)),
            Self::Ratio16x10 => Ok((16, 10)),
            Self::Ratio3x2 => Ok((3, 2)),
            Self::Ratio9x16 => Ok((9, 16)),
            Self::Ratio3x4 => Ok((3, 4)),
            Self::Ratio1x1 => Ok((1, 1)),
            Self::Custom { width, height } => {
                if width == 0 || height == 0 {
                    Err(CaptureError::InvalidAspectRatio { width, height })
                } else {
                    Ok((width, height))
                }
            }
        }
    }

    /// Resolves `(base_width, base_height)` to concrete pixel dimensions matching this aspect
    /// ratio and `orientation`, enforcing hard OOM bounds.
    ///
    /// The long edge of `(base_width, base_height)` is preserved and the short edge is derived
    /// deterministically using rounded `u128` arithmetic (clamped to `>= 1`).
    pub fn resolve_dimensions(
        self,
        base_width: u32,
        base_height: u32,
        orientation: ViewportOrientation,
    ) -> Result<(u32, u32), CaptureError> {
        validate_dimensions(base_width, base_height)?;
        let (rw, rh) = self.ratio_components()?;
        let (orw, orh) = orientation.apply(rw, rh);
        let long_edge = u128::from(base_width.max(base_height));

        let (resolved_w, resolved_h) = match orientation {
            ViewportOrientation::Landscape => {
                let num = long_edge * u128::from(orh) + u128::from(orw) / 2;
                let h = (num / u128::from(orw)).max(1);
                (long_edge as u32, h as u32)
            }
            ViewportOrientation::Portrait => {
                let num = long_edge * u128::from(orw) + u128::from(orh) / 2;
                let w = (num / u128::from(orh)).max(1);
                (w as u32, long_edge as u32)
            }
        };

        validate_dimensions(resolved_w, resolved_h)?;
        Ok((resolved_w, resolved_h))
    }
}

/// Deterministic output quality and downscale/quantization policy for captured PNG frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureQuality {
    /// 50% output scale with 4-bit RGB channel quantization for minimal payload size.
    Low,
    /// 75% output scale with 6-bit RGB channel quantization for balanced size and fidelity.
    Medium,
    /// 100% output scale with 7-bit RGB channel quantization.
    High,
    /// 100% output scale with bit-exact 8-bit RGBA8 channels (default).
    #[default]
    Lossless,
}

impl CaptureQuality {
    /// Returns the deterministic `(numerator, denominator)` output dimension scaling ratio.
    #[must_use]
    pub const fn scale_ratio(self) -> (u32, u32) {
        match self {
            Self::Low => (1, 2),
            Self::Medium => (3, 4),
            Self::High | Self::Lossless => (1, 1),
        }
    }

    /// Returns the per-channel RGB bitmask applied during rasterization (`0xFF` = lossless).
    #[must_use]
    pub const fn channel_mask(self) -> u8 {
        match self {
            Self::Low => 0xF0,
            Self::Medium => 0xFC,
            Self::High => 0xFE,
            Self::Lossless => 0xFF,
        }
    }

    /// Returns `true` when this quality setting preserves exact 100% resolution and 8-bit RGBA8 pixels.
    #[must_use]
    pub const fn is_lossless(self) -> bool {
        matches!(self, Self::Lossless)
    }

    /// Computes output pixel dimensions after applying this quality level's scale ratio.
    #[must_use]
    pub const fn apply_dimensions(self, width: u32, height: u32) -> (u32, u32) {
        let (num, den) = self.scale_ratio();
        let out_w = ((width as u64) * (num as u64)) / (den as u64);
        let out_h = ((height as u64) * (num as u64)) / (den as u64);
        let w = if out_w == 0 { 1 } else { out_w as u32 };
        let h = if out_h == 0 { 1 } else { out_h as u32 };
        (w, h)
    }
}

/// Exact pixel-space crop rectangle for AI Agent visual inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixelCropRect {
    /// Horizontal offset from the left edge of the viewport in pixels.
    pub x: u32,
    /// Vertical offset from the top edge of the viewport in pixels.
    pub y: u32,
    /// Crop region width in pixels (must be `>= 1`).
    pub width: u32,
    /// Crop region height in pixels (must be `>= 1`).
    pub height: u32,
}

impl PixelCropRect {
    /// Creates a new [`PixelCropRect`].
    #[must_use]
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Validates that this crop rectangle has non-zero dimensions and fits completely within
    /// `(viewport_width, viewport_height)` using overflow-safe arithmetic.
    pub fn validate_within(
        self,
        viewport_width: u32,
        viewport_height: u32,
    ) -> Result<Self, CaptureError> {
        if self.width == 0 || self.height == 0 {
            return Err(CaptureError::InvalidCropRect {
                rect: self,
                reason: "crop width and height must both be at least 1 pixel".to_owned(),
            });
        }
        let end_x = self.x.checked_add(self.width);
        let end_y = self.y.checked_add(self.height);
        if end_x.is_none_or(|ex| ex > viewport_width) || end_y.is_none_or(|ey| ey > viewport_height)
        {
            return Err(CaptureError::CropOutOfBounds {
                rect: self,
                viewport_width,
                viewport_height,
            });
        }
        Ok(self)
    }
}

/// Named spatial zoom presets for Human users to focus on common viewport regions without
/// computing raw pixel coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanZoomRegion {
    /// Entire viewport (`100% x 100%`).
    #[default]
    FullViewport,
    /// Top half of the viewport (`100% x 50%`).
    Top,
    /// Centered region (`50% x 50%` centered horizontally and vertically).
    Center,
    /// Bottom half of the viewport (`100% x 50%`).
    Bottom,
    /// Left half of the viewport (`50% x 100%`).
    Left,
    /// Right half of the viewport (`50% x 100%`).
    Right,
    /// Top-left quadrant (`50% x 50%`).
    TopLeft,
    /// Top-right quadrant (`50% x 50%`).
    TopRight,
    /// Bottom-left quadrant (`50% x 50%`).
    BottomLeft,
    /// Bottom-right quadrant (`50% x 50%`).
    BottomRight,
}

impl HumanZoomRegion {
    /// All 9 directional/quadrant spatial zoom presets (excluding [`Self::FullViewport`]).
    pub const SPATIAL_PRESETS: [Self; 9] = [
        Self::Top,
        Self::Center,
        Self::Bottom,
        Self::Left,
        Self::Right,
        Self::TopLeft,
        Self::TopRight,
        Self::BottomLeft,
        Self::BottomRight,
    ];

    /// Resolves this human spatial preset deterministically to a valid in-bounds [`PixelCropRect`]
    /// for any positive `(viewport_width, viewport_height)`.
    pub fn resolve_rect(
        self,
        viewport_width: u32,
        viewport_height: u32,
    ) -> Result<PixelCropRect, CaptureError> {
        validate_dimensions(viewport_width, viewport_height)?;
        let half_w = (viewport_width / 2).max(1);
        let half_h = (viewport_height / 2).max(1);
        let right_x = viewport_width.saturating_sub(half_w);
        let bottom_y = viewport_height.saturating_sub(half_h);
        let center_x = viewport_width.saturating_sub(half_w) / 2;
        let center_y = viewport_height.saturating_sub(half_h) / 2;

        let rect = match self {
            Self::FullViewport => PixelCropRect::new(0, 0, viewport_width, viewport_height),
            Self::Top => PixelCropRect::new(0, 0, viewport_width, half_h),
            Self::Center => PixelCropRect::new(center_x, center_y, half_w, half_h),
            Self::Bottom => PixelCropRect::new(0, bottom_y, viewport_width, half_h),
            Self::Left => PixelCropRect::new(0, 0, half_w, viewport_height),
            Self::Right => PixelCropRect::new(right_x, 0, half_w, viewport_height),
            Self::TopLeft => PixelCropRect::new(0, 0, half_w, half_h),
            Self::TopRight => PixelCropRect::new(right_x, 0, half_w, half_h),
            Self::BottomLeft => PixelCropRect::new(0, bottom_y, half_w, half_h),
            Self::BottomRight => PixelCropRect::new(right_x, bottom_y, half_w, half_h),
        };
        rect.validate_within(viewport_width, viewport_height)
    }
}

/// Crop selection mode supporting full-viewport capture, exact AI pixel bounds, and named Human
/// spatial presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureCropSpec {
    /// Capture the full resolved viewport without cropping.
    #[default]
    Full,
    /// Crop to an exact pixel rectangle (primarily for AI agents).
    ExactPixels(PixelCropRect),
    /// Crop to a named spatial region preset (primarily for Human users).
    HumanPreset(HumanZoomRegion),
}

impl CaptureCropSpec {
    /// Resolves this crop specification into a validated [`PixelCropRect`] within
    /// `(viewport_width, viewport_height)`.
    pub fn resolve_rect(
        self,
        viewport_width: u32,
        viewport_height: u32,
    ) -> Result<PixelCropRect, CaptureError> {
        validate_dimensions(viewport_width, viewport_height)?;
        match self {
            Self::Full => Ok(PixelCropRect::new(0, 0, viewport_width, viewport_height)),
            Self::ExactPixels(rect) => rect.validate_within(viewport_width, viewport_height),
            Self::HumanPreset(region) => region.resolve_rect(viewport_width, viewport_height),
        }
    }
}

/// Errors returned during granular screenshot or video capture validation and execution.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CaptureError {
    /// A custom aspect ratio specified a zero width or zero height.
    #[error("invalid aspect ratio {width}:{height} (both components must be >= 1)")]
    InvalidAspectRatio {
        /// Horizontal ratio component.
        width: u32,
        /// Vertical ratio component.
        height: u32,
    },

    /// Explicit or resolved dimensions had a zero width or zero height.
    #[error("invalid capture dimensions {width}x{height} (both must be >= 1)")]
    InvalidDimensions {
        /// Width in pixels.
        width: u32,
        /// Height in pixels.
        height: u32,
    },

    /// Requested or zoomed capture dimensions exceed hard OOM safety caps.
    #[error(
        "capture dimensions {width}x{height} exceed safety limits (max edge {max_dimension}px, max pixels {max_pixels})"
    )]
    DimensionsExceedLimit {
        /// Requested width in pixels.
        width: u32,
        /// Requested height in pixels.
        height: u32,
        /// Maximum permitted single edge in pixels.
        max_dimension: u32,
        /// Maximum permitted total pixel count.
        max_pixels: u64,
    },

    /// Crop rectangle is structurally invalid (e.g., zero width or height).
    #[error("invalid crop rectangle {rect:?}: {reason}")]
    InvalidCropRect {
        /// Invalid rectangle.
        rect: PixelCropRect,
        /// Reason the rectangle was rejected.
        reason: String,
    },

    /// Crop rectangle extends outside the resolved viewport bounds.
    #[error("crop rectangle {rect:?} exceeds viewport bounds {viewport_width}x{viewport_height}")]
    CropOutOfBounds {
        /// Out-of-bounds rectangle.
        rect: PixelCropRect,
        /// Resolved viewport width in pixels.
        viewport_width: u32,
        /// Resolved viewport height in pixels.
        viewport_height: u32,
    },

    /// Requested zoom scale is outside `MIN_CAPTURE_ZOOM_SCALE..=MAX_CAPTURE_ZOOM_SCALE`.
    #[error("invalid zoom scale {requested} (must be within {min}..={max})")]
    InvalidZoomScale {
        /// Requested zoom scale factor.
        requested: u8,
        /// Minimum allowed zoom scale.
        min: u8,
        /// Maximum allowed zoom scale.
        max: u8,
    },

    /// Requested video FPS is outside `MIN_RECORDING_FPS..=MAX_RECORDING_FPS`.
    #[error("invalid video fps {requested} (must be within {min}..={max})")]
    InvalidFps {
        /// Requested FPS value.
        requested: u8,
        /// Minimum allowed FPS.
        min: u8,
        /// Maximum allowed FPS.
        max: u8,
    },

    /// Underlying web engine error.
    #[error("engine error during granular capture: {0}")]
    Engine(#[from] EngineError),

    /// Underlying viewport recorder error.
    #[error("recording error during granular capture: {0}")]
    Recording(#[from] RecordingError),
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orientation_apply_normalizes_landscape_and_portrait() {
        assert_eq!(ViewportOrientation::Landscape.apply(720, 1280), (1280, 720));
        assert_eq!(ViewportOrientation::Landscape.apply(1280, 720), (1280, 720));
        assert_eq!(ViewportOrientation::Portrait.apply(1280, 720), (720, 1280));
        assert_eq!(ViewportOrientation::Portrait.apply(390, 844), (390, 844));
        assert_eq!(
            ViewportOrientation::from_dimensions(800, 600),
            ViewportOrientation::Landscape
        );
        assert_eq!(
            ViewportOrientation::from_dimensions(600, 800),
            ViewportOrientation::Portrait
        );
        assert_eq!(
            ViewportOrientation::Landscape.rotated(),
            ViewportOrientation::Portrait
        );
    }

    #[test]
    fn aspect_ratio_resolution_respects_orientation_and_rejects_zero() {
        assert_eq!(
            AspectRatioPreset::Ratio4x3
                .resolve_dimensions(1280, 720, ViewportOrientation::Landscape)
                .expect("4:3 landscape"),
            (1280, 960)
        );
        assert_eq!(
            AspectRatioPreset::Ratio16x9
                .resolve_dimensions(1280, 720, ViewportOrientation::Portrait)
                .expect("16:9 portrait"),
            (720, 1280)
        );
        assert_eq!(
            AspectRatioPreset::Ratio1x1
                .resolve_dimensions(800, 600, ViewportOrientation::Landscape)
                .expect("1:1 square"),
            (800, 800)
        );
        assert_eq!(
            AspectRatioPreset::Custom {
                width: 0,
                height: 9
            }
            .ratio_components(),
            Err(CaptureError::InvalidAspectRatio {
                width: 0,
                height: 9
            })
        );
        assert_eq!(
            AspectRatioPreset::Custom {
                width: 16,
                height: 0
            }
            .ratio_components(),
            Err(CaptureError::InvalidAspectRatio {
                width: 16,
                height: 0
            })
        );
    }

    #[test]
    fn pixel_crop_validation_rejects_zero_out_of_bounds_and_overflow() {
        assert!(matches!(
            PixelCropRect::new(0, 0, 0, 10).validate_within(100, 100),
            Err(CaptureError::InvalidCropRect { .. })
        ));
        assert!(matches!(
            PixelCropRect::new(50, 50, 51, 10).validate_within(100, 100),
            Err(CaptureError::CropOutOfBounds { .. })
        ));
        assert!(matches!(
            PixelCropRect::new(u32::MAX, 0, 1, 10).validate_within(100, 100),
            Err(CaptureError::CropOutOfBounds { .. })
        ));
        assert_eq!(
            PixelCropRect::new(10, 20, 90, 80).validate_within(100, 100),
            Ok(PixelCropRect::new(10, 20, 90, 80))
        );
    }

    #[test]
    fn human_zoom_presets_are_valid_even_on_1x1_viewport() {
        for region in HumanZoomRegion::SPATIAL_PRESETS {
            let rect = region.resolve_rect(1, 1).expect("valid on 1x1");
            assert_eq!(rect, PixelCropRect::new(0, 0, 1, 1));
        }
        assert_eq!(
            HumanZoomRegion::FullViewport
                .resolve_rect(1, 1)
                .expect("full on 1x1"),
            PixelCropRect::new(0, 0, 1, 1)
        );
    }

    #[test]
    fn crop_and_zoom_rgba_replicates_pixels_accurately() {
        // 2x2 image: TL=red, TR=green, BL=blue, BR=white
        let src: Vec<u8> = vec![
            255, 0, 0, 255, 0, 255, 0, 255, // row 0
            0, 0, 255, 255, 255, 255, 255, 255, // row 1
        ];
        // Crop bottom-right 1x1 pixel (white) and zoom 2x -> 2x2 all white
        let (w, h, out) = crop_and_zoom_rgba(
            &src,
            2,
            2,
            PixelCropRect::new(1, 1, 1, 1),
            2,
            CaptureQuality::Lossless,
        )
        .expect("crop and zoom");
        assert_eq!((w, h), (2, 2));
        assert_eq!(out, vec![255u8; 16]);
    }

    #[test]
    fn granular_screenshot_result_debug_omits_raw_png_bytes() {
        let res = GranularScreenshotResult {
            width: 64,
            height: 64,
            viewport_width: 128,
            viewport_height: 128,
            device_profile: CaptureDeviceProfile::Desktop,
            orientation: ViewportOrientation::Landscape,
            aspect_ratio: Some(AspectRatioPreset::Ratio1x1),
            applied_crop: PixelCropRect::new(0, 0, 64, 64),
            zoom_scale: 1,
            quality: CaptureQuality::Lossless,
            mode_used: RenderMode::CpuSoftware,
            som_marker_count: 2,
            png_bytes: vec![0xAA; 4096],
        };
        let dbg = format!("{res:?}");
        assert!(dbg.contains("png_bytes_len: 4096"));
        assert!(dbg.len() < 600);
    }
}
