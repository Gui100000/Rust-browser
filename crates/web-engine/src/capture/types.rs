use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::backend::EngineError;
use crate::layout::LayoutViewport;
use crate::recorder::RecordingError;
use crate::render::MAX_RENDER_DIMENSION;

use super::pipeline::validate_dimensions;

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
