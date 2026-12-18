#![forbid(unsafe_code)]
//! Granular Pure-Rust screenshot and video capture controls.
//!
//! Provides deterministic device profiles ([`CaptureDeviceProfile`]), horizontal/vertical
//! viewport orientation ([`ViewportOrientation`]), aspect ratio presets ([`AspectRatioPreset`]),
//! quality policies ([`CaptureQuality`]), exact AI pixel crop rectangles ([`PixelCropRect`]),
//! named Human spatial zoom presets ([`HumanZoomRegion`]), zoomed RGBA crop rasterization, and
//! granular screenshot/video request contracts ([`GranularScreenshotRequest`],
//! [`GranularVideoRequest`]) built directly on [`crate::render::CpuSoftwareRenderer`] and
//! [`crate::recorder::ViewportRecorder`] with strict OOM safety caps.

mod geometry;
mod pipeline;
mod requests;

#[cfg(test)]
mod tests;

use thiserror::Error;

use crate::backend::EngineError;
use crate::recorder::RecordingError;
use crate::render::MAX_RENDER_DIMENSION;

pub use self::geometry::{
    AspectRatioPreset, CaptureCropSpec, CaptureDeviceProfile, CaptureQuality, HumanZoomRegion,
    PixelCropRect, ResolvedCaptureGeometry, ViewportOrientation,
};
pub(crate) use self::pipeline::validate_dimensions;
pub use self::pipeline::{
    crop_and_zoom_rgba, render_granular_screenshot, render_granular_screenshot_with_scroll,
};
pub use self::requests::{
    GranularScreenshotRequest, GranularScreenshotResult, GranularVideoRequest,
};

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
    #[error("invalid crop rectangle {rect}: {reason}")]
    InvalidCropRect {
        /// Invalid rectangle.
        rect: PixelCropRect,
        /// Reason the rectangle was rejected.
        reason: String,
    },

    /// Crop rectangle extends outside the resolved viewport bounds.
    #[error("crop rectangle {rect} exceeds viewport bounds {viewport_width}x{viewport_height}")]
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

pub(super) const fn clamp_u8(val: u8, min: u8, max: u8) -> u8 {
    if val < min {
        min
    } else if val > max {
        max
    } else {
        val
    }
}
