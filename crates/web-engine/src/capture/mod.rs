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

mod pipeline;
mod types;

#[cfg(test)]
mod tests;

#[cfg(doc)]
use crate::render::CpuSoftwareRenderer;

pub use self::pipeline::{
    GranularScreenshotRequest, GranularScreenshotResult, GranularVideoRequest,
    ResolvedCaptureGeometry, crop_and_zoom_rgba, render_granular_screenshot,
};
pub use self::types::{
    AspectRatioPreset, CaptureCropSpec, CaptureDeviceProfile, CaptureError, CaptureQuality,
    HumanZoomRegion, MAX_CAPTURE_DIMENSION, MAX_CAPTURE_TOTAL_PIXELS, MAX_CAPTURE_ZOOM_SCALE,
    MIN_CAPTURE_ZOOM_SCALE, PixelCropRect, ViewportOrientation,
};
