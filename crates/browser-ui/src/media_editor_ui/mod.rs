//! Toolkit-agnostic UI state, commands, accessibility summaries, and responsive WCAG 2.2
//! layout geometry for the **Post-Capture Screenshot & Video Editor + Universal Export UI**.
//!
//! Mirrors the `file-normalizer` post-capture media editor semantics without introducing any
//! dependency on `file-normalizer`, keeping `browser-ui` strictly decoupled and portable:
//! - Zoom-out (`0.25x..1.0x`), actual size (`1.0x`), and zoom-in (`1.0x..=8.0x`) with named
//!   or normalized `(fx, fy)` focal anchor presets.
//! - Target dimension resizing (`1..=4096`) with `Exact`, `FitWithin`, and `Cover` aspect modes.
//! - Video target FPS retiming (`1..=60` FPS).
//! - Universal export format selection across image (`Png`, `Ppm`, `RawRgba`, `Jpeg`, `Webp`)
//!   and video (`AviPng`, `PngFrameSequence`, `Mp4`, `Webm`) targets.
//! - Every mutating command emitted by [`PostCaptureMediaEditorModel`] carries
//!   [`browser_core::TrustLevel::UserDirect`] so downstream application layers enforce explicit
//!   human provenance.

mod layout;
mod model;
#[cfg(test)]
mod tests;
mod types;

pub use self::layout::PostCaptureMediaEditorLayout;
pub use self::model::PostCaptureMediaEditorModel;
pub use self::types::{
    LoadedMediaCaptureSummary, MAX_MEDIA_CAPTURE_ID_LEN, MAX_MEDIA_DIMENSION, MAX_MEDIA_FPS,
    MAX_MEDIA_ZOOM_FACTOR, MIN_MEDIA_DIMENSION, MIN_MEDIA_FPS, MIN_MEDIA_ZOOM_FACTOR,
    MediaCaptureKind, MediaExportFormatOption, MediaFocalAnchorPreset, MediaResizeModeOption,
    MediaZoomPreset, PostCaptureMediaEditCommand, PostCaptureMediaEditorAccessibilitySummary,
};
