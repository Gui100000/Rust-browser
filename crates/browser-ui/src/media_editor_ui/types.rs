//! Domain constants, option enums, presets, commands, and accessibility summary types
//! for the Post-Capture Media Editor UI.

use browser_core::TrustLevel;
use serde::{Deserialize, Serialize};

/// Minimum allowed post-capture zoom-out factor (`0.25x`).
pub const MIN_MEDIA_ZOOM_FACTOR: f32 = 0.25;

/// Maximum allowed post-capture zoom-in factor (`8.0x`).
pub const MAX_MEDIA_ZOOM_FACTOR: f32 = 8.0;

/// Minimum allowed target width or height in pixels (`1`).
pub const MIN_MEDIA_DIMENSION: u32 = 1;

/// Maximum allowed target width or height in pixels (`4096`).
pub const MAX_MEDIA_DIMENSION: u32 = 4096;

/// Minimum allowed post-capture video target FPS (`1` FPS).
pub const MIN_MEDIA_FPS: u8 = 1;

/// Maximum allowed post-capture video target FPS (`60` FPS).
pub const MAX_MEDIA_FPS: u8 = 60;

/// Maximum allowed character length for capture identifiers and status messages.
pub const MAX_MEDIA_CAPTURE_ID_LEN: usize = 256;

/// Kind of post-capture media artifact loaded into [`super::PostCaptureMediaEditorModel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaCaptureKind {
    /// Static viewport or element screenshot capture.
    #[default]
    Screenshot,
    /// Multi-frame viewport video recording capture.
    Video,
}

impl MediaCaptureKind {
    /// Returns a concise human-readable label for this capture kind.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Screenshot => "Screenshot",
            Self::Video => "Video",
        }
    }
}

/// Universal export format option presented in the Post-Capture Media Editor UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaExportFormatOption {
    /// Lossless Portable Network Graphics (`.png`).
    #[default]
    Png,
    /// Uncompressed Portable Pixmap (`.ppm`).
    Ppm,
    /// Raw 8-bit RGBA pixel buffer (`.rgba`).
    RawRgba,
    /// Motion-PNG AVI container (`.avi`).
    AviPng,
    /// Indexed Pure-Rust PNG frame sequence container (`.pfs1`).
    PngFrameSequence,
    /// JPEG raster image (`.jpg`).
    Jpeg,
    /// WebP image (`.webp`).
    Webp,
    /// MPEG-4 video container (`.mp4`).
    Mp4,
    /// WebM video container (`.webm`).
    Webm,
}

impl MediaExportFormatOption {
    /// All supported screenshot/image export formats.
    pub const SCREENSHOT_FORMATS: [Self; 5] =
        [Self::Png, Self::Jpeg, Self::Webp, Self::Ppm, Self::RawRgba];

    /// All supported video export formats.
    pub const VIDEO_FORMATS: [Self; 4] =
        [Self::AviPng, Self::PngFrameSequence, Self::Mp4, Self::Webm];

    /// Returns the canonical lowercase file extension (without leading dot) for this format.
    #[must_use]
    pub const fn canonical_extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Ppm => "ppm",
            Self::RawRgba => "rgba",
            Self::AviPng => "avi",
            Self::PngFrameSequence => "pfs1",
            Self::Jpeg => "jpg",
            Self::Webp => "webp",
            Self::Mp4 => "mp4",
            Self::Webm => "webm",
        }
    }

    /// Returns a human-readable label suitable for buttons, dropdowns, and screen readers.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Png => "PNG Image (.png)",
            Self::Ppm => "PPM Bitmap (.ppm)",
            Self::RawRgba => "Raw RGBA (.rgba)",
            Self::AviPng => "AVI Motion-PNG (.avi)",
            Self::PngFrameSequence => "PNG Frame Sequence (.pfs1)",
            Self::Jpeg => "JPEG Image (.jpg)",
            Self::Webp => "WebP Image (.webp)",
            Self::Mp4 => "MP4 Video (.mp4)",
            Self::Webm => "WebM Video (.webm)",
        }
    }

    /// Returns `true` if this export format targets a video/frame-sequence container.
    #[must_use]
    pub const fn is_video(self) -> bool {
        matches!(
            self,
            Self::AviPng | Self::PngFrameSequence | Self::Mp4 | Self::Webm
        )
    }

    /// Returns the canonical list of export formats matching `kind`.
    #[must_use]
    pub const fn options_for_kind(kind: MediaCaptureKind) -> &'static [Self] {
        match kind {
            MediaCaptureKind::Screenshot => &Self::SCREENSHOT_FORMATS,
            MediaCaptureKind::Video => &Self::VIDEO_FORMATS,
        }
    }

    /// Returns the recommended default export format for `kind`.
    #[must_use]
    pub const fn default_for_kind(kind: MediaCaptureKind) -> Self {
        match kind {
            MediaCaptureKind::Screenshot => Self::Png,
            MediaCaptureKind::Video => Self::AviPng,
        }
    }
}

/// Aspect-ratio resize mode option for post-capture media editing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaResizeModeOption {
    /// Stretch or squash to the exact target `width x height`.
    #[default]
    Exact,
    /// Preserve source aspect ratio so the output fits completely within `width x height`.
    FitWithin,
    /// Preserve source aspect ratio to cover `width x height`, center-cropping excess edges.
    Cover,
}

impl MediaResizeModeOption {
    /// All resize mode options in canonical display order.
    pub const ALL: [Self; 3] = [Self::Exact, Self::FitWithin, Self::Cover];

    /// Returns a concise human-readable label for this resize mode.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Exact => "Exact",
            Self::FitWithin => "Fit Within",
            Self::Cover => "Cover",
        }
    }
}

/// Named or normalized `(fx, fy)` focal anchor preset for post-capture zoom operations.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MediaFocalAnchorPreset {
    /// Center of the frame `(0.5, 0.5)`.
    #[default]
    Center,
    /// Top-left corner `(0.0, 0.0)`.
    TopLeft,
    /// Top-right corner `(1.0, 0.0)`.
    TopRight,
    /// Bottom-left corner `(0.0, 1.0)`.
    BottomLeft,
    /// Bottom-right corner `(1.0, 1.0)`.
    BottomRight,
    /// Explicit normalized focal coordinates in `0.0..=1.0`.
    Normalized {
        /// Horizontal focal coordinate in `0.0..=1.0`.
        fx: f32,
        /// Vertical focal coordinate in `0.0..=1.0`.
        fy: f32,
    },
}

impl MediaFocalAnchorPreset {
    /// Named focal anchor presets offered as quick-select buttons in the editor UI.
    pub const NAMED_PRESETS: [Self; 5] = [
        Self::Center,
        Self::TopLeft,
        Self::TopRight,
        Self::BottomLeft,
        Self::BottomRight,
    ];

    /// Resolves this preset into finite, clamped `(fx, fy)` coordinates in `0.0..=1.0`.
    #[must_use]
    pub fn normalized_coords(self) -> (f32, f32) {
        match self {
            Self::Center => (0.5, 0.5),
            Self::TopLeft => (0.0, 0.0),
            Self::TopRight => (1.0, 0.0),
            Self::BottomLeft => (0.0, 1.0),
            Self::BottomRight => (1.0, 1.0),
            Self::Normalized { fx, fy } => (
                if fx.is_finite() {
                    fx.clamp(0.0, 1.0)
                } else {
                    0.5
                },
                if fy.is_finite() {
                    fy.clamp(0.0, 1.0)
                } else {
                    0.5
                },
            ),
        }
    }

    /// Returns a concise human-readable label for this focal anchor preset.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Center => "Center",
            Self::TopLeft => "Top-Left",
            Self::TopRight => "Top-Right",
            Self::BottomLeft => "Bottom-Left",
            Self::BottomRight => "Bottom-Right",
            Self::Normalized { .. } => "Custom",
        }
    }
}

/// Quick-select zoom preset combining zoom-out (`0.25x..1.0x`), `1.0x`, and zoom-in (`1.0x..=8.0x`)
/// with a [`MediaFocalAnchorPreset`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MediaZoomPreset {
    /// Zoom scale factor in `0.25..=8.0`.
    pub factor: f32,
    /// Focal anchor preset associated with this zoom preset.
    #[serde(default)]
    pub focal_anchor: MediaFocalAnchorPreset,
}

impl MediaZoomPreset {
    /// Standard zoom-out, actual-size, and zoom-in factor presets centered on `(0.5, 0.5)`.
    pub const STANDARD_PRESETS: [Self; 7] = [
        Self::new(0.25, MediaFocalAnchorPreset::Center),
        Self::new(0.5, MediaFocalAnchorPreset::Center),
        Self::new(0.75, MediaFocalAnchorPreset::Center),
        Self::new(1.0, MediaFocalAnchorPreset::Center),
        Self::new(2.0, MediaFocalAnchorPreset::Center),
        Self::new(4.0, MediaFocalAnchorPreset::Center),
        Self::new(8.0, MediaFocalAnchorPreset::Center),
    ];

    /// Constructs a new [`MediaZoomPreset`] with `factor` and `focal_anchor`.
    #[must_use]
    pub const fn new(factor: f32, focal_anchor: MediaFocalAnchorPreset) -> Self {
        Self {
            factor,
            focal_anchor,
        }
    }

    /// Returns a clamped finite zoom factor within [`MIN_MEDIA_ZOOM_FACTOR`]..=[`MAX_MEDIA_ZOOM_FACTOR`].
    #[must_use]
    pub fn clamped_factor(self) -> f32 {
        if self.factor.is_finite() {
            self.factor
                .clamp(MIN_MEDIA_ZOOM_FACTOR, MAX_MEDIA_ZOOM_FACTOR)
        } else {
            1.0
        }
    }

    /// Returns a concise human-readable label (e.g., `"0.5x"`, `"1x"`, `"2x"`).
    #[must_use]
    pub fn label(self) -> String {
        let f = self.clamped_factor();
        if (f.fract()).abs() < f32::EPSILON {
            format!("{f:.0}x")
        } else {
            format!("{f:.2}x")
        }
    }
}

impl Default for MediaZoomPreset {
    fn default() -> Self {
        Self::new(1.0, MediaFocalAnchorPreset::Center)
    }
}

/// Summary of the currently loaded screenshot or video capture in [`super::PostCaptureMediaEditorModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedMediaCaptureSummary {
    /// Stable identifier of the captured media artifact.
    pub capture_id: String,
    /// Whether this capture is a static screenshot or multi-frame video.
    pub kind: MediaCaptureKind,
    /// Human-readable source format label (e.g. `"png"`, `"avi_png"`, `"pfs1"`).
    pub source_format: String,
    /// Source width in pixels (`1..=4096`).
    pub source_width: u32,
    /// Source height in pixels (`1..=4096`).
    pub source_height: u32,
    /// Optional source video FPS (`1..=60`) when `kind == MediaCaptureKind::Video`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_fps: Option<u8>,
    /// Optional total captured frame count when `kind == MediaCaptureKind::Video`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_count: Option<u32>,
}

/// Typed `UserDirect`-intended UI command emitted by [`super::PostCaptureMediaEditorModel`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum PostCaptureMediaEditCommand {
    /// Applies the validated post-capture edits (zoom, focal point, resize, optional FPS) and
    /// exports the result in `export_format`.
    ApplyAndExport {
        /// Identifier of the capture to edit and export.
        capture_id: String,
        /// Validated zoom factor in `0.25..=8.0`.
        zoom_factor: f32,
        /// Normalized horizontal focal point in `0.0..=1.0`.
        focal_x: f32,
        /// Normalized vertical focal point in `0.0..=1.0`.
        focal_y: f32,
        /// Target output width in pixels (`1..=4096`).
        target_width: u32,
        /// Target output height in pixels (`1..=4096`).
        target_height: u32,
        /// Aspect-ratio handling mode (`Exact`, `FitWithin`, or `Cover`).
        resize_mode: MediaResizeModeOption,
        /// Optional target FPS (`1..=60`) for video captures.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_fps: Option<u8>,
        /// Selected universal export format.
        export_format: MediaExportFormatOption,
        /// Provenance trust level intended by the human UI (`TrustLevel::UserDirect`).
        intended_trust: TrustLevel,
    },
    /// Resets all pending post-capture edits for `capture_id` back to source defaults.
    ResetEdits {
        /// Identifier of the capture whose edits should be reset.
        capture_id: String,
    },
}

/// Accessible summary of [`super::PostCaptureMediaEditorModel`] included in [`crate::AccessibilitySnapshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PostCaptureMediaEditorAccessibilitySummary {
    /// Whether a screenshot or video capture is currently loaded in the editor.
    pub has_loaded_capture: bool,
    /// Loaded capture identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_id: Option<String>,
    /// Loaded capture kind (`Screenshot` or `Video`), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_kind: Option<MediaCaptureKind>,
    /// Concise screen-reader status summary describing active edit parameters or export status.
    pub status_summary: String,
    /// Active validation error message, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_error: Option<String>,
}
