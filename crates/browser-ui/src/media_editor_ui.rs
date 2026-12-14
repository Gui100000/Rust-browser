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

use browser_core::{CoreError, DeviceFormFactor, TrustLevel, default_ui_language};
use serde::{Deserialize, Serialize};

use crate::layout::{Rect, ResponsiveLayout};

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

const fn is_bidi_or_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Kind of post-capture media artifact loaded into [`PostCaptureMediaEditorModel`].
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

/// Summary of the currently loaded screenshot or video capture in [`PostCaptureMediaEditorModel`].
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

/// Typed `UserDirect`-intended UI command emitted by [`PostCaptureMediaEditorModel`].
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

/// Accessible summary of [`PostCaptureMediaEditorModel`] included in [`crate::AccessibilitySnapshot`].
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

/// Deterministic screen-space bounds for the Post-Capture Media Editor controls across Desktop,
/// Tablet, and Phone (Portrait & Landscape, 100%/200% zoom).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PostCaptureMediaEditorLayout {
    /// Outer container rectangle clamped within `safe_area_rect`.
    pub panel_rect: Rect,
    /// Zoom preset / slider control rectangle (`>= 24px`).
    pub zoom_controls_rect: Rect,
    /// Focal anchor selector control rectangle (`>= 24px`).
    pub focal_anchor_rect: Rect,
    /// Target width/height & resize mode control rectangle (`>= 24px`).
    pub resize_controls_rect: Rect,
    /// Export format selector control rectangle (`>= 24px`).
    pub export_format_rect: Rect,
    /// `Apply & Export` primary submit button rectangle (`>= 24px`).
    pub apply_export_button_rect: Rect,
    /// `Reset Edits` secondary button rectangle (`>= 24px`).
    pub reset_button_rect: Rect,
}

/// Toolkit-agnostic view model for the Post-Capture Screenshot & Video Editor + Universal Export UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PostCaptureMediaEditorModel {
    /// Currently loaded screenshot or video capture summary, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_capture: Option<LoadedMediaCaptureSummary>,
    /// Editable zoom scale factor (`0.25..=8.0`).
    pub zoom_factor: f32,
    /// Selected focal anchor preset (`Center`, corners, or normalized `(fx, fy)`).
    #[serde(default)]
    pub focal_anchor: MediaFocalAnchorPreset,
    /// Editable target width in pixels (`1..=4096`).
    pub target_width: u32,
    /// Editable target height in pixels (`1..=4096`).
    pub target_height: u32,
    /// Aspect-ratio resize mode (`Exact`, `FitWithin`, or `Cover`).
    #[serde(default)]
    pub resize_mode: MediaResizeModeOption,
    /// Optional target FPS (`1..=60`) used when editing video captures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_fps: Option<u8>,
    /// Selected universal export format.
    #[serde(default)]
    pub export_format: MediaExportFormatOption,
    /// Most recent inline validation error message, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_error: Option<String>,
    /// Most recent export completion or status message, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_export_status: Option<String>,
    /// BCP 47 language tag for assistive technologies (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for PostCaptureMediaEditorModel {
    fn default() -> Self {
        Self {
            loaded_capture: None,
            zoom_factor: 1.0,
            focal_anchor: MediaFocalAnchorPreset::Center,
            target_width: 1280,
            target_height: 720,
            resize_mode: MediaResizeModeOption::FitWithin,
            target_fps: None,
            export_format: MediaExportFormatOption::Png,
            validation_error: None,
            last_export_status: None,
            lang: default_ui_language(),
        }
    }
}

impl PostCaptureMediaEditorModel {
    /// Loads a new screenshot or video capture into the editor and initializes editable parameters
    /// from the source capture dimensions, FPS, and recommended export format.
    pub fn load_capture(&mut self, summary: LoadedMediaCaptureSummary) {
        let clamped_w = summary
            .source_width
            .clamp(MIN_MEDIA_DIMENSION, MAX_MEDIA_DIMENSION);
        let clamped_h = summary
            .source_height
            .clamp(MIN_MEDIA_DIMENSION, MAX_MEDIA_DIMENSION);
        let target_fps = match summary.kind {
            MediaCaptureKind::Screenshot => None,
            MediaCaptureKind::Video => Some(
                summary
                    .source_fps
                    .unwrap_or(15)
                    .clamp(MIN_MEDIA_FPS, MAX_MEDIA_FPS),
            ),
        };
        let export_format = MediaExportFormatOption::default_for_kind(summary.kind);
        self.loaded_capture = Some(summary);
        self.zoom_factor = 1.0;
        self.focal_anchor = MediaFocalAnchorPreset::Center;
        self.target_width = clamped_w;
        self.target_height = clamped_h;
        self.resize_mode = MediaResizeModeOption::FitWithin;
        self.target_fps = target_fps;
        self.export_format = export_format;
        self.validation_error = None;
        self.last_export_status = None;
    }

    /// Sets [`Self::zoom_factor`] clamped into [`MIN_MEDIA_ZOOM_FACTOR`]..=[`MAX_MEDIA_ZOOM_FACTOR`].
    ///
    /// Rejects non-finite values by recording [`Self::validation_error`] without mutating the factor.
    pub fn set_zoom_factor(&mut self, factor: f32) {
        if !factor.is_finite() {
            self.validation_error = Some("Zoom factor must be a finite number".to_owned());
            return;
        }
        self.zoom_factor = factor.clamp(MIN_MEDIA_ZOOM_FACTOR, MAX_MEDIA_ZOOM_FACTOR);
        self.validation_error = None;
    }

    /// Applies a [`MediaZoomPreset`] (clamped zoom factor + focal anchor).
    pub fn apply_zoom_preset(&mut self, preset: MediaZoomPreset) {
        self.zoom_factor = preset.clamped_factor();
        self.focal_anchor = preset.focal_anchor;
        self.validation_error = None;
    }

    /// Sets the focal anchor preset (clamping normalized coordinates to `0.0..=1.0`).
    pub fn set_focal_anchor(&mut self, anchor: MediaFocalAnchorPreset) {
        self.focal_anchor = match anchor {
            MediaFocalAnchorPreset::Normalized { fx, fy } => {
                let (cx, cy) = MediaFocalAnchorPreset::Normalized { fx, fy }.normalized_coords();
                MediaFocalAnchorPreset::Normalized { fx: cx, fy: cy }
            }
            other => other,
        };
        self.validation_error = None;
    }

    /// Sets target output dimensions clamped into `1..=4096`.
    pub fn set_target_dimensions(&mut self, width: u32, height: u32) {
        self.target_width = width.clamp(MIN_MEDIA_DIMENSION, MAX_MEDIA_DIMENSION);
        self.target_height = height.clamp(MIN_MEDIA_DIMENSION, MAX_MEDIA_DIMENSION);
        self.validation_error = None;
    }

    /// Sets the aspect-ratio resize mode.
    pub fn set_resize_mode(&mut self, mode: MediaResizeModeOption) {
        self.resize_mode = mode;
        self.validation_error = None;
    }

    /// Sets the target FPS clamped into `1..=60` (or `None` for screenshots).
    pub fn set_target_fps(&mut self, fps: Option<u8>) {
        self.target_fps = fps.map(|v| v.clamp(MIN_MEDIA_FPS, MAX_MEDIA_FPS));
        self.validation_error = None;
    }

    /// Selects the universal export format.
    pub fn set_export_format(&mut self, format: MediaExportFormatOption) {
        self.export_format = format;
        self.validation_error = None;
    }

    /// Records the latest export completion/status string surfaced to the user and assistive tech.
    pub fn set_last_export_status(&mut self, status: impl Into<String>) {
        let sanitized: String = status
            .into()
            .chars()
            .filter(|c| !c.is_control() && !is_bidi_or_format_char(*c))
            .take(MAX_MEDIA_CAPTURE_ID_LEN)
            .collect();
        self.last_export_status = if sanitized.trim().is_empty() {
            None
        } else {
            Some(sanitized)
        };
    }

    /// Validates all editable fields fail-closed before constructing an export command.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if no capture is loaded or any field is out of bounds.
    pub fn validate(&mut self) -> Result<(), CoreError> {
        let Some(capture) = self.loaded_capture.as_ref() else {
            let msg = "No screenshot or video capture is currently loaded".to_owned();
            self.validation_error = Some(msg.clone());
            return Err(CoreError::ConfigError(msg));
        };
        if capture.capture_id.trim().is_empty()
            || capture.capture_id.len() > MAX_MEDIA_CAPTURE_ID_LEN
            || capture
                .capture_id
                .chars()
                .any(|c| c.is_control() || is_bidi_or_format_char(c))
        {
            let msg = "Loaded capture ID is empty or contains invalid characters".to_owned();
            self.validation_error = Some(msg.clone());
            return Err(CoreError::ConfigError(msg));
        }
        if !self.zoom_factor.is_finite()
            || !(MIN_MEDIA_ZOOM_FACTOR..=MAX_MEDIA_ZOOM_FACTOR).contains(&self.zoom_factor)
        {
            let msg = format!(
                "Zoom factor must be between {MIN_MEDIA_ZOOM_FACTOR}x and {MAX_MEDIA_ZOOM_FACTOR}x"
            );
            self.validation_error = Some(msg.clone());
            return Err(CoreError::ConfigError(msg));
        }
        if !(MIN_MEDIA_DIMENSION..=MAX_MEDIA_DIMENSION).contains(&self.target_width)
            || !(MIN_MEDIA_DIMENSION..=MAX_MEDIA_DIMENSION).contains(&self.target_height)
        {
            let msg = format!(
                "Target dimensions must be between {MIN_MEDIA_DIMENSION} and {MAX_MEDIA_DIMENSION} px"
            );
            self.validation_error = Some(msg.clone());
            return Err(CoreError::ConfigError(msg));
        }
        if let Some(fps) = self.target_fps
            && !(MIN_MEDIA_FPS..=MAX_MEDIA_FPS).contains(&fps)
        {
            let msg = format!("Target FPS must be between {MIN_MEDIA_FPS} and {MAX_MEDIA_FPS}");
            self.validation_error = Some(msg.clone());
            return Err(CoreError::ConfigError(msg));
        }
        self.validation_error = None;
        Ok(())
    }

    /// Validates the current edit configuration and emits a `UserDirect`
    /// [`PostCaptureMediaEditCommand::ApplyAndExport`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if validation fails.
    pub fn apply_and_export(&mut self) -> Result<PostCaptureMediaEditCommand, CoreError> {
        self.validate()?;
        let capture = self.loaded_capture.as_ref().ok_or_else(|| {
            CoreError::ConfigError("No screenshot or video capture is currently loaded".to_owned())
        })?;
        let (focal_x, focal_y) = self.focal_anchor.normalized_coords();
        let target_fps = match capture.kind {
            MediaCaptureKind::Screenshot => None,
            MediaCaptureKind::Video => self.target_fps.or(capture.source_fps),
        };
        let status = format!(
            "Queued {} export ({}x{}, {:.2}x zoom) as {}",
            capture.kind.label(),
            self.target_width,
            self.target_height,
            self.zoom_factor,
            self.export_format.label()
        );
        self.last_export_status = Some(status);
        Ok(PostCaptureMediaEditCommand::ApplyAndExport {
            capture_id: capture.capture_id.clone(),
            zoom_factor: self.zoom_factor,
            focal_x,
            focal_y,
            target_width: self.target_width,
            target_height: self.target_height,
            resize_mode: self.resize_mode,
            target_fps,
            export_format: self.export_format,
            intended_trust: TrustLevel::UserDirect,
        })
    }

    /// Resets edits to the loaded capture's source defaults and emits
    /// [`PostCaptureMediaEditCommand::ResetEdits`].
    ///
    /// Returns `None` if no capture is currently loaded.
    pub fn reset_edits(&mut self) -> Option<PostCaptureMediaEditCommand> {
        let summary = self.loaded_capture.clone()?;
        let capture_id = summary.capture_id.clone();
        self.load_capture(summary);
        self.last_export_status = Some("Reset edits to source capture defaults".to_owned());
        Some(PostCaptureMediaEditCommand::ResetEdits { capture_id })
    }

    /// Builds a [`PostCaptureMediaEditorAccessibilitySummary`] for [`crate::AccessibilitySnapshot`].
    #[must_use]
    pub fn accessibility_summary(&self) -> PostCaptureMediaEditorAccessibilitySummary {
        let status_summary = if let Some(err) = &self.validation_error {
            format!("Validation error: {err}")
        } else if let Some(status) = &self.last_export_status {
            status.clone()
        } else if let Some(capture) = &self.loaded_capture {
            format!(
                "{} '{}' loaded ({}x{}, {:.2}x zoom, export {})",
                capture.kind.label(),
                capture.capture_id,
                self.target_width,
                self.target_height,
                self.zoom_factor,
                self.export_format.canonical_extension()
            )
        } else {
            "No capture loaded".to_owned()
        };

        PostCaptureMediaEditorAccessibilitySummary {
            has_loaded_capture: self.loaded_capture.is_some(),
            capture_id: self
                .loaded_capture
                .as_ref()
                .map(|capture| capture.capture_id.clone()),
            capture_kind: self.loaded_capture.as_ref().map(|capture| capture.kind),
            status_summary,
            validation_error: self.validation_error.clone(),
        }
    }

    /// Computes responsive [`PostCaptureMediaEditorLayout`] bounds across Desktop, Tablet, and
    /// Phone (Portrait & Landscape, 100%/200% zoom), guaranteeing `>= 24px` WCAG 2.2 SC 2.5.8
    /// touch targets for every interactive control without overflowing `panel_rect`.
    #[must_use]
    pub fn compute_layout(&self, layout: &ResponsiveLayout) -> PostCaptureMediaEditorLayout {
        let safe = layout.safe_area_rect;
        if safe.is_empty() {
            return PostCaptureMediaEditorLayout::default();
        }

        let min_target = layout.min_touch_target_px.max(24);
        let panel_rect = match layout.form_factor {
            DeviceFormFactor::Phone => {
                let host = if !layout.web_viewport_rect.is_empty()
                    && layout.web_viewport_rect.height >= min_target.saturating_mul(3)
                {
                    layout.web_viewport_rect
                } else {
                    safe
                };
                let preferred_h = (host.height * 4) / 5;
                let panel_h = preferred_h
                    .max(min_target.saturating_mul(5))
                    .min(host.height);
                let panel_y = host.bottom().saturating_sub(panel_h);
                Rect::new(host.x, panel_y, host.width, panel_h)
            }
            DeviceFormFactor::Tablet | DeviceFormFactor::Desktop => {
                let preferred_w = match layout.form_factor {
                    DeviceFormFactor::Desktop => 380_u32,
                    DeviceFormFactor::Tablet | DeviceFormFactor::Phone => 340_u32,
                };
                let panel_w = preferred_w.min(safe.width);
                let panel_x = safe.right().saturating_sub(panel_w);
                Rect::new(panel_x, safe.y, panel_w, safe.height)
            }
        };

        let pad = 12_u32
            .min(panel_rect.width / 10)
            .min(panel_rect.height / 10);
        let gap = 8_u32.min(panel_rect.height / 20);
        let inner_x = panel_rect.x.saturating_add(pad);
        let inner_w = panel_rect
            .width
            .saturating_sub(pad.saturating_mul(2))
            .max(min_target.min(panel_rect.width));
        let inner_h = panel_rect.height.saturating_sub(pad.saturating_mul(2));

        // 5-row vertical stack (zoom, focal, resize, format, action row) when height permits;
        // compact 3-row 2-column grid on very short landscape viewports so every target >= 24px.
        let five_row_needed = min_target
            .saturating_mul(5)
            .saturating_add(gap.saturating_mul(4));
        if inner_h >= five_row_needed {
            let slot_h = min_target;
            let mut y = panel_rect.y.saturating_add(pad);
            let zoom_controls_rect = Rect::new(inner_x, y, inner_w, slot_h);
            y = y.saturating_add(slot_h).saturating_add(gap);
            let focal_anchor_rect = Rect::new(inner_x, y, inner_w, slot_h);
            y = y.saturating_add(slot_h).saturating_add(gap);
            let resize_controls_rect = Rect::new(inner_x, y, inner_w, slot_h);
            y = y.saturating_add(slot_h).saturating_add(gap);
            let export_format_rect = Rect::new(inner_x, y, inner_w, slot_h);
            y = y.saturating_add(slot_h).saturating_add(gap);

            let half_w = inner_w.saturating_sub(gap) / 2;
            let right_x = inner_x.saturating_add(half_w).saturating_add(gap);
            let apply_export_button_rect = Rect::new(inner_x, y, half_w, slot_h);
            let reset_button_rect =
                Rect::new(right_x, y, inner_w.saturating_sub(half_w + gap), slot_h);

            PostCaptureMediaEditorLayout {
                panel_rect,
                zoom_controls_rect,
                focal_anchor_rect,
                resize_controls_rect,
                export_format_rect,
                apply_export_button_rect,
                reset_button_rect,
            }
        } else {
            let row_h = min_target
                .min(inner_h.saturating_sub(gap.saturating_mul(2)) / 3)
                .max(24_u32.min(inner_h / 3).max(1));
            let col_w = inner_w.saturating_sub(gap) / 2;
            let right_x = inner_x.saturating_add(col_w).saturating_add(gap);
            let right_w = inner_w.saturating_sub(col_w.saturating_add(gap));
            let row0_y = panel_rect.y.saturating_add(pad);
            let row1_y = row0_y.saturating_add(row_h).saturating_add(gap);
            let row2_y = row1_y.saturating_add(row_h).saturating_add(gap);

            PostCaptureMediaEditorLayout {
                panel_rect,
                zoom_controls_rect: Rect::new(inner_x, row0_y, col_w, row_h),
                focal_anchor_rect: Rect::new(right_x, row0_y, right_w, row_h),
                resize_controls_rect: Rect::new(inner_x, row1_y, col_w, row_h),
                export_format_rect: Rect::new(right_x, row1_y, right_w, row_h),
                apply_export_button_rect: Rect::new(inner_x, row2_y, col_w, row_h),
                reset_button_rect: Rect::new(right_x, row2_y, right_w, row_h),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use browser_core::ViewportSize;

    use crate::layout::SafeAreaInsets;

    use super::*;

    #[test]
    fn media_editor_load_validate_apply_and_reset_emit_user_direct_commands() {
        let mut model = PostCaptureMediaEditorModel::default();
        assert!(model.apply_and_export().is_err());
        assert!(model.validation_error.is_some());

        model.load_capture(LoadedMediaCaptureSummary {
            capture_id: "vid-001".to_owned(),
            kind: MediaCaptureKind::Video,
            source_format: "avi_png".to_owned(),
            source_width: 1920,
            source_height: 1080,
            source_fps: Some(30),
            frame_count: Some(90),
        });
        assert_eq!(model.export_format, MediaExportFormatOption::AviPng);
        assert_eq!(model.target_fps, Some(30));

        model.apply_zoom_preset(MediaZoomPreset::new(2.0, MediaFocalAnchorPreset::TopRight));
        model.set_target_dimensions(1280, 720);
        model.set_resize_mode(MediaResizeModeOption::Cover);
        model.set_target_fps(Some(24));
        model.set_export_format(MediaExportFormatOption::Webm);

        let cmd = model.apply_and_export().expect("valid video edit");
        assert_eq!(
            cmd,
            PostCaptureMediaEditCommand::ApplyAndExport {
                capture_id: "vid-001".to_owned(),
                zoom_factor: 2.0,
                focal_x: 1.0,
                focal_y: 0.0,
                target_width: 1280,
                target_height: 720,
                resize_mode: MediaResizeModeOption::Cover,
                target_fps: Some(24),
                export_format: MediaExportFormatOption::Webm,
                intended_trust: TrustLevel::UserDirect,
            }
        );

        let reset = model.reset_edits().expect("reset command");
        assert_eq!(
            reset,
            PostCaptureMediaEditCommand::ResetEdits {
                capture_id: "vid-001".to_owned(),
            }
        );
        assert!((model.zoom_factor - 1.0).abs() < f32::EPSILON);
        assert_eq!(model.target_width, 1920);
        assert_eq!(model.target_height, 1080);
    }

    #[test]
    fn media_editor_rejects_invalid_zoom_dimensions_and_fps_fail_closed() {
        let mut model = PostCaptureMediaEditorModel::default();
        model.load_capture(LoadedMediaCaptureSummary {
            capture_id: "shot-1".to_owned(),
            kind: MediaCaptureKind::Screenshot,
            source_format: "png".to_owned(),
            source_width: 800,
            source_height: 600,
            source_fps: None,
            frame_count: None,
        });

        model.set_zoom_factor(f32::NAN);
        assert!(model.validation_error.is_some());
        assert!((model.zoom_factor - 1.0).abs() < f32::EPSILON);

        model.zoom_factor = 9.5;
        assert!(model.apply_and_export().is_err());

        model.zoom_factor = 1.0;
        model.target_width = 0;
        assert!(model.apply_and_export().is_err());

        model.target_width = 800;
        model.target_fps = Some(120);
        assert!(model.apply_and_export().is_err());
    }

    #[test]
    fn media_editor_responsive_layout_enforces_24px_wcag_targets_across_matrix() {
        let model = PostCaptureMediaEditorModel::default();
        let matrix = [
            (ViewportSize::new(1440, 900, 1.0), 1.0_f32),
            (ViewportSize::new(1440, 900, 1.0), 2.0_f32),
            (ViewportSize::new(1024, 768, 2.0), 1.0_f32),
            (ViewportSize::new(1024, 768, 2.0), 2.0_f32),
            (ViewportSize::new(768, 1024, 2.0), 1.0_f32),
            (ViewportSize::new(768, 1024, 2.0), 2.0_f32),
            (ViewportSize::new(390, 844, 3.0), 1.0_f32),
            (ViewportSize::new(390, 844, 3.0), 2.0_f32),
            (ViewportSize::new(844, 390, 3.0), 1.0_f32),
            (ViewportSize::new(844, 390, 3.0), 2.0_f32),
        ];

        for (viewport, font_scale) in matrix {
            let responsive = ResponsiveLayout::from_viewport_and_font_scale(
                viewport,
                SafeAreaInsets::default(),
                None,
                font_scale,
            );
            let ml = model.compute_layout(&responsive);
            for rect in [
                ml.zoom_controls_rect,
                ml.focal_anchor_rect,
                ml.resize_controls_rect,
                ml.export_format_rect,
                ml.apply_export_button_rect,
                ml.reset_button_rect,
            ] {
                assert!(
                    rect.width >= 24 && rect.height >= 24,
                    "WCAG 2.2 SC 2.5.8 target < 24px for {viewport:?} @ {font_scale}x: {rect:?}"
                );
                assert!(
                    rect.right() <= ml.panel_rect.right()
                        && rect.bottom() <= ml.panel_rect.bottom(),
                    "control overflows panel_rect for {viewport:?} @ {font_scale}x: {rect:?} vs {:?}",
                    ml.panel_rect
                );
            }
        }
    }
}
