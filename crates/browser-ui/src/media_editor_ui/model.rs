//! Toolkit-agnostic view model state, validation, command emission, and accessibility summary
//! for the Post-Capture Media Editor UI.

use browser_core::{CoreError, TrustLevel, default_ui_language};
use serde::{Deserialize, Serialize};

use super::types::{
    LoadedMediaCaptureSummary, MAX_MEDIA_CAPTURE_ID_LEN, MAX_MEDIA_DIMENSION, MAX_MEDIA_FPS,
    MAX_MEDIA_ZOOM_FACTOR, MIN_MEDIA_DIMENSION, MIN_MEDIA_FPS, MIN_MEDIA_ZOOM_FACTOR,
    MediaCaptureKind, MediaExportFormatOption, MediaFocalAnchorPreset, MediaResizeModeOption,
    MediaZoomPreset, PostCaptureMediaEditCommand, PostCaptureMediaEditorAccessibilitySummary,
};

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
}
