//! Shared types, constants, and format/mode mapping helpers for the post-capture media editor.

use browser_core::TrustLevel;
use browser_ui::{
    LoadedMediaCaptureSummary, MediaCaptureKind, MediaExportFormatOption, MediaResizeModeOption,
};
use file_normalizer::{MediaEditResult, MediaFormat, MediaMetadata, ResizeMode};
use serde::{Deserialize, Serialize};

#[cfg(doc)]
use crate::BrowserApp;
#[cfg(doc)]
use browser_ui::PostCaptureMediaEditCommand;

/// Maximum number of loaded post-capture media artifacts retained in memory by [`BrowserApp`].
pub const MAX_STORED_MEDIA_CAPTURES: usize = 16;

/// Retained in-memory capture artifact backing [`PostCaptureMediaEditCommand`] execution.
#[derive(Debug, Clone)]
pub(crate) struct StoredMediaCapture {
    pub(crate) summary: LoadedMediaCaptureSummary,
    pub(crate) source_format: MediaFormat,
    pub(crate) payload: Vec<u8>,
    pub(crate) metadata: MediaMetadata,
    pub(crate) trust: TrustLevel,
    pub(crate) provenance: String,
}

/// Structured outcome produced when executing a [`PostCaptureMediaEditCommand`] in [`BrowserApp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum MediaEditorCommandOutcome {
    /// Post-capture edits (zoom/focal/resize/optional FPS) were applied and universally exported.
    Exported {
        /// Identifier of the edited capture.
        capture_id: String,
        /// Full [`MediaEditResult`] including output bytes, dimensions, route, and metadata report.
        result: Box<MediaEditResult>,
    },
    /// Pending edits were reset back to the loaded capture's source defaults.
    Reset {
        /// Identifier of the capture whose edits were reset.
        capture_id: String,
    },
}

pub(super) const fn map_resize_mode(option: MediaResizeModeOption) -> ResizeMode {
    match option {
        MediaResizeModeOption::Exact => ResizeMode::Exact,
        MediaResizeModeOption::FitWithin => ResizeMode::FitWithin,
        MediaResizeModeOption::Cover => ResizeMode::Cover,
    }
}

pub(super) fn map_export_format(option: MediaExportFormatOption) -> MediaFormat {
    match option {
        MediaExportFormatOption::Png => MediaFormat::Png,
        MediaExportFormatOption::Ppm => MediaFormat::Ppm,
        MediaExportFormatOption::RawRgba => MediaFormat::RawRgba,
        MediaExportFormatOption::AviPng => MediaFormat::AviPng,
        MediaExportFormatOption::PngFrameSequence => MediaFormat::PngFrameSequence,
        MediaExportFormatOption::Jpeg => MediaFormat::Jpeg,
        MediaExportFormatOption::Webp => MediaFormat::Webp,
        MediaExportFormatOption::Mp4 => MediaFormat::ExternalMedia("mp4".to_owned()),
        MediaExportFormatOption::Webm => MediaFormat::ExternalMedia("webm".to_owned()),
    }
}

pub(super) fn infer_capture_kind(format: &MediaFormat) -> MediaCaptureKind {
    match format {
        MediaFormat::AviPng | MediaFormat::PngFrameSequence => MediaCaptureKind::Video,
        _ => MediaCaptureKind::Screenshot,
    }
}
