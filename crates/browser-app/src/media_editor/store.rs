//! Capture loading, bounded in-memory retention, and editor accessors for [`BrowserApp`].

use browser_core::{TabManager, TrustLevel, redact_sensitive_text};
use browser_ui::{LoadedMediaCaptureSummary, MediaCaptureKind};
use file_normalizer::{MediaEditResult, MediaFormat, MediaMetadata, PostCaptureMediaEditor};
use web_engine::capture::GranularScreenshotResult;
use web_engine::recorder::{VideoContainerFormat, ViewportRecording};

use crate::BrowserApp;

use super::types::{MAX_STORED_MEDIA_CAPTURES, StoredMediaCapture, infer_capture_kind};

impl BrowserApp {
    /// Returns a shared reference to the wired Pure-Rust [`PostCaptureMediaEditor`].
    #[must_use]
    pub const fn post_capture_media_editor(&self) -> &PostCaptureMediaEditor {
        &self.post_capture_media_editor
    }

    /// Returns the most recent successful [`MediaEditResult`], if any.
    #[must_use]
    pub const fn last_media_edit_result(&self) -> Option<&MediaEditResult> {
        self.last_media_edit_result.as_ref()
    }

    /// Captures the active viewport into the bounded screenshot store, loads it into the
    /// Post-Capture Media Editor and metadata inspector, and synchronizes
    /// [`browser_ui::HeadlessUiShell::media_editor`].
    ///
    /// # Errors
    /// Returns [`web_engine::capture::CaptureError`] if viewport screenshot capture fails.
    pub fn capture_viewport_into_media_editor(
        &mut self,
    ) -> Result<LoadedMediaCaptureSummary, web_engine::capture::CaptureError> {
        let (capture_id, screenshot) = self.capture_viewport_screenshot_and_store()?;
        let source_url = self
            .tabs
            .active_tab()
            .map(|tab| tab.url.clone())
            .filter(|url| !url.is_empty())
            .unwrap_or_else(|| "about:blank".to_owned());
        let provenance = format!("capture:screenshot:{}", redact_sensitive_text(&source_url));
        let summary = self.load_screenshot_into_media_editor(
            capture_id,
            &screenshot,
            TrustLevel::UserDirect,
            provenance,
        );
        self.ui.media_editor_mut().validation_error = None;
        Ok(summary)
    }

    /// Loads a [`GranularScreenshotResult`] into the Post-Capture Media Editor, caches its raw
    /// PNG payload for subsequent UI edit/export commands, indexes it in the inspectable file
    /// registry, and synchronizes [`browser_ui::HeadlessUiShell::media_editor`].
    pub fn load_screenshot_into_media_editor(
        &mut self,
        capture_id: impl Into<String>,
        screenshot: &GranularScreenshotResult,
        trust: TrustLevel,
        provenance: impl Into<String>,
    ) -> LoadedMediaCaptureSummary {
        let capture_id = capture_id.into();
        let metadata = MediaMetadata {
            width: Some(screenshot.width),
            height: Some(screenshot.height),
            filename: Some(format!("{capture_id}.png")),
            ..MediaMetadata::default()
        };
        self.load_media_bytes_into_editor(
            capture_id,
            MediaFormat::Png,
            screenshot.png_bytes.clone(),
            metadata,
            trust,
            provenance,
        )
    }

    /// Loads a finalized [`ViewportRecording`] (`AviPng` or `PFS1`) into the Post-Capture Media
    /// Editor, caches its encoded container bytes for subsequent UI edit/export commands, indexes
    /// it in the inspectable file registry, and synchronizes
    /// [`browser_ui::HeadlessUiShell::media_editor`].
    pub fn load_video_into_media_editor(
        &mut self,
        capture_id: impl Into<String>,
        recording: &ViewportRecording,
        trust: TrustLevel,
        provenance: impl Into<String>,
    ) -> LoadedMediaCaptureSummary {
        let capture_id = capture_id.into();
        let format = match recording.config.format {
            VideoContainerFormat::AviPng => MediaFormat::AviPng,
            VideoContainerFormat::PngFrameSequence => MediaFormat::PngFrameSequence,
        };
        let ext = format.extension();
        let frame_count = u32::try_from(recording.frame_count).unwrap_or(u32::MAX);
        let metadata = MediaMetadata {
            width: Some(recording.width),
            height: Some(recording.height),
            fps: Some(recording.fps),
            filename: Some(format!("{capture_id}.{ext}")),
            ..MediaMetadata::default()
        };
        let mut summary = self.load_media_bytes_into_editor(
            capture_id.clone(),
            format,
            recording.container_bytes.clone(),
            metadata,
            trust,
            provenance,
        );
        summary.frame_count = Some(frame_count);
        if let Some(stored) = self.stored_media_captures.get_mut(&capture_id) {
            stored.summary.frame_count = Some(frame_count);
        }
        self.ui.load_media_capture(summary.clone());
        summary
    }

    /// Loads arbitrary captured screenshot or video bytes into the Post-Capture Media Editor and
    /// synchronizes [`browser_ui::HeadlessUiShell::media_editor`].
    pub fn load_media_bytes_into_editor(
        &mut self,
        capture_id: impl Into<String>,
        source_format: MediaFormat,
        payload: Vec<u8>,
        metadata: MediaMetadata,
        trust: TrustLevel,
        provenance: impl Into<String>,
    ) -> LoadedMediaCaptureSummary {
        let capture_id = capture_id.into();
        let redacted_provenance = redact_sensitive_text(&provenance.into());
        let kind = infer_capture_kind(&source_format);
        let source_width = metadata.width.unwrap_or(1).max(1);
        let source_height = metadata.height.unwrap_or(1).max(1);
        let source_fps = match kind {
            MediaCaptureKind::Screenshot => None,
            MediaCaptureKind::Video => metadata.fps.or(Some(15)),
        };

        let summary = LoadedMediaCaptureSummary {
            capture_id: capture_id.clone(),
            kind,
            source_format: source_format.extension().to_owned(),
            source_width,
            source_height,
            source_fps,
            frame_count: None,
        };

        if self.stored_media_captures.len() >= MAX_STORED_MEDIA_CAPTURES
            && !self.stored_media_captures.contains_key(&capture_id)
            && let Some(oldest_key) = self.stored_media_captures.keys().next().cloned()
        {
            self.stored_media_captures.remove(&oldest_key);
        }

        let stored = StoredMediaCapture {
            summary: summary.clone(),
            source_format,
            payload: payload.clone(),
            metadata,
            trust,
            provenance: redacted_provenance.clone(),
        };
        self.stored_media_captures
            .insert(capture_id.clone(), stored);

        // Make the loaded capture immediately inspectable by ID in the metadata inspector.
        self.register_inspectable_file(capture_id.clone(), payload, trust, redacted_provenance);

        self.ui.load_media_capture(summary.clone());
        summary
    }
}
