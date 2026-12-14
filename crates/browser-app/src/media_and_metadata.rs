//! End-to-end wiring of the **Post-Capture Screenshot & Video Editor + Universal Export**,
//! **Universal File Metadata & Properties Inspector**, bounded capture buffer registry, and
//! UI shell command routing into [`BrowserApp`].

use std::collections::{BTreeMap, VecDeque};

use agent_mcp::AgentError;
use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, DeviceFormFactor, TabManager,
    TrustLevel, redact_sensitive_text,
};
use browser_ui::ai_inspector::{
    BannedParticipantRecord, ChatModerationAction, ChatModerationCommand,
};
use browser_ui::media_editor_ui::{
    LoadedMediaCaptureSummary, MediaCaptureKind, MediaExportFormatOption, MediaResizeModeOption,
    PostCaptureMediaEditCommand,
};
use browser_ui::metadata_inspector_ui::{
    FileMetadataInspectorCommand, InspectedFileSummary, MetadataPropertyEntry,
    SanitizedEmbeddedMetadataEntry,
};
use browser_ui::translation_ui::{AgentTranslationOverrideMode, TranslationOverrideCommand};
use file_normalizer::{
    ConversionRoute, DeviceClass, FileMetadataReport, FocalAnchor, FpsAdjustment, MediaEditRequest,
    MediaEditResult, MediaFormat, MediaMetadata, MediaProperties, MetadataInspectionConfig,
    ResampleFilter, ResizeMode, ResizeSpec, ZoomAdjustment,
};
use web_engine::capture::{CaptureError, GranularScreenshotRequest, GranularScreenshotResult};
use web_engine::recorder::{VideoContainerFormat, ViewportRecording};

use crate::BrowserApp;

/// Maximum number of captured screenshots/videos retained in [`BrowserApp`]'s in-memory buffer.
pub const MAX_CACHED_CAPTURES: usize = 32;

/// Hard upper bound on total payload bytes retained across all cached captures (`64 MiB`).
pub const MAX_CACHED_CAPTURE_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// A captured screenshot or video artifact retained in [`BrowserApp`]'s bounded in-memory buffer
/// registry so UI panels and mobile FFI callers can reference it by `capture_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedMediaRecord {
    /// Stable identifier assigned to this capture (e.g., `"cap-1"`).
    pub capture_id: String,
    /// Whether this capture is a static screenshot or multi-frame video.
    pub kind: MediaCaptureKind,
    /// Source media container/image format (`Png`, `AviPng`, `PngFrameSequence`, etc.).
    pub source_format: MediaFormat,
    /// Source width in pixels.
    pub width: u32,
    /// Source height in pixels.
    pub height: u32,
    /// Optional source FPS for video captures.
    pub fps: Option<u8>,
    /// Number of captured frames (`1` for screenshots).
    pub frame_count: u32,
    /// Raw encoded capture payload bytes.
    pub bytes: Vec<u8>,
    /// Monotonic [`TrustLevel`] associated with this capture.
    pub trust: TrustLevel,
    /// Redacted provenance label describing where the capture originated.
    pub provenance: String,
}

impl CapturedMediaRecord {
    /// Projects this capture record into a toolkit-agnostic [`LoadedMediaCaptureSummary`] for
    /// [`browser_ui::HeadlessUiShell::load_media_capture`].
    #[must_use]
    pub fn to_ui_summary(&self) -> LoadedMediaCaptureSummary {
        LoadedMediaCaptureSummary {
            capture_id: self.capture_id.clone(),
            kind: self.kind,
            source_format: self.source_format.extension().to_owned(),
            source_width: self.width,
            source_height: self.height,
            source_fps: self.fps,
            frame_count: (self.kind == MediaCaptureKind::Video).then_some(self.frame_count),
        }
    }
}

/// FIFO-bounded in-memory capture buffer registry owned by [`BrowserApp`].
#[derive(Debug, Default)]
pub(crate) struct CaptureBufferRegistry {
    next_seq: u64,
    total_bytes: usize,
    order: VecDeque<String>,
    entries: BTreeMap<String, CapturedMediaRecord>,
    last_id: Option<String>,
}

impl CaptureBufferRegistry {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert(
        &mut self,
        kind: MediaCaptureKind,
        source_format: MediaFormat,
        width: u32,
        height: u32,
        fps: Option<u8>,
        frame_count: u32,
        bytes: Vec<u8>,
        trust: TrustLevel,
        provenance: String,
    ) -> CapturedMediaRecord {
        self.next_seq = self.next_seq.saturating_add(1);
        let capture_id = format!("cap-{}", self.next_seq);
        let payload_len = bytes.len();

        // Evict oldest entries to enforce both count and byte ceilings.
        while self.order.len() >= MAX_CACHED_CAPTURES
            || (self.total_bytes.saturating_add(payload_len) > MAX_CACHED_CAPTURE_TOTAL_BYTES
                && !self.order.is_empty())
        {
            if let Some(oldest_id) = self.order.pop_front()
                && let Some(removed) = self.entries.remove(&oldest_id)
            {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
            }
        }

        let record = CapturedMediaRecord {
            capture_id: capture_id.clone(),
            kind,
            source_format,
            width,
            height,
            fps,
            frame_count,
            bytes,
            trust,
            provenance: redact_sensitive_text(&provenance),
        };

        if payload_len <= MAX_CACHED_CAPTURE_TOTAL_BYTES {
            self.total_bytes = self.total_bytes.saturating_add(payload_len);
            self.order.push_back(capture_id.clone());
            self.entries.insert(capture_id.clone(), record.clone());
            self.last_id = Some(capture_id);
        }
        record
    }

    pub(crate) fn get(&self, capture_id: &str) -> Option<&CapturedMediaRecord> {
        self.entries.get(capture_id)
    }

    pub(crate) fn last_id(&self) -> Option<&str> {
        self.last_id.as_deref()
    }

    pub(crate) fn list_ids(&self) -> Vec<String> {
        self.order.iter().cloned().collect()
    }
}

/// Projects a [`FileMetadataReport`] produced by [`file_normalizer::FileMetadataInspector`] into
/// a sanitized, bounded [`InspectedFileSummary`] for [`browser_ui::HeadlessUiShell`].
#[must_use]
pub fn project_metadata_report_to_ui_summary(
    report: &FileMetadataReport,
    file_name: Option<&str>,
) -> InspectedFileSummary {
    let detected_format = report
        .detected_format
        .as_ref()
        .map_or_else(|| "unknown".to_owned(), |fmt| fmt.extension().to_owned());

    let display_name = file_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(redact_sensitive_text)
        .unwrap_or_else(|| format!("artifact.{}", report.canonical_extension));

    let mut properties = Vec::new();
    match &report.properties {
        MediaProperties::Image(img) => {
            if let (Some(w), Some(h)) = (img.width, img.height) {
                properties.push(MetadataPropertyEntry::new("Resolution", format!("{w}x{h}")));
            }
            if let Some(ref color) = img.color_model {
                properties.push(MetadataPropertyEntry::new("Color Model", color));
            }
            if let Some(depth) = img.bit_depth {
                properties.push(MetadataPropertyEntry::new(
                    "Bit Depth",
                    format!("{depth}-bit"),
                ));
            }
            if let Some(alpha) = img.has_alpha {
                properties.push(MetadataPropertyEntry::new(
                    "Alpha Channel",
                    if alpha { "Yes" } else { "No" },
                ));
            }
            if let Some(frames) = img.frame_count {
                properties.push(MetadataPropertyEntry::new("Frames", frames.to_string()));
            }
        }
        MediaProperties::Video(vid) => {
            if let (Some(w), Some(h)) = (vid.width, vid.height) {
                properties.push(MetadataPropertyEntry::new("Resolution", format!("{w}x{h}")));
            }
            if let Some(fps) = vid.fps {
                properties.push(MetadataPropertyEntry::new(
                    "Frame Rate",
                    format!("{fps} fps"),
                ));
            }
            if let Some(frames) = vid.frame_count {
                properties.push(MetadataPropertyEntry::new("Frames", frames.to_string()));
            }
            if let Some(dur) = vid.estimated_duration_ms {
                properties.push(MetadataPropertyEntry::new("Duration", format!("{dur} ms")));
            }
            properties.push(MetadataPropertyEntry::new("Container", &vid.container));
            if let Some(ref codec) = vid.codec {
                properties.push(MetadataPropertyEntry::new("Codec", codec));
            }
            if let Some(has_audio) = vid.has_audio {
                properties.push(MetadataPropertyEntry::new(
                    "Audio Track",
                    if has_audio { "Yes" } else { "No" },
                ));
            }
        }
        MediaProperties::Audio(aud) => {
            if let Some(rate) = aud.sample_rate {
                properties.push(MetadataPropertyEntry::new(
                    "Sample Rate",
                    format!("{rate} Hz"),
                ));
            }
            if let Some(ch) = aud.channels {
                properties.push(MetadataPropertyEntry::new("Channels", ch.to_string()));
            }
            if let Some(bps) = aud.bits_per_sample {
                properties.push(MetadataPropertyEntry::new(
                    "Bits/Sample",
                    format!("{bps}-bit"),
                ));
            }
            if let Some(dur) = aud.estimated_duration_ms {
                properties.push(MetadataPropertyEntry::new("Duration", format!("{dur} ms")));
            }
            properties.push(MetadataPropertyEntry::new("Container", &aud.container));
            if let Some(ref codec) = aud.codec {
                properties.push(MetadataPropertyEntry::new("Codec", codec));
            }
        }
        MediaProperties::Document(doc) => {
            properties.push(MetadataPropertyEntry::new(
                "UTF-8",
                if doc.is_valid_utf8 { "Valid" } else { "Binary" },
            ));
            if let Some(lines) = doc.line_count {
                properties.push(MetadataPropertyEntry::new("Lines", lines.to_string()));
            }
            if let Some(words) = doc.word_count {
                properties.push(MetadataPropertyEntry::new("Words", words.to_string()));
            }
            if let Some(chars) = doc.char_count {
                properties.push(MetadataPropertyEntry::new("Characters", chars.to_string()));
            }
            if let Some(records) = doc.estimated_records {
                properties.push(MetadataPropertyEntry::new("Records", records.to_string()));
            }
            if let Some(pages) = doc.estimated_pages {
                properties.push(MetadataPropertyEntry::new("Pages", pages.to_string()));
            }
        }
        MediaProperties::Archive(arch) => {
            properties.push(MetadataPropertyEntry::new("Container", &arch.container));
            if let Some(entries) = arch.entry_count {
                properties.push(MetadataPropertyEntry::new("Entries", entries.to_string()));
            }
            if let Some(uncompressed) = arch.estimated_uncompressed_bytes {
                properties.push(MetadataPropertyEntry::new(
                    "Uncompressed Size",
                    format!("{uncompressed} B"),
                ));
            }
        }
        MediaProperties::Unknown => {}
    }

    let embedded_metadata = report
        .embedded_metadata
        .iter()
        .map(|entry| {
            SanitizedEmbeddedMetadataEntry::new(
                &entry.key,
                &entry.value,
                &entry.source,
                entry.redacted,
            )
        })
        .collect();

    InspectedFileSummary {
        file_name: display_name,
        detected_format,
        canonical_extension: report.canonical_extension.clone(),
        mime_type: report.mime_type.clone(),
        extension_mismatch: report.extension_mismatch,
        byte_size: u64::try_from(report.byte_size).unwrap_or(u64::MAX),
        sha256_hex: report.sha256_hex.clone(),
        trust_level: report.trust,
        provenance_label: redact_sensitive_text(&report.provenance),
        properties,
        embedded_metadata,
    }
    .sanitized()
}

const fn map_ui_resize_mode(mode: MediaResizeModeOption) -> ResizeMode {
    match mode {
        MediaResizeModeOption::Exact => ResizeMode::Exact,
        MediaResizeModeOption::FitWithin => ResizeMode::FitWithin,
        MediaResizeModeOption::Cover => ResizeMode::Cover,
    }
}

fn map_ui_export_format(option: MediaExportFormatOption) -> MediaFormat {
    match option {
        MediaExportFormatOption::Png => MediaFormat::Png,
        MediaExportFormatOption::Ppm => MediaFormat::Ppm,
        MediaExportFormatOption::RawRgba => MediaFormat::RawRgba,
        MediaExportFormatOption::AviPng => MediaFormat::AviPng,
        MediaExportFormatOption::PngFrameSequence => MediaFormat::PngFrameSequence,
        MediaExportFormatOption::Jpeg => MediaFormat::ExternalMedia("jpg".to_owned()),
        MediaExportFormatOption::Webp => MediaFormat::ExternalMedia("webp".to_owned()),
        MediaExportFormatOption::Mp4 => MediaFormat::ExternalMedia("mp4".to_owned()),
        MediaExportFormatOption::Webm => MediaFormat::ExternalMedia("webm".to_owned()),
    }
}

impl BrowserApp {
    /// Registers a captured screenshot or video payload in [`BrowserApp`]'s bounded in-memory
    /// capture buffer registry, loads its summary into
    /// [`browser_ui::HeadlessUiShell::media_editor`], and returns its assigned `capture_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn register_captured_media(
        &mut self,
        kind: MediaCaptureKind,
        source_format: MediaFormat,
        width: u32,
        height: u32,
        fps: Option<u8>,
        frame_count: u32,
        bytes: Vec<u8>,
        trust: TrustLevel,
        provenance: impl Into<String>,
    ) -> String {
        let record = self.capture_buffers.insert(
            kind,
            source_format,
            width,
            height,
            fps,
            frame_count,
            bytes,
            trust,
            provenance.into(),
        );
        self.ui.load_media_capture(record.to_ui_summary());
        record.capture_id
    }

    /// Stores a finalized [`ViewportRecording`] in the bounded capture buffer registry and loads
    /// it into [`browser_ui::HeadlessUiShell::media_editor`].
    pub(crate) fn register_viewport_recording(&mut self, recording: &ViewportRecording) -> String {
        let source_format = match recording.config.format {
            VideoContainerFormat::AviPng => MediaFormat::AviPng,
            VideoContainerFormat::PngFrameSequence => MediaFormat::PngFrameSequence,
        };
        let frame_count = u32::try_from(recording.frame_count).unwrap_or(u32::MAX);
        let provenance = if recording.source_url.trim().is_empty() {
            "capture:video".to_owned()
        } else {
            format!(
                "capture:video:{}",
                redact_sensitive_text(&recording.source_url)
            )
        };
        self.register_captured_media(
            MediaCaptureKind::Video,
            source_format,
            recording.width.max(1),
            recording.height.max(1),
            Some(recording.fps),
            frame_count,
            recording.container_bytes.clone(),
            TrustLevel::UserDirect,
            provenance,
        )
    }

    /// Returns a stored [`CapturedMediaRecord`] by `capture_id`, if still retained in the bounded
    /// in-memory capture buffer registry.
    #[must_use]
    pub fn get_captured_media(&self, capture_id: &str) -> Option<&CapturedMediaRecord> {
        self.capture_buffers.get(capture_id)
    }

    /// Returns the most recently assigned `capture_id`, if any capture has been stored.
    #[must_use]
    pub fn last_capture_id(&self) -> Option<&str> {
        self.capture_buffers.last_id()
    }

    /// Returns all currently retained `capture_id` keys in FIFO insertion order.
    #[must_use]
    pub fn list_captured_media_ids(&self) -> Vec<String> {
        self.capture_buffers.list_ids()
    }

    /// Captures a granular Pure-Rust PNG screenshot, stores it in the bounded capture buffer
    /// registry, loads it into [`browser_ui::HeadlessUiShell::media_editor`], and returns
    /// `(capture_id, GranularScreenshotResult)`.
    ///
    /// # Errors
    /// Returns [`CaptureError`] if geometry, aspect ratio, crop bounds, or zoom scale are invalid.
    pub fn capture_granular_screenshot_and_store(
        &mut self,
        request: &GranularScreenshotRequest,
    ) -> Result<(String, GranularScreenshotResult), CaptureError> {
        let result = self.capture_granular_screenshot(request)?;
        let source_url = self
            .tabs
            .active_tab()
            .map(|tab| tab.url.clone())
            .filter(|url| !url.is_empty())
            .unwrap_or_else(|| "about:blank".to_owned());
        let capture_id = self.register_captured_media(
            MediaCaptureKind::Screenshot,
            MediaFormat::Png,
            result.width,
            result.height,
            None,
            1,
            result.png_bytes.clone(),
            TrustLevel::UserDirect,
            format!("capture:screenshot:{}", redact_sensitive_text(&source_url)),
        );
        Ok((capture_id, result))
    }

    /// Captures a Pure-Rust PNG screenshot matching the active UI viewport, stores it in the
    /// bounded capture buffer registry, loads it into [`browser_ui::HeadlessUiShell::media_editor`],
    /// and returns `(capture_id, GranularScreenshotResult)`.
    ///
    /// # Errors
    /// Returns [`CaptureError`] if the active viewport dimensions are invalid.
    pub fn capture_viewport_screenshot_and_store(
        &mut self,
    ) -> Result<(String, GranularScreenshotResult), CaptureError> {
        let request = self.default_granular_screenshot_request();
        self.capture_granular_screenshot_and_store(&request)
    }

    /// Applies post-capture screenshot/video edits (zoom in/out, crop, dimension resize, video
    /// FPS retiming) and universal format export by delegating directly to
    /// [`agent_mcp::SharedStateOrchestrator::edit_captured_media`] with zero split-brain state.
    ///
    /// Enforces this [`BrowserApp`]'s fail-closed [`DeviceClass`] policy (so mobile hosts never
    /// resolve to desktop external-codec fallback), updates
    /// [`browser_ui::HeadlessUiShell::media_editor_mut`] and
    /// [`browser_ui::HeadlessUiShell::metadata_inspector_mut`] with the resulting
    /// [`FileMetadataReport`], and synchronizes the redacted action-log viewer.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if an external codec export is attempted on a mobile
    ///   or tablet host/form factor.
    /// - Returns [`AgentError::Protocol`] if payload decoding, dimension/FPS bounds, or format
    ///   conversion fails.
    pub fn edit_captured_media(
        &mut self,
        request: MediaEditRequest,
        actor: ActorIdentity,
        caller_trust: TrustLevel,
    ) -> Result<MediaEditResult, AgentError> {
        let effective_form_factor = match self.device_class() {
            DeviceClass::Desktop => DeviceFormFactor::Desktop,
            DeviceClass::Tablet => DeviceFormFactor::Tablet,
            DeviceClass::Phone => DeviceFormFactor::Phone,
        };
        self.orchestrator
            .set_device_form_factor(effective_form_factor);

        match self
            .orchestrator
            .edit_captured_media(request, actor, caller_trust)
        {
            Ok(result) => {
                let status_label = match &result.route {
                    ConversionRoute::PureRustInProcess => format!(
                        "Exported {} -> {} ({}x{}, {} B)",
                        result.source_format.extension(),
                        result.target_format.extension(),
                        result.final_width,
                        result.final_height,
                        result.output_bytes.len()
                    ),
                    ConversionRoute::RequiresDesktopConverterFallback { .. } => format!(
                        "Desktop converter fallback prepared for {} -> {} ({}x{})",
                        result.source_format.extension(),
                        result.target_format.extension(),
                        result.final_width,
                        result.final_height
                    ),
                };
                {
                    let editor = self.ui.media_editor_mut();
                    editor.validation_error = None;
                    editor.last_export_status = Some(status_label);
                }
                let export_name = format!("export.{}", result.metadata_report.canonical_extension);
                let summary = project_metadata_report_to_ui_summary(
                    &result.metadata_report,
                    Some(&export_name),
                );
                self.ui.sync_inspected_file_metadata(summary);
                self.sync_action_log_viewer();
                Ok(result)
            }
            Err(err) => {
                let redacted_err = redact_sensitive_text(&err.to_string());
                self.ui.media_editor_mut().validation_error = Some(redacted_err);
                self.sync_action_log_viewer();
                Err(err)
            }
        }
    }

    /// Resolves a stored capture by `capture_id` from [`BrowserApp`]'s bounded capture buffer
    /// registry, constructs a [`MediaEditRequest`] with the requested zoom/resize/FPS/format
    /// parameters, and delegates to [`Self::edit_captured_media`].
    ///
    /// # Errors
    /// Returns [`AgentError::Protocol`] if `capture_id` is not found in the capture buffer
    /// registry or if editing/conversion fails, or [`AgentError::TaintDenied`] on mobile external
    /// codec denial.
    #[allow(clippy::too_many_arguments)]
    pub fn export_captured_media(
        &mut self,
        capture_id: &str,
        zoom: Option<ZoomAdjustment>,
        resize: Option<ResizeSpec>,
        fps_adjustment: Option<FpsAdjustment>,
        resample_filter: ResampleFilter,
        target_format: MediaFormat,
        actor: ActorIdentity,
        caller_trust: TrustLevel,
    ) -> Result<MediaEditResult, AgentError> {
        let Some(record) = self.capture_buffers.get(capture_id).cloned() else {
            let msg = format!(
                "capture_id '{}' not found in bounded capture buffer registry",
                redact_sensitive_text(capture_id)
            );
            self.ui.media_editor_mut().validation_error = Some(msg.clone());
            return Err(AgentError::Protocol(msg));
        };

        let mut metadata = MediaMetadata {
            width: Some(record.width),
            height: Some(record.height),
            fps: record.fps,
            ..MediaMetadata::default()
        };
        if record.kind == MediaCaptureKind::Video && metadata.fps.is_none() {
            metadata.fps = Some(15);
        }

        let mut request = MediaEditRequest::new(record.source_format, target_format, record.bytes)
            .with_metadata(metadata)
            .with_resample_filter(resample_filter)
            .with_trust(record.trust)
            .with_provenance(format!(
                "capture:{}:{}",
                record.capture_id, record.provenance
            ))
            .with_device_class(self.device_class());

        if let Some(zoom_adj) = zoom {
            request = request.with_zoom(zoom_adj);
        }
        if let Some(resize_spec) = resize {
            request = request.with_resize(resize_spec);
        }
        if let Some(fps_adj) = fps_adjustment {
            request = request.with_fps(fps_adj);
        }

        self.edit_captured_media(request, actor, caller_trust)
    }

    /// Inspects arbitrary file bytes via
    /// [`agent_mcp::SharedStateOrchestrator::inspect_file_metadata`], updates
    /// [`browser_ui::HeadlessUiShell::metadata_inspector_mut`] (including `extension_mismatch`
    /// spoofing warning badge, SHA-256, format/MIME, media/document/archive properties, and
    /// bounded sanitized embedded metadata), publishes an updated [`browser_ui::AccessibilitySnapshot`],
    /// and synchronizes the redacted action-log viewer.
    ///
    /// # Errors
    /// Returns [`AgentError::Protocol`] if `bytes` exceeds
    /// [`file_normalizer::MAX_CONVERSION_INPUT_BYTES`].
    pub fn inspect_file_metadata(
        &mut self,
        bytes: &[u8],
        file_name: Option<&str>,
        source_label: Option<&str>,
        actor: ActorIdentity,
        caller_trust: TrustLevel,
    ) -> Result<FileMetadataReport, AgentError> {
        self.inspect_file_metadata_with_config(
            bytes,
            None,
            file_name,
            source_label,
            None,
            None,
            actor,
            caller_trust,
        )
    }

    /// Inspects arbitrary file bytes with explicit optional format, media hints, and custom
    /// sanitized [`MetadataInspectionConfig`], updating [`browser_ui::HeadlessUiShell`] and the
    /// redacted action-log viewer.
    ///
    /// # Errors
    /// Returns [`AgentError::Protocol`] if `bytes` exceeds
    /// [`file_normalizer::MAX_CONVERSION_INPUT_BYTES`].
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_file_metadata_with_config(
        &mut self,
        bytes: &[u8],
        declared_format: Option<&MediaFormat>,
        file_name: Option<&str>,
        source_label: Option<&str>,
        media_hint: Option<&MediaMetadata>,
        config: Option<MetadataInspectionConfig>,
        actor: ActorIdentity,
        caller_trust: TrustLevel,
    ) -> Result<FileMetadataReport, AgentError> {
        match self.orchestrator.inspect_file_metadata_with_config(
            bytes,
            declared_format,
            file_name,
            source_label,
            media_hint,
            config,
            actor,
            caller_trust,
        ) {
            Ok(report) => {
                let summary = project_metadata_report_to_ui_summary(&report, file_name);
                self.ui.sync_inspected_file_metadata(summary);
                self.sync_action_log_viewer();
                Ok(report)
            }
            Err(err) => {
                self.ui.metadata_inspector_mut().last_error =
                    Some(redact_sensitive_text(&err.to_string()));
                self.sync_action_log_viewer();
                Err(err)
            }
        }
    }

    /// Executes a [`PostCaptureMediaEditCommand`] emitted by [`browser_ui::HeadlessUiShell`].
    pub(crate) fn handle_post_capture_media_edit_command(
        &mut self,
        command: PostCaptureMediaEditCommand,
    ) {
        match command {
            PostCaptureMediaEditCommand::ApplyAndExport {
                capture_id,
                zoom_factor,
                focal_x,
                focal_y,
                target_width,
                target_height,
                resize_mode,
                target_fps,
                export_format,
                intended_trust,
            } => {
                let zoom = ((zoom_factor - 1.0).abs() > f32::EPSILON).then(|| {
                    ZoomAdjustment::zoom(
                        zoom_factor,
                        FocalAnchor::Normalized {
                            x: focal_x,
                            y: focal_y,
                        },
                    )
                });
                let resize = Some(ResizeSpec::new(
                    target_width,
                    target_height,
                    map_ui_resize_mode(resize_mode),
                ));
                let fps_adjustment = target_fps.map(FpsAdjustment::new);
                let target_fmt = map_ui_export_format(export_format);
                let caller_trust = intended_trust.min(TrustLevel::UserDirect);
                let _ = self.export_captured_media(
                    &capture_id,
                    zoom,
                    resize,
                    fps_adjustment,
                    ResampleFilter::Bilinear,
                    target_fmt,
                    ActorIdentity::Human,
                    caller_trust,
                );
            }
            PostCaptureMediaEditCommand::ResetEdits { capture_id } => {
                if let Some(summary) = self
                    .capture_buffers
                    .get(&capture_id)
                    .map(CapturedMediaRecord::to_ui_summary)
                {
                    self.ui.load_media_capture(summary);
                }
            }
        }
    }

    /// Executes a [`FileMetadataInspectorCommand`] emitted by [`browser_ui::HeadlessUiShell`].
    pub(crate) fn handle_file_metadata_inspector_command(
        &mut self,
        command: FileMetadataInspectorCommand,
    ) {
        match command {
            FileMetadataInspectorCommand::InspectFile {
                file_ref,
                intended_trust,
            } => {
                let trimmed = file_ref.trim();
                if let Some(record) = self.capture_buffers.get(trimmed).cloned() {
                    let file_name =
                        format!("{}.{}", record.capture_id, record.source_format.extension());
                    let caller_trust = intended_trust.min(TrustLevel::UserDirect);
                    let _ = self.inspect_file_metadata(
                        &record.bytes,
                        Some(&file_name),
                        Some(&record.provenance),
                        ActorIdentity::Human,
                        caller_trust,
                    );
                } else {
                    self.ui.metadata_inspector_mut().last_error = Some(format!(
                        "file reference '{}' is not loaded in the in-memory capture buffer",
                        redact_sensitive_text(trimmed)
                    ));
                }
            }
            FileMetadataInspectorCommand::ClearInspection => {
                let inspector = self.ui.metadata_inspector_mut();
                inspector.active_file = None;
                inspector.last_error = None;
            }
        }
    }

    /// Executes a [`TranslationOverrideCommand`] emitted by [`browser_ui::HeadlessUiShell`].
    pub(crate) fn handle_translation_override_command(
        &mut self,
        command: TranslationOverrideCommand,
    ) {
        let (mode, trust) = match command {
            TranslationOverrideCommand::SetAgentTranslationOverride {
                override_mode,
                intended_trust,
            } => {
                if intended_trust < TrustLevel::UserDirect {
                    self.ui.translation_override_mut().last_error = Some(
                        "translation override requires UserDirect human provenance".to_owned(),
                    );
                    return;
                }
                (override_mode, TrustLevel::UserDirect)
            }
            TranslationOverrideCommand::ResetToDefaultEnglish => (
                AgentTranslationOverrideMode::DefaultEnglish,
                TrustLevel::UserDirect,
            ),
        };
        let badge = mode.badge_label();
        self.ui.sync_agent_translation_override(mode);
        let summary = format!("agent translation override updated: {badge}");
        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            trust,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            summary.clone(),
        );
        if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
            audit = audit.with_tab_id(tab_id);
        }
        self.orchestrator.audit_sink().record(audit);
        let mut log_entry = BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "translation.override",
            summary,
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_session_id(self.tabs.session_id().0.clone())
        .with_trust_level(trust)
        .with_tag("translation_override");
        if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
            log_entry = log_entry.with_tab_id(tab_id.0);
        }
        self.record_action_log(log_entry);
    }

    /// Executes a [`ChatModerationCommand`] emitted by [`browser_ui::HeadlessUiShell`].
    pub(crate) fn handle_chat_moderation_command(&mut self, command: ChatModerationCommand) {
        if command.intended_trust < TrustLevel::UserDirect {
            return;
        }
        let participant_id = redact_sensitive_text(command.participant_id.trim());
        if participant_id.is_empty() {
            return;
        }
        let reason = command
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(redact_sensitive_text)
            .unwrap_or_else(|| "Moderated by human operator".to_owned());

        match command.action {
            ChatModerationAction::InspectParticipant => {}
            ChatModerationAction::BanParticipant => {
                let mut banned = self.ui.ai_inspector().banned_participants.clone();
                if !banned.iter().any(|r| r.participant_id == participant_id) {
                    banned.push(BannedParticipantRecord {
                        participant_id: participant_id.clone(),
                        reason: reason.clone(),
                    });
                }
                self.ui.sync_multi_agent_banned_participants(banned);
            }
            ChatModerationAction::UnbanParticipant => {
                let mut banned = self.ui.ai_inspector().banned_participants.clone();
                banned.retain(|r| r.participant_id != participant_id);
                self.ui.sync_multi_agent_banned_participants(banned);
            }
            ChatModerationAction::SilenceParticipant => {
                let inspector = self.ui.ai_inspector_mut();
                if !inspector
                    .silenced_participants
                    .iter()
                    .any(|id| id == &participant_id)
                {
                    inspector.silenced_participants.push(participant_id.clone());
                    inspector.silenced_participants.sort();
                }
            }
        }

        let summary = format!(
            "multi_agent_chat moderation action={:?} participant={participant_id} reason={reason}",
            command.action
        );
        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            summary.clone(),
        );
        if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
            audit = audit.with_tab_id(tab_id);
        }
        self.orchestrator.audit_sink().record(audit);
        let mut log_entry = BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "multi_agent_chat.moderate",
            summary,
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_session_id(self.tabs.session_id().0.clone())
        .with_target(&participant_id)
        .with_trust_level(TrustLevel::UserDirect)
        .with_tag("multi_agent_chat");
        if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
            log_entry = log_entry.with_tab_id(tab_id.0);
        }
        self.record_action_log(log_entry);
    }
}
