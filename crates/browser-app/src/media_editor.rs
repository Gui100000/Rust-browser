//! Post-Capture Screenshot & Video Editor + Universal Export wiring for [`BrowserApp`].
//!
//! Connects [`file_normalizer::PostCaptureMediaEditor`] with
//! [`browser_ui::PostCaptureMediaEditorModel`] / [`browser_ui::PostCaptureMediaEditCommand`],
//! enforcing [`browser_core::TrustLevel::UserDirect`] human provenance, fail-closed mobile
//! external-codec denial, bounded capture retention, and redacted compliance audit/action-log
//! recording.

use agent_mcp::AgentError;
use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, TabId, TabManager, TrustLevel,
    redact_sensitive_text,
};
use browser_ui::{
    LoadedMediaCaptureSummary, MediaCaptureKind, MediaExportFormatOption, MediaResizeModeOption,
    PostCaptureMediaEditCommand,
};
use file_normalizer::{
    ConversionError, ConversionRoute, FocalAnchor, FpsAdjustment, MediaEditError, MediaEditRequest,
    MediaEditResult, MediaFormat, MediaMetadata, PostCaptureMediaEditor, ResizeMode, ResizeSpec,
    ZoomAdjustment,
};
use serde::{Deserialize, Serialize};
use web_engine::capture::GranularScreenshotResult;
use web_engine::recorder::{VideoContainerFormat, ViewportRecording};

use crate::BrowserApp;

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

const fn map_resize_mode(option: MediaResizeModeOption) -> ResizeMode {
    match option {
        MediaResizeModeOption::Exact => ResizeMode::Exact,
        MediaResizeModeOption::FitWithin => ResizeMode::FitWithin,
        MediaResizeModeOption::Cover => ResizeMode::Cover,
    }
}

fn map_export_format(option: MediaExportFormatOption) -> MediaFormat {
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

fn infer_capture_kind(format: &MediaFormat) -> MediaCaptureKind {
    match format {
        MediaFormat::AviPng | MediaFormat::PngFrameSequence => MediaCaptureKind::Video,
        _ => MediaCaptureKind::Screenshot,
    }
}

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

    /// Applies post-capture screenshot/video edits (zoom/focal/crop, resize, optional FPS retime)
    /// and universal export through [`PostCaptureMediaEditor`].
    ///
    /// Strictly enforces:
    /// - [`TrustLevel::UserDirect`] human operator provenance (non-`UserDirect` callers fail
    ///   closed with [`AgentError::TaintDenied`]).
    /// - Active [`Self::device_class`] fail-closed enforcement (mobile/tablet hosts deny external
    ///   codec fallback with [`AgentError::TaintDenied`]).
    /// - Monotonic payload taint preservation (`request.trust` is preserved as-is and never
    ///   upgraded).
    /// - Redacted [`browser_core::AuditSink`] and [`browser_core::action_log::BrowserActionLogStore`]
    ///   logging and UI status synchronization.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `operator_trust != TrustLevel::UserDirect` or if
    ///   an external codec export is attempted on a mobile/tablet host or form factor.
    /// - Returns [`AgentError::Protocol`] if decoding, geometry, FPS, or conversion fails.
    pub fn edit_captured_media_as_operator(
        &mut self,
        request: MediaEditRequest,
        operator_trust: TrustLevel,
    ) -> Result<MediaEditResult, AgentError> {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let session_id = self.tabs.session_id().0.clone();

        if operator_trust != TrustLevel::UserDirect {
            let reason = "only direct local human operators (TrustLevel::UserDirect) may run post-capture media editor actions".to_owned();
            self.ui.media_editor_mut().validation_error = Some(reason.clone());
            self.record_media_editor_denied(
                active_tab_id,
                &session_id,
                operator_trust,
                "media_editor.edit",
                &reason,
            );
            return Err(AgentError::TaintDenied(reason));
        }

        let app_device_class = self.device_class();
        let mut effective_request = request;
        if app_device_class.is_mobile_or_tablet() {
            effective_request.device_class = app_device_class;
        }
        effective_request.provenance = if effective_request.provenance.trim().is_empty() {
            "media_editor:human".to_owned()
        } else {
            redact_sensitive_text(&effective_request.provenance)
        };

        let source_ext = effective_request.source_format.extension().to_owned();
        let target_ext = effective_request.target_format.extension().to_owned();
        let input_len = effective_request.payload.len();

        match self.post_capture_media_editor.edit(&effective_request) {
            Ok(result) => {
                let route_label = match &result.route {
                    ConversionRoute::PureRustInProcess => "pure_rust_in_process",
                    ConversionRoute::RequiresDesktopConverterFallback { .. } => {
                        "requires_desktop_converter_fallback"
                    }
                };
                let status_msg = format!(
                    "Exported {source_ext}->{target_ext} ({}x{} -> {}x{}, frames={}->{}, route={route_label})",
                    result.original_width,
                    result.original_height,
                    result.final_width,
                    result.final_height,
                    result.original_frame_count,
                    result.final_frame_count,
                );
                self.ui.media_editor_mut().validation_error = None;
                self.ui
                    .media_editor_mut()
                    .set_last_export_status(status_msg.clone());
                self.last_media_edit_result = Some(result.clone());
                let export_name = format!("export.{}", result.metadata_report.canonical_extension);
                let summary_ui = crate::project_metadata_report_to_ui_summary(
                    &result.metadata_report,
                    Some(&export_name),
                );
                self.ui.sync_inspected_file_metadata(summary_ui);

                let summary = format!(
                    "media_editor edit {source_ext}->{target_ext} ({}x{} -> {}x{}, in={}B, out={}B, route={route_label}, device={app_device_class:?})",
                    result.original_width,
                    result.original_height,
                    result.final_width,
                    result.final_height,
                    input_len,
                    result.output_bytes.len(),
                );
                self.record_media_editor_allowed(
                    active_tab_id,
                    &session_id,
                    "media_editor.edit",
                    &target_ext,
                    summary,
                );
                Ok(result)
            }
            Err(err) => {
                let redacted_err = redact_sensitive_text(&err.to_string());
                self.ui.media_editor_mut().validation_error = Some(redacted_err.clone());
                let agent_err = match err {
                    MediaEditError::Conversion(ConversionError::MobileFallbackDenied {
                        ..
                    }) => {
                        self.record_media_editor_denied(
                            active_tab_id,
                            &session_id,
                            operator_trust,
                            "media_editor.edit",
                            &redacted_err,
                        );
                        AgentError::TaintDenied(redacted_err)
                    }
                    _ => {
                        self.record_media_editor_error(
                            active_tab_id,
                            &session_id,
                            "media_editor.edit",
                            &redacted_err,
                        );
                        AgentError::Protocol(redacted_err)
                    }
                };
                Err(agent_err)
            }
        }
    }

    /// Executes a typed [`PostCaptureMediaEditCommand`] emitted by
    /// [`browser_ui::PostCaptureMediaEditorModel`], strictly enforcing [`TrustLevel::UserDirect`],
    /// synchronizing UI state, and logging redacted audit/action-log records.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `operator_trust != TrustLevel::UserDirect`, if
    ///   `intended_trust != TrustLevel::UserDirect`, or if an external codec export is attempted
    ///   on mobile/tablet.
    /// - Returns [`AgentError::Protocol`] if `capture_id` is not loaded or editing fails.
    pub fn handle_media_editor_command(
        &mut self,
        command: PostCaptureMediaEditCommand,
        operator_trust: TrustLevel,
    ) -> Result<MediaEditorCommandOutcome, AgentError> {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let session_id = self.tabs.session_id().0.clone();

        if operator_trust != TrustLevel::UserDirect {
            let reason = "only direct local human operators (TrustLevel::UserDirect) may dispatch media editor commands".to_owned();
            self.ui.media_editor_mut().validation_error = Some(reason.clone());
            self.record_media_editor_denied(
                active_tab_id,
                &session_id,
                operator_trust,
                "media_editor.command",
                &reason,
            );
            return Err(AgentError::TaintDenied(reason));
        }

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
                if intended_trust != TrustLevel::UserDirect {
                    let reason = "media editor ApplyAndExport command requires TrustLevel::UserDirect provenance".to_owned();
                    self.ui.media_editor_mut().validation_error = Some(reason.clone());
                    self.record_media_editor_denied(
                        active_tab_id,
                        &session_id,
                        intended_trust,
                        "media_editor.apply_and_export",
                        &reason,
                    );
                    return Err(AgentError::TaintDenied(reason));
                }

                let resolved = if let Some(stored) = self.stored_media_captures.get(&capture_id) {
                    Some((
                        stored.source_format.clone(),
                        stored.payload.clone(),
                        stored.metadata.clone(),
                        stored.trust,
                        stored.provenance.clone(),
                    ))
                } else {
                    self.capture_buffers.get(&capture_id).map(|record| {
                        let mut metadata = MediaMetadata {
                            width: Some(record.width),
                            height: Some(record.height),
                            fps: record.fps,
                            ..MediaMetadata::default()
                        };
                        if record.kind == MediaCaptureKind::Video && metadata.fps.is_none() {
                            metadata.fps = Some(15);
                        }
                        (
                            record.source_format.clone(),
                            record.bytes.clone(),
                            metadata,
                            record.trust,
                            format!("capture:{}:{}", record.capture_id, record.provenance),
                        )
                    })
                };

                let Some((source_format, payload, metadata, trust, provenance)) = resolved else {
                    let msg = format!(
                        "no loaded media capture found for capture_id '{}'",
                        redact_sensitive_text(&capture_id)
                    );
                    self.ui.media_editor_mut().validation_error = Some(msg.clone());
                    self.record_media_editor_error(
                        active_tab_id,
                        &session_id,
                        "media_editor.apply_and_export",
                        &msg,
                    );
                    return Err(AgentError::Protocol(msg));
                };

                let target_format = map_export_format(export_format);
                let mut req = MediaEditRequest::new(source_format, target_format, payload)
                    .with_metadata(metadata)
                    .with_trust(trust)
                    .with_provenance(provenance)
                    .with_device_class(self.device_class())
                    .with_zoom(ZoomAdjustment::zoom(
                        zoom_factor,
                        FocalAnchor::Normalized {
                            x: focal_x,
                            y: focal_y,
                        },
                    ))
                    .with_resize(ResizeSpec::new(
                        target_width,
                        target_height,
                        map_resize_mode(resize_mode),
                    ));
                if let Some(fps) = target_fps {
                    req = req.with_fps(FpsAdjustment::new(fps));
                }

                let result = self.edit_captured_media_as_operator(req, operator_trust)?;
                let export_ref = format!("{capture_id}.{}", export_format.canonical_extension());
                if !result.output_bytes.is_empty() {
                    self.register_inspectable_file(
                        export_ref,
                        result.output_bytes.clone(),
                        result.trust,
                        result.provenance.clone(),
                    );
                }
                Ok(MediaEditorCommandOutcome::Exported {
                    capture_id,
                    result: Box::new(result),
                })
            }
            PostCaptureMediaEditCommand::ResetEdits { capture_id } => {
                if let Some(stored) = self.stored_media_captures.get(&capture_id).cloned() {
                    self.ui.load_media_capture(stored.summary);
                    self.ui
                        .media_editor_mut()
                        .set_last_export_status("Reset edits to source capture defaults");
                } else if let Some(summary) = self
                    .capture_buffers
                    .get(&capture_id)
                    .map(crate::CapturedMediaRecord::to_ui_summary)
                {
                    self.ui.load_media_capture(summary);
                    self.ui
                        .media_editor_mut()
                        .set_last_export_status("Reset edits to source capture defaults");
                }
                let redacted_id = redact_sensitive_text(&capture_id);
                self.record_media_editor_allowed(
                    active_tab_id,
                    &session_id,
                    "media_editor.reset_edits",
                    &redacted_id,
                    format!("media_editor reset edits for capture_id={redacted_id}"),
                );
                Ok(MediaEditorCommandOutcome::Reset { capture_id })
            }
        }
    }

    fn record_media_editor_allowed(
        &mut self,
        tab_id: Option<TabId>,
        session_id: &str,
        action_kind: &str,
        target: &str,
        summary: String,
    ) {
        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            summary.clone(),
        );
        if let Some(id) = tab_id {
            audit = audit.with_tab_id(id);
        }
        self.orchestrator.audit_sink().record(audit);

        let mut entry = BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            action_kind,
            summary,
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_session_id(session_id)
        .with_target(target)
        .with_trust_level(TrustLevel::UserDirect)
        .with_tag("media_editor");
        if let Some(id) = tab_id {
            entry = entry.with_tab_id(id.0);
        }
        self.record_action_log(entry);
    }

    fn record_media_editor_denied(
        &mut self,
        tab_id: Option<TabId>,
        session_id: &str,
        trust: TrustLevel,
        action_kind: &str,
        reason: &str,
    ) {
        let redacted_reason = redact_sensitive_text(reason);
        let mut audit = AuditRecord::new(
            self.actor_for_trust(trust),
            trust,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Denied {
                reason: redacted_reason.clone(),
            },
            format!("{action_kind} denied: trust={trust:?} reason={redacted_reason}"),
        );
        if let Some(id) = tab_id {
            audit = audit.with_tab_id(id);
        }
        self.orchestrator.audit_sink().record(audit);

        let segment = if trust == TrustLevel::UserDirect {
            ActionActorSegment::Human
        } else {
            ActionActorSegment::AiAgent
        };
        let mut entry = BrowserActionLogEntry::new(
            segment,
            action_kind,
            format!("Denied {action_kind} (trust={trust:?}): {redacted_reason}"),
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
        )
        .with_session_id(session_id)
        .with_error_code("MEDIA_EDITOR_DENIED")
        .with_trust_level(trust)
        .with_tag("media_editor");
        if let Some(id) = tab_id {
            entry = entry.with_tab_id(id.0);
        }
        self.record_action_log(entry);
    }

    fn record_media_editor_error(
        &mut self,
        tab_id: Option<TabId>,
        session_id: &str,
        action_kind: &str,
        message: &str,
    ) {
        let redacted = redact_sensitive_text(message);
        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Error {
                message: redacted.clone(),
            },
            format!("{action_kind} failed: {redacted}"),
        );
        if let Some(id) = tab_id {
            audit = audit.with_tab_id(id);
        }
        self.orchestrator.audit_sink().record(audit);

        let mut entry = BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            action_kind,
            format!("{action_kind} failed: {redacted}"),
            ActionSeverity::Error,
            ActionOutcome::Failed,
        )
        .with_session_id(session_id)
        .with_error_code("MEDIA_EDITOR_FAILED")
        .with_trust_level(TrustLevel::UserDirect)
        .with_tag("media_editor");
        if let Some(id) = tab_id {
            entry = entry.with_tab_id(id.0);
        }
        self.record_action_log(entry);
    }
}
