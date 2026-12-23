//! UI command dispatch for [`browser_ui::PostCaptureMediaEditCommand`] in [`BrowserApp`].

use agent_mcp::AgentError;
use browser_core::{TabManager, TrustLevel, redact_sensitive_text};
use browser_ui::{MediaCaptureKind, PostCaptureMediaEditCommand};
use file_normalizer::{
    FocalAnchor, FpsAdjustment, MediaEditRequest, MediaMetadata, ResizeSpec, ZoomAdjustment,
};

use crate::BrowserApp;

use super::types::{MediaEditorCommandOutcome, map_export_format, map_resize_mode};

impl BrowserApp {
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
}
