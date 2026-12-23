//! Operator-gated post-capture media editing and universal export execution for [`BrowserApp`].

use agent_mcp::AgentError;
use browser_core::{TabManager, TrustLevel, redact_sensitive_text};
use file_normalizer::{
    ConversionError, ConversionRoute, MediaEditError, MediaEditRequest, MediaEditResult,
};

#[cfg(doc)]
use file_normalizer::PostCaptureMediaEditor;

use crate::BrowserApp;

impl BrowserApp {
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
}
