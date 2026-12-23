use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, DeviceFormFactor, TabId, TrustLevel,
    redact_sensitive_text,
};
use file_normalizer::{
    ConversionError, ConversionRoute, DeviceClass, MediaEditError, MediaEditRequest,
    MediaEditResult, PostCaptureMediaEditor,
};

use crate::protocol::AgentError;

use super::super::{GovernanceServices, record_mcp_action_log};

/// Executes a post-capture screenshot/video edit and universal format export through
/// [`PostCaptureMediaEditor`], enforcing monotonic [`TrustLevel`] taint preservation,
/// [`DeviceFormFactor`] -> [`DeviceClass`] fallback policy, bounded payload caps, and
/// redacted non-pausable [`browser_core::AuditSink`] + [`browser_core::BrowserActionLogStore`]
/// logging.
#[allow(clippy::too_many_arguments)]
pub(crate) fn edit_captured_media_inner(
    services: &GovernanceServices,
    device_form_factor: DeviceFormFactor,
    tab_id: Option<TabId>,
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
    tool_name: &str,
    mut request: MediaEditRequest,
) -> Result<MediaEditResult, AgentError> {
    // Monotonic taint preservation: output trust can never exceed caller trust.
    let effective_trust = request.trust.min(caller_trust);
    request.trust = effective_trust;
    // Enforce active device form factor so mobile/tablet cannot spoof Desktop fallback.
    request.device_class = DeviceClass::from(device_form_factor);
    if request.provenance.trim().is_empty() {
        request.provenance = format!("mcp:{tool_name}");
    } else {
        request.provenance = redact_sensitive_text(&request.provenance);
    }

    let source_ext = request.source_format.extension().to_owned();
    let target_ext = request.target_format.extension().to_owned();
    let input_len = request.payload.len();

    let editor = PostCaptureMediaEditor::new();
    match editor.edit(&request) {
        Ok(result) => {
            let route_label = match &result.route {
                ConversionRoute::PureRustInProcess => "pure_rust_in_process",
                ConversionRoute::RequiresDesktopConverterFallback { .. } => {
                    "requires_desktop_converter_fallback"
                }
            };
            let summary = format!(
                "{tool_name} {source_ext}->{target_ext} ({}x{} -> {}x{}, frames={}->{}, in={}B, out={}B, route={route_label}, device={:?})",
                result.original_width,
                result.original_height,
                result.final_width,
                result.final_height,
                result.original_frame_count,
                result.final_frame_count,
                input_len,
                result.output_bytes.len(),
                device_form_factor,
            );
            services.record_audit(
                actor.clone(),
                effective_trust,
                correlation_id,
                tab_id,
                AuditEventKind::McpToolCall,
                AuditOutcome::Allowed,
                summary.clone(),
            );
            record_mcp_action_log(
                &services.action_log,
                actor,
                ControlMode::AutonomousAgent,
                effective_trust,
                tab_id,
                tool_name,
                Some(&target_ext),
                summary,
                correlation_id,
                None,
            );
            Ok(result)
        }
        Err(err) => {
            let redacted_err = redact_sensitive_text(&err.to_string());
            let (agent_err, audit_outcome) = match err {
                MediaEditError::Conversion(ConversionError::MobileFallbackDenied { .. }) => (
                    AgentError::TaintDenied(redacted_err.clone()),
                    AuditOutcome::Denied {
                        reason: redacted_err.clone(),
                    },
                ),
                _ => (
                    AgentError::Protocol(redacted_err.clone()),
                    AuditOutcome::Error {
                        message: redacted_err.clone(),
                    },
                ),
            };
            let summary = format!(
                "{tool_name} {source_ext}->{target_ext} rejected on {:?} (in={}B): {redacted_err}",
                device_form_factor, input_len
            );
            services.record_audit(
                actor.clone(),
                effective_trust,
                correlation_id,
                tab_id,
                AuditEventKind::McpToolCall,
                audit_outcome,
                summary.clone(),
            );
            record_mcp_action_log(
                &services.action_log,
                actor,
                ControlMode::AutonomousAgent,
                effective_trust,
                tab_id,
                tool_name,
                Some(&target_ext),
                summary,
                correlation_id,
                Some(&agent_err),
            );
            Err(agent_err)
        }
    }
}
