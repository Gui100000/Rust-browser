use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, TabId, TrustLevel,
    redact_sensitive_text,
};
use file_normalizer::{
    FileMetadataInspector, FileMetadataReport, MAX_CONVERSION_INPUT_BYTES, MediaFormat,
    MediaMetadata, MetadataInspectionConfig,
};

use crate::protocol::AgentError;

use super::super::{GovernanceServices, record_mcp_action_log};

/// Inspects arbitrary file bytes with [`FileMetadataInspector`], enforcing bounded payload caps,
/// monotonic [`TrustLevel`] preservation, and redacted non-pausable [`browser_core::AuditSink`] +
/// [`browser_core::BrowserActionLogStore`] logging.
#[allow(clippy::too_many_arguments)]
pub(crate) fn inspect_file_metadata_inner(
    services: &GovernanceServices,
    tab_id: Option<TabId>,
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
    bytes: &[u8],
    declared_format: Option<&MediaFormat>,
    file_name: Option<&str>,
    source_label: Option<&str>,
    media_hint: Option<&MediaMetadata>,
    config: Option<MetadataInspectionConfig>,
) -> Result<FileMetadataReport, AgentError> {
    let effective_config = config.unwrap_or_default().sanitized();
    if bytes.len() > MAX_CONVERSION_INPUT_BYTES {
        let msg = format!(
            "inspect_file_metadata payload ({} bytes) exceeds maximum allowed size ({MAX_CONVERSION_INPUT_BYTES} bytes)",
            bytes.len()
        );
        let err = AgentError::Protocol(msg.clone());
        services.record_audit(
            actor.clone(),
            caller_trust,
            correlation_id,
            tab_id,
            AuditEventKind::McpToolCall,
            AuditOutcome::Error {
                message: msg.clone(),
            },
            msg.clone(),
        );
        record_mcp_action_log(
            &services.action_log,
            actor,
            ControlMode::AutonomousAgent,
            caller_trust,
            tab_id,
            "inspect_file_metadata",
            None,
            msg,
            correlation_id,
            Some(&err),
        );
        return Err(err);
    }

    let safe_provenance = source_label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(redact_sensitive_text)
        .unwrap_or_else(|| "mcp:inspect_file_metadata".to_owned());

    let inspector = FileMetadataInspector::with_config(effective_config);
    let report = inspector.inspect_with_format(
        bytes,
        declared_format,
        file_name,
        media_hint,
        caller_trust,
        safe_provenance,
    );

    let safe_file_name = file_name
        .map(redact_sensitive_text)
        .unwrap_or_else(|| "<unnamed>".to_owned());
    let short_sha = &report.sha256_hex[..16.min(report.sha256_hex.len())];
    let summary = format!(
        "inspect_file_metadata file=`{safe_file_name}` ext={} mime={} mismatch={} bytes={} sha256={short_sha} embedded={}",
        report.canonical_extension,
        report.mime_type,
        report.extension_mismatch,
        report.byte_size,
        report.embedded_metadata.len(),
    );
    services.record_audit(
        actor.clone(),
        caller_trust,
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
        caller_trust,
        tab_id,
        "inspect_file_metadata",
        Some(&report.canonical_extension),
        summary,
        correlation_id,
        None,
    );

    Ok(report)
}
