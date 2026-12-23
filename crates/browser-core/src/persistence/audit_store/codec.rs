//! Record decoding, UTF-8-safe fallback truncation, and synthetic diagnostic placeholders.

use crate::audit::{
    AUDIT_RECORD_SCHEMA_VERSION, ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord,
    redact_sensitive_text,
};
use crate::error::CoreError;
use crate::persistence::MAX_PERSISTED_JSON_BYTES;
use crate::taint::TrustLevel;

const FALLBACK_SUMMARY_MAX_BYTES: usize = 1024;
const FALLBACK_OUTCOME_MAX_BYTES: usize = 512;
const FALLBACK_IDENTIFIER_MAX_BYTES: usize = 256;
const FALLBACK_SUMMARY_SUFFIX: &str = " [truncated: oversized audit record]";
const FALLBACK_FIELD_SUFFIX: &str = " [truncated]";

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

pub(super) fn bound_identifier(input: &str) -> String {
    let redacted = redact_sensitive_text(input);
    if redacted.len() <= FALLBACK_IDENTIFIER_MAX_BYTES {
        return redacted;
    }
    let prefix = truncate_utf8_bytes(&redacted, FALLBACK_IDENTIFIER_MAX_BYTES);
    format!("{prefix}{FALLBACK_FIELD_SUFFIX}")
}

fn bound_actor(actor: &ActorIdentity) -> ActorIdentity {
    match actor {
        ActorIdentity::Human => ActorIdentity::Human,
        ActorIdentity::AnonymousUntrusted => ActorIdentity::AnonymousUntrusted,
        ActorIdentity::AutonomousAgent { agent_id } => ActorIdentity::AutonomousAgent {
            agent_id: bound_identifier(agent_id),
        },
        ActorIdentity::HeadlessGrounding { client_id } => ActorIdentity::HeadlessGrounding {
            client_id: bound_identifier(client_id),
        },
    }
}

pub(in crate::persistence) fn build_truncated_fallback_record(record: &AuditRecord) -> AuditRecord {
    let summary_prefix = truncate_utf8_bytes(&record.summary, FALLBACK_SUMMARY_MAX_BYTES);
    let summary = format!("{summary_prefix}{FALLBACK_SUMMARY_SUFFIX}");

    let outcome = match &record.outcome {
        AuditOutcome::Allowed => AuditOutcome::Allowed,
        AuditOutcome::HumanApprovalRequired => AuditOutcome::HumanApprovalRequired,
        AuditOutcome::Approved => AuditOutcome::Approved,
        AuditOutcome::Denied { reason } => {
            let prefix = truncate_utf8_bytes(reason, FALLBACK_OUTCOME_MAX_BYTES);
            AuditOutcome::Denied {
                reason: format!("{prefix}{FALLBACK_FIELD_SUFFIX}"),
            }
        }
        AuditOutcome::Error { message } => {
            let prefix = truncate_utf8_bytes(message, FALLBACK_OUTCOME_MAX_BYTES);
            AuditOutcome::Error {
                message: format!("{prefix}{FALLBACK_FIELD_SUFFIX}"),
            }
        }
    };

    AuditRecord {
        schema_version: AUDIT_RECORD_SCHEMA_VERSION,
        sequence: 0,
        timestamp_utc_ms: record.timestamp_utc_ms,
        actor: bound_actor(&record.actor),
        trust: record.trust,
        correlation_id: record.correlation_id.as_deref().map(bound_identifier),
        tab_id: record.tab_id,
        event: record.event,
        outcome,
        summary,
    }
}

pub(super) fn decode_persisted_audit_record(
    sequence: u64,
    raw: &str,
) -> Result<AuditRecord, CoreError> {
    if raw.len() > MAX_PERSISTED_JSON_BYTES {
        return Err(CoreError::ConfigError(format!(
            "persisted audit record sequence={sequence} exceeds maximum allowed size ({MAX_PERSISTED_JSON_BYTES} bytes)"
        )));
    }
    let record: AuditRecord = serde_json::from_str(raw).map_err(|err| {
        CoreError::ConfigError(format!(
            "failed to decode persisted audit record sequence={sequence}: {err}"
        ))
    })?;
    if record.schema_version > AUDIT_RECORD_SCHEMA_VERSION {
        return Err(CoreError::ConfigError(format!(
            "audit record sequence={sequence} declares unsupported future schema_version {} (maximum supported is {AUDIT_RECORD_SCHEMA_VERSION})",
            record.schema_version
        )));
    }
    if record.sequence != sequence {
        return Err(CoreError::ConfigError(format!(
            "persisted audit record sequence mismatch: key={sequence}, payload={}",
            record.sequence
        )));
    }
    Ok(record)
}

pub(super) fn corrupted_audit_placeholder(sequence: u64, reason: &str) -> AuditRecord {
    let mut record = AuditRecord::new(
        ActorIdentity::AnonymousUntrusted,
        TrustLevel::UntrustedWebContent,
        AuditEventKind::SensitiveAction,
        AuditOutcome::Denied {
            reason: format!("audit_record_decode_error: {reason}"),
        },
        format!("unreadable persisted audit record at sequence={sequence}"),
    );
    record.sequence = sequence;
    record
}

pub(super) fn truncated_snapshot_placeholder(sequence: u64, max_rows: usize) -> AuditRecord {
    let mut record = AuditRecord::new(
        ActorIdentity::AnonymousUntrusted,
        TrustLevel::UntrustedWebContent,
        AuditEventKind::SensitiveAction,
        AuditOutcome::Error {
            message: format!("audit_snapshot_truncated: capped at {max_rows} persisted rows"),
        },
        format!(
            "audit snapshot truncated after {max_rows} persisted records (MAX_PERSISTED_AUDIT_ROWS)"
        ),
    );
    record.sequence = sequence;
    record
}

pub(super) fn dropped_records_placeholder(sequence: u64, dropped_count: u64) -> AuditRecord {
    let mut record = AuditRecord::new(
        ActorIdentity::AnonymousUntrusted,
        TrustLevel::UntrustedWebContent,
        AuditEventKind::SensitiveAction,
        AuditOutcome::Error {
            message: format!(
                "audit_records_dropped: {dropped_count} audit record(s) failed persistence"
            ),
        },
        format!("{dropped_count} audit record(s) could not be persisted after fallback"),
    );
    record.sequence = sequence;
    record
}
