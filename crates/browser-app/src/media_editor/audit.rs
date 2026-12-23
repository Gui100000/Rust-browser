//! Redacted compliance audit and action-log recording helpers for the post-capture media editor.

use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, TabId, TrustLevel,
    redact_sensitive_text,
};

use crate::BrowserApp;

impl BrowserApp {
    pub(super) fn record_media_editor_allowed(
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

    pub(super) fn record_media_editor_denied(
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

    pub(super) fn record_media_editor_error(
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
