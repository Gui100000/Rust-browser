//! Redacted audit and action-log recording helpers for [`BrowserApp`] UI control commands.

use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, TabId, TrustLevel,
    redact_sensitive_text,
};

use crate::BrowserApp;

impl BrowserApp {
    pub(super) fn record_ui_control_allowed(
        &mut self,
        tab_id: Option<TabId>,
        session_id: &str,
        action_kind: &str,
        tag: &str,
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
        .with_trust_level(TrustLevel::UserDirect)
        .with_tag(tag);
        if let Some(id) = tab_id {
            entry = entry.with_tab_id(id.0);
        }
        self.record_action_log(entry);
    }

    pub(super) fn record_ui_control_denied(
        &mut self,
        tab_id: Option<TabId>,
        session_id: &str,
        trust: TrustLevel,
        action_kind: &str,
        tag: &str,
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

        let mut entry = BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            action_kind,
            format!("Denied {action_kind} (trust={trust:?}): {redacted_reason}"),
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
        )
        .with_session_id(session_id)
        .with_error_code("UI_CONTROL_TAINT_BLOCKED")
        .with_trust_level(trust)
        .with_tag(tag);
        if let Some(id) = tab_id {
            entry = entry.with_tab_id(id.0);
        }
        self.record_action_log(entry);
    }
}
