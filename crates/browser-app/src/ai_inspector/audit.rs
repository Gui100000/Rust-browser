//! Audit and action-log recording helpers for Live AI Inspector operations.

use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, TabId, TrustLevel};

use crate::BrowserApp;

impl BrowserApp {
    pub(super) fn record_allowed_inspector_audit_and_log(
        &mut self,
        tab_id: TabId,
        session_id: &str,
        action_kind: &str,
        summary: String,
    ) {
        let audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            summary.clone(),
        )
        .with_tab_id(tab_id);
        self.orchestrator.audit_sink().record(audit);

        let entry = BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            action_kind,
            summary,
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_session_id(session_id)
        .with_tab_id(tab_id.0)
        .with_trust_level(TrustLevel::UserDirect)
        .with_tag("ai_inspector");
        self.record_action_log(entry);
    }

    pub(super) fn record_denied_inspector_audit_and_log(
        &mut self,
        tab_id: Option<TabId>,
        session_id: &str,
        trust: TrustLevel,
        action_kind: &str,
        reason: &str,
    ) {
        let mut audit = AuditRecord::new(
            self.actor_for_trust(trust),
            trust,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Denied {
                reason: reason.to_owned(),
            },
            format!("{action_kind} denied: trust={trust:?}"),
        );
        if let Some(id) = tab_id {
            audit = audit.with_tab_id(id);
        }
        self.orchestrator.audit_sink().record(audit);

        let mut entry = BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            action_kind,
            format!("Denied {action_kind} for trust={trust:?}: {reason}"),
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
        )
        .with_session_id(session_id)
        .with_error_code("INSPECTOR_TAINT_BLOCKED")
        .with_trust_level(trust)
        .with_tag("ai_inspector");
        if let Some(id) = tab_id {
            entry = entry.with_tab_id(id.0);
        }
        self.record_action_log(entry);
    }
}
