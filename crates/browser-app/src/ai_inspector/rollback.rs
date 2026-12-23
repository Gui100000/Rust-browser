//! Action checkpoint synchronization and step-by-step rollback wiring for [`BrowserApp`].

use agent_mcp::{ActionCheckpoint, ActionCheckpointId, AgentError, RollbackReceipt};
use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, TabId, TabManager, TrustLevel,
    redact_sensitive_text,
};
use browser_ui::ai_inspector::{AgentActivityEntry, AgentActivityKind, AgentCheckpointSummary};

use crate::BrowserApp;

use super::current_utc_timestamp_ms;

impl BrowserApp {
    /// Returns a chronological (oldest-to-newest) list of recorded [`ActionCheckpoint`] entries
    /// for `tab_id` from [`agent_mcp::ActionRollbackJournal`].
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] if `tab_id` is not registered in the orchestrator.
    pub fn list_action_checkpoints(
        &self,
        tab_id: TabId,
    ) -> Result<Vec<ActionCheckpoint>, AgentError> {
        self.orchestrator.list_action_checkpoints(tab_id)
    }

    /// Synchronizes all retained [`ActionCheckpoint`] entries for `tab_id` into the Live AI
    /// Inspector view model in [`browser_ui::HeadlessUiShell`], returning the checkpoint count.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] if `tab_id` is not registered in the orchestrator.
    pub fn sync_ai_inspector_checkpoints(&mut self, tab_id: TabId) -> Result<usize, AgentError> {
        let checkpoints = self
            .orchestrator
            .list_action_checkpoint_summaries(tab_id, None, None)?;
        let summaries: Vec<AgentCheckpointSummary> = checkpoints
            .iter()
            .map(|cp| AgentCheckpointSummary {
                checkpoint_id: cp.id.0,
                step_index: usize::try_from(cp.step_index).unwrap_or(usize::MAX),
                label: cp.action_summary.clone(),
                created_at_ms: cp.sequence,
                url: cp.url.clone(),
            })
            .collect();
        let count = summaries.len();
        self.ui.ai_inspector_mut().checkpoints = summaries;
        Ok(count)
    }

    /// Rolls back `steps` (`>= 1`) recorded agent actions on `tab_id` with a mandatory human
    /// reason, strictly enforcing [`TrustLevel::UserDirect`], updating the Live AI Inspector UI,
    /// and logging redacted records to both [`browser_core::AuditSink`] and
    /// [`browser_core::action_log::BrowserActionLogStore`].
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Rollback`] if `steps == 0`, `human_reason` is empty/too long, or
    ///   `steps` exceeds retained history.
    /// - Returns [`AgentError::Core`] if `tab_id` is not registered.
    pub fn rollback_agent_steps(
        &mut self,
        tab_id: TabId,
        steps: usize,
        human_reason: &str,
        trust: TrustLevel,
    ) -> Result<RollbackReceipt, AgentError> {
        let session_id = self.tabs.session_id().0.clone();
        if trust != TrustLevel::UserDirect {
            let reason =
                "only direct local human operators (TrustLevel::UserDirect) may roll back agent steps"
                    .to_owned();
            self.record_denied_inspector_audit_and_log(
                Some(tab_id),
                &session_id,
                trust,
                "ai_inspector.rollback_steps",
                &reason,
            );
            return Err(AgentError::TaintDenied(reason));
        }

        let receipt = self.orchestrator.rollback_agent_steps_with_trust(
            tab_id,
            steps,
            human_reason,
            trust,
            ActorIdentity::Human,
        )?;
        self.record_rollback_ui_and_logs(
            tab_id,
            &session_id,
            &receipt,
            "ai_inspector.rollback_steps",
        );
        Ok(receipt)
    }

    /// Restores `tab_id` to a specific [`ActionCheckpointId`] with a mandatory human reason,
    /// strictly enforcing [`TrustLevel::UserDirect`], updating the Live AI Inspector UI, and
    /// logging redacted records to both [`browser_core::AuditSink`] and
    /// [`browser_core::action_log::BrowserActionLogStore`].
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Rollback`] if `human_reason` is invalid or `checkpoint_id` is not
    ///   found / already active.
    /// - Returns [`AgentError::Core`] if `tab_id` is not registered.
    pub fn restore_agent_to_checkpoint(
        &mut self,
        tab_id: TabId,
        checkpoint_id: ActionCheckpointId,
        human_reason: &str,
        trust: TrustLevel,
    ) -> Result<RollbackReceipt, AgentError> {
        let session_id = self.tabs.session_id().0.clone();
        if trust != TrustLevel::UserDirect {
            let reason =
                "only direct local human operators (TrustLevel::UserDirect) may restore agent checkpoints"
                    .to_owned();
            self.record_denied_inspector_audit_and_log(
                Some(tab_id),
                &session_id,
                trust,
                "ai_inspector.restore_checkpoint",
                &reason,
            );
            return Err(AgentError::TaintDenied(reason));
        }

        let receipt = self.orchestrator.restore_agent_to_checkpoint_with_trust(
            tab_id,
            checkpoint_id,
            human_reason,
            trust,
            ActorIdentity::Human,
        )?;
        self.record_rollback_ui_and_logs(
            tab_id,
            &session_id,
            &receipt,
            "ai_inspector.restore_checkpoint",
        );
        Ok(receipt)
    }

    fn record_rollback_ui_and_logs(
        &mut self,
        tab_id: TabId,
        session_id: &str,
        receipt: &RollbackReceipt,
        action_kind: &str,
    ) {
        if !receipt.target_url.is_empty() {
            let _ = self.tabs.update_tab_url(tab_id, &receipt.target_url);
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());

        let entry_id = self.next_inspector_entry_id();
        let redacted_reason = receipt.human_reason.redacted();
        let redacted_url = redact_sensitive_text(&receipt.target_url);
        let summary = format!(
            "rolled back {} step(s) on tab {} to url={redacted_url} reason={redacted_reason}",
            receipt.rolled_back_steps, tab_id.0
        );

        self.ui
            .ai_inspector_mut()
            .record_activity(AgentActivityEntry {
                entry_id,
                timestamp_ms: current_utc_timestamp_ms(),
                agent_id: "human-operator".to_owned(),
                bridge_channel: None,
                kind: AgentActivityKind::RollbackExecuted,
                summary: summary.clone(),
                step_index: receipt.rolled_back_steps,
                redacted: false,
            });
        let _ = self.sync_ai_inspector_checkpoints(tab_id);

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
            ActionSeverity::Warning,
            ActionOutcome::RolledBack,
        )
        .with_session_id(session_id)
        .with_tab_id(tab_id.0)
        .with_target(&receipt.target_url)
        .with_trust_level(TrustLevel::UserDirect)
        .with_tag("ai_inspector")
        .with_tag("rollback");
        self.record_action_log(entry);
    }
}
