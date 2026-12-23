#[cfg(doc)]
use browser_core::AuditSink;
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, CoreError, TabId, TrustLevel,
    redact_sensitive_text,
};
use web_engine::WebEngineBackend;

use crate::governance_core::RollbackTarget;
use crate::protocol::AgentError;
use crate::rollback::{
    ActionCheckpoint, ActionCheckpointId, ActionCheckpointSummary, ActionRollbackJournal,
    RollbackNotice, RollbackReceipt,
};

use super::super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    /// Configures the bounded per-tab ring capacity of the [`ActionRollbackJournal`].
    #[must_use]
    pub fn with_rollback_capacity(mut self, max_checkpoints_per_tab: usize) -> Self {
        self.rollback_journal = ActionRollbackJournal::with_capacity(max_checkpoints_per_tab);
        self
    }

    /// Returns a chronological (oldest-to-newest) read-only snapshot of recorded action
    /// checkpoints for `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn list_action_checkpoints(
        &self,
        tab_id: TabId,
    ) -> Result<Vec<ActionCheckpoint>, AgentError> {
        if !self.tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        Ok(self.rollback_journal.peek_history(tab_id))
    }

    /// Returns a chronological (oldest-to-newest) metadata-only summary of recorded action
    /// checkpoints for `tab_id` without cloning embedded [`web_engine::SemanticGraph`] trees.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn list_action_checkpoint_summaries(
        &self,
        tab_id: TabId,
        limit: Option<usize>,
        offset: Option<usize>,
    ) -> Result<Vec<ActionCheckpointSummary>, AgentError> {
        if !self.tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }
        Ok(self
            .rollback_journal
            .peek_history_summaries(tab_id, limit, offset))
    }

    /// Returns a non-destructive reference to the pending [`RollbackNotice`] awaiting delivery to
    /// the agent on `tab_id`, if any.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn pending_rollback_notice(
        &self,
        tab_id: TabId,
    ) -> Result<Option<&RollbackNotice>, AgentError> {
        let tab = self
            .tabs
            .get(&tab_id)
            .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))?;
        Ok(tab.gov.pending_rollback_notice.as_ref())
    }

    /// Rolls back `steps` (`>= 1`) recorded mutating actions on `tab_id` on behalf of a local
    /// human operator (`ActorIdentity::Human`, `TrustLevel::UserDirect`), even while an agent
    /// is actively running.
    ///
    /// Restores the target snapshot state, resets the tab's [`browser_core::MerkleCircuitBreaker`]
    /// oscillation counters, queues a [`RollbackNotice`] containing `human_reason` for the agent's
    /// next tool response, and emits an immutable non-pausable [`AuditSink`] record.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] if `steps == 0`, `human_reason` is empty/too long, or
    ///   `steps` exceeds retained history.
    pub fn rollback_agent_steps(
        &mut self,
        tab_id: TabId,
        steps: usize,
        human_reason: &str,
    ) -> Result<RollbackReceipt, AgentError> {
        self.rollback_agent_steps_with_trust(
            tab_id,
            steps,
            human_reason,
            TrustLevel::UserDirect,
            ActorIdentity::Human,
        )
    }

    /// Rolls back `steps` (`>= 1`) recorded mutating actions on `tab_id` while enforcing explicit
    /// caller [`TrustLevel`] authorization (fail-closed: strictly denies
    /// [`TrustLevel::UntrustedWebContent`] and any non-[`TrustLevel::UserDirect`] caller).
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] on invalid step count, empty reason, or bounds errors.
    pub fn rollback_agent_steps_with_trust(
        &mut self,
        tab_id: TabId,
        steps: usize,
        human_reason: &str,
        trust: TrustLevel,
        actor: ActorIdentity,
    ) -> Result<RollbackReceipt, AgentError> {
        self.execute_rollback_inner(
            tab_id,
            RollbackTarget::Steps(steps),
            human_reason,
            trust,
            actor,
            None,
        )
    }

    /// Restores `tab_id` to a specific retained [`ActionCheckpointId`] on behalf of a local human
    /// operator (`ActorIdentity::Human`, `TrustLevel::UserDirect`).
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] if `human_reason` is invalid, `checkpoint_id` is not
    ///   found, or `tab_id` is already at `checkpoint_id`.
    pub fn restore_agent_to_checkpoint(
        &mut self,
        tab_id: TabId,
        checkpoint_id: ActionCheckpointId,
        human_reason: &str,
    ) -> Result<RollbackReceipt, AgentError> {
        self.restore_agent_to_checkpoint_with_trust(
            tab_id,
            checkpoint_id,
            human_reason,
            TrustLevel::UserDirect,
            ActorIdentity::Human,
        )
    }

    /// Restores `tab_id` to a specific retained [`ActionCheckpointId`] while enforcing explicit
    /// caller [`TrustLevel`] authorization (fail-closed for non-[`TrustLevel::UserDirect`]).
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] on invalid reason or checkpoint lookup errors.
    pub fn restore_agent_to_checkpoint_with_trust(
        &mut self,
        tab_id: TabId,
        checkpoint_id: ActionCheckpointId,
        human_reason: &str,
        trust: TrustLevel,
        actor: ActorIdentity,
    ) -> Result<RollbackReceipt, AgentError> {
        self.execute_rollback_inner(
            tab_id,
            RollbackTarget::Checkpoint(checkpoint_id),
            human_reason,
            trust,
            actor,
            None,
        )
    }

    pub(in crate::orchestrator) fn execute_rollback_inner(
        &mut self,
        tab_id: TabId,
        target: RollbackTarget,
        human_reason: &str,
        trust: TrustLevel,
        actor: ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<RollbackReceipt, AgentError> {
        if trust != TrustLevel::UserDirect {
            let deny_reason =
                "untrusted or non-human caller cannot trigger action rollback".to_owned();
            self.services.record_audit(
                actor,
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: deny_reason.clone(),
                },
                format!(
                    "denied action rollback on tab {}: caller trust {:?} is not UserDirect",
                    tab_id.0, trust
                ),
            );
            return Err(AgentError::TaintDenied(deny_reason));
        }

        if !self.tabs.contains_key(&tab_id) {
            return Err(AgentError::Core(CoreError::TabNotFound(tab_id)));
        }

        let receipt = match target {
            RollbackTarget::Steps(steps) => {
                self.rollback_journal
                    .rollback_steps(tab_id, steps, human_reason)?
            }
            RollbackTarget::Checkpoint(checkpoint_id) => self
                .rollback_journal
                .restore_to_checkpoint(tab_id, checkpoint_id, human_reason)?,
        };

        if tab_id == self.active_tab_id {
            let restored = receipt
                .restored_snapshot
                .engine_state
                .as_deref()
                .is_some_and(|snapshot| {
                    self.engine.restore_engine_state(snapshot).unwrap_or(false)
                });
            if !restored && !receipt.target_url.is_empty() {
                let _ = self.engine.navigate(&receipt.target_url);
            }
        }

        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or(AgentError::Core(CoreError::TabNotFound(tab_id)))?;
        tab.gov.apply_rollback_receipt(&receipt);

        self.services.record_audit(
            actor,
            trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            format!(
                "human action rollback on tab {}: rolled back {} step(s) to {} (reason: {})",
                tab_id.0,
                receipt.rolled_back_steps,
                redact_sensitive_text(&receipt.target_url),
                receipt.human_reason.redacted()
            ),
        );

        Ok(receipt)
    }
}
