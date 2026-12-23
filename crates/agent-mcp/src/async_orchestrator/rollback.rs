#[cfg(doc)]
use browser_core::CoreError;
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, TabId, TrustLevel, redact_sensitive_text,
};
use web_engine::{AsyncWebEngineBackend, WebEngineFactory};

use crate::governance_core::RollbackTarget;
use crate::handoff_gate::BoxFuture;
use crate::protocol::AgentError;
use crate::rollback::{
    ActionCheckpoint, ActionCheckpointId, ActionCheckpointSummary, RollbackNotice, RollbackReceipt,
};

use super::AsyncSharedStateOrchestrator;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Returns a chronological (oldest-to-newest) read-only snapshot of recorded action
    /// checkpoints for `tab_id`.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn list_action_checkpoints(
        &self,
        tab_id: TabId,
    ) -> Result<Vec<ActionCheckpoint>, AgentError> {
        Ok(self.tab_session(tab_id)?.action_checkpoints())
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
        Ok(self
            .tab_session(tab_id)?
            .action_checkpoint_summaries(limit, offset))
    }

    /// Returns a non-destructive snapshot of the pending [`RollbackNotice`] awaiting delivery to
    /// the agent on `tab_id`, if any.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    pub fn pending_rollback_notice(
        &self,
        tab_id: TabId,
    ) -> Result<Option<RollbackNotice>, AgentError> {
        Ok(self.tab_session(tab_id)?.pending_rollback_notice())
    }

    /// Rolls back `steps` (`>= 1`) recorded mutating actions on `tab_id` on behalf of a local
    /// human operator (`ActorIdentity::Human`, `TrustLevel::UserDirect`), even while an agent
    /// is actively running on `tab_id` or other concurrent tabs.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] if `steps == 0`, `human_reason` is empty/too long, or
    ///   `steps` exceeds retained history.
    pub fn rollback_agent_steps(
        &self,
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
    /// caller [`TrustLevel`] authorization (fail-closed: strictly denies non-`UserDirect`).
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] on invalid step count, empty reason, or bounds errors.
    pub fn rollback_agent_steps_with_trust(
        &self,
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
        &self,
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
        &self,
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

    pub(super) async fn restore_engine_from_rollback_receipt(
        &self,
        tab_id: TabId,
        receipt: &RollbackReceipt,
    ) {
        let Ok(session) = self.tab_session(tab_id) else {
            return;
        };
        let engine = session.engine();
        let restored = match receipt.restored_snapshot.engine_state.as_deref() {
            Some(snapshot) => engine.restore_engine_state(snapshot).await.unwrap_or(false),
            None => false,
        };
        if !restored && !receipt.target_url.is_empty() {
            let _ = engine.navigate(&receipt.target_url).await;
        }
    }

    /// Asynchronously rolls back `steps` (`>= 1`) recorded mutating actions on `tab_id` on behalf
    /// of a local human operator and restores the tab's async engine state (or falls back to
    /// navigating to `receipt.target_url`) outside all locks.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] if `steps == 0`, `human_reason` is empty/too long, or
    ///   `steps` exceeds retained history.
    pub fn rollback_agent_steps_async<'a>(
        &'a self,
        tab_id: TabId,
        steps: usize,
        human_reason: &'a str,
    ) -> BoxFuture<'a, Result<RollbackReceipt, AgentError>> {
        Box::pin(async move {
            let receipt = self.rollback_agent_steps(tab_id, steps, human_reason)?;
            self.restore_engine_from_rollback_receipt(tab_id, &receipt)
                .await;
            Ok(receipt)
        })
    }

    /// Asynchronously restores `tab_id` to a specific retained [`ActionCheckpointId`] on behalf
    /// of a local human operator and restores the tab's async engine state (or falls back to
    /// navigating to `receipt.target_url`) outside all locks.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Rollback`] if `human_reason` is invalid, `checkpoint_id` is not
    ///   found, or `tab_id` is already at `checkpoint_id`.
    pub fn restore_agent_to_checkpoint_async<'a>(
        &'a self,
        tab_id: TabId,
        checkpoint_id: ActionCheckpointId,
        human_reason: &'a str,
    ) -> BoxFuture<'a, Result<RollbackReceipt, AgentError>> {
        Box::pin(async move {
            let receipt = self.restore_agent_to_checkpoint(tab_id, checkpoint_id, human_reason)?;
            self.restore_engine_from_rollback_receipt(tab_id, &receipt)
                .await;
            Ok(receipt)
        })
    }

    pub(super) fn execute_rollback_inner(
        &self,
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

        let session = self.tab_session(tab_id)?;
        let receipt = {
            let mut state = session.lock_state();
            let receipt = match target {
                RollbackTarget::Steps(steps) => {
                    state
                        .rollback_journal
                        .rollback_steps(tab_id, steps, human_reason)?
                }
                RollbackTarget::Checkpoint(checkpoint_id) => state
                    .rollback_journal
                    .restore_to_checkpoint(tab_id, checkpoint_id, human_reason)?,
            };
            state.gov.apply_rollback_receipt(&receipt);
            receipt
        };
        self.bump_reconciliation_epoch();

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
