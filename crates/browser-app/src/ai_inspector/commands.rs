//! Typed [`AiInspectorCommand`] execution dispatcher for [`BrowserApp`].

#[cfg(doc)]
use agent_mcp::MultiAgentBridge;
use agent_mcp::{
    ActionCheckpointId, AgentError, BridgeChannelId, HumanInterventionAction, RollbackError,
};
use browser_core::{
    ActorIdentity, HandoffReason, HandoffState, TabId, TabManager, TabState, TrustLevel,
    redact_sensitive_text,
};
use browser_ui::UiShell;
use browser_ui::ai_inspector::{AgentActivityEntry, AgentActivityKind, AiInspectorCommand};

use crate::BrowserApp;

use super::{AiInspectorExecutionOutcome, current_utc_timestamp_ms};

impl BrowserApp {
    /// Executes a typed [`AiInspectorCommand`] (`PauseAgent`, `ResumeAgent`, `RedactEntry`,
    /// `InjectDirective`, `RollbackAgentSteps`, or `RestoreCheckpoint`) strictly under
    /// [`TrustLevel::UserDirect`], synchronizing [`agent_mcp::SharedStateOrchestrator`],
    /// [`MultiAgentBridge`], [`browser_ui::HeadlessUiShell`], [`browser_core::AuditSink`], and
    /// [`browser_core::action_log::BrowserActionLogStore`].
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Rollback`] on empty human reason or out-of-bounds rollback.
    /// - Returns [`AgentError::Bridge`] or [`AgentError::Core`] if the underlying bridge or tab
    ///   operation fails.
    pub fn handle_ai_inspector_command(
        &mut self,
        command: AiInspectorCommand,
        tab_id: TabId,
        channel_id: Option<&BridgeChannelId>,
        trust: TrustLevel,
    ) -> Result<AiInspectorExecutionOutcome, AgentError> {
        let session_id = self.tabs.session_id().0.clone();
        if trust != TrustLevel::UserDirect {
            let reason =
                "only direct local human operators (TrustLevel::UserDirect) may execute AI Inspector commands"
                    .to_owned();
            self.record_denied_inspector_audit_and_log(
                Some(tab_id),
                &session_id,
                trust,
                "ai_inspector.command",
                &reason,
            );
            return Err(AgentError::TaintDenied(reason));
        }

        match command {
            AiInspectorCommand::PauseAgent { reason } => {
                let trimmed = reason.trim();
                if trimmed.is_empty() {
                    return Err(AgentError::Rollback(RollbackError::EmptyReason));
                }
                let redacted_reason = redact_sensitive_text(trimmed);
                self.orchestrator.trigger_human_handoff(
                    tab_id,
                    HandoffReason::UserRequested,
                    &redacted_reason,
                );
                let _ = self.tabs.set_tab_state(tab_id, TabState::WaitingForHuman);
                self.ui.sync_handoff(self.orchestrator.handoff().state());
                self.ui.sync_tabs(&self.tabs.list_tabs());

                let bridge_outcome = if let Some(ch) = channel_id {
                    Some(self.orchestrator.multi_agent_bridge().human_intervene(
                        ch,
                        HumanInterventionAction::PauseChannel,
                        ActorIdentity::Human,
                        TrustLevel::UserDirect,
                    )?)
                } else {
                    None
                };

                self.ui.ai_inspector_mut().is_paused = true;
                let entry_id = self.next_inspector_entry_id();
                self.ui
                    .ai_inspector_mut()
                    .record_activity(AgentActivityEntry {
                        entry_id,
                        timestamp_ms: current_utc_timestamp_ms(),
                        agent_id: "human-operator".to_owned(),
                        bridge_channel: channel_id.map(|c| c.as_str().to_owned()),
                        kind: AgentActivityKind::PausedForHuman,
                        summary: redacted_reason.clone(),
                        step_index: 0,
                        redacted: false,
                    });

                self.record_allowed_inspector_audit_and_log(
                    tab_id,
                    &session_id,
                    "ai_inspector.pause_agent",
                    format!("paused agent on tab {}: {redacted_reason}", tab_id.0),
                );
                Ok(AiInspectorExecutionOutcome::Paused {
                    reason: redacted_reason,
                    bridge_outcome,
                })
            }
            AiInspectorCommand::ResumeAgent => {
                if matches!(
                    self.orchestrator.handoff().state(),
                    HandoffState::WaitingForHuman { .. }
                ) {
                    let _ = self.orchestrator.resume_from_human(None);
                }
                let _ = self.tabs.set_tab_state(tab_id, TabState::Ready);
                self.ui.sync_handoff(self.orchestrator.handoff().state());
                self.ui.sync_tabs(&self.tabs.list_tabs());

                let bridge_outcome = if let Some(ch) = channel_id {
                    Some(self.orchestrator.multi_agent_bridge().human_intervene(
                        ch,
                        HumanInterventionAction::ResumeChannel,
                        ActorIdentity::Human,
                        TrustLevel::UserDirect,
                    )?)
                } else {
                    None
                };

                self.ui.ai_inspector_mut().is_paused = false;
                self.record_allowed_inspector_audit_and_log(
                    tab_id,
                    &session_id,
                    "ai_inspector.resume_agent",
                    format!("resumed agent on tab {}", tab_id.0),
                );
                Ok(AiInspectorExecutionOutcome::Resumed { bridge_outcome })
            }
            AiInspectorCommand::RedactEntry { entry_id } => {
                let _ = self.ui.ai_inspector_mut().redact_entry(entry_id);
                let bridge_outcome = if let Some(ch) = channel_id {
                    Some(self.orchestrator.multi_agent_bridge().human_intervene(
                        ch,
                        HumanInterventionAction::RedactMessage {
                            sequence_id: entry_id,
                            replacement: "[REDACTED]".to_owned(),
                        },
                        ActorIdentity::Human,
                        TrustLevel::UserDirect,
                    )?)
                } else {
                    None
                };

                self.record_allowed_inspector_audit_and_log(
                    tab_id,
                    &session_id,
                    "ai_inspector.redact_entry",
                    format!("redacted inspector entry {entry_id} on tab {}", tab_id.0),
                );
                Ok(AiInspectorExecutionOutcome::Redacted {
                    entry_id,
                    bridge_outcome,
                })
            }
            AiInspectorCommand::InjectDirective { directive } => {
                let trimmed = directive.trim();
                if trimmed.is_empty() {
                    return Err(AgentError::Rollback(RollbackError::EmptyReason));
                }
                let redacted_directive = redact_sensitive_text(trimmed);
                let bridge_outcome = if let Some(ch) = channel_id {
                    Some(self.orchestrator.multi_agent_bridge().human_intervene(
                        ch,
                        HumanInterventionAction::InjectHumanDirective {
                            message: trimmed.to_owned(),
                        },
                        ActorIdentity::Human,
                        TrustLevel::UserDirect,
                    )?)
                } else {
                    None
                };

                let entry_id = bridge_outcome
                    .as_ref()
                    .and_then(|o| o.injected_message.as_ref())
                    .map_or_else(|| self.next_inspector_entry_id(), |m| m.sequence_id);
                self.ui
                    .ai_inspector_mut()
                    .record_activity(AgentActivityEntry {
                        entry_id,
                        timestamp_ms: current_utc_timestamp_ms(),
                        agent_id: "human-operator".to_owned(),
                        bridge_channel: channel_id.map(|c| c.as_str().to_owned()),
                        kind: AgentActivityKind::DirectiveInjected,
                        summary: redacted_directive.clone(),
                        step_index: 0,
                        redacted: false,
                    });

                self.record_allowed_inspector_audit_and_log(
                    tab_id,
                    &session_id,
                    "ai_inspector.inject_directive",
                    format!(
                        "injected human directive on tab {}: {redacted_directive}",
                        tab_id.0
                    ),
                );
                Ok(AiInspectorExecutionOutcome::DirectiveInjected {
                    directive: redacted_directive,
                    bridge_outcome,
                })
            }
            AiInspectorCommand::RollbackAgentSteps { steps, reason } => {
                let receipt = self.rollback_agent_steps(tab_id, steps, &reason, trust)?;
                Ok(AiInspectorExecutionOutcome::RolledBack { receipt })
            }
            AiInspectorCommand::RestoreCheckpoint {
                checkpoint_id,
                reason,
            } => {
                let receipt = self.restore_agent_to_checkpoint(
                    tab_id,
                    ActionCheckpointId(checkpoint_id),
                    &reason,
                    trust,
                )?;
                Ok(AiInspectorExecutionOutcome::CheckpointRestored { receipt })
            }
        }
    }
}
