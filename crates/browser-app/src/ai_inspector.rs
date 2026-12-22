//! Live AI Inspector, Multi-Agent Bridge, and step-by-step rollback wiring for [`BrowserApp`].

use std::time::{SystemTime, UNIX_EPOCH};

use agent_mcp::{
    ActionCheckpoint, ActionCheckpointId, AgentError, BridgeChannelId, BridgeMessage,
    BridgeMessageRequest, HumanInterventionAction, HumanInterventionOutcome,
    LiveInspectionSnapshot, MultiAgentBridge, ParticipantDescriptor, ParticipantRole,
    RollbackError, RollbackReceipt,
};
use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, HandoffReason, HandoffState, TabId,
    TabManager, TabState, TrustLevel, redact_sensitive_text,
};
use browser_ui::UiShell;
use browser_ui::ai_inspector::{
    AgentActivityEntry, AgentActivityKind, AgentCheckpointSummary, AiInspectorCommand,
};
use serde::{Deserialize, Serialize};

use crate::BrowserApp;

fn current_utc_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

const fn participant_role_to_log_segment(role: ParticipantRole) -> ActionActorSegment {
    match role {
        ParticipantRole::Human => ActionActorSegment::Human,
        ParticipantRole::AiAgent => ActionActorSegment::AiAgent,
        ParticipantRole::NonAgenticLlm => ActionActorSegment::NonAgenticLlm,
    }
}

/// Structured result produced after executing an [`AiInspectorCommand`] inside [`BrowserApp`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum AiInspectorExecutionOutcome {
    /// Autonomous agent execution (and optional bridge channel) was paused.
    Paused {
        /// Redacted human reason for pausing.
        reason: String,
        /// Optional multi-agent bridge channel intervention outcome.
        bridge_outcome: Option<HumanInterventionOutcome>,
    },
    /// Autonomous agent execution (and optional bridge channel) was resumed.
    Resumed {
        /// Optional multi-agent bridge channel intervention outcome.
        bridge_outcome: Option<HumanInterventionOutcome>,
    },
    /// Sensitive activity entry was redacted in the inspector (and optionally on the bridge).
    Redacted {
        /// Activity entry or bridge sequence identifier redacted.
        entry_id: u64,
        /// Optional multi-agent bridge channel intervention outcome.
        bridge_outcome: Option<HumanInterventionOutcome>,
    },
    /// Human steering directive was injected into the live inspector (and optional bridge channel).
    DirectiveInjected {
        /// Redacted directive text injected by the human operator.
        directive: String,
        /// Optional multi-agent bridge channel intervention outcome.
        bridge_outcome: Option<HumanInterventionOutcome>,
    },
    /// Agent execution was rolled back by 1 or N steps.
    RolledBack {
        /// Structured receipt returned by [`agent_mcp::ActionRollbackJournal`].
        receipt: RollbackReceipt,
    },
    /// Agent execution was restored to a specific checkpoint.
    CheckpointRestored {
        /// Structured receipt returned by [`agent_mcp::ActionRollbackJournal`].
        receipt: RollbackReceipt,
    },
}

impl BrowserApp {
    /// Returns a shared reference to the [`MultiAgentBridge`] owned by the wired
    /// [`agent_mcp::SharedStateOrchestrator`].
    #[must_use]
    pub const fn multi_agent_bridge(&self) -> &MultiAgentBridge {
        self.orchestrator.multi_agent_bridge()
    }

    /// Returns a sorted snapshot of all participant IDs permanently banned from multi-agent chat
    /// for spamming.
    #[must_use]
    pub fn multi_agent_banned_participants(&self) -> Vec<String> {
        self.orchestrator.multi_agent_bridge().banned_participants()
    }

    /// Returns `true` if `participant_id` has been permanently banned from multi-agent chat.
    #[must_use]
    pub fn is_multi_agent_participant_banned(&self, participant_id: &str) -> bool {
        self.orchestrator
            .multi_agent_bridge()
            .is_participant_banned(participant_id)
    }

    /// Sends a plain-text message over [`MultiAgentBridge`] at an explicit deterministic
    /// timestamp `now_ms` (milliseconds since epoch), enforcing text-only payloads, the 10,000-char
    /// cap, the 1 msg/sec per-agent rate limit, and automatic permanent spam bans, while mirroring
    /// accepted messages into the Live AI Inspector and redacted action log.
    ///
    /// # Errors
    /// Returns [`AgentError::TaintDenied`] if the sender is silenced or manually banned by a human
    /// operator, or [`AgentError::Bridge`] if text-only validation, length cap, rate limit,
    /// permanent ban, taint monotonicity, capability isolation, pause state, or circuit-breaker
    /// checks reject the message.
    pub fn multi_agent_send_text_message_at(
        &mut self,
        request: BridgeMessageRequest,
        now_ms: u64,
    ) -> Result<BridgeMessage, AgentError> {
        self.enforce_chat_moderation_before_send(&request.sender_id)?;
        let result = self
            .orchestrator
            .multi_agent_bridge()
            .send_message_at(request, now_ms);
        match result {
            Ok(message) => {
                self.record_bridge_message_ui_and_log(&message);
                Ok(message)
            }
            Err(err) => {
                self.sync_multi_agent_moderation_ui();
                Err(AgentError::Bridge(err))
            }
        }
    }

    fn next_inspector_entry_id(&mut self) -> u64 {
        self.inspector_entry_seq = self.inspector_entry_seq.saturating_add(1);
        self.inspector_entry_seq
    }

    /// Registers a human, AI agent, or non-agentic LLM participant on the [`MultiAgentBridge`]
    /// and logs redacted audit and action-log entries.
    ///
    /// # Errors
    /// Returns [`AgentError::Bridge`] if participant validation or capability checks fail.
    pub fn bridge_register_participant(
        &mut self,
        descriptor: ParticipantDescriptor,
    ) -> Result<(), AgentError> {
        let participant_id = descriptor.participant_id.clone();
        let role = descriptor.role;
        self.orchestrator
            .multi_agent_bridge()
            .register_participant(descriptor)?;

        let summary = format!(
            "bridge registered participant={} role={}",
            redact_sensitive_text(&participant_id),
            role.as_str()
        );
        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            summary.clone(),
        );
        if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
            audit = audit.with_tab_id(tab_id);
        }
        self.orchestrator.audit_sink().record(audit);

        let mut entry = BrowserActionLogEntry::new(
            participant_role_to_log_segment(role),
            "bridge.register_participant",
            summary,
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_actor_id(&participant_id)
        .with_session_id(self.tabs.session_id().0.clone())
        .with_tag("multi_agent_bridge");
        if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
            entry = entry.with_tab_id(tab_id.0);
        }
        self.record_action_log(entry);
        Ok(())
    }

    /// Sends a message over the [`MultiAgentBridge`], mirrors it into the Live AI Inspector
    /// stream in [`browser_ui::HeadlessUiShell`], and records a redacted entry in
    /// [`browser_core::action_log::BrowserActionLogStore`].
    ///
    /// # Errors
    /// Returns [`AgentError::Bridge`] if taint monotonicity, capability isolation, pause state,
    /// or anti-loop circuit-breaker checks reject the message.
    pub fn bridge_send_message(
        &mut self,
        request: BridgeMessageRequest,
    ) -> Result<BridgeMessage, AgentError> {
        self.enforce_chat_moderation_before_send(&request.sender_id)?;
        let result = self.orchestrator.multi_agent_bridge().send_message(request);
        match result {
            Ok(message) => {
                self.record_bridge_message_ui_and_log(&message);
                Ok(message)
            }
            Err(err) => {
                self.sync_multi_agent_moderation_ui();
                Err(AgentError::Bridge(err))
            }
        }
    }

    fn record_bridge_message_ui_and_log(&mut self, message: &BridgeMessage) {
        let redacted_summary = redact_sensitive_text(&message.payload_summary);
        let step_index = usize::try_from(message.sequence_id).unwrap_or(usize::MAX);
        self.ui
            .ai_inspector_mut()
            .record_activity(AgentActivityEntry {
                entry_id: message.sequence_id,
                timestamp_ms: message.timestamp_ms,
                agent_id: message.sender_id.clone(),
                bridge_channel: Some(message.channel_id.as_str().to_owned()),
                kind: AgentActivityKind::MultiAgentBridgeMessage,
                summary: redacted_summary.clone(),
                step_index,
                redacted: false,
            });

        let mut entry = BrowserActionLogEntry::new(
            participant_role_to_log_segment(message.sender_role),
            "bridge.send_message",
            format!(
                "channel={} seq={} summary={redacted_summary}",
                message.channel_id, message.sequence_id
            ),
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_actor_id(&message.sender_id)
        .with_session_id(self.tabs.session_id().0.clone())
        .with_target(message.channel_id.as_str())
        .with_trust_level(message.trust_level)
        .with_tag("multi_agent_bridge");
        if let Some(tab_id) = self.tabs.active_tab().map(|tab| tab.id) {
            entry = entry.with_tab_id(tab_id.0);
        }
        self.record_action_log(entry);
    }

    /// Returns a bounded live inspection snapshot of [`MultiAgentBridge`] messages after
    /// `since_seq`.
    #[must_use]
    pub fn bridge_inspect_stream(&self, since_seq: u64, limit: usize) -> LiveInspectionSnapshot {
        self.orchestrator
            .multi_agent_bridge()
            .inspect_live_stream(since_seq, limit)
    }

    /// Executes a real-time human intervention on a [`MultiAgentBridge`] channel.
    ///
    /// Strictly enforces [`TrustLevel::UserDirect`] and a non-empty `human_reason`, updates the
    /// Live AI Inspector model in [`browser_ui::HeadlessUiShell`], and logs redacted entries to
    /// both [`browser_core::AuditSink`] and [`browser_core::action_log::BrowserActionLogStore`].
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Rollback`] with [`RollbackError::EmptyReason`] if `human_reason`
    ///   is empty or whitespace-only.
    /// - Returns [`AgentError::Bridge`] if the bridge rejects the intervention.
    pub fn bridge_human_intervene(
        &mut self,
        channel_id: &BridgeChannelId,
        action: HumanInterventionAction,
        trust: TrustLevel,
        human_reason: &str,
    ) -> Result<HumanInterventionOutcome, AgentError> {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let session_id = self.tabs.session_id().0.clone();

        if trust != TrustLevel::UserDirect {
            let reason = "only direct local human operators (TrustLevel::UserDirect) may intervene on the multi-agent bridge".to_owned();
            self.record_denied_inspector_audit_and_log(
                active_tab_id,
                &session_id,
                trust,
                "bridge.human_intervene",
                &reason,
            );
            return Err(AgentError::TaintDenied(reason));
        }

        let trimmed_reason = human_reason.trim();
        if trimmed_reason.is_empty() {
            return Err(AgentError::Rollback(RollbackError::EmptyReason));
        }

        let action_for_ui = action.clone();
        let outcome = self.orchestrator.multi_agent_bridge().human_intervene(
            channel_id,
            action,
            ActorIdentity::Human,
            trust,
        )?;

        match &action_for_ui {
            HumanInterventionAction::PauseChannel => {
                self.ui.ai_inspector_mut().is_paused = true;
                let entry_id = self.next_inspector_entry_id();
                self.ui
                    .ai_inspector_mut()
                    .record_activity(AgentActivityEntry {
                        entry_id,
                        timestamp_ms: current_utc_timestamp_ms(),
                        agent_id: "human-operator".to_owned(),
                        bridge_channel: Some(channel_id.as_str().to_owned()),
                        kind: AgentActivityKind::PausedForHuman,
                        summary: redact_sensitive_text(trimmed_reason),
                        step_index: 0,
                        redacted: false,
                    });
            }
            HumanInterventionAction::ResumeChannel => {
                self.ui.ai_inspector_mut().is_paused = false;
            }
            HumanInterventionAction::RedactMessage { sequence_id, .. } => {
                let _ = self.ui.ai_inspector_mut().redact_entry(*sequence_id);
            }
            HumanInterventionAction::InjectHumanDirective { message } => {
                let entry_id = outcome
                    .injected_message
                    .as_ref()
                    .map_or_else(|| self.next_inspector_entry_id(), |m| m.sequence_id);
                self.ui
                    .ai_inspector_mut()
                    .record_activity(AgentActivityEntry {
                        entry_id,
                        timestamp_ms: current_utc_timestamp_ms(),
                        agent_id: "human-operator".to_owned(),
                        bridge_channel: Some(channel_id.as_str().to_owned()),
                        kind: AgentActivityKind::DirectiveInjected,
                        summary: redact_sensitive_text(message),
                        step_index: 0,
                        redacted: false,
                    });
            }
            HumanInterventionAction::Approve | HumanInterventionAction::TerminateAgent { .. } => {}
        }

        let summary = format!(
            "bridge human intervention channel={} paused={} reason={}",
            channel_id,
            outcome.channel_paused,
            redact_sensitive_text(trimmed_reason)
        );
        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            summary.clone(),
        );
        if let Some(tab_id) = active_tab_id {
            audit = audit.with_tab_id(tab_id);
        }
        self.orchestrator.audit_sink().record(audit);

        let mut entry = BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "bridge.human_intervene",
            summary,
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_session_id(&session_id)
        .with_target(channel_id.as_str())
        .with_trust_level(TrustLevel::UserDirect)
        .with_tag("multi_agent_bridge");
        if let Some(tab_id) = active_tab_id {
            entry = entry.with_tab_id(tab_id.0);
        }
        self.record_action_log(entry);

        Ok(outcome)
    }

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

    fn record_allowed_inspector_audit_and_log(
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

    fn record_denied_inspector_audit_and_log(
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
