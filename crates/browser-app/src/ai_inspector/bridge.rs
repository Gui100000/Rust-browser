//! Multi-Agent Bridge wiring, moderation-enforced messaging, and human intervention for
//! [`BrowserApp`].

use agent_mcp::{
    AgentError, BridgeChannelId, BridgeMessage, BridgeMessageRequest, HumanInterventionAction,
    HumanInterventionOutcome, LiveInspectionSnapshot, MultiAgentBridge, ParticipantDescriptor,
    ParticipantRole, RollbackError,
};
use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, TabManager, TrustLevel,
    redact_sensitive_text,
};
use browser_ui::ai_inspector::{AgentActivityEntry, AgentActivityKind};

use crate::BrowserApp;

use super::current_utc_timestamp_ms;

const fn participant_role_to_log_segment(role: ParticipantRole) -> ActionActorSegment {
    match role {
        ParticipantRole::Human => ActionActorSegment::Human,
        ParticipantRole::AiAgent => ActionActorSegment::AiAgent,
        ParticipantRole::NonAgenticLlm => ActionActorSegment::NonAgenticLlm,
    }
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
}
