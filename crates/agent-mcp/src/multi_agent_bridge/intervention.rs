use browser_core::{ActorIdentity, AuditEventKind, AuditOutcome, TrustLevel};

use super::bridge::MultiAgentBridge;
use super::chat_controls::{push_bounded_history, scrub_bridge_text, validate_plain_text_payload};
use super::{
    BridgeChannelId, BridgeError, BridgeMessage, HumanInterventionAction, HumanInterventionOutcome,
    MessageInspectionState, ParticipantRole, current_utc_timestamp_ms, truncate_for_debug,
};

impl MultiAgentBridge {
    /// Executes a real-time [`HumanInterventionAction`] on `channel_id`.
    ///
    /// Strictly requires `trust == TrustLevel::UserDirect`; any non-human or untrusted caller is
    /// denied and logged to the non-pausable [`browser_core::AuditSink`].
    ///
    /// # Errors
    /// - Returns [`BridgeError::HumanAuthorizationRequired`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`BridgeError::InvalidChannelId`] if `channel_id` fails validation.
    /// - Returns [`BridgeError::MessageNotFound`] if `RedactMessage` targets an unknown sequence ID.
    /// - Returns [`BridgeError::ParticipantNotFound`] or [`BridgeError::InvalidParticipant`] if
    ///   `TerminateAgent` targets an unknown participant or a [`ParticipantRole::Human`].
    pub fn human_intervene(
        &self,
        channel_id: &BridgeChannelId,
        action: HumanInterventionAction,
        actor: ActorIdentity,
        trust: TrustLevel,
    ) -> Result<HumanInterventionOutcome, BridgeError> {
        channel_id.validate()?;

        if trust != TrustLevel::UserDirect {
            let err = BridgeError::HumanAuthorizationRequired(
                "only direct local human operators (TrustLevel::UserDirect) may intervene on the multi-agent bridge"
                    .to_owned(),
            );
            self.record_audit(
                actor,
                trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: err.to_string(),
                },
                format!(
                    "bridge denied non-human intervention on channel `{channel_id}` with trust={trust:?}"
                ),
            );
            return Err(err);
        }

        let mut state = self.lock_state();
        let policy = state.policy;
        let mut affected_sequence_ids = Vec::new();
        let mut injected_message = None;
        let mut terminated_participant_id = None;
        let audit_summary: String;
        let audit_event: AuditEventKind;
        let audit_outcome: AuditOutcome;

        match action {
            HumanInterventionAction::Approve => {
                for msg in &mut state.history {
                    if msg.channel_id == *channel_id
                        && msg.inspection_state == MessageInspectionState::PausedForHumanReview
                    {
                        msg.inspection_state = MessageInspectionState::Visible;
                        affected_sequence_ids.push(msg.sequence_id);
                    }
                }
                audit_event = AuditEventKind::HandoffResolved;
                audit_outcome = AuditOutcome::Approved;
                audit_summary = format!(
                    "human approved {} pending message(s) on channel `{channel_id}`",
                    affected_sequence_ids.len()
                );
            }
            HumanInterventionAction::PauseChannel => {
                let ch = state.channels.entry(channel_id.clone()).or_default();
                ch.paused = true;
                audit_event = AuditEventKind::HandoffTriggered;
                audit_outcome = AuditOutcome::Allowed;
                audit_summary = format!("human paused bridge channel `{channel_id}`");
            }
            HumanInterventionAction::ResumeChannel => {
                let ch = state.channels.entry(channel_id.clone()).or_default();
                ch.paused = false;
                ch.circuit_breaker_tripped = false;
                ch.consecutive_agent_turns = 0;
                audit_event = AuditEventKind::HandoffResolved;
                audit_outcome = AuditOutcome::Approved;
                audit_summary = format!(
                    "human resumed bridge channel `{channel_id}` and reset anti-loop counter"
                );
            }
            HumanInterventionAction::RedactMessage {
                sequence_id,
                replacement,
            } => {
                let Some(msg) = state
                    .history
                    .iter_mut()
                    .find(|msg| msg.sequence_id == sequence_id && msg.channel_id == *channel_id)
                else {
                    return Err(BridgeError::MessageNotFound { sequence_id });
                };
                let sanitized_replacement = if replacement.trim().is_empty() {
                    "[REDACTED BY HUMAN]".to_owned()
                } else {
                    scrub_bridge_text(&replacement)
                };
                msg.payload_summary.clone_from(&sanitized_replacement);
                msg.payload_body = sanitized_replacement;
                msg.inspection_state = MessageInspectionState::RedactedByHuman;
                affected_sequence_ids.push(sequence_id);
                audit_event = AuditEventKind::SensitiveAction;
                audit_outcome = AuditOutcome::Allowed;
                audit_summary =
                    format!("human redacted message seq={sequence_id} on channel `{channel_id}`");
            }
            HumanInterventionAction::InjectHumanDirective { message } => {
                if let Err(err) = validate_plain_text_payload("message", &message) {
                    drop(state);
                    let safe_channel = scrub_bridge_text(channel_id.as_str());
                    self.record_audit(
                        actor,
                        trust,
                        AuditEventKind::TaintDecision,
                        AuditOutcome::Denied {
                            reason: err.to_string(),
                        },
                        format!(
                            "bridge rejected invalid plain-text human directive on channel `{safe_channel}`: {err}"
                        ),
                    );
                    return Err(err);
                }
                if message.trim().is_empty() {
                    return Err(BridgeError::InvalidParticipant(
                        "human directive message must not be empty".to_owned(),
                    ));
                }
                if message.len() > policy.max_payload_bytes {
                    return Err(BridgeError::PayloadTooLarge {
                        len: message.len(),
                        max: policy.max_payload_bytes,
                    });
                }
                let scrubbed_message = scrub_bridge_text(&message);
                let seq = state.next_sequence_id;
                state.next_sequence_id = state.next_sequence_id.saturating_add(1);
                let directive = BridgeMessage {
                    sequence_id: seq,
                    channel_id: channel_id.clone(),
                    sender_id: "human_operator".to_owned(),
                    sender_role: ParticipantRole::Human,
                    recipient_id: None,
                    timestamp_ms: current_utc_timestamp_ms(),
                    payload_summary: truncate_for_debug(&scrubbed_message, 120),
                    payload_body: scrubbed_message,
                    trust_level: TrustLevel::UserDirect,
                    inspection_state: MessageInspectionState::Visible,
                };
                push_bounded_history(
                    &mut state.history,
                    directive.clone(),
                    policy.max_history_messages,
                );
                let ch = state.channels.entry(channel_id.clone()).or_default();
                ch.consecutive_agent_turns = 0;
                ch.circuit_breaker_tripped = false;
                ch.taint_watermark = None;
                affected_sequence_ids.push(seq);
                audit_event = AuditEventKind::HandoffResolved;
                audit_outcome = AuditOutcome::Approved;
                audit_summary = format!(
                    "human injected directive seq={seq} into channel `{channel_id}`: {}",
                    scrub_bridge_text(&directive.payload_summary)
                );
                injected_message = Some(directive);
            }
            HumanInterventionAction::TerminateAgent { participant_id } => {
                let participant = state
                    .participants
                    .get(&participant_id)
                    .ok_or_else(|| BridgeError::ParticipantNotFound(participant_id.clone()))?;
                if participant.role == ParticipantRole::Human {
                    return Err(BridgeError::InvalidParticipant(
                        "cannot terminate a Human participant".to_owned(),
                    ));
                }
                state.terminated_participants.insert(participant_id.clone());
                terminated_participant_id = Some(participant_id.clone());
                audit_event = AuditEventKind::EmergencyStop;
                audit_outcome = AuditOutcome::Allowed;
                audit_summary = format!(
                    "human terminated participant `{participant_id}` via channel `{channel_id}`"
                );
            }
        }

        let (channel_paused, circuit_breaker_tripped) = state
            .channels
            .get(channel_id)
            .map_or((false, false), |ch| (ch.paused, ch.circuit_breaker_tripped));
        drop(state);

        self.record_audit(actor, trust, audit_event, audit_outcome, audit_summary);

        Ok(HumanInterventionOutcome {
            channel_id: channel_id.clone(),
            channel_paused,
            circuit_breaker_tripped,
            affected_sequence_ids,
            injected_message,
            terminated_participant_id,
        })
    }
}
