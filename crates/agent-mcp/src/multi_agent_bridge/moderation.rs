use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, TrustLevel, redact_sensitive_text,
};

use super::bridge::MultiAgentBridge;
use super::chat_controls::scrub_bridge_text;
use super::{BridgeError, MAX_PARTICIPANT_ID_LEN, ParticipantRole, validate_identifier};

const DEFAULT_HUMAN_BAN_REASON: &str = "Banned by human moderation";

impl MultiAgentBridge {
    /// Returns `true` if `participant_id` is banned from chat (either automatically for spamming
    /// or manually via human moderation).
    #[must_use]
    pub fn is_participant_banned(&self, participant_id: &str) -> bool {
        self.lock_state()
            .banned_participants
            .contains_key(participant_id)
    }

    /// Alias for [`Self::is_participant_banned`]: returns `true` if `participant_id` is currently
    /// banned from participating in the bridge.
    #[must_use]
    pub fn is_banned(&self, participant_id: &str) -> bool {
        self.is_participant_banned(participant_id)
    }

    /// Returns a sorted snapshot of all banned participant IDs.
    #[must_use]
    pub fn banned_participants(&self) -> Vec<String> {
        self.lock_state()
            .banned_participants
            .keys()
            .cloned()
            .collect()
    }

    /// Returns a sorted snapshot of `(participant_id, reason)` pairs for all banned participants.
    #[must_use]
    pub fn banned_participant_reasons(&self) -> Vec<(String, String)> {
        self.lock_state()
            .banned_participants
            .iter()
            .map(|(id, reason)| (id.clone(), reason.clone()))
            .collect()
    }

    /// Returns `true` if `participant_id` is currently silenced from sending outbound chat messages.
    #[must_use]
    pub fn is_silenced(&self, participant_id: &str) -> bool {
        self.lock_state()
            .silenced_participants
            .contains(participant_id)
    }

    /// Returns a sorted snapshot of all currently silenced participant IDs.
    #[must_use]
    pub fn silenced_participants(&self) -> Vec<String> {
        self.lock_state()
            .silenced_participants
            .iter()
            .cloned()
            .collect()
    }

    /// Manually bans and evicts a non-human participant from the bridge.
    ///
    /// Strictly requires `trust == TrustLevel::UserDirect` and refuses to ban
    /// [`ParticipantRole::Human`] participants.
    ///
    /// # Errors
    /// - Returns [`BridgeError::HumanAuthorizationRequired`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`BridgeError::InvalidParticipant`] if `participant_id` is invalid or refers to a
    ///   registered [`ParticipantRole::Human`] participant.
    pub fn ban_participant(
        &self,
        participant_id: &str,
        reason: impl Into<String>,
        actor: ActorIdentity,
        trust: TrustLevel,
    ) -> Result<(), BridgeError> {
        validate_identifier("participant_id", participant_id, MAX_PARTICIPANT_ID_LEN)?;

        if trust != TrustLevel::UserDirect {
            let err = BridgeError::HumanAuthorizationRequired(
                "only direct local human operators (TrustLevel::UserDirect) may ban bridge participants"
                    .to_owned(),
            );
            let summary = format!(
                "bridge denied non-UserDirect ban of `{}` (trust={trust:?})",
                redact_sensitive_text(participant_id)
            );
            self.record_denied(actor, trust, AuditEventKind::SensitiveAction, &err, summary);
            return Err(err);
        }

        let raw_reason = reason.into();
        let clean_reason = if raw_reason.trim().is_empty() {
            DEFAULT_HUMAN_BAN_REASON.to_owned()
        } else {
            scrub_bridge_text(raw_reason.trim())
        };

        let mut state = self.lock_state();
        if state
            .participants
            .get(participant_id)
            .is_some_and(|p| p.role == ParticipantRole::Human)
        {
            let err = BridgeError::InvalidParticipant("cannot ban a Human participant".to_owned());
            drop(state);
            let summary = format!(
                "bridge refused attempt to ban Human participant `{}`",
                redact_sensitive_text(participant_id)
            );
            self.record_denied(actor, trust, AuditEventKind::SensitiveAction, &err, summary);
            return Err(err);
        }

        state.participants.remove(participant_id);
        state.last_message_timestamp_ms.remove(participant_id);
        state.silenced_participants.remove(participant_id);
        state
            .banned_participants
            .insert(participant_id.to_owned(), clean_reason.clone());
        drop(state);
        self.persist_ban(participant_id, &clean_reason);

        self.record_audit(
            actor,
            trust,
            AuditEventKind::EmergencyStop,
            AuditOutcome::Allowed,
            format!(
                "human banned bridge participant `{}`: {}",
                redact_sensitive_text(participant_id),
                redact_sensitive_text(&clean_reason)
            ),
        );
        Ok(())
    }

    /// Lifts a ban on `participant_id`, allowing the participant to re-register and send messages.
    ///
    /// Strictly requires `trust == TrustLevel::UserDirect`. Returns `Ok(true)` if the participant
    /// was previously banned, or `Ok(false)` if they were not banned.
    ///
    /// # Errors
    /// - Returns [`BridgeError::HumanAuthorizationRequired`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`BridgeError::InvalidParticipant`] if `participant_id` fails identifier validation.
    pub fn unban_participant(
        &self,
        participant_id: &str,
        actor: ActorIdentity,
        trust: TrustLevel,
    ) -> Result<bool, BridgeError> {
        validate_identifier("participant_id", participant_id, MAX_PARTICIPANT_ID_LEN)?;

        if trust != TrustLevel::UserDirect {
            let err = BridgeError::HumanAuthorizationRequired(
                "only direct local human operators (TrustLevel::UserDirect) may unban bridge participants"
                    .to_owned(),
            );
            let summary = format!(
                "bridge denied non-UserDirect unban of `{}` (trust={trust:?})",
                redact_sensitive_text(participant_id)
            );
            self.record_denied(actor, trust, AuditEventKind::SensitiveAction, &err, summary);
            return Err(err);
        }

        let removed = self
            .lock_state()
            .banned_participants
            .remove(participant_id)
            .is_some();
        if removed {
            self.persist_unban(participant_id);
        }

        self.record_audit(
            actor,
            trust,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            format!(
                "human unbanned bridge participant `{}` (was_banned={removed})",
                redact_sensitive_text(participant_id)
            ),
        );
        Ok(removed)
    }

    /// Silences a non-human participant so they remain registered but cannot send outbound chat
    /// messages until unsilenced.
    ///
    /// Strictly requires `trust == TrustLevel::UserDirect` and refuses to silence
    /// [`ParticipantRole::Human`] participants.
    ///
    /// # Errors
    /// - Returns [`BridgeError::HumanAuthorizationRequired`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`BridgeError::InvalidParticipant`] if `participant_id` is invalid or refers to a
    ///   registered [`ParticipantRole::Human`] participant.
    pub fn silence_participant(
        &self,
        participant_id: &str,
        actor: ActorIdentity,
        trust: TrustLevel,
    ) -> Result<(), BridgeError> {
        validate_identifier("participant_id", participant_id, MAX_PARTICIPANT_ID_LEN)?;

        if trust != TrustLevel::UserDirect {
            let err = BridgeError::HumanAuthorizationRequired(
                "only direct local human operators (TrustLevel::UserDirect) may silence bridge participants"
                    .to_owned(),
            );
            let summary = format!(
                "bridge denied non-UserDirect silence of `{}` (trust={trust:?})",
                redact_sensitive_text(participant_id)
            );
            self.record_denied(actor, trust, AuditEventKind::SensitiveAction, &err, summary);
            return Err(err);
        }

        let mut state = self.lock_state();
        if state
            .participants
            .get(participant_id)
            .is_some_and(|p| p.role == ParticipantRole::Human)
        {
            let err =
                BridgeError::InvalidParticipant("cannot silence a Human participant".to_owned());
            drop(state);
            let summary = format!(
                "bridge refused attempt to silence Human participant `{}`",
                redact_sensitive_text(participant_id)
            );
            self.record_denied(actor, trust, AuditEventKind::SensitiveAction, &err, summary);
            return Err(err);
        }

        state
            .silenced_participants
            .insert(participant_id.to_owned());
        drop(state);

        self.record_audit(
            actor,
            trust,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            format!(
                "human silenced bridge participant `{}`",
                redact_sensitive_text(participant_id)
            ),
        );
        Ok(())
    }

    /// Unsilences a participant, restoring their ability to send outbound chat messages.
    ///
    /// Strictly requires `trust == TrustLevel::UserDirect`. Returns `Ok(true)` if the participant
    /// was previously silenced, or `Ok(false)` if they were not silenced.
    ///
    /// # Errors
    /// - Returns [`BridgeError::HumanAuthorizationRequired`] if `trust != TrustLevel::UserDirect`.
    /// - Returns [`BridgeError::InvalidParticipant`] if `participant_id` fails identifier validation.
    pub fn unsilence_participant(
        &self,
        participant_id: &str,
        actor: ActorIdentity,
        trust: TrustLevel,
    ) -> Result<bool, BridgeError> {
        validate_identifier("participant_id", participant_id, MAX_PARTICIPANT_ID_LEN)?;

        if trust != TrustLevel::UserDirect {
            let err = BridgeError::HumanAuthorizationRequired(
                "only direct local human operators (TrustLevel::UserDirect) may unsilence bridge participants"
                    .to_owned(),
            );
            let summary = format!(
                "bridge denied non-UserDirect unsilence of `{}` (trust={trust:?})",
                redact_sensitive_text(participant_id)
            );
            self.record_denied(actor, trust, AuditEventKind::SensitiveAction, &err, summary);
            return Err(err);
        }

        let removed = self
            .lock_state()
            .silenced_participants
            .remove(participant_id);

        self.record_audit(
            actor,
            trust,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            format!(
                "human unsilenced bridge participant `{}` (was_silenced={removed})",
                redact_sensitive_text(participant_id)
            ),
        );
        Ok(removed)
    }
}
