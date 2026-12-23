use browser_core::{CoreError, TrustLevel};

use super::chat_policy::{
    BannedParticipantRecord, ChatModerationAction, ChatModerationCommand,
    MultiAgentChatAccessibilitySummary, validate_chat_participant_id,
};
use super::model::AiInspectorModel;

impl AiInspectorModel {
    /// Returns the active Multi-Agent Text Chat Controls policy summary string.
    #[must_use]
    pub fn chat_policy_summary_label(&self) -> String {
        self.chat_policy.summary_label()
    }

    /// Synchronizes permanently banned participant records from the multi-agent bridge,
    /// deduplicating and sorting deterministically by `participant_id`.
    pub fn sync_banned_participants(&mut self, mut banned: Vec<BannedParticipantRecord>) {
        banned.sort_by(|a, b| a.participant_id.cmp(&b.participant_id));
        banned.dedup_by(|a, b| a.participant_id == b.participant_id);
        self.banned_participants = banned;
    }

    /// Convenience helper that synchronizes a list of permanently banned participant IDs
    /// (such as from `LiveInspectionSnapshot::banned_participants`) with a default reason.
    pub fn sync_banned_participant_ids(&mut self, ids: impl IntoIterator<Item = String>) {
        let records = ids
            .into_iter()
            .filter_map(|id| validate_chat_participant_id(&id).ok())
            .map(|participant_id| BannedParticipantRecord {
                participant_id,
                reason: "Permanently banned for violating 1 msg/sec anti-spam rate limit"
                    .to_owned(),
            })
            .collect();
        self.sync_banned_participants(records);
    }

    /// Returns `true` if `participant_id` is currently listed as permanently banned.
    #[must_use]
    pub fn is_participant_banned(&self, participant_id: &str) -> bool {
        let trimmed = participant_id.trim();
        self.banned_participants
            .iter()
            .any(|record| record.participant_id == trimmed)
    }

    /// Returns `true` if `participant_id` is currently listed as silenced.
    #[must_use]
    pub fn is_participant_silenced(&self, participant_id: &str) -> bool {
        let trimmed = participant_id.trim();
        self.silenced_participants.iter().any(|id| id == trimmed)
    }

    /// Builds a `UserDirect`-intended [`ChatModerationCommand`] to inspect `participant_id`.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `participant_id` is empty, oversized, or contains
    /// control/bidi characters.
    pub fn inspect_chat_participant(
        &mut self,
        participant_id: &str,
    ) -> Result<ChatModerationCommand, CoreError> {
        match validate_chat_participant_id(participant_id) {
            Ok(id) => {
                self.last_moderation_error = None;
                Ok(ChatModerationCommand {
                    participant_id: id,
                    action: ChatModerationAction::InspectParticipant,
                    reason: None,
                    intended_trust: TrustLevel::UserDirect,
                })
            }
            Err(err) => {
                self.last_moderation_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Permanently bans `participant_id` in the inspector model and emits a `UserDirect`-intended
    /// [`ChatModerationCommand`] with [`ChatModerationAction::BanParticipant`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `participant_id` fails validation.
    pub fn ban_chat_participant(
        &mut self,
        participant_id: &str,
        reason: impl Into<String>,
    ) -> Result<ChatModerationCommand, CoreError> {
        let id = match validate_chat_participant_id(participant_id) {
            Ok(valid) => valid,
            Err(err) => {
                self.last_moderation_error = Some(err.to_string());
                return Err(err);
            }
        };
        let reason_raw = reason.into();
        let normalized_reason = if reason_raw.trim().is_empty() {
            "Permanently banned by human operator from AI Inspector".to_owned()
        } else {
            reason_raw.trim().to_owned()
        };
        if let Some(existing) = self
            .banned_participants
            .iter_mut()
            .find(|r| r.participant_id == id)
        {
            existing.reason.clone_from(&normalized_reason);
        } else {
            self.banned_participants.push(BannedParticipantRecord {
                participant_id: id.clone(),
                reason: normalized_reason.clone(),
            });
            self.banned_participants
                .sort_by(|a, b| a.participant_id.cmp(&b.participant_id));
        }
        self.last_moderation_error = None;
        Ok(ChatModerationCommand {
            participant_id: id,
            action: ChatModerationAction::BanParticipant,
            reason: Some(normalized_reason),
            intended_trust: TrustLevel::UserDirect,
        })
    }

    /// Removes `participant_id` from the banned list and emits a `UserDirect`-intended
    /// [`ChatModerationCommand`] with [`ChatModerationAction::UnbanParticipant`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `participant_id` fails validation.
    pub fn unban_chat_participant(
        &mut self,
        participant_id: &str,
        reason: impl Into<String>,
    ) -> Result<ChatModerationCommand, CoreError> {
        let id = match validate_chat_participant_id(participant_id) {
            Ok(valid) => valid,
            Err(err) => {
                self.last_moderation_error = Some(err.to_string());
                return Err(err);
            }
        };
        let reason_raw = reason.into();
        let normalized_reason = if reason_raw.trim().is_empty() {
            "Unbanned by human operator from AI Inspector".to_owned()
        } else {
            reason_raw.trim().to_owned()
        };
        self.banned_participants.retain(|r| r.participant_id != id);
        self.last_moderation_error = None;
        Ok(ChatModerationCommand {
            participant_id: id,
            action: ChatModerationAction::UnbanParticipant,
            reason: Some(normalized_reason),
            intended_trust: TrustLevel::UserDirect,
        })
    }

    /// Marks `participant_id` as silenced and emits a `UserDirect`-intended
    /// [`ChatModerationCommand`] with [`ChatModerationAction::SilenceParticipant`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `participant_id` fails validation.
    pub fn silence_chat_participant(
        &mut self,
        participant_id: &str,
        reason: impl Into<String>,
    ) -> Result<ChatModerationCommand, CoreError> {
        let id = match validate_chat_participant_id(participant_id) {
            Ok(valid) => valid,
            Err(err) => {
                self.last_moderation_error = Some(err.to_string());
                return Err(err);
            }
        };
        let reason_raw = reason.into();
        let normalized_reason = if reason_raw.trim().is_empty() {
            "Silenced by human operator from AI Inspector".to_owned()
        } else {
            reason_raw.trim().to_owned()
        };
        if !self
            .silenced_participants
            .iter()
            .any(|existing| existing == &id)
        {
            self.silenced_participants.push(id.clone());
            self.silenced_participants.sort();
        }
        self.last_moderation_error = None;
        Ok(ChatModerationCommand {
            participant_id: id,
            action: ChatModerationAction::SilenceParticipant,
            reason: Some(normalized_reason),
            intended_trust: TrustLevel::UserDirect,
        })
    }

    /// Removes `participant_id` from the silenced list and emits a `UserDirect`-intended
    /// [`ChatModerationCommand`] with [`ChatModerationAction::UnsilenceParticipant`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `participant_id` fails validation.
    pub fn unsilence_chat_participant(
        &mut self,
        participant_id: &str,
        reason: impl Into<String>,
    ) -> Result<ChatModerationCommand, CoreError> {
        let id = match validate_chat_participant_id(participant_id) {
            Ok(valid) => valid,
            Err(err) => {
                self.last_moderation_error = Some(err.to_string());
                return Err(err);
            }
        };
        let reason_raw = reason.into();
        let normalized_reason = if reason_raw.trim().is_empty() {
            "Unsilenced by human operator from AI Inspector".to_owned()
        } else {
            reason_raw.trim().to_owned()
        };
        self.silenced_participants
            .retain(|existing| existing != &id);
        self.last_moderation_error = None;
        Ok(ChatModerationCommand {
            participant_id: id,
            action: ChatModerationAction::UnsilenceParticipant,
            reason: Some(normalized_reason),
            intended_trust: TrustLevel::UserDirect,
        })
    }

    /// Builds an [`MultiAgentChatAccessibilitySummary`] for [`crate::AccessibilitySnapshot`].
    #[must_use]
    pub fn chat_controls_accessibility_summary(&self) -> MultiAgentChatAccessibilitySummary {
        MultiAgentChatAccessibilitySummary {
            policy_summary: self.chat_policy.summary_label(),
            text_only_enforced: self.chat_policy.text_only_enforced,
            max_message_chars: self.chat_policy.max_message_chars,
            min_message_interval_ms: self.chat_policy.min_message_interval_ms,
            permanent_spam_ban_enforced: self.chat_policy.permanent_spam_ban_enforced,
            banned_participant_ids: self
                .banned_participants
                .iter()
                .map(|r| r.participant_id.clone())
                .collect(),
            silenced_participant_ids: self.silenced_participants.clone(),
        }
    }
}
