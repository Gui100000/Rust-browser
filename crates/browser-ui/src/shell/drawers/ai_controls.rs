use browser_core::CoreError;

use crate::accessibility::StatusAnnouncement;
use crate::ai_inspector::{BannedParticipantRecord, ChatModerationCommand};
use crate::browsing::PreAuthGrantSummary;
use crate::input::ShellActionCommand;
use crate::safety_prompt::{PreAuthDecisionCommand, PreAuthDecisionWithMessage};
use crate::translation_ui::{
    AgentTranslationOverrideMode, TranslationOverrideCommand, TranslationOverrideModel,
};

use super::super::HeadlessUiShell;

impl HeadlessUiShell {
    /// Returns display-safe summaries of currently active human pre-authorization grants.
    #[must_use]
    pub fn pre_auth_grants(&self) -> &[PreAuthGrantSummary] {
        &self.pre_auth_grants
    }

    /// Synchronizes active human pre-authorization grant summaries for display in Settings.
    pub fn sync_pre_auth_grants(&mut self, grants: Vec<PreAuthGrantSummary>) {
        self.pre_auth_grants = grants;
    }

    /// Returns the Agent Translation Override control model.
    #[must_use]
    pub const fn translation_override(&self) -> &TranslationOverrideModel {
        &self.translation_override
    }

    /// Returns mutable access to the Agent Translation Override control model.
    pub fn translation_override_mut(&mut self) -> &mut TranslationOverrideModel {
        &mut self.translation_override
    }

    /// Synchronizes the backend-authoritative [`AgentTranslationOverrideMode`] into the shell
    /// and publishes an updated accessibility snapshot.
    pub fn sync_agent_translation_override(&mut self, mode: AgentTranslationOverrideMode) {
        self.translation_override.sync_active_mode(mode);
        self.publish_accessibility_snapshot();
    }

    /// Queues a [`TranslationOverrideCommand`] onto the additive shell command queue and
    /// publishes an updated accessibility snapshot.
    pub fn push_translation_override_command(&mut self, command: TranslationOverrideCommand) {
        self.pending_shell_commands
            .push(ShellActionCommand::TranslationOverride(command));
        self.publish_accessibility_snapshot();
    }

    /// Switches the AI agent translation override to [`AgentTranslationOverrideMode::DefaultEnglish`],
    /// queues a `UserDirect` [`TranslationOverrideCommand`], emits a polite announcement, and
    /// publishes an updated accessibility snapshot.
    pub fn set_agent_translation_override_default_english(&mut self) -> TranslationOverrideCommand {
        let cmd = self.translation_override.select_default_english();
        self.announce_translation_override();
        self.push_translation_override_command(cmd.clone());
        cmd
    }

    /// Switches the AI agent translation override to [`AgentTranslationOverrideMode::OriginalLanguage`],
    /// queues a `UserDirect` [`TranslationOverrideCommand`], emits a polite announcement, and
    /// publishes an updated accessibility snapshot.
    pub fn set_agent_translation_override_original_language(
        &mut self,
    ) -> TranslationOverrideCommand {
        let cmd = self.translation_override.select_original_language();
        self.announce_translation_override();
        self.push_translation_override_command(cmd.clone());
        cmd
    }

    /// Validates `raw_bcp47`, activates [`AgentTranslationOverrideMode::UserRequestedLanguage`],
    /// queues a `UserDirect` [`TranslationOverrideCommand`], emits a polite announcement, and
    /// publishes an updated accessibility snapshot.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `raw_bcp47` fails RFC 5646 BCP-47 validation.
    pub fn set_agent_translation_override_language(
        &mut self,
        raw_bcp47: &str,
    ) -> Result<TranslationOverrideCommand, CoreError> {
        let cmd = self
            .translation_override
            .apply_user_requested_language(raw_bcp47)?;
        self.announce_translation_override();
        self.push_translation_override_command(cmd.clone());
        Ok(cmd)
    }

    fn announce_translation_override(&mut self) {
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            format!(
                "Agent translation override set to {}",
                self.translation_override.active_mode_badge()
            ),
            self.announcement_sequence,
        )
        .with_lang(lang);
    }

    /// Synchronizes permanently banned multi-agent chat participants into [`Self::ai_inspector`]
    /// and publishes an updated accessibility snapshot.
    pub fn sync_multi_agent_banned_participants(&mut self, banned: Vec<BannedParticipantRecord>) {
        self.ai_inspector.sync_banned_participants(banned);
        self.publish_accessibility_snapshot();
    }

    /// Queues a `UserDirect`-intended [`ChatModerationCommand`] onto the additive shell command
    /// queue, emits a polite status announcement, and publishes an updated accessibility snapshot.
    pub fn push_chat_moderation_command(&mut self, command: ChatModerationCommand) {
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            format!(
                "Multi-agent chat moderation ({}) for participant {}",
                command.action, command.participant_id
            ),
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.pending_shell_commands
            .push(ShellActionCommand::MultiAgentChatModeration(command));
        self.publish_accessibility_snapshot();
    }

    /// Resolves an active pre-authorization safety prompt with a granular [`PreAuthDecisionCommand`],
    /// dismissing the prompt and queuing [`ShellActionCommand::PreAuthDecision`].
    pub fn resolve_pre_auth_prompt(
        &mut self,
        decision: PreAuthDecisionCommand,
    ) -> Option<PreAuthDecisionCommand> {
        self.active_safety_prompt.as_ref()?;
        self.dismiss_safety_prompt();
        self.pending_shell_commands
            .push(ShellActionCommand::PreAuthDecision(decision));
        Some(decision)
    }

    /// Validates and sets the editable **Human -> Agent** message draft on the active
    /// [`crate::SafetyPromptModel`], returning the remaining character budget out of
    /// [`browser_core::MAX_AUTH_MESSAGE_CHARS`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if no safety prompt is open or if `message` exceeds
    /// [`browser_core::MAX_AUTH_MESSAGE_CHARS`] characters after sanitization.
    pub fn set_safety_prompt_human_message(
        &mut self,
        message: impl AsRef<str>,
    ) -> Result<usize, CoreError> {
        let Some(prompt) = self.active_safety_prompt.as_mut() else {
            return Err(CoreError::ConfigError(
                "no active safety prompt is open".to_owned(),
            ));
        };
        let remaining = prompt.set_human_message_draft(message)?;
        self.publish_accessibility_snapshot();
        Ok(remaining)
    }

    /// Resolves an active pre-authorization safety prompt with `decision` and an optional
    /// **Human -> Agent** message (validated/sanitized via
    /// [`browser_core::sanitize_optional_auth_message`] up to 1,000 chars).
    ///
    /// When `human_message` is `None`, falls back to the active prompt's `human_message_draft`
    /// if non-empty. Fails closed without dismissing the prompt if the message exceeds 1,000 chars.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if the message exceeds
    /// [`browser_core::MAX_AUTH_MESSAGE_CHARS`] characters after sanitization.
    pub fn resolve_pre_auth_prompt_with_message(
        &mut self,
        decision: PreAuthDecisionCommand,
        human_message: Option<&str>,
    ) -> Result<Option<PreAuthDecisionWithMessage>, CoreError> {
        let Some(prompt) = self.active_safety_prompt.as_ref() else {
            return Ok(None);
        };
        let payload = match human_message {
            Some(msg) => PreAuthDecisionWithMessage::new(decision, Some(msg))?,
            None => prompt.build_pre_auth_decision_with_message(decision)?,
        };
        self.dismiss_safety_prompt();
        self.pending_shell_commands
            .push(ShellActionCommand::PreAuthDecisionWithMessage(
                payload.clone(),
            ));
        Ok(Some(payload))
    }
}
