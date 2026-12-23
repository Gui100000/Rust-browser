//! Multi-agent text chat moderation state queries, validation, enforcement, and UI
//! synchronization helpers for [`BrowserApp`].

use agent_mcp::AgentError;
use browser_core::{ActorIdentity, TabManager, TrustLevel, redact_sensitive_text};
use browser_ui::{BannedParticipantRecord, MAX_CHAT_PARTICIPANT_ID_LEN};

use crate::BrowserApp;

const fn is_bidi_or_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

pub(super) fn validate_participant_id(raw: &str) -> Result<String, AgentError> {
    if raw
        .chars()
        .any(|c| c.is_control() || is_bidi_or_format_char(c))
    {
        return Err(AgentError::Protocol(
            "participant ID must not contain control or bidi characters".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AgentError::Protocol(
            "participant ID cannot be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_CHAT_PARTICIPANT_ID_LEN {
        return Err(AgentError::Protocol(format!(
            "participant ID exceeds maximum length of {MAX_CHAT_PARTICIPANT_ID_LEN} bytes"
        )));
    }
    Ok(trimmed.to_owned())
}

impl BrowserApp {
    /// Returns `true` if `participant_id` is currently silenced from sending outbound multi-agent
    /// chat messages on [`agent_mcp::MultiAgentBridge`].
    #[must_use]
    pub fn is_multi_agent_participant_silenced(&self, participant_id: &str) -> bool {
        self.orchestrator
            .multi_agent_bridge()
            .is_silenced(participant_id.trim())
    }

    /// Returns a sorted snapshot of all currently silenced multi-agent chat participant IDs on
    /// [`agent_mcp::MultiAgentBridge`].
    #[must_use]
    pub fn silenced_chat_participants(&self) -> Vec<String> {
        self.orchestrator
            .multi_agent_bridge()
            .silenced_participants()
    }

    /// Returns `true` if `participant_id` is banned on [`agent_mcp::MultiAgentBridge`] (either
    /// automatically for spamming or manually via human moderation).
    #[must_use]
    pub fn is_multi_agent_participant_effectively_banned(&self, participant_id: &str) -> bool {
        self.orchestrator
            .multi_agent_bridge()
            .is_banned(participant_id.trim())
    }

    /// Unsilences `participant_id` on [`agent_mcp::MultiAgentBridge`] under
    /// [`TrustLevel::UserDirect`], synchronizes UI moderation state, and logs redacted audit and
    /// action-log entries.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `operator_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Protocol`] if `participant_id` fails validation.
    /// - Returns [`AgentError::Bridge`] if [`agent_mcp::MultiAgentBridge::unsilence_participant`]
    ///   rejects the request.
    pub fn unsilence_multi_agent_participant(
        &mut self,
        participant_id: &str,
        operator_trust: TrustLevel,
    ) -> Result<bool, AgentError> {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let session_id = self.tabs.session_id().0.clone();

        if operator_trust != TrustLevel::UserDirect {
            let reason = "only direct local human operators (TrustLevel::UserDirect) may moderate multi-agent chat".to_owned();
            self.ui.ai_inspector_mut().last_moderation_error = Some(reason.clone());
            self.record_ui_control_denied(
                active_tab_id,
                &session_id,
                operator_trust,
                "multi_agent_chat.unsilence",
                "multi_agent_chat",
                &reason,
            );
            return Err(AgentError::TaintDenied(reason));
        }

        let validated_id = match validate_participant_id(participant_id) {
            Ok(id) => id,
            Err(err) => {
                self.ui.ai_inspector_mut().last_moderation_error = Some(err.to_string());
                return Err(err);
            }
        };
        let was_silenced = match self
            .orchestrator
            .multi_agent_bridge()
            .unsilence_participant(&validated_id, ActorIdentity::Human, TrustLevel::UserDirect)
        {
            Ok(removed) => removed,
            Err(err) => {
                self.ui.ai_inspector_mut().last_moderation_error = Some(err.to_string());
                return Err(AgentError::Bridge(err));
            }
        };
        self.ui.ai_inspector_mut().last_moderation_error = None;
        self.sync_multi_agent_moderation_ui();
        self.record_ui_control_allowed(
            active_tab_id,
            &session_id,
            "multi_agent_chat.unsilence",
            "multi_agent_chat",
            format!(
                "multi_agent_chat unsilenced participant={} was_silenced={was_silenced}",
                redact_sensitive_text(&validated_id)
            ),
        );
        Ok(was_silenced)
    }

    pub(crate) fn enforce_chat_moderation_before_send(
        &mut self,
        sender_id: &str,
    ) -> Result<(), AgentError> {
        let trimmed = sender_id.trim();
        if self.orchestrator.multi_agent_bridge().is_silenced(trimmed) {
            let msg = format!(
                "participant '{}' is silenced by human moderation and cannot send outbound chat messages",
                redact_sensitive_text(trimmed)
            );
            let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
            let session_id = self.tabs.session_id().0.clone();
            self.record_ui_control_denied(
                active_tab_id,
                &session_id,
                TrustLevel::UntrustedWebContent,
                "multi_agent_chat.send_silenced",
                "multi_agent_chat",
                &msg,
            );
            return Err(AgentError::TaintDenied(msg));
        }
        Ok(())
    }

    /// Synchronizes all banned (bridge spam-ban + manual human ban) and silenced participant lists
    /// from [`agent_mcp::MultiAgentBridge`] into [`browser_ui::HeadlessUiShell::ai_inspector`].
    pub fn sync_multi_agent_moderation_ui(&mut self) {
        let bridge = self.orchestrator.multi_agent_bridge();
        let records: Vec<BannedParticipantRecord> = bridge
            .banned_participant_reasons()
            .into_iter()
            .map(|(participant_id, reason)| BannedParticipantRecord {
                participant_id,
                reason,
            })
            .collect();
        self.ui.ai_inspector_mut().silenced_participants = bridge.silenced_participants();
        self.ui.sync_multi_agent_banned_participants(records);
    }
}
