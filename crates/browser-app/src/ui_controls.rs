//! Agent Translation Override and Multi-Agent Text Chat Moderation UI command dispatch wiring
//! for [`BrowserApp`].
//!
//! Connects PR #182 `browser-ui` controls ([`TranslationOverrideCommand`] and
//! [`ChatModerationCommand`]) cleanly into [`BrowserApp`]'s translation override subsystem and
//! [`agent_mcp::MultiAgentBridge`] with strict [`TrustLevel::UserDirect`] gating and redacted
//! [`browser_core::AuditSink`] + [`browser_core::action_log::BrowserActionLogStore`] logging.

use agent_mcp::{
    AgentError, BridgeChannelId, BridgeError, HumanInterventionAction, ParticipantRole,
};
use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, TabId, TabManager, TrustLevel,
    redact_sensitive_text,
};
use browser_ui::{
    AgentTranslationOverrideMode, BannedParticipantRecord, ChatModerationAction,
    ChatModerationCommand, MAX_CHAT_PARTICIPANT_ID_LEN, TranslationOverrideCommand,
};
use serde::{Deserialize, Serialize};
use web_engine::WebEngineError;
use web_engine::translation::{
    AgentTranslationOverride, TranslatedPageResult, TranslationOverrideProvenance,
    TranslationTargetLanguage,
};

use crate::BrowserApp;

const MODERATION_BRIDGE_CHANNEL: &str = "human-moderation";

/// Structured outcome produced when executing a [`TranslationOverrideCommand`] in [`BrowserApp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TranslationOverrideOutcome {
    /// Active AI agent translation override was updated under [`TrustLevel::UserDirect`].
    Updated {
        /// UI-facing [`AgentTranslationOverrideMode`] synchronized into [`browser_ui::HeadlessUiShell`].
        mode: AgentTranslationOverrideMode,
    },
    /// Active AI agent translation override was reset to the fail-closed English default (`"en"`).
    ResetToDefaultEnglish,
}

/// Structured outcome produced when executing a [`ChatModerationCommand`] in [`BrowserApp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ChatModerationOutcome {
    /// Live moderation and stream state inspected for `participant_id`.
    Inspected {
        /// Inspected participant identifier.
        participant_id: String,
        /// Registered [`ParticipantRole`], if currently registered on [`agent_mcp::MultiAgentBridge`].
        role: Option<ParticipantRole>,
        /// Whether the participant is banned (either automatically for spam or manually by human).
        is_banned: bool,
        /// Whether the participant has been terminated on [`agent_mcp::MultiAgentBridge`].
        is_terminated: bool,
        /// Whether the participant's outbound chat messages are currently silenced.
        is_silenced: bool,
        /// Number of recent messages authored by `participant_id` in the live bridge stream.
        recent_message_count: usize,
    },
    /// Participant was banned (and terminated on [`agent_mcp::MultiAgentBridge`] if registered).
    Banned {
        /// Banned participant identifier.
        participant_id: String,
        /// Redacted moderation reason.
        reason: String,
        /// Whether `TerminateAgent` was executed on [`agent_mcp::MultiAgentBridge`].
        terminated_on_bridge: bool,
    },
    /// Manual human ban was revoked for `participant_id`.
    Unbanned {
        /// Unbanned participant identifier.
        participant_id: String,
        /// `true` if an automatic rate-limit permanent spam ban remains active on the bridge.
        bridge_permanent_ban_remains: bool,
    },
    /// Participant's outbound chat messages were silenced without terminating the agent session.
    Silenced {
        /// Silenced participant identifier.
        participant_id: String,
        /// Redacted moderation reason.
        reason: String,
    },
    /// Participant's outbound chat messages were unsilenced by a direct human operator.
    Unsilenced {
        /// Unsilenced participant identifier.
        participant_id: String,
        /// Whether the participant had been silenced prior to this request.
        was_silenced: bool,
    },
}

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

fn validate_participant_id(raw: &str) -> Result<String, AgentError> {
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
    // =========================================================================
    // 1. Agent Translation Override UI Command Dispatch
    // =========================================================================

    /// Returns the currently active [`AgentTranslationOverride`] configured by direct human UI
    /// control for the active tab (defaults to [`AgentTranslationOverride::DefaultEnglish`]).
    #[must_use]
    pub fn active_agent_translation_override(&self) -> AgentTranslationOverride {
        let tab_id = self
            .tabs
            .active_tab()
            .map_or_else(|| self.orchestrator.active_tab_id(), |tab| tab.id);
        self.orchestrator
            .agent_translation_override(tab_id)
            .map_or(AgentTranslationOverride::DefaultEnglish, |authorized| {
                authorized.override_mode().clone()
            })
    }

    /// Returns the UI-facing [`AgentTranslationOverrideMode`] for the active tab, matching
    /// [`Self::active_agent_translation_override`].
    #[must_use]
    pub fn active_agent_translation_override_mode(&self) -> AgentTranslationOverrideMode {
        match self.active_agent_translation_override() {
            AgentTranslationOverride::DefaultEnglish => {
                AgentTranslationOverrideMode::DefaultEnglish
            }
            AgentTranslationOverride::OriginalLanguage => {
                AgentTranslationOverrideMode::OriginalLanguage
            }
            AgentTranslationOverride::UserRequestedLanguage(lang) => {
                AgentTranslationOverrideMode::UserRequestedLanguage(lang.as_str().to_owned())
            }
        }
    }

    /// Translates the active tab's semantic graph for [`web_engine::translation::TranslationAudience::AiAgent`]
    /// using [`Self::active_agent_translation_override`].
    ///
    /// - Uses [`TranslationOverrideProvenance::PolicyDefault`] when the active override is
    ///   [`AgentTranslationOverride::DefaultEnglish`].
    /// - Uses [`TranslationOverrideProvenance::ExplicitUserRequest`] when the human operator
    ///   explicitly configured [`AgentTranslationOverride::OriginalLanguage`] or
    ///   [`AgentTranslationOverride::UserRequestedLanguage`] via [`TrustLevel::UserDirect`].
    ///
    /// # Errors
    /// Returns [`WebEngineError`] if translation policy limits or the translation backend fail.
    pub fn translate_active_tab_for_agent_with_active_override(
        &mut self,
        source_lang_hint: Option<&str>,
    ) -> Result<TranslatedPageResult, WebEngineError> {
        let override_req = self.active_agent_translation_override();
        let provenance = match override_req {
            AgentTranslationOverride::DefaultEnglish => {
                TranslationOverrideProvenance::PolicyDefault
            }
            AgentTranslationOverride::OriginalLanguage
            | AgentTranslationOverride::UserRequestedLanguage(_) => {
                TranslationOverrideProvenance::ExplicitUserRequest
            }
        };
        self.translate_active_tab_for_agent_with_override(
            override_req,
            provenance,
            source_lang_hint,
        )
    }

    /// Dispatches a [`TranslationOverrideCommand`] emitted by [`browser_ui::TranslationOverrideModel`],
    /// strictly enforcing [`TrustLevel::UserDirect`], updating [`Self::active_agent_translation_override`],
    /// synchronizing [`browser_ui::HeadlessUiShell`], and logging redacted audit/action-log entries.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `operator_trust != TrustLevel::UserDirect` or
    ///   `intended_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Protocol`] if a custom BCP-47 language tag fails validation.
    pub fn handle_translation_override_command(
        &mut self,
        command: TranslationOverrideCommand,
        operator_trust: TrustLevel,
    ) -> Result<TranslationOverrideOutcome, AgentError> {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let session_id = self.tabs.session_id().0.clone();

        if operator_trust != TrustLevel::UserDirect {
            let reason = "only direct local human operators (TrustLevel::UserDirect) may modify agent translation override".to_owned();
            self.ui.translation_override_mut().last_error = Some(reason.clone());
            self.record_ui_control_denied(
                active_tab_id,
                &session_id,
                operator_trust,
                "translation_override.command",
                "translation_override",
                &reason,
            );
            return Err(AgentError::TaintDenied(reason));
        }

        match command {
            TranslationOverrideCommand::SetAgentTranslationOverride {
                override_mode,
                intended_trust,
            } => {
                if intended_trust != TrustLevel::UserDirect {
                    let reason =
                        "SetAgentTranslationOverride requires TrustLevel::UserDirect provenance"
                            .to_owned();
                    self.ui.translation_override_mut().last_error = Some(reason.clone());
                    self.record_ui_control_denied(
                        active_tab_id,
                        &session_id,
                        intended_trust,
                        "translation_override.set",
                        "translation_override",
                        &reason,
                    );
                    return Err(AgentError::TaintDenied(reason));
                }

                let (engine_override, canonical_mode) = match override_mode {
                    AgentTranslationOverrideMode::DefaultEnglish => (
                        AgentTranslationOverride::DefaultEnglish,
                        AgentTranslationOverrideMode::DefaultEnglish,
                    ),
                    AgentTranslationOverrideMode::OriginalLanguage => (
                        AgentTranslationOverride::OriginalLanguage,
                        AgentTranslationOverrideMode::OriginalLanguage,
                    ),
                    AgentTranslationOverrideMode::UserRequestedLanguage(raw_tag) => {
                        let parsed = TranslationTargetLanguage::parse(&raw_tag).map_err(|err| {
                            let msg = redact_sensitive_text(&err.to_string());
                            self.ui.translation_override_mut().last_error = Some(msg.clone());
                            AgentError::Protocol(msg)
                        })?;
                        let canonical_tag = parsed.as_str().to_owned();
                        (
                            AgentTranslationOverride::UserRequestedLanguage(parsed),
                            AgentTranslationOverrideMode::UserRequestedLanguage(canonical_tag),
                        )
                    }
                };

                let target_tab_id =
                    active_tab_id.unwrap_or_else(|| self.orchestrator.active_tab_id());
                if let Err(err) = self.orchestrator.set_agent_translation_override(
                    target_tab_id,
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    engine_override,
                ) {
                    self.ui.translation_override_mut().last_error = Some(err.to_string());
                    return Err(err);
                }
                self.ui
                    .sync_agent_translation_override(canonical_mode.clone());
                self.record_ui_control_allowed(
                    active_tab_id,
                    &session_id,
                    "translation_override.set",
                    "translation_override",
                    format!(
                        "translation_override updated mode={}",
                        canonical_mode.badge_label()
                    ),
                );
                Ok(TranslationOverrideOutcome::Updated {
                    mode: canonical_mode,
                })
            }
            TranslationOverrideCommand::ResetToDefaultEnglish => {
                let target_tab_id =
                    active_tab_id.unwrap_or_else(|| self.orchestrator.active_tab_id());
                if let Err(err) = self.orchestrator.clear_agent_translation_override(
                    target_tab_id,
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                ) {
                    self.ui.translation_override_mut().last_error = Some(err.to_string());
                    return Err(err);
                }
                self.ui
                    .sync_agent_translation_override(AgentTranslationOverrideMode::DefaultEnglish);
                self.record_ui_control_allowed(
                    active_tab_id,
                    &session_id,
                    "translation_override.reset",
                    "translation_override",
                    "translation_override reset to Default English (en)".to_owned(),
                );
                Ok(TranslationOverrideOutcome::ResetToDefaultEnglish)
            }
        }
    }

    // =========================================================================
    // 2. Multi-Agent Text Chat Moderation UI Command Dispatch
    // =========================================================================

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

    /// Dispatches a [`ChatModerationCommand`] (`InspectParticipant`, `BanParticipant`,
    /// `UnbanParticipant`, or `SilenceParticipant`) emitted by [`browser_ui::AiInspectorModel`],
    /// strictly enforcing [`TrustLevel::UserDirect`], updating [`agent_mcp::MultiAgentBridge`] and
    /// UI moderation state, and logging redacted audit/action-log entries.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `operator_trust != TrustLevel::UserDirect` or
    ///   `command.intended_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Protocol`] if `participant_id` fails validation.
    /// - Returns [`AgentError::Bridge`] if attempting to ban or silence a [`ParticipantRole::Human`]
    ///   participant or if bridge intervention fails.
    pub fn handle_chat_moderation_command(
        &mut self,
        command: ChatModerationCommand,
        operator_trust: TrustLevel,
    ) -> Result<ChatModerationOutcome, AgentError> {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let session_id = self.tabs.session_id().0.clone();

        if operator_trust != TrustLevel::UserDirect {
            let reason = "only direct local human operators (TrustLevel::UserDirect) may moderate multi-agent chat".to_owned();
            self.ui.ai_inspector_mut().last_moderation_error = Some(reason.clone());
            self.record_ui_control_denied(
                active_tab_id,
                &session_id,
                operator_trust,
                "multi_agent_chat.moderation",
                "multi_agent_chat",
                &reason,
            );
            return Err(AgentError::TaintDenied(reason));
        }

        if command.intended_trust != TrustLevel::UserDirect {
            let reason =
                "ChatModerationCommand requires TrustLevel::UserDirect provenance".to_owned();
            self.ui.ai_inspector_mut().last_moderation_error = Some(reason.clone());
            self.record_ui_control_denied(
                active_tab_id,
                &session_id,
                command.intended_trust,
                "multi_agent_chat.moderation",
                "multi_agent_chat",
                &reason,
            );
            return Err(AgentError::TaintDenied(reason));
        }

        let participant_id = match validate_participant_id(&command.participant_id) {
            Ok(id) => id,
            Err(err) => {
                self.ui.ai_inspector_mut().last_moderation_error = Some(err.to_string());
                return Err(err);
            }
        };
        let redacted_id = redact_sensitive_text(&participant_id);
        let redacted_reason = command
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(redact_sensitive_text);

        match command.action {
            ChatModerationAction::InspectParticipant => {
                let bridge = self.orchestrator.multi_agent_bridge();
                let role = bridge.participant_role(&participant_id);
                let is_banned = self.is_multi_agent_participant_effectively_banned(&participant_id);
                let is_terminated = bridge.is_participant_terminated(&participant_id);
                let is_silenced = self.is_multi_agent_participant_silenced(&participant_id);
                let snap = bridge.inspect_live_stream(0, 256);
                let recent_message_count = snap
                    .messages
                    .iter()
                    .filter(|msg| msg.sender_id == participant_id)
                    .count();

                self.ui.ai_inspector_mut().last_moderation_error = None;
                self.sync_multi_agent_moderation_ui();
                self.record_ui_control_allowed(
                    active_tab_id,
                    &session_id,
                    "multi_agent_chat.inspect",
                    "multi_agent_chat",
                    format!(
                        "multi_agent_chat inspected participant={redacted_id} banned={is_banned} terminated={is_terminated} silenced={is_silenced} recent_msgs={recent_message_count}"
                    ),
                );
                Ok(ChatModerationOutcome::Inspected {
                    participant_id,
                    role,
                    is_banned,
                    is_terminated,
                    is_silenced,
                    recent_message_count,
                })
            }
            ChatModerationAction::BanParticipant => {
                let role = self
                    .orchestrator
                    .multi_agent_bridge()
                    .participant_role(&participant_id);
                if role == Some(ParticipantRole::Human) {
                    let err = BridgeError::InvalidParticipant(
                        "cannot ban a Human participant".to_owned(),
                    );
                    self.ui.ai_inspector_mut().last_moderation_error = Some(err.to_string());
                    return Err(AgentError::Bridge(err));
                }

                let terminated_on_bridge = if role.is_some() {
                    let channel = BridgeChannelId::new(MODERATION_BRIDGE_CHANNEL);
                    self.orchestrator.multi_agent_bridge().human_intervene(
                        &channel,
                        HumanInterventionAction::TerminateAgent {
                            participant_id: participant_id.clone(),
                        },
                        ActorIdentity::Human,
                        TrustLevel::UserDirect,
                    )?;
                    true
                } else {
                    false
                };

                let reason = redacted_reason.unwrap_or_else(|| {
                    "Permanently banned by human operator from AI Inspector".to_owned()
                });
                if let Err(err) = self.orchestrator.multi_agent_bridge().ban_participant(
                    &participant_id,
                    reason.clone(),
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                ) {
                    self.ui.ai_inspector_mut().last_moderation_error = Some(err.to_string());
                    return Err(AgentError::Bridge(err));
                }
                self.ui.ai_inspector_mut().last_moderation_error = None;
                self.sync_multi_agent_moderation_ui();

                self.record_ui_control_allowed(
                    active_tab_id,
                    &session_id,
                    "multi_agent_chat.ban",
                    "multi_agent_chat",
                    format!(
                        "multi_agent_chat banned participant={redacted_id} terminated_on_bridge={terminated_on_bridge} reason={reason}"
                    ),
                );
                Ok(ChatModerationOutcome::Banned {
                    participant_id,
                    reason,
                    terminated_on_bridge,
                })
            }
            ChatModerationAction::UnbanParticipant => {
                if let Err(err) = self.orchestrator.multi_agent_bridge().unban_participant(
                    &participant_id,
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                ) {
                    self.ui.ai_inspector_mut().last_moderation_error = Some(err.to_string());
                    return Err(AgentError::Bridge(err));
                }
                let bridge_permanent_ban_remains = self
                    .orchestrator
                    .multi_agent_bridge()
                    .is_banned(&participant_id);
                self.ui.ai_inspector_mut().last_moderation_error = None;
                self.sync_multi_agent_moderation_ui();

                let reason_note = redacted_reason
                    .unwrap_or_else(|| "Unbanned by human operator from AI Inspector".to_owned());
                self.record_ui_control_allowed(
                    active_tab_id,
                    &session_id,
                    "multi_agent_chat.unban",
                    "multi_agent_chat",
                    format!(
                        "multi_agent_chat unbanned participant={redacted_id} bridge_permanent_ban_remains={bridge_permanent_ban_remains} reason={reason_note}"
                    ),
                );
                Ok(ChatModerationOutcome::Unbanned {
                    participant_id,
                    bridge_permanent_ban_remains,
                })
            }
            ChatModerationAction::SilenceParticipant => {
                if let Err(err) = self.orchestrator.multi_agent_bridge().silence_participant(
                    &participant_id,
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                ) {
                    self.ui.ai_inspector_mut().last_moderation_error = Some(err.to_string());
                    return Err(AgentError::Bridge(err));
                }

                let reason = redacted_reason
                    .unwrap_or_else(|| "Silenced by human operator from AI Inspector".to_owned());
                self.ui.ai_inspector_mut().last_moderation_error = None;
                self.sync_multi_agent_moderation_ui();

                self.record_ui_control_allowed(
                    active_tab_id,
                    &session_id,
                    "multi_agent_chat.silence",
                    "multi_agent_chat",
                    format!("multi_agent_chat silenced participant={redacted_id} reason={reason}"),
                );
                Ok(ChatModerationOutcome::Silenced {
                    participant_id,
                    reason,
                })
            }
            ChatModerationAction::UnsilenceParticipant => {
                let was_silenced =
                    self.unsilence_multi_agent_participant(&participant_id, operator_trust)?;
                Ok(ChatModerationOutcome::Unsilenced {
                    participant_id,
                    was_silenced,
                })
            }
        }
    }

    fn record_ui_control_allowed(
        &mut self,
        tab_id: Option<TabId>,
        session_id: &str,
        action_kind: &str,
        tag: &str,
        summary: String,
    ) {
        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            summary.clone(),
        );
        if let Some(id) = tab_id {
            audit = audit.with_tab_id(id);
        }
        self.orchestrator.audit_sink().record(audit);

        let mut entry = BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            action_kind,
            summary,
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_session_id(session_id)
        .with_trust_level(TrustLevel::UserDirect)
        .with_tag(tag);
        if let Some(id) = tab_id {
            entry = entry.with_tab_id(id.0);
        }
        self.record_action_log(entry);
    }

    fn record_ui_control_denied(
        &mut self,
        tab_id: Option<TabId>,
        session_id: &str,
        trust: TrustLevel,
        action_kind: &str,
        tag: &str,
        reason: &str,
    ) {
        let redacted_reason = redact_sensitive_text(reason);
        let mut audit = AuditRecord::new(
            self.actor_for_trust(trust),
            trust,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Denied {
                reason: redacted_reason.clone(),
            },
            format!("{action_kind} denied: trust={trust:?} reason={redacted_reason}"),
        );
        if let Some(id) = tab_id {
            audit = audit.with_tab_id(id);
        }
        self.orchestrator.audit_sink().record(audit);

        let mut entry = BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            action_kind,
            format!("Denied {action_kind} (trust={trust:?}): {redacted_reason}"),
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
        )
        .with_session_id(session_id)
        .with_error_code("UI_CONTROL_TAINT_BLOCKED")
        .with_trust_level(trust)
        .with_tag(tag);
        if let Some(id) = tab_id {
            entry = entry.with_tab_id(id.0);
        }
        self.record_action_log(entry);
    }
}
