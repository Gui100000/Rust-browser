//! Multi-agent text chat moderation UI command dispatch for [`BrowserApp`].

use agent_mcp::{
    AgentError, BridgeChannelId, BridgeError, HumanInterventionAction, ParticipantRole,
};
use browser_core::{ActorIdentity, TabManager, TrustLevel, redact_sensitive_text};
use browser_ui::{ChatModerationAction, ChatModerationCommand};

use super::ChatModerationOutcome;
use super::moderation::validate_participant_id;
use crate::BrowserApp;

const MODERATION_BRIDGE_CHANNEL: &str = "human-moderation";

impl BrowserApp {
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
}
