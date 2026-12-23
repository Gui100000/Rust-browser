//! Focused-target activation, safety-prompt human-message updates, and handoff mode toggling.

use browser_core::ControlMode;

use crate::accessibility::ChromeFocusTarget;
use crate::input::{InputOutcome, ShellActionCommand, UiCommand};

use super::super::HeadlessUiShell;

impl HeadlessUiShell {
    /// Updates the active safety prompt's human-message draft and republishes the
    /// accessibility snapshot so live character-limit feedback stays synchronized.
    pub(in crate::shell) fn handle_set_safety_prompt_human_message(
        &mut self,
        message: String,
    ) -> InputOutcome {
        let Some(prompt) = self.active_safety_prompt.as_mut() else {
            return InputOutcome::Unhandled;
        };
        prompt.update_human_message_draft_unvalidated(message);
        let char_count = prompt.human_message_char_count();
        let remaining_chars = prompt.human_message_remaining_chars();
        let valid = !prompt.is_human_message_over_limit();
        self.publish_accessibility_snapshot();
        InputOutcome::SafetyPromptMessageUpdated {
            char_count,
            remaining_chars,
            valid,
        }
    }

    /// Activates the currently focused safety-prompt action, chrome button, tab item,
    /// URL bar, or projected viewport node.
    pub(in crate::shell) fn handle_activate_focused(&mut self) -> InputOutcome {
        if self.active_safety_prompt.is_some() {
            let ChromeFocusTarget::SafetyPromptAction(action_idx) = self.focus_state.active_target
            else {
                return InputOutcome::Unhandled;
            };
            let Some((action_kind, pre_auth, has_draft)) =
                self.active_safety_prompt.as_ref().and_then(|prompt| {
                    prompt.actions.get(action_idx).map(|a| {
                        (
                            a.kind,
                            a.pre_auth_decision,
                            !prompt.human_message_draft.is_empty(),
                        )
                    })
                })
            else {
                return InputOutcome::Unhandled;
            };
            let pre_auth_with_msg = if let Some(decision) = pre_auth {
                if has_draft {
                    let Some(prompt) = self.active_safety_prompt.as_ref() else {
                        return InputOutcome::Unhandled;
                    };
                    match prompt.build_pre_auth_decision_with_message(decision) {
                        Ok(payload) => Some(payload),
                        Err(_) => return InputOutcome::Unhandled,
                    }
                } else {
                    None
                }
            } else {
                None
            };
            self.dismiss_safety_prompt();
            if let Some(payload) = pre_auth_with_msg {
                self.pending_shell_commands
                    .push(ShellActionCommand::PreAuthDecisionWithMessage(payload));
            } else if let Some(decision) = pre_auth {
                self.pending_shell_commands
                    .push(ShellActionCommand::PreAuthDecision(decision));
            }
            return InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
                action: action_kind,
            });
        }

        match self.focus_state.active_target {
            ChromeFocusTarget::TabItem(tab_id) => {
                InputOutcome::Command(UiCommand::SelectTab { tab_id })
            }
            ChromeFocusTarget::HandoffSwitch => self.toggle_handoff_control_mode_command(),
            ChromeFocusTarget::EmergencyStopButton => {
                self.emergency_stop_triggered = true;
                InputOutcome::Command(UiCommand::EmergencyStop)
            }
            ChromeFocusTarget::ViewportNode(node_id) => {
                InputOutcome::Command(UiCommand::ActivateViewportNode { node_id })
            }
            ChromeFocusTarget::UrlBar => {
                if self.submit_url_bar().is_some() {
                    InputOutcome::FocusChanged {
                        target: ChromeFocusTarget::UrlBar,
                    }
                } else {
                    InputOutcome::Unhandled
                }
            }
            ChromeFocusTarget::BackButton => {
                let _ = self.navigate_back();
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::BackButton,
                }
            }
            ChromeFocusTarget::ForwardButton => {
                let _ = self.navigate_forward();
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::ForwardButton,
                }
            }
            ChromeFocusTarget::ReloadStopButton => {
                let _ = self.reload_or_stop();
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::ReloadStopButton,
                }
            }
            ChromeFocusTarget::NewTabButton => {
                let _ = self.new_tab();
                InputOutcome::FocusChanged {
                    target: ChromeFocusTarget::NewTabButton,
                }
            }
            _ => InputOutcome::Unhandled,
        }
    }

    /// Computes the next [`UiCommand::RequestControlMode`] command for the handoff switch.
    pub(in crate::shell) fn toggle_handoff_control_mode_command(&self) -> InputOutcome {
        let next_mode = if self.handoff_switch.waiting_for_human {
            ControlMode::HumanGui
        } else {
            match self.handoff_switch.active_mode {
                ControlMode::HumanGui => ControlMode::AutonomousAgent,
                ControlMode::AutonomousAgent
                | ControlMode::Collaborative
                | ControlMode::HeadlessGrounding => ControlMode::HumanGui,
            }
        };
        InputOutcome::Command(UiCommand::RequestControlMode { mode: next_mode })
    }
}
