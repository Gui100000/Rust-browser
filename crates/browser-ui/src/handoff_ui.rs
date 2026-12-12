use browser_core::{ControlMode, HandoffReason, HandoffState};
use serde::{Deserialize, Serialize};

/// UI view model for the Human <-> AI Handoff switch and Emergency Stop control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffSwitchState {
    pub active_mode: ControlMode,
    pub waiting_for_human: bool,
    pub waiting_reason: Option<HandoffReason>,
    pub zero_token_sleep_active: bool,
    pub emergency_stop_armed: bool,
    pub status_badge: String,
}

impl HandoffSwitchState {
    /// Derives the UI switch state from a core [`HandoffState`].
    #[must_use]
    pub fn from_handoff_state(state: HandoffState) -> Self {
        match state {
            HandoffState::Active { mode } => {
                let badge = match mode {
                    ControlMode::HumanGui => "Human Mode",
                    ControlMode::AutonomousAgent => "AI Agent Mode",
                    ControlMode::HeadlessGrounding => "Headless Grounding",
                    ControlMode::Collaborative => "Collaborative Mode",
                };
                Self {
                    active_mode: mode,
                    waiting_for_human: false,
                    waiting_reason: None,
                    zero_token_sleep_active: false,
                    emergency_stop_armed: !matches!(mode, ControlMode::HumanGui),
                    status_badge: badge.to_owned(),
                }
            }
            HandoffState::WaitingForHuman {
                reason,
                previous_mode,
                token_emissions_suspended,
            } => Self {
                active_mode: previous_mode,
                waiting_for_human: true,
                waiting_reason: Some(reason),
                zero_token_sleep_active: token_emissions_suspended,
                emergency_stop_armed: false,
                status_badge: "Waiting for Human (Zero-Token Sleep)".to_owned(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_handoff_state_to_ui_switch_model() {
        let waiting = HandoffSwitchState::from_handoff_state(HandoffState::WaitingForHuman {
            reason: HandoffReason::TwoFactorAuth,
            previous_mode: ControlMode::AutonomousAgent,
            token_emissions_suspended: true,
        });
        assert!(waiting.waiting_for_human);
        assert!(waiting.zero_token_sleep_active);
        assert!(!waiting.emergency_stop_armed);

        let agent = HandoffSwitchState::from_handoff_state(HandoffState::Active {
            mode: ControlMode::AutonomousAgent,
        });
        assert!(agent.emergency_stop_armed);
        assert_eq!(agent.status_badge, "AI Agent Mode");
    }
}
