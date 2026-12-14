//! UI view model for the Human <-> AI Handoff switch and Emergency Stop indicator.

use browser_core::{ControlMode, HandoffReason, HandoffState, default_ui_language};
use serde::{Deserialize, Serialize};

use crate::accessibility::StatusAnnouncement;

/// UI view model for the Human <-> AI Handoff switch and Emergency Stop control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffSwitchState {
    /// Current or pre-pause [`ControlMode`] displayed by the mode switch.
    pub active_mode: ControlMode,
    /// Whether autonomous execution is paused awaiting human intervention.
    pub waiting_for_human: bool,
    /// Reason for the active human-intervention pause, if [`Self::waiting_for_human`] is `true`.
    pub waiting_reason: Option<HandoffReason>,
    /// Whether Zero-Token Sleep has suspended outbound agent updates.
    pub zero_token_sleep_active: bool,
    /// Whether the Emergency Stop control is armed (true whenever an agent/collaborative mode is active).
    pub emergency_stop_armed: bool,
    /// Human-readable status badge text rendered in browser chrome.
    pub status_badge: String,
    /// Live-region status or alert announcement emitted for screen readers on mode transitions.
    #[serde(default)]
    pub announcement: StatusAnnouncement,
    /// BCP 47 language tag for the handoff switch badge and announcement (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl HandoffSwitchState {
    /// Derives the UI switch state from a core [`HandoffState`] with an initial sequence ID of `1`.
    #[must_use]
    pub fn from_handoff_state(state: HandoffState) -> Self {
        Self::from_handoff_state_with_sequence(state, 1)
    }

    /// Derives the UI switch state from a core [`HandoffState`] with a monotonic `sequence` ID.
    ///
    /// Maps routine mode switches to a [`crate::AccessibleRole::Status`] /
    /// [`crate::LivePoliteness::Polite`] announcement (WCAG 2.2 SC 4.1.3 / ARIA22),
    /// and maps [`HandoffReason::ManualEmergencyStop`] and
    /// [`HandoffReason::CircuitBreakerTripped`] to [`crate::AccessibleRole::Alert`] /
    /// [`crate::LivePoliteness::Assertive`] (WCAG 2.2 SC 4.1.3 / ARIA19).
    #[must_use]
    pub fn from_handoff_state_with_sequence(state: HandoffState, sequence: u64) -> Self {
        Self::from_handoff_state_with_sequence_and_lang(state, sequence, default_ui_language())
    }

    /// Derives the UI switch state from a core [`HandoffState`] with a monotonic `sequence` ID
    /// and explicit BCP 47 `lang` tag applied to both the switch model and its announcement.
    #[must_use]
    pub fn from_handoff_state_with_sequence_and_lang(
        state: HandoffState,
        sequence: u64,
        lang: impl Into<String>,
    ) -> Self {
        let lang = lang.into();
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
                    announcement: StatusAnnouncement::polite(
                        format!("Control mode changed to {badge}"),
                        sequence,
                    )
                    .with_lang(lang.clone()),
                    lang,
                }
            }
            HandoffState::WaitingForHuman {
                reason,
                previous_mode,
                token_emissions_suspended,
            } => {
                let announcement = match reason {
                    HandoffReason::ManualEmergencyStop => StatusAnnouncement::assertive(
                        "Emergency stop activated. Agent halted and Zero-Token Sleep enabled.",
                        sequence,
                    ),
                    HandoffReason::CircuitBreakerTripped => StatusAnnouncement::assertive(
                        "Anti-loop circuit breaker tripped. Agent paused waiting for human review.",
                        sequence,
                    ),
                    HandoffReason::CaptchaDetected => StatusAnnouncement::polite(
                        "Waiting for human: CAPTCHA verification required.",
                        sequence,
                    ),
                    HandoffReason::TwoFactorAuth => StatusAnnouncement::polite(
                        "Waiting for human: two-factor authentication required.",
                        sequence,
                    ),
                    HandoffReason::PaymentConfirmation => StatusAnnouncement::polite(
                        "Waiting for human: payment confirmation required.",
                        sequence,
                    ),
                    HandoffReason::UserRequested => StatusAnnouncement::polite(
                        "Waiting for human intervention as requested.",
                        sequence,
                    ),
                }
                .with_lang(lang.clone());

                Self {
                    active_mode: previous_mode,
                    waiting_for_human: true,
                    waiting_reason: Some(reason),
                    zero_token_sleep_active: token_emissions_suspended,
                    emergency_stop_armed: false,
                    status_badge: "Waiting for Human (Zero-Token Sleep)".to_owned(),
                    announcement,
                    lang,
                }
            }
        }
    }

    /// Returns this switch state with its BCP 47 `lang` tag (and announcement `lang`) updated.
    #[must_use]
    pub fn with_lang(mut self, lang: impl Into<String>) -> Self {
        self.set_lang(lang);
        self
    }

    /// Updates the BCP 47 `lang` tag on both the handoff switch and its live announcement.
    pub fn set_lang(&mut self, lang: impl Into<String>) {
        let lang = lang.into();
        self.announcement.lang.clone_from(&lang);
        self.lang = lang;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accessibility::{AccessibleRole, LivePoliteness};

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
        assert_eq!(waiting.announcement.role, AccessibleRole::Status);
        assert_eq!(waiting.announcement.politeness, LivePoliteness::Polite);

        let agent = HandoffSwitchState::from_handoff_state(HandoffState::Active {
            mode: ControlMode::AutonomousAgent,
        });
        assert!(agent.emergency_stop_armed);
        assert_eq!(agent.status_badge, "AI Agent Mode");
        assert_eq!(agent.announcement.role, AccessibleRole::Status);
        assert_eq!(agent.announcement.politeness, LivePoliteness::Polite);
    }

    #[test]
    fn emits_assertive_alert_for_emergency_stop_and_circuit_breaker() {
        let emergency = HandoffSwitchState::from_handoff_state_with_sequence(
            HandoffState::WaitingForHuman {
                reason: HandoffReason::ManualEmergencyStop,
                previous_mode: ControlMode::AutonomousAgent,
                token_emissions_suspended: true,
            },
            2,
        );
        assert_eq!(emergency.announcement.role, AccessibleRole::Alert);
        assert_eq!(emergency.announcement.politeness, LivePoliteness::Assertive);
        assert_eq!(emergency.announcement.sequence, 2);

        let breaker = HandoffSwitchState::from_handoff_state_with_sequence(
            HandoffState::WaitingForHuman {
                reason: HandoffReason::CircuitBreakerTripped,
                previous_mode: ControlMode::AutonomousAgent,
                token_emissions_suspended: true,
            },
            3,
        );
        assert_eq!(breaker.announcement.role, AccessibleRole::Alert);
        assert_eq!(breaker.announcement.politeness, LivePoliteness::Assertive);
        assert_eq!(breaker.announcement.sequence, 3);
    }
}
