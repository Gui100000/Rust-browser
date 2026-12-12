use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Active control mode in the triple-mode shared-state browser architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlMode {
    /// Interactive human browsing via native GUI.
    HumanGui,
    /// Autonomous AI agent driving via MCP/CDP.
    AutonomousAgent,
    /// Headless LLM web grounding endpoint.
    HeadlessGrounding,
    /// Shared human + AI collaborative session.
    Collaborative,
}

/// Reason why control was handed off to the human operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffReason {
    CaptchaDetected,
    TwoFactorAuth,
    PaymentConfirmation,
    CircuitBreakerTripped,
    ManualEmergencyStop,
    UserRequested,
}

/// Current state of the Human <-> AI Handoff state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HandoffState {
    /// Session is actively running in the specified [`ControlMode`].
    Active { mode: ControlMode },
    /// Session is paused awaiting human intervention under Zero-Token Sleep.
    WaitingForHuman {
        reason: HandoffReason,
        previous_mode: ControlMode,
        token_emissions_suspended: bool,
    },
}

/// State machine coordinating Human GUI, Autonomous Agent, and Headless Grounding handoffs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffController {
    state: HandoffState,
    zero_token_sleep: bool,
}

impl HandoffController {
    /// Creates a new handoff controller starting in `initial_mode`.
    #[must_use]
    pub const fn new(initial_mode: ControlMode, zero_token_sleep: bool) -> Self {
        Self {
            state: HandoffState::Active { mode: initial_mode },
            zero_token_sleep,
        }
    }

    /// Returns the current [`HandoffState`].
    #[must_use]
    pub const fn state(&self) -> HandoffState {
        self.state
    }

    /// Returns `true` when agent updates/screenshots/semantic diffs are allowed to emit.
    ///
    /// Guarantees **Zero-Token Sleep**: while in [`HandoffState::WaitingForHuman`] with
    /// `token_emissions_suspended == true`, no agent updates may be emitted.
    #[must_use]
    pub const fn can_emit_agent_updates(&self) -> bool {
        match self.state {
            HandoffState::Active {
                mode:
                    ControlMode::AutonomousAgent
                    | ControlMode::HeadlessGrounding
                    | ControlMode::Collaborative,
            } => true,
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            } => false,
            HandoffState::WaitingForHuman {
                token_emissions_suspended,
                ..
            } => !token_emissions_suspended,
        }
    }

    /// Switches directly to a target [`ControlMode`].
    pub fn switch_mode(&mut self, target: ControlMode) {
        self.state = HandoffState::Active { mode: target };
    }

    /// Transitions into [`HandoffState::WaitingForHuman`], suspending token emissions when enabled.
    pub fn request_human_intervention(&mut self, reason: HandoffReason) {
        let previous_mode = match self.state {
            HandoffState::Active { mode } => mode,
            HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
        };
        self.state = HandoffState::WaitingForHuman {
            reason,
            previous_mode,
            token_emissions_suspended: self.zero_token_sleep,
        };
    }

    /// Emergency stop shortcut ("Stop Agent / Take Control"): halts agent and hands control to human.
    pub fn emergency_stop(&mut self) {
        self.request_human_intervention(HandoffReason::ManualEmergencyStop);
    }

    /// Resumes execution after human intervention completes, either restoring the previous mode
    /// or transitioning to an explicit `override_mode`.
    pub fn resume_from_human(
        &mut self,
        override_mode: Option<ControlMode>,
    ) -> Result<ControlMode, CoreError> {
        match self.state {
            HandoffState::WaitingForHuman { previous_mode, .. } => {
                let next = override_mode.unwrap_or(previous_mode);
                self.state = HandoffState::Active { mode: next };
                Ok(next)
            }
            HandoffState::Active { .. } => Err(CoreError::InvalidTransition(
                "cannot resume_from_human when not in WaitingForHuman state".to_owned(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_enforces_zero_token_sleep_and_resumes_previous_mode() {
        let mut controller = HandoffController::new(ControlMode::AutonomousAgent, true);
        assert!(controller.can_emit_agent_updates());

        controller.request_human_intervention(HandoffReason::CaptchaDetected);
        assert_eq!(
            controller.state(),
            HandoffState::WaitingForHuman {
                reason: HandoffReason::CaptchaDetected,
                previous_mode: ControlMode::AutonomousAgent,
                token_emissions_suspended: true,
            }
        );
        assert!(!controller.can_emit_agent_updates());

        let resumed = controller
            .resume_from_human(None)
            .expect("should resume from WaitingForHuman");
        assert_eq!(resumed, ControlMode::AutonomousAgent);
        assert!(controller.can_emit_agent_updates());
    }

    #[test]
    fn emergency_stop_halts_agent_and_human_mode_disables_emissions() {
        let mut controller = HandoffController::new(ControlMode::HeadlessGrounding, true);
        controller.emergency_stop();
        assert!(!controller.can_emit_agent_updates());

        let resumed = controller
            .resume_from_human(Some(ControlMode::HumanGui))
            .expect("should transition to HumanGui");
        assert_eq!(resumed, ControlMode::HumanGui);
        assert!(!controller.can_emit_agent_updates());
    }
}
