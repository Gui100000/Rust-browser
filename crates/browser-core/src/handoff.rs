//! Triple-mode Human <-> AI handoff state machine and Zero-Token Sleep coordination.
//!
//! Coordinates transitions between [`ControlMode::HumanGui`], [`ControlMode::AutonomousAgent`],
//! [`ControlMode::HeadlessGrounding`], and [`ControlMode::Collaborative`], ensuring agent
//! emissions are unconditionally halted while in [`HandoffState::WaitingForHuman`].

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
    /// Page presented a CAPTCHA challenge requiring human completion.
    CaptchaDetected,
    /// Site requested two-factor or multi-factor authentication.
    TwoFactorAuth,
    /// Action involves a financial payment or checkout confirmation.
    PaymentConfirmation,
    /// Anti-loop circuit breaker tripped after repeated non-mutating agent actions.
    CircuitBreakerTripped,
    /// Human operator triggered the manual emergency stop ("Stop Agent / Take Control").
    ManualEmergencyStop,
    /// Human operator explicitly requested control of the session.
    UserRequested,
}

/// Explicit outcome chosen by the human operator when resolving a pending handoff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resolution", rename_all = "snake_case")]
pub enum HandoffResolution {
    /// Human operator approved the pending action or handoff.
    Approved,
    /// Human operator denied the pending action with an optional explanation.
    Denied {
        /// Optional explanation provided by the human operator.
        reason: Option<String>,
    },
    /// Human operator cancelled the pending handoff without approving or denying.
    Cancelled,
}

/// Current state of the Human <-> AI Handoff state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HandoffState {
    /// Session is actively running in the specified [`ControlMode`].
    Active {
        /// Currently active control mode.
        mode: ControlMode,
    },
    /// Session is paused awaiting human intervention under Zero-Token Sleep.
    WaitingForHuman {
        /// Reason why human intervention was requested.
        reason: HandoffReason,
        /// Active control mode before entering human intervention.
        previous_mode: ControlMode,
        /// Whether token-consuming agent emissions are suspended while waiting.
        token_emissions_suspended: bool,
    },
}

/// State machine coordinating Human GUI, Autonomous Agent, and Headless Grounding handoffs.
///
/// # Examples
///
/// ```
/// use browser_core::{ControlMode, HandoffController, HandoffReason, HandoffState};
///
/// let mut controller = HandoffController::new(ControlMode::AutonomousAgent, true);
/// assert!(controller.can_emit_agent_updates());
///
/// controller.request_human_intervention(HandoffReason::CaptchaDetected);
/// assert!(!controller.can_emit_agent_updates());
/// assert!(controller.switch_mode(ControlMode::AutonomousAgent).is_err());
///
/// let resumed = controller
///     .resume_from_human(None)
///     .expect("resuming from WaitingForHuman succeeds");
/// assert_eq!(resumed, ControlMode::AutonomousAgent);
/// assert_eq!(
///     controller.state(),
///     HandoffState::Active { mode: ControlMode::AutonomousAgent }
/// );
/// assert!(controller.can_emit_agent_updates());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffController {
    state: HandoffState,
    zero_token_sleep: bool,
    last_resolution: Option<HandoffResolution>,
}

impl HandoffController {
    /// Creates a new handoff controller starting in `initial_mode`.
    #[must_use]
    pub const fn new(initial_mode: ControlMode, zero_token_sleep: bool) -> Self {
        Self {
            state: HandoffState::Active { mode: initial_mode },
            zero_token_sleep,
            last_resolution: None,
        }
    }

    /// Returns the current [`HandoffState`].
    #[must_use]
    pub const fn state(&self) -> HandoffState {
        self.state
    }

    /// Returns the most recent [`HandoffResolution`] recorded when exiting
    /// [`HandoffState::WaitingForHuman`], if any.
    #[must_use]
    pub const fn last_resolution(&self) -> Option<&HandoffResolution> {
        self.last_resolution.as_ref()
    }

    /// Returns `true` when agent updates/screenshots/semantic diffs are allowed to emit.
    ///
    /// Unconditionally returns `false` while in [`HandoffState::WaitingForHuman`],
    /// regardless of `token_emissions_suspended` or `zero_token_sleep`.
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
            }
            | HandoffState::WaitingForHuman { .. } => false,
        }
    }

    /// Switches directly to a target [`ControlMode`] while active.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidTransition`] if the controller is currently in
    /// [`HandoffState::WaitingForHuman`]; callers must use [`Self::resume_from_human`]
    /// to exit human intervention.
    pub fn switch_mode(&mut self, target: ControlMode) -> Result<(), CoreError> {
        match self.state {
            HandoffState::Active { .. } => {
                self.state = HandoffState::Active { mode: target };
                Ok(())
            }
            HandoffState::WaitingForHuman { .. } => Err(CoreError::InvalidTransition(
                "cannot switch_mode while in WaitingForHuman state; call resume_from_human instead"
                    .to_owned(),
            )),
        }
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
    ///
    /// Always suspends token emissions regardless of `zero_token_sleep` and preserves
    /// `previous_mode` if called repeatedly while already in [`HandoffState::WaitingForHuman`].
    pub fn emergency_stop(&mut self) {
        let previous_mode = match self.state {
            HandoffState::Active { mode } => mode,
            HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
        };
        self.state = HandoffState::WaitingForHuman {
            reason: HandoffReason::ManualEmergencyStop,
            previous_mode,
            token_emissions_suspended: true,
        };
    }

    /// Resolves a pending [`HandoffState::WaitingForHuman`] intervention with an explicit
    /// [`HandoffResolution`] and transitions into `next_mode`.
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidTransition`] if the controller is not currently in
    /// [`HandoffState::WaitingForHuman`].
    pub fn resolve_from_human(
        &mut self,
        resolution: HandoffResolution,
        next_mode: ControlMode,
    ) -> Result<(), CoreError> {
        match self.state {
            HandoffState::WaitingForHuman { .. } => {
                self.last_resolution = Some(resolution);
                self.state = HandoffState::Active { mode: next_mode };
                Ok(())
            }
            HandoffState::Active { .. } => Err(CoreError::InvalidTransition(
                "cannot resolve_from_human when not in WaitingForHuman state".to_owned(),
            )),
        }
    }

    /// Resumes execution after human intervention completes, either restoring the previous mode
    /// or transitioning to an explicit `override_mode`.
    ///
    /// Delegates to [`Self::resolve_from_human`] with [`HandoffResolution::Approved`].
    ///
    /// # Errors
    /// Returns [`CoreError::InvalidTransition`] if the controller is not currently in
    /// [`HandoffState::WaitingForHuman`].
    pub fn resume_from_human(
        &mut self,
        override_mode: Option<ControlMode>,
    ) -> Result<ControlMode, CoreError> {
        match self.state {
            HandoffState::WaitingForHuman { previous_mode, .. } => {
                let next = override_mode.unwrap_or(previous_mode);
                self.resolve_from_human(HandoffResolution::Approved, next)?;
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

    #[test]
    fn emergency_stop_suspends_tokens_and_blocks_updates_when_zero_token_sleep_disabled() {
        let mut controller = HandoffController::new(ControlMode::AutonomousAgent, false);
        assert!(controller.can_emit_agent_updates());

        controller.emergency_stop();
        assert_eq!(
            controller.state(),
            HandoffState::WaitingForHuman {
                reason: HandoffReason::ManualEmergencyStop,
                previous_mode: ControlMode::AutonomousAgent,
                token_emissions_suspended: true,
            }
        );
        assert!(!controller.can_emit_agent_updates());
    }

    #[test]
    fn human_intervention_blocks_agent_updates_when_zero_token_sleep_disabled() {
        let mut controller = HandoffController::new(ControlMode::AutonomousAgent, false);
        assert!(controller.can_emit_agent_updates());

        controller.request_human_intervention(HandoffReason::PaymentConfirmation);
        assert_eq!(
            controller.state(),
            HandoffState::WaitingForHuman {
                reason: HandoffReason::PaymentConfirmation,
                previous_mode: ControlMode::AutonomousAgent,
                token_emissions_suspended: false,
            }
        );
        assert!(!controller.can_emit_agent_updates());
    }

    #[test]
    fn switch_mode_cannot_bypass_waiting_for_human_without_resume() {
        let mut controller = HandoffController::new(ControlMode::AutonomousAgent, true);
        controller.emergency_stop();

        let err = controller
            .switch_mode(ControlMode::AutonomousAgent)
            .expect_err("switch_mode must fail while in WaitingForHuman");
        assert!(matches!(err, CoreError::InvalidTransition(_)));
        assert!(!controller.can_emit_agent_updates());
        assert_eq!(
            controller.state(),
            HandoffState::WaitingForHuman {
                reason: HandoffReason::ManualEmergencyStop,
                previous_mode: ControlMode::AutonomousAgent,
                token_emissions_suspended: true,
            }
        );

        let resumed = controller
            .resume_from_human(None)
            .expect("resume_from_human should exit WaitingForHuman");
        assert_eq!(resumed, ControlMode::AutonomousAgent);
        assert!(controller.can_emit_agent_updates());

        controller
            .switch_mode(ControlMode::HumanGui)
            .expect("switch_mode should succeed while Active");
        assert_eq!(
            controller.state(),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            }
        );
        assert!(!controller.can_emit_agent_updates());
    }

    #[test]
    fn repeated_emergency_stop_preserves_previous_mode_and_blocks_updates() {
        let mut controller = HandoffController::new(ControlMode::Collaborative, false);
        controller.request_human_intervention(HandoffReason::PaymentConfirmation);
        assert!(!controller.can_emit_agent_updates());

        controller.emergency_stop();
        controller.emergency_stop();

        assert_eq!(
            controller.state(),
            HandoffState::WaitingForHuman {
                reason: HandoffReason::ManualEmergencyStop,
                previous_mode: ControlMode::Collaborative,
                token_emissions_suspended: true,
            }
        );
        assert!(!controller.can_emit_agent_updates());

        let resumed = controller
            .resume_from_human(None)
            .expect("should resume to original Collaborative mode");
        assert_eq!(resumed, ControlMode::Collaborative);
        assert!(controller.can_emit_agent_updates());
        assert_eq!(
            controller.last_resolution(),
            Some(&HandoffResolution::Approved)
        );
    }

    #[test]
    fn resolve_from_human_records_approved_denied_and_cancelled_transitions() {
        let mut controller = HandoffController::new(ControlMode::AutonomousAgent, true);
        assert_eq!(controller.last_resolution(), None);

        // Rejecting resolve while Active must fail without mutating last_resolution.
        let err = controller
            .resolve_from_human(HandoffResolution::Cancelled, ControlMode::HumanGui)
            .expect_err("resolve_from_human must fail while Active");
        assert!(matches!(err, CoreError::InvalidTransition(_)));
        assert_eq!(controller.last_resolution(), None);

        controller.request_human_intervention(HandoffReason::PaymentConfirmation);
        controller
            .resolve_from_human(
                HandoffResolution::Denied {
                    reason: Some("user declined checkout".to_owned()),
                },
                ControlMode::HumanGui,
            )
            .expect("denied resolution should transition to HumanGui");
        assert_eq!(
            controller.state(),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            }
        );
        assert!(!controller.can_emit_agent_updates());
        assert_eq!(
            controller.last_resolution(),
            Some(&HandoffResolution::Denied {
                reason: Some("user declined checkout".to_owned()),
            })
        );

        controller.request_human_intervention(HandoffReason::TwoFactorAuth);
        controller
            .resolve_from_human(HandoffResolution::Cancelled, ControlMode::HumanGui)
            .expect("cancelled resolution should succeed");
        assert_eq!(
            controller.last_resolution(),
            Some(&HandoffResolution::Cancelled)
        );
    }
}
