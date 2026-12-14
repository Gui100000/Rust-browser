//! Represents blocking confirmation dialogs for both
//! [`browser_core::TaintDecision::RequireHumanApproval`] and [`browser_core::HandoffReason`]
//! human-intervention gates with keyboard-activatable options, a safe default focus target,
//! assertive announcements, and safe Escape dismissal.

use browser_core::{HandoffReason, TaintDecision};
use serde::{Deserialize, Serialize};

use crate::accessibility::{AccessibleRole, StatusAnnouncement};

/// Origin of a [`SafetyPromptModel`] confirmation dialog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum SafetyPromptSource {
    /// Triggered by a taint-firewall approval requirement.
    TaintApproval {
        /// Policy reason explaining why human approval is required.
        reason: String,
        /// Optional untrusted data provenance label (e.g., `"dom:form#checkout"`).
        provenance: Option<String>,
    },
    /// Triggered by a Human <-> AI handoff pause (`WaitingForHuman`).
    HandoffIntervention {
        /// Underlying [`HandoffReason`] that initiated the pause.
        reason: HandoffReason,
    },
}

/// Semantic action taken when the user activates an option in a [`SafetyPromptModel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyPromptActionKind {
    /// Explicitly approves the gated taint-firewall action.
    Approve,
    /// Denies the gated taint-firewall action (default safe option).
    Deny,
    /// Resumes autonomous agent execution after human review.
    ResumeAgent,
    /// Transfers control to the human operator (default safe option for handoff pauses).
    TakeManualControl,
    /// Dismisses the dialog without approving or resuming.
    Dismiss,
}

/// Keyboard-activatable button option within a [`SafetyPromptModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyPromptAction {
    /// Visible and accessible button label.
    pub label: String,
    /// Semantic role of the control (typically [`AccessibleRole::Button`]).
    pub role: AccessibleRole,
    /// Semantic outcome emitted when the user activates this option.
    pub kind: SafetyPromptActionKind,
    /// Whether this option represents the fail-safe default choice.
    pub is_default_safe: bool,
}

/// Toolkit-agnostic modal confirmation prompt (WCAG 2.2 SC 2.1.1, SC 2.1.2, SC 4.1.2, SC 4.1.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyPromptModel {
    /// Semantic dialog role (typically [`AccessibleRole::AlertDialog`]).
    pub role: AccessibleRole,
    /// Concise dialog heading announced to screen readers.
    pub title: String,
    /// Detailed explanation of the paused action and operator choices.
    pub description: String,
    /// Combined reason and provenance summary shown to the operator.
    pub provenance_or_reason: String,
    /// Structured origin of the confirmation prompt.
    pub source: SafetyPromptSource,
    /// Ordered list of keyboard-activatable action buttons.
    pub actions: Vec<SafetyPromptAction>,
    /// Zero-based index into [`Self::actions`] currently holding keyboard focus.
    pub focused_action_index: usize,
    /// Assertive live-region announcement emitted when the dialog opens.
    pub announcement: StatusAnnouncement,
}

impl SafetyPromptModel {
    /// Builds a [`SafetyPromptModel`] from a [`TaintDecision::RequireHumanApproval`].
    ///
    /// Returns `None` for [`TaintDecision::Allow`] or [`TaintDecision::Deny`].
    #[must_use]
    pub fn from_taint_decision(
        decision: &TaintDecision,
        provenance: impl Into<String>,
    ) -> Option<Self> {
        let TaintDecision::RequireHumanApproval { reason } = decision else {
            return None;
        };

        let provenance = provenance.into();
        let provenance_or_reason = if provenance.trim().is_empty() {
            reason.clone()
        } else {
            format!("{reason} (provenance: {provenance})")
        };

        let actions = vec![
            SafetyPromptAction {
                label: "Deny Action".to_owned(),
                role: AccessibleRole::Button,
                kind: SafetyPromptActionKind::Deny,
                is_default_safe: true,
            },
            SafetyPromptAction {
                label: "Approve Action".to_owned(),
                role: AccessibleRole::Button,
                kind: SafetyPromptActionKind::Approve,
                is_default_safe: false,
            },
        ];

        Some(Self {
            role: AccessibleRole::AlertDialog,
            title: "Human approval required".to_owned(),
            description: "The taint firewall paused a sensitive action initiated from untrusted data. Review the provenance before approving or denying.".to_owned(),
            provenance_or_reason: provenance_or_reason.clone(),
            source: SafetyPromptSource::TaintApproval {
                reason: reason.clone(),
                provenance: if provenance.trim().is_empty() {
                    None
                } else {
                    Some(provenance)
                },
            },
            actions,
            focused_action_index: 0,
            announcement: StatusAnnouncement::assertive(
                format!("Human approval required: {provenance_or_reason}"),
                1,
            ),
        })
    }

    /// Builds a [`SafetyPromptModel`] for a [`HandoffReason`] pause (`WaitingForHuman`).
    #[must_use]
    pub fn from_handoff_reason(reason: HandoffReason) -> Self {
        let (title, description, reason_text) = match reason {
            HandoffReason::CircuitBreakerTripped => (
                "Agent paused by circuit breaker",
                "The 3-action anti-loop circuit breaker halted autonomous execution. Take manual control or resume the agent.",
                "Circuit breaker tripped after repeated identical DOM states.",
            ),
            HandoffReason::ManualEmergencyStop => (
                "Emergency stop activated",
                "Autonomous agent execution was halted immediately under Zero-Token Sleep. Take manual control or resume when ready.",
                "Manual emergency stop triggered by operator.",
            ),
            HandoffReason::CaptchaDetected => (
                "CAPTCHA verification required",
                "The agent paused for human CAPTCHA verification under Zero-Token Sleep.",
                "CAPTCHA detected on active page.",
            ),
            HandoffReason::TwoFactorAuth => (
                "Two-factor authentication required",
                "The agent paused so you can complete two-factor authentication securely.",
                "Two-factor authentication challenge encountered.",
            ),
            HandoffReason::PaymentConfirmation => (
                "Payment confirmation required",
                "The agent paused before a payment or financial confirmation step.",
                "Payment confirmation requires explicit human approval.",
            ),
            HandoffReason::UserRequested => (
                "Human handoff requested",
                "Control was handed over to you. Take manual control or resume the agent.",
                "User requested manual intervention.",
            ),
        };

        let actions = vec![
            SafetyPromptAction {
                label: "Take Manual Control".to_owned(),
                role: AccessibleRole::Button,
                kind: SafetyPromptActionKind::TakeManualControl,
                is_default_safe: true,
            },
            SafetyPromptAction {
                label: "Resume Agent".to_owned(),
                role: AccessibleRole::Button,
                kind: SafetyPromptActionKind::ResumeAgent,
                is_default_safe: false,
            },
        ];

        Self {
            role: AccessibleRole::AlertDialog,
            title: title.to_owned(),
            description: description.to_owned(),
            provenance_or_reason: reason_text.to_owned(),
            source: SafetyPromptSource::HandoffIntervention { reason },
            actions,
            focused_action_index: 0,
            announcement: StatusAnnouncement::assertive(format!("{title}: {reason_text}"), 1),
        }
    }

    /// Moves keyboard focus to the next action button, wrapping within the dialog.
    pub fn focus_next_action(&mut self) {
        if !self.actions.is_empty() {
            self.focused_action_index = (self.focused_action_index + 1) % self.actions.len();
        }
    }

    /// Moves keyboard focus to the previous action button, wrapping within the dialog.
    pub fn focus_previous_action(&mut self) {
        if !self.actions.is_empty() {
            self.focused_action_index = if self.focused_action_index == 0 {
                self.actions.len() - 1
            } else {
                self.focused_action_index - 1
            };
        }
    }

    /// Returns the currently focused action button, if any.
    #[must_use]
    pub fn focused_action(&self) -> Option<&SafetyPromptAction> {
        self.actions.get(self.focused_action_index)
    }

    /// Returns the default safe action option (such as `Deny` or `Take Manual Control`).
    #[must_use]
    pub fn default_safe_action(&self) -> Option<&SafetyPromptAction> {
        self.actions.iter().find(|action| action.is_default_safe)
    }
}
