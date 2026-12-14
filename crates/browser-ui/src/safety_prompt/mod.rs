//! Represents blocking confirmation dialogs for both
//! [`browser_core::TaintDecision::RequireHumanApproval`] and [`browser_core::HandoffReason`]
//! human-intervention gates with keyboard-activatable options, bidirectional 1,000-char
//! authorization messages, a safe default focus target, assertive announcements, and safe
//! Escape dismissal.

#[cfg(test)]
mod tests;

use browser_core::{
    ActionRiskLevel, AuthorizationRiskAssessment, CoreError, DeviceFormFactor, GrantDuration,
    HandoffReason, HumanAuthorizationDecision, HumanAuthorizationResponse, MAX_AUTH_MESSAGE_CHARS,
    PreAuthorizationDecision, TaintDecision, TrustLevel, default_ui_language,
    sanitize_auth_message, sanitize_optional_auth_message,
};
use serde::{Deserialize, Serialize};

use crate::accessibility::{AccessibleRole, StatusAnnouncement};
use crate::layout::{Rect, ResponsiveLayout};

/// Granular human pre-authorization decision emitted when resolving an authorization prompt.
///
/// Maps cleanly onto [`browser_core::GrantDuration`] and
/// [`browser_core::HumanAuthorizationDecision`] while keeping [`crate::SafetyPromptActionKind`]
/// backwards-compatible for downstream consumers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PreAuthDecisionCommand {
    /// Fail-closed denial of the proposed action (default safe choice).
    Deny,
    /// Permits the matching action exactly once.
    AllowOnce,
    /// Permits the matching action up to the specified count (`>= 1` when minted).
    AllowTimes(u32),
    /// Permits the matching action for the remainder of the active browser session.
    AllowForSession,
    /// Permits the matching action permanently until explicitly revoked by the operator.
    AllowPermanently,
}

impl PreAuthDecisionCommand {
    /// Converts this human decision into a [`browser_core::GrantDuration`], returning `None` for
    /// [`Self::Deny`].
    #[must_use]
    pub fn to_grant_duration(self, session_id: impl Into<String>) -> Option<GrantDuration> {
        match self {
            Self::Deny => None,
            Self::AllowOnce => Some(GrantDuration::AllowOnce),
            Self::AllowTimes(count) => Some(GrantDuration::AllowTimes {
                remaining: count.max(1),
            }),
            Self::AllowForSession => Some(GrantDuration::AllowForSession {
                session_id: session_id.into(),
            }),
            Self::AllowPermanently => Some(GrantDuration::AllowPermanently),
        }
    }

    /// Converts this UI decision command into a [`browser_core::HumanAuthorizationDecision`].
    #[must_use]
    pub fn to_human_authorization_decision(
        self,
        session_id: impl Into<String>,
    ) -> HumanAuthorizationDecision {
        match self {
            Self::Deny => HumanAuthorizationDecision::Deny,
            Self::AllowOnce => HumanAuthorizationDecision::AllowOnce,
            Self::AllowTimes(count) => HumanAuthorizationDecision::AllowTimes {
                remaining: count.max(1),
            },
            Self::AllowForSession => HumanAuthorizationDecision::AllowForSession {
                session_id: session_id.into(),
            },
            Self::AllowPermanently => HumanAuthorizationDecision::AllowPermanently,
        }
    }

    /// Converts this UI decision command and an optional **Human -> Agent** message (up to
    /// [`MAX_AUTH_MESSAGE_CHARS`] chars) into a validated [`HumanAuthorizationResponse`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `human_message` exceeds
    /// [`MAX_AUTH_MESSAGE_CHARS`] characters after sanitization or if the decision fails
    /// core validation (for example, empty `session_id` for `AllowForSession`).
    pub fn to_human_authorization_response(
        self,
        session_id: impl Into<String>,
        human_message: Option<&str>,
    ) -> Result<HumanAuthorizationResponse, CoreError> {
        HumanAuthorizationResponse::with_optional_message(
            self.to_human_authorization_decision(session_id),
            human_message,
        )
    }

    /// Pairs this decision with an optional sanitized **Human -> Agent** message (up to
    /// [`MAX_AUTH_MESSAGE_CHARS`] chars).
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `human_message` exceeds
    /// [`MAX_AUTH_MESSAGE_CHARS`] characters after sanitization.
    pub fn with_human_message(
        self,
        human_message: Option<&str>,
    ) -> Result<PreAuthDecisionWithMessage, CoreError> {
        PreAuthDecisionWithMessage::new(self, human_message)
    }
}

/// Granular human pre-authorization decision paired with an optional sanitized
/// **Human -> Agent** message (up to [`MAX_AUTH_MESSAGE_CHARS`] chars).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PreAuthDecisionWithMessage {
    /// Granular pre-authorization decision (`Deny`, `AllowOnce`, `AllowTimes(n)`,
    /// `AllowForSession`, or `AllowPermanently`).
    pub decision: PreAuthDecisionCommand,
    /// Optional validated & sanitized Human -> Agent message (up to 1,000 chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_message: Option<String>,
}

impl PreAuthDecisionWithMessage {
    /// Constructs a validated [`PreAuthDecisionWithMessage`], sanitizing `human_message` via
    /// [`browser_core::sanitize_optional_auth_message`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `human_message` exceeds
    /// [`MAX_AUTH_MESSAGE_CHARS`] characters after sanitization.
    pub fn new(
        decision: PreAuthDecisionCommand,
        human_message: Option<&str>,
    ) -> Result<Self, CoreError> {
        let sanitized = sanitize_optional_auth_message(human_message)?;
        Ok(Self {
            decision,
            human_message: sanitized,
        })
    }

    /// Constructs a validated [`PreAuthDecisionWithMessage`] from an editable text-field draft,
    /// treating an empty draft (or one that becomes empty after sanitization) as `None`.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `draft` exceeds [`MAX_AUTH_MESSAGE_CHARS`]
    /// characters after sanitization.
    pub fn from_draft(decision: PreAuthDecisionCommand, draft: &str) -> Result<Self, CoreError> {
        if draft.is_empty() {
            return Ok(Self {
                decision,
                human_message: None,
            });
        }
        let sanitized = sanitize_optional_auth_message(Some(draft))?;
        let human_message = sanitized.filter(|msg| !msg.is_empty());
        Ok(Self {
            decision,
            human_message,
        })
    }

    /// Converts this UI payload into a validated [`browser_core::HumanAuthorizationResponse`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if the underlying decision or message fails validation.
    pub fn to_human_authorization_response(
        &self,
        session_id: impl Into<String>,
    ) -> Result<HumanAuthorizationResponse, CoreError> {
        self.decision
            .to_human_authorization_response(session_id, self.human_message.as_deref())
    }

    /// Converts this decision into a [`browser_core::GrantDuration`], returning `None` for
    /// [`PreAuthDecisionCommand::Deny`].
    #[must_use]
    pub fn to_grant_duration(&self, session_id: impl Into<String>) -> Option<GrantDuration> {
        self.decision.to_grant_duration(session_id)
    }
}

/// Risk and trust metadata surfaced inside a granular pre-authorization [`SafetyPromptModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreAuthRiskDetails {
    /// Discrete risk tier from [`browser_core::authorization::ActionRiskLevel`].
    pub risk_level: ActionRiskLevel,
    /// Deterministic numeric risk score (`0..=100`).
    pub risk_score: u8,
    /// Complementary trust score (`0..=100`, where higher means more trusted).
    pub trust_score: u8,
    /// Provenance [`TrustLevel`] of the entity initiating the action.
    pub source_trust: TrustLevel,
    /// Target origin or domain of the proposed action.
    pub origin: String,
    /// Canonical action kind (e.g., `"form.submit"` or `"oauth.token_exchange"`).
    pub action_kind: String,
    /// Human-readable summary of the proposed action.
    pub action_summary: String,
    /// Optional taint provenance source label (e.g., `"dom:form#checkout"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint_source: Option<String>,
    /// Deterministic scoring factors explaining the assessed risk level.
    #[serde(default)]
    pub risk_reasons: Vec<String>,
    /// Default count offered by the `Allow N Times` button.
    #[serde(default = "default_allow_times_count")]
    pub default_allow_times_count: u32,
}

const fn default_allow_times_count() -> u32 {
    5
}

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
    /// Triggered by a granular [`browser_core::PreAuthorizationDecision::RequiresHumanApproval`].
    PreAuthorization {
        /// Deterministic risk and trust assessment for the proposed action.
        assessment: AuthorizationRiskAssessment,
        /// Human-readable summary of the proposed action.
        action_summary: String,
        /// Optional taint provenance source label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        taint_source: Option<String>,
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
    /// Optional granular pre-authorization decision associated with this button.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_auth_decision: Option<PreAuthDecisionCommand>,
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
    /// BCP 47 language tag for the dialog content and announcement (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
    /// Optional granular risk/trust details when constructed for pre-authorization prompts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_auth_details: Option<PreAuthRiskDetails>,
    /// Optional sanitized **Agent -> Human** message (up to [`MAX_AUTH_MESSAGE_CHARS`] chars)
    /// explaining context or proposed alternatives if denied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_message: Option<String>,
    /// Editable **Human -> Agent** message draft (validated/sanitized up to
    /// [`MAX_AUTH_MESSAGE_CHARS`] chars when submitted).
    #[serde(default)]
    pub human_message_draft: String,
}

/// Deterministic screen-space bounds for an active [`SafetyPromptModel`] modal dialog
/// and its ordered action buttons.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SafetyPromptLayout {
    /// Outer bounding rectangle of the modal dialog (bottom sheet on phone, centered modal on tablet/desktop).
    pub dialog_rect: Rect,
    /// Per-action button hit-test rectangles corresponding 1:1 with [`SafetyPromptModel::actions`].
    pub action_rects: Vec<Rect>,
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
                pre_auth_decision: Some(PreAuthDecisionCommand::Deny),
            },
            SafetyPromptAction {
                label: "Approve Action".to_owned(),
                role: AccessibleRole::Button,
                kind: SafetyPromptActionKind::Approve,
                is_default_safe: false,
                pre_auth_decision: Some(PreAuthDecisionCommand::AllowOnce),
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
            lang: default_ui_language(),
            pre_auth_details: None,
            agent_message: None,
            human_message_draft: String::new(),
        })
    }

    /// Builds a granular pre-authorization [`SafetyPromptModel`] surfacing
    /// [`browser_core::authorization`] risk/trust details and all five human choices:
    /// `Deny`, `AllowOnce`, `AllowTimes(count)`, `AllowForSession`, and `AllowPermanently`.
    #[must_use]
    pub fn from_pre_authorization(
        assessment: &AuthorizationRiskAssessment,
        action_summary: impl Into<String>,
        taint_source: Option<String>,
        allow_times_count: u32,
    ) -> Self {
        let count = allow_times_count.max(1);
        let action_summary = action_summary.into();
        let taint_source = taint_source.filter(|s| !s.trim().is_empty());
        let trust_score = 100_u8.saturating_sub(assessment.score);
        let taint_suffix = taint_source
            .as_deref()
            .map_or_else(String::new, |src| format!(" | taint: {src}"));
        let provenance_or_reason = format!(
            "Risk: {} ({}/100, trust {}/100) | origin: {} | action: {}{}",
            assessment.level,
            assessment.score,
            trust_score,
            assessment.origin,
            assessment.action_kind,
            taint_suffix,
        );

        let actions = vec![
            SafetyPromptAction {
                label: "Deny".to_owned(),
                role: AccessibleRole::Button,
                kind: SafetyPromptActionKind::Deny,
                is_default_safe: true,
                pre_auth_decision: Some(PreAuthDecisionCommand::Deny),
            },
            SafetyPromptAction {
                label: "Allow Once".to_owned(),
                role: AccessibleRole::Button,
                kind: SafetyPromptActionKind::Approve,
                is_default_safe: false,
                pre_auth_decision: Some(PreAuthDecisionCommand::AllowOnce),
            },
            SafetyPromptAction {
                label: format!("Allow {count} Times"),
                role: AccessibleRole::Button,
                kind: SafetyPromptActionKind::Approve,
                is_default_safe: false,
                pre_auth_decision: Some(PreAuthDecisionCommand::AllowTimes(count)),
            },
            SafetyPromptAction {
                label: "Allow for Session".to_owned(),
                role: AccessibleRole::Button,
                kind: SafetyPromptActionKind::Approve,
                is_default_safe: false,
                pre_auth_decision: Some(PreAuthDecisionCommand::AllowForSession),
            },
            SafetyPromptAction {
                label: "Allow Permanently".to_owned(),
                role: AccessibleRole::Button,
                kind: SafetyPromptActionKind::Approve,
                is_default_safe: false,
                pre_auth_decision: Some(PreAuthDecisionCommand::AllowPermanently),
            },
        ];

        let title = format!(
            "Authorize {} action ({} risk)",
            assessment.action_kind, assessment.level
        );
        let description = if action_summary.trim().is_empty() {
            format!(
                "Review risk and trust details for '{}' on '{}' before choosing a grant scope.",
                assessment.action_kind, assessment.origin
            )
        } else {
            action_summary.clone()
        };

        let details = PreAuthRiskDetails {
            risk_level: assessment.level,
            risk_score: assessment.score,
            trust_score,
            source_trust: assessment.source_trust,
            origin: assessment.origin.clone(),
            action_kind: assessment.action_kind.clone(),
            action_summary: action_summary.clone(),
            taint_source: taint_source.clone(),
            risk_reasons: assessment.reasons.clone(),
            default_allow_times_count: count,
        };

        Self {
            role: AccessibleRole::AlertDialog,
            title: title.clone(),
            description,
            provenance_or_reason: provenance_or_reason.clone(),
            source: SafetyPromptSource::PreAuthorization {
                assessment: assessment.clone(),
                action_summary,
                taint_source,
            },
            actions,
            focused_action_index: 0,
            announcement: StatusAnnouncement::assertive(
                format!("{title}: {provenance_or_reason}"),
                1,
            ),
            lang: default_ui_language(),
            pre_auth_details: Some(details),
            agent_message: None,
            human_message_draft: String::new(),
        }
    }

    /// Builds a granular pre-authorization [`SafetyPromptModel`] with an optional validated
    /// **Agent -> Human** message (up to [`MAX_AUTH_MESSAGE_CHARS`] chars).
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `agent_message` exceeds
    /// [`MAX_AUTH_MESSAGE_CHARS`] characters after sanitization.
    pub fn from_pre_authorization_with_agent_message(
        assessment: &AuthorizationRiskAssessment,
        action_summary: impl Into<String>,
        taint_source: Option<String>,
        allow_times_count: u32,
        agent_message: Option<&str>,
    ) -> Result<Self, CoreError> {
        let mut model = Self::from_pre_authorization(
            assessment,
            action_summary,
            taint_source,
            allow_times_count,
        );
        model.set_agent_message(agent_message)?;
        Ok(model)
    }

    /// Builds a granular pre-authorization [`SafetyPromptModel`] from a
    /// [`PreAuthorizationDecision::RequiresHumanApproval`], returning `None` for
    /// [`PreAuthorizationDecision::Allowed`] or [`PreAuthorizationDecision::Denied`].
    #[must_use]
    pub fn from_pre_authorization_decision(
        decision: &PreAuthorizationDecision,
        action_summary: impl Into<String>,
        taint_source: Option<String>,
        allow_times_count: u32,
    ) -> Option<Self> {
        let PreAuthorizationDecision::RequiresHumanApproval { assessment } = decision else {
            return None;
        };
        Some(Self::from_pre_authorization(
            assessment,
            action_summary,
            taint_source,
            allow_times_count,
        ))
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
                pre_auth_decision: None,
            },
            SafetyPromptAction {
                label: "Resume Agent".to_owned(),
                role: AccessibleRole::Button,
                kind: SafetyPromptActionKind::ResumeAgent,
                is_default_safe: false,
                pre_auth_decision: None,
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
            lang: default_ui_language(),
            pre_auth_details: None,
            agent_message: None,
            human_message_draft: String::new(),
        }
    }

    /// Attaches a sanitized **Agent -> Human** message (up to [`MAX_AUTH_MESSAGE_CHARS`] chars)
    /// to this prompt.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `message` exceeds [`MAX_AUTH_MESSAGE_CHARS`]
    /// characters after sanitization.
    pub fn with_agent_message(mut self, message: impl AsRef<str>) -> Result<Self, CoreError> {
        self.set_agent_message(Some(message.as_ref()))?;
        Ok(self)
    }

    /// Sets or clears the sanitized **Agent -> Human** message on this prompt.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `message` exceeds [`MAX_AUTH_MESSAGE_CHARS`]
    /// characters after sanitization.
    pub fn set_agent_message(&mut self, message: Option<&str>) -> Result<(), CoreError> {
        let sanitized = sanitize_optional_auth_message(message)?;
        self.agent_message = sanitized.filter(|msg| !msg.is_empty());
        Ok(())
    }

    /// Strictly validates and sets the **Human -> Agent** message draft via
    /// [`browser_core::sanitize_auth_message`], returning the remaining character budget.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `draft` exceeds [`MAX_AUTH_MESSAGE_CHARS`]
    /// characters after sanitization, leaving the existing draft unchanged.
    pub fn set_human_message_draft(&mut self, draft: impl AsRef<str>) -> Result<usize, CoreError> {
        let sanitized = sanitize_auth_message(draft.as_ref())?;
        let remaining = MAX_AUTH_MESSAGE_CHARS.saturating_sub(sanitized.chars().count());
        self.human_message_draft = sanitized;
        Ok(remaining)
    }

    /// Updates the live editable **Human -> Agent** draft without rejecting over-limit input,
    /// allowing interactive text boxes to display an inline character counter and validation error.
    pub fn update_human_message_draft_unvalidated(&mut self, draft: impl Into<String>) {
        self.human_message_draft = draft.into();
    }

    /// Returns the number of Unicode scalar characters in [`Self::human_message_draft`] after
    /// stripping invisible control/bidi characters.
    #[must_use]
    pub fn human_message_char_count(&self) -> usize {
        self.human_message_draft
            .chars()
            .filter(|ch| !ch.is_control() && !is_bidi_or_zero_width(*ch))
            .count()
    }

    /// Returns the remaining character budget out of [`MAX_AUTH_MESSAGE_CHARS`] (`0` if at or
    /// over the 1,000-char limit).
    #[must_use]
    pub fn human_message_remaining_chars(&self) -> usize {
        MAX_AUTH_MESSAGE_CHARS.saturating_sub(self.human_message_char_count())
    }

    /// Returns `true` when [`Self::human_message_draft`] exceeds [`MAX_AUTH_MESSAGE_CHARS`].
    #[must_use]
    pub fn is_human_message_over_limit(&self) -> bool {
        self.human_message_char_count() > MAX_AUTH_MESSAGE_CHARS
    }

    /// Returns a human-readable remaining character counter label for UI and screen readers.
    #[must_use]
    pub fn human_message_counter_label(&self) -> String {
        let count = self.human_message_char_count();
        if count > MAX_AUTH_MESSAGE_CHARS {
            let over = count.saturating_sub(MAX_AUTH_MESSAGE_CHARS);
            format!("Over limit by {over} chars ({count} / {MAX_AUTH_MESSAGE_CHARS} max)")
        } else {
            let remaining = MAX_AUTH_MESSAGE_CHARS.saturating_sub(count);
            format!("{remaining} / {MAX_AUTH_MESSAGE_CHARS} chars remaining")
        }
    }

    /// Validates and sanitizes [`Self::human_message_draft`] via
    /// [`browser_core::sanitize_optional_auth_message`], returning `Ok(None)` when empty.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if the draft exceeds [`MAX_AUTH_MESSAGE_CHARS`] chars.
    pub fn validated_human_message(&self) -> Result<Option<String>, CoreError> {
        if self.human_message_draft.is_empty() {
            return Ok(None);
        }
        let sanitized = sanitize_optional_auth_message(Some(&self.human_message_draft))?;
        Ok(sanitized.filter(|msg| !msg.is_empty()))
    }

    /// Pairs `decision` with the validated [`Self::human_message_draft`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if [`Self::human_message_draft`] exceeds
    /// [`MAX_AUTH_MESSAGE_CHARS`] chars after sanitization.
    pub fn build_pre_auth_decision_with_message(
        &self,
        decision: PreAuthDecisionCommand,
    ) -> Result<PreAuthDecisionWithMessage, CoreError> {
        PreAuthDecisionWithMessage::from_draft(decision, &self.human_message_draft)
    }

    /// Returns this safety prompt with its BCP 47 `lang` tag (and announcement `lang`) updated.
    #[must_use]
    pub fn with_lang(mut self, lang: impl Into<String>) -> Self {
        self.set_lang(lang);
        self
    }

    /// Updates the BCP 47 `lang` tag on both this prompt and its assertive live announcement.
    pub fn set_lang(&mut self, lang: impl Into<String>) {
        let lang = lang.into();
        self.announcement.lang.clone_from(&lang);
        self.lang = lang;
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

    /// Computes deterministic modal dialog and per-action button [`Rect`] bounds for `layout`.
    ///
    /// - On [`DeviceFormFactor::Phone`], docks a full-width bottom sheet above the bottom
    ///   chrome bar (or bottom safe-area inset when vertical space is constrained) with
    ///   stacked full-width action buttons enforcing `layout.min_touch_target_px`.
    /// - On [`DeviceFormFactor::Tablet`] and [`DeviceFormFactor::Desktop`], centers a modal
    ///   dialog within `layout.safe_area_rect` with action buttons enforcing
    ///   `layout.min_touch_target_px`.
    #[must_use]
    pub fn compute_layout(&self, layout: &ResponsiveLayout) -> SafetyPromptLayout {
        let safe = layout.safe_area_rect;
        if safe.is_empty() {
            return SafetyPromptLayout {
                dialog_rect: Rect::default(),
                action_rects: vec![Rect::default(); self.actions.len()],
            };
        }

        let min_target = layout.min_touch_target_px.max(1);
        let action_count = self.actions.len();
        let action_count_u32 = u32::try_from(action_count).unwrap_or(u32::MAX);

        match layout.form_factor {
            DeviceFormFactor::Phone => {
                // Dock bottom sheet directly above the bottom chrome bar when space permits,
                // otherwise anchor to the bottom of the safe area.
                let host = if !layout.web_viewport_rect.is_empty()
                    && layout.web_viewport_rect.height >= min_target
                {
                    layout.web_viewport_rect
                } else {
                    safe
                };

                let pad_x = 16_u32.min(host.width / 8);
                let inner_w = host.width.saturating_sub(pad_x.saturating_mul(2));
                let btn_w = inner_w.max(min_target.min(host.width));
                let btn_x = host.x.saturating_add(host.width.saturating_sub(btn_w) / 2);

                let gap_y = if action_count > 1
                    && host.height
                        >= min_target
                            .saturating_mul(action_count_u32)
                            .saturating_add(12)
                {
                    12_u32
                } else {
                    0_u32
                };
                let total_gaps = if action_count_u32 > 1 {
                    gap_y.saturating_mul(action_count_u32 - 1)
                } else {
                    0
                };

                let btn_h = host
                    .height
                    .saturating_sub(total_gaps)
                    .checked_div(action_count_u32)
                    .map_or(0, |max_each| min_target.min(max_each));
                let buttons_total_h = btn_h
                    .saturating_mul(action_count_u32)
                    .saturating_add(total_gaps);

                let pad_bottom = 16_u32.min(host.height.saturating_sub(buttons_total_h));
                let header_h = 112_u32.min(
                    host.height
                        .saturating_sub(buttons_total_h)
                        .saturating_sub(pad_bottom),
                );
                let dialog_h = header_h
                    .saturating_add(buttons_total_h)
                    .saturating_add(pad_bottom)
                    .min(host.height);
                let dialog_y = host.bottom().saturating_sub(dialog_h);
                let dialog_rect = Rect::new(host.x, dialog_y, host.width, dialog_h);

                let buttons_start_y = dialog_rect
                    .bottom()
                    .saturating_sub(pad_bottom)
                    .saturating_sub(buttons_total_h);

                let mut action_rects = Vec::with_capacity(action_count);
                let mut cursor_y = buttons_start_y;
                for _ in 0..action_count {
                    action_rects.push(Rect::new(btn_x, cursor_y, btn_w, btn_h));
                    cursor_y = cursor_y.saturating_add(btn_h).saturating_add(gap_y);
                }

                SafetyPromptLayout {
                    dialog_rect,
                    action_rects,
                }
            }
            DeviceFormFactor::Tablet | DeviceFormFactor::Desktop => {
                let preferred_w = 480_u32;
                let dialog_w = preferred_w.min(safe.width);
                let pad_x = 20_u32.min(dialog_w / 8);
                let inner_w = dialog_w.saturating_sub(pad_x.saturating_mul(2));
                let gap = 12_u32;

                // Prefer horizontal button row when all buttons satisfy min_touch_target_px;
                // fall back to vertical stacking on narrow viewports.
                let row_gaps = if action_count_u32 > 1 {
                    gap.saturating_mul(action_count_u32 - 1)
                } else {
                    0
                };
                let can_layout_row = action_count_u32 > 0
                    && inner_w
                        >= min_target
                            .saturating_mul(action_count_u32)
                            .saturating_add(row_gaps);

                let (buttons_total_h, pad_bottom, action_layout_is_row) = if action_count_u32 == 0 {
                    (0, 20_u32.min(safe.height), true)
                } else if can_layout_row {
                    let btn_h = min_target.min(safe.height);
                    let pb = 20_u32.min(safe.height.saturating_sub(btn_h));
                    (btn_h, pb, true)
                } else {
                    let gap_y = if action_count_u32 > 1
                        && safe.height
                            >= min_target
                                .saturating_mul(action_count_u32)
                                .saturating_add(row_gaps)
                    {
                        gap
                    } else {
                        0
                    };
                    let total_gaps = if action_count_u32 > 1 {
                        gap_y.saturating_mul(action_count_u32 - 1)
                    } else {
                        0
                    };
                    let btn_h =
                        min_target.min(safe.height.saturating_sub(total_gaps) / action_count_u32);
                    let total_h = btn_h
                        .saturating_mul(action_count_u32)
                        .saturating_add(total_gaps);
                    let pb = 16_u32.min(safe.height.saturating_sub(total_h));
                    (total_h, pb, false)
                };

                let header_h = 120_u32.min(
                    safe.height
                        .saturating_sub(buttons_total_h)
                        .saturating_sub(pad_bottom),
                );
                let dialog_h = header_h
                    .saturating_add(buttons_total_h)
                    .saturating_add(pad_bottom)
                    .min(safe.height);
                let dialog_x = safe
                    .x
                    .saturating_add(safe.width.saturating_sub(dialog_w) / 2);
                let dialog_y = safe
                    .y
                    .saturating_add(safe.height.saturating_sub(dialog_h) / 2);
                let dialog_rect = Rect::new(dialog_x, dialog_y, dialog_w, dialog_h);

                let buttons_start_y = dialog_rect
                    .bottom()
                    .saturating_sub(pad_bottom)
                    .saturating_sub(buttons_total_h);

                let mut action_rects = Vec::with_capacity(action_count);
                if let Some(btn_w_row) = inner_w
                    .saturating_sub(row_gaps)
                    .checked_div(action_count_u32)
                {
                    if action_layout_is_row {
                        let btn_h = buttons_total_h;
                        let mut cursor_x = dialog_rect.x.saturating_add(pad_x);
                        for _ in 0..action_count {
                            action_rects.push(Rect::new(
                                cursor_x,
                                buttons_start_y,
                                btn_w_row,
                                btn_h,
                            ));
                            cursor_x = cursor_x.saturating_add(btn_w_row).saturating_add(gap);
                        }
                    } else {
                        let base_h = buttons_total_h.checked_div(action_count_u32).unwrap_or(0);
                        let gap_y = action_count_u32
                            .checked_sub(1)
                            .and_then(|gaps| {
                                buttons_total_h
                                    .saturating_sub(base_h.saturating_mul(action_count_u32))
                                    .checked_div(gaps)
                            })
                            .unwrap_or(0);
                        let total_gaps = gap_y.saturating_mul(action_count_u32.saturating_sub(1));
                        let btn_h = buttons_total_h
                            .saturating_sub(total_gaps)
                            .checked_div(action_count_u32)
                            .unwrap_or(0);
                        let btn_w = inner_w.max(min_target.min(dialog_rect.width));
                        let btn_x = dialog_rect
                            .x
                            .saturating_add(dialog_rect.width.saturating_sub(btn_w) / 2);
                        let mut cursor_y = buttons_start_y;
                        for _ in 0..action_count {
                            action_rects.push(Rect::new(btn_x, cursor_y, btn_w, btn_h));
                            cursor_y = cursor_y.saturating_add(btn_h).saturating_add(gap_y);
                        }
                    }
                }

                SafetyPromptLayout {
                    dialog_rect,
                    action_rects,
                }
            }
        }
    }

    /// Returns the index into [`Self::actions`] hit by logical point `(x, y)`, if any.
    #[must_use]
    pub fn hit_test_action(&self, layout: &ResponsiveLayout, x: f32, y: f32) -> Option<usize> {
        let geom = self.compute_layout(layout);
        geom.action_rects
            .iter()
            .position(|rect| rect.contains(x, y))
    }
}

const fn is_bidi_or_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{00AD}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}
