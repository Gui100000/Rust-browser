//! Represents blocking confirmation dialogs for both
//! [`browser_core::TaintDecision::RequireHumanApproval`] and [`browser_core::HandoffReason`]
//! human-intervention gates with keyboard-activatable options, a safe default focus target,
//! assertive announcements, and safe Escape dismissal.

use browser_core::{
    ActionRiskLevel, AuthorizationRiskAssessment, DeviceFormFactor, GrantDuration, HandoffReason,
    PreAuthorizationDecision, TaintDecision, TrustLevel, default_ui_language,
};
use serde::{Deserialize, Serialize};

use crate::accessibility::{AccessibleRole, StatusAnnouncement};
use crate::layout::{Rect, ResponsiveLayout};

/// Granular human pre-authorization decision emitted when resolving an authorization prompt.
///
/// Maps cleanly onto [`browser_core::GrantDuration`] while keeping [`crate::SafetyPromptActionKind`]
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
        }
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
        }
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

#[cfg(test)]
mod tests {
    use browser_core::{TaintDecision, ViewportSize};

    use super::*;
    use crate::layout::SafeAreaInsets;

    fn sample_taint_prompt() -> SafetyPromptModel {
        let decision = TaintDecision::RequireHumanApproval {
            reason: "untrusted form submission".to_owned(),
        };
        SafetyPromptModel::from_taint_decision(&decision, "dom:form#checkout")
            .expect("taint decision should build prompt")
    }

    #[test]
    fn phone_safety_prompt_computes_bottom_sheet_above_chrome_bar_with_48px_buttons() {
        let layout = ResponsiveLayout::from_viewport(
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );
        let prompt = sample_taint_prompt();
        let geom = prompt.compute_layout(&layout);

        assert!(layout.safe_area_rect.contains_rect(&geom.dialog_rect));
        assert_eq!(geom.dialog_rect.width, layout.safe_area_rect.width);
        assert_eq!(geom.dialog_rect.bottom(), layout.chrome_bar_rect.y);
        assert!(!geom.dialog_rect.intersects(&layout.chrome_bar_rect));
        assert_eq!(geom.action_rects.len(), 2);

        for rect in &geom.action_rects {
            assert!(geom.dialog_rect.contains_rect(rect));
            assert!(rect.width >= 48);
            assert!(rect.height >= 48);
        }
        assert!(!geom.action_rects[0].intersects(&geom.action_rects[1]));
        // Stacked vertically: Deny (0) above Approve (1).
        assert!(geom.action_rects[0].bottom() <= geom.action_rects[1].y);

        let (dx, dy) = geom.action_rects[0].center();
        assert_eq!(prompt.hit_test_action(&layout, dx, dy), Some(0));
        let (ax, ay) = geom.action_rects[1].center();
        assert_eq!(prompt.hit_test_action(&layout, ax, ay), Some(1));
    }

    #[test]
    fn desktop_and_tablet_safety_prompts_compute_centered_modals() {
        for (viewport, expected_min_target) in [
            (ViewportSize::new(1440, 900, 1.0), 32_u32),
            (ViewportSize::new(820, 1180, 2.0), 44_u32),
        ] {
            let layout = ResponsiveLayout::from_viewport(viewport, SafeAreaInsets::default());
            let prompt = SafetyPromptModel::from_handoff_reason(HandoffReason::PaymentConfirmation);
            let geom = prompt.compute_layout(&layout);

            assert!(layout.safe_area_rect.contains_rect(&geom.dialog_rect));
            assert!(geom.dialog_rect.x > layout.safe_area_rect.x);
            assert!(geom.dialog_rect.y > layout.safe_area_rect.y);
            assert_eq!(geom.action_rects.len(), 2);

            for rect in &geom.action_rects {
                assert!(geom.dialog_rect.contains_rect(rect));
                assert!(rect.width >= expected_min_target);
                assert!(rect.height >= expected_min_target);
            }
            assert!(!geom.action_rects[0].intersects(&geom.action_rects[1]));
        }
    }

    #[test]
    fn safety_prompt_layout_handles_zero_and_tiny_viewports_without_panic() {
        let zero = ResponsiveLayout::from_viewport(
            ViewportSize {
                width: 0,
                height: 0,
                scale_factor: 1.0,
            },
            SafeAreaInsets::default(),
        );
        let prompt = sample_taint_prompt();
        let zero_geom = prompt.compute_layout(&zero);
        assert!(zero_geom.dialog_rect.is_empty());
        assert_eq!(zero_geom.action_rects.len(), 2);
        assert_eq!(prompt.hit_test_action(&zero, 0.0, 0.0), None);

        let tiny = ResponsiveLayout::from_viewport(
            ViewportSize::new(1, 1, 1.0),
            SafeAreaInsets::default(),
        );
        let tiny_geom = prompt.compute_layout(&tiny);
        assert!(tiny.safe_area_rect.contains_rect(&tiny_geom.dialog_rect));
        assert_eq!(prompt.hit_test_action(&tiny, f32::NAN, f32::INFINITY), None);
    }

    #[test]
    fn pre_authorization_prompt_exposes_risk_details_and_all_five_human_choices() {
        let assessment = AuthorizationRiskAssessment {
            origin: "https://payments.example".to_owned(),
            action_kind: "form_submit".to_owned(),
            score: 82,
            level: ActionRiskLevel::Critical,
            source_trust: TrustLevel::UntrustedWebContent,
            reasons: vec!["Untrusted origin attempting payment submission".to_owned()],
        };
        let prompt = SafetyPromptModel::from_pre_authorization_decision(
            &PreAuthorizationDecision::RequiresHumanApproval { assessment },
            "Submit wire transfer form",
            Some("dom:form#wire".to_owned()),
            3,
        )
        .expect("RequiresHumanApproval produces a safety prompt");

        assert!(matches!(
            prompt.source,
            SafetyPromptSource::PreAuthorization { .. }
        ));
        let details = prompt.pre_auth_details.as_ref().expect("pre_auth_details");
        assert_eq!(details.risk_level, ActionRiskLevel::Critical);
        assert_eq!(details.risk_score, 82);
        assert_eq!(details.trust_score, 18);
        assert_eq!(details.origin, "https://payments.example");
        assert_eq!(details.taint_source.as_deref(), Some("dom:form#wire"));
        assert_eq!(prompt.actions.len(), 5);
        assert!(prompt.actions[0].is_default_safe);
        assert_eq!(
            prompt
                .actions
                .iter()
                .map(|a| a.pre_auth_decision)
                .collect::<Vec<_>>(),
            vec![
                Some(PreAuthDecisionCommand::Deny),
                Some(PreAuthDecisionCommand::AllowOnce),
                Some(PreAuthDecisionCommand::AllowTimes(3)),
                Some(PreAuthDecisionCommand::AllowForSession),
                Some(PreAuthDecisionCommand::AllowPermanently),
            ]
        );

        // Allowed and Denied core decisions do not open a prompt.
        assert!(
            SafetyPromptModel::from_pre_authorization_decision(
                &PreAuthorizationDecision::Allowed {
                    grant_id: "grant-1".to_owned(),
                    remaining_uses: Some(1),
                },
                "Submit wire transfer form",
                None,
                3,
            )
            .is_none()
        );
        assert!(
            SafetyPromptModel::from_pre_authorization_decision(
                &PreAuthorizationDecision::Denied {
                    reason: "blocked".to_owned(),
                },
                "Submit wire transfer form",
                None,
                3,
            )
            .is_none()
        );

        // Verify non-overlapping 5-button layout across Desktop, Tablet, and Phone.
        for vp in [
            ViewportSize::new(1440, 900, 1.0),
            ViewportSize::new(820, 1180, 2.0),
            ViewportSize::new(390, 844, 3.0),
        ] {
            let layout = ResponsiveLayout::from_viewport(vp, SafeAreaInsets::default());
            let geom = prompt.compute_layout(&layout);
            assert_eq!(geom.action_rects.len(), 5);
            assert!(layout.safe_area_rect.contains_rect(&geom.dialog_rect));
            for (i, rect) in geom.action_rects.iter().enumerate() {
                assert!(geom.dialog_rect.contains_rect(rect));
                assert!(rect.width >= 24 && rect.height >= 24);
                for other in &geom.action_rects[i + 1..] {
                    assert!(!rect.intersects(other));
                }
            }
        }
    }
}
