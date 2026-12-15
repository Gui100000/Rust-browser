//! UI view model for the Human <-> AI Handoff switch and Emergency Stop indicator.

use browser_core::{ControlMode, HandoffReason, HandoffState, TrustLevel, default_ui_language};
use serde::{Deserialize, Serialize};

use crate::accessibility::StatusAnnouncement;

/// Maximum number of Unicode scalar values retained for a projected handoff packet title.
pub const MAX_HANDOFF_SUMMARY_TITLE_CHARS: usize = 160;

/// Lightweight operator-facing summary of a stored session handoff packet.
///
/// Projected from `agent_mcp::SessionHandoffWorkspace` by `browser-app` so desktop and mobile
/// shells can display packet IDs, titles, and taint watermarks without coupling `browser-ui`
/// to `agent-mcp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffPacketSummaryItem {
    /// Stable handoff packet identifier (e.g., `"handoff-1"`).
    pub handoff_id: String,
    /// Redacted, bounded summary title derived from the packet objective.
    pub title: String,
    /// Identifier of the outgoing agent that created the packet.
    #[serde(default)]
    pub source_agent_id: String,
    /// Identifier of the outgoing session that created the packet.
    #[serde(default)]
    pub source_session_id: String,
    /// Monotonic [`TrustLevel`] taint watermark recorded on the packet.
    pub taint_watermark: TrustLevel,
    /// UTC creation timestamp in milliseconds since Unix epoch.
    pub created_at_ms: u64,
    /// Number of remaining pending steps recorded in the packet.
    pub pending_steps_count: usize,
    /// Number of open blockers recorded in the packet.
    pub open_blockers_count: usize,
    /// Number of active tab snapshots attached to the packet.
    pub active_tabs_count: usize,
    /// `true` whenever `taint_watermark < TrustLevel::UserDirect`.
    pub requires_taint_warning: bool,
}

impl HandoffPacketSummaryItem {
    /// Constructs a [`HandoffPacketSummaryItem`] with a bounded title and derived taint warning.
    #[must_use]
    pub fn new(
        handoff_id: impl Into<String>,
        title: impl Into<String>,
        taint_watermark: TrustLevel,
    ) -> Self {
        let raw_title = title.into();
        let bounded_title = truncate_summary_title(&raw_title, MAX_HANDOFF_SUMMARY_TITLE_CHARS);
        Self {
            handoff_id: handoff_id.into(),
            title: bounded_title,
            source_agent_id: String::new(),
            source_session_id: String::new(),
            taint_watermark,
            created_at_ms: 0,
            pending_steps_count: 0,
            open_blockers_count: 0,
            active_tabs_count: 0,
            requires_taint_warning: taint_watermark < TrustLevel::UserDirect,
        }
    }
}

fn truncate_summary_title(input: &str, max_chars: usize) -> String {
    let mut chars = input.trim().chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

/// Lightweight UI view model for inspecting saved looped-agent session handoff packets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffWorkspaceSummaryModel {
    /// Projected handoff packet summaries in newest-first order.
    #[serde(default)]
    pub packets: Vec<HandoffPacketSummaryItem>,
    /// Currently selected packet ID in the operator inspection list, if any.
    #[serde(default)]
    pub selected_packet_id: Option<String>,
    /// Maximum capacity of the backing session handoff workspace.
    pub capacity: usize,
    /// BCP 47 language tag for this panel (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for HandoffWorkspaceSummaryModel {
    fn default() -> Self {
        Self {
            packets: Vec::new(),
            selected_packet_id: None,
            capacity: 0,
            lang: default_ui_language(),
        }
    }
}

impl HandoffWorkspaceSummaryModel {
    /// Replaces the projected packet list and workspace capacity, preserving the active selection
    /// if the selected packet ID is still present.
    pub fn sync_packets(&mut self, packets: Vec<HandoffPacketSummaryItem>, capacity: usize) {
        self.packets = packets;
        self.capacity = capacity;
        if let Some(selected) = self.selected_packet_id.as_deref()
            && !self
                .packets
                .iter()
                .any(|item| item.handoff_id.as_str() == selected)
        {
            self.selected_packet_id = None;
        }
    }

    /// Selects a packet by ID if present in [`Self::packets`], returning `true` when selected.
    pub fn select_packet(&mut self, handoff_id: &str) -> bool {
        if self
            .packets
            .iter()
            .any(|item| item.handoff_id.as_str() == handoff_id)
        {
            self.selected_packet_id = Some(handoff_id.to_owned());
            true
        } else {
            false
        }
    }

    /// Returns the currently selected [`HandoffPacketSummaryItem`], if any.
    #[must_use]
    pub fn selected_packet(&self) -> Option<&HandoffPacketSummaryItem> {
        let selected = self.selected_packet_id.as_deref()?;
        self.packets
            .iter()
            .find(|item| item.handoff_id.as_str() == selected)
    }

    /// Returns the number of projected packets currently in the workspace.
    #[must_use]
    pub fn packet_count(&self) -> usize {
        self.packets.len()
    }

    /// Returns the number of projected packets carrying a taint watermark below
    /// [`TrustLevel::UserDirect`].
    #[must_use]
    pub fn tainted_packet_count(&self) -> usize {
        self.packets
            .iter()
            .filter(|item| item.requires_taint_warning)
            .count()
    }
}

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

    #[test]
    fn handoff_workspace_summary_projects_taint_watermarks_and_selection() {
        let mut model = HandoffWorkspaceSummaryModel::default();
        assert_eq!(model.packet_count(), 0);
        assert_eq!(model.tainted_packet_count(), 0);

        let user_packet = HandoffPacketSummaryItem::new(
            "handoff-1",
            "User-approved checkout summary",
            TrustLevel::UserDirect,
        );
        let untrusted_packet = HandoffPacketSummaryItem::new(
            "handoff-2",
            "Scraped external vendor quote",
            TrustLevel::UntrustedWebContent,
        );
        assert!(!user_packet.requires_taint_warning);
        assert!(untrusted_packet.requires_taint_warning);

        model.sync_packets(vec![untrusted_packet, user_packet], 64);
        assert_eq!(model.packet_count(), 2);
        assert_eq!(model.tainted_packet_count(), 1);
        assert_eq!(model.capacity, 64);

        assert!(model.select_packet("handoff-2"));
        assert_eq!(
            model.selected_packet().map(|p| p.handoff_id.as_str()),
            Some("handoff-2")
        );
        assert!(!model.select_packet("missing-id"));

        // Removing the selected packet clears selection automatically.
        model.sync_packets(
            vec![HandoffPacketSummaryItem::new(
                "handoff-1",
                "User-approved checkout summary",
                TrustLevel::UserDirect,
            )],
            64,
        );
        assert!(model.selected_packet().is_none());
    }
}
