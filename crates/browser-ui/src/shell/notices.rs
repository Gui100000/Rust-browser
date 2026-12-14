//! Non-blocking compatibility notice model surfaced in the UI shell.

use serde::{Deserialize, Serialize};

use crate::accessibility::StatusAnnouncement;

/// Engine-agnostic, non-blocking compatibility notice surfaced in the UI shell
/// (for example, unsupported proprietary DRM/EME playback disclosures).
///
/// Unlike [`SafetyPromptModel`](crate::safety_prompt::SafetyPromptModel), compatibility notices
/// never steal keyboard focus and emit polite live-region announcements
/// ([`crate::accessibility::LivePoliteness::Polite`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityNotice {
    /// Engine-agnostic identifier of the unsupported feature (e.g., `"com.widevine.alpha"`).
    pub feature: String,
    /// Human-readable explanation of the compatibility limitation.
    pub message: String,
    /// Explicit non-circumvention disclosure explaining that proprietary DRM is not bypassed.
    pub non_circumvention_disclosure: String,
    /// Polite live-region announcement emitted for assistive technologies without moving focus.
    pub announcement: StatusAnnouncement,
}

impl CompatibilityNotice {
    /// Creates a new [`CompatibilityNotice`] with a polite [`StatusAnnouncement`].
    #[must_use]
    pub fn new(
        feature: impl Into<String>,
        message: impl Into<String>,
        non_circumvention_disclosure: impl Into<String>,
    ) -> Self {
        let feature = feature.into();
        let message = message.into();
        let non_circumvention_disclosure = non_circumvention_disclosure.into();
        let announcement_text =
            format!("Unsupported feature ({feature}): {message} {non_circumvention_disclosure}");
        Self {
            feature,
            message,
            non_circumvention_disclosure,
            announcement: StatusAnnouncement::polite(announcement_text, 0),
        }
    }

    /// Returns `true` when two notices carry identical user-facing content,
    /// ignoring the live-region announcement sequence number.
    #[must_use]
    pub(super) fn matches_content(&self, other: &Self) -> bool {
        self.feature == other.feature
            && self.message == other.message
            && self.non_circumvention_disclosure == other.non_circumvention_disclosure
            && self.announcement.message == other.announcement.message
    }
}
