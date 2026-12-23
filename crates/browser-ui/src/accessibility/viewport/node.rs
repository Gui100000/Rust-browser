use browser_core::default_ui_language;
use serde::{Deserialize, Serialize};

use super::super::LivePoliteness;
use super::{ViewportBounds, ViewportNodeRole};

const fn is_false(value: &bool) -> bool {
    !*value
}

/// Pure-Rust projected accessibility node representing a single element inside the web viewport.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewportAccessibilityNode {
    /// Engine-local stable node identifier (mapped into the disjoint viewport namespace).
    pub id: u64,
    /// Semantic role of the viewport element.
    pub role: ViewportNodeRole,
    /// Programmatically determinable accessible name / label (WCAG 2.2 SC 4.1.2).
    pub name: String,
    /// Optional programmatically determinable accessible description (e.g. `aria-describedby` / `aria-description`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional current control value (e.g., text input value or `aria-valuenow`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Ordered child viewport node identifiers.
    #[serde(default)]
    pub children: Vec<u64>,
    /// Viewport-relative logical CSS bounding box before chrome/safe-area translation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport_bounds: Option<ViewportBounds>,
    /// Window-coordinate logical bounding box translated via [`crate::layout::ResponsiveLayout`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_bounds: Option<ViewportBounds>,
    /// Whether this node can participate in sequential keyboard focus traversal.
    #[serde(default)]
    pub focusable: bool,
    /// Whether this node can receive programmatic or click focus (e.g. `tabindex="-1"`,
    /// skip-link targets, modal dialogs, or roving-tabindex controls) even when excluded from
    /// sequential `Tab` traversal.
    #[serde(default, skip_serializing_if = "is_false")]
    pub programmatically_focusable: bool,
    /// Whether this control is disabled (`aria-disabled` / `disabled`).
    #[serde(default)]
    pub disabled: bool,
    /// Whether this node is hidden from assistive technologies (`aria-hidden` / `hidden`).
    #[serde(default)]
    pub hidden: bool,
    /// Optional checked state for checkboxes, switches, or radio buttons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
    /// Whether a tri-state checkbox is in the indeterminate (`aria-checked="mixed"`) state.
    #[serde(default, skip_serializing_if = "is_false")]
    pub checked_mixed: bool,
    /// Optional pressed state for toggle buttons (`aria-pressed="true"` / `"false"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pressed: Option<bool>,
    /// Whether a tri-state toggle button is in the mixed (`aria-pressed="mixed"`) state.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pressed_mixed: bool,
    /// Whether user input is required before form submission (`aria-required` / `required`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub required: bool,
    /// Optional expanded state for collapsible controls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expanded: Option<bool>,
    /// Optional selected state for tabs or options.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<bool>,
    /// Optional heading or tree hierarchy level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<usize>,
    /// Optional live-region politeness for viewport live regions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live: Option<LivePoliteness>,
    /// Optional current item token (`aria-current`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<String>,
    /// Optional validation error token (`aria-invalid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid: Option<String>,
    /// Whether a text input accepts multiple lines (`aria-multiline` / `<textarea>`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub multiline: bool,
    /// Whether the control is read-only (`aria-readonly` / HTML `readonly`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub read_only: bool,
    /// Whether a dialog is modal (`aria-modal`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub modal: bool,
    /// Popup type triggered by this control (`aria-haspopup`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_popup: Option<String>,
    /// Minimum numeric value for range controls (`aria-valuemin` / HTML `min`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_min: Option<f64>,
    /// Maximum numeric value for range controls (`aria-valuemax` / HTML `max`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_max: Option<f64>,
    /// Human-readable text alternative for the current range value (`aria-valuetext`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_text: Option<String>,
    /// 1-based position of an item within a set (`aria-posinset`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pos_in_set: Option<usize>,
    /// Total number of items in a set (`aria-setsize`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_size: Option<usize>,
    /// Whether live region updates should be presented atomically (`aria-atomic`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub live_atomic: bool,
    /// Resolved viewport node ID of the active descendant (`aria-activedescendant`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_descendant: Option<u64>,
    /// Resolved viewport node IDs controlled by this element (`aria-controls`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controls: Vec<u64>,
    /// Resolved viewport node IDs owned by this element (`aria-owns`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owns: Vec<u64>,
    /// BCP 47 language tag for this node (WCAG 2.2 SC 3.1.1 / 3.1.2).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl ViewportAccessibilityNode {
    /// Creates a new [`ViewportAccessibilityNode`] with default states and UI language.
    #[must_use]
    pub fn new(id: u64, role: ViewportNodeRole, name: impl Into<String>) -> Self {
        Self {
            id,
            role,
            name: name.into(),
            description: None,
            value: None,
            children: Vec::new(),
            viewport_bounds: None,
            window_bounds: None,
            focusable: role.is_interactive(),
            programmatically_focusable: false,
            disabled: false,
            hidden: false,
            checked: None,
            checked_mixed: false,
            pressed: None,
            pressed_mixed: false,
            required: false,
            expanded: None,
            selected: None,
            level: None,
            live: match role {
                ViewportNodeRole::Alert => Some(LivePoliteness::Assertive),
                ViewportNodeRole::Status => Some(LivePoliteness::Polite),
                _ => None,
            },
            current: None,
            invalid: None,
            multiline: false,
            read_only: false,
            modal: false,
            has_popup: None,
            value_min: None,
            value_max: None,
            value_text: None,
            pos_in_set: None,
            set_size: None,
            live_atomic: false,
            active_descendant: None,
            controls: Vec::new(),
            owns: Vec::new(),
            lang: default_ui_language(),
        }
    }

    /// Returns `true` if this node is eligible to receive keyboard or programmatic focus.
    #[must_use]
    pub const fn can_receive_focus(&self) -> bool {
        (self.focusable || self.programmatically_focusable) && !self.disabled && !self.hidden
    }

    /// Returns `true` if this node participates in sequential `Tab` / `Shift+Tab` focus traversal.
    #[must_use]
    pub const fn can_receive_sequential_focus(&self) -> bool {
        self.focusable && !self.disabled && !self.hidden
    }

    /// Resolves the AccessKit toggled state, giving `checked_mixed` and `pressed_mixed`
    /// precedence over boolean `checked` and `pressed`.
    #[cfg(feature = "accesskit")]
    #[must_use]
    pub const fn accesskit_toggled(&self) -> Option<accesskit::Toggled> {
        if self.checked_mixed || self.pressed_mixed {
            Some(accesskit::Toggled::Mixed)
        } else if let Some(v) = self.checked {
            Some(if v {
                accesskit::Toggled::True
            } else {
                accesskit::Toggled::False
            })
        } else if let Some(v) = self.pressed {
            Some(if v {
                accesskit::Toggled::True
            } else {
                accesskit::Toggled::False
            })
        } else {
            None
        }
    }

    /// Validates and maps `self.current` to an [`accesskit::AriaCurrent`] token, ignoring
    /// unrecognized values safely.
    #[cfg(feature = "accesskit")]
    #[must_use]
    pub fn accesskit_aria_current(&self) -> Option<accesskit::AriaCurrent> {
        let token = self.current.as_deref()?.trim();
        if token.eq_ignore_ascii_case("false") {
            Some(accesskit::AriaCurrent::False)
        } else if token.eq_ignore_ascii_case("true") {
            Some(accesskit::AriaCurrent::True)
        } else if token.eq_ignore_ascii_case("page") {
            Some(accesskit::AriaCurrent::Page)
        } else if token.eq_ignore_ascii_case("step") {
            Some(accesskit::AriaCurrent::Step)
        } else if token.eq_ignore_ascii_case("location") {
            Some(accesskit::AriaCurrent::Location)
        } else if token.eq_ignore_ascii_case("date") {
            Some(accesskit::AriaCurrent::Date)
        } else if token.eq_ignore_ascii_case("time") {
            Some(accesskit::AriaCurrent::Time)
        } else {
            None
        }
    }

    /// Validates and maps `self.invalid` to an [`accesskit::Invalid`] token, ignoring `"false"`
    /// and unrecognized values safely.
    #[cfg(feature = "accesskit")]
    #[must_use]
    pub fn accesskit_invalid(&self) -> Option<accesskit::Invalid> {
        let token = self.invalid.as_deref()?.trim();
        if token.eq_ignore_ascii_case("true") {
            Some(accesskit::Invalid::True)
        } else if token.eq_ignore_ascii_case("grammar") {
            Some(accesskit::Invalid::Grammar)
        } else if token.eq_ignore_ascii_case("spelling") {
            Some(accesskit::Invalid::Spelling)
        } else {
            None
        }
    }

    /// Resolves the [`accesskit::Role`] for this node, promoting multiline text boxes to
    /// [`accesskit::Role::MultilineTextInput`].
    #[cfg(feature = "accesskit")]
    #[must_use]
    pub const fn accesskit_role(&self) -> accesskit::Role {
        if matches!(self.role, ViewportNodeRole::TextBox) && self.multiline {
            accesskit::Role::MultilineTextInput
        } else {
            self.role.to_accesskit_role()
        }
    }

    /// Validates and maps `self.has_popup` to an [`accesskit::HasPopup`] token, ignoring
    /// `"false"` and unrecognized values safely.
    #[cfg(feature = "accesskit")]
    #[must_use]
    pub fn accesskit_has_popup(&self) -> Option<accesskit::HasPopup> {
        let token = self.has_popup.as_deref()?.trim();
        if token.eq_ignore_ascii_case("true") || token.eq_ignore_ascii_case("menu") {
            Some(accesskit::HasPopup::Menu)
        } else if token.eq_ignore_ascii_case("listbox") {
            Some(accesskit::HasPopup::Listbox)
        } else if token.eq_ignore_ascii_case("tree") {
            Some(accesskit::HasPopup::Tree)
        } else if token.eq_ignore_ascii_case("grid") {
            Some(accesskit::HasPopup::Grid)
        } else if token.eq_ignore_ascii_case("dialog") {
            Some(accesskit::HasPopup::Dialog)
        } else {
            None
        }
    }
}
