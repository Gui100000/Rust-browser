use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::AriaRole;

/// Politeness setting for WAI-ARIA live regions (WCAG 2.2 SC 4.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AriaLive {
    /// Updates are not announced automatically (`aria-live="off"`).
    #[default]
    Off,
    /// Updates are announced at the next graceful pause (`aria-live="polite"`).
    Polite,
    /// Updates interrupt immediately to alert the user (`aria-live="assertive"`).
    Assertive,
}

impl AriaLive {
    /// Returns `true` when live announcements are disabled (`AriaLive::Off`).
    #[must_use]
    pub const fn is_off(&self) -> bool {
        matches!(self, Self::Off)
    }

    /// Returns the canonical lowercase ARIA attribute string for this politeness level.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Polite => "polite",
            Self::Assertive => "assertive",
        }
    }

    /// Parses an `aria-live` attribute value.
    #[must_use]
    pub fn from_aria_attr(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "assertive" => Self::Assertive,
            "polite" => Self::Polite,
            _ => Self::Off,
        }
    }
}

const fn is_false(value: &bool) -> bool {
    !*value
}

/// Typed WAI-ARIA states and properties for a [`crate::semantic::SemanticNode`] (WCAG 2.2 SC 4.1.2 & 4.1.3).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct AriaStates {
    /// Checked state for checkboxes, switches, or radio buttons (`aria-checked` / `checked`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
    /// Whether a tri-state checkbox or menuitemcheckbox is in the indeterminate (`aria-checked="mixed"`) state.
    #[serde(default, skip_serializing_if = "is_false")]
    pub checked_mixed: bool,
    /// Pressed state for toggle buttons (`aria-pressed="true"` / `"false"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pressed: Option<bool>,
    /// Whether a tri-state toggle button is in the mixed (`aria-pressed="mixed"`) state.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pressed_mixed: bool,
    /// Expansion state for collapsible controls (`aria-expanded`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expanded: Option<bool>,
    /// Whether the control is disabled (`aria-disabled` / `disabled`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub disabled: bool,
    /// Whether the node currently holds keyboard focus (`aria-focused` / `focused`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub focused: bool,
    /// Selection state for tabs, options, or grid cells (`aria-selected` / HTML `selected`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<bool>,
    /// Whether user input is required before form submission (`aria-required` / `required`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub required: bool,
    /// Whether the node is hidden from assistive technologies (`aria-hidden` / `hidden`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub hidden: bool,
    /// Hierarchical heading or tree level (`aria-level`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<u8>,
    /// Current control value (`aria-valuenow` / `value`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Live region politeness level (`aria-live`, or implicit from [`AriaRole::Alert`]/[`AriaRole::Status`]).
    #[serde(default, skip_serializing_if = "AriaLive::is_off")]
    pub live: AriaLive,
    /// Current item token within a navigation or step set (`aria-current`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<String>,
    /// Validation error token (`aria-invalid`).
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
    /// DOM ID of the active descendant within a composite widget (`aria-activedescendant`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_descendant: Option<String>,
    /// DOM IDs of elements controlled by this element (`aria-controls`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controls: Vec<String>,
    /// DOM IDs of elements owned by this element (`aria-owns`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owns: Vec<String>,
}

impl AriaStates {
    /// Returns `true` when all state fields are at their default / unset values.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.checked.is_none()
            && !self.checked_mixed
            && self.pressed.is_none()
            && !self.pressed_mixed
            && self.expanded.is_none()
            && !self.disabled
            && !self.focused
            && self.selected.is_none()
            && !self.required
            && !self.hidden
            && self.level.is_none()
            && self.value.is_none()
            && self.live.is_off()
            && self.current.is_none()
            && self.invalid.is_none()
            && !self.multiline
            && !self.read_only
            && !self.modal
            && self.has_popup.is_none()
            && self.value_min.is_none()
            && self.value_max.is_none()
            && self.value_text.is_none()
            && self.pos_in_set.is_none()
            && self.set_size.is_none()
            && !self.live_atomic
            && self.active_descendant.is_none()
            && self.controls.is_empty()
            && self.owns.is_empty()
    }

    /// Parses canonical [`AriaStates`] from a node's [`AriaRole`] and attribute map.
    #[must_use]
    pub fn from_attributes(role: &AriaRole, attrs: &BTreeMap<String, String>) -> Self {
        let checked_mixed = attrs
            .get("aria-checked")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("mixed"));
        let checked = if checked_mixed {
            None
        } else {
            attrs
                .get("aria-checked")
                .and_then(|v| parse_aria_bool(v))
                .or_else(|| attrs.get("checked").map(|v| parse_html_bool(v)))
        };
        let pressed_mixed = attrs
            .get("aria-pressed")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("mixed"));
        let pressed = if pressed_mixed {
            None
        } else {
            attrs.get("aria-pressed").and_then(|v| parse_aria_bool(v))
        };
        let expanded = attrs.get("aria-expanded").and_then(|v| parse_aria_bool(v));
        let disabled = attrs
            .get("aria-disabled")
            .and_then(|v| parse_aria_bool(v))
            .unwrap_or_else(|| attrs.get("disabled").is_some_and(|v| parse_html_bool(v)));
        let focused = attrs
            .get("aria-focused")
            .and_then(|v| parse_aria_bool(v))
            .unwrap_or_else(|| attrs.get("focused").is_some_and(|v| parse_html_bool(v)));
        let selected = attrs
            .get("aria-selected")
            .and_then(|v| parse_aria_bool(v))
            .or_else(|| attrs.get("selected").map(|v| parse_html_bool(v)));
        let required = attrs
            .get("aria-required")
            .and_then(|v| parse_aria_bool(v))
            .unwrap_or_else(|| attrs.get("required").is_some_and(|v| parse_html_bool(v)));
        let hidden = is_hidden_from_attributes(attrs);
        let level = attrs
            .get("aria-level")
            .and_then(|v| v.trim().parse::<u8>().ok());
        let value = attrs
            .get("aria-valuenow")
            .or_else(|| attrs.get("value"))
            .cloned();
        let live = attrs.get("aria-live").map_or_else(
            || match role {
                AriaRole::Alert => AriaLive::Assertive,
                AriaRole::Status => AriaLive::Polite,
                _ => AriaLive::Off,
            },
            |v| AriaLive::from_aria_attr(v),
        );
        let current = attrs
            .get("aria-current")
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .map(str::to_ascii_lowercase);
        let invalid = attrs
            .get("aria-invalid")
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .map(str::to_ascii_lowercase);
        let multiline = attrs
            .get("aria-multiline")
            .and_then(|v| parse_aria_bool(v))
            .unwrap_or(false);
        let read_only = attrs
            .get("aria-readonly")
            .and_then(|v| parse_aria_bool(v))
            .unwrap_or_else(|| attrs.get("readonly").is_some_and(|v| parse_html_bool(v)));
        let modal = attrs
            .get("aria-modal")
            .and_then(|v| parse_aria_bool(v))
            .unwrap_or(false);
        let has_popup = attrs
            .get("aria-haspopup")
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .map(str::to_ascii_lowercase);
        let value_min = attrs
            .get("aria-valuemin")
            .or_else(|| attrs.get("min"))
            .and_then(|v| parse_finite_f64(v));
        let value_max = attrs
            .get("aria-valuemax")
            .or_else(|| attrs.get("max"))
            .and_then(|v| parse_finite_f64(v));
        let value_text = attrs
            .get("aria-valuetext")
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .map(str::to_owned);
        let pos_in_set = attrs
            .get("aria-posinset")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n >= 1);
        let set_size = attrs
            .get("aria-setsize")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n >= 1);
        let live_atomic = attrs
            .get("aria-atomic")
            .and_then(|v| parse_aria_bool(v))
            .unwrap_or(false);
        let active_descendant = attrs
            .get("aria-activedescendant")
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .map(str::to_owned);
        let controls = parse_idref_list(attrs.get("aria-controls"));
        let owns = parse_idref_list(attrs.get("aria-owns"));

        Self {
            checked,
            checked_mixed,
            pressed,
            pressed_mixed,
            expanded,
            disabled,
            focused,
            selected,
            required,
            hidden,
            level,
            value,
            live,
            current,
            invalid,
            multiline,
            read_only,
            modal,
            has_popup,
            value_min,
            value_max,
            value_text,
            pos_in_set,
            set_size,
            live_atomic,
            active_descendant,
            controls,
            owns,
        }
    }

    /// Writes these [`AriaStates`] into a node's canonical ARIA attribute map, omitting defaults.
    pub(in crate::semantic) fn apply_to_attributes(&self, attrs: &mut BTreeMap<String, String>) {
        let tri = |mixed: bool, val: Option<bool>| {
            if mixed {
                Some("mixed".to_owned())
            } else {
                val.map(|v| v.to_string())
            }
        };
        let set_opt = |map: &mut BTreeMap<String, String>, key: &str, val: Option<String>| match val
        {
            Some(v) => {
                map.insert(key.to_owned(), v);
            }
            None => {
                map.remove(key);
            }
        };
        let set_bool = |map: &mut BTreeMap<String, String>, aria_key: &str, html_key: &str, on| {
            if on {
                map.insert(aria_key.to_owned(), "true".to_owned());
            } else {
                map.remove(aria_key);
                map.remove(html_key);
            }
        };
        let trim_lower = |opt: &Option<String>| {
            opt.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
        };
        let trim_owned = |opt: &Option<String>| {
            opt.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };

        set_opt(attrs, "aria-checked", tri(self.checked_mixed, self.checked));
        attrs.remove("checked");
        set_opt(attrs, "aria-pressed", tri(self.pressed_mixed, self.pressed));
        set_opt(attrs, "aria-expanded", self.expanded.map(|v| v.to_string()));
        set_bool(attrs, "aria-disabled", "disabled", self.disabled);
        set_bool(attrs, "aria-focused", "focused", self.focused);
        set_opt(attrs, "aria-selected", self.selected.map(|v| v.to_string()));
        if self.selected.is_none() {
            attrs.remove("selected");
        }
        set_bool(attrs, "aria-required", "required", self.required);
        set_bool(attrs, "aria-hidden", "hidden", self.hidden);
        set_opt(attrs, "aria-level", self.level.map(|lvl| lvl.to_string()));
        set_opt(attrs, "aria-valuenow", self.value.clone());
        if self.value.is_none() {
            attrs.remove("value");
        }
        set_opt(
            attrs,
            "aria-live",
            (!self.live.is_off()).then(|| self.live.as_str().to_owned()),
        );
        set_opt(attrs, "aria-current", trim_lower(&self.current));
        set_opt(attrs, "aria-invalid", trim_lower(&self.invalid));
        if self.multiline {
            attrs.insert("aria-multiline".to_owned(), "true".to_owned());
        } else {
            attrs.remove("aria-multiline");
        }
        set_bool(attrs, "aria-readonly", "readonly", self.read_only);
        if self.modal {
            attrs.insert("aria-modal".to_owned(), "true".to_owned());
        } else {
            attrs.remove("aria-modal");
        }
        set_opt(attrs, "aria-haspopup", trim_lower(&self.has_popup));
        set_opt(
            attrs,
            "aria-valuemin",
            self.value_min
                .filter(|v| v.is_finite())
                .map(|v| v.to_string()),
        );
        if self.value_min.is_none() {
            attrs.remove("min");
        }
        set_opt(
            attrs,
            "aria-valuemax",
            self.value_max
                .filter(|v| v.is_finite())
                .map(|v| v.to_string()),
        );
        if self.value_max.is_none() {
            attrs.remove("max");
        }
        set_opt(attrs, "aria-valuetext", trim_owned(&self.value_text));
        set_opt(
            attrs,
            "aria-posinset",
            self.pos_in_set.filter(|&n| n >= 1).map(|n| n.to_string()),
        );
        set_opt(
            attrs,
            "aria-setsize",
            self.set_size.filter(|&n| n >= 1).map(|n| n.to_string()),
        );
        if self.live_atomic {
            attrs.insert("aria-atomic".to_owned(), "true".to_owned());
        } else {
            attrs.remove("aria-atomic");
        }
        set_opt(
            attrs,
            "aria-activedescendant",
            trim_owned(&self.active_descendant),
        );
        let controls_joined: Vec<&str> = self
            .controls
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        set_opt(
            attrs,
            "aria-controls",
            (!controls_joined.is_empty()).then(|| controls_joined.join(" ")),
        );
        let owns_joined: Vec<&str> = self
            .owns
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        set_opt(
            attrs,
            "aria-owns",
            (!owns_joined.is_empty()).then(|| owns_joined.join(" ")),
        );
    }
}

fn parse_finite_f64(value: &str) -> Option<f64> {
    value.trim().parse::<f64>().ok().filter(|v| v.is_finite())
}

fn parse_idref_list(value: Option<&String>) -> Vec<String> {
    value
        .map(|raw| raw.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

pub(in crate::semantic) fn is_hidden_from_attributes(attrs: &BTreeMap<String, String>) -> bool {
    attrs
        .get("aria-hidden")
        .and_then(|v| parse_aria_bool(v))
        .unwrap_or_else(|| attrs.get("hidden").is_some_and(|v| parse_html_bool(v)))
}

fn parse_aria_bool(value: &str) -> Option<bool> {
    let trimmed = value.trim();
    if trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
        Some(true)
    } else if trimmed.eq_ignore_ascii_case("false") || trimmed == "0" {
        Some(false)
    } else {
        None
    }
}

fn parse_html_bool(value: &str) -> bool {
    !value.trim().eq_ignore_ascii_case("false")
}
