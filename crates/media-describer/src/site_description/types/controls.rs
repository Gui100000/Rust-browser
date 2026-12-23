use std::fmt;

use serde::{Deserialize, Serialize};

use super::super::sanitize_single_line;
use super::geometry::{SpatialRegion, VisualBounds};

/// Interactive control or landmark classification for a page feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlKind {
    /// Push button or action trigger.
    Button,
    /// Hyperlink navigating to another document or anchor.
    Link,
    /// Single- or multi-line text entry field.
    TextInput,
    /// Binary or tri-state checkbox toggle.
    Checkbox,
    /// Mutually exclusive radio button option.
    Radio,
    /// Dropdown or listbox selector.
    Select,
    /// Tab selector within a tablist.
    Tab,
    /// Menu action entry.
    MenuItem,
    /// Dedicated search input or search bar.
    SearchBox,
    /// Embedded audio or video playback control surface.
    MediaPlayer,
    /// Interactive form container.
    Form,
    /// Navigation landmark containing links or menus.
    Navigation,
    /// Modal or non-modal dialog surface.
    Dialog,
    /// Any other interactive widget.
    Other,
}

impl ControlKind {
    /// Returns the canonical `snake_case` identifier for this control kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Button => "button",
            Self::Link => "link",
            Self::TextInput => "text_input",
            Self::Checkbox => "checkbox",
            Self::Radio => "radio",
            Self::Select => "select",
            Self::Tab => "tab",
            Self::MenuItem => "menu_item",
            Self::SearchBox => "search_box",
            Self::MediaPlayer => "media_player",
            Self::Form => "form",
            Self::Navigation => "navigation",
            Self::Dialog => "dialog",
            Self::Other => "other",
        }
    }

    /// Returns a readable English noun phrase for this control kind.
    #[must_use]
    pub const fn human_label(self) -> &'static str {
        match self {
            Self::Button => "button",
            Self::Link => "link",
            Self::TextInput => "text input",
            Self::Checkbox => "checkbox",
            Self::Radio => "radio option",
            Self::Select => "dropdown selector",
            Self::Tab => "tab",
            Self::MenuItem => "menu item",
            Self::SearchBox => "search box",
            Self::MediaPlayer => "media player",
            Self::Form => "form",
            Self::Navigation => "navigation landmark",
            Self::Dialog => "dialog",
            Self::Other => "control",
        }
    }
}

impl fmt::Display for ControlKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Interactive state flags and optional value preview for a control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlState {
    /// Whether the control can currently be activated or edited.
    pub enabled: bool,
    /// Whether the control currently holds keyboard focus.
    pub focused: bool,
    /// Checked state for toggle controls (`None` when not applicable).
    pub checked: Option<bool>,
    /// Expanded/collapsed state for disclosures, menus, or accordions (`None` when not applicable).
    pub expanded: Option<bool>,
    /// Whether the control is marked required in a form.
    pub required: bool,
    /// Short non-sensitive preview of the control's current value, if any.
    pub value_preview: Option<String>,
}

impl Default for ControlState {
    fn default() -> Self {
        Self {
            enabled: true,
            focused: false,
            checked: None,
            expanded: None,
            required: false,
            value_preview: None,
        }
    }
}

impl ControlState {
    /// Formats a compact, sanitized state summary string.
    #[must_use]
    pub fn summarize(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        parts.push(if self.enabled {
            "enabled".to_owned()
        } else {
            "disabled".to_owned()
        });
        if self.focused {
            parts.push("focused".to_owned());
        }
        if let Some(checked) = self.checked {
            parts.push(if checked { "checked" } else { "unchecked" }.to_owned());
        }
        if let Some(expanded) = self.expanded {
            parts.push(if expanded { "expanded" } else { "collapsed" }.to_owned());
        }
        if self.required {
            parts.push("required".to_owned());
        }
        if let Some(preview) = self.value_preview.as_deref() {
            let clean = sanitize_single_line(preview);
            if !clean.is_empty() {
                parts.push(format!("value=\"{clean}\""));
            }
        }
        parts.join(", ")
    }
}

/// Visual and functional description of a single interactive feature on a page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InteractiveFeatureDescriptor {
    /// Stable semantic DOM node identifier.
    pub node_id: u64,
    /// Optional Set-of-Mark (`SoM`) numeric tag assigned to this control.
    pub som_id: Option<u32>,
    /// Control or landmark category.
    pub kind: ControlKind,
    /// Visible or accessible label of the control.
    pub label: String,
    /// Concise functional explanation of what activating or using this control does.
    pub purpose: String,
    /// Visual bounding rectangle in viewport coordinates.
    pub bounds: VisualBounds,
    /// Classified spatial region for this control.
    pub region: SpatialRegion,
    /// Current interactive state of the control.
    pub state: ControlState,
    /// Visual styling or prominence hints (e.g., `"primary CTA"`, `"blue pill button"`, `"magnifying glass icon"`).
    pub visual_cues: Vec<String>,
    /// Optional keyboard shortcut hint (e.g., `"/"`, `"Ctrl+K"`, `"Alt+L"`).
    pub shortcut_hint: Option<String>,
}

/// Sanitized, spatially anchored entry for a single interactive feature in a
/// [`RegionFeatureGroup`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DescribedFeature {
    /// Stable semantic DOM node identifier.
    pub node_id: u64,
    /// Optional Set-of-Mark (`SoM`) identifier.
    pub som_id: Option<u32>,
    /// Control category.
    pub kind: ControlKind,
    /// Sanitized label of the control.
    pub label: String,
    /// Sanitized functional purpose of the control.
    pub purpose: String,
    /// Human-readable spatial anchor (e.g., `"top-right header"`).
    pub position: String,
    /// Original visual bounding box.
    pub bounds: VisualBounds,
    /// Compact sanitized state summary.
    pub state_summary: String,
    /// Sanitized visual cue descriptors.
    pub visual_cues: Vec<String>,
    /// Sanitized optional keyboard shortcut hint.
    pub shortcut_hint: Option<String>,
    /// Complete natural-language sentence describing where the control sits and what it does.
    pub explanation: String,
}

/// Interactive features grouped by [`SpatialRegion`] in top-to-bottom,
/// left-to-right reading order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegionFeatureGroup {
    /// Spatial region represented by this group.
    pub region: SpatialRegion,
    /// Human-readable label for the region.
    pub region_label: String,
    /// Synthesized visual description of sections belonging to this region, if any.
    pub visual_summary: Option<String>,
    /// Interactive features within this region, sorted in reading order.
    pub entries: Vec<DescribedFeature>,
}
