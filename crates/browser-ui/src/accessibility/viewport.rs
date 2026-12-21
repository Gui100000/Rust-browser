use std::collections::{BTreeMap, HashSet};

use browser_core::default_ui_language;
use serde::{Deserialize, Serialize};

use crate::layout::{Rect, ResponsiveLayout};

use super::{LivePoliteness, default_scale_factor, sanitize_finite};

const fn is_false(value: &bool) -> bool {
    !*value
}

/// Axis-aligned floating-point bounding box in logical CSS pixels for viewport accessibility nodes.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct ViewportBounds {
    /// Horizontal origin in logical CSS pixels.
    pub x: f32,
    /// Vertical origin in logical CSS pixels.
    pub y: f32,
    /// Width in logical CSS pixels (non-negative when sanitized).
    pub width: f32,
    /// Height in logical CSS pixels (non-negative when sanitized).
    pub height: f32,
}

impl ViewportBounds {
    /// Creates a new [`ViewportBounds`], sanitizing non-finite values to `0.0` and clamping
    /// `width`/`height` to non-negative values.
    #[must_use]
    pub fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            x: sanitize_finite(x),
            y: sanitize_finite(y),
            width: sanitize_finite(width).max(0.0),
            height: sanitize_finite(height).max(0.0),
        }
    }

    /// Translates viewport-relative CSS coordinates into logical window coordinates using
    /// [`ResponsiveLayout::web_viewport_rect`] (which already incorporates [`crate::SafeAreaInsets`],
    /// [`crate::ChromePlacement`], and sidebar geometry).
    #[must_use]
    pub fn translate_to_window(&self, layout: &ResponsiveLayout) -> Self {
        let origin_x = layout.web_viewport_rect.x as f32;
        let origin_y = layout.web_viewport_rect.y as f32;
        Self::new(
            origin_x + sanitize_finite(self.x),
            origin_y + sanitize_finite(self.y),
            self.width,
            self.height,
        )
    }

    /// Translates viewport-relative CSS coordinates into physical device-pixel window coordinates
    /// by applying [`Self::translate_to_window`] and scaling by
    /// [`ResponsiveLayout::scale_metrics`]'s `scale_factor`.
    #[must_use]
    pub fn to_physical_window_bounds(&self, layout: &ResponsiveLayout) -> Self {
        let logical = self.translate_to_window(layout);
        let scale = sanitize_finite(layout.scale_metrics.scale_factor).max(1.0);
        Self::new(
            logical.x * scale,
            logical.y * scale,
            logical.width * scale,
            logical.height * scale,
        )
    }

    /// Converts a logical [`Rect`] into [`ViewportBounds`].
    #[must_use]
    pub const fn from_layout_rect(rect: Rect) -> Self {
        Self {
            x: rect.x as f32,
            y: rect.y as f32,
            width: rect.width as f32,
            height: rect.height as f32,
        }
    }

    /// Converts these bounds into an [`accesskit::Rect`] (`x0..x1`, `y0..y1`).
    #[cfg(feature = "accesskit")]
    #[must_use]
    pub fn to_accesskit_rect(&self) -> accesskit::Rect {
        let x0 = f64::from(sanitize_finite(self.x));
        let y0 = f64::from(sanitize_finite(self.y));
        let w = f64::from(sanitize_finite(self.width).max(0.0));
        let h = f64::from(sanitize_finite(self.height).max(0.0));
        accesskit::Rect {
            x0,
            y0,
            x1: x0 + w,
            y1: y0 + h,
        }
    }
}

/// Engine-agnostic semantic role for projected web viewport accessibility nodes.
///
/// Mirrors ARIA/HTML5 roles without creating a Cargo dependency from `browser-ui` on `web-engine`,
/// preserving the strict workspace DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewportNodeRole {
    /// Root web document container.
    Document,
    /// Section heading (`<h1>`–`<h6>`).
    Heading,
    /// Paragraph block.
    Paragraph,
    /// Interactive hyperlink.
    Link,
    /// Interactive push button.
    Button,
    /// Editable text input or textarea.
    TextBox,
    /// Source code block.
    CodeBlock,
    /// Graphical image.
    Image,
    /// Navigation landmark.
    Navigation,
    /// Generic landmark region.
    Region,
    /// Generic structural container.
    #[default]
    Generic,
    /// Ordered or unordered list container.
    List,
    /// Item inside a list.
    ListItem,
    /// Checkable control (`checkbox` / `switch`).
    CheckBox,
    /// Mutually exclusive radio button.
    Radio,
    /// Dropdown or combo-box selection control.
    ComboBox,
    /// Tabular data container.
    Table,
    /// Row inside a table or grid.
    Row,
    /// Cell inside a table row.
    Cell,
    /// Form landmark container.
    Form,
    /// Primary content landmark (`<main>`).
    Main,
    /// Site-wide header landmark (`banner`).
    Banner,
    /// Site-wide footer landmark (`contentinfo`).
    ContentInfo,
    /// Search landmark.
    Search,
    /// Self-contained article composition.
    Article,
    /// Modal or non-modal dialog.
    Dialog,
    /// Assertive live alert region.
    Alert,
    /// Polite live status region.
    Status,
    /// Tab header within a tab list.
    Tab,
    /// Container of tab headers.
    TabList,
    /// Content panel associated with an active tab.
    TabPanel,
    /// Grouping container for related UI controls (`<fieldset>`, `role="group"`).
    Group,
    /// Range slider input (`<input type="range">`, `role="slider"`).
    Slider,
    /// Numeric spinbutton input (`<input type="number">`, `role="spinbutton"`).
    SpinButton,
    /// Task progress indicator (`<progress>`, `role="progressbar"`).
    ProgressBar,
    /// Scalar gauge within a known range (`<meter>`, `role="meter"`).
    Meter,
    /// Selectable option within a listbox or `<select>` (`<option>`, `role="option"`).
    Option,
    /// Column header cell within a table (`<th>`, `<th scope="col">`, `role="columnheader"`).
    ColumnHeader,
    /// Row header cell within a table (`<th scope="row">`, `role="rowheader"`).
    RowHeader,
    /// Disclosure toggle summary control (`<summary>`, `role="disclosuretriangle"`).
    DisclosureTriangle,
    /// Expandable disclosure container (`<details>`, `role="details"`).
    Details,
}

impl ViewportNodeRole {
    /// Returns `true` when this role represents an interactive control that can be activated.
    #[must_use]
    pub const fn is_interactive(self) -> bool {
        matches!(
            self,
            Self::Button
                | Self::Link
                | Self::TextBox
                | Self::CheckBox
                | Self::Radio
                | Self::ComboBox
                | Self::Tab
                | Self::Slider
                | Self::SpinButton
                | Self::Option
                | Self::DisclosureTriangle
        )
    }

    /// Maps this [`ViewportNodeRole`] to its corresponding [`accesskit::Role`].
    #[cfg(feature = "accesskit")]
    #[must_use]
    pub const fn to_accesskit_role(self) -> accesskit::Role {
        match self {
            Self::Document => accesskit::Role::Document,
            Self::Heading => accesskit::Role::Heading,
            Self::Paragraph => accesskit::Role::Paragraph,
            Self::Link => accesskit::Role::Link,
            Self::Button => accesskit::Role::Button,
            Self::TextBox => accesskit::Role::TextInput,
            Self::CodeBlock => accesskit::Role::Code,
            Self::Image => accesskit::Role::Image,
            Self::Navigation => accesskit::Role::Navigation,
            Self::Region => accesskit::Role::Region,
            Self::Generic => accesskit::Role::GenericContainer,
            Self::List => accesskit::Role::List,
            Self::ListItem => accesskit::Role::ListItem,
            Self::CheckBox => accesskit::Role::CheckBox,
            Self::Radio => accesskit::Role::RadioButton,
            Self::ComboBox => accesskit::Role::ComboBox,
            Self::Table => accesskit::Role::Table,
            Self::Row => accesskit::Role::Row,
            Self::Cell => accesskit::Role::Cell,
            Self::Form => accesskit::Role::Form,
            Self::Main => accesskit::Role::Main,
            Self::Banner => accesskit::Role::Banner,
            Self::ContentInfo => accesskit::Role::ContentInfo,
            Self::Search => accesskit::Role::Search,
            Self::Article => accesskit::Role::Article,
            Self::Dialog => accesskit::Role::Dialog,
            Self::Alert => accesskit::Role::Alert,
            Self::Status => accesskit::Role::Status,
            Self::Tab => accesskit::Role::Tab,
            Self::TabList => accesskit::Role::TabList,
            Self::TabPanel => accesskit::Role::TabPanel,
            Self::Group => accesskit::Role::Group,
            Self::Slider => accesskit::Role::Slider,
            Self::SpinButton => accesskit::Role::SpinButton,
            Self::ProgressBar => accesskit::Role::ProgressIndicator,
            Self::Meter => accesskit::Role::Meter,
            Self::Option => accesskit::Role::ListBoxOption,
            Self::ColumnHeader => accesskit::Role::ColumnHeader,
            Self::RowHeader => accesskit::Role::RowHeader,
            Self::DisclosureTriangle => accesskit::Role::DisclosureTriangle,
            Self::Details => accesskit::Role::Details,
        }
    }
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
    /// Window-coordinate logical bounding box translated via [`ResponsiveLayout`].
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

/// Projected web viewport accessibility subtree mounted under the shell's
/// `WEB_VIEWPORT_NODE_ID` host landmark.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewportAccessibilitySubtree {
    /// Active page URL associated with this viewport subtree.
    pub url: String,
    /// Document title exposed as the accessible name of the viewport landmark.
    pub title: String,
    /// Top-level viewport node IDs attached directly beneath the viewport host node.
    pub root_ids: Vec<u64>,
    /// All projected viewport nodes keyed by engine-local `u64` identifier.
    pub nodes: BTreeMap<u64, ViewportAccessibilityNode>,
    /// Deterministic sequential keyboard focus order of focusable, enabled, visible viewport
    /// node IDs (WCAG 2.2 SC 2.4.3).
    pub focus_order: Vec<u64>,
    /// Currently focused viewport node ID, if focus is inside the viewport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focused_node_id: Option<u64>,
    /// Window-coordinate content rectangle of the web viewport (`ResponsiveLayout::web_viewport_rect`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport_rect: Option<Rect>,
    /// Display scale factor active when [`ViewportAccessibilityNode::window_bounds`] were computed.
    #[serde(default = "default_scale_factor")]
    pub scale_factor: f32,
    /// Current horizontal scroll offset in logical CSS pixels.
    #[serde(default)]
    pub scroll_x: f32,
    /// Current vertical scroll offset in logical CSS pixels.
    #[serde(default)]
    pub scroll_y: f32,
    /// Maximum horizontal scroll offset in logical CSS pixels.
    #[serde(default)]
    pub max_scroll_x: f32,
    /// Maximum vertical scroll offset in logical CSS pixels.
    #[serde(default)]
    pub max_scroll_y: f32,
    /// BCP 47 language tag for the viewport subtree.
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for ViewportAccessibilitySubtree {
    fn default() -> Self {
        Self {
            url: String::new(),
            title: String::new(),
            root_ids: Vec::new(),
            nodes: BTreeMap::new(),
            focus_order: Vec::new(),
            focused_node_id: None,
            viewport_rect: None,
            scale_factor: 1.0,
            scroll_x: 0.0,
            scroll_y: 0.0,
            max_scroll_x: 0.0,
            max_scroll_y: 0.0,
            lang: default_ui_language(),
        }
    }
}

impl ViewportAccessibilitySubtree {
    /// Returns `true` when the document overflows the viewport along either axis.
    #[must_use]
    pub fn is_scrollable(&self) -> bool {
        self.max_scroll_x > 0.0 || self.max_scroll_y > 0.0
    }

    /// Recomputes window-coordinate bounding boxes for all nodes in this subtree from their
    /// `viewport_bounds` using `layout.web_viewport_rect` and `layout.scale_metrics.scale_factor`,
    /// re-clamping stored scroll offsets when viewport dimensions change.
    pub fn translate_bounds(&mut self, layout: &ResponsiveLayout) {
        let prev_rect = self.viewport_rect;
        let prev_scroll_x = sanitize_finite(self.scroll_x).max(0.0);
        let prev_scroll_y = sanitize_finite(self.scroll_y).max(0.0);
        let mut max_scroll_x = sanitize_finite(self.max_scroll_x).max(0.0);
        let mut max_scroll_y = sanitize_finite(self.max_scroll_y).max(0.0);

        if let Some(old_rect) = prev_rect
            && (old_rect.width != layout.web_viewport_rect.width
                || old_rect.height != layout.web_viewport_rect.height)
        {
            let doc_width = old_rect.width as f32 + max_scroll_x;
            let doc_height = old_rect.height as f32 + max_scroll_y;
            max_scroll_x = (doc_width - layout.web_viewport_rect.width as f32).max(0.0);
            max_scroll_y = (doc_height - layout.web_viewport_rect.height as f32).max(0.0);
        }

        let clamped_scroll_x = prev_scroll_x.min(max_scroll_x);
        let clamped_scroll_y = prev_scroll_y.min(max_scroll_y);
        let shift_x = prev_scroll_x - clamped_scroll_x;
        let shift_y = prev_scroll_y - clamped_scroll_y;

        self.max_scroll_x = max_scroll_x;
        self.max_scroll_y = max_scroll_y;
        self.scroll_x = clamped_scroll_x;
        self.scroll_y = clamped_scroll_y;
        self.viewport_rect = Some(layout.web_viewport_rect);
        self.scale_factor = sanitize_finite(layout.scale_metrics.scale_factor).max(1.0);
        for node in self.nodes.values_mut() {
            if let Some(bounds) = node.viewport_bounds.as_mut()
                && (shift_x.abs() > f32::EPSILON || shift_y.abs() > f32::EPSILON)
            {
                bounds.x = sanitize_finite(bounds.x + shift_x);
                bounds.y = sanitize_finite(bounds.y + shift_y);
            }
            node.window_bounds = node
                .viewport_bounds
                .map(|bounds| bounds.translate_to_window(layout));
        }
    }

    /// Updates the BCP 47 `lang` tag on the subtree and all projected viewport nodes.
    pub fn set_lang(&mut self, lang: impl Into<String>) {
        let lang = lang.into();
        for node in self.nodes.values_mut() {
            node.lang.clone_from(&lang);
        }
        self.lang = lang;
    }

    /// Returns the first sequentially focusable viewport node ID in focus order, if any.
    #[must_use]
    pub fn first_focusable(&self) -> Option<u64> {
        self.focus_order
            .iter()
            .copied()
            .find(|id| self.is_sequentially_focusable(*id))
    }

    /// Returns the last sequentially focusable viewport node ID in focus order, if any.
    #[must_use]
    pub fn last_focusable(&self) -> Option<u64> {
        self.focus_order
            .iter()
            .rev()
            .copied()
            .find(|id| self.is_sequentially_focusable(*id))
    }

    /// Returns the next sequentially focusable viewport node ID after `current`, or `None` when
    /// `current` is at the end of the viewport (signaling a forward boundary exit back to chrome).
    ///
    /// When `current` is a programmatically focusable node (e.g. `tabindex="-1"`) that is present
    /// in `nodes` but excluded from `focus_order`, traversal continues to the next sequentially
    /// focusable node in document order.
    #[must_use]
    pub fn next_focusable(&self, current: u64) -> Option<u64> {
        if let Some(pos) = self.focus_order.iter().position(|&id| id == current) {
            return self.focus_order[pos + 1..]
                .iter()
                .copied()
                .find(|id| self.is_sequentially_focusable(*id));
        }
        if !self.nodes.contains_key(&current) {
            return None;
        }
        let doc_order = self.document_order_ids();
        let pos = doc_order.iter().position(|&id| id == current)?;
        doc_order[pos + 1..]
            .iter()
            .copied()
            .find(|id| self.is_sequentially_focusable(*id))
    }

    /// Returns the previous sequentially focusable viewport node ID before `current`, or `None`
    /// when `current` is at the start of the viewport (signaling a backward boundary exit back to
    /// chrome).
    ///
    /// When `current` is a programmatically focusable node (e.g. `tabindex="-1"`) that is present
    /// in `nodes` but excluded from `focus_order`, traversal continues to the previous sequentially
    /// focusable node in document order.
    #[must_use]
    pub fn previous_focusable(&self, current: u64) -> Option<u64> {
        if let Some(pos) = self.focus_order.iter().position(|&id| id == current) {
            return self.focus_order[..pos]
                .iter()
                .rev()
                .copied()
                .find(|id| self.is_sequentially_focusable(*id));
        }
        if !self.nodes.contains_key(&current) {
            return None;
        }
        let doc_order = self.document_order_ids();
        let pos = doc_order.iter().position(|&id| id == current)?;
        doc_order[..pos]
            .iter()
            .rev()
            .copied()
            .find(|id| self.is_sequentially_focusable(*id))
    }

    /// Returns `true` if `node_id` exists in this subtree and can receive keyboard or programmatic
    /// focus.
    #[must_use]
    pub fn is_focusable(&self, node_id: u64) -> bool {
        self.nodes
            .get(&node_id)
            .is_some_and(ViewportAccessibilityNode::can_receive_focus)
    }

    fn is_sequentially_focusable(&self, node_id: u64) -> bool {
        self.nodes
            .get(&node_id)
            .is_some_and(ViewportAccessibilityNode::can_receive_sequential_focus)
    }

    fn document_order_ids(&self) -> Vec<u64> {
        let mut order = Vec::with_capacity(self.nodes.len());
        let mut visited = HashSet::with_capacity(self.nodes.len());
        for &root_id in &self.root_ids {
            self.collect_document_order(root_id, &mut visited, &mut order);
        }
        if self.nodes.keys().any(|id| !visited.contains(id)) {
            let mut referenced_children = HashSet::with_capacity(self.nodes.len());
            for node in self.nodes.values() {
                referenced_children.extend(node.children.iter().copied());
            }
            for &id in self.nodes.keys() {
                if !visited.contains(&id) && !referenced_children.contains(&id) {
                    self.collect_document_order(id, &mut visited, &mut order);
                }
            }
            for &id in self.nodes.keys() {
                if !visited.contains(&id) {
                    self.collect_document_order(id, &mut visited, &mut order);
                }
            }
        }
        order
    }

    fn collect_document_order(
        &self,
        start_id: u64,
        visited: &mut HashSet<u64>,
        order: &mut Vec<u64>,
    ) {
        let mut stack = vec![(start_id, false)];
        while let Some((node_id, ancestor_hidden)) = stack.pop() {
            if !visited.insert(node_id) {
                continue;
            }
            let Some(node) = self.nodes.get(&node_id) else {
                continue;
            };
            let is_hidden = ancestor_hidden || node.hidden;
            if !is_hidden {
                order.push(node_id);
            }
            for &child_id in node.children.iter().rev() {
                if !visited.contains(&child_id) {
                    stack.push((child_id, is_hidden));
                }
            }
        }
    }
}
