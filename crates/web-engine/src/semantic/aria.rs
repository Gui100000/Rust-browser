use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::dom::ElementData;

use super::SemanticNode;

/// Stable semantic node identifier within a [`super::SemanticGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub u64);

/// Compact ARIA / semantic role for AI-native DOM representation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AriaRole {
    /// Root document or page body (`<html>`, `<body>`, `role="document"`).
    Document,
    /// Section heading (`<h1>`–`<h6>`, `role="heading"`).
    Heading,
    /// Paragraph text block (`<p>`, `role="paragraph"`).
    Paragraph,
    /// Hyperlink (`<a href="...">`, `role="link"`).
    Link,
    /// Interactive push button (`<button>`, `<input type="submit">`, `role="button"`).
    Button,
    /// Editable text input (`<input type="text">`, `<textarea>`, `role="textbox"`).
    TextBox,
    /// Preformatted or inline source code block (`<pre>`, `<code>`, `role="code"`).
    CodeBlock,
    /// Graphical image (`<img>`, `role="img"`).
    Image,
    /// Navigation landmark (`<nav>`, `role="navigation"`).
    Navigation,
    /// Generic landmark region (`<section>`, `<aside>`, `role="region"`).
    Region,
    /// Generic structural container with no stronger semantic role (`<div>`, `<span>`).
    #[default]
    Generic,
    /// Ordered or unordered list container (`<ul>`, `<ol>`, `role="list"`).
    List,
    /// Single item within a list (`<li>`, `role="listitem"`).
    ListItem,
    /// Two-state or tri-state checkable control (`<input type="checkbox">`, `role="checkbox"`).
    #[serde(alias = "checkbox")]
    CheckBox,
    /// Mutually exclusive radio button (`<input type="radio">`, `role="radio"`).
    Radio,
    /// Dropdown or composite selection control (`<select>`, `role="combobox"`, `role="listbox"`).
    ComboBox,
    /// Tabular data container (`<table>`, `role="table"`, `role="grid"`).
    Table,
    /// Row within a table or grid (`<tr>`, `role="row"`).
    Row,
    /// Data or header cell within a table row (`<td>`, `<th>`, `role="cell"`).
    Cell,
    /// Form landmark container (`<form>`, `role="form"`).
    Form,
    /// Primary content landmark (`<main>`, `role="main"`).
    Main,
    /// Site-wide header landmark (`<header>`, `role="banner"`).
    Banner,
    /// Site-wide footer landmark (`<footer>`, `role="contentinfo"`).
    ContentInfo,
    /// Search landmark (`<search>`, `role="search"`).
    Search,
    /// Self-contained composition (`<article>`, `role="article"`).
    Article,
    /// Modal or non-modal dialog (`<dialog>`, `role="dialog"`, `role="alertdialog"`).
    Dialog,
    /// Assertive live alert message (`role="alert"`).
    Alert,
    /// Polite live status message (`<output>`, `role="status"`).
    Status,
    /// Interactive tab header within a tab list (`role="tab"`).
    Tab,
    /// Container of [`AriaRole::Tab`] controls (`role="tablist"`).
    TabList,
    /// Content panel associated with an active tab (`role="tabpanel"`).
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

impl AriaRole {
    /// Returns the exact static variant name of this role for zero-allocation hashing and display.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Document => "Document",
            Self::Heading => "Heading",
            Self::Paragraph => "Paragraph",
            Self::Link => "Link",
            Self::Button => "Button",
            Self::TextBox => "TextBox",
            Self::CodeBlock => "CodeBlock",
            Self::Image => "Image",
            Self::Navigation => "Navigation",
            Self::Region => "Region",
            Self::Generic => "Generic",
            Self::List => "List",
            Self::ListItem => "ListItem",
            Self::CheckBox => "CheckBox",
            Self::Radio => "Radio",
            Self::ComboBox => "ComboBox",
            Self::Table => "Table",
            Self::Row => "Row",
            Self::Cell => "Cell",
            Self::Form => "Form",
            Self::Main => "Main",
            Self::Banner => "Banner",
            Self::ContentInfo => "ContentInfo",
            Self::Search => "Search",
            Self::Article => "Article",
            Self::Dialog => "Dialog",
            Self::Alert => "Alert",
            Self::Status => "Status",
            Self::Tab => "Tab",
            Self::TabList => "TabList",
            Self::TabPanel => "TabPanel",
            Self::Group => "Group",
            Self::Slider => "Slider",
            Self::SpinButton => "SpinButton",
            Self::ProgressBar => "ProgressBar",
            Self::Meter => "Meter",
            Self::Option => "Option",
            Self::ColumnHeader => "ColumnHeader",
            Self::RowHeader => "RowHeader",
            Self::DisclosureTriangle => "DisclosureTriangle",
            Self::Details => "Details",
        }
    }

    /// Returns the static ASCII byte representation of this role for zero-allocation hashing.
    #[must_use]
    pub const fn as_hash_bytes(&self) -> &'static [u8] {
        self.as_str().as_bytes()
    }

    /// Returns `true` if this role represents an interactive UI control for Set-of-Mark grounding.
    #[must_use]
    pub const fn is_interactive(&self) -> bool {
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

    /// Returns `true` if this role is an ARIA live region role (`Alert` or `Status`).
    #[must_use]
    pub const fn is_live_region(&self) -> bool {
        matches!(self, Self::Alert | Self::Status)
    }

    /// Returns `true` if this role is an ARIA landmark role.
    #[must_use]
    pub const fn is_landmark(&self) -> bool {
        matches!(
            self,
            Self::Navigation
                | Self::Main
                | Self::Form
                | Self::Banner
                | Self::ContentInfo
                | Self::Search
                | Self::Region
        )
    }

    /// Parses an explicit ARIA `role="..."` attribute value.
    #[must_use]
    pub fn from_aria_attr(role: &str) -> Option<Self> {
        match role.trim().to_ascii_lowercase().as_str() {
            "document" => Some(Self::Document),
            "heading" => Some(Self::Heading),
            "paragraph" => Some(Self::Paragraph),
            "link" => Some(Self::Link),
            "button" => Some(Self::Button),
            "textbox" | "searchbox" => Some(Self::TextBox),
            "code" => Some(Self::CodeBlock),
            "img" | "image" => Some(Self::Image),
            "navigation" => Some(Self::Navigation),
            "region" => Some(Self::Region),
            "list" => Some(Self::List),
            "listitem" => Some(Self::ListItem),
            "checkbox" | "switch" => Some(Self::CheckBox),
            "radio" => Some(Self::Radio),
            "combobox" | "listbox" => Some(Self::ComboBox),
            "table" | "grid" => Some(Self::Table),
            "row" => Some(Self::Row),
            "cell" | "gridcell" => Some(Self::Cell),
            "columnheader" => Some(Self::ColumnHeader),
            "rowheader" => Some(Self::RowHeader),
            "slider" => Some(Self::Slider),
            "spinbutton" => Some(Self::SpinButton),
            "progressbar" => Some(Self::ProgressBar),
            "meter" => Some(Self::Meter),
            "option" => Some(Self::Option),
            "disclosuretriangle" | "disclosure_triangle" | "summary" => {
                Some(Self::DisclosureTriangle)
            }
            "details" => Some(Self::Details),
            "form" => Some(Self::Form),
            "main" => Some(Self::Main),
            "banner" => Some(Self::Banner),
            "contentinfo" => Some(Self::ContentInfo),
            "search" => Some(Self::Search),
            "article" => Some(Self::Article),
            "dialog" | "alertdialog" => Some(Self::Dialog),
            "alert" => Some(Self::Alert),
            "status" => Some(Self::Status),
            "tab" => Some(Self::Tab),
            "tablist" => Some(Self::TabList),
            "tabpanel" => Some(Self::TabPanel),
            "group" => Some(Self::Group),
            "generic" | "presentation" | "none" => Some(Self::Generic),
            _ => None,
        }
    }

    /// Infers the implicit HTML5 ARIA role from an element's tag name and attributes.
    #[must_use]
    pub fn from_html_element(el: &ElementData) -> Self {
        if let Some(explicit) = el.attr("role").and_then(Self::from_aria_attr) {
            return explicit;
        }
        match el.tag_name.as_str() {
            "body" | "html" => Self::Document,
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => Self::Heading,
            "p" => Self::Paragraph,
            "a" if el.attr("href").is_some() => Self::Link,
            "button" => Self::Button,
            "input" => match el
                .attr("type")
                .unwrap_or("text")
                .to_ascii_lowercase()
                .as_str()
            {
                "button" | "submit" | "reset" => Self::Button,
                "checkbox" => Self::CheckBox,
                "radio" => Self::Radio,
                "range" => Self::Slider,
                "number" => Self::SpinButton,
                _ => Self::TextBox,
            },
            "textarea" => Self::TextBox,
            "select" => Self::ComboBox,
            "option" => Self::Option,
            "optgroup" => Self::Group,
            "progress" => Self::ProgressBar,
            "meter" => Self::Meter,
            "details" => Self::Details,
            "summary" => Self::DisclosureTriangle,
            "pre" | "code" => Self::CodeBlock,
            "img" => {
                let has_empty_alt = el.attr("alt").is_some_and(str::is_empty);
                let has_aria_label = el.attr("aria-label").is_some_and(|v| !v.trim().is_empty())
                    || el
                        .attr("aria-labelledby")
                        .is_some_and(|v| !v.trim().is_empty());
                if has_empty_alt && !has_aria_label {
                    Self::Generic
                } else {
                    Self::Image
                }
            }
            "nav" => Self::Navigation,
            "section" | "aside" => Self::Region,
            "ul" | "ol" => Self::List,
            "li" => Self::ListItem,
            "table" => Self::Table,
            "tr" => Self::Row,
            "td" => Self::Cell,
            "th" => {
                if el.attr("scope").is_some_and(|scope| {
                    let trimmed = scope.trim();
                    trimmed.eq_ignore_ascii_case("row") || trimmed.eq_ignore_ascii_case("rowgroup")
                }) {
                    Self::RowHeader
                } else {
                    Self::ColumnHeader
                }
            }
            "form" => Self::Form,
            "main" => Self::Main,
            "header" => Self::Banner,
            "footer" => Self::ContentInfo,
            "search" => Self::Search,
            "article" => Self::Article,
            "dialog" => Self::Dialog,
            "output" => Self::Status,
            "fieldset" => Self::Group,
            _ => Self::Generic,
        }
    }
}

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

/// Typed WAI-ARIA states and properties for a [`SemanticNode`] (WCAG 2.2 SC 4.1.2 & 4.1.3).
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
    pub(super) fn apply_to_attributes(&self, attrs: &mut BTreeMap<String, String>) {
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

pub(super) fn is_hidden_from_attributes(attrs: &BTreeMap<String, String>) -> bool {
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

/// Logical layout bounding box used for Set-of-Mark visual grounding.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BoundingBox {
    /// Horizontal offset from the viewport origin in CSS pixels.
    pub x: f32,
    /// Vertical offset from the viewport origin in CSS pixels.
    pub y: f32,
    /// Box width in CSS pixels.
    pub width: f32,
    /// Box height in CSS pixels.
    pub height: f32,
}

/// Extracted navigation hyperlink from a [`super::SemanticGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavigationLink {
    /// Stable [`NodeId`] of the link node in the [`super::SemanticGraph`].
    pub node_id: NodeId,
    /// Target `href` attribute value.
    pub href: String,
    /// Accessible link text.
    pub text: String,
    /// Optional `rel` link relationship attribute.
    pub rel: Option<String>,
}

/// Configurable filter excluding volatile attributes and subtrees from stability hashing.
///
/// Used by [`super::SemanticGraph::stability_root_hash`] and [`super::SemanticGraph::stability_root_hash_with_filter`]
/// so ticking clocks, rotating CSP nonces, dynamic inline styles, and `<canvas>` elements do not
/// perturb anti-loop circuit breakers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolatilityFilter {
    /// Lowercase attribute names excluded from stability hashing (e.g. `style`, `nonce`,
    /// `data-timestamp`, `data-request-id`).
    pub excluded_attributes: BTreeSet<String>,
    /// Lowercase ARIA `role` attribute values whose entire subtrees are excluded (e.g. `timer`).
    pub excluded_roles: BTreeSet<String>,
    /// Lowercase HTML tag names (stored via `tag`/`data-tag` attributes) whose entire subtrees are
    /// excluded (e.g. `canvas`).
    pub excluded_tags: BTreeSet<String>,
    /// When `true`, nodes with explicit `aria-live="polite"` (and their subtrees) are excluded.
    pub exclude_polite_live_regions: bool,
    /// When `true`, CSS animation/transition utility classes are stripped from `class` attributes.
    pub exclude_animation_classes: bool,
}

impl Default for VolatilityFilter {
    fn default() -> Self {
        Self {
            excluded_attributes: ["style", "nonce", "data-timestamp", "data-request-id"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            excluded_roles: ["timer"].into_iter().map(str::to_owned).collect(),
            excluded_tags: ["canvas"].into_iter().map(str::to_owned).collect(),
            exclude_polite_live_regions: true,
            exclude_animation_classes: true,
        }
    }
}

fn contains_trimmed_ascii_lowercase(set: &BTreeSet<String>, value: &str) -> bool {
    let trimmed = value.trim();
    if !trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        return set.contains(trimmed);
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() <= 128 {
        let mut buf = [0u8; 128];
        buf[..bytes.len()].copy_from_slice(bytes);
        buf[..bytes.len()].make_ascii_lowercase();
        if let Ok(lower) = std::str::from_utf8(&buf[..bytes.len()]) {
            return set.contains(lower);
        }
    }
    set.iter().any(|entry| {
        entry.len() == bytes.len()
            && entry
                .bytes()
                .zip(bytes.iter().copied())
                .all(|(e, t)| e == t.to_ascii_lowercase())
    })
}

#[inline]
fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

#[inline]
pub(super) fn is_animation_class_token(tok: &str) -> bool {
    starts_with_ignore_ascii_case(tok, "animate-")
        || starts_with_ignore_ascii_case(tok, "transition-")
        || starts_with_ignore_ascii_case(tok, "fade-")
        || tok.eq_ignore_ascii_case("animate")
        || tok.eq_ignore_ascii_case("pulse")
        || tok.eq_ignore_ascii_case("spin")
        || tok.eq_ignore_ascii_case("bounce")
}

impl VolatilityFilter {
    /// Returns `true` if the given attribute name is considered volatile under this filter.
    #[must_use]
    pub fn is_volatile_attribute(&self, name: &str) -> bool {
        contains_trimmed_ascii_lowercase(&self.excluded_attributes, name)
    }

    /// Returns `true` if `node` (and its entire subtree) should be excluded from stability hashing.
    #[must_use]
    pub fn is_volatile_node(&self, node: &SemanticNode) -> bool {
        if let Some(role_attr) = node.attributes.get("role")
            && contains_trimmed_ascii_lowercase(&self.excluded_roles, role_attr)
        {
            return true;
        }
        if let Some(tag_attr) = node
            .attributes
            .get("tag")
            .or_else(|| node.attributes.get("data-tag"))
            && contains_trimmed_ascii_lowercase(&self.excluded_tags, tag_attr)
        {
            return true;
        }
        self.exclude_polite_live_regions
            && node
                .attributes
                .get("aria-live")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("polite"))
    }

    /// Strips animation/transition class tokens from a `class` attribute value when
    /// [`Self::exclude_animation_classes`] is enabled.
    #[must_use]
    pub fn filter_class_value(&self, value: &str) -> String {
        if !self.exclude_animation_classes {
            return value.to_owned();
        }
        value
            .split_whitespace()
            .filter(|tok| !is_animation_class_token(tok))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Traversal statistics emitted by [`super::SemanticGraph::diff_with_stats`] to verify O(1) subtree pruning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiffStats {
    /// Number of node comparisons visited during top-down diffing.
    pub visited_nodes: usize,
    /// Number of unchanged subtrees pruned in O(1) via matching cached `subtree_hash`.
    pub pruned_subtrees: usize,
}
