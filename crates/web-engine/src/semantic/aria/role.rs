use serde::{Deserialize, Serialize};

use crate::dom::ElementData;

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
