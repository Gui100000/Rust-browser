use serde::{Deserialize, Serialize};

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
