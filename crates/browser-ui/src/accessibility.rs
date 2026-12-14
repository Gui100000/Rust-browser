//! Toolkit-agnostic WCAG 2.2 accessibility primitives for `browser-ui`.
//!
//! These data-driven models keep `browser-ui` decoupled from concrete GUI toolkits
//! (`iced`/`egui`) and OS screen-reader bindings while providing programmatically
//! determinable roles, names, states, live-region announcements, focus order,
//! tree-tab hierarchy, and URL-bar metadata suitable for Phase 4+ `AccessKit` adapters.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

use browser_core::{TabId, TabState, TabSummary, default_ui_language};
use serde::{Deserialize, Serialize};

use crate::browsing::{BrowserDrawerKind, TabNavigationState};
use crate::handoff_ui::HandoffSwitchState;
use crate::layout::{Rect, ResponsiveLayout};
use crate::safety_prompt::SafetyPromptModel;

/// Base offset partitioning viewport accessibility node IDs into a namespace completely
/// disjoint from chrome landmarks (`1..999`), modal safety-prompt actions (`1_000..999_999`),
/// and tree-tab nodes (`1_000_000..u32::MAX`).
pub const VIEWPORT_NODE_ID_BASE: u64 = 1_u64 << 32;

const fn default_scale_factor() -> f32 {
    1.0
}

fn sanitize_finite(value: f32) -> f32 {
    if value.is_finite() { value } else { 0.0 }
}

/// Toolkit-agnostic semantic role aligned with WCAG 2.2 SC 4.1.2 and AccessKit/ARIA roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessibleRole {
    /// Hierarchical tree container (e.g., vertical tree-tab list).
    Tree,
    /// Individual item within a [`Self::Tree`].
    TreeItem,
    /// Single-line text entry control (e.g., URL/address bar).
    TextInput,
    /// Polite live-region status message (WCAG 2.2 SC 4.1.3 / ARIA22).
    Status,
    /// Assertive alert live region for urgent interruptions (WCAG 2.2 SC 4.1.3 / ARIA19).
    Alert,
    /// Blocking safety or confirmation dialog requiring human decision.
    AlertDialog,
    /// Keyboard- and pointer-activatable action button.
    Button,
}

/// Live-region announcement politeness for screen readers (WCAG 2.2 SC 4.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LivePoliteness {
    /// Announced when assistive technology is idle (routine mode transitions).
    Polite,
    /// Announced immediately, interrupting current speech (emergency stops, circuit breaker).
    Assertive,
}

/// Live-region status announcement payload emitted without moving keyboard focus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusAnnouncement {
    /// Semantic live-region role ([`AccessibleRole::Status`] or [`AccessibleRole::Alert`]).
    pub role: AccessibleRole,
    /// Screen-reader announcement urgency (polite vs. assertive).
    pub politeness: LivePoliteness,
    /// Human-readable message spoken or displayed by assistive technologies.
    pub message: String,
    /// Monotonically increasing sequence identifier used to detect new announcements.
    pub sequence: u64,
    /// BCP 47 language tag for this announcement (WCAG 2.2 SC 3.1.1 / 3.1.2).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for StatusAnnouncement {
    fn default() -> Self {
        Self::polite("Ready", 0)
    }
}

impl StatusAnnouncement {
    /// Creates a polite `Status` announcement (WCAG 2.2 SC 4.1.3 / ARIA22).
    #[must_use]
    pub fn polite(message: impl Into<String>, sequence: u64) -> Self {
        Self {
            role: AccessibleRole::Status,
            politeness: LivePoliteness::Polite,
            message: message.into(),
            sequence,
            lang: default_ui_language(),
        }
    }

    /// Creates an assertive `Alert` announcement (WCAG 2.2 SC 4.1.3 / ARIA19).
    #[must_use]
    pub fn assertive(message: impl Into<String>, sequence: u64) -> Self {
        Self {
            role: AccessibleRole::Alert,
            politeness: LivePoliteness::Assertive,
            message: message.into(),
            sequence,
            lang: default_ui_language(),
        }
    }

    /// Returns this announcement with its BCP 47 `lang` tag set to `lang`.
    #[must_use]
    pub fn with_lang(mut self, lang: impl Into<String>) -> Self {
        self.lang = lang.into();
        self
    }
}

/// Deterministic focusable landmark or interactive item within browser chrome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "target", content = "id", rename_all = "snake_case")]
pub enum ChromeFocusTarget {
    /// Address and search input bar.
    UrlBar,
    /// Tree-tab container landmark.
    TabTree,
    /// Specific visible tab node inside [`Self::TabTree`].
    TabItem(TabId),
    /// Human <-> AI handoff mode control.
    HandoffSwitch,
    /// Emergency stop action button.
    EmergencyStopButton,
    /// Granular settings panel landmark.
    SettingsPanel,
    /// Primary web content viewport.
    WebViewport,
    /// Specific focusable node inside the mounted web viewport accessibility subtree.
    ViewportNode(u64),
    /// Action button (by index) inside an active modal safety prompt.
    SafetyPromptAction(usize),
    /// Navigate Back chrome button.
    BackButton,
    /// Navigate Forward chrome button.
    ForwardButton,
    /// Reload / Stop chrome button.
    ReloadStopButton,
    /// New Tab chrome button.
    NewTabButton,
    /// Bookmarks drawer landmark.
    BookmarksDrawer,
    /// History drawer landmark.
    HistoryDrawer,
    /// Downloads drawer landmark.
    DownloadsDrawer,
    /// Live AI Inspector panel landmark.
    AiInspectorPanel,
    /// Segmented Action Log panel landmark.
    ActionLogPanel,
}

/// Visibility mode for the keyboard focus indicator (WCAG 2.2 SC 2.4.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusVisibleMode {
    /// High-visibility focus ring triggered by keyboard navigation.
    #[default]
    Keyboard,
    /// Pointer/touch interaction active.
    Pointer,
    /// Focus indicator hidden.
    Hidden,
}

/// Current keyboard focus state across browser chrome and modal overlays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FocusState {
    /// Landmark or control that currently holds keyboard focus.
    pub active_target: ChromeFocusTarget,
    /// Prior landmark saved when entering a modal overlay so focus can be restored on dismiss.
    pub previous_target: Option<ChromeFocusTarget>,
    /// Visibility policy for the focus indicator ring.
    pub focus_visible: FocusVisibleMode,
    /// Whether keyboard focus is currently scoped inside an active modal overlay.
    pub overlay_active: bool,
}

impl FocusState {
    /// Creates a new [`FocusState`] positioned on `initial_target`.
    #[must_use]
    pub const fn new(initial_target: ChromeFocusTarget) -> Self {
        Self {
            active_target: initial_target,
            previous_target: None,
            focus_visible: FocusVisibleMode::Keyboard,
            overlay_active: false,
        }
    }

    /// Moves focus directly to `target` with the specified focus-indicator visibility mode.
    pub fn move_to(&mut self, target: ChromeFocusTarget, visible: FocusVisibleMode) {
        self.active_target = target;
        self.focus_visible = visible;
    }

    /// Moves focus into a modal overlay while saving the prior landmark for safe restoration.
    pub fn enter_overlay(&mut self, overlay_target: ChromeFocusTarget) {
        if !self.overlay_active {
            self.previous_target = Some(self.active_target);
        }
        self.overlay_active = true;
        self.active_target = overlay_target;
        self.focus_visible = FocusVisibleMode::Keyboard;
    }

    /// Exits an active modal overlay and restores focus to the prior landmark (WCAG 2.2 SC 2.1.2).
    pub fn dismiss_overlay(&mut self) {
        if let Some(previous) = self.previous_target.take() {
            self.active_target = previous;
        }
        self.overlay_active = false;
        self.focus_visible = FocusVisibleMode::Keyboard;
    }
}

/// Accessible representation of a single tab within [`TabTreeModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabTreeNode {
    /// Unique identifier of the tab.
    pub tab_id: TabId,
    /// Effective parent tab identifier after cycle/orphan sanitization, if nested.
    pub parent_id: Option<TabId>,
    /// Display title of the tab.
    pub title: String,
    /// Current URL loaded in the tab.
    pub url: String,
    /// Programmatically determinable accessible name (falls back from title to URL to `"Untitled tab"`).
    pub accessible_name: String,
    /// Semantic role of the node ([`AccessibleRole::TreeItem`]).
    pub role: AccessibleRole,
    /// Zero-based nesting depth within the tab tree.
    pub depth: usize,
    /// Whether this tab's child branch is currently expanded.
    pub expanded: bool,
    /// Whether this tab has one or more direct child tabs.
    pub has_children: bool,
    /// Whether this tab is currently the active tab.
    pub active: bool,
    /// Whether this tab is currently visible (i.e., no ancestor is collapsed).
    pub visible: bool,
    /// BCP 47 language tag for this tab node's accessible metadata (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl TabTreeNode {
    /// Returns this tab tree node with its BCP 47 `lang` tag set to `lang`.
    #[must_use]
    pub fn with_lang(mut self, lang: impl Into<String>) -> Self {
        self.lang = lang.into();
        self
    }
}

/// Accessible hierarchical model of open browser tabs (WCAG 2.2 SC 1.3.1 & SC 4.1.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabTreeModel {
    /// Semantic role of the container ([`AccessibleRole::Tree`]).
    pub role: AccessibleRole,
    /// Programmatically determinable label for the tab tree landmark.
    pub accessible_name: String,
    /// Flattened depth-first list of open tab nodes.
    pub nodes: Vec<TabTreeNode>,
    /// Identifier of the currently active tab, if any.
    pub active_tab_id: Option<TabId>,
    /// BCP 47 language tag for the tab tree container (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for TabTreeModel {
    fn default() -> Self {
        Self {
            role: AccessibleRole::Tree,
            accessible_name: "Open tabs".to_owned(),
            nodes: Vec::new(),
            active_tab_id: None,
            lang: default_ui_language(),
        }
    }
}

impl TabTreeModel {
    /// Builds a deterministic depth-first [`TabTreeModel`] from a slice of [`TabSummary`] records.
    ///
    /// Handles missing parent references gracefully by promoting them to roots, guards against
    /// cyclic `parent_id` chains, and marks descendants of any collapsed ancestor as `visible = false`.
    #[must_use]
    pub fn from_tabs(tabs: &[TabSummary]) -> Self {
        Self::from_tabs_with_lang(tabs, default_ui_language())
    }

    /// Builds a deterministic depth-first [`TabTreeModel`] from `tabs` with the given BCP 47 `lang`.
    #[must_use]
    pub fn from_tabs_with_lang(tabs: &[TabSummary], lang: impl Into<String>) -> Self {
        let lang = lang.into();
        let by_id: BTreeMap<TabId, &TabSummary> = tabs.iter().map(|tab| (tab.id, tab)).collect();
        let mut children_map: BTreeMap<Option<TabId>, Vec<TabId>> = BTreeMap::new();

        for (&tab_id, tab) in &by_id {
            let effective_parent = tab
                .parent_id
                .filter(|parent| *parent != tab_id && by_id.contains_key(parent));
            children_map
                .entry(effective_parent)
                .or_default()
                .push(tab_id);
        }

        let mut nodes = Vec::with_capacity(by_id.len());
        let mut visited = HashSet::with_capacity(by_id.len());

        let roots = children_map.get(&None).cloned().unwrap_or_default();
        for root_id in roots {
            Self::append_subtree(
                root_id,
                None,
                0,
                true,
                &lang,
                &by_id,
                &children_map,
                &mut visited,
                &mut nodes,
            );
        }

        // Guard against disconnected cycles so no tab is silently dropped.
        for &tab_id in by_id.keys() {
            if !visited.contains(&tab_id) {
                Self::append_subtree(
                    tab_id,
                    None,
                    0,
                    true,
                    &lang,
                    &by_id,
                    &children_map,
                    &mut visited,
                    &mut nodes,
                );
            }
        }

        let active_tab_id = tabs.iter().find(|tab| tab.active).map(|tab| tab.id);

        Self {
            role: AccessibleRole::Tree,
            accessible_name: "Open tabs".to_owned(),
            nodes,
            active_tab_id,
            lang,
        }
    }

    /// Returns this tab tree with `lang` applied to both the tree container and every node.
    #[must_use]
    pub fn with_lang(mut self, lang: impl Into<String>) -> Self {
        self.set_lang(lang);
        self
    }

    /// Updates the BCP 47 `lang` tag on the tab tree container and every [`TabTreeNode`].
    pub fn set_lang(&mut self, lang: impl Into<String>) {
        let lang = lang.into();
        for node in &mut self.nodes {
            node.lang.clone_from(&lang);
        }
        self.lang = lang;
    }

    #[allow(clippy::too_many_arguments)]
    fn append_subtree(
        tab_id: TabId,
        effective_parent: Option<TabId>,
        depth: usize,
        parent_visible: bool,
        lang: &str,
        by_id: &BTreeMap<TabId, &TabSummary>,
        children_map: &BTreeMap<Option<TabId>, Vec<TabId>>,
        visited: &mut HashSet<TabId>,
        out: &mut Vec<TabTreeNode>,
    ) {
        if !visited.insert(tab_id) {
            return;
        }
        let Some(tab) = by_id.get(&tab_id) else {
            return;
        };

        let direct_children = children_map.get(&Some(tab_id));
        let has_children = direct_children.is_some_and(|list| !list.is_empty());
        let accessible_name = if !tab.title.trim().is_empty() {
            tab.title.clone()
        } else if !tab.url.trim().is_empty() {
            tab.url.clone()
        } else {
            "Untitled tab".to_owned()
        };

        out.push(TabTreeNode {
            tab_id,
            parent_id: effective_parent,
            title: tab.title.clone(),
            url: tab.url.clone(),
            accessible_name,
            role: AccessibleRole::TreeItem,
            depth,
            expanded: tab.expanded,
            has_children,
            active: tab.active,
            visible: parent_visible,
            lang: lang.to_owned(),
        });

        let children_visible = parent_visible && tab.expanded;
        if let Some(children) = direct_children {
            for &child_id in children {
                Self::append_subtree(
                    child_id,
                    Some(tab_id),
                    depth + 1,
                    children_visible,
                    lang,
                    by_id,
                    children_map,
                    visited,
                    out,
                );
            }
        }
    }

    /// Returns all currently visible tree nodes in depth-first traversal order.
    #[must_use]
    pub fn visible_nodes(&self) -> Vec<&TabTreeNode> {
        self.nodes.iter().filter(|node| node.visible).collect()
    }

    /// Looks up a tab node by [`TabId`].
    #[must_use]
    pub fn node(&self, tab_id: TabId) -> Option<&TabTreeNode> {
        self.nodes.iter().find(|node| node.tab_id == tab_id)
    }

    /// Finds the nearest visible ancestor of `tab_id` (or `tab_id` itself if visible).
    ///
    /// Used to keep keyboard focus on a visible collapsed ancestor when a branch collapses.
    #[must_use]
    pub fn nearest_visible_ancestor(&self, tab_id: TabId) -> Option<TabId> {
        let mut current = Some(tab_id);
        let mut hops = 0;
        while let Some(id) = current {
            if hops > self.nodes.len() {
                break;
            }
            hops += 1;
            let node = self.node(id)?;
            if node.visible {
                return Some(node.tab_id);
            }
            current = node.parent_id;
        }
        None
    }

    /// Returns the next visible tab after `current` in depth-first order.
    #[must_use]
    pub fn next_visible_tab(&self, current: TabId) -> Option<TabId> {
        let visible = self.visible_nodes();
        let idx = visible.iter().position(|node| node.tab_id == current)?;
        visible
            .get(idx + 1)
            .or_else(|| visible.last())
            .map(|node| node.tab_id)
    }

    /// Returns the previous visible tab before `current` in depth-first order.
    #[must_use]
    pub fn previous_visible_tab(&self, current: TabId) -> Option<TabId> {
        let visible = self.visible_nodes();
        let idx = visible.iter().position(|node| node.tab_id == current)?;
        if idx > 0 {
            visible.get(idx - 1).map(|node| node.tab_id)
        } else {
            visible.first().map(|node| node.tab_id)
        }
    }

    /// Returns the first visible direct child of `parent_id`, if any.
    #[must_use]
    pub fn first_visible_child(&self, parent_id: TabId) -> Option<TabId> {
        self.nodes
            .iter()
            .find(|node| node.parent_id == Some(parent_id) && node.visible)
            .map(|node| node.tab_id)
    }
}

/// Accessible model for the browser URL / address bar (WCAG 2.2 SC 4.1.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlBarModel {
    /// Semantic role of the address bar ([`AccessibleRole::TextInput`]).
    pub role: AccessibleRole,
    /// Programmatically determinable label for the address bar.
    pub accessible_name: String,
    /// Current URL or query string displayed in the address bar.
    pub value: String,
    /// Identifier of the active tab synchronized into the address bar, if any.
    pub active_tab_id: Option<TabId>,
    /// Whether the address bar currently holds keyboard focus.
    pub is_focused: bool,
    /// Whether the displayed URL uses the `https://` scheme.
    pub is_secure: bool,
    /// Whether the active tab can navigate backward in history.
    #[serde(default)]
    pub can_go_back: bool,
    /// Whether the active tab can navigate forward in history.
    #[serde(default)]
    pub can_go_forward: bool,
    /// Whether the active tab is currently loading.
    #[serde(default)]
    pub is_loading: bool,
    /// BCP 47 language tag for the address bar label and metadata (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for UrlBarModel {
    fn default() -> Self {
        Self {
            role: AccessibleRole::TextInput,
            accessible_name: "Address and search bar".to_owned(),
            value: String::new(),
            active_tab_id: None,
            is_focused: false,
            is_secure: false,
            can_go_back: false,
            can_go_forward: false,
            is_loading: false,
            lang: default_ui_language(),
        }
    }
}

impl UrlBarModel {
    /// Returns this URL bar model with its BCP 47 `lang` tag set to `lang`.
    #[must_use]
    pub fn with_lang(mut self, lang: impl Into<String>) -> Self {
        self.lang = lang.into();
        self
    }

    /// Synchronizes URL bar text, active tab ID, loading state, and TLS indicator from the active [`TabSummary`].
    pub fn sync_from_active_tab(&mut self, active_tab: Option<&TabSummary>) {
        if let Some(tab) = active_tab {
            self.active_tab_id = Some(tab.id);
            self.value.clone_from(&tab.url);
            self.is_secure = tab.url.starts_with("https://");
            self.is_loading = matches!(tab.state, TabState::Loading);
        } else {
            self.active_tab_id = None;
            self.value.clear();
            self.is_secure = false;
            self.is_loading = false;
        }
    }

    /// Synchronizes back/forward/loading flags from [`TabNavigationState`].
    pub fn sync_navigation_state(&mut self, nav: TabNavigationState) {
        self.can_go_back = nav.can_go_back;
        self.can_go_forward = nav.can_go_forward;
        self.is_loading = nav.is_loading;
    }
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
    /// Whether this control is disabled (`aria-disabled` / `disabled`).
    #[serde(default)]
    pub disabled: bool,
    /// Whether this node is hidden from assistive technologies (`aria-hidden` / `hidden`).
    #[serde(default)]
    pub hidden: bool,
    /// Optional checked state for checkboxes, switches, or radio buttons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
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
            value: None,
            children: Vec::new(),
            viewport_bounds: None,
            window_bounds: None,
            focusable: role.is_interactive(),
            disabled: false,
            hidden: false,
            checked: None,
            expanded: None,
            selected: None,
            level: None,
            live: match role {
                ViewportNodeRole::Alert => Some(LivePoliteness::Assertive),
                ViewportNodeRole::Status => Some(LivePoliteness::Polite),
                _ => None,
            },
            lang: default_ui_language(),
        }
    }

    /// Returns `true` if this node is eligible to receive keyboard focus.
    #[must_use]
    pub const fn can_receive_focus(&self) -> bool {
        self.focusable && !self.disabled && !self.hidden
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
            lang: default_ui_language(),
        }
    }
}

impl ViewportAccessibilitySubtree {
    /// Recomputes window-coordinate bounding boxes for all nodes in this subtree from their
    /// `viewport_bounds` using `layout.web_viewport_rect` and `layout.scale_metrics.scale_factor`.
    pub fn translate_bounds(&mut self, layout: &ResponsiveLayout) {
        self.viewport_rect = Some(layout.web_viewport_rect);
        self.scale_factor = sanitize_finite(layout.scale_metrics.scale_factor).max(1.0);
        for node in self.nodes.values_mut() {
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

    /// Returns the first focusable viewport node ID in document order, if any.
    #[must_use]
    pub fn first_focusable(&self) -> Option<u64> {
        self.focus_order
            .iter()
            .copied()
            .find(|id| self.is_focusable(*id))
    }

    /// Returns the last focusable viewport node ID in document order, if any.
    #[must_use]
    pub fn last_focusable(&self) -> Option<u64> {
        self.focus_order
            .iter()
            .rev()
            .copied()
            .find(|id| self.is_focusable(*id))
    }

    /// Returns the next focusable viewport node ID after `current`, or `None` when `current` is
    /// at the end of the viewport (signaling a forward boundary exit back to chrome).
    #[must_use]
    pub fn next_focusable(&self, current: u64) -> Option<u64> {
        let pos = self.focus_order.iter().position(|&id| id == current)?;
        self.focus_order[pos + 1..]
            .iter()
            .copied()
            .find(|id| self.is_focusable(*id))
    }

    /// Returns the previous focusable viewport node ID before `current`, or `None` when `current`
    /// is at the start of the viewport (signaling a backward boundary exit back to chrome).
    #[must_use]
    pub fn previous_focusable(&self, current: u64) -> Option<u64> {
        let pos = self.focus_order.iter().position(|&id| id == current)?;
        self.focus_order[..pos]
            .iter()
            .rev()
            .copied()
            .find(|id| self.is_focusable(*id))
    }

    /// Returns `true` if `node_id` exists in this subtree and can receive keyboard focus.
    #[must_use]
    pub fn is_focusable(&self, node_id: u64) -> bool {
        self.nodes
            .get(&node_id)
            .is_some_and(ViewportAccessibilityNode::can_receive_focus)
    }
}

/// Complete, toolkit-agnostic accessibility snapshot emitted by [`crate::HeadlessUiShell`]
/// for OS screen-reader adapters (such as future `AccessKit` bridges) and headless test observers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessibilitySnapshot {
    /// Active BCP 47 UI language tag propagated across browser chrome (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
    /// Whether reduced motion is active for chrome transitions (WCAG 2.2 SC 2.3.3).
    #[serde(default)]
    pub prefers_reduced_motion: bool,
    /// Current keyboard focus state and overlay restoration target (WCAG 2.2 SC 2.4.3 & SC 2.4.7).
    pub focus: FocusState,
    /// Current accessible tree-tab hierarchy (WCAG 2.2 SC 1.3.1 & SC 4.1.2).
    pub tab_tree: TabTreeModel,
    /// Current accessible address bar state (WCAG 2.2 SC 4.1.2).
    pub url_bar: UrlBarModel,
    /// Current Human <-> AI handoff switch state and live announcement.
    pub handoff_switch: HandoffSwitchState,
    /// Active blocking confirmation prompt, if one is currently open.
    pub safety_prompt: Option<SafetyPromptModel>,
    /// Most recent live-region status or alert announcement emitted by the shell.
    pub latest_announcement: StatusAnnouncement,
    /// Mounted web viewport accessibility subtree with window-translated bounds, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport_subtree: Option<ViewportAccessibilitySubtree>,
    /// Current tab navigation availability flags (Back/Forward/Loading).
    #[serde(default)]
    pub navigation_state: TabNavigationState,
    /// Currently open browsing drawer or inspector panel, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_drawer: Option<BrowserDrawerKind>,
}

/// Toolkit-agnostic observer interface receiving [`AccessibilitySnapshot`] updates on every
/// accessibility-relevant UI state transition.
pub trait AccessibilityBridge: Send + Sync {
    /// Publishes the latest [`AccessibilitySnapshot`] to the underlying assistive-technology bridge.
    fn publish(&mut self, snapshot: AccessibilitySnapshot);
}

/// Default zero-cost [`AccessibilityBridge`] implementation that discards snapshots.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NoopAccessibilityBridge;

impl AccessibilityBridge for NoopAccessibilityBridge {
    fn publish(&mut self, _snapshot: AccessibilitySnapshot) {}
}

/// Thread-safe, cloneable [`AccessibilityBridge`] that records every published
/// [`AccessibilitySnapshot`] in order for inspection in tests and headless diagnostics.
///
/// Cloning a [`RecordingAccessibilityBridge`] shares the same underlying recording buffer so
/// callers can retain a handle after transferring a boxed clone to [`crate::HeadlessUiShell`].
#[derive(Debug, Default, Clone)]
pub struct RecordingAccessibilityBridge {
    snapshots: Arc<Mutex<Vec<AccessibilitySnapshot>>>,
}

impl RecordingAccessibilityBridge {
    /// Creates an empty [`RecordingAccessibilityBridge`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned copy of all snapshots recorded so far in emission order.
    #[must_use]
    pub fn snapshots(&self) -> Vec<AccessibilitySnapshot> {
        self.snapshots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns the most recently published [`AccessibilitySnapshot`], if any.
    #[must_use]
    pub fn latest(&self) -> Option<AccessibilitySnapshot> {
        self.snapshots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last()
            .cloned()
    }

    /// Returns the number of snapshots recorded so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.snapshots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns `true` if no snapshots have been recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all recorded snapshots.
    pub fn clear(&self) {
        self.snapshots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

impl AccessibilityBridge for RecordingAccessibilityBridge {
    fn publish(&mut self, snapshot: AccessibilitySnapshot) {
        self.snapshots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(snapshot);
    }
}

/// Thread-safe, cloneable [`AccessibilityBridge`] that converts every published
/// [`AccessibilitySnapshot`] into a deterministic [`accesskit::TreeUpdate`].
///
/// Cloning an [`AccessKitBridge`] shares the same underlying update buffer so callers can
/// retain an inspection or forwarding handle after installing a boxed clone into
/// [`crate::HeadlessUiShell::set_accessibility_bridge`].
///
/// This type is compiled only when the opt-in `accesskit` Cargo feature is enabled, keeping
/// minimal/headless/mobile builds free of accessibility-tree dependencies.
#[cfg(feature = "accesskit")]
#[derive(Debug, Default, Clone)]
pub struct AccessKitBridge {
    updates: Arc<Mutex<Vec<accesskit::TreeUpdate>>>,
}

#[cfg(feature = "accesskit")]
impl AccessKitBridge {
    /// Deterministic [`accesskit::NodeId`] for the root browser window node.
    pub const ROOT_NODE_ID: accesskit::NodeId = accesskit::NodeId(1);
    /// Deterministic [`accesskit::NodeId`] for the address / URL bar node.
    pub const URL_BAR_NODE_ID: accesskit::NodeId = accesskit::NodeId(2);
    /// Deterministic [`accesskit::NodeId`] for the open-tabs tree container node.
    pub const TAB_TREE_NODE_ID: accesskit::NodeId = accesskit::NodeId(3);
    /// Deterministic [`accesskit::NodeId`] for the Human <-> AI handoff switch control.
    pub const HANDOFF_SWITCH_NODE_ID: accesskit::NodeId = accesskit::NodeId(4);
    /// Deterministic [`accesskit::NodeId`] for the Emergency Stop action button.
    pub const EMERGENCY_STOP_NODE_ID: accesskit::NodeId = accesskit::NodeId(5);
    /// Deterministic [`accesskit::NodeId`] for the granular settings panel landmark.
    pub const SETTINGS_PANEL_NODE_ID: accesskit::NodeId = accesskit::NodeId(6);
    /// Deterministic [`accesskit::NodeId`] for the primary web content viewport landmark.
    pub const WEB_VIEWPORT_NODE_ID: accesskit::NodeId = accesskit::NodeId(7);
    /// Deterministic [`accesskit::NodeId`] for the live-region status/alert announcement node.
    pub const LIVE_ANNOUNCEMENT_NODE_ID: accesskit::NodeId = accesskit::NodeId(8);
    /// Deterministic [`accesskit::NodeId`] for an active modal safety prompt dialog.
    pub const SAFETY_PROMPT_NODE_ID: accesskit::NodeId = accesskit::NodeId(9);
    /// Deterministic [`accesskit::NodeId`] for the Navigate Back button.
    pub const BACK_BUTTON_NODE_ID: accesskit::NodeId = accesskit::NodeId(10);
    /// Deterministic [`accesskit::NodeId`] for the Navigate Forward button.
    pub const FORWARD_BUTTON_NODE_ID: accesskit::NodeId = accesskit::NodeId(11);
    /// Deterministic [`accesskit::NodeId`] for the Reload / Stop button.
    pub const RELOAD_STOP_BUTTON_NODE_ID: accesskit::NodeId = accesskit::NodeId(12);
    /// Deterministic [`accesskit::NodeId`] for the New Tab button.
    pub const NEW_TAB_BUTTON_NODE_ID: accesskit::NodeId = accesskit::NodeId(13);
    /// Deterministic [`accesskit::NodeId`] for the Bookmarks drawer landmark.
    pub const BOOKMARKS_DRAWER_NODE_ID: accesskit::NodeId = accesskit::NodeId(14);
    /// Deterministic [`accesskit::NodeId`] for the History drawer landmark.
    pub const HISTORY_DRAWER_NODE_ID: accesskit::NodeId = accesskit::NodeId(15);
    /// Deterministic [`accesskit::NodeId`] for the Downloads drawer landmark.
    pub const DOWNLOADS_DRAWER_NODE_ID: accesskit::NodeId = accesskit::NodeId(16);
    /// Deterministic [`accesskit::NodeId`] for the Live AI Inspector panel landmark.
    pub const AI_INSPECTOR_PANEL_NODE_ID: accesskit::NodeId = accesskit::NodeId(17);
    /// Deterministic [`accesskit::NodeId`] for the Segmented Action Log panel landmark.
    pub const ACTION_LOG_PANEL_NODE_ID: accesskit::NodeId = accesskit::NodeId(18);

    /// Base offset for modal safety prompt action button node IDs.
    const SAFETY_PROMPT_ACTION_BASE: u64 = 1_000;
    /// Base offset for per-tab [`accesskit::Role::TreeItem`] node IDs.
    const TAB_NODE_BASE: u64 = 1_000_000;
    /// Base offset partitioning mounted web viewport nodes into a namespace completely disjoint
    /// from chrome landmarks, modal actions, and tree-tab nodes.
    pub const VIEWPORT_NODE_ID_BASE: u64 = VIEWPORT_NODE_ID_BASE;

    /// Creates an empty [`AccessKitBridge`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the deterministic [`accesskit::NodeId`] assigned to a tab with `tab_id`.
    #[must_use]
    pub const fn tab_node_id(tab_id: TabId) -> accesskit::NodeId {
        accesskit::NodeId(Self::TAB_NODE_BASE.saturating_add(tab_id.0))
    }

    /// Returns the deterministic [`accesskit::NodeId`] assigned to the `index`-th action button
    /// inside an active [`SafetyPromptModel`].
    #[must_use]
    pub const fn safety_prompt_action_node_id(index: usize) -> accesskit::NodeId {
        accesskit::NodeId(Self::SAFETY_PROMPT_ACTION_BASE.saturating_add(index as u64))
    }

    /// Maps an engine-local viewport node identifier into the disjoint viewport [`accesskit::NodeId`]
    /// namespace so viewport nodes can never collide with chrome or tab node IDs.
    #[must_use]
    pub const fn viewport_node_id(node_id: u64) -> accesskit::NodeId {
        accesskit::NodeId(Self::VIEWPORT_NODE_ID_BASE.saturating_add(node_id))
    }

    /// Returns `true` if `id` belongs to the disjoint viewport [`accesskit::NodeId`] namespace.
    #[must_use]
    pub const fn is_viewport_node_id(id: accesskit::NodeId) -> bool {
        id.0 >= Self::VIEWPORT_NODE_ID_BASE
    }

    /// Extracts the engine-local viewport `u64` identifier from a namespaced [`accesskit::NodeId`],
    /// returning `None` for chrome, safety-prompt, and tab node IDs.
    #[must_use]
    pub const fn extract_viewport_node_id(id: accesskit::NodeId) -> Option<u64> {
        if id.0 >= Self::VIEWPORT_NODE_ID_BASE {
            Some(id.0 - Self::VIEWPORT_NODE_ID_BASE)
        } else {
            None
        }
    }

    /// Maps a toolkit-agnostic [`AccessibleRole`] to its corresponding [`accesskit::Role`].
    #[must_use]
    pub const fn map_role(role: AccessibleRole) -> accesskit::Role {
        match role {
            AccessibleRole::Tree => accesskit::Role::Tree,
            AccessibleRole::TreeItem => accesskit::Role::TreeItem,
            AccessibleRole::TextInput => accesskit::Role::TextInput,
            AccessibleRole::Status => accesskit::Role::Status,
            AccessibleRole::Alert => accesskit::Role::Alert,
            AccessibleRole::AlertDialog => accesskit::Role::AlertDialog,
            AccessibleRole::Button => accesskit::Role::Button,
        }
    }

    /// Maps a toolkit-agnostic [`LivePoliteness`] to its corresponding [`accesskit::Live`].
    #[must_use]
    pub const fn map_live(politeness: LivePoliteness) -> accesskit::Live {
        match politeness {
            LivePoliteness::Polite => accesskit::Live::Polite,
            LivePoliteness::Assertive => accesskit::Live::Assertive,
        }
    }

    /// Converts an [`AccessibilitySnapshot`] into a deterministic [`accesskit::TreeUpdate`].
    ///
    /// Every emitted node has a stable [`accesskit::NodeId`], accurate [`accesskit::Role`],
    /// BCP 47 `language` metadata, and valid parent-child linkage rooted at [`Self::ROOT_NODE_ID`].
    /// The returned `focus` target is guaranteed to reference a node present in `nodes`.
    #[must_use]
    pub fn build_tree_update(snapshot: &AccessibilitySnapshot) -> accesskit::TreeUpdate {
        let mut nodes = Vec::new();

        // 1. Root chrome window node.
        let mut root_children = vec![
            Self::BACK_BUTTON_NODE_ID,
            Self::FORWARD_BUTTON_NODE_ID,
            Self::RELOAD_STOP_BUTTON_NODE_ID,
            Self::URL_BAR_NODE_ID,
            Self::NEW_TAB_BUTTON_NODE_ID,
            Self::TAB_TREE_NODE_ID,
            Self::HANDOFF_SWITCH_NODE_ID,
            Self::EMERGENCY_STOP_NODE_ID,
            Self::SETTINGS_PANEL_NODE_ID,
            Self::WEB_VIEWPORT_NODE_ID,
            Self::LIVE_ANNOUNCEMENT_NODE_ID,
        ];
        if let Some(drawer) = snapshot.active_drawer {
            root_children.push(Self::drawer_node_id(drawer));
        }
        if snapshot.safety_prompt.is_some() {
            root_children.push(Self::SAFETY_PROMPT_NODE_ID);
        }

        let mut root_node = accesskit::Node::new(accesskit::Role::Window);
        root_node.set_label("Rust Browser");
        root_node.set_language(snapshot.lang.clone());
        root_node.set_children(root_children);
        nodes.push((Self::ROOT_NODE_ID, root_node));

        // 2. URL / address bar node.
        let mut url_bar_node = accesskit::Node::new(Self::map_role(snapshot.url_bar.role));
        url_bar_node.set_label(snapshot.url_bar.accessible_name.clone());
        url_bar_node.set_value(snapshot.url_bar.value.clone());
        url_bar_node.set_language(snapshot.url_bar.lang.clone());
        url_bar_node.set_description(if snapshot.url_bar.is_secure {
            "Secure HTTPS connection"
        } else {
            "Non-HTTPS or blank address"
        });
        nodes.push((Self::URL_BAR_NODE_ID, url_bar_node));

        // 3. Tab tree container and hierarchical tab items.
        let known_tab_ids: HashSet<TabId> = snapshot
            .tab_tree
            .nodes
            .iter()
            .map(|node| node.tab_id)
            .collect();
        let mut tab_children_map: BTreeMap<Option<TabId>, Vec<accesskit::NodeId>> = BTreeMap::new();
        for tab in &snapshot.tab_tree.nodes {
            let effective_parent = tab
                .parent_id
                .filter(|parent| *parent != tab.tab_id && known_tab_ids.contains(parent));
            tab_children_map
                .entry(effective_parent)
                .or_default()
                .push(Self::tab_node_id(tab.tab_id));
        }

        let mut tab_tree_node = accesskit::Node::new(Self::map_role(snapshot.tab_tree.role));
        tab_tree_node.set_label(snapshot.tab_tree.accessible_name.clone());
        tab_tree_node.set_language(snapshot.tab_tree.lang.clone());
        if let Some(root_tab_ids) = tab_children_map.get(&None) {
            tab_tree_node.set_children(root_tab_ids.clone());
        }
        if let Some(active_id) = snapshot
            .tab_tree
            .active_tab_id
            .filter(|id| known_tab_ids.contains(id))
        {
            tab_tree_node.set_active_descendant(Self::tab_node_id(active_id));
        }
        nodes.push((Self::TAB_TREE_NODE_ID, tab_tree_node));

        for tab in &snapshot.tab_tree.nodes {
            let mut item_node = accesskit::Node::new(Self::map_role(tab.role));
            item_node.set_label(tab.accessible_name.clone());
            if !tab.url.is_empty() {
                item_node.set_value(tab.url.clone());
            }
            item_node.set_language(tab.lang.clone());
            item_node.set_level(tab.depth);
            item_node.set_selected(tab.active);
            if tab.has_children {
                item_node.set_expanded(tab.expanded);
            }
            if !tab.visible {
                item_node.set_hidden();
            }
            if let Some(children) = tab_children_map.get(&Some(tab.tab_id)) {
                item_node.set_children(children.clone());
            }
            nodes.push((Self::tab_node_id(tab.tab_id), item_node));
        }

        // 4. Human <-> AI handoff switch control.
        let mut handoff_node = accesskit::Node::new(accesskit::Role::Button);
        handoff_node.set_label("Human-AI Handoff Switch");
        handoff_node.set_value(snapshot.handoff_switch.status_badge.clone());
        handoff_node.set_language(snapshot.handoff_switch.lang.clone());
        if snapshot.handoff_switch.waiting_for_human {
            let desc = if snapshot.handoff_switch.zero_token_sleep_active {
                "Waiting for human intervention (Zero-Token Sleep active)"
            } else {
                "Waiting for human intervention"
            };
            handoff_node.set_description(desc);
        }
        nodes.push((Self::HANDOFF_SWITCH_NODE_ID, handoff_node));

        // 5. Emergency stop action button.
        let mut emergency_stop_node = accesskit::Node::new(accesskit::Role::Button);
        emergency_stop_node.set_label("Emergency Stop");
        emergency_stop_node.set_language(snapshot.handoff_switch.lang.clone());
        if !snapshot.handoff_switch.emergency_stop_armed {
            emergency_stop_node.set_disabled();
        }
        nodes.push((Self::EMERGENCY_STOP_NODE_ID, emergency_stop_node));

        // 6. Granular settings panel landmark (exposes reduced-motion state).
        let mut settings_node = accesskit::Node::new(accesskit::Role::Region);
        settings_node.set_label("Settings");
        settings_node.set_language(snapshot.lang.clone());
        settings_node.set_description(if snapshot.prefers_reduced_motion {
            "Reduced motion enabled"
        } else {
            "Standard motion"
        });
        nodes.push((Self::SETTINGS_PANEL_NODE_ID, settings_node));

        // 7. Primary web content viewport landmark and mounted viewport accessibility subtree.
        let mut viewport_node = accesskit::Node::new(accesskit::Role::Document);
        if let Some(subtree) = &snapshot.viewport_subtree {
            if subtree.title.trim().is_empty() {
                viewport_node.set_label("Web content");
            } else {
                viewport_node.set_label(subtree.title.clone());
            }
            viewport_node.set_language(subtree.lang.clone());
            if let Some(rect) = subtree.viewport_rect {
                viewport_node
                    .set_bounds(ViewportBounds::from_layout_rect(rect).to_accesskit_rect());
            }

            let mut attached_roots = Vec::new();
            let mut seen_roots = HashSet::new();
            for &root_id in &subtree.root_ids {
                if subtree.nodes.contains_key(&root_id) && seen_roots.insert(root_id) {
                    attached_roots.push(Self::viewport_node_id(root_id));
                }
            }
            if !attached_roots.is_empty() {
                viewport_node.set_children(attached_roots);
            }
            nodes.push((Self::WEB_VIEWPORT_NODE_ID, viewport_node));

            for (&node_id, vp_node) in &subtree.nodes {
                let mut ak_node = accesskit::Node::new(vp_node.role.to_accesskit_role());
                if !vp_node.name.is_empty() {
                    ak_node.set_label(vp_node.name.clone());
                }
                if let Some(value) = &vp_node.value {
                    ak_node.set_value(value.clone());
                }
                ak_node.set_language(vp_node.lang.clone());
                if let Some(bounds) = vp_node.window_bounds.or(vp_node.viewport_bounds) {
                    ak_node.set_bounds(bounds.to_accesskit_rect());
                }
                if vp_node.disabled {
                    ak_node.set_disabled();
                }
                if vp_node.hidden {
                    ak_node.set_hidden();
                }
                if vp_node.can_receive_focus() {
                    ak_node.add_action(accesskit::Action::Focus);
                }
                if vp_node.role.is_interactive() && !vp_node.disabled && !vp_node.hidden {
                    ak_node.add_action(accesskit::Action::Click);
                }
                if let Some(checked) = vp_node.checked {
                    ak_node.set_toggled(if checked {
                        accesskit::Toggled::True
                    } else {
                        accesskit::Toggled::False
                    });
                }
                if let Some(expanded) = vp_node.expanded {
                    ak_node.set_expanded(expanded);
                }
                if let Some(selected) = vp_node.selected {
                    ak_node.set_selected(selected);
                }
                if let Some(level) = vp_node.level {
                    ak_node.set_level(level);
                }
                if let Some(live) = vp_node.live {
                    ak_node.set_live(Self::map_live(live));
                }

                let mut seen_children = HashSet::new();
                let child_ids: Vec<accesskit::NodeId> = vp_node
                    .children
                    .iter()
                    .copied()
                    .filter(|&cid| {
                        cid != node_id
                            && subtree.nodes.contains_key(&cid)
                            && seen_children.insert(cid)
                    })
                    .map(Self::viewport_node_id)
                    .collect();
                if !child_ids.is_empty() {
                    ak_node.set_children(child_ids);
                }

                nodes.push((Self::viewport_node_id(node_id), ak_node));
            }
        } else {
            viewport_node.set_label("Web content");
            viewport_node.set_language(snapshot.lang.clone());
            nodes.push((Self::WEB_VIEWPORT_NODE_ID, viewport_node));
        }

        // 8. Live-region status/alert announcement node.
        let mut live_node = accesskit::Node::new(Self::map_role(snapshot.latest_announcement.role));
        live_node.set_label(snapshot.latest_announcement.message.clone());
        live_node.set_live(Self::map_live(snapshot.latest_announcement.politeness));
        live_node.set_live_atomic();
        live_node.set_language(snapshot.latest_announcement.lang.clone());
        nodes.push((Self::LIVE_ANNOUNCEMENT_NODE_ID, live_node));

        // 9. Optional modal safety confirmation dialog and its action buttons.
        if let Some(prompt) = &snapshot.safety_prompt {
            let action_ids: Vec<accesskit::NodeId> = (0..prompt.actions.len())
                .map(Self::safety_prompt_action_node_id)
                .collect();

            let mut dialog_node = accesskit::Node::new(Self::map_role(prompt.role));
            dialog_node.set_modal();
            dialog_node.set_label(prompt.title.clone());
            dialog_node.set_description(format!(
                "{} {}",
                prompt.description, prompt.provenance_or_reason
            ));
            dialog_node.set_language(prompt.lang.clone());
            dialog_node.set_children(action_ids);
            nodes.push((Self::SAFETY_PROMPT_NODE_ID, dialog_node));

            for (index, action) in prompt.actions.iter().enumerate() {
                let mut action_node = accesskit::Node::new(Self::map_role(action.role));
                action_node.set_label(action.label.clone());
                action_node.set_language(prompt.lang.clone());
                if action.is_default_safe {
                    action_node.set_description("Default safe action");
                }
                nodes.push((Self::safety_prompt_action_node_id(index), action_node));
            }
        }

        // 10. Core browsing navigation controls (Back, Forward, Reload/Stop, New Tab).
        let mut back_node = accesskit::Node::new(accesskit::Role::Button);
        back_node.set_label("Back");
        back_node.set_language(snapshot.lang.clone());
        if !snapshot.navigation_state.can_go_back {
            back_node.set_disabled();
        }
        nodes.push((Self::BACK_BUTTON_NODE_ID, back_node));

        let mut forward_node = accesskit::Node::new(accesskit::Role::Button);
        forward_node.set_label("Forward");
        forward_node.set_language(snapshot.lang.clone());
        if !snapshot.navigation_state.can_go_forward {
            forward_node.set_disabled();
        }
        nodes.push((Self::FORWARD_BUTTON_NODE_ID, forward_node));

        let mut reload_stop_node = accesskit::Node::new(accesskit::Role::Button);
        reload_stop_node.set_label(if snapshot.navigation_state.is_loading {
            "Stop loading"
        } else {
            "Reload page"
        });
        reload_stop_node.set_language(snapshot.lang.clone());
        nodes.push((Self::RELOAD_STOP_BUTTON_NODE_ID, reload_stop_node));

        let mut new_tab_node = accesskit::Node::new(accesskit::Role::Button);
        new_tab_node.set_label("New Tab");
        new_tab_node.set_language(snapshot.lang.clone());
        nodes.push((Self::NEW_TAB_BUTTON_NODE_ID, new_tab_node));

        // 11. Active browsing drawer or inspector panel landmark.
        if let Some(drawer) = snapshot.active_drawer {
            let mut drawer_node = accesskit::Node::new(accesskit::Role::Region);
            drawer_node.set_label(drawer.accessible_name());
            drawer_node.set_language(snapshot.lang.clone());
            nodes.push((Self::drawer_node_id(drawer), drawer_node));
        }

        let focus = Self::resolve_focus_node_id(snapshot, &known_tab_ids);

        let mut tree_info = accesskit::TreeInfo::new(Self::ROOT_NODE_ID);
        tree_info.toolkit_name = Some("browser-ui".to_owned());
        tree_info.toolkit_version = Some(env!("CARGO_PKG_VERSION").to_owned());

        accesskit::TreeUpdate {
            nodes,
            tree: Some(tree_info),
            tree_id: accesskit::TreeId::ROOT,
            focus,
        }
    }

    const fn drawer_node_id(drawer: BrowserDrawerKind) -> accesskit::NodeId {
        match drawer {
            BrowserDrawerKind::Bookmarks => Self::BOOKMARKS_DRAWER_NODE_ID,
            BrowserDrawerKind::History => Self::HISTORY_DRAWER_NODE_ID,
            BrowserDrawerKind::Downloads => Self::DOWNLOADS_DRAWER_NODE_ID,
            BrowserDrawerKind::AiInspector => Self::AI_INSPECTOR_PANEL_NODE_ID,
            BrowserDrawerKind::ActionLog => Self::ACTION_LOG_PANEL_NODE_ID,
        }
    }

    fn resolve_focus_node_id(
        snapshot: &AccessibilitySnapshot,
        known_tab_ids: &HashSet<TabId>,
    ) -> accesskit::NodeId {
        match snapshot.focus.active_target {
            ChromeFocusTarget::UrlBar => Self::URL_BAR_NODE_ID,
            ChromeFocusTarget::TabTree => Self::TAB_TREE_NODE_ID,
            ChromeFocusTarget::TabItem(tab_id) => {
                if known_tab_ids.contains(&tab_id) {
                    Self::tab_node_id(tab_id)
                } else {
                    Self::TAB_TREE_NODE_ID
                }
            }
            ChromeFocusTarget::HandoffSwitch => Self::HANDOFF_SWITCH_NODE_ID,
            ChromeFocusTarget::EmergencyStopButton => Self::EMERGENCY_STOP_NODE_ID,
            ChromeFocusTarget::SettingsPanel => Self::SETTINGS_PANEL_NODE_ID,
            ChromeFocusTarget::WebViewport => Self::WEB_VIEWPORT_NODE_ID,
            ChromeFocusTarget::ViewportNode(node_id) => {
                if snapshot
                    .viewport_subtree
                    .as_ref()
                    .is_some_and(|subtree| subtree.nodes.contains_key(&node_id))
                {
                    Self::viewport_node_id(node_id)
                } else {
                    Self::WEB_VIEWPORT_NODE_ID
                }
            }
            ChromeFocusTarget::SafetyPromptAction(index) => {
                if let Some(prompt) = &snapshot.safety_prompt {
                    if index < prompt.actions.len() {
                        Self::safety_prompt_action_node_id(index)
                    } else {
                        Self::SAFETY_PROMPT_NODE_ID
                    }
                } else {
                    Self::ROOT_NODE_ID
                }
            }
            ChromeFocusTarget::BackButton => Self::BACK_BUTTON_NODE_ID,
            ChromeFocusTarget::ForwardButton => Self::FORWARD_BUTTON_NODE_ID,
            ChromeFocusTarget::ReloadStopButton => Self::RELOAD_STOP_BUTTON_NODE_ID,
            ChromeFocusTarget::NewTabButton => Self::NEW_TAB_BUTTON_NODE_ID,
            ChromeFocusTarget::BookmarksDrawer => {
                if snapshot.active_drawer == Some(BrowserDrawerKind::Bookmarks) {
                    Self::BOOKMARKS_DRAWER_NODE_ID
                } else {
                    Self::ROOT_NODE_ID
                }
            }
            ChromeFocusTarget::HistoryDrawer => {
                if snapshot.active_drawer == Some(BrowserDrawerKind::History) {
                    Self::HISTORY_DRAWER_NODE_ID
                } else {
                    Self::ROOT_NODE_ID
                }
            }
            ChromeFocusTarget::DownloadsDrawer => {
                if snapshot.active_drawer == Some(BrowserDrawerKind::Downloads) {
                    Self::DOWNLOADS_DRAWER_NODE_ID
                } else {
                    Self::ROOT_NODE_ID
                }
            }
            ChromeFocusTarget::AiInspectorPanel => {
                if snapshot.active_drawer == Some(BrowserDrawerKind::AiInspector) {
                    Self::AI_INSPECTOR_PANEL_NODE_ID
                } else {
                    Self::ROOT_NODE_ID
                }
            }
            ChromeFocusTarget::ActionLogPanel => {
                if snapshot.active_drawer == Some(BrowserDrawerKind::ActionLog) {
                    Self::ACTION_LOG_PANEL_NODE_ID
                } else {
                    Self::ROOT_NODE_ID
                }
            }
        }
    }

    /// Returns a cloned copy of all emitted [`accesskit::TreeUpdate`] payloads in emission order.
    #[must_use]
    pub fn updates(&self) -> Vec<accesskit::TreeUpdate> {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns the most recently emitted [`accesskit::TreeUpdate`], if any.
    #[must_use]
    pub fn latest(&self) -> Option<accesskit::TreeUpdate> {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last()
            .cloned()
    }

    /// Returns the number of [`accesskit::TreeUpdate`] payloads emitted so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns `true` if no [`accesskit::TreeUpdate`] payloads have been emitted yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all stored [`accesskit::TreeUpdate`] payloads.
    pub fn clear(&self) {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

#[cfg(feature = "accesskit")]
impl AccessibilityBridge for AccessKitBridge {
    fn publish(&mut self, snapshot: AccessibilitySnapshot) {
        let update = Self::build_tree_update(&snapshot);
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(update);
    }
}

#[cfg(test)]
mod tests {
    use browser_core::{ControlMode, HandoffState, InMemoryTabManager, TabManager};

    use super::*;

    #[test]
    fn accessibility_models_default_lang_and_support_with_lang_helpers() {
        let ann = StatusAnnouncement::polite("Ready", 1);
        assert_eq!(ann.lang, "en-US");
        let ann_fr = ann.with_lang("fr-FR");
        assert_eq!(ann_fr.lang, "fr-FR");

        let url_bar = UrlBarModel::default();
        assert_eq!(url_bar.lang, "en-US");
        assert_eq!(url_bar.with_lang("de-DE").lang, "de-DE");

        let mut tabs = InMemoryTabManager::new("lang-test");
        let root = tabs.create_tab("https://example.org").expect("tab");
        let mut tree = TabTreeModel::from_tabs_with_lang(&tabs.list_tabs(), "ja-JP");
        assert_eq!(tree.lang, "ja-JP");
        assert_eq!(tree.node(root).expect("root node").lang, "ja-JP");

        tree.set_lang("es-ES");
        assert_eq!(tree.lang, "es-ES");
        assert_eq!(tree.node(root).expect("root node").lang, "es-ES");
    }

    #[test]
    fn recording_accessibility_bridge_captures_published_snapshots() {
        let mut bridge = RecordingAccessibilityBridge::new();
        let observer = bridge.clone();
        assert!(observer.is_empty());

        let snapshot = AccessibilitySnapshot {
            lang: "en-US".to_owned(),
            prefers_reduced_motion: true,
            focus: FocusState::new(ChromeFocusTarget::UrlBar),
            tab_tree: TabTreeModel::default(),
            url_bar: UrlBarModel::default(),
            handoff_switch: HandoffSwitchState::from_handoff_state(HandoffState::Active {
                mode: ControlMode::HumanGui,
            }),
            safety_prompt: None,
            latest_announcement: StatusAnnouncement::default(),
            viewport_subtree: None,
            navigation_state: TabNavigationState::default(),
            active_drawer: None,
        };

        let mut noop = NoopAccessibilityBridge;
        noop.publish(snapshot.clone());

        bridge.publish(snapshot.clone());
        assert_eq!(observer.len(), 1);
        assert_eq!(observer.latest(), Some(snapshot));

        observer.clear();
        assert!(observer.is_empty());
    }

    #[cfg(feature = "accesskit")]
    #[test]
    fn accesskit_bridge_builds_deterministic_tree_update_with_roles_lang_and_focus() {
        use browser_core::{HandoffReason, TaintDecision};

        let mut tabs = InMemoryTabManager::new("accesskit-test");
        let root_tab = tabs
            .create_tab("https://www.rust-lang.org")
            .expect("root tab");
        let child_tab = tabs
            .create_child_tab(root_tab, "https://doc.rust-lang.org")
            .expect("child tab");
        tabs.set_tab_expanded(root_tab, false)
            .expect("collapse root tab");

        let tab_tree = TabTreeModel::from_tabs_with_lang(&tabs.list_tabs(), "fr-FR");
        let mut url_bar = UrlBarModel::default().with_lang("fr-FR");
        url_bar.sync_from_active_tab(tabs.list_tabs().iter().find(|t| t.active));

        let handoff_switch = HandoffSwitchState::from_handoff_state_with_sequence_and_lang(
            HandoffState::WaitingForHuman {
                reason: HandoffReason::ManualEmergencyStop,
                previous_mode: ControlMode::AutonomousAgent,
                token_emissions_suspended: true,
            },
            5,
            "fr-FR",
        );
        let prompt = SafetyPromptModel::from_taint_decision(
            &TaintDecision::RequireHumanApproval {
                reason: "untrusted form".to_owned(),
            },
            "dom:form#pay",
        )
        .expect("prompt")
        .with_lang("fr-FR");

        let mut focus = FocusState::new(ChromeFocusTarget::UrlBar);
        focus.enter_overlay(ChromeFocusTarget::SafetyPromptAction(0));

        let snapshot = AccessibilitySnapshot {
            lang: "fr-FR".to_owned(),
            prefers_reduced_motion: true,
            focus,
            tab_tree,
            url_bar,
            handoff_switch: handoff_switch.clone(),
            safety_prompt: Some(prompt),
            latest_announcement: handoff_switch.announcement.clone(),
            viewport_subtree: None,
            navigation_state: TabNavigationState::default(),
            active_drawer: None,
        };

        let update_a = AccessKitBridge::build_tree_update(&snapshot);
        let update_b = AccessKitBridge::build_tree_update(&snapshot);
        assert_eq!(update_a, update_b);
        assert_eq!(update_a.tree_id, accesskit::TreeId::ROOT);
        assert_eq!(
            update_a.tree.as_ref().expect("tree info").root,
            AccessKitBridge::ROOT_NODE_ID
        );
        assert_eq!(
            update_a.focus,
            AccessKitBridge::safety_prompt_action_node_id(0)
        );

        let by_id: BTreeMap<accesskit::NodeId, &accesskit::Node> =
            update_a.nodes.iter().map(|(id, n)| (*id, n)).collect();

        let root_node = by_id[&AccessKitBridge::ROOT_NODE_ID];
        assert_eq!(root_node.role(), accesskit::Role::Window);
        assert_eq!(root_node.language(), Some("fr-FR"));

        let url_node = by_id[&AccessKitBridge::URL_BAR_NODE_ID];
        assert_eq!(url_node.role(), accesskit::Role::TextInput);
        assert_eq!(url_node.language(), Some("fr-FR"));

        let tab_tree_node = by_id[&AccessKitBridge::TAB_TREE_NODE_ID];
        assert_eq!(tab_tree_node.role(), accesskit::Role::Tree);
        assert_eq!(tab_tree_node.language(), Some("fr-FR"));
        assert_eq!(
            tab_tree_node.children(),
            &[AccessKitBridge::tab_node_id(root_tab)]
        );

        let root_tab_node = by_id[&AccessKitBridge::tab_node_id(root_tab)];
        assert_eq!(root_tab_node.role(), accesskit::Role::TreeItem);
        assert_eq!(root_tab_node.is_expanded(), Some(false));
        assert_eq!(root_tab_node.level(), Some(0));
        assert_eq!(root_tab_node.language(), Some("fr-FR"));
        assert_eq!(
            root_tab_node.children(),
            &[AccessKitBridge::tab_node_id(child_tab)]
        );

        let child_tab_node = by_id[&AccessKitBridge::tab_node_id(child_tab)];
        assert_eq!(child_tab_node.role(), accesskit::Role::TreeItem);
        assert_eq!(child_tab_node.level(), Some(1));
        assert!(child_tab_node.is_hidden());
        assert_eq!(child_tab_node.language(), Some("fr-FR"));

        let settings_node = by_id[&AccessKitBridge::SETTINGS_PANEL_NODE_ID];
        assert_eq!(settings_node.role(), accesskit::Role::Region);
        assert_eq!(settings_node.description(), Some("Reduced motion enabled"));

        let live_node = by_id[&AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID];
        assert_eq!(live_node.role(), accesskit::Role::Alert);
        assert_eq!(live_node.live(), Some(accesskit::Live::Assertive));
        assert!(live_node.is_live_atomic());
        assert_eq!(live_node.language(), Some("fr-FR"));

        let dialog_node = by_id[&AccessKitBridge::SAFETY_PROMPT_NODE_ID];
        assert_eq!(dialog_node.role(), accesskit::Role::AlertDialog);
        assert!(dialog_node.is_modal());
        assert_eq!(dialog_node.language(), Some("fr-FR"));
        assert_eq!(
            dialog_node.children(),
            &[
                AccessKitBridge::safety_prompt_action_node_id(0),
                AccessKitBridge::safety_prompt_action_node_id(1),
            ]
        );
    }

    #[cfg(feature = "accesskit")]
    #[test]
    fn accesskit_bridge_records_published_updates_and_handles_focus_fallbacks() {
        let mut bridge = AccessKitBridge::new();
        let observer = bridge.clone();
        assert!(observer.is_empty());

        let snapshot = AccessibilitySnapshot {
            lang: "de-DE".to_owned(),
            prefers_reduced_motion: false,
            focus: FocusState::new(ChromeFocusTarget::TabItem(TabId(999))),
            tab_tree: TabTreeModel::default().with_lang("de-DE"),
            url_bar: UrlBarModel::default().with_lang("de-DE"),
            handoff_switch: HandoffSwitchState::from_handoff_state_with_sequence_and_lang(
                HandoffState::Active {
                    mode: ControlMode::AutonomousAgent,
                },
                1,
                "de-DE",
            ),
            safety_prompt: None,
            latest_announcement: StatusAnnouncement::polite("Bereit", 1).with_lang("de-DE"),
            viewport_subtree: None,
            navigation_state: TabNavigationState::default(),
            active_drawer: None,
        };

        bridge.publish(snapshot);
        assert_eq!(observer.len(), 1);
        let latest = observer.latest().expect("latest update");
        // Missing TabId(999) falls back cleanly to the tab tree container node.
        assert_eq!(latest.focus, AccessKitBridge::TAB_TREE_NODE_ID);
        assert_eq!(observer.updates().len(), 1);

        let live_node = latest
            .nodes
            .iter()
            .find(|(id, _)| *id == AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID)
            .map(|(_, node)| node)
            .expect("live node");
        assert_eq!(live_node.role(), accesskit::Role::Status);
        assert_eq!(live_node.live(), Some(accesskit::Live::Polite));
        assert_eq!(live_node.label(), Some("Bereit"));
        assert_eq!(live_node.language(), Some("de-DE"));

        observer.clear();
        assert!(observer.is_empty());
    }

    #[test]
    fn viewport_bounds_translate_accurately_across_desktop_tablet_phone_and_hidpi() {
        use crate::layout::SafeAreaInsets;
        use browser_core::ViewportSize;

        let local = ViewportBounds::new(16.0, 24.0, 120.0, 44.0);

        let desktop = ResponsiveLayout::from_viewport(
            ViewportSize::new(1440, 900, 1.0),
            SafeAreaInsets::default(),
        );
        let desktop_win = local.translate_to_window(&desktop);
        assert_eq!(desktop_win.x, desktop.web_viewport_rect.x as f32 + 16.0);
        assert_eq!(desktop_win.y, desktop.web_viewport_rect.y as f32 + 24.0);
        assert_eq!(desktop_win.width, 120.0);
        assert_eq!(desktop_win.height, 44.0);

        let tablet = ResponsiveLayout::from_viewport(
            ViewportSize::new(820, 1180, 2.0),
            SafeAreaInsets {
                top: 24,
                bottom: 20,
                left: 8,
                right: 8,
            },
        );
        let tablet_phys = local.to_physical_window_bounds(&tablet);
        assert_eq!(
            tablet_phys.x,
            (tablet.web_viewport_rect.x as f32 + 16.0) * 2.0
        );
        assert_eq!(
            tablet_phys.y,
            (tablet.web_viewport_rect.y as f32 + 24.0) * 2.0
        );
        assert_eq!(tablet_phys.width, 240.0);
        assert_eq!(tablet_phys.height, 88.0);

        let phone = ResponsiveLayout::from_viewport(
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );
        let phone_win = local.translate_to_window(&phone);
        assert_eq!(phone_win.x, 16.0);
        assert_eq!(phone_win.y, 47.0 + 24.0);
        let phone_phys = local.to_physical_window_bounds(&phone);
        assert_eq!(phone_phys.x, 16.0 * 3.0);
        assert_eq!(phone_phys.y, (47.0 + 24.0) * 3.0);

        // Non-finite inputs sanitize safely without NaN/Inf propagation.
        let sanitized = ViewportBounds::new(f32::NAN, f32::INFINITY, -10.0, f32::NEG_INFINITY);
        assert_eq!(sanitized, ViewportBounds::new(0.0, 0.0, 0.0, 0.0));
    }

    #[cfg(feature = "accesskit")]
    #[test]
    fn accesskit_bridge_partitions_node_ids_and_mounts_viewport_subtree() {
        use crate::layout::SafeAreaInsets;
        use browser_core::ViewportSize;

        let layout = ResponsiveLayout::from_viewport(
            ViewportSize::new(1440, 900, 2.0),
            SafeAreaInsets::default(),
        );

        let mut doc = ViewportAccessibilityNode::new(1, ViewportNodeRole::Document, "Login Page");
        doc.children = vec![2, 3];
        doc.lang = "en-US".to_owned();

        let mut btn = ViewportAccessibilityNode::new(2, ViewportNodeRole::Button, "Sign In");
        btn.viewport_bounds = Some(ViewportBounds::new(20.0, 40.0, 100.0, 36.0));
        btn.lang = "en-US".to_owned();

        let mut disabled_input =
            ViewportAccessibilityNode::new(3, ViewportNodeRole::TextBox, "Locked Token");
        disabled_input.disabled = true;
        disabled_input.value = Some("read-only".to_owned());
        disabled_input.viewport_bounds = Some(ViewportBounds::new(20.0, 90.0, 200.0, 32.0));
        disabled_input.lang = "en-US".to_owned();

        let mut nodes = BTreeMap::new();
        nodes.insert(1, doc);
        nodes.insert(2, btn);
        nodes.insert(3, disabled_input);

        let mut subtree = ViewportAccessibilitySubtree {
            url: "https://auth.example".to_owned(),
            title: "Login Page".to_owned(),
            root_ids: vec![1],
            nodes,
            focus_order: vec![2],
            focused_node_id: Some(2),
            viewport_rect: None,
            scale_factor: 1.0,
            lang: "en-US".to_owned(),
        };
        subtree.translate_bounds(&layout);

        // Disjoint NodeId namespace partitioning: engine NodeId(1..3) never collides with chrome (1..9) or tabs.
        for local_id in [0_u64, 1, 2, 3, 1_000, 1_000_000] {
            let ak_id = AccessKitBridge::viewport_node_id(local_id);
            assert!(AccessKitBridge::is_viewport_node_id(ak_id));
            assert_eq!(
                AccessKitBridge::extract_viewport_node_id(ak_id),
                Some(local_id)
            );
            assert_ne!(ak_id, AccessKitBridge::ROOT_NODE_ID);
            assert_ne!(ak_id, AccessKitBridge::WEB_VIEWPORT_NODE_ID);
            assert_ne!(ak_id, AccessKitBridge::tab_node_id(TabId(local_id)));
        }
        assert!(!AccessKitBridge::is_viewport_node_id(
            AccessKitBridge::ROOT_NODE_ID
        ));
        assert_eq!(
            AccessKitBridge::extract_viewport_node_id(AccessKitBridge::URL_BAR_NODE_ID),
            None
        );

        let snapshot = AccessibilitySnapshot {
            lang: "en-US".to_owned(),
            prefers_reduced_motion: false,
            focus: FocusState::new(ChromeFocusTarget::ViewportNode(2)),
            tab_tree: TabTreeModel::default(),
            url_bar: UrlBarModel::default(),
            handoff_switch: HandoffSwitchState::from_handoff_state(HandoffState::Active {
                mode: ControlMode::HumanGui,
            }),
            safety_prompt: None,
            latest_announcement: StatusAnnouncement::default(),
            viewport_subtree: Some(subtree),
            navigation_state: TabNavigationState::default(),
            active_drawer: None,
        };

        let update = AccessKitBridge::build_tree_update(&snapshot);
        assert_eq!(update.focus, AccessKitBridge::viewport_node_id(2));

        let by_id: BTreeMap<accesskit::NodeId, &accesskit::Node> =
            update.nodes.iter().map(|(id, n)| (*id, n)).collect();
        let viewport_host = by_id[&AccessKitBridge::WEB_VIEWPORT_NODE_ID];
        assert_eq!(viewport_host.label(), Some("Login Page"));
        assert_eq!(
            viewport_host.children(),
            &[AccessKitBridge::viewport_node_id(1)]
        );

        let btn_node = by_id[&AccessKitBridge::viewport_node_id(2)];
        assert_eq!(btn_node.role(), accesskit::Role::Button);
        assert_eq!(btn_node.label(), Some("Sign In"));
        assert_eq!(btn_node.language(), Some("en-US"));
        assert!(btn_node.supports_action(accesskit::Action::Focus));
        assert!(btn_node.supports_action(accesskit::Action::Click));
        let expected_x0 = f64::from(layout.web_viewport_rect.x) + 20.0;
        let expected_y0 = f64::from(layout.web_viewport_rect.y) + 40.0;
        assert_eq!(
            btn_node.bounds(),
            Some(accesskit::Rect {
                x0: expected_x0,
                y0: expected_y0,
                x1: expected_x0 + 100.0,
                y1: expected_y0 + 36.0,
            })
        );

        let disabled_node = by_id[&AccessKitBridge::viewport_node_id(3)];
        assert_eq!(disabled_node.role(), accesskit::Role::TextInput);
        assert!(disabled_node.is_disabled());
        assert_eq!(disabled_node.value(), Some("read-only"));
        assert!(!disabled_node.supports_action(accesskit::Action::Focus));
    }
}
