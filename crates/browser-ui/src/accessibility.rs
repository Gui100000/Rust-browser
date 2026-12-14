//! Toolkit-agnostic WCAG 2.2 accessibility primitives for `browser-ui`.
//!
//! These data-driven models keep `browser-ui` decoupled from concrete GUI toolkits
//! (`iced`/`egui`) and OS screen-reader bindings while providing programmatically
//! determinable roles, names, states, live-region announcements, focus order,
//! tree-tab hierarchy, and URL-bar metadata suitable for Phase 4+ `AccessKit` adapters.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

use browser_core::{default_ui_language, TabId, TabSummary};
use serde::{Deserialize, Serialize};

use crate::handoff_ui::HandoffSwitchState;
use crate::safety_prompt::SafetyPromptModel;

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
    /// Action button (by index) inside an active modal safety prompt.
    SafetyPromptAction(usize),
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

    /// Synchronizes URL bar text, active tab ID, and TLS indicator from the active [`TabSummary`].
    pub fn sync_from_active_tab(&mut self, active_tab: Option<&TabSummary>) {
        if let Some(tab) = active_tab {
            self.active_tab_id = Some(tab.id);
            self.value.clone_from(&tab.url);
            self.is_secure = tab.url.starts_with("https://");
        } else {
            self.active_tab_id = None;
            self.value.clear();
            self.is_secure = false;
        }
    }
}

/// Complete, toolkit-agnostic accessibility snapshot emitted by [`crate::HeadlessUiShell`]
/// for OS screen-reader adapters (such as future `AccessKit` bridges) and headless test observers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

    /// Base offset for modal safety prompt action button node IDs.
    const SAFETY_PROMPT_ACTION_BASE: u64 = 1_000;
    /// Base offset for per-tab [`accesskit::Role::TreeItem`] node IDs.
    const TAB_NODE_BASE: u64 = 1_000_000;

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
            Self::URL_BAR_NODE_ID,
            Self::TAB_TREE_NODE_ID,
            Self::HANDOFF_SWITCH_NODE_ID,
            Self::EMERGENCY_STOP_NODE_ID,
            Self::SETTINGS_PANEL_NODE_ID,
            Self::WEB_VIEWPORT_NODE_ID,
            Self::LIVE_ANNOUNCEMENT_NODE_ID,
        ];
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

        // 7. Primary web content viewport landmark.
        let mut viewport_node = accesskit::Node::new(accesskit::Role::Document);
        viewport_node.set_label("Web content");
        viewport_node.set_language(snapshot.lang.clone());
        nodes.push((Self::WEB_VIEWPORT_NODE_ID, viewport_node));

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
}
