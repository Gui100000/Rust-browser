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
}
