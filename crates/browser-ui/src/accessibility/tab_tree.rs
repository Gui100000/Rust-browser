use std::collections::{BTreeMap, HashSet};

use browser_core::{TabId, TabState, TabSummary, default_ui_language};
use serde::{Deserialize, Serialize};

use crate::browsing::TabNavigationState;

use super::AccessibleRole;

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
    /// Whether the address bar contains an unsaved user edit draft that must not be
    /// overwritten by same-tab background state syncs.
    #[serde(default)]
    pub has_unsaved_draft: bool,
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
            has_unsaved_draft: false,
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
    ///
    /// During same-tab background syncs, preserves `self.value` whenever the user holds focus
    /// (`is_focused`) or has an unsaved edit draft (`has_unsaved_draft`), except when a
    /// navigation finishes (`is_loading` transitions from `true` to `false`) with no unsaved
    /// draft. Switching tabs or clearing the active tab always resets `has_unsaved_draft` and
    /// synchronizes `self.value` to the newly active tab.
    pub fn sync_from_active_tab(&mut self, active_tab: Option<&TabSummary>) {
        if let Some(tab) = active_tab {
            let same_tab = self.active_tab_id == Some(tab.id);
            let was_loading = self.is_loading;
            let now_loading = matches!(tab.state, TabState::Loading);
            self.active_tab_id = Some(tab.id);
            self.is_secure = tab.url.starts_with("https://");
            self.is_loading = now_loading;
            if !same_tab {
                self.has_unsaved_draft = false;
                self.value.clone_from(&tab.url);
            } else if (!self.is_focused && !self.has_unsaved_draft)
                || (was_loading && !now_loading && !self.has_unsaved_draft)
            {
                self.value.clone_from(&tab.url);
            }
        } else {
            self.active_tab_id = None;
            self.value.clear();
            self.has_unsaved_draft = false;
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
