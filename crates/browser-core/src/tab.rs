//! Platform-agnostic tab, session, and per-tab storage partition management.
//!
//! Provides the [`TabManager`] trait and pure in-memory [`InMemoryTabManager`] implementation
//! enforcing [`NavigationPolicy`] validation on every tab creation and URL update.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::url_policy::NavigationPolicy;

/// Unique identifier for a browser tab within a shared session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TabId(pub u64);

/// Unique identifier for a shared browser session (cookies, storage, tabs).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId(pub String);

/// Unique identifier for an isolated per-tab storage, cookie-jar, and runtime partition.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StoragePartitionId(pub String);

fn default_storage_partition() -> StoragePartitionId {
    StoragePartitionId("default".to_owned())
}

/// Lifecycle state of an individual tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabState {
    /// Tab is currently navigating or fetching resources.
    Loading,
    /// Tab has finished loading and is ready for interaction.
    Ready,
    /// Tab has been suspended to conserve memory or CPU resources.
    Suspended,
    /// Tab is paused awaiting human intervention (e.g., CAPTCHA or payment approval).
    WaitingForHuman,
    /// Tab encountered a navigation or rendering error with a diagnostic message.
    Error(String),
}

const fn default_expanded() -> bool {
    true
}

/// Lightweight tab metadata shared between Human GUI, Autonomous Agent, and Headless Grounding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabSummary {
    /// Unique identifier of the tab within its session.
    pub id: TabId,
    /// Current validated URL loaded in the tab.
    pub url: String,
    /// Display title of the tab (defaults to the URL until updated).
    pub title: String,
    /// Current lifecycle state of the tab.
    pub state: TabState,
    /// Whether this tab is the currently active tab in the session.
    pub active: bool,
    /// Optional parent tab identifier when organized in a hierarchical tab tree.
    #[serde(default)]
    pub parent_id: Option<TabId>,
    /// Whether child tabs under this tab are expanded in tree views.
    #[serde(default = "default_expanded")]
    pub expanded: bool,
    /// Isolated storage and cookie-jar partition identifier assigned to this tab.
    #[serde(default = "default_storage_partition")]
    pub storage_partition: StoragePartitionId,
}

/// Platform-agnostic tab and session manager abstraction.
pub trait TabManager: Send + Sync {
    /// Returns the identifier of the shared session managed by this instance.
    fn session_id(&self) -> &SessionId;

    /// Creates a new top-level tab at `initial_url`, activates it, and returns its [`TabId`].
    fn create_tab(&mut self, initial_url: impl Into<String>) -> Result<TabId, CoreError>;

    /// Creates a child tab parented under `parent_id` at `url` and returns its [`TabId`].
    fn create_child_tab(
        &mut self,
        parent_id: TabId,
        url: impl Into<String>,
    ) -> Result<TabId, CoreError> {
        if self.get_tab(parent_id).is_none() {
            return Err(CoreError::TabNotFound(parent_id));
        }
        self.create_tab(url)
    }

    /// Sets whether child tabs under `tab_id` are expanded in hierarchical tab views.
    fn set_tab_expanded(&mut self, tab_id: TabId, _expanded: bool) -> Result<(), CoreError> {
        if self.get_tab(tab_id).is_none() {
            return Err(CoreError::TabNotFound(tab_id));
        }
        Ok(())
    }

    /// Closes the tab identified by `id`, reparenting any direct child tabs.
    fn close_tab(&mut self, id: TabId) -> Result<(), CoreError>;

    /// Marks the tab identified by `id` as the active tab in the session.
    fn activate_tab(&mut self, id: TabId) -> Result<(), CoreError>;

    /// Validates and updates the URL of the tab identified by `id`.
    fn update_tab_url(&mut self, id: TabId, url: impl Into<String>) -> Result<(), CoreError>;

    /// Updates the [`TabState`] of the tab identified by `id`.
    fn set_tab_state(&mut self, id: TabId, state: TabState) -> Result<(), CoreError>;

    /// Returns metadata for the tab identified by `id`, if it exists.
    fn get_tab(&self, id: TabId) -> Option<&TabSummary>;

    /// Returns metadata for the currently active tab, if any.
    fn active_tab(&self) -> Option<&TabSummary>;

    /// Returns a snapshot list of all open tabs in deterministic order.
    fn list_tabs(&self) -> Vec<TabSummary>;
}

/// Pure in-memory [`TabManager`] suitable for Desktop, Tablet, Phone, and Headless runtimes.
#[derive(Debug, Clone)]
pub struct InMemoryTabManager {
    session_id: SessionId,
    next_id: u64,
    active_tab_id: Option<TabId>,
    tabs: BTreeMap<TabId, TabSummary>,
    navigation_policy: NavigationPolicy,
}

impl InMemoryTabManager {
    /// Creates a new empty in-memory tab manager for the given session.
    #[must_use]
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: SessionId(session_id.into()),
            next_id: 1,
            active_tab_id: None,
            tabs: BTreeMap::new(),
            navigation_policy: NavigationPolicy::default(),
        }
    }

    /// Configures the [`NavigationPolicy`] enforced on tab creation and URL updates.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Returns a shared reference to the active [`NavigationPolicy`].
    #[must_use]
    pub const fn navigation_policy(&self) -> &NavigationPolicy {
        &self.navigation_policy
    }

    fn insert_tab(
        &mut self,
        parent_id: Option<TabId>,
        initial_url: impl Into<String>,
    ) -> Result<TabId, CoreError> {
        let raw_url = initial_url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?;
        let url = validated.into_inner();

        let id = TabId(self.next_id);
        self.next_id += 1;

        for tab in self.tabs.values_mut() {
            tab.active = false;
        }

        let storage_partition = StoragePartitionId(format!("{}:tab-{}", self.session_id.0, id.0));
        let summary = TabSummary {
            id,
            title: url.clone(),
            url,
            state: TabState::Ready,
            active: true,
            parent_id,
            expanded: true,
            storage_partition,
        };
        self.tabs.insert(id, summary);
        self.active_tab_id = Some(id);
        Ok(id)
    }
}

impl TabManager for InMemoryTabManager {
    fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    fn create_tab(&mut self, initial_url: impl Into<String>) -> Result<TabId, CoreError> {
        self.insert_tab(None, initial_url)
    }

    fn create_child_tab(
        &mut self,
        parent_id: TabId,
        url: impl Into<String>,
    ) -> Result<TabId, CoreError> {
        if !self.tabs.contains_key(&parent_id) {
            return Err(CoreError::TabNotFound(parent_id));
        }
        self.insert_tab(Some(parent_id), url)
    }

    fn set_tab_expanded(&mut self, tab_id: TabId, expanded: bool) -> Result<(), CoreError> {
        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or(CoreError::TabNotFound(tab_id))?;
        tab.expanded = expanded;
        Ok(())
    }

    fn close_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        let removed = self.tabs.remove(&id).ok_or(CoreError::TabNotFound(id))?;
        for tab in self.tabs.values_mut() {
            if tab.parent_id == Some(id) {
                tab.parent_id = removed.parent_id;
            }
        }
        if self.active_tab_id == Some(id) {
            self.active_tab_id = self.tabs.keys().next().copied();
            if let Some(next_active) = self.active_tab_id {
                if let Some(tab) = self.tabs.get_mut(&next_active) {
                    tab.active = true;
                }
            }
        }
        Ok(())
    }

    fn activate_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        if !self.tabs.contains_key(&id) {
            return Err(CoreError::TabNotFound(id));
        }
        for (tab_id, tab) in &mut self.tabs {
            tab.active = *tab_id == id;
        }
        self.active_tab_id = Some(id);
        Ok(())
    }

    fn update_tab_url(&mut self, id: TabId, url: impl Into<String>) -> Result<(), CoreError> {
        let raw_url = url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?;
        let tab = self.tabs.get_mut(&id).ok_or(CoreError::TabNotFound(id))?;
        tab.url = validated.into_inner();
        Ok(())
    }

    fn set_tab_state(&mut self, id: TabId, state: TabState) -> Result<(), CoreError> {
        let tab = self.tabs.get_mut(&id).ok_or(CoreError::TabNotFound(id))?;
        tab.state = state;
        Ok(())
    }

    fn get_tab(&self, id: TabId) -> Option<&TabSummary> {
        self.tabs.get(&id)
    }

    fn active_tab(&self) -> Option<&TabSummary> {
        self.active_tab_id.and_then(|id| self.tabs.get(&id))
    }

    fn list_tabs(&self) -> Vec<TabSummary> {
        self.tabs.values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_activates_and_closes_tabs() {
        let mut manager = InMemoryTabManager::new("session-1");
        let t1 = manager
            .create_tab("https://rust-lang.org")
            .expect("tab 1 should be created");
        let t2 = manager
            .create_tab("https://docs.rs")
            .expect("tab 2 should be created");

        assert_eq!(manager.active_tab().map(|t| t.id), Some(t2));
        manager.activate_tab(t1).expect("tab 1 should activate");
        assert_eq!(manager.active_tab().map(|t| t.id), Some(t1));

        manager.close_tab(t1).expect("tab 1 should close");
        assert_eq!(manager.active_tab().map(|t| t.id), Some(t2));
        assert_eq!(manager.list_tabs().len(), 1);
    }

    #[test]
    fn creates_child_tabs_and_toggles_expanded_state() {
        let mut manager = InMemoryTabManager::new("session-tree");
        let root = manager
            .create_tab("https://rust-lang.org")
            .expect("root tab should be created");
        let child = manager
            .create_child_tab(root, "https://doc.rust-lang.org")
            .expect("child tab should be created under existing root");

        let root_tab = manager.get_tab(root).expect("root tab exists");
        assert_eq!(root_tab.parent_id, None);
        assert!(root_tab.expanded);

        let child_tab = manager.get_tab(child).expect("child tab exists");
        assert_eq!(child_tab.parent_id, Some(root));
        assert!(child_tab.expanded);
        assert!(child_tab.active);

        manager
            .set_tab_expanded(root, false)
            .expect("root tab should collapse");
        assert!(!manager.get_tab(root).expect("root tab exists").expanded);

        manager
            .set_tab_expanded(root, true)
            .expect("root tab should expand");
        assert!(manager.get_tab(root).expect("root tab exists").expanded);
    }

    #[test]
    fn returns_tab_not_found_for_missing_parent_or_target() {
        let mut manager = InMemoryTabManager::new("session-errors");
        let missing = TabId(999);

        assert_eq!(
            manager.create_child_tab(missing, "https://example.org"),
            Err(CoreError::TabNotFound(missing))
        );
        assert_eq!(
            manager.set_tab_expanded(missing, false),
            Err(CoreError::TabNotFound(missing))
        );
    }

    #[test]
    fn closing_parent_tab_reparents_direct_children_without_orphans() {
        let mut manager = InMemoryTabManager::new("session-reparent");
        let root = manager
            .create_tab("https://root.example")
            .expect("root tab should be created");
        let middle = manager
            .create_child_tab(root, "https://middle.example")
            .expect("middle child created");
        let leaf_a = manager
            .create_child_tab(middle, "https://leaf-a.example")
            .expect("leaf a created");
        let leaf_b = manager
            .create_child_tab(middle, "https://leaf-b.example")
            .expect("leaf b created");

        // Closing intermediate parent promotes its direct children to grandparent (root).
        manager.close_tab(middle).expect("middle tab should close");
        assert_eq!(
            manager.get_tab(leaf_a).expect("leaf a exists").parent_id,
            Some(root)
        );
        assert_eq!(
            manager.get_tab(leaf_b).expect("leaf b exists").parent_id,
            Some(root)
        );

        // Closing root promotes its direct children to top-level roots (None).
        manager.close_tab(root).expect("root tab should close");
        assert_eq!(
            manager.get_tab(leaf_a).expect("leaf a exists").parent_id,
            None
        );
        assert_eq!(
            manager.get_tab(leaf_b).expect("leaf b exists").parent_id,
            None
        );
    }

    #[test]
    fn tab_summary_serde_defaults_preserve_backwards_compatibility() {
        let legacy_toml = r#"
            id = 7
            url = "https://rust-lang.org"
            title = "Rust"
            state = "ready"
            active = true
        "#;
        let summary: TabSummary =
            toml::from_str(legacy_toml).expect("legacy TabSummary TOML should deserialize");
        assert_eq!(summary.id, TabId(7));
        assert_eq!(summary.parent_id, None);
        assert!(summary.expanded);
        assert_eq!(
            summary.storage_partition,
            StoragePartitionId("default".to_owned())
        );
    }

    #[test]
    fn creates_distinct_storage_partition_per_tab() {
        let mut manager = InMemoryTabManager::new("session-iso");
        let t1 = manager
            .create_tab("https://bank.example")
            .expect("tab 1 should be created");
        let t2 = manager
            .create_tab("https://untrusted.example")
            .expect("tab 2 should be created");
        let child = manager
            .create_child_tab(t1, "https://bank.example/accounts")
            .expect("child tab should be created");

        let p1 = &manager.get_tab(t1).expect("tab 1").storage_partition;
        let p2 = &manager.get_tab(t2).expect("tab 2").storage_partition;
        let p3 = &manager.get_tab(child).expect("child tab").storage_partition;

        assert_ne!(p1, p2);
        assert_ne!(p1, p3);
        assert_ne!(p2, p3);
        assert_eq!(p1.0, "session-iso:tab-1");
        assert_eq!(p2.0, "session-iso:tab-2");
        assert_eq!(p3.0, "session-iso:tab-3");
    }

    #[test]
    fn tab_manager_rejects_ssrf_and_dangerous_schemes_without_mutating_state() {
        let mut manager = InMemoryTabManager::new("session-ssrf");
        let tab_id = manager
            .create_tab("about:blank")
            .expect("about:blank should be allowed");

        let forbidden_urls = [
            "http://169.254.169.254/ssrf-marker",
            "http://127.0.0.1:1/ssrf-marker",
            "http://[::1]/ssrf-marker",
            "http://[::ffff:127.0.0.1]/ssrf-marker",
            "http://10.0.0.1/ssrf-marker",
            "http://192.168.1.1/ssrf-marker",
            "http://localhost/admin",
            "file:///tmp/ssrf-marker",
            "javascript:void(0)",
            "data:text/html,test",
        ];

        for bad_url in forbidden_urls {
            assert!(
                matches!(
                    manager.create_tab(bad_url),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "create_tab must reject '{bad_url}'"
            );
            assert!(
                matches!(
                    manager.create_child_tab(tab_id, bad_url),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "create_child_tab must reject '{bad_url}'"
            );
            assert!(
                matches!(
                    manager.update_tab_url(tab_id, bad_url),
                    Err(CoreError::NavigationBlocked(_))
                ),
                "update_tab_url must reject '{bad_url}'"
            );
        }

        // State must remain completely unchanged
        assert_eq!(manager.list_tabs().len(), 1);
        assert_eq!(
            manager.get_tab(tab_id).expect("tab exists").url,
            "about:blank"
        );
    }
}
