use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Unique identifier for a browser tab within a shared session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TabId(pub u64);

/// Unique identifier for a shared browser session (cookies, storage, tabs).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId(pub String);

/// Lifecycle state of an individual tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabState {
    Loading,
    Ready,
    Suspended,
    WaitingForHuman,
    Error(String),
}

/// Lightweight tab metadata shared between Human GUI, Autonomous Agent, and Headless Grounding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabSummary {
    pub id: TabId,
    pub url: String,
    pub title: String,
    pub state: TabState,
    pub active: bool,
}

/// Platform-agnostic tab and session manager abstraction.
pub trait TabManager: Send + Sync {
    fn session_id(&self) -> &SessionId;
    fn create_tab(&mut self, initial_url: impl Into<String>) -> TabId;
    fn close_tab(&mut self, id: TabId) -> Result<(), CoreError>;
    fn activate_tab(&mut self, id: TabId) -> Result<(), CoreError>;
    fn update_tab_url(&mut self, id: TabId, url: impl Into<String>) -> Result<(), CoreError>;
    fn set_tab_state(&mut self, id: TabId, state: TabState) -> Result<(), CoreError>;
    fn get_tab(&self, id: TabId) -> Option<&TabSummary>;
    fn active_tab(&self) -> Option<&TabSummary>;
    fn list_tabs(&self) -> Vec<TabSummary>;
}

/// Pure in-memory [`TabManager`] suitable for Desktop, Tablet, Phone, and Headless runtimes.
#[derive(Debug, Clone)]
pub struct InMemoryTabManager {
    session_id: SessionId,
    next_id: u64,
    active_tab_id: Option<TabId>,
    tabs: BTreeMap<TabId, TabSummary>,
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
        }
    }
}

impl TabManager for InMemoryTabManager {
    fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    fn create_tab(&mut self, initial_url: impl Into<String>) -> TabId {
        let id = TabId(self.next_id);
        self.next_id += 1;

        for tab in self.tabs.values_mut() {
            tab.active = false;
        }

        let url = initial_url.into();
        let summary = TabSummary {
            id,
            title: url.clone(),
            url,
            state: TabState::Ready,
            active: true,
        };
        self.tabs.insert(id, summary);
        self.active_tab_id = Some(id);
        id
    }

    fn close_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        self.tabs.remove(&id).ok_or(CoreError::TabNotFound(id))?;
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
        let tab = self.tabs.get_mut(&id).ok_or(CoreError::TabNotFound(id))?;
        tab.url = url.into();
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
        let t1 = manager.create_tab("https://rust-lang.org");
        let t2 = manager.create_tab("https://docs.rs");

        assert_eq!(manager.active_tab().map(|t| t.id), Some(t2));
        manager.activate_tab(t1).expect("tab 1 should activate");
        assert_eq!(manager.active_tab().map(|t| t.id), Some(t1));

        manager.close_tab(t1).expect("tab 1 should close");
        assert_eq!(manager.active_tab().map(|t| t.id), Some(t2));
        assert_eq!(manager.list_tabs().len(), 1);
    }
}
