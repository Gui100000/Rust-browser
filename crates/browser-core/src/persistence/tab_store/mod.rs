//! Durable single-file ACID [`TabManager`] backed by Pure-Rust `redb`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use redb::{CompactionMode, Database, ReadableDatabase, ReadableTable, TableDefinition};

use crate::error::CoreError;
use crate::persistence::{MAX_PERSISTED_TAB_ROWS, SCHEMA_VERSION_KEY, open_and_migrate_redb_store};
use crate::tab::{
    ClearBrowsingDataScope, DEFAULT_MAX_TAB_HISTORY_ENTRIES, ErasureReceipt, SessionId,
    StoragePartitionId, TabHistoryEntry, TabHistorySnapshot, TabId, TabManager, TabState,
    TabSummary,
};
use crate::url_policy::NavigationPolicy;

mod codec;
mod storage;

use self::codec::{PersistedHistoryStack, PersistedSessionMeta, TabStoreDelta};
use self::storage::{
    load_existing_state, migrate_tab_store_step, persist_delta_to_db, persist_full_state_to_db,
    read_tab_schema_version, write_tab_schema_version,
};

/// Current supported schema version for [`RedbTabManager`] databases.
pub const TAB_STORE_SCHEMA_VERSION: u32 = 1;

const META_TABLE: TableDefinition<&str, &str> = TableDefinition::new("tab_manager_meta");
const TABS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("tab_manager_tabs");
const HISTORY_TABLE: TableDefinition<u64, &str> = TableDefinition::new("tab_manager_history");
const META_STATE_KEY: &str = "state";

/// Single-file ACID [`TabManager`] backed by Pure-Rust `redb`.
///
/// Persists [`SessionId`], [`TabSummary`] records (including parent-child links,
/// expansion state, and [`StoragePartitionId`] assignments), bounded per-tab
/// [`TabHistorySnapshot`] stacks, and [`ClearBrowsingDataScope`] session rotations
/// atomically across process restarts.
pub struct RedbTabManager {
    path: PathBuf,
    db: Database,
    base_session_id: String,
    session_generation: u64,
    session_id: SessionId,
    next_id: u64,
    active_tab_id: Option<TabId>,
    tabs: BTreeMap<TabId, TabSummary>,
    history: BTreeMap<TabId, PersistedHistoryStack>,
    max_history_per_tab: usize,
    navigation_policy: NavigationPolicy,
    #[cfg(test)]
    delta_write_txns: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    fail_writes_for_test: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for RedbTabManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbTabManager")
            .field("session_id", &self.session_id)
            .field("tab_count", &self.tabs.len())
            .field("active_tab_id", &self.active_tab_id)
            .field("max_history_per_tab", &self.max_history_per_tab)
            .finish_non_exhaustive()
    }
}

impl RedbTabManager {
    /// Opens or creates a durable `redb` tab store at `path`.
    ///
    /// If the database already contains persisted session metadata, all tabs,
    /// parent-child links, history stacks, and session state are restored.
    /// Otherwise, a new empty session is initialized using `default_session_id`.
    pub fn open(
        path: impl AsRef<Path>,
        default_session_id: impl Into<String>,
    ) -> Result<Self, CoreError> {
        let path = path.as_ref();
        let (db, _detected_version) = open_and_migrate_redb_store(
            path,
            "redb tab store",
            TAB_STORE_SCHEMA_VERSION,
            read_tab_schema_version,
            migrate_tab_store_step,
            write_tab_schema_version,
        )?;

        if let Some(loaded) = load_existing_state(&db)? {
            let manager = Self {
                path: path.to_path_buf(),
                db,
                base_session_id: loaded.meta.base_session_id,
                session_generation: loaded.meta.session_generation,
                session_id: loaded.meta.session_id,
                next_id: loaded.meta.next_id,
                active_tab_id: loaded.meta.active_tab_id,
                tabs: loaded.tabs,
                history: loaded.history,
                max_history_per_tab: loaded.meta.max_history_per_tab.max(1),
                navigation_policy: NavigationPolicy::default(),
                #[cfg(test)]
                delta_write_txns: std::sync::atomic::AtomicU64::new(0),
                #[cfg(test)]
                fail_writes_for_test: std::sync::atomic::AtomicBool::new(false),
            };
            if loaded.needs_scrub {
                manager.persist_full_state(
                    &manager.current_meta(),
                    &manager.tabs,
                    &manager.history,
                )?;
            }
            Ok(manager)
        } else {
            let base_session_id = default_session_id.into();
            let manager = Self {
                path: path.to_path_buf(),
                db,
                session_id: SessionId(base_session_id.clone()),
                base_session_id,
                session_generation: 0,
                next_id: 1,
                active_tab_id: None,
                tabs: BTreeMap::new(),
                history: BTreeMap::new(),
                max_history_per_tab: DEFAULT_MAX_TAB_HISTORY_ENTRIES,
                navigation_policy: NavigationPolicy::default(),
                #[cfg(test)]
                delta_write_txns: std::sync::atomic::AtomicU64::new(0),
                #[cfg(test)]
                fail_writes_for_test: std::sync::atomic::AtomicBool::new(false),
            };
            manager.persist_full_state(&manager.current_meta(), &manager.tabs, &manager.history)?;
            Ok(manager)
        }
    }

    /// Returns the filesystem path of the underlying `tabs.redb` database file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Configures the [`NavigationPolicy`] enforced on tab creation and URL updates.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Configures the maximum number of history entries retained per tab (clamped to at least 1)
    /// and persists the updated setting.
    pub fn with_max_history_per_tab(mut self, max_entries: usize) -> Result<Self, CoreError> {
        self.max_history_per_tab = max_entries.max(1);
        let meta = self.current_meta();
        self.persist_meta(&meta)?;
        Ok(self)
    }

    /// Returns the configured per-tab navigation history capacity.
    #[must_use]
    pub const fn max_history_per_tab(&self) -> usize {
        self.max_history_per_tab
    }

    /// Returns a shared reference to the active [`NavigationPolicy`].
    #[must_use]
    pub const fn navigation_policy(&self) -> &NavigationPolicy {
        &self.navigation_policy
    }

    /// Returns the persisted `schema_version` recorded in `META_TABLE`.
    pub fn schema_version(&self) -> Result<u32, CoreError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|err| CoreError::ConfigError(format!("failed to begin redb read: {err}")))?;
        let table = read_txn.open_table(META_TABLE).map_err(|err| {
            CoreError::ConfigError(format!("failed to open tab metadata table: {err}"))
        })?;
        let raw = table
            .get(SCHEMA_VERSION_KEY)
            .map_err(|err| {
                CoreError::ConfigError(format!("failed to read tab schema_version: {err}"))
            })?
            .ok_or_else(|| {
                CoreError::ConfigError("tab metadata table missing schema_version key".to_owned())
            })?;
        raw.value().trim().parse::<u32>().map_err(|err| {
            CoreError::ConfigError(format!(
                "invalid tab store schema_version '{}': {err}",
                raw.value()
            ))
        })
    }

    fn current_meta(&self) -> PersistedSessionMeta {
        PersistedSessionMeta {
            schema_version: TAB_STORE_SCHEMA_VERSION,
            base_session_id: self.base_session_id.clone(),
            session_generation: self.session_generation,
            session_id: self.session_id.clone(),
            next_id: self.next_id,
            active_tab_id: self.active_tab_id,
            max_history_per_tab: self.max_history_per_tab,
        }
    }

    fn persist_meta(&self, meta: &PersistedSessionMeta) -> Result<(), CoreError> {
        let delta = TabStoreDelta {
            meta: Some(meta.clone()),
            ..TabStoreDelta::default()
        };
        self.persist_delta(&delta)
    }

    fn persist_delta(&self, delta: &TabStoreDelta) -> Result<(), CoreError> {
        if delta.is_empty() {
            return Ok(());
        }
        #[cfg(test)]
        if self
            .fail_writes_for_test
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(CoreError::ConfigError(
                "injected redb tab store write failure".to_owned(),
            ));
        }
        #[cfg(test)]
        self.delta_write_txns
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        persist_delta_to_db(&self.db, delta)
    }

    fn persist_full_state(
        &self,
        meta: &PersistedSessionMeta,
        tabs: &BTreeMap<TabId, TabSummary>,
        history: &BTreeMap<TabId, PersistedHistoryStack>,
    ) -> Result<(), CoreError> {
        #[cfg(test)]
        if self
            .fail_writes_for_test
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(CoreError::ConfigError(
                "injected redb tab store write failure".to_owned(),
            ));
        }
        persist_full_state_to_db(&self.db, meta, tabs, history)
    }

    fn insert_tab(
        &mut self,
        parent_id: Option<TabId>,
        initial_url: impl Into<String>,
    ) -> Result<TabId, CoreError> {
        if self.tabs.len() >= MAX_PERSISTED_TAB_ROWS {
            return Err(CoreError::ConfigError(format!(
                "open tab count reached maximum allowed limit ({MAX_PERSISTED_TAB_ROWS})"
            )));
        }
        let raw_url = initial_url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?;
        let url = validated.into_inner();

        let id = TabId(self.next_id);
        let mut upsert_tabs: Vec<TabSummary> = self
            .tabs
            .values()
            .filter(|tab| tab.active)
            .map(|tab| {
                let mut deactivated = tab.clone();
                deactivated.active = false;
                deactivated
            })
            .collect();
        let storage_partition = StoragePartitionId(format!("{}:tab-{}", self.session_id.0, id.0));
        let summary = TabSummary {
            id,
            title: url.clone(),
            url: url.clone(),
            state: TabState::Ready,
            active: true,
            parent_id,
            expanded: true,
            storage_partition,
        };
        upsert_tabs.push(summary);

        let history_stack = PersistedHistoryStack::new(url.clone(), url);

        let next_id = self.next_id.saturating_add(1);
        let mut next_meta = self.current_meta();
        next_meta.next_id = next_id;
        next_meta.active_tab_id = Some(id);

        let delta = TabStoreDelta {
            meta: Some(next_meta),
            upsert_tabs,
            delete_tabs: Vec::new(),
            upsert_history: vec![(id, history_stack)],
            delete_history: Vec::new(),
        };
        self.persist_delta(&delta)?;

        self.next_id = next_id;
        self.active_tab_id = Some(id);
        for tab in delta.upsert_tabs {
            self.tabs.insert(tab.id, tab);
        }
        for (hist_id, stack) in delta.upsert_history {
            self.history.insert(hist_id, stack);
        }
        Ok(id)
    }
}

impl TabManager for RedbTabManager {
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
        let Some(existing) = self.tabs.get(&tab_id) else {
            return Err(CoreError::TabNotFound(tab_id));
        };
        let mut updated = existing.clone();
        updated.expanded = expanded;
        let delta = TabStoreDelta {
            upsert_tabs: vec![updated],
            ..TabStoreDelta::default()
        };
        self.persist_delta(&delta)?;
        for tab in delta.upsert_tabs {
            self.tabs.insert(tab.id, tab);
        }
        Ok(())
    }

    fn close_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        let Some(removed) = self.tabs.get(&id) else {
            return Err(CoreError::TabNotFound(id));
        };
        let removed_parent_id = removed.parent_id;

        let active_changed = self.active_tab_id == Some(id);
        let next_active = if active_changed {
            self.tabs.keys().copied().find(|tab_id| *tab_id != id)
        } else {
            self.active_tab_id
        };

        let mut modified_tabs: BTreeMap<TabId, TabSummary> = BTreeMap::new();
        for (tab_id, tab) in &self.tabs {
            if *tab_id != id && tab.parent_id == Some(id) {
                let mut reparented = tab.clone();
                reparented.parent_id = removed_parent_id;
                modified_tabs.insert(*tab_id, reparented);
            }
        }
        if active_changed && let Some(new_active_id) = next_active {
            if let Some(tab) = modified_tabs.get_mut(&new_active_id) {
                tab.active = true;
            } else if let Some(tab) = self.tabs.get(&new_active_id) {
                let mut activated = tab.clone();
                activated.active = true;
                modified_tabs.insert(new_active_id, activated);
            }
        }

        let next_meta = if active_changed {
            let mut meta = self.current_meta();
            meta.active_tab_id = next_active;
            Some(meta)
        } else {
            None
        };

        let delta = TabStoreDelta {
            meta: next_meta,
            upsert_tabs: modified_tabs.into_values().collect(),
            delete_tabs: vec![id],
            upsert_history: Vec::new(),
            delete_history: vec![id],
        };
        self.persist_delta(&delta)?;

        self.tabs.remove(&id);
        self.history.remove(&id);
        for tab in delta.upsert_tabs {
            self.tabs.insert(tab.id, tab);
        }
        self.active_tab_id = next_active;
        Ok(())
    }

    fn activate_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        let Some(target) = self.tabs.get(&id) else {
            return Err(CoreError::TabNotFound(id));
        };
        let has_other_active = self
            .tabs
            .iter()
            .any(|(tab_id, tab)| *tab_id != id && tab.active);
        if self.active_tab_id == Some(id) && target.active && !has_other_active {
            return Ok(());
        }

        let mut upsert_tabs: Vec<TabSummary> = self
            .tabs
            .iter()
            .filter(|(tab_id, tab)| **tab_id != id && tab.active)
            .map(|(_, tab)| {
                let mut deactivated = tab.clone();
                deactivated.active = false;
                deactivated
            })
            .collect();
        if !target.active {
            let mut activated = target.clone();
            activated.active = true;
            upsert_tabs.push(activated);
        }

        let next_meta = if self.active_tab_id != Some(id) {
            let mut meta = self.current_meta();
            meta.active_tab_id = Some(id);
            Some(meta)
        } else {
            None
        };

        let delta = TabStoreDelta {
            meta: next_meta,
            upsert_tabs,
            ..TabStoreDelta::default()
        };
        self.persist_delta(&delta)?;

        for tab in delta.upsert_tabs {
            self.tabs.insert(tab.id, tab);
        }
        self.active_tab_id = Some(id);
        Ok(())
    }

    fn update_tab_url(&mut self, id: TabId, url: impl Into<String>) -> Result<(), CoreError> {
        let raw_url = url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?;
        let url = validated.into_inner();
        let Some(existing_tab) = self.tabs.get(&id) else {
            return Err(CoreError::TabNotFound(id));
        };

        let mut updated_tab = existing_tab.clone();
        if updated_tab.title == updated_tab.url {
            updated_tab.title = url.clone();
        }
        updated_tab.url = url.clone();

        let mut upsert_history = Vec::new();
        if let Some(existing_stack) = self.history.get(&id)
            && existing_stack
                .entries
                .get(existing_stack.current_index)
                .is_some()
        {
            let mut updated_stack = existing_stack.clone();
            if let Some(entry) = updated_stack.entries.get_mut(updated_stack.current_index) {
                entry.url = url;
            }
            upsert_history.push((id, updated_stack));
        }

        let delta = TabStoreDelta {
            upsert_tabs: vec![updated_tab],
            upsert_history,
            ..TabStoreDelta::default()
        };
        self.persist_delta(&delta)?;

        for tab in delta.upsert_tabs {
            self.tabs.insert(tab.id, tab);
        }
        for (hist_id, stack) in delta.upsert_history {
            self.history.insert(hist_id, stack);
        }
        Ok(())
    }

    fn navigate_tab(&mut self, id: TabId, url: impl Into<String>) -> Result<(), CoreError> {
        let raw_url = url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?;
        let url = validated.into_inner();
        let Some(existing_tab) = self.tabs.get(&id) else {
            return Err(CoreError::TabNotFound(id));
        };

        let mut updated_tab = existing_tab.clone();
        if updated_tab.title == updated_tab.url {
            updated_tab.title = url.clone();
        }
        updated_tab.url = url.clone();

        let max_entries = self.max_history_per_tab;
        let updated_stack = match self.history.get(&id) {
            Some(existing_stack) => {
                let mut stack = existing_stack.clone();
                stack.navigate(url, max_entries);
                stack
            }
            None => PersistedHistoryStack::new(url.clone(), url),
        };

        let delta = TabStoreDelta {
            upsert_tabs: vec![updated_tab],
            upsert_history: vec![(id, updated_stack)],
            ..TabStoreDelta::default()
        };
        self.persist_delta(&delta)?;

        for tab in delta.upsert_tabs {
            self.tabs.insert(tab.id, tab);
        }
        for (hist_id, stack) in delta.upsert_history {
            self.history.insert(hist_id, stack);
        }
        Ok(())
    }

    fn go_back(&mut self, id: TabId) -> Result<Option<String>, CoreError> {
        let Some(existing_tab) = self.tabs.get(&id) else {
            return Err(CoreError::TabNotFound(id));
        };
        let Some(existing_stack) = self.history.get(&id) else {
            return Ok(None);
        };
        if !existing_stack.can_go_back() {
            return Ok(None);
        }
        let mut updated_stack = existing_stack.clone();
        let Some(url) = updated_stack.go_back() else {
            return Ok(None);
        };
        let mut updated_tab = existing_tab.clone();
        updated_tab.url = url.clone();

        let delta = TabStoreDelta {
            upsert_tabs: vec![updated_tab],
            upsert_history: vec![(id, updated_stack)],
            ..TabStoreDelta::default()
        };
        self.persist_delta(&delta)?;

        for tab in delta.upsert_tabs {
            self.tabs.insert(tab.id, tab);
        }
        for (hist_id, stack) in delta.upsert_history {
            self.history.insert(hist_id, stack);
        }
        Ok(Some(url))
    }

    fn go_forward(&mut self, id: TabId) -> Result<Option<String>, CoreError> {
        let Some(existing_tab) = self.tabs.get(&id) else {
            return Err(CoreError::TabNotFound(id));
        };
        let Some(existing_stack) = self.history.get(&id) else {
            return Ok(None);
        };
        if !existing_stack.can_go_forward() {
            return Ok(None);
        }
        let mut updated_stack = existing_stack.clone();
        let Some(url) = updated_stack.go_forward() else {
            return Ok(None);
        };
        let mut updated_tab = existing_tab.clone();
        updated_tab.url = url.clone();

        let delta = TabStoreDelta {
            upsert_tabs: vec![updated_tab],
            upsert_history: vec![(id, updated_stack)],
            ..TabStoreDelta::default()
        };
        self.persist_delta(&delta)?;

        for tab in delta.upsert_tabs {
            self.tabs.insert(tab.id, tab);
        }
        for (hist_id, stack) in delta.upsert_history {
            self.history.insert(hist_id, stack);
        }
        Ok(Some(url))
    }

    fn can_go_back(&self, id: TabId) -> bool {
        self.history
            .get(&id)
            .is_some_and(PersistedHistoryStack::can_go_back)
    }

    fn can_go_forward(&self, id: TabId) -> bool {
        self.history
            .get(&id)
            .is_some_and(PersistedHistoryStack::can_go_forward)
    }

    fn tab_history_snapshot(&self, id: TabId) -> Option<TabHistorySnapshot> {
        if let Some(stack) = self.history.get(&id) {
            return Some(stack.snapshot());
        }
        let tab = self.tabs.get(&id)?;
        Some(TabHistorySnapshot {
            entries: vec![TabHistoryEntry {
                url: tab.url.clone(),
                title: tab.title.clone(),
                visited_at_ms: 0,
            }],
            current_index: 0,
            can_go_back: false,
            can_go_forward: false,
        })
    }

    fn set_tab_state(&mut self, id: TabId, state: TabState) -> Result<(), CoreError> {
        let Some(existing_tab) = self.tabs.get(&id) else {
            return Err(CoreError::TabNotFound(id));
        };
        let mut updated_tab = existing_tab.clone();
        updated_tab.state = state;
        let delta = TabStoreDelta {
            upsert_tabs: vec![updated_tab],
            ..TabStoreDelta::default()
        };
        self.persist_delta(&delta)?;
        for tab in delta.upsert_tabs {
            self.tabs.insert(tab.id, tab);
        }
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

    fn try_rotate_session(&mut self) -> Result<SessionId, CoreError> {
        let next_generation = self.session_generation.saturating_add(1);
        let next_session = SessionId(format!("{}-r{}", self.base_session_id, next_generation));
        let mut next_meta = self.current_meta();
        next_meta.session_generation = next_generation;
        next_meta.session_id = next_session.clone();

        self.persist_meta(&next_meta)?;
        self.session_generation = next_generation;
        self.session_id = next_session;
        Ok(self.session_id.clone())
    }

    fn rotate_session(&mut self) -> SessionId {
        self.try_rotate_session()
            .unwrap_or_else(|_| self.session_id.clone())
    }

    fn try_clear_session_data(
        &mut self,
        scope: ClearBrowsingDataScope,
    ) -> Result<ErasureReceipt, CoreError> {
        if scope.is_empty() {
            return Ok(ErasureReceipt::zeroed(scope));
        }

        let mut next_tabs = self.tabs.clone();
        let mut next_history = self.history.clone();
        let mut next_active = self.active_tab_id;

        let tabs_closed = if scope.open_tabs {
            let closed = next_tabs.len();
            next_tabs.clear();
            next_history.clear();
            next_active = None;
            closed
        } else {
            if scope.history {
                // Truly remove all persisted HISTORY_TABLE rows rather than re-inserting
                // synthetic per-tab entries on disk.
                next_history.clear();
            }
            0
        };

        let mut next_generation = self.session_generation;
        let mut next_session = self.session_id.clone();
        let (session_rotated, new_session_id) = if scope.requires_session_rotation() {
            next_generation = next_generation.saturating_add(1);
            next_session = SessionId(format!("{}-r{}", self.base_session_id, next_generation));
            (true, Some(next_session.clone()))
        } else {
            (false, None)
        };

        let partitions_reset = if scope.requires_session_rotation() {
            if scope.open_tabs {
                tabs_closed
            } else {
                for tab in next_tabs.values_mut() {
                    tab.storage_partition =
                        StoragePartitionId(format!("{}:tab-{}", next_session.0, tab.id.0));
                }
                next_tabs.len()
            }
        } else if scope.open_tabs {
            tabs_closed
        } else {
            0
        };

        let next_meta = PersistedSessionMeta {
            schema_version: TAB_STORE_SCHEMA_VERSION,
            base_session_id: self.base_session_id.clone(),
            session_generation: next_generation,
            session_id: next_session.clone(),
            next_id: self.next_id,
            active_tab_id: next_active,
            max_history_per_tab: self.max_history_per_tab,
        };

        self.persist_full_state(&next_meta, &next_tabs, &next_history)?;

        // Compact freed pages best-effort so erased tab/history rows do not linger on disk.
        let _ = self.db.compact(CompactionMode::Maximum);

        self.session_generation = next_generation;
        self.session_id = next_session;
        self.active_tab_id = next_active;
        self.tabs = next_tabs;
        self.history = next_history;

        Ok(ErasureReceipt {
            cleared_scope: scope,
            tabs_closed,
            partitions_reset,
            session_rotated,
            new_session_id,
        })
    }

    fn clear_session_data(&mut self, scope: ClearBrowsingDataScope) -> ErasureReceipt {
        self.try_clear_session_data(scope)
            .unwrap_or_else(|_| ErasureReceipt::zeroed(scope))
    }
}

#[cfg(test)]
mod tests;
