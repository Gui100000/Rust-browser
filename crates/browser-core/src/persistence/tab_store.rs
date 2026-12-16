//! Durable single-file ACID [`TabManager`] backed by Pure-Rust `redb`.

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::audit::current_utc_timestamp_ms;
use crate::error::CoreError;
use crate::persistence::{
    MAX_PERSISTED_JSON_BYTES, SCHEMA_VERSION_KEY, backup_store_file, migrate_redb_store,
    validate_store_path,
};
use crate::tab::{
    ClearBrowsingDataScope, DEFAULT_MAX_TAB_HISTORY_ENTRIES, ErasureReceipt, SessionId,
    StoragePartitionId, TabHistoryEntry, TabHistorySnapshot, TabId, TabManager, TabState,
    TabSummary,
};
use crate::url_policy::NavigationPolicy;

/// Current supported schema version for [`RedbTabManager`] databases.
pub const TAB_STORE_SCHEMA_VERSION: u32 = 1;

const META_TABLE: TableDefinition<&str, &str> = TableDefinition::new("tab_manager_meta");
const TABS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("tab_manager_tabs");
const HISTORY_TABLE: TableDefinition<u64, &str> = TableDefinition::new("tab_manager_history");
const META_STATE_KEY: &str = "state";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct PersistedSessionMeta {
    #[serde(default)]
    schema_version: u32,
    base_session_id: String,
    session_generation: u64,
    session_id: SessionId,
    next_id: u64,
    active_tab_id: Option<TabId>,
    max_history_per_tab: usize,
}

impl Default for PersistedSessionMeta {
    fn default() -> Self {
        Self {
            schema_version: TAB_STORE_SCHEMA_VERSION,
            base_session_id: "default-session".to_owned(),
            session_generation: 0,
            session_id: SessionId("default-session".to_owned()),
            next_id: 1,
            active_tab_id: None,
            max_history_per_tab: DEFAULT_MAX_TAB_HISTORY_ENTRIES,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct PersistedHistoryStack {
    #[serde(default)]
    schema_version: u32,
    entries: VecDeque<TabHistoryEntry>,
    current_index: usize,
}

impl Default for PersistedHistoryStack {
    fn default() -> Self {
        Self {
            schema_version: TAB_STORE_SCHEMA_VERSION,
            entries: VecDeque::new(),
            current_index: 0,
        }
    }
}

impl PersistedHistoryStack {
    fn new(url: String, title: String) -> Self {
        let mut entries = VecDeque::with_capacity(8);
        entries.push_back(TabHistoryEntry {
            url,
            title,
            visited_at_ms: current_utc_timestamp_ms(),
        });
        Self {
            schema_version: TAB_STORE_SCHEMA_VERSION,
            entries,
            current_index: 0,
        }
    }

    fn navigate(&mut self, url: String, max_entries: usize) {
        let cap = max_entries.max(1);
        self.entries.truncate(self.current_index.saturating_add(1));
        self.entries.push_back(TabHistoryEntry {
            title: url.clone(),
            url,
            visited_at_ms: current_utc_timestamp_ms(),
        });
        while self.entries.len() > cap {
            self.entries.pop_front();
        }
        self.current_index = self.entries.len().saturating_sub(1);
    }

    fn can_go_back(&self) -> bool {
        self.current_index > 0
    }

    fn can_go_forward(&self) -> bool {
        self.current_index.saturating_add(1) < self.entries.len()
    }

    fn go_back(&mut self) -> Option<String> {
        if !self.can_go_back() {
            return None;
        }
        self.current_index -= 1;
        self.entries
            .get(self.current_index)
            .map(|entry| entry.url.clone())
    }

    fn go_forward(&mut self) -> Option<String> {
        if !self.can_go_forward() {
            return None;
        }
        self.current_index += 1;
        self.entries
            .get(self.current_index)
            .map(|entry| entry.url.clone())
    }

    fn snapshot(&self) -> TabHistorySnapshot {
        TabHistorySnapshot {
            entries: self.entries.iter().cloned().collect(),
            current_index: self.current_index,
            can_go_back: self.can_go_back(),
            can_go_forward: self.can_go_forward(),
        }
    }
}

/// Single-file ACID [`TabManager`] backed by Pure-Rust `redb`.
///
/// Persists [`SessionId`], [`TabSummary`] records (including parent-child links,
/// expansion state, and [`StoragePartitionId`] assignments), bounded per-tab
/// [`TabHistorySnapshot`] stacks, and [`ClearBrowsingDataScope`] session rotations
/// atomically across process restarts.
pub struct RedbTabManager {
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

fn read_tab_schema_version(read_txn: &redb::ReadTransaction) -> Result<Option<u32>, CoreError> {
    match read_txn.open_table(META_TABLE) {
        Ok(table) => {
            let has_state = table
                .get(META_STATE_KEY)
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to read tab session metadata: {err}"))
                })?
                .is_some();
            match table.get(SCHEMA_VERSION_KEY).map_err(|err| {
                CoreError::ConfigError(format!("failed to read tab schema_version: {err}"))
            })? {
                Some(raw_ver) => {
                    let parsed = raw_ver.value().trim().parse::<u32>().map_err(|err| {
                        CoreError::ConfigError(format!(
                            "invalid tab store schema_version '{}': {err}",
                            raw_ver.value()
                        ))
                    })?;
                    Ok(Some(parsed))
                }
                None if has_state => Ok(Some(0)),
                None => Ok(None),
            }
        }
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(err) => Err(CoreError::ConfigError(format!(
            "failed to open tab metadata table: {err}"
        ))),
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
        validate_store_path(path)?;

        // Inspect existing database read-only first so unsupported future schema versions
        // fail closed without opening the file read-write or mutating a single byte on disk.
        // If an unclean prior shutdown requires redb crash repair (`RepairAborted`), defer
        // inspection until after `Database::create` completes recovery.
        let mut needs_post_open_check = false;
        let mut detected_version = if path.exists() {
            match redb::ReadOnlyDatabase::open(path) {
                Ok(ro_db) => {
                    let version = {
                        let read_txn = ro_db.begin_read().map_err(|err| {
                            CoreError::ConfigError(format!("failed to begin redb read: {err}"))
                        })?;
                        read_tab_schema_version(&read_txn)?
                    };
                    let _ = ro_db.close();
                    version
                }
                Err(redb::DatabaseError::RepairAborted) => {
                    needs_post_open_check = true;
                    None
                }
                Err(err) => {
                    return Err(CoreError::ConfigError(format!(
                        "failed to inspect redb tab store: {err}"
                    )));
                }
            }
        } else {
            None
        };

        if let Some(current_version) = detected_version
            && current_version > TAB_STORE_SCHEMA_VERSION
        {
            let backup = crate::config_store::backup_path_for(path);
            return Err(CoreError::ConfigError(format!(
                "unsupported future redb tab store schema_version {current_version} (maximum supported is {TAB_STORE_SCHEMA_VERSION}); leaving '{}' unchanged — upgrade browser-app or restore from '{}'",
                path.display(),
                backup.display()
            )));
        }

        let mut pre_upgrade_backup = if let Some(current_version) = detected_version
            && current_version < TAB_STORE_SCHEMA_VERSION
        {
            Some(backup_store_file(path)?)
        } else {
            None
        };

        let mut db = Database::create(path).map_err(|err| {
            CoreError::ConfigError(format!("failed to open redb tab store: {err}"))
        })?;

        if needs_post_open_check {
            detected_version = {
                let read_txn = db.begin_read().map_err(|err| {
                    CoreError::ConfigError(format!("failed to begin redb read after repair: {err}"))
                })?;
                read_tab_schema_version(&read_txn)?
            };
            if let Some(current_version) = detected_version
                && current_version < TAB_STORE_SCHEMA_VERSION
            {
                drop(db);
                pre_upgrade_backup = Some(backup_store_file(path)?);
                db = Database::create(path).map_err(|err| {
                    CoreError::ConfigError(format!(
                        "failed to reopen redb tab store after backup: {err}"
                    ))
                })?;
            }
        }

        if let Some(current_version) = detected_version {
            migrate_redb_store(
                path,
                &db,
                "redb tab store",
                current_version,
                TAB_STORE_SCHEMA_VERSION,
                pre_upgrade_backup,
                |write_txn, from_version| match from_version {
                    0 => {
                        // v0 -> v1: upgrade PersistedSessionMeta and PersistedHistoryStack rows
                        // with explicit schema_version = 1 inside this atomic write transaction.
                        let mut meta_table = write_txn.open_table(META_TABLE).map_err(|err| {
                            CoreError::ConfigError(format!(
                                "failed to open tab metadata table during migration: {err}"
                            ))
                        })?;
                        let upgraded_meta = match meta_table.get(META_STATE_KEY).map_err(|err| {
                            CoreError::ConfigError(format!(
                                "failed to read tab metadata during migration: {err}"
                            ))
                        })? {
                            Some(raw) => {
                                if raw.value().len() > MAX_PERSISTED_JSON_BYTES {
                                    return Err(CoreError::ConfigError(
                                        "persisted tab session metadata exceeds maximum allowed size"
                                            .to_owned(),
                                    ));
                                }
                                let mut meta: PersistedSessionMeta =
                                    serde_json::from_str(raw.value()).map_err(|err| {
                                        CoreError::ConfigError(format!(
                                            "failed to decode legacy tab session metadata: {err}"
                                        ))
                                    })?;
                                meta.schema_version = 1;
                                Some(serde_json::to_string(&meta).map_err(|err| {
                                    CoreError::ConfigError(format!(
                                        "failed to encode migrated tab session metadata: {err}"
                                    ))
                                })?)
                            }
                            None => None,
                        };
                        if let Some(encoded) = upgraded_meta {
                            meta_table
                                .insert(META_STATE_KEY, encoded.as_str())
                                .map_err(|err| {
                                    CoreError::ConfigError(format!(
                                        "failed to store migrated tab session metadata: {err}"
                                    ))
                                })?;
                        }
                        drop(meta_table);

                        let mut history_table =
                            write_txn.open_table(HISTORY_TABLE).map_err(|err| {
                                CoreError::ConfigError(format!(
                                    "failed to open history table during migration: {err}"
                                ))
                            })?;
                        let existing_history: Vec<(u64, String)> = history_table
                            .iter()
                            .map_err(|err| {
                                CoreError::ConfigError(format!(
                                    "failed to iterate history during migration: {err}"
                                ))
                            })?
                            .map(|entry| {
                                let (k, v) = entry.map_err(|err| {
                                    CoreError::ConfigError(format!(
                                        "failed to read history row during migration: {err}"
                                    ))
                                })?;
                                if v.value().len() > MAX_PERSISTED_JSON_BYTES {
                                    return Err(CoreError::ConfigError(
                                        "persisted history stack exceeds maximum allowed size"
                                            .to_owned(),
                                    ));
                                }
                                let mut stack: PersistedHistoryStack = serde_json::from_str(
                                    v.value(),
                                )
                                .map_err(|err| {
                                    CoreError::ConfigError(format!(
                                        "failed to decode legacy history stack for tab {}: {err}",
                                        k.value()
                                    ))
                                })?;
                                stack.schema_version = 1;
                                let encoded = serde_json::to_string(&stack).map_err(|err| {
                                    CoreError::ConfigError(format!(
                                        "failed to encode migrated history stack for tab {}: {err}",
                                        k.value()
                                    ))
                                })?;
                                Ok((k.value(), encoded))
                            })
                            .collect::<Result<Vec<_>, CoreError>>()?;
                        for (tab_key, encoded) in existing_history {
                            history_table
                                .insert(tab_key, encoded.as_str())
                                .map_err(|err| {
                                    CoreError::ConfigError(format!(
                                        "failed to store migrated history for tab {tab_key}: {err}"
                                    ))
                                })?;
                        }
                        Ok(())
                    }
                    other => Err(CoreError::ConfigError(format!(
                        "missing tab store migrator for v{other} -> v{}",
                        other + 1
                    ))),
                },
                |write_txn, next_version| {
                    let mut meta_table = write_txn.open_table(META_TABLE).map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to open tab metadata table to write schema_version: {err}"
                        ))
                    })?;
                    let version_str = next_version.to_string();
                    meta_table
                        .insert(SCHEMA_VERSION_KEY, version_str.as_str())
                        .map_err(|err| {
                            CoreError::ConfigError(format!(
                                "failed to write tab schema_version: {err}"
                            ))
                        })?;
                    Ok(())
                },
            )?;
        }

        let read_txn = db
            .begin_read()
            .map_err(|err| CoreError::ConfigError(format!("failed to begin redb read: {err}")))?;

        let existing_meta = match read_txn.open_table(META_TABLE) {
            Ok(table) => match table.get(META_STATE_KEY) {
                Ok(Some(raw)) => {
                    if raw.value().len() > MAX_PERSISTED_JSON_BYTES {
                        return Err(CoreError::ConfigError(
                            "persisted tab session metadata exceeds maximum allowed size"
                                .to_owned(),
                        ));
                    }
                    let meta: PersistedSessionMeta =
                        serde_json::from_str(raw.value()).map_err(|err| {
                            CoreError::ConfigError(format!(
                                "failed to decode persisted tab session metadata: {err}"
                            ))
                        })?;
                    Some(meta)
                }
                Ok(None) => None,
                Err(err) => {
                    return Err(CoreError::ConfigError(format!(
                        "failed to read tab session metadata: {err}"
                    )));
                }
            },
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to open tab metadata table: {err}"
                )));
            }
        };

        if let Some(meta) = existing_meta {
            let mut tabs = BTreeMap::new();
            if let Ok(tabs_table) = read_txn.open_table(TABS_TABLE) {
                let iter = tabs_table.iter().map_err(|err| {
                    CoreError::ConfigError(format!("failed to iterate persisted tabs: {err}"))
                })?;
                for entry in iter {
                    let (key, value) = entry.map_err(|err| {
                        CoreError::ConfigError(format!("failed to read persisted tab row: {err}"))
                    })?;
                    if value.value().len() > MAX_PERSISTED_JSON_BYTES {
                        return Err(CoreError::ConfigError(
                            "persisted tab record exceeds maximum allowed size".to_owned(),
                        ));
                    }
                    let tab: TabSummary = serde_json::from_str(value.value()).map_err(|err| {
                        CoreError::ConfigError(format!("failed to decode persisted tab: {err}"))
                    })?;
                    tabs.insert(TabId(key.value()), tab);
                }
            }

            let mut history = BTreeMap::new();
            if let Ok(history_table) = read_txn.open_table(HISTORY_TABLE) {
                let iter = history_table.iter().map_err(|err| {
                    CoreError::ConfigError(format!("failed to iterate persisted history: {err}"))
                })?;
                for entry in iter {
                    let (key, value) = entry.map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to read persisted history row: {err}"
                        ))
                    })?;
                    if value.value().len() > MAX_PERSISTED_JSON_BYTES {
                        return Err(CoreError::ConfigError(
                            "persisted history stack exceeds maximum allowed size".to_owned(),
                        ));
                    }
                    let mut stack: PersistedHistoryStack = serde_json::from_str(value.value())
                        .map_err(|err| {
                            CoreError::ConfigError(format!(
                                "failed to decode persisted history stack: {err}"
                            ))
                        })?;
                    if stack.entries.is_empty() {
                        stack.current_index = 0;
                    } else if stack.current_index >= stack.entries.len() {
                        stack.current_index = stack.entries.len() - 1;
                    }
                    history.insert(TabId(key.value()), stack);
                }
            }

            drop(read_txn);

            Ok(Self {
                db,
                base_session_id: meta.base_session_id,
                session_generation: meta.session_generation,
                session_id: meta.session_id,
                next_id: meta.next_id,
                active_tab_id: meta.active_tab_id,
                tabs,
                history,
                max_history_per_tab: meta.max_history_per_tab.max(1),
                navigation_policy: NavigationPolicy::default(),
            })
        } else {
            drop(read_txn);
            let base_session_id = default_session_id.into();
            let manager = Self {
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
            };
            manager.persist_full_state(&manager.current_meta(), &manager.tabs, &manager.history)?;
            Ok(manager)
        }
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
        let encoded_meta = serde_json::to_string(meta).map_err(|err| {
            CoreError::ConfigError(format!("failed to encode tab session metadata: {err}"))
        })?;
        if encoded_meta.len() > MAX_PERSISTED_JSON_BYTES {
            return Err(CoreError::ConfigError(
                "persisted tab session metadata exceeds maximum allowed size".to_owned(),
            ));
        }
        let version_str = TAB_STORE_SCHEMA_VERSION.to_string();
        let write_txn = self.db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin redb write transaction: {err}"))
        })?;
        {
            let mut meta_table = write_txn.open_table(META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open tab metadata table: {err}"))
            })?;
            meta_table
                .insert(SCHEMA_VERSION_KEY, version_str.as_str())
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to write tab schema_version: {err}"))
                })?;
            meta_table
                .insert(META_STATE_KEY, encoded_meta.as_str())
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to write tab metadata: {err}"))
                })?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit redb tab metadata: {err}"))
        })
    }

    fn persist_full_state(
        &self,
        meta: &PersistedSessionMeta,
        tabs: &BTreeMap<TabId, TabSummary>,
        history: &BTreeMap<TabId, PersistedHistoryStack>,
    ) -> Result<(), CoreError> {
        let encoded_meta = serde_json::to_string(meta).map_err(|err| {
            CoreError::ConfigError(format!("failed to encode tab session metadata: {err}"))
        })?;
        if encoded_meta.len() > MAX_PERSISTED_JSON_BYTES {
            return Err(CoreError::ConfigError(
                "persisted tab session metadata exceeds maximum allowed size".to_owned(),
            ));
        }
        let mut encoded_tabs = Vec::with_capacity(tabs.len());
        for (id, tab) in tabs {
            let json = serde_json::to_string(tab).map_err(|err| {
                CoreError::ConfigError(format!("failed to encode tab {}: {err}", id.0))
            })?;
            if json.len() > MAX_PERSISTED_JSON_BYTES {
                return Err(CoreError::ConfigError(
                    "persisted tab record exceeds maximum allowed size".to_owned(),
                ));
            }
            encoded_tabs.push((id.0, json));
        }
        let mut encoded_history = Vec::with_capacity(history.len());
        for (id, stack) in history {
            let json = serde_json::to_string(stack).map_err(|err| {
                CoreError::ConfigError(format!("failed to encode history {}: {err}", id.0))
            })?;
            if json.len() > MAX_PERSISTED_JSON_BYTES {
                return Err(CoreError::ConfigError(
                    "persisted history stack exceeds maximum allowed size".to_owned(),
                ));
            }
            encoded_history.push((id.0, json));
        }

        let version_str = TAB_STORE_SCHEMA_VERSION.to_string();
        let write_txn = self.db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin redb write transaction: {err}"))
        })?;
        {
            let mut meta_table = write_txn.open_table(META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open tab metadata table: {err}"))
            })?;
            meta_table
                .insert(SCHEMA_VERSION_KEY, version_str.as_str())
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to write tab schema_version: {err}"))
                })?;
            meta_table
                .insert(META_STATE_KEY, encoded_meta.as_str())
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to write tab metadata: {err}"))
                })?;

            let mut tabs_table = write_txn.open_table(TABS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open tabs table: {err}"))
            })?;
            let existing_tab_keys: Vec<u64> = tabs_table
                .iter()
                .map_err(|err| CoreError::ConfigError(format!("failed to scan tabs table: {err}")))?
                .filter_map(|item| item.ok().map(|(k, _)| k.value()))
                .collect();
            for key in existing_tab_keys {
                tabs_table.remove(key).map_err(|err| {
                    CoreError::ConfigError(format!("failed to clear tab {key}: {err}"))
                })?;
            }
            for (id, json) in &encoded_tabs {
                tabs_table.insert(*id, json.as_str()).map_err(|err| {
                    CoreError::ConfigError(format!("failed to write tab {id}: {err}"))
                })?;
            }

            let mut history_table = write_txn.open_table(HISTORY_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open history table: {err}"))
            })?;
            let existing_history_keys: Vec<u64> = history_table
                .iter()
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to scan history table: {err}"))
                })?
                .filter_map(|item| item.ok().map(|(k, _)| k.value()))
                .collect();
            for key in existing_history_keys {
                history_table.remove(key).map_err(|err| {
                    CoreError::ConfigError(format!("failed to clear history {key}: {err}"))
                })?;
            }
            for (id, json) in &encoded_history {
                history_table.insert(*id, json.as_str()).map_err(|err| {
                    CoreError::ConfigError(format!("failed to write history {id}: {err}"))
                })?;
            }
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit redb tab state: {err}"))
        })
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
        let mut next_tabs = self.tabs.clone();
        for tab in next_tabs.values_mut() {
            tab.active = false;
        }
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
        next_tabs.insert(id, summary);

        let mut next_history = self.history.clone();
        next_history.insert(id, PersistedHistoryStack::new(url.clone(), url));

        let mut next_meta = self.current_meta();
        next_meta.next_id = self.next_id.saturating_add(1);
        next_meta.active_tab_id = Some(id);

        self.persist_full_state(&next_meta, &next_tabs, &next_history)?;

        self.next_id = next_meta.next_id;
        self.active_tab_id = next_meta.active_tab_id;
        self.tabs = next_tabs;
        self.history = next_history;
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
        if !self.tabs.contains_key(&tab_id) {
            return Err(CoreError::TabNotFound(tab_id));
        }
        let mut next_tabs = self.tabs.clone();
        if let Some(tab) = next_tabs.get_mut(&tab_id) {
            tab.expanded = expanded;
        }
        self.persist_full_state(&self.current_meta(), &next_tabs, &self.history)?;
        self.tabs = next_tabs;
        Ok(())
    }

    fn close_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        let mut next_tabs = self.tabs.clone();
        let removed = next_tabs.remove(&id).ok_or(CoreError::TabNotFound(id))?;
        let mut next_history = self.history.clone();
        next_history.remove(&id);

        for tab in next_tabs.values_mut() {
            if tab.parent_id == Some(id) {
                tab.parent_id = removed.parent_id;
            }
        }

        let mut next_active = self.active_tab_id;
        if next_active == Some(id) {
            next_active = next_tabs.keys().next().copied();
            if let Some(next_id) = next_active
                && let Some(tab) = next_tabs.get_mut(&next_id)
            {
                tab.active = true;
            }
        }

        let mut next_meta = self.current_meta();
        next_meta.active_tab_id = next_active;

        self.persist_full_state(&next_meta, &next_tabs, &next_history)?;

        self.active_tab_id = next_active;
        self.tabs = next_tabs;
        self.history = next_history;
        Ok(())
    }

    fn activate_tab(&mut self, id: TabId) -> Result<(), CoreError> {
        if !self.tabs.contains_key(&id) {
            return Err(CoreError::TabNotFound(id));
        }
        let mut next_tabs = self.tabs.clone();
        for (tab_id, tab) in &mut next_tabs {
            tab.active = *tab_id == id;
        }
        let mut next_meta = self.current_meta();
        next_meta.active_tab_id = Some(id);

        self.persist_full_state(&next_meta, &next_tabs, &self.history)?;

        self.active_tab_id = Some(id);
        self.tabs = next_tabs;
        Ok(())
    }

    fn update_tab_url(&mut self, id: TabId, url: impl Into<String>) -> Result<(), CoreError> {
        let raw_url = url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?;
        let url = validated.into_inner();
        if !self.tabs.contains_key(&id) {
            return Err(CoreError::TabNotFound(id));
        }

        let mut next_tabs = self.tabs.clone();
        if let Some(tab) = next_tabs.get_mut(&id) {
            if tab.title == tab.url {
                tab.title = url.clone();
            }
            tab.url = url.clone();
        }
        let mut next_history = self.history.clone();
        if let Some(stack) = next_history.get_mut(&id)
            && let Some(entry) = stack.entries.get_mut(stack.current_index)
        {
            entry.url = url;
        }

        self.persist_full_state(&self.current_meta(), &next_tabs, &next_history)?;

        self.tabs = next_tabs;
        self.history = next_history;
        Ok(())
    }

    fn navigate_tab(&mut self, id: TabId, url: impl Into<String>) -> Result<(), CoreError> {
        let raw_url = url.into();
        let validated = self.navigation_policy.validate_url(&raw_url)?;
        let url = validated.into_inner();
        if !self.tabs.contains_key(&id) {
            return Err(CoreError::TabNotFound(id));
        }

        let mut next_tabs = self.tabs.clone();
        if let Some(tab) = next_tabs.get_mut(&id) {
            if tab.title == tab.url {
                tab.title = url.clone();
            }
            tab.url = url.clone();
        }
        let max_entries = self.max_history_per_tab;
        let mut next_history = self.history.clone();
        next_history
            .entry(id)
            .and_modify(|stack| stack.navigate(url.clone(), max_entries))
            .or_insert_with(|| PersistedHistoryStack::new(url.clone(), url));

        self.persist_full_state(&self.current_meta(), &next_tabs, &next_history)?;

        self.tabs = next_tabs;
        self.history = next_history;
        Ok(())
    }

    fn go_back(&mut self, id: TabId) -> Result<Option<String>, CoreError> {
        if !self.tabs.contains_key(&id) {
            return Err(CoreError::TabNotFound(id));
        }
        let mut next_history = self.history.clone();
        let Some(url) = next_history
            .get_mut(&id)
            .and_then(PersistedHistoryStack::go_back)
        else {
            return Ok(None);
        };
        let mut next_tabs = self.tabs.clone();
        if let Some(tab) = next_tabs.get_mut(&id) {
            tab.url = url.clone();
        }

        self.persist_full_state(&self.current_meta(), &next_tabs, &next_history)?;

        self.tabs = next_tabs;
        self.history = next_history;
        Ok(Some(url))
    }

    fn go_forward(&mut self, id: TabId) -> Result<Option<String>, CoreError> {
        if !self.tabs.contains_key(&id) {
            return Err(CoreError::TabNotFound(id));
        }
        let mut next_history = self.history.clone();
        let Some(url) = next_history
            .get_mut(&id)
            .and_then(PersistedHistoryStack::go_forward)
        else {
            return Ok(None);
        };
        let mut next_tabs = self.tabs.clone();
        if let Some(tab) = next_tabs.get_mut(&id) {
            tab.url = url.clone();
        }

        self.persist_full_state(&self.current_meta(), &next_tabs, &next_history)?;

        self.tabs = next_tabs;
        self.history = next_history;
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
        self.history.get(&id).map(PersistedHistoryStack::snapshot)
    }

    fn set_tab_state(&mut self, id: TabId, state: TabState) -> Result<(), CoreError> {
        if !self.tabs.contains_key(&id) {
            return Err(CoreError::TabNotFound(id));
        }
        let mut next_tabs = self.tabs.clone();
        if let Some(tab) = next_tabs.get_mut(&id) {
            tab.state = state;
        }
        self.persist_full_state(&self.current_meta(), &next_tabs, &self.history)?;
        self.tabs = next_tabs;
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

    fn rotate_session(&mut self) -> SessionId {
        let next_generation = self.session_generation.saturating_add(1);
        let next_session = SessionId(format!("{}-r{}", self.base_session_id, next_generation));
        let mut next_meta = self.current_meta();
        next_meta.session_generation = next_generation;
        next_meta.session_id = next_session.clone();

        if self.persist_meta(&next_meta).is_ok() {
            self.session_generation = next_generation;
            self.session_id = next_session;
        }
        self.session_id.clone()
    }

    fn clear_session_data(&mut self, scope: ClearBrowsingDataScope) -> ErasureReceipt {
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
                for (id, tab) in &next_tabs {
                    next_history.insert(
                        *id,
                        PersistedHistoryStack::new(tab.url.clone(), tab.title.clone()),
                    );
                }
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

        if self
            .persist_full_state(&next_meta, &next_tabs, &next_history)
            .is_ok()
        {
            self.session_generation = next_generation;
            self.session_id = next_session;
            self.active_tab_id = next_active;
            self.tabs = next_tabs;
            self.history = next_history;
        }

        ErasureReceipt {
            cleared_scope: scope,
            tabs_closed,
            partitions_reset,
            session_rotated,
            new_session_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_db_path(label: &str) -> PathBuf {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "rust-browser-redb-tab-{label}-{}-{seq}.redb",
            std::process::id()
        ))
    }

    #[test]
    fn redb_tab_manager_persists_tabs_hierarchy_history_and_reopen() {
        let path = temp_db_path("reopen");
        let _ = std::fs::remove_file(&path);

        let (root_id, child_id) = {
            let mut mgr = RedbTabManager::open(&path, "sess-durable")
                .expect("open redb tab manager")
                .with_max_history_per_tab(3)
                .expect("set history cap");

            let root = mgr
                .create_tab("https://example.org/start")
                .expect("create root tab");
            mgr.navigate_tab(root, "https://example.org/step1")
                .expect("nav step1");
            mgr.navigate_tab(root, "https://example.org/step2")
                .expect("nav step2");
            mgr.navigate_tab(root, "https://example.org/step3")
                .expect("nav step3");
            assert_eq!(
                mgr.go_back(root).expect("go back"),
                Some("https://example.org/step2".to_owned())
            );
            mgr.set_tab_expanded(root, false).expect("collapse root");

            let child = mgr
                .create_child_tab(root, "https://example.org/child")
                .expect("create child tab");
            mgr.set_tab_state(child, TabState::WaitingForHuman)
                .expect("set state");
            (root, child)
        };

        // Reopen from disk and verify exact state survived restart.
        let mut reopened =
            RedbTabManager::open(&path, "ignored-default").expect("reopen redb tab manager");
        assert_eq!(reopened.session_id(), &SessionId("sess-durable".to_owned()));
        assert_eq!(reopened.list_tabs().len(), 2);
        assert_eq!(reopened.active_tab().map(|t| t.id), Some(child_id));

        let root_tab = reopened.get_tab(root_id).expect("root tab restored");
        assert_eq!(root_tab.url, "https://example.org/step2");
        assert!(!root_tab.expanded);
        assert_eq!(root_tab.parent_id, None);
        assert_eq!(
            root_tab.storage_partition,
            StoragePartitionId("sess-durable:tab-1".to_owned())
        );

        let snap = reopened
            .tab_history_snapshot(root_id)
            .expect("history restored");
        assert_eq!(snap.entries.len(), 3);
        assert_eq!(snap.current_index, 1);
        assert!(snap.can_go_back);
        assert!(snap.can_go_forward);
        assert_eq!(
            reopened.go_forward(root_id).expect("go forward"),
            Some("https://example.org/step3".to_owned())
        );

        let child_tab = reopened.get_tab(child_id).expect("child tab restored");
        assert_eq!(child_tab.parent_id, Some(root_id));
        assert_eq!(child_tab.state, TabState::WaitingForHuman);

        // Close root tab and verify reparenting persists across another reopen.
        reopened.close_tab(root_id).expect("close root");
        drop(reopened);

        let reopened2 = RedbTabManager::open(&path, "ignored").expect("reopen after close");
        assert_eq!(reopened2.list_tabs().len(), 1);
        let child_after = reopened2.get_tab(child_id).expect("child still present");
        assert_eq!(child_after.parent_id, None);
        assert!(child_after.active);

        drop(reopened2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn redb_tab_manager_persists_clear_session_data_and_rotation() {
        let path = temp_db_path("clear");
        let _ = std::fs::remove_file(&path);

        let t1 = {
            let mut mgr = RedbTabManager::open(&path, "sess-clear").expect("open");
            let id = mgr.create_tab("https://example.org/a").expect("create");
            mgr.navigate_tab(id, "https://example.org/b").expect("nav");

            let receipt = mgr.clear_session_data(ClearBrowsingDataScope::session_only());
            assert_eq!(receipt.tabs_closed, 0);
            assert_eq!(receipt.partitions_reset, 1);
            assert!(receipt.session_rotated);
            assert_eq!(
                receipt.new_session_id,
                Some(SessionId("sess-clear-r1".to_owned()))
            );
            id
        };

        let reopened = RedbTabManager::open(&path, "ignored").expect("reopen");
        assert_eq!(
            reopened.session_id(),
            &SessionId("sess-clear-r1".to_owned())
        );
        let tab = reopened.get_tab(t1).expect("tab kept");
        assert_eq!(
            tab.storage_partition,
            StoragePartitionId("sess-clear-r1:tab-1".to_owned())
        );
        let snap = reopened.tab_history_snapshot(t1).expect("history reset");
        assert_eq!(snap.entries.len(), 1);
        assert!(!snap.can_go_back);

        drop(reopened);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn legacy_unversioned_tab_store_backs_up_and_migrates_to_v1() {
        let path = temp_db_path("legacy-v0");
        let backup = crate::config_store::backup_path_for(&path);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&backup);

        // Seed a legacy v0 redb database (no schema_version key in META_TABLE, no schema_version in JSON).
        {
            let db = Database::create(&path).expect("create legacy db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(META_TABLE).expect("meta table");
                let legacy_meta = r#"{"base_session_id":"legacy-sess","session_generation":0,"session_id":"legacy-sess","next_id":2,"active_tab_id":1,"max_history_per_tab":64}"#;
                meta.insert(META_STATE_KEY, legacy_meta)
                    .expect("insert meta");

                let mut tabs = write_txn.open_table(TABS_TABLE).expect("tabs table");
                let legacy_tab = r#"{"id":1,"url":"https://example.org","title":"Example","state":"ready","active":true}"#;
                tabs.insert(1_u64, legacy_tab).expect("insert tab");

                let mut history = write_txn.open_table(HISTORY_TABLE).expect("history table");
                let legacy_history = r#"{"entries":[{"url":"https://example.org","title":"Example","visited_at_ms":1000}],"current_index":0}"#;
                history
                    .insert(1_u64, legacy_history)
                    .expect("insert history");
            }
            write_txn.commit().expect("commit legacy db");
        }

        let reopened =
            RedbTabManager::open(&path, "ignored").expect("legacy tab store should migrate");
        assert!(backup.exists(), "pre-upgrade .bak snapshot must be written");
        assert_eq!(
            reopened.schema_version().expect("schema version"),
            TAB_STORE_SCHEMA_VERSION
        );
        assert_eq!(reopened.session_id(), &SessionId("legacy-sess".to_owned()));
        assert_eq!(reopened.list_tabs().len(), 1);
        assert_eq!(
            reopened.get_tab(TabId(1)).map(|t| t.url.as_str()),
            Some("https://example.org")
        );

        drop(reopened);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&backup);
    }

    #[test]
    fn future_tab_store_schema_version_fails_closed_without_modifying_disk() {
        let path = temp_db_path("future-v99");
        let backup = crate::config_store::backup_path_for(&path);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&backup);

        {
            let db = Database::create(&path).expect("create future db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(META_TABLE).expect("meta table");
                meta.insert(SCHEMA_VERSION_KEY, "99")
                    .expect("insert future version");
            }
            write_txn.commit().expect("commit");
        }

        let before = std::fs::read(&path).expect("read bytes before");
        let err = RedbTabManager::open(&path, "ignored")
            .expect_err("future schema_version must fail closed");
        assert!(matches!(err, CoreError::ConfigError(_)));
        assert!(err.to_string().contains("99"));
        assert!(err.to_string().contains(".bak"));
        assert!(!backup.exists(), "future rejection must not create .bak");
        assert_eq!(std::fs::read(&path).expect("read bytes after"), before);

        let _ = std::fs::remove_file(&path);
    }
}
