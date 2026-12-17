//! Durable single-file ACID [`TabManager`] backed by Pure-Rust `redb`.

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::audit::{current_utc_timestamp_ms, redact_sensitive_text};
use crate::browsing::redact_url_query_secrets;
use crate::error::CoreError;
use crate::persistence::{
    MAX_PERSISTED_JSON_BYTES, MAX_PERSISTED_TAB_ROWS, SCHEMA_VERSION_KEY, backup_store_file,
    migrate_redb_store, open_or_create_redb_database, validate_store_path,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

fn redact_free_text(text: &str) -> String {
    if !text.contains("[REDACTED]") {
        return redact_sensitive_text(text);
    }
    text.split("[REDACTED]")
        .map(redact_sensitive_text)
        .collect::<Vec<_>>()
        .join("[REDACTED]")
}

fn redact_embedded_urls(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut output = String::with_capacity(text.len());
    let mut cursor = 0;

    while let Some(rel_scheme) = text[cursor..].find("://") {
        let scheme_sep = cursor + rel_scheme;
        let mut url_start = scheme_sep;
        while url_start > cursor {
            let b = bytes[url_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                url_start -= 1;
            } else {
                break;
            }
        }
        let after_scheme = scheme_sep + 3;
        let remainder = &text[after_scheme..];
        let url_end_rel = remainder
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | ')' | '>' | ',' | ';'))
            .unwrap_or(remainder.len());
        let url_end = after_scheme + url_end_rel;

        output.push_str(&text[cursor..url_start]);
        output.push_str(&redact_url_query_secrets(&text[url_start..url_end]));
        cursor = url_end;
    }

    output.push_str(&text[cursor..]);
    output
}

fn redact_persisted_url(url: &str) -> String {
    redact_free_text(&redact_url_query_secrets(url))
}

fn redact_persisted_text(text: &str) -> String {
    redact_free_text(&redact_embedded_urls(text))
}

fn redact_tab_summary(tab: &TabSummary) -> TabSummary {
    let mut redacted = tab.clone();
    redacted.url = redact_persisted_url(&tab.url);
    redacted.title = if tab.title == tab.url {
        redacted.url.clone()
    } else {
        redact_persisted_text(&tab.title)
    };
    if let TabState::Error(ref message) = tab.state {
        redacted.state = TabState::Error(redact_persisted_text(message));
    }
    redacted
}

fn redact_history_stack(stack: &PersistedHistoryStack) -> PersistedHistoryStack {
    let mut redacted = stack.clone();
    for entry in &mut redacted.entries {
        let raw_url = entry.url.clone();
        entry.url = redact_persisted_url(&raw_url);
        entry.title = if entry.title == raw_url {
            entry.url.clone()
        } else {
            redact_persisted_text(&entry.title)
        };
    }
    redacted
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

        let mut db = open_or_create_redb_database(path, "redb tab store")?;
        crate::secure_fs::harden_file_permissions(path, "redb tab store")
            .map_err(|err| CoreError::ConfigError(err.to_string()))?;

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
                db = open_or_create_redb_database(path, "redb tab store")?;
                crate::secure_fs::harden_file_permissions(path, "redb tab store")
                    .map_err(|err| CoreError::ConfigError(err.to_string()))?;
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

                        {
                            let tabs_table = write_txn.open_table(TABS_TABLE).map_err(|err| {
                                CoreError::ConfigError(format!(
                                    "failed to open tabs table during migration: {err}"
                                ))
                            })?;
                            let tab_count = tabs_table.len().map_err(|err| {
                                CoreError::ConfigError(format!(
                                    "failed to count persisted tabs during migration: {err}"
                                ))
                            })?;
                            if tab_count > MAX_PERSISTED_TAB_ROWS as u64 {
                                return Err(CoreError::ConfigError(format!(
                                    "persisted tab count ({tab_count}) exceeds maximum allowed rows ({MAX_PERSISTED_TAB_ROWS})"
                                )));
                            }
                        }

                        let mut history_table =
                            write_txn.open_table(HISTORY_TABLE).map_err(|err| {
                                CoreError::ConfigError(format!(
                                    "failed to open history table during migration: {err}"
                                ))
                            })?;
                        let history_count = history_table.len().map_err(|err| {
                            CoreError::ConfigError(format!(
                                "failed to count persisted history rows during migration: {err}"
                            ))
                        })?;
                        if history_count > MAX_PERSISTED_TAB_ROWS as u64 {
                            return Err(CoreError::ConfigError(format!(
                                "persisted history row count ({history_count}) exceeds maximum allowed rows ({MAX_PERSISTED_TAB_ROWS})"
                            )));
                        }
                        let mut existing_history = Vec::new();
                        {
                            let iter = history_table.iter().map_err(|err| {
                                CoreError::ConfigError(format!(
                                    "failed to iterate history during migration: {err}"
                                ))
                            })?;
                            for entry in iter {
                                if existing_history.len() >= MAX_PERSISTED_TAB_ROWS {
                                    return Err(CoreError::ConfigError(format!(
                                        "persisted history row count exceeds maximum allowed rows ({MAX_PERSISTED_TAB_ROWS})"
                                    )));
                                }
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
                                existing_history.push((k.value(), encoded));
                            }
                        }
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
            let mut needs_scrub = false;
            let mut tabs = BTreeMap::new();
            if let Ok(tabs_table) = read_txn.open_table(TABS_TABLE) {
                let row_count = tabs_table.len().map_err(|err| {
                    CoreError::ConfigError(format!("failed to count persisted tabs: {err}"))
                })?;
                if row_count > MAX_PERSISTED_TAB_ROWS as u64 {
                    return Err(CoreError::ConfigError(format!(
                        "persisted tab count ({row_count}) exceeds maximum allowed rows ({MAX_PERSISTED_TAB_ROWS})"
                    )));
                }
                let iter = tabs_table.iter().map_err(|err| {
                    CoreError::ConfigError(format!("failed to iterate persisted tabs: {err}"))
                })?;
                for entry in iter {
                    if tabs.len() >= MAX_PERSISTED_TAB_ROWS {
                        return Err(CoreError::ConfigError(format!(
                            "persisted tab count exceeds maximum allowed rows ({MAX_PERSISTED_TAB_ROWS})"
                        )));
                    }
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
                    let sanitized = redact_tab_summary(&tab);
                    if sanitized != tab {
                        needs_scrub = true;
                    }
                    tabs.insert(TabId(key.value()), sanitized);
                }
            }

            let mut history = BTreeMap::new();
            if let Ok(history_table) = read_txn.open_table(HISTORY_TABLE) {
                let row_count = history_table.len().map_err(|err| {
                    CoreError::ConfigError(format!("failed to count persisted history rows: {err}"))
                })?;
                if row_count > MAX_PERSISTED_TAB_ROWS as u64 {
                    return Err(CoreError::ConfigError(format!(
                        "persisted history row count ({row_count}) exceeds maximum allowed rows ({MAX_PERSISTED_TAB_ROWS})"
                    )));
                }
                let iter = history_table.iter().map_err(|err| {
                    CoreError::ConfigError(format!("failed to iterate persisted history: {err}"))
                })?;
                for entry in iter {
                    if history.len() >= MAX_PERSISTED_TAB_ROWS {
                        return Err(CoreError::ConfigError(format!(
                            "persisted history row count exceeds maximum allowed rows ({MAX_PERSISTED_TAB_ROWS})"
                        )));
                    }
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
                    let sanitized = redact_history_stack(&stack);
                    if sanitized != stack {
                        needs_scrub = true;
                    }
                    history.insert(TabId(key.value()), sanitized);
                }
            }

            drop(read_txn);

            let manager = Self {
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
            };
            if needs_scrub {
                manager.persist_full_state(
                    &manager.current_meta(),
                    &manager.tabs,
                    &manager.history,
                )?;
            }
            Ok(manager)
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
        if tabs.len() > MAX_PERSISTED_TAB_ROWS {
            return Err(CoreError::ConfigError(format!(
                "persisted tab count ({}) exceeds maximum allowed rows ({MAX_PERSISTED_TAB_ROWS})",
                tabs.len()
            )));
        }
        if history.len() > MAX_PERSISTED_TAB_ROWS {
            return Err(CoreError::ConfigError(format!(
                "persisted history row count ({}) exceeds maximum allowed rows ({MAX_PERSISTED_TAB_ROWS})",
                history.len()
            )));
        }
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
            let redacted = redact_tab_summary(tab);
            let json = serde_json::to_string(&redacted).map_err(|err| {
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
            let redacted = redact_history_stack(stack);
            let json = serde_json::to_string(&redacted).map_err(|err| {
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
        if self.tabs.len() >= MAX_PERSISTED_TAB_ROWS {
            return Err(CoreError::ConfigError(format!(
                "open tab count reached maximum allowed limit ({MAX_PERSISTED_TAB_ROWS})"
            )));
        }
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

    type RawTableRows = Vec<(u64, String)>;

    fn dump_raw_table_json(path: &Path) -> (RawTableRows, RawTableRows) {
        let ro_db = redb::ReadOnlyDatabase::open(path).expect("open read-only db");
        let read_txn = ro_db.begin_read().expect("begin read");
        let tabs = read_txn
            .open_table(TABS_TABLE)
            .expect("open tabs table")
            .iter()
            .expect("iter tabs")
            .map(|entry| {
                let (k, v) = entry.expect("tab row");
                (k.value(), v.value().to_owned())
            })
            .collect();
        let history = read_txn
            .open_table(HISTORY_TABLE)
            .expect("open history table")
            .iter()
            .expect("iter history")
            .map(|entry| {
                let (k, v) = entry.expect("history row");
                (k.value(), v.value().to_owned())
            })
            .collect();
        drop(read_txn);
        let _ = ro_db.close();
        (tabs, history)
    }

    #[test]
    fn persisted_tabs_and_history_redact_url_and_error_secrets_while_keeping_session_live() {
        let path = temp_db_path("redact-secrets");
        let _ = std::fs::remove_file(&path);

        let oauth_url = "https://app.example.org/oauth/callback?code=oauth_code_9f8e7d&page=2&lang=en#section-1";
        let magic_link_url = "https://app.example.org/login?token=magic_tok_abc123&next=/dashboard";
        let signed_url = "https://cdn.example.org/report.pdf?sig=signed_val_111&signature=sig_val_222&expires=1900000000";
        let fragment_bearer_url = "https://app.example.org/session#access_token=frag_access_555&bearer=frag_bearer_666&view=compact";
        let error_msg = "Navigation failed for https://app.example.org/cb?code=err_oauth_777&page=4 (Authorization: Bearer err_jwt_888)";

        let (t1, t2) = {
            let mut mgr = RedbTabManager::open(&path, "sess-redact").expect("open tab manager");
            let t1 = mgr.create_tab(oauth_url).expect("create oauth tab");
            mgr.navigate_tab(t1, magic_link_url)
                .expect("navigate magic link");
            mgr.navigate_tab(t1, signed_url)
                .expect("navigate signed url");
            mgr.set_tab_state(t1, TabState::Error(error_msg.to_owned()))
                .expect("set error state");

            let t2 = mgr
                .create_tab(fragment_bearer_url)
                .expect("create fragment bearer tab");

            // Active in-memory session preserves full URLs (matching InMemoryTabManager).
            assert_eq!(mgr.get_tab(t1).map(|t| t.url.as_str()), Some(signed_url));
            assert_eq!(
                mgr.get_tab(t2).map(|t| t.url.as_str()),
                Some(fragment_bearer_url)
            );
            assert_eq!(
                mgr.go_back(t1).expect("go back in active session"),
                Some(magic_link_url.to_owned())
            );
            assert_eq!(
                mgr.go_forward(t1).expect("go forward in active session"),
                Some(signed_url.to_owned())
            );

            (t1, t2)
        };

        // Raw persisted tables on disk must never contain plaintext secrets.
        let (raw_tabs, raw_history) = dump_raw_table_json(&path);
        let all_persisted: String = raw_tabs
            .iter()
            .chain(raw_history.iter())
            .map(|(_, json)| json.as_str())
            .collect::<Vec<_>>()
            .join("\n");

        for (idx, fixture) in [
            "oauth_code_9f8e7d",
            "magic_tok_abc123",
            "signed_val_111",
            "sig_val_222",
            "frag_access_555",
            "frag_bearer_666",
            "err_oauth_777",
            "err_jwt_888",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !all_persisted.contains(fixture),
                "test fixture #{idx} leaked into persisted redb tables"
            );
        }
        assert!(all_persisted.contains("[REDACTED]"));
        assert!(!all_persisted.contains("[REDACTED]]"));

        // Non-sensitive query parameters and plain anchors remain intact on disk.
        assert!(all_persisted.contains("page=2&lang=en#section-1"));
        assert!(all_persisted.contains("next=/dashboard"));
        assert!(all_persisted.contains("expires=1900000000"));
        assert!(all_persisted.contains("view=compact"));

        // Reopened session restores redacted URLs, titles, history, and error state.
        let reopened = RedbTabManager::open(&path, "ignored").expect("reopen redacted store");
        let restored_t1 = reopened.get_tab(t1).expect("tab 1 restored");
        assert_eq!(
            restored_t1.url,
            "https://cdn.example.org/report.pdf?sig=[REDACTED]&signature=[REDACTED]&expires=1900000000"
        );
        assert_eq!(restored_t1.title, restored_t1.url);
        assert_eq!(
            restored_t1.state,
            TabState::Error(
                "Navigation failed for https://app.example.org/cb?code=[REDACTED]&page=4 (Authorization: [REDACTED]"
                    .to_owned()
            )
        );

        let snap_t1 = reopened
            .tab_history_snapshot(t1)
            .expect("tab 1 history restored");
        assert_eq!(snap_t1.entries.len(), 3);
        assert_eq!(
            snap_t1.entries[0].url,
            "https://app.example.org/oauth/callback?code=[REDACTED]&page=2&lang=en#section-1"
        );
        assert_eq!(snap_t1.entries[0].title, snap_t1.entries[0].url);
        assert_eq!(
            snap_t1.entries[1].url,
            "https://app.example.org/login?token=[REDACTED]&next=/dashboard"
        );
        assert_eq!(snap_t1.entries[2].url, restored_t1.url);

        let restored_t2 = reopened.get_tab(t2).expect("tab 2 restored");
        assert_eq!(
            restored_t2.url,
            "https://app.example.org/session#access_token=[REDACTED]&bearer=[REDACTED]&view=compact"
        );

        drop(reopened);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn legacy_unredacted_tab_store_is_scrubbed_on_open_without_bumping_schema_version() {
        let path = temp_db_path("legacy-scrub");
        let _ = std::fs::remove_file(&path);

        // Seed a v1 tabs.redb directly with unredacted secrets in TABS_TABLE and HISTORY_TABLE.
        {
            let db = Database::create(&path).expect("create seeded db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(META_TABLE).expect("meta table");
                let version = TAB_STORE_SCHEMA_VERSION.to_string();
                meta.insert(SCHEMA_VERSION_KEY, version.as_str())
                    .expect("insert schema version");
                let meta_json = r#"{"schema_version":1,"base_session_id":"legacy-secret-sess","session_generation":0,"session_id":"legacy-secret-sess","next_id":2,"active_tab_id":1,"max_history_per_tab":64}"#;
                meta.insert(META_STATE_KEY, meta_json).expect("insert meta");

                let mut tabs = write_txn.open_table(TABS_TABLE).expect("tabs table");
                let legacy_tab = r#"{"id":1,"url":"https://alice:hunter2@example.org/callback?code=legacy_oauth_111&page=3","title":"Callback https://example.org/login?token=legacy_title_tok_222","state":{"error":"Failed with Bearer legacy_err_jwt_333"},"active":true}"#;
                tabs.insert(1_u64, legacy_tab).expect("insert legacy tab");

                let mut history = write_txn.open_table(HISTORY_TABLE).expect("history table");
                let legacy_history = r#"{"schema_version":1,"entries":[{"url":"https://cdn.example.org/doc?sig=legacy_sig_444&dl=1#access_token=legacy_frag_555","title":"https://cdn.example.org/doc?sig=legacy_sig_444&dl=1#access_token=legacy_frag_555","visited_at_ms":1000}],"current_index":0}"#;
                history
                    .insert(1_u64, legacy_history)
                    .expect("insert legacy history");
            }
            write_txn.commit().expect("commit seeded db");
        }

        // Opening the legacy store must sanitize restored rows AND rewrite scrubbed rows to disk.
        let reopened = RedbTabManager::open(&path, "ignored").expect("open and scrub legacy store");
        assert_eq!(
            reopened.schema_version().expect("schema version"),
            TAB_STORE_SCHEMA_VERSION
        );
        let tab = reopened.get_tab(TabId(1)).expect("tab 1 restored");
        assert_eq!(
            tab.url,
            "https://[REDACTED]@example.org/callback?code=[REDACTED]&page=3"
        );
        assert_eq!(
            tab.title,
            "Callback https://example.org/login?token=[REDACTED]"
        );
        assert_eq!(
            tab.state,
            TabState::Error("Failed with Bearer [REDACTED]".to_owned())
        );

        let snap = reopened
            .tab_history_snapshot(TabId(1))
            .expect("history restored");
        assert_eq!(
            snap.entries[0].url,
            "https://cdn.example.org/doc?sig=[REDACTED]&dl=1#access_token=[REDACTED]"
        );
        assert_eq!(snap.entries[0].title, snap.entries[0].url);
        drop(reopened);

        // Inspect raw persisted tables directly after open to confirm disk was scrubbed.
        let (raw_tabs, raw_history) = dump_raw_table_json(&path);
        let all_persisted: String = raw_tabs
            .iter()
            .chain(raw_history.iter())
            .map(|(_, json)| json.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for (idx, fixture) in [
            "hunter2",
            "legacy_oauth_111",
            "legacy_title_tok_222",
            "legacy_err_jwt_333",
            "legacy_sig_444",
            "legacy_frag_555",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !all_persisted.contains(fixture),
                "legacy test fixture #{idx} remained on disk after open"
            );
        }
        assert!(all_persisted.contains("page=3"));
        assert!(all_persisted.contains("dl=1"));
        assert!(!all_persisted.contains("[REDACTED]]"));

        // Reopening a second time must be idempotent (no double-bracket corruption).
        let reopened_again = RedbTabManager::open(&path, "ignored").expect("reopen scrubbed store");
        let tab_again = reopened_again.get_tab(TabId(1)).expect("tab 1 restored");
        assert_eq!(
            tab_again.url,
            "https://[REDACTED]@example.org/callback?code=[REDACTED]&page=3"
        );
        assert_eq!(
            tab_again.state,
            TabState::Error("Failed with Bearer [REDACTED]".to_owned())
        );
        drop(reopened_again);

        let _ = std::fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[test]
    fn redb_tab_store_creates_and_tightens_database_to_owner_only_0600_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let path = temp_db_path("unix-perm-0600");
        let _ = std::fs::remove_file(&path);

        let manager = RedbTabManager::open(&path, "perm-session").expect("open new tab store");
        let created_mode = std::fs::symlink_metadata(&path)
            .expect("stat created tabs.redb")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            created_mode, 0o600,
            "new tabs.redb must be created with mode 0600, got {created_mode:o}"
        );
        drop(manager);

        // Relax permissions to 0644 and verify reopening tightens them back to 0600.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("relax permissions to 0644");
        let reopened = RedbTabManager::open(&path, "perm-session").expect("reopen tab store");
        let tightened_mode = std::fs::symlink_metadata(&path)
            .expect("stat reopened tabs.redb")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            tightened_mode, 0o600,
            "reopening tabs.redb must tighten mode to 0600, got {tightened_mode:o}"
        );
        drop(reopened);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tab_store_enforces_max_persisted_tab_rows_on_open_migration_and_insert() {
        let over_cap = (MAX_PERSISTED_TAB_ROWS + 1) as u64;

        // 1. Over-cap TABS_TABLE fails closed on open.
        let tabs_cap_path = temp_db_path("tabs-row-cap");
        let _ = std::fs::remove_file(&tabs_cap_path);
        {
            let db = Database::create(&tabs_cap_path).expect("create db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(META_TABLE).expect("meta");
                let ver = TAB_STORE_SCHEMA_VERSION.to_string();
                meta.insert(SCHEMA_VERSION_KEY, ver.as_str()).expect("ver");
                let meta_json = format!(
                    r#"{{"schema_version":1,"base_session_id":"cap-sess","session_generation":0,"session_id":"cap-sess","next_id":{},"active_tab_id":1,"max_history_per_tab":64}}"#,
                    over_cap + 1
                );
                meta.insert(META_STATE_KEY, meta_json.as_str())
                    .expect("meta");
                let mut tabs = write_txn.open_table(TABS_TABLE).expect("tabs");
                for id in 1..=over_cap {
                    let row = format!(
                        r#"{{"id":{id},"url":"https://example.org/{id}","title":"T{id}","state":"ready","active":false}}"#
                    );
                    tabs.insert(id, row.as_str()).expect("insert tab");
                }
            }
            write_txn.commit().expect("commit");
        }
        let err = RedbTabManager::open(&tabs_cap_path, "ignored")
            .expect_err("open must fail closed above MAX_PERSISTED_TAB_ROWS tabs");
        assert!(matches!(err, CoreError::ConfigError(_)));
        assert!(err.to_string().contains("maximum allowed rows"));
        let _ = std::fs::remove_file(&tabs_cap_path);

        // 2. Over-cap HISTORY_TABLE fails closed on open.
        let hist_cap_path = temp_db_path("hist-row-cap");
        let _ = std::fs::remove_file(&hist_cap_path);
        {
            let db = Database::create(&hist_cap_path).expect("create db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(META_TABLE).expect("meta");
                let ver = TAB_STORE_SCHEMA_VERSION.to_string();
                meta.insert(SCHEMA_VERSION_KEY, ver.as_str()).expect("ver");
                let meta_json = format!(
                    r#"{{"schema_version":1,"base_session_id":"cap-sess","session_generation":0,"session_id":"cap-sess","next_id":{},"active_tab_id":null,"max_history_per_tab":64}}"#,
                    over_cap + 1
                );
                meta.insert(META_STATE_KEY, meta_json.as_str())
                    .expect("meta");
                let mut history = write_txn.open_table(HISTORY_TABLE).expect("history");
                for id in 1..=over_cap {
                    let row = r#"{"schema_version":1,"entries":[],"current_index":0}"#;
                    history.insert(id, row).expect("insert history");
                }
            }
            write_txn.commit().expect("commit");
        }
        let err = RedbTabManager::open(&hist_cap_path, "ignored")
            .expect_err("open must fail closed above MAX_PERSISTED_TAB_ROWS history rows");
        assert!(matches!(err, CoreError::ConfigError(_)));
        assert!(err.to_string().contains("maximum allowed rows"));
        let _ = std::fs::remove_file(&hist_cap_path);

        // 3. Over-cap v0 migration fails closed.
        let v0_cap_path = temp_db_path("v0-row-cap");
        let v0_backup = crate::config_store::backup_path_for(&v0_cap_path);
        let _ = std::fs::remove_file(&v0_cap_path);
        let _ = std::fs::remove_file(&v0_backup);
        {
            let db = Database::create(&v0_cap_path).expect("create v0 db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(META_TABLE).expect("meta");
                let meta_json = format!(
                    r#"{{"base_session_id":"v0-cap","session_generation":0,"session_id":"v0-cap","next_id":{},"active_tab_id":null,"max_history_per_tab":64}}"#,
                    over_cap + 1
                );
                meta.insert(META_STATE_KEY, meta_json.as_str())
                    .expect("meta");
                let mut history = write_txn.open_table(HISTORY_TABLE).expect("history");
                for id in 1..=over_cap {
                    let row = r#"{"entries":[],"current_index":0}"#;
                    history.insert(id, row).expect("insert v0 history");
                }
            }
            write_txn.commit().expect("commit v0");
        }
        let err = RedbTabManager::open(&v0_cap_path, "ignored")
            .expect_err("v0 migration must fail closed above MAX_PERSISTED_TAB_ROWS");
        assert!(matches!(err, CoreError::ConfigError(_)));
        assert!(err.to_string().contains("maximum allowed rows"));
        let _ = std::fs::remove_file(&v0_cap_path);
        let _ = std::fs::remove_file(&v0_backup);

        // 4. At-cap store opens cleanly, rejects insert_tab, and allows insert after closing one tab.
        let at_cap_path = temp_db_path("at-cap-insert");
        let _ = std::fs::remove_file(&at_cap_path);
        let cap = MAX_PERSISTED_TAB_ROWS as u64;
        {
            let db = Database::create(&at_cap_path).expect("create at-cap db");
            let write_txn = db.begin_write().expect("begin write");
            {
                let mut meta = write_txn.open_table(META_TABLE).expect("meta");
                let ver = TAB_STORE_SCHEMA_VERSION.to_string();
                meta.insert(SCHEMA_VERSION_KEY, ver.as_str()).expect("ver");
                let meta_json = format!(
                    r#"{{"schema_version":1,"base_session_id":"at-cap","session_generation":0,"session_id":"at-cap","next_id":{},"active_tab_id":1,"max_history_per_tab":64}}"#,
                    cap + 1
                );
                meta.insert(META_STATE_KEY, meta_json.as_str())
                    .expect("meta");
                let mut tabs = write_txn.open_table(TABS_TABLE).expect("tabs");
                let mut history = write_txn.open_table(HISTORY_TABLE).expect("history");
                for id in 1..=cap {
                    let tab_row = format!(
                        r#"{{"id":{id},"url":"https://example.org/{id}","title":"T{id}","state":"ready","active":{}}}"#,
                        id == 1
                    );
                    tabs.insert(id, tab_row.as_str()).expect("insert tab");
                    let hist_row = r#"{"schema_version":1,"entries":[],"current_index":0}"#;
                    history.insert(id, hist_row).expect("insert history");
                }
            }
            write_txn.commit().expect("commit at-cap");
        }

        let mut mgr = RedbTabManager::open(&at_cap_path, "ignored").expect("open at-cap store");
        assert_eq!(mgr.list_tabs().len(), MAX_PERSISTED_TAB_ROWS);
        let err = mgr
            .create_tab("https://example.org/overflow")
            .expect_err("create_tab must fail closed at MAX_PERSISTED_TAB_ROWS");
        assert!(matches!(err, CoreError::ConfigError(_)));
        assert!(err.to_string().contains("maximum allowed limit"));

        mgr.close_tab(TabId(1)).expect("close one tab");
        let new_id = mgr
            .create_tab("https://example.org/replacement")
            .expect("create_tab succeeds below cap");
        assert_eq!(new_id, TabId(cap + 1));
        assert_eq!(mgr.list_tabs().len(), MAX_PERSISTED_TAB_ROWS);

        drop(mgr);
        let _ = std::fs::remove_file(&at_cap_path);
    }
}
