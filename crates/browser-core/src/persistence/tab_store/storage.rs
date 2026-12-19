//! Low-level `redb` schema inspection, v0->v1 migration, loading, and atomic delta/full commits
//! for [`super::RedbTabManager`].

use std::collections::BTreeMap;

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, WriteTransaction};

use crate::error::CoreError;
use crate::persistence::{MAX_PERSISTED_JSON_BYTES, MAX_PERSISTED_TAB_ROWS, SCHEMA_VERSION_KEY};
use crate::tab::{TabId, TabSummary};

use super::codec::{
    PersistedHistoryStack, PersistedSessionMeta, TabStoreDelta, redact_history_stack,
    redact_tab_summary,
};
use super::{HISTORY_TABLE, META_STATE_KEY, META_TABLE, TAB_STORE_SCHEMA_VERSION, TABS_TABLE};

pub(super) struct LoadedTabStoreState {
    pub(super) meta: PersistedSessionMeta,
    pub(super) tabs: BTreeMap<TabId, TabSummary>,
    pub(super) history: BTreeMap<TabId, PersistedHistoryStack>,
    pub(super) needs_scrub: bool,
}

pub(super) fn read_tab_schema_version(
    read_txn: &redb::ReadTransaction,
) -> Result<Option<u32>, CoreError> {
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

pub(super) fn migrate_tab_store_step(
    write_txn: &WriteTransaction,
    from_version: u32,
) -> Result<(), CoreError> {
    match from_version {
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
                    let mut meta: PersistedSessionMeta = serde_json::from_str(raw.value())
                        .map_err(|err| {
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

            let mut history_table = write_txn.open_table(HISTORY_TABLE).map_err(|err| {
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
                            "persisted history stack exceeds maximum allowed size".to_owned(),
                        ));
                    }
                    let mut stack: PersistedHistoryStack = serde_json::from_str(v.value())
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
    }
}

pub(super) fn write_tab_schema_version(
    write_txn: &WriteTransaction,
    next_version: u32,
) -> Result<(), CoreError> {
    let mut meta_table = write_txn.open_table(META_TABLE).map_err(|err| {
        CoreError::ConfigError(format!(
            "failed to open tab metadata table to write schema_version: {err}"
        ))
    })?;
    let version_str = next_version.to_string();
    meta_table
        .insert(SCHEMA_VERSION_KEY, version_str.as_str())
        .map_err(|err| {
            CoreError::ConfigError(format!("failed to write tab schema_version: {err}"))
        })?;
    Ok(())
}

pub(super) fn load_existing_state(db: &Database) -> Result<Option<LoadedTabStoreState>, CoreError> {
    let read_txn = db
        .begin_read()
        .map_err(|err| CoreError::ConfigError(format!("failed to begin redb read: {err}")))?;

    let existing_meta = match read_txn.open_table(META_TABLE) {
        Ok(table) => match table.get(META_STATE_KEY) {
            Ok(Some(raw)) => {
                if raw.value().len() > MAX_PERSISTED_JSON_BYTES {
                    return Err(CoreError::ConfigError(
                        "persisted tab session metadata exceeds maximum allowed size".to_owned(),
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

    let Some(meta) = existing_meta else {
        return Ok(None);
    };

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
                CoreError::ConfigError(format!("failed to read persisted history row: {err}"))
            })?;
            if value.value().len() > MAX_PERSISTED_JSON_BYTES {
                return Err(CoreError::ConfigError(
                    "persisted history stack exceeds maximum allowed size".to_owned(),
                ));
            }
            let mut stack: PersistedHistoryStack =
                serde_json::from_str(value.value()).map_err(|err| {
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

    Ok(Some(LoadedTabStoreState {
        meta,
        tabs,
        history,
        needs_scrub,
    }))
}

pub(super) fn persist_delta_to_db(db: &Database, delta: &TabStoreDelta) -> Result<(), CoreError> {
    if delta.is_empty() {
        return Ok(());
    }

    let encoded_meta = match &delta.meta {
        Some(meta) => {
            let encoded = serde_json::to_string(meta).map_err(|err| {
                CoreError::ConfigError(format!("failed to encode tab session metadata: {err}"))
            })?;
            if encoded.len() > MAX_PERSISTED_JSON_BYTES {
                return Err(CoreError::ConfigError(
                    "persisted tab session metadata exceeds maximum allowed size".to_owned(),
                ));
            }
            Some(encoded)
        }
        None => None,
    };

    let mut encoded_tabs = Vec::with_capacity(delta.upsert_tabs.len());
    for tab in &delta.upsert_tabs {
        let redacted = redact_tab_summary(tab);
        let json = serde_json::to_string(&redacted).map_err(|err| {
            CoreError::ConfigError(format!("failed to encode tab {}: {err}", tab.id.0))
        })?;
        if json.len() > MAX_PERSISTED_JSON_BYTES {
            return Err(CoreError::ConfigError(
                "persisted tab record exceeds maximum allowed size".to_owned(),
            ));
        }
        encoded_tabs.push((tab.id.0, json));
    }

    let mut encoded_history = Vec::with_capacity(delta.upsert_history.len());
    for (id, stack) in &delta.upsert_history {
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
    let write_txn = db.begin_write().map_err(|err| {
        CoreError::ConfigError(format!("failed to begin redb write transaction: {err}"))
    })?;
    {
        if let Some(encoded_meta) = &encoded_meta {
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

        if !delta.delete_tabs.is_empty() || !encoded_tabs.is_empty() {
            let mut tabs_table = write_txn.open_table(TABS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open tabs table: {err}"))
            })?;
            for id in &delta.delete_tabs {
                tabs_table.remove(id.0).map_err(|err| {
                    CoreError::ConfigError(format!("failed to delete tab {}: {err}", id.0))
                })?;
            }
            for (id, json) in &encoded_tabs {
                tabs_table.insert(*id, json.as_str()).map_err(|err| {
                    CoreError::ConfigError(format!("failed to write tab {id}: {err}"))
                })?;
            }
            let tab_count = tabs_table.len().map_err(|err| {
                CoreError::ConfigError(format!("failed to count persisted tabs: {err}"))
            })?;
            if tab_count > MAX_PERSISTED_TAB_ROWS as u64 {
                return Err(CoreError::ConfigError(format!(
                    "persisted tab count ({tab_count}) exceeds maximum allowed rows ({MAX_PERSISTED_TAB_ROWS})"
                )));
            }
        }

        if !delta.delete_history.is_empty() || !encoded_history.is_empty() {
            let mut history_table = write_txn.open_table(HISTORY_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open history table: {err}"))
            })?;
            for id in &delta.delete_history {
                history_table.remove(id.0).map_err(|err| {
                    CoreError::ConfigError(format!("failed to delete history {}: {err}", id.0))
                })?;
            }
            for (id, json) in &encoded_history {
                history_table.insert(*id, json.as_str()).map_err(|err| {
                    CoreError::ConfigError(format!("failed to write history {id}: {err}"))
                })?;
            }
            let history_count = history_table.len().map_err(|err| {
                CoreError::ConfigError(format!("failed to count persisted history rows: {err}"))
            })?;
            if history_count > MAX_PERSISTED_TAB_ROWS as u64 {
                return Err(CoreError::ConfigError(format!(
                    "persisted history row count ({history_count}) exceeds maximum allowed rows ({MAX_PERSISTED_TAB_ROWS})"
                )));
            }
        }
    }
    write_txn
        .commit()
        .map_err(|err| CoreError::ConfigError(format!("failed to commit redb tab delta: {err}")))
}

pub(super) fn persist_full_state_to_db(
    db: &Database,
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
    let write_txn = db.begin_write().map_err(|err| {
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

        let mut tabs_table = write_txn
            .open_table(TABS_TABLE)
            .map_err(|err| CoreError::ConfigError(format!("failed to open tabs table: {err}")))?;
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
            .map_err(|err| CoreError::ConfigError(format!("failed to scan history table: {err}")))?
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
    write_txn
        .commit()
        .map_err(|err| CoreError::ConfigError(format!("failed to commit redb tab state: {err}")))
}
