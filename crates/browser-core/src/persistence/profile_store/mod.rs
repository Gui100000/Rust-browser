//! Unified single-file ACID profile store (`profile.redb`) backed by Pure-Rust `redb`.
//!
//! Persists bookmarks, browsing history, downloads, redacted action logs, pre-authorization
//! grants, looped-agent handoff packets, multi-agent bridge bans, and encrypted OAuth/cookie
//! vault envelopes in separate schema-versioned `redb` tables inside `profile.redb`.

mod browsing;
mod governance;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};

use crate::action_log::{BrowserActionLogEntry, DEFAULT_ACTION_LOG_CAPACITY};
use crate::authorization::PreAuthorizationGrant;
use crate::browsing::{
    BookmarkEntry, BrowsingHistoryEntry, DEFAULT_BOOKMARK_CAPACITY, DEFAULT_DOWNLOAD_CAPACITY,
    DEFAULT_HISTORY_CAPACITY, DownloadItem,
};
use crate::error::CoreError;
use crate::persistence::{
    MAX_PERSISTED_JSON_BYTES, SCHEMA_VERSION_KEY, capture_migration_backups,
    open_and_migrate_redb_store,
};
use crate::url_policy::NavigationPolicy;

/// Current supported schema version for [`RedbProfileStore`] (`profile.redb`) databases.
pub const PROFILE_STORE_SCHEMA_VERSION: u32 = 2;

/// Maximum number of persisted bookmark rows retained in `profile.redb`.
pub const MAX_PERSISTED_BOOKMARK_ROWS: usize = DEFAULT_BOOKMARK_CAPACITY;

/// Maximum number of persisted browsing history rows retained in `profile.redb`.
pub const MAX_PERSISTED_HISTORY_ROWS: usize = DEFAULT_HISTORY_CAPACITY;

/// Maximum number of persisted download rows retained in `profile.redb`.
pub const MAX_PERSISTED_DOWNLOAD_ROWS: usize = DEFAULT_DOWNLOAD_CAPACITY;

/// Maximum number of persisted redacted action-log rows retained in `profile.redb`.
pub const MAX_PERSISTED_ACTION_LOG_ROWS: usize = DEFAULT_ACTION_LOG_CAPACITY;

/// Maximum number of persisted pre-authorization grants retained in `profile.redb`.
pub const MAX_PERSISTED_PRE_AUTH_GRANTS: usize = 4_096;

/// Maximum number of persisted encrypted OAuth/cookie vault envelopes retained in `profile.redb`.
pub const MAX_PERSISTED_OAUTH_VAULT_ROWS: usize = 2_048;

/// Maximum number of persisted looped-agent handoff packets retained in `profile.redb`.
pub const MAX_PERSISTED_HANDOFF_PACKETS: usize = 128;

/// Maximum number of persisted multi-agent bridge ban records retained in `profile.redb`.
pub const MAX_PERSISTED_BRIDGE_BANS: usize = 2_048;

pub(super) const PROFILE_META_TABLE: TableDefinition<&str, u64> =
    TableDefinition::new("profile_meta");
pub(super) const BOOKMARKS_TABLE: TableDefinition<u64, &str> =
    TableDefinition::new("profile_bookmarks");
pub(super) const HISTORY_TABLE: TableDefinition<u64, &str> =
    TableDefinition::new("profile_history");
pub(super) const DOWNLOADS_TABLE: TableDefinition<u64, &str> =
    TableDefinition::new("profile_downloads");
pub(super) const OAUTH_VAULT_TABLE: TableDefinition<&str, &str> =
    TableDefinition::new("profile_oauth_vault");
pub(super) const COOKIE_VAULT_KEY_PREFIX: &str = "cookie:";
pub(super) const ACTION_LOG_TABLE: TableDefinition<u64, &str> =
    TableDefinition::new("profile_action_log");
pub(super) const PRE_AUTH_GRANTS_TABLE: TableDefinition<&str, &str> =
    TableDefinition::new("profile_pre_auth_grants");
pub(super) const HANDOFF_PACKETS_TABLE: TableDefinition<&str, &str> =
    TableDefinition::new("profile_handoff_packets");
pub(super) const BRIDGE_BANS_TABLE: TableDefinition<&str, &str> =
    TableDefinition::new("profile_bridge_bans");

pub(super) const NEXT_BOOKMARK_ID_KEY: &str = "next_bookmark_id";
pub(super) const NEXT_HISTORY_ID_KEY: &str = "next_history_id";
pub(super) const NEXT_DOWNLOAD_ID_KEY: &str = "next_download_id";
pub(super) const NEXT_ACTION_LOG_ID_KEY: &str = "next_action_log_id";
pub(super) const NEXT_PRE_AUTH_ID_KEY: &str = "next_pre_auth_id";
pub(super) const NEXT_HANDOFF_SEQ_KEY: &str = "next_handoff_seq";

/// Loaded snapshot of persisted browsing tables and monotonic ID counters from `profile.redb`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSnapshot {
    /// Persisted bookmarks ordered by insertion ID ascending.
    pub bookmarks: Vec<BookmarkEntry>,
    /// Next monotonic [`crate::BookmarkId`] counter.
    pub next_bookmark_id: u64,
    /// Persisted browsing history entries ordered oldest-to-newest (ID ascending).
    pub history: Vec<BrowsingHistoryEntry>,
    /// Next monotonic [`crate::HistoryEntryId`] counter.
    pub next_history_id: u64,
    /// Persisted download items ordered oldest-to-newest (ID ascending).
    pub downloads: Vec<DownloadItem>,
    /// Next monotonic [`crate::DownloadId`] counter.
    pub next_download_id: u64,
}

/// Loaded snapshot of persisted governance and encrypted vault tables from `profile.redb`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceProfileSnapshot {
    /// Persisted redacted action log entries ordered oldest-to-newest (entry ID ascending).
    pub action_logs: Vec<BrowserActionLogEntry>,
    /// Next monotonic action-log entry ID counter.
    pub next_action_log_id: u64,
    /// Persisted pre-authorization grants (after any startup session-grant pruning).
    pub pre_auth_grants: Vec<PreAuthorizationGrant>,
    /// Next monotonic pre-authorization grant ID counter.
    pub next_pre_auth_id: u64,
    /// Persisted raw JSON strings for looped-agent handoff packets keyed by `handoff_id`.
    pub handoff_packets_json: Vec<(String, String)>,
    /// Next monotonic handoff packet sequence counter.
    pub next_handoff_seq: u64,
    /// Persisted multi-agent bridge participant bans (`participant_id -> redacted reason`).
    pub bridge_bans: BTreeMap<String, String>,
    /// Persisted encrypted AEAD envelopes from `profile_oauth_vault` (`record_key -> envelope_json`).
    pub encrypted_oauth_envelopes: BTreeMap<String, String>,
}

/// Thread-safe, unified ACID profile store (`profile.redb`) backed by Pure-Rust `redb`.
///
/// Stores bookmarks, browsing history, downloads, redacted action logs, pre-authorization
/// grants, looped-agent handoff packets, multi-agent bridge bans, and encrypted OAuth/cookie
/// vault envelopes in separate schema-versioned `redb` tables with fail-closed future-version
/// checks and atomic schema migrations.
pub struct RedbProfileStore {
    pub(super) path: PathBuf,
    pub(super) db: Mutex<Database>,
    pub(super) navigation_policy: NavigationPolicy,
}

impl std::fmt::Debug for RedbProfileStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbProfileStore")
            .field("schema_version", &self.schema_version().ok())
            .finish_non_exhaustive()
    }
}

fn read_profile_schema_version(read_txn: &redb::ReadTransaction) -> Result<Option<u32>, CoreError> {
    match read_txn.open_table(PROFILE_META_TABLE) {
        Ok(table) => {
            let has_counter = table
                .get(NEXT_BOOKMARK_ID_KEY)
                .map_err(|err| {
                    CoreError::ConfigError(format!(
                        "failed to read profile bookmark counter: {err}"
                    ))
                })?
                .is_some()
                || table
                    .get(NEXT_HISTORY_ID_KEY)
                    .map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to read profile history counter: {err}"
                        ))
                    })?
                    .is_some()
                || table
                    .get(NEXT_DOWNLOAD_ID_KEY)
                    .map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to read profile download counter: {err}"
                        ))
                    })?
                    .is_some();

            match table.get(SCHEMA_VERSION_KEY).map_err(|err| {
                CoreError::ConfigError(format!("failed to read profile schema_version: {err}"))
            })? {
                Some(raw_ver) => {
                    let parsed = u32::try_from(raw_ver.value()).map_err(|_| {
                        CoreError::ConfigError(format!(
                            "profile store schema_version {} exceeds u32 range",
                            raw_ver.value()
                        ))
                    })?;
                    Ok(Some(parsed))
                }
                None if has_counter => Ok(Some(0)),
                None => Ok(None),
            }
        }
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(err) => Err(CoreError::ConfigError(format!(
            "failed to open profile meta table: {err}"
        ))),
    }
}

pub(super) fn encode_bounded_json<T: serde::Serialize>(
    value: &T,
    label: &str,
) -> Result<String, CoreError> {
    let encoded = serde_json::to_string(value)
        .map_err(|err| CoreError::ConfigError(format!("failed to serialize {label}: {err}")))?;
    if encoded.len() > MAX_PERSISTED_JSON_BYTES {
        return Err(CoreError::ConfigError(format!(
            "persisted {label} exceeds maximum allowed size of {MAX_PERSISTED_JSON_BYTES} bytes"
        )));
    }
    Ok(encoded)
}

pub(super) fn read_meta_next_id<T: ReadableTable<&'static str, u64>>(
    meta: &T,
    key: &'static str,
) -> Result<u64, CoreError> {
    Ok(meta
        .get(key)
        .map_err(|err| CoreError::ConfigError(format!("failed to read {key}: {err}")))?
        .map_or(1, |v| v.value())
        .max(1))
}

pub(super) fn write_meta_next_id(
    meta: &mut redb::Table<'_, &'static str, u64>,
    key: &'static str,
    assigned_id: u64,
) -> Result<(), CoreError> {
    let current_next = read_meta_next_id(meta, key)?;
    let new_next = current_next.max(assigned_id.saturating_add(1));
    meta.insert(key, new_next)
        .map_err(|err| CoreError::ConfigError(format!("failed to update {key}: {err}")))?;
    Ok(())
}

pub(super) fn write_meta_next_id_at_least(
    meta: &mut redb::Table<'_, &'static str, u64>,
    key: &'static str,
    min_next_id: u64,
) -> Result<(), CoreError> {
    let current_next = read_meta_next_id(meta, key)?;
    let new_next = current_next.max(min_next_id.max(1));
    meta.insert(key, new_next)
        .map_err(|err| CoreError::ConfigError(format!("failed to update {key}: {err}")))?;
    Ok(())
}

pub(super) fn evict_oldest_u64_rows(
    table: &mut redb::Table<'_, u64, &str>,
    max_rows: usize,
) -> Result<(), CoreError> {
    let len = table
        .len()
        .map_err(|err| CoreError::ConfigError(format!("failed to count profile rows: {err}")))?;
    let excess = usize::try_from(len)
        .unwrap_or(usize::MAX)
        .saturating_sub(max_rows);
    if excess == 0 {
        return Ok(());
    }
    let mut keys_to_remove = Vec::with_capacity(excess);
    {
        let iter = table.iter().map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to iterate profile rows for eviction: {err}"
            ))
        })?;
        for entry in iter.take(excess) {
            let (k, _) = entry.map_err(|err| {
                CoreError::ConfigError(format!("failed to read profile row key: {err}"))
            })?;
            keys_to_remove.push(k.value());
        }
    }
    for key in keys_to_remove {
        let _ = table.remove(key).map_err(|err| {
            CoreError::ConfigError(format!("failed to evict oldest profile row {key}: {err}"))
        })?;
    }
    Ok(())
}

pub(super) fn read_table_rows<T: serde::de::DeserializeOwned>(
    read_txn: &redb::ReadTransaction,
    table_def: TableDefinition<u64, &str>,
    max_rows: usize,
    label: &str,
) -> Result<Vec<T>, CoreError> {
    let table = match read_txn.open_table(table_def) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to open {label} table: {err}"
            )));
        }
    };
    let row_count = table
        .len()
        .map_err(|err| CoreError::ConfigError(format!("failed to count {label} rows: {err}")))?;
    if row_count > max_rows as u64 {
        return Err(CoreError::ConfigError(format!(
            "persisted {label} count ({row_count}) exceeds maximum allowed rows ({max_rows})"
        )));
    }
    let mut rows = Vec::with_capacity(usize::try_from(row_count).unwrap_or(0));
    let iter = table
        .iter()
        .map_err(|err| CoreError::ConfigError(format!("failed to iterate {label} rows: {err}")))?;
    for entry in iter {
        let (_, raw_value) = entry
            .map_err(|err| CoreError::ConfigError(format!("failed to read {label} row: {err}")))?;
        let raw_str = raw_value.value();
        if raw_str.len() > MAX_PERSISTED_JSON_BYTES {
            return Err(CoreError::ConfigError(format!(
                "persisted {label} row exceeds maximum allowed size of {MAX_PERSISTED_JSON_BYTES} bytes"
            )));
        }
        let parsed: T = serde_json::from_str(raw_str).map_err(|err| {
            CoreError::ConfigError(format!("corrupted persisted {label} row: {err}"))
        })?;
        rows.push(parsed);
    }
    Ok(rows)
}

pub(super) fn read_str_table_pairs(
    read_txn: &redb::ReadTransaction,
    table_def: TableDefinition<&str, &str>,
    max_rows: usize,
    label: &str,
) -> Result<Vec<(String, String)>, CoreError> {
    let table = match read_txn.open_table(table_def) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to open {label} table: {err}"
            )));
        }
    };
    let row_count = table
        .len()
        .map_err(|err| CoreError::ConfigError(format!("failed to count {label} rows: {err}")))?;
    if row_count > max_rows as u64 {
        return Err(CoreError::ConfigError(format!(
            "persisted {label} count ({row_count}) exceeds maximum allowed rows ({max_rows})"
        )));
    }
    let mut rows = Vec::with_capacity(usize::try_from(row_count).unwrap_or(0));
    let iter = table
        .iter()
        .map_err(|err| CoreError::ConfigError(format!("failed to iterate {label} rows: {err}")))?;
    for entry in iter {
        let (k, raw_value) = entry
            .map_err(|err| CoreError::ConfigError(format!("failed to read {label} row: {err}")))?;
        let raw_str = raw_value.value();
        if raw_str.len() > MAX_PERSISTED_JSON_BYTES {
            return Err(CoreError::ConfigError(format!(
                "persisted {label} row exceeds maximum allowed size of {MAX_PERSISTED_JSON_BYTES} bytes"
            )));
        }
        rows.push((k.value().to_owned(), raw_str.to_owned()));
    }
    Ok(rows)
}

fn ensure_v2_governance_tables(write_txn: &redb::WriteTransaction) -> Result<(), CoreError> {
    let _ = write_txn.open_table(OAUTH_VAULT_TABLE).map_err(|err| {
        CoreError::ConfigError(format!("failed to open OAuth vault table: {err}"))
    })?;
    let _ = write_txn
        .open_table(ACTION_LOG_TABLE)
        .map_err(|err| CoreError::ConfigError(format!("failed to open action log table: {err}")))?;
    let _ = write_txn.open_table(PRE_AUTH_GRANTS_TABLE).map_err(|err| {
        CoreError::ConfigError(format!("failed to open pre-auth grants table: {err}"))
    })?;
    let _ = write_txn.open_table(HANDOFF_PACKETS_TABLE).map_err(|err| {
        CoreError::ConfigError(format!("failed to open handoff packets table: {err}"))
    })?;
    let _ = write_txn.open_table(BRIDGE_BANS_TABLE).map_err(|err| {
        CoreError::ConfigError(format!("failed to open bridge bans table: {err}"))
    })?;
    let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
        CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
    })?;
    for counter_key in [
        NEXT_ACTION_LOG_ID_KEY,
        NEXT_PRE_AUTH_ID_KEY,
        NEXT_HANDOFF_SEQ_KEY,
    ] {
        if meta
            .get(counter_key)
            .map_err(|err| {
                CoreError::ConfigError(format!(
                    "failed to read profile counter '{counter_key}': {err}"
                ))
            })?
            .is_none()
        {
            meta.insert(counter_key, 1_u64).map_err(|err| {
                CoreError::ConfigError(format!(
                    "failed to initialize profile counter '{counter_key}': {err}"
                ))
            })?;
        }
    }
    Ok(())
}

impl RedbProfileStore {
    /// Opens or creates a durable unified `profile.redb` store at `path`.
    ///
    /// Legacy `v0` and `v1` stores are backed up atomically to `<path>.v{N}.bak` and migrated to
    /// [`PROFILE_STORE_SCHEMA_VERSION`] in a single write transaction. Stores declaring a future
    /// `schema_version` fail closed without modifying disk state.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = path.as_ref();
        let (db, _detected_version) = open_and_migrate_redb_store(
            path,
            "redb profile store",
            PROFILE_STORE_SCHEMA_VERSION,
            read_profile_schema_version,
            |write_txn, from_version| match from_version {
                0 => {
                    let _ = write_txn.open_table(BOOKMARKS_TABLE).map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to open bookmarks table during migration: {err}"
                        ))
                    })?;
                    let _ = write_txn.open_table(HISTORY_TABLE).map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to open history table during migration: {err}"
                        ))
                    })?;
                    let _ = write_txn.open_table(DOWNLOADS_TABLE).map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to open downloads table during migration: {err}"
                        ))
                    })?;
                    Ok(())
                }
                1 => ensure_v2_governance_tables(write_txn),
                other => Err(CoreError::ConfigError(format!(
                    "no profile store migration path defined from schema_version {other}"
                ))),
            },
            |write_txn, version| {
                let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                    CoreError::ConfigError(format!(
                        "failed to open profile meta table during version update: {err}"
                    ))
                })?;
                meta.insert(SCHEMA_VERSION_KEY, u64::from(version))
                    .map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to record profile schema_version {version}: {err}"
                        ))
                    })?;
                Ok(())
            },
        )?;

        // Ensure all tables and baseline metadata keys exist.
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to initialize profile store tables: {err}"))
        })?;
        {
            let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;
            if meta
                .get(SCHEMA_VERSION_KEY)
                .map_err(|err| {
                    CoreError::ConfigError(format!("failed to read profile schema_version: {err}"))
                })?
                .is_none()
            {
                meta.insert(SCHEMA_VERSION_KEY, u64::from(PROFILE_STORE_SCHEMA_VERSION))
                    .map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to initialize profile schema_version: {err}"
                        ))
                    })?;
            }
            for counter_key in [
                NEXT_BOOKMARK_ID_KEY,
                NEXT_HISTORY_ID_KEY,
                NEXT_DOWNLOAD_ID_KEY,
            ] {
                if meta
                    .get(counter_key)
                    .map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to read profile counter '{counter_key}': {err}"
                        ))
                    })?
                    .is_none()
                {
                    meta.insert(counter_key, 1_u64).map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to initialize profile counter '{counter_key}': {err}"
                        ))
                    })?;
                }
            }
            let _ = write_txn.open_table(BOOKMARKS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to initialize bookmarks table: {err}"))
            })?;
            let _ = write_txn.open_table(HISTORY_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to initialize history table: {err}"))
            })?;
            let _ = write_txn.open_table(DOWNLOADS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to initialize downloads table: {err}"))
            })?;
        }
        ensure_v2_governance_tables(&write_txn)?;
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to commit profile store initialization: {err}"
            ))
        })?;

        Ok(Self {
            path: path.to_path_buf(),
            db: Mutex::new(db),
            navigation_policy: NavigationPolicy::default(),
        })
    }

    /// Returns the filesystem path of the underlying `profile.redb` database file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens or creates a durable `profile.redb` store at `path` and returns any pre-upgrade
    /// versioned `.v{N}.bak` snapshot created if an in-place schema migration occurred.
    pub fn open_with_migration_backup(
        path: impl AsRef<Path>,
    ) -> Result<(Self, Option<PathBuf>), CoreError> {
        let (res, backups) = capture_migration_backups(|| Self::open(path));
        let store = res?;
        Ok((store, backups.into_iter().next().map(|b| b.backup_path)))
    }

    /// Configures the [`NavigationPolicy`] enforced for every persisted bookmark, history entry,
    /// and download item.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Returns the persisted `schema_version` recorded in `profile_meta`.
    pub fn schema_version(&self) -> Result<u32, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let read_txn = db.begin_read().map_err(|err| {
            CoreError::ConfigError(format!("failed to read profile schema_version: {err}"))
        })?;
        Ok(read_profile_schema_version(&read_txn)?.unwrap_or(PROFILE_STORE_SCHEMA_VERSION))
    }

    /// Loads all persisted bookmarks, browsing history, downloads, and monotonic ID counters
    /// from `profile.redb`, enforcing row caps and JSON size limits.
    pub fn load_snapshot(&self) -> Result<ProfileSnapshot, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let read_txn = db.begin_read().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin profile snapshot read: {err}"))
        })?;

        let meta = read_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
            CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
        })?;
        let next_bookmark_id = read_meta_next_id(&meta, NEXT_BOOKMARK_ID_KEY)?;
        let next_history_id = read_meta_next_id(&meta, NEXT_HISTORY_ID_KEY)?;
        let next_download_id = read_meta_next_id(&meta, NEXT_DOWNLOAD_ID_KEY)?;

        let bookmarks = read_table_rows::<BookmarkEntry>(
            &read_txn,
            BOOKMARKS_TABLE,
            MAX_PERSISTED_BOOKMARK_ROWS,
            "bookmark",
        )?;
        let history = read_table_rows::<BrowsingHistoryEntry>(
            &read_txn,
            HISTORY_TABLE,
            MAX_PERSISTED_HISTORY_ROWS,
            "history entry",
        )?;
        let downloads = read_table_rows::<DownloadItem>(
            &read_txn,
            DOWNLOADS_TABLE,
            MAX_PERSISTED_DOWNLOAD_ROWS,
            "download item",
        )?;

        Ok(ProfileSnapshot {
            bookmarks,
            next_bookmark_id,
            history,
            next_history_id,
            downloads,
            next_download_id,
        })
    }
}

#[cfg(test)]
#[path = "../profile_store_tests.rs"]
mod tests;
