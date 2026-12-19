//! Unified single-file ACID profile store (`profile.redb`) backed by Pure-Rust `redb`.
//!
//! Persists bookmarks, browsing history, and downloads in separate `redb` tables with a shared
//! metadata table for `schema_version` and monotonic ID counters, enforcing [`NavigationPolicy`]
//! validation, URL query-secret redaction, filename sanitization, and bounded row caps.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};

use crate::audit::{current_utc_timestamp_ms, redact_sensitive_text};
use crate::browsing::{
    BookmarkEntry, BookmarkId, BrowsingHistoryEntry, DEFAULT_BOOKMARK_CAPACITY,
    DEFAULT_DOWNLOAD_CAPACITY, DEFAULT_HISTORY_CAPACITY, DownloadId, DownloadItem, DownloadState,
    HistoryEntryId, redact_url_query_secrets, sanitize_download_filename,
};
use crate::error::CoreError;
use crate::persistence::{
    MAX_PERSISTED_JSON_BYTES, SCHEMA_VERSION_KEY, backup_store_file, capture_migration_backups,
    migrate_redb_store, open_or_create_redb_database, validate_store_path,
};
use crate::tab::TabId;
use crate::url_policy::NavigationPolicy;

/// Current supported schema version for [`RedbProfileStore`] (`profile.redb`) databases.
pub const PROFILE_STORE_SCHEMA_VERSION: u32 = 1;

/// Maximum number of persisted bookmark rows retained in `profile.redb`.
pub const MAX_PERSISTED_BOOKMARK_ROWS: usize = DEFAULT_BOOKMARK_CAPACITY;

/// Maximum number of persisted browsing history rows retained in `profile.redb`.
pub const MAX_PERSISTED_HISTORY_ROWS: usize = DEFAULT_HISTORY_CAPACITY;

/// Maximum number of persisted download rows retained in `profile.redb`.
pub const MAX_PERSISTED_DOWNLOAD_ROWS: usize = DEFAULT_DOWNLOAD_CAPACITY;

const PROFILE_META_TABLE: TableDefinition<&str, u64> = TableDefinition::new("profile_meta");
const BOOKMARKS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("profile_bookmarks");
const HISTORY_TABLE: TableDefinition<u64, &str> = TableDefinition::new("profile_history");
const DOWNLOADS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("profile_downloads");

const NEXT_BOOKMARK_ID_KEY: &str = "next_bookmark_id";
const NEXT_HISTORY_ID_KEY: &str = "next_history_id";
const NEXT_DOWNLOAD_ID_KEY: &str = "next_download_id";

/// Loaded snapshot of persisted profile tables and monotonic ID counters from `profile.redb`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSnapshot {
    /// Persisted bookmarks ordered by insertion ID ascending.
    pub bookmarks: Vec<BookmarkEntry>,
    /// Next monotonic [`BookmarkId`] counter.
    pub next_bookmark_id: u64,
    /// Persisted browsing history entries ordered oldest-to-newest (ID ascending).
    pub history: Vec<BrowsingHistoryEntry>,
    /// Next monotonic [`HistoryEntryId`] counter.
    pub next_history_id: u64,
    /// Persisted download items ordered oldest-to-newest (ID ascending).
    pub downloads: Vec<DownloadItem>,
    /// Next monotonic [`DownloadId`] counter.
    pub next_download_id: u64,
}

/// Thread-safe, unified ACID profile store (`profile.redb`) backed by Pure-Rust `redb`.
///
/// Stores bookmarks, browsing history, and downloads in separate `redb` tables with a shared
/// `schema_version` metadata table, fail-closed future-version checks, atomic schema migrations,
/// URL query-secret redaction, and bounded row caps.
pub struct RedbProfileStore {
    db: Mutex<Database>,
    navigation_policy: NavigationPolicy,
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

fn sanitize_bookmark_entry(
    entry: &BookmarkEntry,
    policy: &NavigationPolicy,
) -> Result<BookmarkEntry, CoreError> {
    let validated = policy.validate_url(&entry.url)?.into_inner();
    let safe_url = redact_url_query_secrets(&validated);
    let trimmed_title = entry.title.trim();
    let safe_title = if trimmed_title.is_empty() {
        safe_url.clone()
    } else {
        redact_sensitive_text(trimmed_title)
    };
    let safe_folder = redact_sensitive_text(entry.folder.trim());
    Ok(BookmarkEntry {
        id: entry.id,
        url: safe_url,
        title: safe_title,
        folder: safe_folder,
        created_at_ms: entry.created_at_ms,
        updated_at_ms: entry.updated_at_ms,
    })
}

fn sanitize_history_entry(
    entry: &BrowsingHistoryEntry,
    policy: &NavigationPolicy,
) -> Result<BrowsingHistoryEntry, CoreError> {
    let validated = policy.validate_url(&entry.url)?.into_inner();
    let safe_url = redact_url_query_secrets(&validated);
    let trimmed_title = entry.title.trim();
    let safe_title = if trimmed_title.is_empty() {
        safe_url.clone()
    } else {
        redact_sensitive_text(trimmed_title)
    };
    Ok(BrowsingHistoryEntry {
        id: entry.id,
        url: safe_url,
        title: safe_title,
        visited_at_ms: entry.visited_at_ms,
        tab_id: entry.tab_id,
    })
}

fn sanitize_download_item(
    item: &DownloadItem,
    policy: &NavigationPolicy,
) -> Result<DownloadItem, CoreError> {
    let validated = policy.validate_url(&item.url)?.into_inner();
    let safe_url = redact_url_query_secrets(&validated);
    let safe_filename = sanitize_download_filename(&item.filename)?;
    let safe_state = match &item.state {
        DownloadState::Failed { reason } => DownloadState::Failed {
            reason: redact_sensitive_text(reason.trim()),
        },
        other => other.clone(),
    };
    Ok(DownloadItem {
        id: item.id,
        url: safe_url,
        filename: safe_filename,
        mime_type: item.mime_type.as_ref().and_then(|m| {
            let trimmed = m.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }),
        state: safe_state,
        started_at_ms: item.started_at_ms,
        updated_at_ms: item.updated_at_ms,
    })
}

fn encode_bounded_json<T: serde::Serialize>(value: &T, label: &str) -> Result<String, CoreError> {
    let encoded = serde_json::to_string(value)
        .map_err(|err| CoreError::ConfigError(format!("failed to serialize {label}: {err}")))?;
    if encoded.len() > MAX_PERSISTED_JSON_BYTES {
        return Err(CoreError::ConfigError(format!(
            "persisted {label} exceeds maximum allowed size of {MAX_PERSISTED_JSON_BYTES} bytes"
        )));
    }
    Ok(encoded)
}

fn read_meta_next_id(meta: &redb::Table<'_, &str, u64>, key: &str) -> Result<u64, CoreError> {
    Ok(meta
        .get(key)
        .map_err(|err| CoreError::ConfigError(format!("failed to read {key}: {err}")))?
        .map_or(1, |v| v.value())
        .max(1))
}

fn write_meta_next_id(
    meta: &mut redb::Table<'_, &str, u64>,
    key: &str,
    next_id: u64,
) -> Result<(), CoreError> {
    meta.insert(key, next_id)
        .map_err(|err| CoreError::ConfigError(format!("failed to update {key}: {err}")))?;
    Ok(())
}

fn evict_oldest_u64_rows(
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

impl RedbProfileStore {
    /// Opens or creates a durable unified `profile.redb` store at `path`.
    ///
    /// Legacy unversioned stores are backed up atomically to `<path>.v0.bak` and migrated to
    /// [`PROFILE_STORE_SCHEMA_VERSION`] in a single write transaction. Stores declaring a future
    /// `schema_version` fail closed without modifying disk state.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = path.as_ref();
        validate_store_path(path)?;

        let mut needs_post_open_check = false;
        let mut detected_version = if path.exists() {
            match redb::ReadOnlyDatabase::open(path) {
                Ok(ro_db) => {
                    let version = {
                        let read_txn = ro_db.begin_read().map_err(|err| {
                            CoreError::ConfigError(format!("failed to begin profile read: {err}"))
                        })?;
                        read_profile_schema_version(&read_txn)?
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
                        "failed to inspect redb profile store: {err}"
                    )));
                }
            }
        } else {
            None
        };

        if let Some(current_version) = detected_version
            && current_version > PROFILE_STORE_SCHEMA_VERSION
        {
            let backup = crate::config_store::backup_path_for(path);
            return Err(CoreError::ConfigError(format!(
                "unsupported future redb profile store schema_version {current_version} (maximum supported is {PROFILE_STORE_SCHEMA_VERSION}); leaving '{}' unchanged — upgrade browser-app or restore from '{}'",
                path.display(),
                backup.display()
            )));
        }

        let mut pre_upgrade_backup = if let Some(current_version) = detected_version
            && current_version < PROFILE_STORE_SCHEMA_VERSION
        {
            Some(backup_store_file(path, current_version)?)
        } else {
            None
        };

        let mut db = open_or_create_redb_database(path, "redb profile store")?;
        crate::secure_fs::harden_file_permissions(path, "redb profile store")
            .map_err(|err| CoreError::ConfigError(err.to_string()))?;

        if needs_post_open_check {
            detected_version = {
                let read_txn = db.begin_read().map_err(|err| {
                    CoreError::ConfigError(format!(
                        "failed to begin profile read after repair: {err}"
                    ))
                })?;
                read_profile_schema_version(&read_txn)?
            };
            if let Some(current_version) = detected_version
                && current_version < PROFILE_STORE_SCHEMA_VERSION
            {
                drop(db);
                pre_upgrade_backup = Some(backup_store_file(path, current_version)?);
                db = open_or_create_redb_database(path, "redb profile store")?;
                crate::secure_fs::harden_file_permissions(path, "redb profile store")
                    .map_err(|err| CoreError::ConfigError(err.to_string()))?;
            }
        }

        if let Some(current_version) = detected_version {
            migrate_redb_store(
                path,
                &db,
                "redb profile store",
                current_version,
                PROFILE_STORE_SCHEMA_VERSION,
                pre_upgrade_backup,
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
        }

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
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to commit profile store initialization: {err}"
            ))
        })?;

        Ok(Self {
            db: Mutex::new(db),
            navigation_policy: NavigationPolicy::default(),
        })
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
        let next_bookmark_id = meta
            .get(NEXT_BOOKMARK_ID_KEY)
            .map_err(|err| {
                CoreError::ConfigError(format!("failed to read next_bookmark_id: {err}"))
            })?
            .map_or(1, |v| v.value());
        let next_history_id = meta
            .get(NEXT_HISTORY_ID_KEY)
            .map_err(|err| {
                CoreError::ConfigError(format!("failed to read next_history_id: {err}"))
            })?
            .map_or(1, |v| v.value());
        let next_download_id = meta
            .get(NEXT_DOWNLOAD_ID_KEY)
            .map_err(|err| {
                CoreError::ConfigError(format!("failed to read next_download_id: {err}"))
            })?
            .map_or(1, |v| v.value());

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

    /// Persists a validated, redacted [`BookmarkEntry`] by ID and updates `next_bookmark_id`.
    pub fn put_bookmark(&self, entry: &BookmarkEntry) -> Result<BookmarkEntry, CoreError> {
        let safe = sanitize_bookmark_entry(entry, &self.navigation_policy)?;
        let encoded = encode_bounded_json(&safe, "bookmark")?;
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin bookmark write: {err}"))
        })?;
        {
            let mut table = write_txn.open_table(BOOKMARKS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open bookmarks table: {err}"))
            })?;
            table.insert(safe.id.0, encoded.as_str()).map_err(|err| {
                CoreError::ConfigError(format!("failed to write bookmark: {err}"))
            })?;
            evict_oldest_u64_rows(&mut table, MAX_PERSISTED_BOOKMARK_ROWS)?;

            let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;
            let current_next = read_meta_next_id(&meta, NEXT_BOOKMARK_ID_KEY)?;
            write_meta_next_id(
                &mut meta,
                NEXT_BOOKMARK_ID_KEY,
                current_next.max(safe.id.0.saturating_add(1)),
            )?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit bookmark write: {err}"))
        })?;
        Ok(safe)
    }

    /// Adds or updates a bookmark directly in `profile.redb` within a single atomic write
    /// transaction.
    pub fn upsert_bookmark(
        &self,
        url: impl Into<String>,
        title: impl Into<String>,
        folder: impl Into<String>,
    ) -> Result<BookmarkEntry, CoreError> {
        let now = current_utc_timestamp_ms();
        let candidate = sanitize_bookmark_entry(
            &BookmarkEntry {
                id: BookmarkId(0),
                url: url.into(),
                title: title.into(),
                folder: folder.into(),
                created_at_ms: now,
                updated_at_ms: now,
            },
            &self.navigation_policy,
        )?;

        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin bookmark upsert: {err}"))
        })?;
        let saved = {
            let mut table = write_txn.open_table(BOOKMARKS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open bookmarks table: {err}"))
            })?;
            let mut existing_match: Option<BookmarkEntry> = None;
            {
                let iter = table.iter().map_err(|err| {
                    CoreError::ConfigError(format!("failed to iterate bookmarks: {err}"))
                })?;
                for row in iter {
                    let (_, val) = row.map_err(|err| {
                        CoreError::ConfigError(format!("failed to read bookmark row: {err}"))
                    })?;
                    let parsed: BookmarkEntry =
                        serde_json::from_str(val.value()).map_err(|err| {
                            CoreError::ConfigError(format!(
                                "failed to deserialize bookmark row: {err}"
                            ))
                        })?;
                    if parsed.url == candidate.url {
                        existing_match = Some(parsed);
                        break;
                    }
                }
            }

            let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;
            let current_next = read_meta_next_id(&meta, NEXT_BOOKMARK_ID_KEY)?;

            let entry = if let Some(mut existing) = existing_match {
                existing.title = candidate.title;
                existing.folder = candidate.folder;
                existing.updated_at_ms = now;
                existing
            } else {
                BookmarkEntry {
                    id: BookmarkId(current_next),
                    ..candidate
                }
            };

            let encoded = encode_bounded_json(&entry, "bookmark")?;
            table.insert(entry.id.0, encoded.as_str()).map_err(|err| {
                CoreError::ConfigError(format!("failed to write bookmark: {err}"))
            })?;
            evict_oldest_u64_rows(&mut table, MAX_PERSISTED_BOOKMARK_ROWS)?;

            write_meta_next_id(
                &mut meta,
                NEXT_BOOKMARK_ID_KEY,
                current_next.max(entry.id.0.saturating_add(1)),
            )?;
            entry
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit bookmark upsert: {err}"))
        })?;
        Ok(saved)
    }

    /// Removes a persisted bookmark by [`BookmarkId`]. Returns `true` if a row was removed.
    pub fn remove_bookmark(&self, id: BookmarkId) -> Result<bool, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin bookmark remove: {err}"))
        })?;
        let removed = {
            let mut table = write_txn.open_table(BOOKMARKS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open bookmarks table: {err}"))
            })?;
            table
                .remove(id.0)
                .map_err(|err| CoreError::ConfigError(format!("failed to remove bookmark: {err}")))?
                .is_some()
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit bookmark remove: {err}"))
        })?;
        Ok(removed)
    }

    /// Returns all persisted bookmarks ordered by insertion ID ascending.
    pub fn list_bookmarks(&self) -> Result<Vec<BookmarkEntry>, CoreError> {
        Ok(self.load_snapshot()?.bookmarks)
    }

    /// Persists a validated, redacted [`BrowsingHistoryEntry`] by ID and updates `next_history_id`.
    pub fn put_history_entry(
        &self,
        entry: &BrowsingHistoryEntry,
    ) -> Result<BrowsingHistoryEntry, CoreError> {
        let safe = sanitize_history_entry(entry, &self.navigation_policy)?;
        let encoded = encode_bounded_json(&safe, "history entry")?;
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin history write: {err}"))
        })?;
        {
            let mut table = write_txn.open_table(HISTORY_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open history table: {err}"))
            })?;
            table
                .insert(safe.id.0, encoded.as_str())
                .map_err(|err| CoreError::ConfigError(format!("failed to write history: {err}")))?;
            evict_oldest_u64_rows(&mut table, MAX_PERSISTED_HISTORY_ROWS)?;

            let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;
            let current_next = read_meta_next_id(&meta, NEXT_HISTORY_ID_KEY)?;
            write_meta_next_id(
                &mut meta,
                NEXT_HISTORY_ID_KEY,
                current_next.max(safe.id.0.saturating_add(1)),
            )?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit history write: {err}"))
        })?;
        Ok(safe)
    }

    /// Records a new browsing history visit directly in `profile.redb` within a single atomic
    /// write transaction.
    pub fn record_history_visit(
        &self,
        url: impl Into<String>,
        title: impl Into<String>,
        tab_id: Option<TabId>,
    ) -> Result<BrowsingHistoryEntry, CoreError> {
        let mut safe = sanitize_history_entry(
            &BrowsingHistoryEntry {
                id: HistoryEntryId(0),
                url: url.into(),
                title: title.into(),
                visited_at_ms: current_utc_timestamp_ms(),
                tab_id,
            },
            &self.navigation_policy,
        )?;

        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin history write: {err}"))
        })?;
        {
            let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;
            let next_id = read_meta_next_id(&meta, NEXT_HISTORY_ID_KEY)?;
            safe.id = HistoryEntryId(next_id);
            let encoded = encode_bounded_json(&safe, "history entry")?;

            let mut table = write_txn.open_table(HISTORY_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open history table: {err}"))
            })?;
            table
                .insert(next_id, encoded.as_str())
                .map_err(|err| CoreError::ConfigError(format!("failed to write history: {err}")))?;
            evict_oldest_u64_rows(&mut table, MAX_PERSISTED_HISTORY_ROWS)?;
            write_meta_next_id(&mut meta, NEXT_HISTORY_ID_KEY, next_id.saturating_add(1))?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit history write: {err}"))
        })?;
        Ok(safe)
    }

    /// Removes a persisted history entry by [`HistoryEntryId`]. Returns `true` if removed.
    pub fn remove_history_entry(&self, id: HistoryEntryId) -> Result<bool, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin history remove: {err}"))
        })?;
        let removed = {
            let mut table = write_txn.open_table(HISTORY_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open history table: {err}"))
            })?;
            table
                .remove(id.0)
                .map_err(|err| CoreError::ConfigError(format!("failed to remove history: {err}")))?
                .is_some()
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit history remove: {err}"))
        })?;
        Ok(removed)
    }

    /// Clears all persisted browsing history rows from `profile.redb`.
    pub fn clear_history(&self) -> Result<usize, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin history clear: {err}"))
        })?;
        let removed = {
            let mut table = write_txn.open_table(HISTORY_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open history table: {err}"))
            })?;
            let count = usize::try_from(table.len().map_err(|err| {
                CoreError::ConfigError(format!("failed to count history rows: {err}"))
            })?)
            .unwrap_or(usize::MAX);
            table.retain(|_, _| false).map_err(|err| {
                CoreError::ConfigError(format!("failed to clear history rows: {err}"))
            })?;
            count
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit history clear: {err}"))
        })?;
        Ok(removed)
    }

    /// Returns all persisted history entries ordered most-recent first.
    pub fn list_history(&self) -> Result<Vec<BrowsingHistoryEntry>, CoreError> {
        let mut rows = self.load_snapshot()?.history;
        rows.reverse();
        Ok(rows)
    }

    /// Persists a validated, sanitized [`DownloadItem`] by ID and updates `next_download_id`.
    pub fn put_download_item(&self, item: &DownloadItem) -> Result<DownloadItem, CoreError> {
        let safe = sanitize_download_item(item, &self.navigation_policy)?;
        let encoded = encode_bounded_json(&safe, "download item")?;
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin download write: {err}"))
        })?;
        {
            let mut table = write_txn.open_table(DOWNLOADS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open downloads table: {err}"))
            })?;
            table.insert(safe.id.0, encoded.as_str()).map_err(|err| {
                CoreError::ConfigError(format!("failed to write download: {err}"))
            })?;
            evict_oldest_u64_rows(&mut table, MAX_PERSISTED_DOWNLOAD_ROWS)?;

            let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;
            let current_next = read_meta_next_id(&meta, NEXT_DOWNLOAD_ID_KEY)?;
            write_meta_next_id(
                &mut meta,
                NEXT_DOWNLOAD_ID_KEY,
                current_next.max(safe.id.0.saturating_add(1)),
            )?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit download write: {err}"))
        })?;
        Ok(safe)
    }

    /// Registers a new download directly in `profile.redb` within a single atomic write
    /// transaction.
    pub fn register_download(
        &self,
        url: impl Into<String>,
        filename: impl Into<String>,
        mime_type: Option<String>,
    ) -> Result<DownloadItem, CoreError> {
        let now = current_utc_timestamp_ms();
        let mut safe = sanitize_download_item(
            &DownloadItem {
                id: DownloadId(0),
                url: url.into(),
                filename: filename.into(),
                mime_type,
                state: DownloadState::Pending,
                started_at_ms: now,
                updated_at_ms: now,
            },
            &self.navigation_policy,
        )?;

        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin download write: {err}"))
        })?;
        {
            let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;
            let next_id = read_meta_next_id(&meta, NEXT_DOWNLOAD_ID_KEY)?;
            safe.id = DownloadId(next_id);
            let encoded = encode_bounded_json(&safe, "download item")?;

            let mut table = write_txn.open_table(DOWNLOADS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open downloads table: {err}"))
            })?;
            table.insert(next_id, encoded.as_str()).map_err(|err| {
                CoreError::ConfigError(format!("failed to write download: {err}"))
            })?;
            evict_oldest_u64_rows(&mut table, MAX_PERSISTED_DOWNLOAD_ROWS)?;
            write_meta_next_id(&mut meta, NEXT_DOWNLOAD_ID_KEY, next_id.saturating_add(1))?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit download write: {err}"))
        })?;
        Ok(safe)
    }

    /// Removes a persisted download item by [`DownloadId`]. Returns `true` if removed.
    pub fn remove_download(&self, id: DownloadId) -> Result<bool, CoreError> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin download remove: {err}"))
        })?;
        let removed = {
            let mut table = write_txn.open_table(DOWNLOADS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open downloads table: {err}"))
            })?;
            table
                .remove(id.0)
                .map_err(|err| CoreError::ConfigError(format!("failed to remove download: {err}")))?
                .is_some()
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit download remove: {err}"))
        })?;
        Ok(removed)
    }

    /// Returns all persisted download items ordered most-recent first.
    pub fn list_downloads(&self) -> Result<Vec<DownloadItem>, CoreError> {
        let mut rows = self.load_snapshot()?.downloads;
        rows.reverse();
        Ok(rows)
    }
}

fn read_table_rows<T: serde::de::DeserializeOwned>(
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

#[cfg(test)]
#[path = "profile_store_tests.rs"]
mod tests;
