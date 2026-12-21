//! Bookmark, browsing history, download, and atomic browsing-data erasure operations for
//! [`RedbProfileStore`].

use std::sync::PoisonError;

use redb::{ReadableTable, ReadableTableMetadata};

use crate::audit::{current_utc_timestamp_ms, redact_sensitive_text};
use crate::browsing::{
    BookmarkEntry, BookmarkId, BrowsingHistoryEntry, DownloadId, DownloadItem, DownloadState,
    HistoryEntryId, redact_url_query_secrets, sanitize_download_filename,
};
use crate::error::CoreError;
use crate::persistence::MAX_PERSISTED_JSON_BYTES;
use crate::tab::TabId;
use crate::url_policy::NavigationPolicy;

use super::{
    BOOKMARKS_TABLE, COOKIE_VAULT_KEY_PREFIX, DOWNLOADS_TABLE, HISTORY_TABLE,
    MAX_PERSISTED_BOOKMARK_ROWS, MAX_PERSISTED_DOWNLOAD_ROWS, MAX_PERSISTED_HISTORY_ROWS,
    NEXT_BOOKMARK_ID_KEY, NEXT_DOWNLOAD_ID_KEY, NEXT_HISTORY_ID_KEY, OAUTH_VAULT_TABLE,
    PROFILE_META_TABLE, RedbProfileStore, encode_bounded_json, evict_oldest_u64_rows,
    read_meta_next_id, write_meta_next_id,
};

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

impl RedbProfileStore {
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
            write_meta_next_id(&mut meta, NEXT_BOOKMARK_ID_KEY, safe.id.0)?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit bookmark write: {err}"))
        })?;
        Ok(safe)
    }

    /// Adds or updates a bookmark atomically inside a single `redb` write transaction.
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
        let final_entry = {
            let mut table = write_txn.open_table(BOOKMARKS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open bookmarks table: {err}"))
            })?;
            let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;

            let mut existing_match: Option<BookmarkEntry> = None;
            {
                let iter = table.iter().map_err(|err| {
                    CoreError::ConfigError(format!("failed to scan bookmarks table: {err}"))
                })?;
                for row in iter {
                    let (_, raw_value) = row.map_err(|err| {
                        CoreError::ConfigError(format!("failed to read bookmark row: {err}"))
                    })?;
                    let raw_str = raw_value.value();
                    if raw_str.len() > MAX_PERSISTED_JSON_BYTES {
                        return Err(CoreError::ConfigError(format!(
                            "persisted bookmark row exceeds maximum allowed size of {MAX_PERSISTED_JSON_BYTES} bytes"
                        )));
                    }
                    let parsed: BookmarkEntry = serde_json::from_str(raw_str).map_err(|err| {
                        CoreError::ConfigError(format!("corrupted persisted bookmark row: {err}"))
                    })?;
                    if parsed.url == candidate.url {
                        existing_match = Some(parsed);
                        break;
                    }
                }
            }

            let entry = if let Some(mut existing) = existing_match {
                existing.title = candidate.title;
                existing.folder = candidate.folder;
                existing.updated_at_ms = now;
                existing
            } else {
                let next_id = read_meta_next_id(&meta, NEXT_BOOKMARK_ID_KEY)?;
                BookmarkEntry {
                    id: BookmarkId(next_id),
                    ..candidate
                }
            };

            let encoded = encode_bounded_json(&entry, "bookmark")?;
            table.insert(entry.id.0, encoded.as_str()).map_err(|err| {
                CoreError::ConfigError(format!("failed to write bookmark: {err}"))
            })?;
            evict_oldest_u64_rows(&mut table, MAX_PERSISTED_BOOKMARK_ROWS)?;
            write_meta_next_id(&mut meta, NEXT_BOOKMARK_ID_KEY, entry.id.0)?;
            entry
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit bookmark upsert: {err}"))
        })?;
        Ok(final_entry)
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
            write_meta_next_id(&mut meta, NEXT_HISTORY_ID_KEY, safe.id.0)?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit history write: {err}"))
        })?;
        Ok(safe)
    }

    /// Records a new browsing history visit atomically inside a single `redb` write transaction.
    pub fn record_history_visit(
        &self,
        url: impl Into<String>,
        title: impl Into<String>,
        tab_id: Option<TabId>,
    ) -> Result<BrowsingHistoryEntry, CoreError> {
        let candidate = sanitize_history_entry(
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
        let final_entry = {
            let mut table = write_txn.open_table(HISTORY_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open history table: {err}"))
            })?;
            let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;
            let next_id = read_meta_next_id(&meta, NEXT_HISTORY_ID_KEY)?;
            let entry = BrowsingHistoryEntry {
                id: HistoryEntryId(next_id),
                ..candidate
            };
            let encoded = encode_bounded_json(&entry, "history entry")?;
            table
                .insert(entry.id.0, encoded.as_str())
                .map_err(|err| CoreError::ConfigError(format!("failed to write history: {err}")))?;
            evict_oldest_u64_rows(&mut table, MAX_PERSISTED_HISTORY_ROWS)?;
            write_meta_next_id(&mut meta, NEXT_HISTORY_ID_KEY, entry.id.0)?;
            entry
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit history write: {err}"))
        })?;
        Ok(final_entry)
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
        let (removed, _) = self.clear_browsing_data_atomic(true, false)?;
        Ok(removed)
    }

    /// Atomically clears persisted browsing history rows and/or encrypted OAuth cookie rows
    /// (`cookie:*` keys in `profile_oauth_vault`) inside a single `redb` write transaction.
    ///
    /// Returns `(history_rows_removed, encrypted_cookie_rows_removed)`.
    pub fn clear_browsing_data_atomic(
        &self,
        clear_history: bool,
        clear_oauth_cookies: bool,
    ) -> Result<(usize, usize), CoreError> {
        if !clear_history && !clear_oauth_cookies {
            return Ok((0, 0));
        }
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!("failed to begin atomic browsing data clear: {err}"))
        })?;
        let (history_removed, cookies_removed) = {
            let h_count = if clear_history {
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
            } else {
                0
            };

            let c_count = if clear_oauth_cookies {
                let mut table = write_txn.open_table(OAUTH_VAULT_TABLE).map_err(|err| {
                    CoreError::ConfigError(format!("failed to open OAuth vault table: {err}"))
                })?;
                let before_len = table.len().map_err(|err| {
                    CoreError::ConfigError(format!("failed to count OAuth vault rows: {err}"))
                })?;
                table
                    .retain(|key, _| !key.starts_with(COOKIE_VAULT_KEY_PREFIX))
                    .map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to clear encrypted cookie vault rows: {err}"
                        ))
                    })?;
                let after_len = table.len().map_err(|err| {
                    CoreError::ConfigError(format!(
                        "failed to count remaining OAuth vault rows: {err}"
                    ))
                })?;
                usize::try_from(before_len.saturating_sub(after_len)).unwrap_or(usize::MAX)
            } else {
                0
            };
            (h_count, c_count)
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to commit atomic browsing data clear: {err}"
            ))
        })?;
        Ok((history_removed, cookies_removed))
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
            write_meta_next_id(&mut meta, NEXT_DOWNLOAD_ID_KEY, safe.id.0)?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit download write: {err}"))
        })?;
        Ok(safe)
    }

    /// Registers a new download atomically inside a single `redb` write transaction.
    pub fn register_download(
        &self,
        url: impl Into<String>,
        filename: impl Into<String>,
        mime_type: Option<String>,
    ) -> Result<DownloadItem, CoreError> {
        let now = current_utc_timestamp_ms();
        let candidate = sanitize_download_item(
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
        let final_item = {
            let mut table = write_txn.open_table(DOWNLOADS_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open downloads table: {err}"))
            })?;
            let mut meta = write_txn.open_table(PROFILE_META_TABLE).map_err(|err| {
                CoreError::ConfigError(format!("failed to open profile meta table: {err}"))
            })?;
            let next_id = read_meta_next_id(&meta, NEXT_DOWNLOAD_ID_KEY)?;
            let item = DownloadItem {
                id: DownloadId(next_id),
                ..candidate
            };
            let encoded = encode_bounded_json(&item, "download item")?;
            table.insert(item.id.0, encoded.as_str()).map_err(|err| {
                CoreError::ConfigError(format!("failed to write download: {err}"))
            })?;
            evict_oldest_u64_rows(&mut table, MAX_PERSISTED_DOWNLOAD_ROWS)?;
            write_meta_next_id(&mut meta, NEXT_DOWNLOAD_ID_KEY, item.id.0)?;
            item
        };
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!("failed to commit download write: {err}"))
        })?;
        Ok(final_item)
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
