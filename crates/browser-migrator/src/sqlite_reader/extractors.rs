use std::collections::HashMap;
use std::collections::hash_map::Entry;

use browser_core::config::validate_safe_url;
use browser_core::redact_url_query_secrets;
use sqlparser::ast::Statement;
use sqlparser::dialect::SQLiteDialect;
use sqlparser::parser::Parser;

use crate::bookmark_budget::ExtractedBookmarkBudget;
use crate::portable::{MigrationError, PortableBookmark, PortableHistoryEntry};

use super::SqliteReader;
use super::types::SqliteValue;

/// Maximum byte length of a `sqlite_schema` DDL statement passed to `sqlparser`.
const MAX_SCHEMA_DDL_BYTES: usize = 64 * 1024;

impl<'a> SqliteReader<'a> {
    /// Extracts validated [`PortableHistoryEntry`] records from a Chromium `History`
    /// SQLite database (`urls` table).
    pub fn extract_chromium_history(&self) -> Result<Vec<PortableHistoryEntry>, MigrationError> {
        let schema = self.find_table_schema("urls")?;
        let col_map = parse_create_table_columns(schema.sql.as_deref());
        let url_idx = col_map.get("url").copied().unwrap_or(1);
        let title_idx = col_map.get("title").copied().unwrap_or(2);
        let visits_idx = col_map.get("visit_count").copied().unwrap_or(3);

        let rows = self.read_table_rows_by_rootpage(schema.rootpage)?;
        let mut entries = Vec::with_capacity(rows.len());

        for (index, row) in rows.iter().enumerate() {
            let Some(url) = row.values.get(url_idx).and_then(SqliteValue::as_text) else {
                continue;
            };
            validate_safe_url(url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed Chromium history URL at row {index}: {err}"
                ))
            })?;

            let title = row
                .values
                .get(title_idx)
                .and_then(SqliteValue::as_text)
                .unwrap_or_default()
                .to_owned();
            let visit_count = row
                .values
                .get(visits_idx)
                .and_then(SqliteValue::as_int)
                .map(|v| u64::try_from(v.max(0)).unwrap_or(0))
                .unwrap_or(0);

            entries.push(PortableHistoryEntry {
                url: redact_url_query_secrets(url),
                title,
                visit_count,
            });
        }

        Ok(entries)
    }

    /// Extracts validated [`PortableHistoryEntry`] records from a Gecko/Firefox
    /// `places.sqlite` database (`moz_places` table).
    pub fn extract_gecko_history(&self) -> Result<Vec<PortableHistoryEntry>, MigrationError> {
        let schema = self.find_table_schema("moz_places")?;
        let col_map = parse_create_table_columns(schema.sql.as_deref());
        let url_idx = col_map.get("url").copied().unwrap_or(1);
        let title_idx = col_map.get("title").copied().unwrap_or(2);
        let visits_idx = col_map.get("visit_count").copied().unwrap_or(4);

        let rows = self.read_table_rows_by_rootpage(schema.rootpage)?;
        let mut entries = Vec::with_capacity(rows.len());

        for (index, row) in rows.iter().enumerate() {
            let Some(url) = row.values.get(url_idx).and_then(SqliteValue::as_text) else {
                continue;
            };
            validate_safe_url(url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed Gecko history URL at row {index}: {err}"
                ))
            })?;

            let title = row
                .values
                .get(title_idx)
                .and_then(SqliteValue::as_text)
                .unwrap_or_default()
                .to_owned();
            let visit_count = row
                .values
                .get(visits_idx)
                .and_then(SqliteValue::as_int)
                .map(|v| u64::try_from(v.max(0)).unwrap_or(0))
                .unwrap_or(0);

            entries.push(PortableHistoryEntry {
                url: redact_url_query_secrets(url),
                title,
                visit_count,
            });
        }

        Ok(entries)
    }

    /// Extracts validated [`PortableBookmark`] records from a Gecko/Firefox
    /// `places.sqlite` database by joining `moz_bookmarks` with `moz_places`.
    pub fn extract_gecko_bookmarks(&self) -> Result<Vec<PortableBookmark>, MigrationError> {
        let places_schema = self.find_table_schema("moz_places")?;
        let places_cols = parse_create_table_columns(places_schema.sql.as_deref());
        let place_id_idx = places_cols.get("id").copied().unwrap_or(0);
        let place_url_idx = places_cols.get("url").copied().unwrap_or(1);
        let place_title_idx = places_cols.get("title").copied().unwrap_or(2);

        let place_rows = self.read_table_rows_by_rootpage(places_schema.rootpage)?;
        let mut places_by_id: HashMap<i64, (String, String)> =
            HashMap::with_capacity(place_rows.len());
        for row in place_rows {
            let place_id = row
                .values
                .get(place_id_idx)
                .and_then(SqliteValue::as_int)
                .unwrap_or(row.rowid);
            if let Some(url) = row.values.get(place_url_idx).and_then(SqliteValue::as_text) {
                let title = row
                    .values
                    .get(place_title_idx)
                    .and_then(SqliteValue::as_text)
                    .unwrap_or_default()
                    .to_owned();
                places_by_id.insert(place_id, (url.to_owned(), title));
            }
        }

        let bm_schema = self.find_table_schema("moz_bookmarks")?;
        let bm_cols = parse_create_table_columns(bm_schema.sql.as_deref());
        let bm_id_idx = bm_cols.get("id").copied().unwrap_or(0);
        let bm_type_idx = bm_cols.get("type").copied().unwrap_or(1);
        let bm_fk_idx = bm_cols.get("fk").copied().unwrap_or(2);
        let bm_parent_idx = bm_cols.get("parent").copied().unwrap_or(3);
        let bm_title_idx = bm_cols.get("title").copied().unwrap_or(5);

        let bm_rows = self.read_table_rows_by_rootpage(bm_schema.rootpage)?;

        // First pass: map folder IDs (type == 2) to their titles.
        let mut folders: HashMap<i64, String> = HashMap::new();
        for row in &bm_rows {
            let item_type = row
                .values
                .get(bm_type_idx)
                .and_then(SqliteValue::as_int)
                .unwrap_or(0);
            if item_type == 2 {
                let folder_id = row
                    .values
                    .get(bm_id_idx)
                    .and_then(SqliteValue::as_int)
                    .unwrap_or(row.rowid);
                if let Some(title) = row.values.get(bm_title_idx).and_then(SqliteValue::as_text)
                    && !title.is_empty()
                {
                    folders.insert(folder_id, title.to_owned());
                }
            }
        }

        // Second pass: resolve bookmark entries (type == 1) against moz_places.
        let mut bookmarks = Vec::new();
        let mut budget = ExtractedBookmarkBudget::new();
        let mut redacted_urls: HashMap<i64, String> = HashMap::new();
        for (index, row) in bm_rows.iter().enumerate() {
            let item_type = row
                .values
                .get(bm_type_idx)
                .and_then(SqliteValue::as_int)
                .unwrap_or(0);
            if item_type != 1 {
                continue;
            }
            let Some(fk) = row.values.get(bm_fk_idx).and_then(SqliteValue::as_int) else {
                continue;
            };
            let Some((url, place_title)) = places_by_id.get(&fk) else {
                continue;
            };

            let safe_url = match redacted_urls.entry(fk) {
                Entry::Occupied(entry) => entry.into_mut().as_str(),
                Entry::Vacant(entry) => {
                    validate_safe_url(url).map_err(|err| {
                        MigrationError::Validation(format!(
                            "disallowed Gecko bookmark URL at row {index}: {err}"
                        ))
                    })?;
                    entry.insert(redact_url_query_secrets(url)).as_str()
                }
            };

            let title_str = row
                .values
                .get(bm_title_idx)
                .and_then(SqliteValue::as_text)
                .filter(|t| !t.is_empty())
                .unwrap_or(place_title.as_str());

            let folder_str = row
                .values
                .get(bm_parent_idx)
                .and_then(SqliteValue::as_int)
                .and_then(|parent_id| folders.get(&parent_id).map(String::as_str));

            budget.reserve(
                "Gecko bookmarks",
                title_str.len(),
                safe_url.len(),
                folder_str.map_or(0, str::len),
            )?;

            bookmarks.push(PortableBookmark {
                title: title_str.to_owned(),
                url: safe_url.to_owned(),
                folder: folder_str.map(str::to_owned),
            });
        }

        Ok(bookmarks)
    }

    /// Extracts validated [`PortableHistoryEntry`] records from a WebKit/Safari
    /// `History.db` database (`history_items` table, optionally joined with
    /// `history_visits` for page titles).
    pub fn extract_webkit_history(&self) -> Result<Vec<PortableHistoryEntry>, MigrationError> {
        let items_schema = self.find_table_schema("history_items")?;
        let items_cols = parse_create_table_columns(items_schema.sql.as_deref());
        let id_idx = items_cols.get("id").copied().unwrap_or(0);
        let url_idx = items_cols.get("url").copied().unwrap_or(1);
        let visits_idx = items_cols.get("visit_count").copied().unwrap_or(3);
        let direct_title_idx = items_cols.get("title").copied();

        // Optionally collect titles from history_visits if present.
        let mut visit_titles: HashMap<i64, String> = HashMap::new();
        if let Ok(visits_schema) = self.find_table_schema("history_visits") {
            let v_cols = parse_create_table_columns(visits_schema.sql.as_deref());
            let v_item_idx = v_cols.get("history_item").copied().unwrap_or(1);
            let v_title_idx = v_cols.get("title").copied().unwrap_or(3);
            if let Ok(visit_rows) = self.read_table_rows_by_rootpage(visits_schema.rootpage) {
                for v_row in visit_rows {
                    if let (Some(item_id), Some(title)) = (
                        v_row.values.get(v_item_idx).and_then(SqliteValue::as_int),
                        v_row.values.get(v_title_idx).and_then(SqliteValue::as_text),
                    ) && !title.is_empty()
                    {
                        visit_titles.insert(item_id, title.to_owned());
                    }
                }
            }
        }

        let rows = self.read_table_rows_by_rootpage(items_schema.rootpage)?;
        let mut entries = Vec::with_capacity(rows.len());

        for (index, row) in rows.iter().enumerate() {
            let Some(url) = row.values.get(url_idx).and_then(SqliteValue::as_text) else {
                continue;
            };
            validate_safe_url(url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed WebKit history URL at row {index}: {err}"
                ))
            })?;

            let item_id = row
                .values
                .get(id_idx)
                .and_then(SqliteValue::as_int)
                .unwrap_or(row.rowid);

            let title = direct_title_idx
                .and_then(|idx| row.values.get(idx))
                .and_then(SqliteValue::as_text)
                .filter(|t| !t.is_empty())
                .map(str::to_owned)
                .or_else(|| visit_titles.remove(&item_id))
                .unwrap_or_default();

            let visit_count = row
                .values
                .get(visits_idx)
                .and_then(SqliteValue::as_int)
                .map(|v| u64::try_from(v.max(0)).unwrap_or(0))
                .unwrap_or(0);

            entries.push(PortableHistoryEntry {
                url: redact_url_query_secrets(url),
                title,
                visit_count,
            });
        }

        Ok(entries)
    }
}

/// Parses column names (lowercased) to 0-based indices from a `CREATE TABLE ... (...)` SQL string
/// using Pure-Rust `sqlparser` with [`SQLiteDialect`].
pub(super) fn parse_create_table_columns(sql: Option<&str>) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    let Some(sql) = sql else {
        return map;
    };
    if sql.len() > MAX_SCHEMA_DDL_BYTES {
        return map;
    }
    let dialect = SQLiteDialect {};
    let Ok(statements) = Parser::parse_sql(&dialect, sql) else {
        return map;
    };
    for stmt in statements {
        if let Statement::CreateTable(create_table) = stmt {
            for (idx, col) in create_table.columns.iter().enumerate() {
                map.insert(col.name.value.to_ascii_lowercase(), idx);
            }
            break;
        }
    }
    map
}
