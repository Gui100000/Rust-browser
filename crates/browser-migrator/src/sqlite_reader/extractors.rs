use std::collections::HashMap;

use browser_core::config::validate_safe_url;

use crate::portable::{MigrationError, PortableBookmark, PortableHistoryEntry};

use super::SqliteReader;
use super::types::SqliteValue;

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
                url: url.to_owned(),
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
                url: url.to_owned(),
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

            validate_safe_url(url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed Gecko bookmark URL at row {index}: {err}"
                ))
            })?;

            let title = row
                .values
                .get(bm_title_idx)
                .and_then(SqliteValue::as_text)
                .filter(|t| !t.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| place_title.clone());

            let folder = row
                .values
                .get(bm_parent_idx)
                .and_then(SqliteValue::as_int)
                .and_then(|parent_id| folders.get(&parent_id).cloned());

            bookmarks.push(PortableBookmark {
                title,
                url: url.clone(),
                folder,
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
                url: url.to_owned(),
                title,
                visit_count,
            });
        }

        Ok(entries)
    }
}

/// Parses column names (lowercased) to 0-based indices from a `CREATE TABLE ... (...)` SQL string.
pub(super) fn parse_create_table_columns(sql: Option<&str>) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    let Some(sql) = sql else {
        return map;
    };
    let Some(open_paren) = sql.find('(') else {
        return map;
    };
    let Some(close_paren) = sql.rfind(')') else {
        return map;
    };
    if close_paren <= open_paren {
        return map;
    }

    let body = &sql[open_paren + 1..close_paren];
    let mut col_idx = 0usize;
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut start = 0usize;

    let bytes = body.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'(' if !in_single && !in_double => depth += 1,
            b')' if !in_single && !in_double => depth = depth.saturating_sub(1),
            b',' if depth == 0 && !in_single && !in_double => {
                if let Some(name) = extract_column_name(&body[start..i]) {
                    map.insert(name, col_idx);
                    col_idx += 1;
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < body.len()
        && let Some(name) = extract_column_name(&body[start..])
    {
        map.insert(name, col_idx);
    }
    map
}

fn extract_column_name(segment: &str) -> Option<String> {
    let trimmed = segment.trim();
    if trimmed.is_empty() {
        return None;
    }
    let first_token = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next()?
    } else if let Some(rest) = trimmed.strip_prefix('`') {
        rest.split('`').next()?
    } else if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        trimmed.split_whitespace().next()?
    };
    let lower = first_token.to_ascii_lowercase();
    // Skip table-level constraints.
    if matches!(
        lower.as_str(),
        "constraint" | "primary" | "unique" | "check" | "foreign"
    ) {
        return None;
    }
    Some(lower)
}
