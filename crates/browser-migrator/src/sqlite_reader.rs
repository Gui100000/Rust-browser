//! 100% Pure-Rust, zero-dependency, read-only SQLite 3 B-tree page and record parser.
//!
//! This module parses SQLite 3 database byte slices (`&[u8]`) directly using only the
//! Rust standard library (`#![forbid(unsafe_code)]`, zero C/C++ bindings, zero external
//! database crates). It is available on all targets, including `--no-default-features`
//! mobile builds (Android/iOS/Tablet).
//!
//! Supported SQLite 3 structures:
//! - 100-byte database header (`"SQLite format 3\0"`, page size including `1 => 65536`,
//!   reserved bytes, page count, UTF-8 / UTF-16LE / UTF-16BE text encodings).
//! - Varints (1..=9 bytes), serial types (`0..=9`, `>= 12`), and record payloads.
//! - Table B-tree interior (`0x05`) and leaf (`0x0D`) pages with depth & cycle caps.
//! - Overflow page chains with visited-page cycle detection and page count caps.
//! - `sqlite_schema` / `sqlite_master` table catalog inspection on page 1.
//! - High-level validated extractors for Chromium (`urls`), Gecko (`moz_places`,
//!   `moz_bookmarks`), and WebKit (`history_items`, `history_visits`) tables.

use std::collections::{HashMap, HashSet};
use std::fmt;

use browser_core::config::validate_safe_url;

use crate::portable::{MigrationError, PortableBookmark, PortableHistoryEntry};

/// SQLite 3 file format header magic string (`"SQLite format 3\0"`).
pub const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Byte length of the SQLite 3 database file header.
pub const SQLITE_HEADER_LEN: usize = 100;

/// Maximum accepted SQLite database buffer size (64 MiB).
pub const MAX_SQLITE_DB_BYTES: usize = 64 * 1024 * 1024;

/// Maximum permitted B-tree traversal depth to prevent stack exhaustion or hostile trees.
pub const MAX_BTREE_DEPTH: usize = 64;

/// Maximum permitted overflow pages in a single cell payload chain.
pub const MAX_OVERFLOW_PAGES: usize = 4_096;

/// Maximum permitted single record payload size (16 MiB).
pub const MAX_RECORD_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Maximum permitted rows extracted from a single table scan.
pub const MAX_TABLE_ROWS: usize = 1_000_000;

const PAGE_TYPE_INTERIOR_TABLE: u8 = 0x05;
const PAGE_TYPE_LEAF_TABLE: u8 = 0x0D;
const MIN_USABLE_PAGE_SIZE: usize = 480;

/// Text encoding declared in the SQLite 3 database header (bytes 56..60).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    /// UTF-8 text encoding (`1`).
    Utf8,
    /// Little-endian UTF-16 text encoding (`2`).
    Utf16Le,
    /// Big-endian UTF-16 text encoding (`3`).
    Utf16Be,
}

/// Parsed 100-byte SQLite 3 database file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqliteHeader {
    /// Database page size in bytes (`512..=65536`, power of two).
    pub page_size: usize,
    /// File format write version (`1` = legacy rollback journal, `2` = WAL).
    pub write_version: u8,
    /// File format read version (`1` = legacy rollback journal, `2` = WAL).
    pub read_version: u8,
    /// Bytes of unused reserved space at the end of each page.
    pub reserved_bytes: usize,
    /// Usable bytes per page (`page_size - reserved_bytes`).
    pub usable_size: usize,
    /// Total number of pages in the database.
    pub page_count: u32,
    /// Text encoding used for `TEXT` column payloads.
    pub text_encoding: TextEncoding,
}

/// A single decoded SQLite record column value.
///
/// Implements a redacted [`fmt::Debug`] representation so [`SqliteValue::Text`] and
/// [`SqliteValue::Blob`] payloads (such as URLs, titles, or credentials) are never
/// leaked into debug logs.
#[derive(Clone, PartialEq)]
pub enum SqliteValue {
    /// SQL `NULL` value.
    Null,
    /// Signed 64-bit integer value.
    Int(i64),
    /// IEEE 754 64-bit floating-point value.
    Float(f64),
    /// Binary large object (`BLOB`) payload.
    Blob(Vec<u8>),
    /// Decoded UTF-8 string (`TEXT`) payload.
    Text(String),
}

impl SqliteValue {
    /// Returns the underlying string slice if this value is [`SqliteValue::Text`].
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the underlying integer if this value is [`SqliteValue::Int`].
    #[must_use]
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }
}

impl fmt::Debug for SqliteValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("Null"),
            Self::Int(v) => f.debug_tuple("Int").field(v).finish(),
            Self::Float(v) => f.debug_tuple("Float").field(v).finish(),
            Self::Blob(bytes) => write!(f, "Blob([REDACTED; {} bytes])", bytes.len()),
            Self::Text(_) => f.write_str("Text(\"[REDACTED]\")"),
        }
    }
}

/// A decoded row from a SQLite table B-tree leaf cell.
///
/// Implements a redacted [`fmt::Debug`] representation so column values are never
/// printed verbatim in logs.
#[derive(Clone, PartialEq)]
pub struct SqliteRow {
    /// 64-bit signed B-tree `rowid` key for this row.
    pub rowid: i64,
    /// Decoded column values in table definition order.
    pub values: Vec<SqliteValue>,
}

impl fmt::Debug for SqliteRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteRow")
            .field("rowid", &self.rowid)
            .field("column_count", &self.values.len())
            .finish_non_exhaustive()
    }
}

/// An entry from the `sqlite_schema` (formerly `sqlite_master`) catalog on page 1.
#[derive(Clone, PartialEq, Eq)]
pub struct SqliteSchemaEntry {
    /// Schema object type (e.g., `"table"`, `"index"`, `"view"`, `"trigger"`).
    pub entry_type: String,
    /// Name of the schema object.
    pub name: String,
    /// Associated table name.
    pub table_name: String,
    /// 1-indexed root page number for the object's B-tree (`0` for views/triggers).
    pub rootpage: u32,
    /// Optional `CREATE ...` SQL definition statement.
    pub sql: Option<String>,
}

impl fmt::Debug for SqliteSchemaEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteSchemaEntry")
            .field("entry_type", &self.entry_type)
            .field("name", &self.name)
            .field("table_name", &self.table_name)
            .field("rootpage", &self.rootpage)
            .field("has_sql", &self.sql.is_some())
            .finish()
    }
}

/// Read-only Pure-Rust SQLite 3 database reader operating over an in-memory byte slice.
///
/// # Examples
///
/// ```
/// use browser_migrator::{MigrationError, SqliteReader};
///
/// // Non-SQLite bytes are rejected cleanly without panicking.
/// let err = SqliteReader::open_bytes(b"not a sqlite database").unwrap_err();
/// assert!(matches!(err, MigrationError::UnsupportedFormat(_)));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct SqliteReader<'a> {
    bytes: &'a [u8],
    header: SqliteHeader,
}

impl<'a> SqliteReader<'a> {
    /// Validates and opens a SQLite 3 database from an in-memory byte slice.
    ///
    /// Enforces [`MAX_SQLITE_DB_BYTES`] and validates the 100-byte SQLite 3 file
    /// header before returning a reader.
    pub fn open_bytes(bytes: &'a [u8]) -> Result<Self, MigrationError> {
        if bytes.len() > MAX_SQLITE_DB_BYTES {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes: bytes.len(),
                max_bytes: MAX_SQLITE_DB_BYTES,
            });
        }

        if bytes.len() < SQLITE_HEADER_LEN {
            return Err(MigrationError::UnsupportedFormat(
                "input is shorter than the 100-byte SQLite 3 header".to_owned(),
            ));
        }

        if &bytes[0..16] != SQLITE_HEADER_MAGIC {
            return Err(MigrationError::UnsupportedFormat(
                "missing SQLite format 3 header magic (file may be encrypted or not SQLite 3)"
                    .to_owned(),
            ));
        }

        let raw_page_size = u16::from_be_bytes([bytes[16], bytes[17]]);
        let page_size: usize = if raw_page_size == 1 {
            65_536
        } else {
            let ps = usize::from(raw_page_size);
            if !(512..=32_768).contains(&ps) || !ps.is_power_of_two() {
                return Err(MigrationError::Validation(format!(
                    "invalid SQLite page size: {ps}"
                )));
            }
            ps
        };

        let write_version = bytes[18];
        let read_version = bytes[19];
        if read_version > 2 || write_version > 2 {
            return Err(MigrationError::UnsupportedFormat(format!(
                "unsupported SQLite format version (read={read_version}, write={write_version})"
            )));
        }

        let reserved_bytes = usize::from(bytes[20]);
        let usable_size = page_size.checked_sub(reserved_bytes).ok_or_else(|| {
            MigrationError::Validation("SQLite reserved_bytes exceeds page_size".to_owned())
        })?;
        if usable_size < MIN_USABLE_PAGE_SIZE {
            return Err(MigrationError::Validation(format!(
                "SQLite usable page size {usable_size} is below minimum {MIN_USABLE_PAGE_SIZE}"
            )));
        }

        if bytes.len() < page_size {
            return Err(MigrationError::Validation(format!(
                "SQLite database buffer ({} bytes) is smaller than one page ({page_size} bytes)",
                bytes.len()
            )));
        }

        let header_page_count = u32::from_be_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let actual_pages = u32::try_from(bytes.len() / page_size).unwrap_or(u32::MAX);
        let page_count = if header_page_count == 0 {
            actual_pages
        } else if header_page_count > actual_pages {
            return Err(MigrationError::Validation(format!(
                "SQLite header declares {header_page_count} pages but buffer only holds {actual_pages}"
            )));
        } else {
            header_page_count
        };

        let raw_encoding = u32::from_be_bytes([bytes[56], bytes[57], bytes[58], bytes[59]]);
        let text_encoding = match raw_encoding {
            1 => TextEncoding::Utf8,
            2 => TextEncoding::Utf16Le,
            3 => TextEncoding::Utf16Be,
            other => {
                return Err(MigrationError::UnsupportedFormat(format!(
                    "unsupported SQLite text encoding: {other}"
                )));
            }
        };

        Ok(Self {
            bytes,
            header: SqliteHeader {
                page_size,
                write_version,
                read_version,
                reserved_bytes,
                usable_size,
                page_count,
                text_encoding,
            },
        })
    }

    /// Returns the parsed 100-byte SQLite database header.
    #[must_use]
    pub fn header(&self) -> &SqliteHeader {
        &self.header
    }

    /// Reads the `sqlite_schema` (formerly `sqlite_master`) catalog rooted on page 1
    /// and returns all schema entries.
    pub fn list_tables(&self) -> Result<Vec<SqliteSchemaEntry>, MigrationError> {
        let rows = self.read_table_rows_by_rootpage(1)?;
        let mut entries = Vec::with_capacity(rows.len());

        for row in rows {
            if row.values.len() < 4 {
                return Err(MigrationError::Validation(
                    "sqlite_schema row has fewer than 4 columns".to_owned(),
                ));
            }
            let entry_type = row.values[0].as_text().unwrap_or_default().to_owned();
            let name = row.values[1].as_text().unwrap_or_default().to_owned();
            let table_name = row.values[2].as_text().unwrap_or_default().to_owned();
            let rootpage_i64 = row.values[3].as_int().unwrap_or(0);
            let rootpage = u32::try_from(rootpage_i64).map_err(|_| {
                MigrationError::Validation(format!(
                    "invalid negative or overflowing rootpage in sqlite_schema: {rootpage_i64}"
                ))
            })?;
            let sql = row.values.get(4).and_then(|v| v.as_text()).map(str::to_owned);

            entries.push(SqliteSchemaEntry {
                entry_type,
                name,
                table_name,
                rootpage,
                sql,
            });
        }

        Ok(entries)
    }

    /// Reads all rows from the named table by looking up its root page in `sqlite_schema`.
    ///
    /// Table name matching is ASCII case-insensitive, matching SQLite semantics.
    pub fn read_table_rows(&self, table_name: &str) -> Result<Vec<SqliteRow>, MigrationError> {
        let entry = self.find_table_schema(table_name)?;
        if entry.rootpage == 0 {
            return Err(MigrationError::Validation(format!(
                "table '{table_name}' has invalid rootpage 0"
            )));
        }
        self.read_table_rows_by_rootpage(entry.rootpage)
    }

    /// Reads all rows from a table B-tree starting at the given 1-indexed `rootpage`.
    pub fn read_table_rows_by_rootpage(
        &self,
        rootpage: u32,
    ) -> Result<Vec<SqliteRow>, MigrationError> {
        let mut rows = Vec::new();
        let mut visited_pages = HashSet::new();
        self.walk_table_btree(rootpage, 0, &mut visited_pages, &mut rows)?;
        Ok(rows)
    }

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
                if let Some(title) = row.values.get(bm_title_idx).and_then(SqliteValue::as_text) {
                    if !title.is_empty() {
                        folders.insert(folder_id, title.to_owned());
                    }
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
                    ) {
                        if !title.is_empty() {
                            visit_titles.insert(item_id, title.to_owned());
                        }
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

    fn find_table_schema(&self, table_name: &str) -> Result<SqliteSchemaEntry, MigrationError> {
        let tables = self.list_tables()?;
        tables
            .into_iter()
            .find(|entry| {
                entry.entry_type.eq_ignore_ascii_case("table")
                    && entry.name.eq_ignore_ascii_case(table_name)
            })
            .ok_or_else(|| {
                MigrationError::Validation(format!(
                    "table '{table_name}' not found in sqlite_schema"
                ))
            })
    }

    fn page_slice(&self, page_num: u32) -> Result<&'a [u8], MigrationError> {
        if page_num == 0 || page_num > self.header.page_count {
            return Err(MigrationError::Validation(format!(
                "SQLite page number {page_num} is out of bounds (1..={})",
                self.header.page_count
            )));
        }
        let start = usize::try_from(page_num - 1)
            .ok()
            .and_then(|idx| idx.checked_mul(self.header.page_size))
            .ok_or_else(|| MigrationError::Validation("SQLite page offset overflow".to_owned()))?;
        let end = start
            .checked_add(self.header.page_size)
            .ok_or_else(|| MigrationError::Validation("SQLite page end overflow".to_owned()))?;
        self.bytes.get(start..end).ok_or_else(|| {
            MigrationError::Validation(format!(
                "SQLite page {page_num} extends beyond database buffer"
            ))
        })
    }

    fn walk_table_btree(
        &self,
        page_num: u32,
        depth: usize,
        visited_pages: &mut HashSet<u32>,
        rows: &mut Vec<SqliteRow>,
    ) -> Result<(), MigrationError> {
        if depth > MAX_BTREE_DEPTH {
            return Err(MigrationError::Validation(format!(
                "SQLite B-tree depth exceeds maximum of {MAX_BTREE_DEPTH}"
            )));
        }
        if !visited_pages.insert(page_num) {
            return Err(MigrationError::Validation(format!(
                "cycle detected in SQLite B-tree at page {page_num}"
            )));
        }

        let page = self.page_slice(page_num)?;
        let header_offset = if page_num == 1 { SQLITE_HEADER_LEN } else { 0 };
        if header_offset + 8 > self.header.usable_size {
            return Err(MigrationError::Validation(format!(
                "SQLite page {page_num} header exceeds usable page size"
            )));
        }

        let page_type = page[header_offset];
        let cell_count = usize::from(u16::from_be_bytes([
            page[header_offset + 3],
            page[header_offset + 4],
        ]));

        match page_type {
            PAGE_TYPE_LEAF_TABLE => {
                let ptr_array_start = header_offset + 8;
                let ptr_array_end = ptr_array_start
                    .checked_add(cell_count.saturating_mul(2))
                    .ok_or_else(|| {
                        MigrationError::Validation("cell pointer array overflow".to_owned())
                    })?;
                if ptr_array_end > self.header.usable_size {
                    return Err(MigrationError::Validation(format!(
                        "SQLite leaf page {page_num} cell pointer array exceeds usable page size"
                    )));
                }

                for i in 0..cell_count {
                    if rows.len() >= MAX_TABLE_ROWS {
                        return Err(MigrationError::Validation(format!(
                            "SQLite table exceeds maximum supported row count of {MAX_TABLE_ROWS}"
                        )));
                    }
                    let ptr_pos = ptr_array_start + i * 2;
                    let cell_offset =
                        usize::from(u16::from_be_bytes([page[ptr_pos], page[ptr_pos + 1]]));
                    if cell_offset < ptr_array_end || cell_offset >= self.header.usable_size {
                        return Err(MigrationError::Validation(format!(
                            "SQLite leaf page {page_num} cell pointer {cell_offset} is out of bounds"
                        )));
                    }

                    let row = self.parse_leaf_table_cell(page, cell_offset)?;
                    rows.push(row);
                }
                Ok(())
            }
            PAGE_TYPE_INTERIOR_TABLE => {
                if header_offset + 12 > self.header.usable_size {
                    return Err(MigrationError::Validation(format!(
                        "SQLite interior page {page_num} header exceeds usable page size"
                    )));
                }
                let right_most_page = u32::from_be_bytes([
                    page[header_offset + 8],
                    page[header_offset + 9],
                    page[header_offset + 10],
                    page[header_offset + 11],
                ]);
                let ptr_array_start = header_offset + 12;
                let ptr_array_end = ptr_array_start
                    .checked_add(cell_count.saturating_mul(2))
                    .ok_or_else(|| {
                        MigrationError::Validation("cell pointer array overflow".to_owned())
                    })?;
                if ptr_array_end > self.header.usable_size {
                    return Err(MigrationError::Validation(format!(
                        "SQLite interior page {page_num} cell pointer array exceeds usable page size"
                    )));
                }

                for i in 0..cell_count {
                    let ptr_pos = ptr_array_start + i * 2;
                    let cell_offset =
                        usize::from(u16::from_be_bytes([page[ptr_pos], page[ptr_pos + 1]]));
                    if cell_offset < ptr_array_end || cell_offset + 4 > self.header.usable_size {
                        return Err(MigrationError::Validation(format!(
                            "SQLite interior page {page_num} cell pointer {cell_offset} is out of bounds"
                        )));
                    }
                    let left_child_page = u32::from_be_bytes([
                        page[cell_offset],
                        page[cell_offset + 1],
                        page[cell_offset + 2],
                        page[cell_offset + 3],
                    ]);
                    // Validate that the trailing rowid varint is well-formed.
                    let _ = decode_varint(&page[cell_offset + 4..self.header.usable_size])?;
                    self.walk_table_btree(left_child_page, depth + 1, visited_pages, rows)?;
                }

                self.walk_table_btree(right_most_page, depth + 1, visited_pages, rows)
            }
            other => Err(MigrationError::UnsupportedFormat(format!(
                "unsupported SQLite B-tree page type 0x{other:02X} on page {page_num}"
            ))),
        }
    }

    fn parse_leaf_table_cell(
        &self,
        page: &'a [u8],
        cell_offset: usize,
    ) -> Result<SqliteRow, MigrationError> {
        let usable = &page[..self.header.usable_size];
        let mut cursor = cell_offset;

        let (payload_len_i64, n1) = decode_varint(&usable[cursor..])?;
        cursor += n1;
        let payload_len = usize::try_from(payload_len_i64).map_err(|_| {
            MigrationError::Validation(format!(
                "invalid negative or overflowing SQLite payload size: {payload_len_i64}"
            ))
        })?;
        if payload_len > MAX_RECORD_PAYLOAD_BYTES {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes: payload_len,
                max_bytes: MAX_RECORD_PAYLOAD_BYTES,
            });
        }

        let (rowid, n2) = decode_varint(&usable[cursor..])?;
        cursor += n2;

        // Compute local payload byte count according to the SQLite 3 file format spec.
        let u = self.header.usable_size;
        let x = u - 35;
        let m = ((u - 12) * 32 / 255) - 23;

        let payload_bytes: Vec<u8> = if payload_len <= x {
            let end = cursor.checked_add(payload_len).ok_or_else(|| {
                MigrationError::Validation("SQLite local payload offset overflow".to_owned())
            })?;
            let slice = usable.get(cursor..end).ok_or_else(|| {
                MigrationError::Validation(
                    "SQLite leaf cell local payload extends past usable page size".to_owned(),
                )
            })?;
            slice.to_vec()
        } else {
            let k = m + ((payload_len - m) % (u - 4));
            let local_len = if k <= x { k } else { m };
            let local_end = cursor.checked_add(local_len).ok_or_else(|| {
                MigrationError::Validation("SQLite local payload offset overflow".to_owned())
            })?;
            let overflow_ptr_end = local_end.checked_add(4).ok_or_else(|| {
                MigrationError::Validation("SQLite overflow pointer offset overflow".to_owned())
            })?;
            if overflow_ptr_end > usable.len() {
                return Err(MigrationError::Validation(
                    "SQLite leaf cell overflow pointer extends past usable page size".to_owned(),
                ));
            }

            let mut assembled = Vec::with_capacity(payload_len);
            assembled.extend_from_slice(&usable[cursor..local_end]);

            let first_overflow_page = u32::from_be_bytes([
                usable[local_end],
                usable[local_end + 1],
                usable[local_end + 2],
                usable[local_end + 3],
            ]);
            self.read_overflow_chain(first_overflow_page, payload_len, &mut assembled)?;
            assembled
        };

        let values = parse_record_payload(&payload_bytes, self.header.text_encoding)?;
        Ok(SqliteRow { rowid, values })
    }

    fn read_overflow_chain(
        &self,
        first_page: u32,
        total_payload_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), MigrationError> {
        let mut current_page = first_page;
        let mut visited = HashSet::new();
        let data_per_page = self.header.usable_size - 4;

        while out.len() < total_payload_len {
            if current_page == 0 {
                return Err(MigrationError::Validation(
                    "SQLite overflow chain terminated before full payload was read".to_owned(),
                ));
            }
            if visited.len() >= MAX_OVERFLOW_PAGES {
                return Err(MigrationError::Validation(format!(
                    "SQLite overflow chain exceeds maximum of {MAX_OVERFLOW_PAGES} pages"
                )));
            }
            if !visited.insert(current_page) {
                return Err(MigrationError::Validation(format!(
                    "cycle detected in SQLite overflow chain at page {current_page}"
                )));
            }

            let page = self.page_slice(current_page)?;
            let next_page = u32::from_be_bytes([page[0], page[1], page[2], page[3]]);
            let remaining = total_payload_len - out.len();
            let to_copy = remaining.min(data_per_page);
            out.extend_from_slice(&page[4..4 + to_copy]);
            current_page = next_page;
        }

        Ok(())
    }
}

/// Decodes a SQLite big-endian variable-length integer (1..=9 bytes).
///
/// Returns `(decoded_value, bytes_consumed)`.
pub fn decode_varint(bytes: &[u8]) -> Result<(i64, usize), MigrationError> {
    if bytes.is_empty() {
        return Err(MigrationError::Validation(
            "unexpected end of input while decoding SQLite varint".to_owned(),
        ));
    }

    let mut value: u64 = 0;
    for (i, &byte) in bytes.iter().take(9).enumerate() {
        if i == 8 {
            value = (value << 8) | u64::from(byte);
            return Ok((value as i64, 9));
        }
        value = (value << 7) | u64::from(byte & 0x7F);
        if (byte & 0x80) == 0 {
            return Ok((value as i64, i + 1));
        }
    }

    Err(MigrationError::Validation(
        "truncated SQLite varint".to_owned(),
    ))
}

fn parse_record_payload(
    payload: &[u8],
    encoding: TextEncoding,
) -> Result<Vec<SqliteValue>, MigrationError> {
    let (header_size_i64, header_len_bytes) = decode_varint(payload)?;
    let header_size = usize::try_from(header_size_i64).map_err(|_| {
        MigrationError::Validation(format!(
            "invalid SQLite record header size: {header_size_i64}"
        ))
    })?;
    if header_size < header_len_bytes || header_size > payload.len() {
        return Err(MigrationError::Validation(format!(
            "SQLite record header size {header_size} is out of bounds for payload of {} bytes",
            payload.len()
        )));
    }

    let mut serial_types = Vec::new();
    let mut h_cursor = header_len_bytes;
    while h_cursor < header_size {
        let (st_i64, consumed) = decode_varint(&payload[h_cursor..header_size])?;
        let st = u64::try_from(st_i64).map_err(|_| {
            MigrationError::Validation(format!("negative SQLite serial type: {st_i64}"))
        })?;
        serial_types.push(st);
        h_cursor += consumed;
    }

    let mut values = Vec::with_capacity(serial_types.len());
    let mut b_cursor = header_size;

    for st in serial_types {
        let value = match st {
            0 => SqliteValue::Null,
            1 => {
                let slice = take_slice(payload, &mut b_cursor, 1)?;
                SqliteValue::Int(i64::from(slice[0] as i8))
            }
            2 => {
                let slice = take_slice(payload, &mut b_cursor, 2)?;
                SqliteValue::Int(i64::from(i16::from_be_bytes([slice[0], slice[1]])))
            }
            3 => {
                let slice = take_slice(payload, &mut b_cursor, 3)?;
                let sign = if (slice[0] & 0x80) != 0 { 0xFF } else { 0x00 };
                SqliteValue::Int(i64::from_be_bytes([
                    sign, sign, sign, sign, sign, slice[0], slice[1], slice[2],
                ]))
            }
            4 => {
                let slice = take_slice(payload, &mut b_cursor, 4)?;
                SqliteValue::Int(i64::from(i32::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3],
                ])))
            }
            5 => {
                let slice = take_slice(payload, &mut b_cursor, 6)?;
                let sign = if (slice[0] & 0x80) != 0 { 0xFF } else { 0x00 };
                SqliteValue::Int(i64::from_be_bytes([
                    sign, sign, slice[0], slice[1], slice[2], slice[3], slice[4], slice[5],
                ]))
            }
            6 => {
                let slice = take_slice(payload, &mut b_cursor, 8)?;
                SqliteValue::Int(i64::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]))
            }
            7 => {
                let slice = take_slice(payload, &mut b_cursor, 8)?;
                SqliteValue::Float(f64::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]))
            }
            8 => SqliteValue::Int(0),
            9 => SqliteValue::Int(1),
            10 | 11 => {
                return Err(MigrationError::UnsupportedFormat(format!(
                    "reserved SQLite internal serial type {st}"
                )));
            }
            n if n >= 12 && n % 2 == 0 => {
                let len = usize::try_from((n - 12) / 2).map_err(|_| {
                    MigrationError::Validation("SQLite BLOB serial type length overflow".to_owned())
                })?;
                let slice = take_slice(payload, &mut b_cursor, len)?;
                SqliteValue::Blob(slice.to_vec())
            }
            n => {
                let len = usize::try_from((n - 13) / 2).map_err(|_| {
                    MigrationError::Validation("SQLite TEXT serial type length overflow".to_owned())
                })?;
                let slice = take_slice(payload, &mut b_cursor, len)?;
                let text = decode_text(slice, encoding)?;
                SqliteValue::Text(text)
            }
        };
        values.push(value);
    }

    Ok(values)
}

fn take_slice<'a>(
    buf: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> Result<&'a [u8], MigrationError> {
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| MigrationError::Validation("SQLite record offset overflow".to_owned()))?;
    let slice = buf.get(*cursor..end).ok_or_else(|| {
        MigrationError::Validation("SQLite record payload truncated before column end".to_owned())
    })?;
    *cursor = end;
    Ok(slice)
}

fn decode_text(bytes: &[u8], encoding: TextEncoding) -> Result<String, MigrationError> {
    match encoding {
        TextEncoding::Utf8 => std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| MigrationError::Validation("invalid UTF-8 in SQLite TEXT column".to_owned())),
        TextEncoding::Utf16Le => decode_utf16(bytes, true),
        TextEncoding::Utf16Be => decode_utf16(bytes, false),
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> Result<String, MigrationError> {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(MigrationError::Validation(
            "odd byte count in SQLite UTF-16 TEXT column".to_owned(),
        ));
    }
    let units = chunks.iter().map(|&pair| {
        if little_endian {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    });
    let mut out = String::with_capacity(bytes.len() / 2);
    for ch in char::decode_utf16(units) {
        let ch = ch.map_err(|_| {
            MigrationError::Validation("invalid UTF-16 surrogate in SQLite TEXT column".to_owned())
        })?;
        out.push(ch);
    }
    Ok(out)
}

/// Parses column names (lowercased) to 0-based indices from a `CREATE TABLE ... (...)` SQL string.
fn parse_create_table_columns(sql: Option<&str>) -> HashMap<String, usize> {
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
    if start < body.len() {
        if let Some(name) = extract_column_name(&body[start..]) {
            map.insert(name, col_idx);
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_varint_handles_single_and_multibyte_values() {
        assert_eq!(decode_varint(&[0x00]).expect("0"), (0, 1));
        assert_eq!(decode_varint(&[0x7F]).expect("127"), (127, 1));
        assert_eq!(decode_varint(&[0x81, 0x00]).expect("128"), (128, 2));
        assert_eq!(
            decode_varint(&[0x81, 0x80, 0x01]).expect("16385"),
            (16_385, 3)
        );
        // 9-byte varint with all 1s => -1i64
        assert_eq!(
            decode_varint(&[0xFF; 9]).expect("9-byte -1"),
            (-1, 9)
        );
        assert!(matches!(
            decode_varint(&[]),
            Err(MigrationError::Validation(_))
        ));
        assert!(matches!(
            decode_varint(&[0x81]),
            Err(MigrationError::Validation(_))
        ));
    }

    #[test]
    fn sqlite_value_and_row_debug_redact_sensitive_payloads() {
        let text = SqliteValue::Text("https://secret.example/token=abc".to_owned());
        let blob = SqliteValue::Blob(b"secret-cookie-bytes".to_vec());
        let row = SqliteRow {
            rowid: 7,
            values: vec![text.clone(), blob.clone()],
        };

        let text_dbg = format!("{text:?}");
        let blob_dbg = format!("{blob:?}");
        let row_dbg = format!("{row:?}");

        assert!(!text_dbg.contains("secret.example"));
        assert!(!blob_dbg.contains("secret-cookie"));
        assert!(!row_dbg.contains("secret.example"));
        assert!(row_dbg.contains("rowid: 7"));
    }

    #[test]
    fn parse_create_table_columns_handles_quoted_and_constraints() {
        let sql = r#"CREATE TABLE "moz_bookmarks" (
            id INTEGER PRIMARY KEY,
            "type" INTEGER,
            [fk] INTEGER DEFAULT NULL,
            `parent` INTEGER,
            position INTEGER,
            title LONGVARCHAR,
            FOREIGN KEY (fk) REFERENCES moz_places(id)
        )"#;
        let cols = parse_create_table_columns(Some(sql));
        assert_eq!(cols.get("id"), Some(&0));
        assert_eq!(cols.get("type"), Some(&1));
        assert_eq!(cols.get("fk"), Some(&2));
        assert_eq!(cols.get("parent"), Some(&3));
        assert_eq!(cols.get("position"), Some(&4));
        assert_eq!(cols.get("title"), Some(&5));
        assert_eq!(cols.len(), 6);
    }
}
