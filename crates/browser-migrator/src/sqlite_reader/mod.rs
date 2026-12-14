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

mod btree;
mod extractors;
mod record;
mod types;
mod wal;

#[cfg(test)]
pub(crate) mod tests;

use std::collections::{BTreeMap, HashSet};

use crate::portable::MigrationError;

pub use self::record::decode_varint;
pub use self::types::{SqliteHeader, SqliteRow, SqliteSchemaEntry, SqliteValue, TextEncoding};
pub use self::wal::{
    WAL_FORMAT_VERSION, WAL_FRAME_HEADER_LEN, WAL_HEADER_LEN, WAL_MAGIC_BE, WAL_MAGIC_LE,
};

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

/// Maximum cumulative decoded bytes permitted across a single table scan (64 MiB).
pub const MAX_TABLE_DECODED_BYTES: usize = 64 * 1024 * 1024;

/// Maximum permitted columns in a single decoded SQLite record.
pub const MAX_RECORD_COLUMNS: usize = 2_000;

const PAGE_TYPE_INTERIOR_TABLE: u8 = 0x05;
const PAGE_TYPE_LEAF_TABLE: u8 = 0x0D;
const MIN_USABLE_PAGE_SIZE: usize = 480;

/// Shared traversal state enforced across an entire table B-tree scan.
#[derive(Debug, Default)]
pub(super) struct TableScanState {
    pub(super) visited_pages: HashSet<u32>,
    pub(super) visited_overflow_pages: HashSet<u32>,
    pub(super) decoded_bytes: usize,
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
#[derive(Debug, Clone)]
pub struct SqliteReader<'a> {
    bytes: &'a [u8],
    header: SqliteHeader,
    wal_pages: BTreeMap<u32, &'a [u8]>,
}

impl<'a> SqliteReader<'a> {
    /// Validates and opens a SQLite 3 database from an in-memory byte slice.
    ///
    /// Enforces [`MAX_SQLITE_DB_BYTES`] and validates the 100-byte SQLite 3 file
    /// header before returning a reader.
    pub fn open_bytes(bytes: &'a [u8]) -> Result<Self, MigrationError> {
        Self::open_bytes_with_wal(bytes, None)
    }

    /// Validates and opens a SQLite 3 database with an optional `-wal` companion
    /// byte slice whose committed frames override base database pages in memory.
    pub fn open_bytes_with_wal(
        bytes: &'a [u8],
        wal_bytes: Option<&'a [u8]>,
    ) -> Result<Self, MigrationError> {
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

        let wal_overlay = match wal_bytes {
            Some(wal) => wal::parse_wal_overlay(wal, page_size)?,
            None => wal::WalOverlay::default(),
        };
        let effective_page_count = wal_overlay.committed_db_size.unwrap_or(page_count);

        Ok(Self {
            bytes,
            header: SqliteHeader {
                page_size,
                write_version,
                read_version,
                reserved_bytes,
                usable_size,
                page_count: effective_page_count,
                text_encoding,
            },
            wal_pages: wal_overlay.pages,
        })
    }

    /// Returns the number of database pages currently overridden by committed `-wal` frames.
    #[must_use]
    pub fn wal_overlaid_page_count(&self) -> usize {
        self.wal_pages.len()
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
            let sql = row
                .values
                .get(4)
                .and_then(|v| v.as_text())
                .map(str::to_owned);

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
        let mut state = TableScanState::default();
        self.walk_table_btree(rootpage, 0, &mut state, &mut rows)?;
        Ok(rows)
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
}
