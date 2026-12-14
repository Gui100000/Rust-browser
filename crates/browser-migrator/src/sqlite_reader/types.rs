use std::fmt;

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
