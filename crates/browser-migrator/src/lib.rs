//! Bidirectional browser migration interfaces with explicit platform-gated features.
//!
//! - [`portable`]: Always available on Desktop, Tablet, and Phone (Android/iOS) without
//!   desktop filesystem or OS keyring assumptions.
//! - [`formats`]: Always-available Pure-Rust Netscape HTML bookmark and RFC 4180 CSV
//!   import/export.
//! - [`sqlite_reader`]: Always-available `#![forbid(unsafe_code)]`, zero-dependency
//!   read-only SQLite 3 B-tree page and record parser.
//! - `desktop`: Enabled only when the `desktop-profiles` Cargo feature is active.
//!
//! # Example
//!
//! ```rust
//! use browser_migrator::{
//!     JsonPortableMigrator, PortableBookmark, PortableMigrationBundle, PortableMigrator,
//! };
//!
//! let migrator = JsonPortableMigrator;
//! let mut bundle = PortableMigrationBundle::default();
//! bundle.bookmarks.push(PortableBookmark {
//!     title: "Rust".to_owned(),
//!     url: "https://www.rust-lang.org".to_owned(),
//!     folder: Some("Dev".to_owned()),
//! });
//!
//! let encoded = migrator.export_bundle(&bundle).expect("export should succeed");
//! let decoded = migrator.import_bundle(&encoded).expect("import should succeed");
//! assert_eq!(decoded, bundle);
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod bookmark_budget;
/// Feature-gated desktop local browser profile discovery, validation, and scraping.
#[cfg(feature = "desktop-profiles")]
pub mod desktop;
/// Cross-platform Netscape HTML bookmark and RFC 4180 CSV import/export.
pub mod formats;
/// Cross-platform portable JSON migration bundles and validation boundaries.
pub mod portable;
/// Zero-dependency Pure-Rust read-only SQLite 3 B-tree page and record parser.
pub mod sqlite_reader;

/// Indicates whether desktop local profile scraping is compiled into this build.
pub const DESKTOP_PROFILES_ENABLED: bool = cfg!(feature = "desktop-profiles");

pub use formats::{
    export_bookmarks_csv, export_bookmarks_html, export_history_csv, import_bookmarks_csv,
    import_bookmarks_html, import_history_csv,
};
pub use portable::{
    ENCRYPTED_BUNDLE_VERSION, EncryptedPortableBundle, ExportSelection, JsonPortableMigrator,
    MAX_PORTABLE_BUNDLE_BYTES, MigrationError, PortableBookmark, PortableHistoryEntry,
    PortableMigrationBundle, PortableMigrator, PortableSettings, ZeroizingVaultPayload,
    generate_vault_master_secret_hex, seal_authorized_cookie_record, seal_oauth_client_record,
    seal_vault_payload, unseal_authorized_cookie_record, unseal_oauth_client_record,
    unseal_vault_payload,
};
pub use sqlite_reader::{
    MAX_BTREE_DEPTH, MAX_OVERFLOW_PAGES, MAX_RECORD_COLUMNS, MAX_RECORD_PAYLOAD_BYTES,
    MAX_SQLITE_DB_BYTES, MAX_TABLE_DECODED_BYTES, MAX_TABLE_ROWS, SQLITE_HEADER_LEN,
    SQLITE_HEADER_MAGIC, SqliteHeader, SqliteReader, SqliteRow, SqliteSchemaEntry, SqliteValue,
    TextEncoding, WAL_FORMAT_VERSION, WAL_FRAME_HEADER_LEN, WAL_HEADER_LEN, WAL_MAGIC_BE,
    WAL_MAGIC_LE, decode_varint,
};

#[cfg(feature = "desktop-profiles")]
pub use desktop::{
    DesktopBrowserKind, DesktopProfileLocation, DesktopProfileScraper, LocalDesktopProfileScraper,
    ProfileScrapeAuthorization, SensitiveProfileBuffer, StubDesktopProfileScraper,
    allowed_profile_roots, read_profile_sqlite_snapshot, validate_profile_path,
    validate_scrape_authorization,
};
