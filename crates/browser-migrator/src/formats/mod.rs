//! Pure-Rust portable Netscape HTML bookmark and RFC 4180 CSV import/export.
//!
//! This module provides standard browser-interoperable outbound export and inbound
//! import formats backed by workspace-locked Pure-Rust `html5ever` and `csv`
//! (`#![forbid(unsafe_code)]`, `default-features = false`). It is always available
//! on Desktop, Tablet, and Phone builds (`--no-default-features`).
//!
//! All inbound parsers and outbound exporters enforce [`MAX_PORTABLE_BUNDLE_BYTES`]
//! and validate every URL via `browser_core::config::validate_safe_url` without ever
//! leaking raw URLs or titles in error messages. Outbound exporters also scrub
//! sensitive query and fragment parameters with `browser_core::redact_url_query_secrets`.

mod csv;
mod csv_io;
mod html;

#[cfg(test)]
mod tests;

#[cfg(doc)]
use crate::portable::MAX_PORTABLE_BUNDLE_BYTES;

pub use self::csv::{
    export_bookmarks_csv, export_history_csv, import_bookmarks_csv, import_history_csv,
};
pub use self::html::{export_bookmarks_html, import_bookmarks_html};
