//! Opt-in Pure-Rust ACID persistence backed by `redb`.
//!
//! Enabled only when the `persistence` Cargo feature is active, keeping default
//! and `--no-default-features` mobile/headless dependency graphs free of disk
//! storage crates.

use std::io::ErrorKind;
use std::path::{Component, Path};

use crate::error::CoreError;

mod audit_store;
mod tab_store;

pub use self::audit_store::RedbAuditSink;
pub use self::tab_store::RedbTabManager;

/// Maximum permitted byte length for a single serialized JSON value stored in `redb`.
pub const MAX_PERSISTED_JSON_BYTES: usize = 1024 * 1024;

/// Validates a filesystem path before opening or creating a `redb` store.
///
/// Fails closed on empty paths, NUL bytes, `..` parent-directory traversal
/// components, symbolic links, directories, and existing 0-byte empty/truncated files.
pub(crate) fn validate_store_path(path: &Path) -> Result<(), CoreError> {
    if path.as_os_str().is_empty() {
        return Err(CoreError::ConfigError(
            "persistence store path must not be empty".to_owned(),
        ));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(CoreError::ConfigError(
            "persistence store path must not contain NUL bytes".to_owned(),
        ));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CoreError::ConfigError(
            "persistence store path must not contain '..' traversal components".to_owned(),
        ));
    }

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::ConfigError(
                    "persistence store path must not be a symbolic link".to_owned(),
                ));
            }
            if meta.is_dir() {
                return Err(CoreError::ConfigError(
                    "persistence store path must not be a directory".to_owned(),
                ));
            }
            if meta.len() == 0 {
                return Err(CoreError::ConfigError(
                    "persistence store file is empty or truncated".to_owned(),
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to inspect persistence store path: {err}"
            )));
        }
    }

    Ok(())
}
