//! Opt-in Pure-Rust ACID persistence backed by `redb`.
//!
//! Enabled only when the `persistence` Cargo feature is active, keeping default
//! and `--no-default-features` mobile/headless dependency graphs free of disk
//! storage crates.

use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use redb::{Database, WriteTransaction};

use crate::config_store::{backup_path_for, create_atomic_backup};
use crate::error::CoreError;

mod audit_store;
mod tab_store;

pub use self::audit_store::{AUDIT_STORE_SCHEMA_VERSION, RedbAuditSink};
pub use self::tab_store::{RedbTabManager, TAB_STORE_SCHEMA_VERSION};

/// Metadata key storing the integer schema version inside `redb` metadata tables.
pub const SCHEMA_VERSION_KEY: &str = "schema_version";

/// Maximum permitted byte length for a single serialized JSON value stored in `redb`.
pub const MAX_PERSISTED_JSON_BYTES: usize = 1024 * 1024;

/// Opens or creates a `redb` [`Database`] at `path` with owner-only (`0600`) Unix permissions.
///
/// On Unix, newly created files receive mode `0600` atomically at creation time via
/// `OpenOptionsExt::mode`, and existing files are tightened via `File::set_permissions` on the
/// already-open file descriptor to avoid path-based TOCTOU races.
pub(crate) fn open_or_create_redb_database(
    path: &Path,
    store_label: &str,
) -> Result<Database, CoreError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }

    let file = options.open(path).map_err(|err| {
        CoreError::ConfigError(format!(
            "failed to open {store_label} file '{}': {err}",
            path.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|err| {
                CoreError::ConfigError(format!(
                    "failed to restrict permissions on {store_label} '{}': {err}",
                    path.display()
                ))
            })?;
    }

    let backend = redb::backends::FileBackend::new(file);

    redb::Builder::new()
        .create_with_backend(backend)
        .map_err(|err| CoreError::ConfigError(format!("failed to open {store_label}: {err}")))
}

/// Creates a verified atomic `.bak` snapshot of `path` before running an in-place schema upgrade.
pub(crate) fn backup_store_file(path: &Path) -> Result<PathBuf, CoreError> {
    create_atomic_backup(path)
}

/// Runs sequential `vN -> vN+1` migrations on an open `redb` [`Database`] inside a single atomic
/// write transaction after writing a verified `.bak` snapshot of `path`.
///
/// Callers should create `pre_upgrade_backup` via [`backup_store_file`] while no [`Database`]
/// handle holds an exclusive lock on `path` (required on Windows, where mandatory byte-range
/// locks block reading the file from a second handle).
///
/// - If `current_version > target_version`, fails closed with [`CoreError::ConfigError`] without
///   modifying disk state and points the operator to the `.bak` backup file.
/// - If `current_version == target_version`, performs no work and returns `Ok(None)`.
/// - If `current_version < target_version`, uses `pre_upgrade_backup` (or creates a verified
///   `<path>.bak` copy if `None`), runs each `v -> v + 1` step inside a single `redb` write
///   transaction, updates the stored schema version, and commits atomically. On any step failure,
///   the transaction is aborted, the `.bak` snapshot remains intact, and an actionable
///   [`CoreError::ConfigError`] is returned.
#[allow(clippy::too_many_arguments)]
pub(crate) fn migrate_redb_store<F, W>(
    path: &Path,
    db: &Database,
    store_label: &str,
    current_version: u32,
    target_version: u32,
    pre_upgrade_backup: Option<PathBuf>,
    mut migrate_step: F,
    mut write_version: W,
) -> Result<Option<PathBuf>, CoreError>
where
    F: FnMut(&WriteTransaction, u32) -> Result<(), CoreError>,
    W: FnMut(&WriteTransaction, u32) -> Result<(), CoreError>,
{
    if current_version > target_version {
        let backup = backup_path_for(path);
        return Err(CoreError::ConfigError(format!(
            "unsupported future {store_label} schema_version {current_version} (maximum supported is {target_version}); leaving '{}' unchanged — upgrade browser-app or restore from '{}'",
            path.display(),
            backup.display()
        )));
    }
    if current_version == target_version {
        return Ok(None);
    }

    let backup = match pre_upgrade_backup {
        Some(existing) => existing,
        None => backup_store_file(path)?,
    };
    let write_txn = db.begin_write().map_err(|err| {
        CoreError::ConfigError(format!(
            "failed to begin {store_label} migration transaction: {err}; pre-upgrade backup preserved at '{}'",
            backup.display()
        ))
    })?;

    let mut version = current_version;
    while version < target_version {
        if let Err(err) = migrate_step(&write_txn, version) {
            return Err(CoreError::ConfigError(format!(
                "{store_label} migration v{version} -> v{} failed: {err}; pre-upgrade backup preserved at '{}'",
                version + 1,
                backup.display()
            )));
        }
        version += 1;
        if let Err(err) = write_version(&write_txn, version) {
            return Err(CoreError::ConfigError(format!(
                "{store_label} migration failed recording schema_version {version}: {err}; pre-upgrade backup preserved at '{}'",
                backup.display()
            )));
        }
    }

    write_txn.commit().map_err(|err| {
        CoreError::ConfigError(format!(
            "failed to commit {store_label} migration to schema_version {target_version}: {err}; pre-upgrade backup preserved at '{}'",
            backup.display()
        ))
    })?;

    Ok(Some(backup))
}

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
