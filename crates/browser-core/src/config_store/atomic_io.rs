//! Path validation, safe parent directory creation, and atomic file write/backup helpers.

use std::path::{Path, PathBuf};

use crate::error::CoreError;
use crate::path_guard::{ensure_safe_output_dir, validate_output_file_path};
use crate::secure_fs;

use super::backups::{MAX_RETAINED_SCHEMA_BACKUPS, backup_path_for, versioned_backup_path_for};
use super::prune_old_versioned_backups;

/// Validates a filesystem path before reading, writing, or backing up a config file.
///
/// Fails closed on empty paths, NUL bytes, `..` parent-directory traversal components,
/// symbolic links, and directories.
pub(crate) fn validate_config_file_path(path: &Path) -> Result<(), CoreError> {
    validate_output_file_path(path, "config file")
        .map_err(|err| CoreError::ConfigError(err.to_string()))
}

/// Safely validates and creates any missing parent directories for `path` without following
/// symbolic links.
///
/// Fails closed if the target parent directory or its deepest existing non-root ancestor is a
/// symbolic link or a non-directory file.
pub(super) fn ensure_config_parent_dir(path: &Path) -> Result<(), CoreError> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };

    ensure_safe_output_dir(parent, "config parent directory")
        .map_err(|err| CoreError::ConfigError(err.to_string()))
}

/// Atomically writes `bytes` to `target` via an exclusive randomized sibling temporary file,
/// `sync_all()`, and atomic rename.
pub(crate) fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    validate_config_file_path(target)?;
    secure_fs::write_file_atomic(target, bytes)
        .map_err(|err| CoreError::ConfigError(err.to_string()))
}

/// Creates a verified atomic `.bak` backup copy of `source` before an in-place schema upgrade.
///
/// Copies `source` into an exclusive randomized sibling temporary file, syncs it to disk,
/// verifies the written byte length matches `source`, and atomically renames it to `<source>.bak`.
pub fn create_atomic_backup(source: &Path) -> Result<PathBuf, CoreError> {
    validate_config_file_path(source)?;
    let backup = backup_path_for(source);
    validate_config_file_path(&backup)?;
    secure_fs::create_atomic_backup(source, &backup)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;
    Ok(backup)
}

/// Creates a verified atomic versioned backup copy (`<source>.v{schema_version}.bak`) of `source`
/// and prunes older versioned backups beyond [`MAX_RETAINED_SCHEMA_BACKUPS`].
pub fn create_versioned_atomic_backup(
    source: &Path,
    schema_version: u32,
) -> Result<PathBuf, CoreError> {
    validate_config_file_path(source)?;
    let backup = versioned_backup_path_for(source, schema_version);
    validate_config_file_path(&backup)?;
    secure_fs::create_atomic_backup(source, &backup)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;
    let _ = prune_old_versioned_backups(source, MAX_RETAINED_SCHEMA_BACKUPS, Some(&backup));
    Ok(backup)
}
