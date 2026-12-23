//! Backup path naming, bounded versioned backup retention, and fail-closed backup cleanup.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::error::CoreError;
use crate::path_guard::validate_output_file_path;

/// Maximum number of versioned `<file>.v{N}.bak` pre-upgrade snapshots retained per target file.
pub const MAX_RETAINED_SCHEMA_BACKUPS: usize = 5;

/// Computes the legacy sibling `.bak` backup path for `path` (e.g. `config.toml` -> `config.toml.bak`).
#[must_use]
pub fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

/// Computes a distinct schema-versioned sibling backup path for `path`
/// (e.g. `config.toml` at schema v0 -> `config.toml.v0.bak`).
#[must_use]
pub fn versioned_backup_path_for(path: &Path, schema_version: u32) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(".v{schema_version}.bak"));
    PathBuf::from(os)
}

/// Returns `true` if `candidate` is either the legacy `<target>.bak` path or a valid
/// schema-versioned `<target>.v{N}.bak` sibling of `target`.
#[must_use]
pub fn is_valid_backup_path_for(target: &Path, candidate: &Path) -> bool {
    if candidate == backup_path_for(target) {
        return true;
    }
    if candidate.parent() != target.parent() {
        return false;
    }
    let (Some(target_name), Some(cand_name)) = (
        target.file_name().and_then(|n| n.to_str()),
        candidate.file_name().and_then(|n| n.to_str()),
    ) else {
        return false;
    };
    parse_versioned_backup_suffix(target_name, cand_name).is_some()
}

fn parse_versioned_backup_suffix(target_name: &str, candidate_name: &str) -> Option<u32> {
    let rest = candidate_name.strip_prefix(target_name)?;
    let rest = rest.strip_prefix(".v")?;
    let digits = rest.strip_suffix(".bak")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn normalized_parent(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

pub(super) fn is_same_sibling_path(a: &Path, b: &Path) -> bool {
    a.file_name().is_some()
        && a.file_name() == b.file_name()
        && normalized_parent(a) == normalized_parent(b)
}

/// Prunes the oldest `<target>.v{N}.bak` sibling backups when more than `max_retained` exist,
/// never following symbolic links and never removing `preserve`.
pub(crate) fn prune_old_versioned_backups(
    target: &Path,
    max_retained: usize,
    preserve: Option<&Path>,
) -> usize {
    let cap = max_retained.max(1);
    let Some(target_name) = target.file_name().and_then(|n| n.to_str()) else {
        return 0;
    };
    let parent = match target.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) => dir,
        None => Path::new("."),
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return 0;
    };

    let mut backups: Vec<(u32, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(ver) = parse_versioned_backup_suffix(target_name, name_str) else {
            continue;
        };
        let path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            backups.push((ver, path));
        }
    }

    if backups.len() <= cap {
        return 0;
    }
    backups.sort_by_key(|(ver, _)| *ver);
    let to_remove = backups.len().saturating_sub(cap);
    let mut removed = 0usize;
    for (_, path) in backups {
        if removed >= to_remove {
            break;
        }
        if preserve.is_some_and(|keep| is_same_sibling_path(keep, &path)) {
            continue;
        }
        if std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Validates `path` against empty inputs, NUL bytes, `..` traversal, symbolic links, and
/// directories, then removes any sibling `<path>.bak` and `<path>.v{N}.bak` migration snapshots
/// present in the same directory.
///
/// Fails closed without removing files if `path` or any matched backup candidate is a symbolic
/// link, directory, or non-regular file. Leaves `path` itself and unrelated `.bak` files
/// untouched.
///
/// # Errors
/// Returns [`CoreError::ConfigError`] if path validation fails, a matched backup candidate is a
/// symbolic link or directory, or removing a backup snapshot fails.
pub fn remove_migration_backups(path: &Path) -> Result<usize, CoreError> {
    validate_output_file_path(path, "migration backup target")
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;

    let Some(target_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(CoreError::ConfigError(
            "migration backup target path must have a valid UTF-8 file name".to_owned(),
        ));
    };

    let parent = normalized_parent(path);
    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if parent.file_name().is_some() && meta.file_type().is_symlink() {
                return Err(CoreError::ConfigError(
                    "migration backup parent directory must not be a symbolic link".to_owned(),
                ));
            }
            if !meta.is_dir() {
                return Err(CoreError::ConfigError(format!(
                    "migration backup parent path '{}' exists and is not a directory",
                    parent.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to inspect migration backup directory '{}': {err}",
                parent.display()
            )));
        }
    }

    let legacy_backup_name = format!("{target_name}.bak");
    let entries = match std::fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to read migration backup directory '{}': {err}",
                parent.display()
            )));
        }
    };

    let mut candidates = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to inspect migration backup entry in '{}': {err}",
                parent.display()
            ))
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == legacy_backup_name
            || parse_versioned_backup_suffix(target_name, name_str).is_some()
        {
            candidates.push(entry.path());
        }
    }

    let mut validated = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        validate_output_file_path(&candidate, "migration backup")
            .map_err(|err| CoreError::ConfigError(err.to_string()))?;
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::ConfigError(
                        "migration backup path must not be a symbolic link".to_owned(),
                    ));
                }
                if meta.is_dir() || !meta.is_file() {
                    return Err(CoreError::ConfigError(
                        "migration backup path must be a regular file".to_owned(),
                    ));
                }
                validated.push(candidate);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to inspect migration backup '{}': {err}",
                    candidate.display()
                )));
            }
        }
    }

    let mut removed = 0usize;
    for candidate in validated {
        match std::fs::remove_file(&candidate) {
            Ok(()) => removed += 1,
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to remove migration backup '{}': {err}",
                    candidate.display()
                )));
            }
        }
    }

    Ok(removed)
}
