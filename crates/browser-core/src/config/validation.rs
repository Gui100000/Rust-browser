use std::io::ErrorKind;
use std::path::{Component, Path};

use crate::error::CoreError;
use crate::url_policy::{NavigationPolicy, is_broad_filesystem_root};

/// Validates that a URL is safe for browser navigation, homepages, bookmarks, or history entries.
///
/// Permits only `about:blank` or `http://` / `https://` URLs targeting public, non-loopback,
/// non-private, and non-link-local hosts.
pub fn validate_safe_url(raw: &str) -> Result<(), CoreError> {
    NavigationPolicy::default()
        .validate_url(raw)
        .map(|_| ())
        .map_err(|err| match err {
            CoreError::NavigationBlocked(reason) => CoreError::ConfigError(reason),
            other => other,
        })
}

/// Validates a BCP 47 language tag using Pure-Rust ASCII syntax rules (WCAG 2.2 SC 3.1.1).
///
/// A valid tag must be non-empty, at most 64 bytes long, contain only ASCII alphanumeric
/// subtags separated by single `'-'` delimiters (no leading, trailing, or consecutive
/// hyphens), start with a 2-to-3 ASCII letter primary language subtag, and have subsequent
/// subtags of 1 to 8 ASCII alphanumeric characters.
#[must_use]
pub fn validate_bcp47_tag(tag: &str) -> bool {
    if tag.is_empty() || tag.len() > 64 || tag.starts_with('-') || tag.ends_with('-') {
        return false;
    }

    let mut subtags = tag.split('-');
    let Some(primary) = subtags.next() else {
        return false;
    };
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }

    for subtag in subtags {
        if !(1..=8).contains(&subtag.len()) || !subtag.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
    }

    true
}

/// Returns `true` if `path` is or resides under a shared temporary directory such as `/tmp`,
/// `/var/tmp`, `/dev/shm`, or `std::env::temp_dir()`.
fn is_shared_temp_directory(path: &Path) -> bool {
    let temp_dir = std::env::temp_dir();
    if !temp_dir.as_os_str().is_empty() && path.starts_with(&temp_dir) {
        return true;
    }

    for shared_root in ["/tmp", "/var/tmp", "/dev/shm"] {
        if path.starts_with(Path::new(shared_root)) {
            return true;
        }
    }

    false
}

/// Returns `true` on Unix if `path` or any of its existing ancestors has the world-writable bit
/// (`0o002`) set.
#[cfg(unix)]
fn has_world_writable_permission(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        if let Ok(meta) = std::fs::symlink_metadata(ancestor)
            && (meta.permissions().mode() & 0o002) != 0
        {
            return true;
        }
    }
    false
}

#[cfg(not(unix))]
fn has_world_writable_permission(_path: &Path) -> bool {
    false
}

/// Validates a single `agent.skill_directories` entry fail-closed with redacted error messages.
pub(super) fn validate_skill_directory(raw: &str) -> Result<(), CoreError> {
    if raw.trim().is_empty() {
        return Err(CoreError::ConfigError(
            "agent.skill_directories must not contain empty paths".to_owned(),
        ));
    }

    if raw.as_bytes().contains(&0) {
        return Err(CoreError::ConfigError(
            "agent.skill_directories must not contain NUL bytes".to_owned(),
        ));
    }

    let path = Path::new(raw);
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CoreError::ConfigError(
            "agent.skill_directories must not contain '..' traversal components".to_owned(),
        ));
    }

    if is_broad_filesystem_root(path) {
        return Err(CoreError::ConfigError(
            "agent.skill_directories must not point to a filesystem root".to_owned(),
        ));
    }

    if is_shared_temp_directory(path) || has_world_writable_permission(path) {
        return Err(CoreError::ConfigError(
            "agent.skill_directories must not use world-writable or shared temporary directories"
                .to_owned(),
        ));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(meta) = std::fs::symlink_metadata(parent)
        && meta.file_type().is_symlink()
    {
        return Err(CoreError::ConfigError(
            "agent.skill_directories parent directory must not be a symbolic link".to_owned(),
        ));
    }

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::ConfigError(
                    "agent.skill_directories must not contain symbolic links".to_owned(),
                ));
            }
            if !meta.is_dir() {
                return Err(CoreError::ConfigError(
                    "agent.skill_directories entries must reference directories".to_owned(),
                ));
            }
            if let Ok(canonical) = std::fs::canonicalize(path)
                && (is_broad_filesystem_root(&canonical)
                    || is_shared_temp_directory(&canonical)
                    || has_world_writable_permission(&canonical))
            {
                return Err(CoreError::ConfigError(
                    "agent.skill_directories must not resolve to a filesystem root or world-writable directory"
                        .to_owned(),
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => {
            return Err(CoreError::ConfigError(
                "agent.skill_directories entry could not be inspected safely".to_owned(),
            ));
        }
    }

    Ok(())
}
