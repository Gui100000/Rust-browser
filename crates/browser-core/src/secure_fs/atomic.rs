//! Atomic rename/replacement, crash-safe two-phase `.prev` sibling recovery, atomic file writes,
//! and verified atomic backups.

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

use super::temp_files::{
    MAX_TEMP_FILE_ATTEMPTS, create_exclusive_sibling_temp_file, next_temp_seq_and_token,
};
use crate::path_guard::validate_output_file_path;

fn prev_sibling_prefix(target: &Path) -> io::Result<String> {
    let file_name = target.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "target path must include a valid UTF-8 file name",
        )
    })?;
    Ok(format!(".{file_name}."))
}

fn is_valid_prev_sibling_name(name: &str, prefix: &str) -> bool {
    let Some(middle) = name
        .strip_prefix(prefix)
        .and_then(|s| s.strip_suffix(".prev"))
    else {
        return false;
    };
    let mut parts = middle.split('.');
    let (Some(pid), Some(seq), Some(token), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !pid.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && !seq.is_empty()
        && seq.bytes().all(|b| b.is_ascii_digit())
        && token.len() == 16
        && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn generate_prev_sibling_path(target: &Path) -> io::Result<PathBuf> {
    let prefix = prev_sibling_prefix(target)?;
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty());
    let pid = std::process::id();
    for _ in 0..MAX_TEMP_FILE_ATTEMPTS {
        let (seq, token) = next_temp_seq_and_token();
        let name = format!("{prefix}{pid}.{seq}.{token:016x}.prev");
        let candidate = match parent {
            Some(dir) => dir.join(name),
            None => PathBuf::from(name),
        };
        match fs::symlink_metadata(&candidate) {
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        "exhausted attempts generating a unique .prev sibling path",
    ))
}

/// Two-phase crash-safe replacement helper: tries direct rename first, then falls back to moving
/// an existing `to` to a randomized `.prev` sibling before renaming `from` into `to`, rolling
/// `.prev` back into `to` if the second rename fails.
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub(super) fn rename_replace_two_phase_with<F>(
    from: &Path,
    to: &Path,
    mut rename_fn: F,
) -> io::Result<()>
where
    F: FnMut(&Path, &Path) -> io::Result<()>,
{
    match rename_fn(from, to) {
        Ok(()) => Ok(()),
        Err(direct_err) => {
            if fs::symlink_metadata(from).is_err() || fs::symlink_metadata(to).is_err() {
                return Err(direct_err);
            }
            let prev_path = generate_prev_sibling_path(to)?;
            rename_fn(to, &prev_path)?;
            match rename_fn(from, to) {
                Ok(()) => {
                    let _ = fs::remove_file(&prev_path);
                    Ok(())
                }
                Err(second_err) => {
                    let _ = rename_fn(&prev_path, to);
                    Err(second_err)
                }
            }
        }
    }
}

/// Recovers an interrupted two-phase `.prev` sibling back to `target` if `target` is missing.
///
/// Never overwrites an existing file or symlink at `target` and ignores symlinked `.prev` files.
/// Returns `Ok(true)` if a `.prev` sibling was recovered into `target`, or `Ok(false)` if
/// `target` already exists or no recoverable `.prev` sibling was found.
///
/// # Errors
///
/// Returns an [`io::Error`] if `target` fails path validation or if renaming the `.prev` sibling
/// back into `target` fails.
pub fn recover_prev_sibling_if_missing(target: &Path) -> io::Result<bool> {
    validate_output_file_path(target, "target file")?;
    match fs::symlink_metadata(target) {
        Ok(_) => return Ok(false),
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let prefix = prev_sibling_prefix(target)?;
    let parent = match target.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) => dir,
        None => Path::new("."),
    };
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };

    let mut best_candidate: Option<(Option<std::time::SystemTime>, PathBuf)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_valid_prev_sibling_name(name_str, &prefix) {
            continue;
        }
        let candidate = entry.path();
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let modified = meta.modified().ok();
        let replace = match &best_candidate {
            None => true,
            Some((best_mod, best_path)) => match (modified, *best_mod) {
                (Some(a), Some(b)) => a > b || (a == b && candidate > *best_path),
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => candidate > *best_path,
            },
        };
        if replace {
            best_candidate = Some((modified, candidate));
        }
    }

    let Some((_, prev_path)) = best_candidate else {
        return Ok(false);
    };

    fs::rename(&prev_path, target).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "failed to recover interrupted swap '{}' -> '{}': {err}",
                prev_path.display(),
                target.display()
            ),
        )
    })?;
    Ok(true)
}

/// Atomically renames `from` to `to`, using a bounded retry with crash-safe two-phase `.prev`
/// sibling swap on Windows where `fs::rename` does not overwrite an existing destination.
///
/// # Errors
///
/// Returns an [`io::Error`] if the rename fails.
pub fn rename_replace(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        const MAX_ATTEMPTS: usize = 5;
        let mut last_err = None;
        for attempt in 0..MAX_ATTEMPTS {
            match rename_replace_two_phase_with(from, to, |src, dst| fs::rename(src, dst)) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    last_err = Some(err);
                    if attempt + 1 < MAX_ATTEMPTS {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                }
            }
        }
        let err = last_err.unwrap_or_else(|| io::Error::other("unknown Windows rename error"));
        Err(io::Error::new(
            err.kind(),
            format!(
                "failed to atomically rename '{}' to '{}': {err}",
                from.display(),
                to.display()
            ),
        ))
    }
    #[cfg(not(target_os = "windows"))]
    {
        fs::rename(from, to).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to atomically rename '{}' to '{}': {err}",
                    from.display(),
                    to.display()
                ),
            )
        })
    }
}

/// Atomically writes `bytes` to `target` via an exclusive randomized sibling temporary file
/// (`0o600` on Unix), `sync_all()`, and atomic rename, cleaning up the temporary file on error.
///
/// # Errors
///
/// Returns an [`io::Error`] if `target` fails validation or if creating, writing, syncing,
/// or renaming the temporary file fails.
pub fn write_file_atomic(target: &Path, bytes: &[u8]) -> io::Result<()> {
    validate_output_file_path(target, "target file")?;
    let (tmp_path, mut file) = create_exclusive_sibling_temp_file(target, "write")?;

    let write_res = (|| -> io::Result<()> {
        file.write_all(bytes).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to write temporary file '{}': {err}",
                    tmp_path.display()
                ),
            )
        })?;
        file.sync_all().map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to sync temporary file '{}': {err}",
                    tmp_path.display()
                ),
            )
        })?;
        drop(file);
        rename_replace(&tmp_path, target)
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Creates a verified atomic backup copy of `source` at `backup` using an exclusive randomized
/// sibling temporary file (`0o600` on Unix), `sync_all()`, byte-length verification, and atomic
/// rename, cleaning up the temporary file on error.
///
/// # Errors
///
/// Returns an [`io::Error`] if `source` or `backup` fails validation, `source` is a symbolic
/// link or directory, or copying, syncing, renaming, or verifying the backup fails.
pub fn create_atomic_backup(source: &Path, backup: &Path) -> io::Result<()> {
    validate_output_file_path(source, "backup source")?;
    validate_output_file_path(backup, "backup destination")?;

    let source_meta = fs::symlink_metadata(source).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "failed to inspect source file '{}' for backup: {err}",
                source.display()
            ),
        )
    })?;
    if source_meta.file_type().is_symlink() || source_meta.is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "backup source must be a regular file",
        ));
    }
    let expected_len = source_meta.len();
    let (tmp_path, mut dst) = create_exclusive_sibling_temp_file(backup, "bak")?;

    let copy_res = (|| -> io::Result<()> {
        let mut open_src = OpenOptions::new();
        open_src.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            let nofollow = crate::path_guard::unix_o_nofollow_flag();
            if nofollow != 0 {
                open_src.custom_flags(nofollow);
            }
        }
        let mut src = open_src.open(source).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to open '{}' for pre-upgrade backup: {err}",
                    source.display()
                ),
            )
        })?;
        let copied = io::copy(&mut src, &mut dst).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to copy '{}' into pre-upgrade backup: {err}",
                    source.display()
                ),
            )
        })?;
        drop(src);
        if copied != expected_len {
            return Err(io::Error::other(format!(
                "pre-upgrade backup size mismatch for '{}' (expected {expected_len} bytes, copied {copied})",
                source.display()
            )));
        }
        dst.sync_all().map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to sync pre-upgrade backup '{}': {err}",
                    tmp_path.display()
                ),
            )
        })?;
        drop(dst);
        rename_replace(&tmp_path, backup)?;

        let verified_meta = fs::symlink_metadata(backup).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to verify pre-upgrade backup '{}': {err}",
                    backup.display()
                ),
            )
        })?;
        if verified_meta.len() != expected_len {
            return Err(io::Error::other(format!(
                "pre-upgrade backup verification failed for '{}' (expected {expected_len} bytes, found {})",
                backup.display(),
                verified_meta.len()
            )));
        }
        Ok(())
    })();

    if copy_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    copy_res
}
