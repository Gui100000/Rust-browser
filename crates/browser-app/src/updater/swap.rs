//! Staged executable writing, path validation, and atomic binary swap operations.

#[cfg(any(feature = "updater", test))]
use std::fs;
#[cfg(any(all(feature = "updater", feature = "net"), test))]
use std::path::PathBuf;
#[cfg(any(feature = "updater", test))]
use std::path::{Component, Path};
#[cfg(any(feature = "updater", test))]
use std::sync::atomic::AtomicU64;

#[cfg(all(feature = "updater", any(feature = "net", test)))]
use browser_core::VerifiedUpdate;

#[cfg(all(feature = "updater", any(feature = "net", test)))]
use super::APP_VERSION;
#[cfg(all(feature = "updater", any(feature = "net", test)))]
use super::gzip::{MAX_DECOMPRESSED_UPDATE_BYTES, decode_verified_update_payload};
#[cfg(all(not(unix), any(all(feature = "updater", feature = "net"), test)))]
use super::rollback::rollback_binary_swap;
#[cfg(all(feature = "updater", any(feature = "net", test)))]
use super::rollback::{
    PendingUpgradeMarker, pending_upgrade_marker_path, rollback_manifest_path,
    write_pending_upgrade_marker,
};
#[cfg(any(all(feature = "updater", feature = "net"), test))]
use super::rollback::{remove_file_if_exists, rollback_backup_path};

#[cfg(any(feature = "updater", test))]
pub(super) static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Result of a staged desktop binary atomic replacement.
#[cfg(all(feature = "updater", any(feature = "net", test)))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinarySwapReport {
    /// Path to the newly installed executable.
    pub target_exe: PathBuf,
    /// Path to the previous executable moved to `<exe>.old` for rollback.
    pub backup_exe: PathBuf,
    /// Verified artifact byte count checked against the manifest SHA-256 digest.
    pub verified_bytes: u64,
    /// Final executable byte count written to disk (after `.bin.gz` decompression if applicable).
    pub installed_bytes: u64,
}

#[cfg(any(feature = "updater", test))]
pub(super) fn validate_swap_path(path: &Path, label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!("{label} path must not be empty"));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(format!("{label} path must not contain NUL bytes"));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(format!(
            "{label} path must not contain '..' traversal components"
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("{label} path must not be a symbolic link"));
        }
        if meta.is_dir() {
            return Err(format!("{label} path must not be a directory"));
        }
    }
    Ok(())
}

/// Stages `executable_bytes` into an exclusive randomized sibling file next to `target_exe`,
/// syncing to disk and preserving Unix executable permissions on the open descriptor.
#[cfg(any(all(feature = "updater", feature = "net"), test))]
pub(super) fn stage_executable_file(
    target_exe: &Path,
    executable_bytes: &[u8],
) -> Result<PathBuf, String> {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return Err("in-place binary replacement is forbidden on mobile targets".to_owned());
    }

    validate_swap_path(target_exe, "target executable")?;
    if !target_exe.exists() {
        return Err(format!(
            "target executable '{}' does not exist",
            target_exe.display()
        ));
    }

    #[cfg(unix)]
    let staged_perms = {
        use std::os::unix::fs::PermissionsExt as _;
        let perms = match fs::metadata(target_exe) {
            Ok(meta) => meta.permissions(),
            Err(_) => fs::Permissions::from_mode(0o755),
        };
        Some(perms)
    };
    #[cfg(not(unix))]
    let staged_perms = None;

    browser_core::secure_fs::write_staged_file(target_exe, "staged", executable_bytes, staged_perms)
        .map_err(|err| {
            format!(
                "failed to stage verified binary next to '{}': {err}",
                target_exe.display()
            )
        })
}

/// Copies `target_exe` into `backup_exe` via [`browser_core::secure_fs::create_atomic_backup`]
/// (`O_NOFOLLOW`, exclusive sibling temp file, byte-length check, `sync_all()`, and atomic
/// rename) and preserves `target_exe`'s Unix executable permissions on `backup_exe`.
/// Used as the Unix fallback when `fs::hard_link` is unsupported (for example on FAT/exFAT/FUSE).
#[cfg(all(unix, any(all(feature = "updater", feature = "net"), test)))]
fn copy_executable_backup_with_fsync(target_exe: &Path, backup_exe: &Path) -> Result<(), String> {
    let source_meta = fs::symlink_metadata(target_exe).map_err(|err| {
        format!(
            "failed to inspect target executable '{}' for rollback backup: {err}",
            target_exe.display()
        )
    })?;
    if source_meta.file_type().is_symlink() || source_meta.is_dir() {
        return Err("target executable path must be a regular file".to_owned());
    }
    let target_perms = source_meta.permissions();

    browser_core::secure_fs::create_atomic_backup(target_exe, backup_exe).map_err(|err| {
        format!(
            "failed to copy target executable '{}' to rollback backup '{}': {err}",
            target_exe.display(),
            backup_exe.display()
        )
    })?;

    let backup_meta = fs::symlink_metadata(backup_exe).map_err(|err| {
        format!(
            "failed to inspect rollback backup '{}': {err}",
            backup_exe.display()
        )
    })?;
    if backup_meta.file_type().is_symlink() || backup_meta.is_dir() {
        let _ = fs::remove_file(backup_exe);
        return Err(format!(
            "rollback backup '{}' must be a regular file",
            backup_exe.display()
        ));
    }
    let backup_file = fs::File::open(backup_exe).map_err(|err| {
        let _ = fs::remove_file(backup_exe);
        format!(
            "failed to open rollback backup '{}' to apply permissions: {err}",
            backup_exe.display()
        )
    })?;
    backup_file.set_permissions(target_perms).map_err(|err| {
        let _ = fs::remove_file(backup_exe);
        format!(
            "failed to preserve executable permissions on rollback backup '{}': {err}",
            backup_exe.display()
        )
    })?;
    Ok(())
}

/// Creates `<target_exe>.old` on Unix via `link_fn` (`fs::hard_link`), falling back to an
/// fsynced permission-preserving copy if hard-linking fails (e.g. FAT/exFAT/FUSE mounts).
#[cfg(all(unix, any(all(feature = "updater", feature = "net"), test)))]
fn create_unix_rollback_backup_with_linker<L>(
    target_exe: &Path,
    backup_exe: &Path,
    mut link_fn: L,
) -> Result<(), String>
where
    L: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    match link_fn(target_exe, backup_exe) {
        Ok(()) => Ok(()),
        Err(_) => copy_executable_backup_with_fsync(target_exe, backup_exe),
    }
}

/// Atomically swaps a staged executable into `target_exe` while preserving `<target_exe>.old`.
///
/// - On `#[cfg(unix)]`, creates `<target_exe>.old` via hard link (falling back to an fsynced copy)
///   and atomically replaces `target_exe` in a single `fs::rename(&staged_path, target_exe)` so
///   there is never a missing-executable window.
/// - On `#[cfg(not(unix))]` (Windows), moves `target_exe` to `<target_exe>.old` first (required
///   for locked running `.exe` files) and then renames `staged_path` into `target_exe`, rolling
///   back on error.
#[cfg(any(all(feature = "updater", feature = "net"), test))]
pub(super) fn swap_staged_executable(
    target_exe: &Path,
    staged_path: &Path,
) -> Result<PathBuf, String> {
    swap_staged_executable_with_ops(
        target_exe,
        staged_path,
        |src, dst| fs::hard_link(src, dst),
        |src, dst| fs::rename(src, dst),
    )
}

#[cfg(any(all(feature = "updater", feature = "net"), test))]
pub(super) fn swap_staged_executable_with_ops<L, R>(
    target_exe: &Path,
    staged_path: &Path,
    link_fn: L,
    mut rename_fn: R,
) -> Result<PathBuf, String>
where
    L: FnMut(&Path, &Path) -> std::io::Result<()>,
    R: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    validate_swap_path(target_exe, "target executable")?;
    validate_swap_path(staged_path, "staged executable")?;
    let backup_exe = rollback_backup_path(target_exe);
    validate_swap_path(&backup_exe, "rollback backup")?;

    // Clear any stale `.old` backup before creating the new rollback backup.
    if let Err(err) = remove_file_if_exists(&backup_exe) {
        let _ = fs::remove_file(staged_path);
        return Err(format!(
            "failed to clear previous rollback backup '{}': {err}",
            backup_exe.display()
        ));
    }

    #[cfg(unix)]
    {
        if let Err(err) = create_unix_rollback_backup_with_linker(target_exe, &backup_exe, link_fn)
        {
            let _ = fs::remove_file(staged_path);
            return Err(format!(
                "failed to create rollback backup '{}' from '{}': {err}",
                backup_exe.display(),
                target_exe.display()
            ));
        }

        if let Err(err) = rename_fn(staged_path, target_exe) {
            let _ = fs::remove_file(staged_path);
            let _ = fs::remove_file(&backup_exe);
            return Err(format!(
                "failed to activate staged binary into '{}': {err}; previous executable left intact",
                target_exe.display()
            ));
        }

        Ok(backup_exe)
    }

    #[cfg(not(unix))]
    {
        let _ = link_fn;
        // Rename active executable -> `.old` (works even for a running `.exe` on Windows).
        if let Err(err) = rename_fn(target_exe, &backup_exe) {
            let _ = fs::remove_file(staged_path);
            return Err(format!(
                "failed to move current executable '{}' to '{}': {err}",
                target_exe.display(),
                backup_exe.display()
            ));
        }

        // Atomically move staged verified binary into `target_exe`, rolling back on failure.
        if let Err(err) = rename_fn(staged_path, target_exe) {
            let rollback_res = rollback_binary_swap(target_exe);
            let _ = fs::remove_file(staged_path);
            return match rollback_res {
                Ok(()) => Err(format!(
                    "failed to activate staged binary into '{}': {err}; rolled back cleanly to previous binary",
                    target_exe.display()
                )),
                Err(rb_err) => Err(format!(
                    "failed to activate staged binary into '{}': {err}; rollback from '{}' also failed: {rb_err}",
                    target_exe.display(),
                    backup_exe.display()
                )),
            };
        }

        Ok(backup_exe)
    }
}

/// Verifies `payload_bytes` against `verified.artifact` (streaming SHA-256 + exact byte length),
/// dispatches on `archive_format` (`bin.gz` via Pure-Rust `miniz_oxide` with a 512 MiB cap, or raw
/// `bin`), writes a sibling pending-upgrade marker, writes the executable to a sibling staging
/// file, preserves `<target_exe>.old`, and atomically swaps the staged binary into `target_exe`.
#[cfg(all(feature = "updater", any(feature = "net", test)))]
pub fn stage_and_swap_binary(
    target_exe: &Path,
    payload_bytes: &[u8],
    verified: &VerifiedUpdate,
) -> Result<BinarySwapReport, String> {
    stage_and_swap_binary_with_limit(
        target_exe,
        payload_bytes,
        verified,
        MAX_DECOMPRESSED_UPDATE_BYTES,
    )
}

#[cfg(all(feature = "updater", any(feature = "net", test)))]
pub(super) fn stage_and_swap_binary_with_limit(
    target_exe: &Path,
    payload_bytes: &[u8],
    verified: &VerifiedUpdate,
    max_decompressed_bytes: usize,
) -> Result<BinarySwapReport, String> {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return Err("in-place binary replacement is forbidden on mobile targets".to_owned());
    }

    validate_swap_path(target_exe, "target executable")?;
    if !target_exe.exists() {
        return Err(format!(
            "target executable '{}' does not exist",
            target_exe.display()
        ));
    }

    // 1. Verify exact byte length + SHA-256 digest before decompression or touching disk.
    let (executable_bytes, verified_bytes) =
        decode_verified_update_payload(payload_bytes, verified, max_decompressed_bytes)?;
    let installed_bytes = executable_bytes.len() as u64;

    let backup_exe = rollback_backup_path(target_exe);
    validate_swap_path(&backup_exe, "rollback backup")?;
    let marker_path = pending_upgrade_marker_path(target_exe);
    validate_swap_path(&marker_path, "pending-upgrade marker")?;

    // 2. Write and fsync the verified (and decompressed) executable to an exclusive randomized
    // sibling staging file, applying Unix executable permissions directly on the open descriptor.
    let staged_path = stage_executable_file(target_exe, &executable_bytes)?;

    // 3. Persist the pending-upgrade marker before swapping binaries so a crash triggers rollback.
    let marker = PendingUpgradeMarker {
        new_version: verified.version.to_string(),
        previous_version: APP_VERSION.to_owned(),
        boot_attempts: 0,
        migrated_backups: Vec::new(),
    };
    if let Err(err) = write_pending_upgrade_marker(&marker_path, &marker) {
        let _ = fs::remove_file(&staged_path);
        return Err(err);
    }
    let manifest_path = rollback_manifest_path(target_exe);
    if validate_swap_path(&manifest_path, "rollback manifest").is_ok() {
        let _ = remove_file_if_exists(&manifest_path);
    }

    // 4. Preserve `<target_exe>.old` and atomically swap the staged binary into `target_exe`.
    let backup_exe = match swap_staged_executable(target_exe, &staged_path) {
        Ok(backup) => backup,
        Err(err) => {
            let _ = fs::remove_file(&marker_path);
            return Err(err);
        }
    };

    Ok(BinarySwapReport {
        target_exe: target_exe.to_path_buf(),
        backup_exe,
        verified_bytes,
        installed_bytes,
    })
}
