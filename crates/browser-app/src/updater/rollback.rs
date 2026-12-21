//! Boot-verification markers, rollback manifests, profile backup restoration, and binary rollback.

#[cfg(any(feature = "updater", test))]
use std::fs;
#[cfg(any(feature = "updater", test))]
use std::path::{Path, PathBuf};
#[cfg(any(feature = "updater", test))]
use std::sync::atomic::Ordering;

#[cfg(any(feature = "updater", test))]
use super::swap::{STAGE_COUNTER, validate_swap_path};

/// Sibling marker filename written before swapping binaries so failed boots roll back automatically.
#[cfg(feature = "updater")]
pub const PENDING_UPGRADE_MARKER_FILENAME: &str = ".browser-app.upgrade-pending.json";

/// Sibling manifest filename preserving migrated profile backup metadata alongside `<exe>.old`
/// after healthy startup so manual `--rollback-update` can also restore pre-upgrade profile files.
#[cfg(feature = "updater")]
pub const ROLLBACK_MANIFEST_FILENAME: &str = ".browser-app.rollback-manifest.json";

/// Sibling filename prefix used for Windows-safe rename-aside temporary files during rollback.
#[cfg(any(feature = "updater", test))]
const ROLLBACK_TEMP_PREFIX: &str = ".rollback-tmp.";

/// A migrated profile state file and its sibling pre-upgrade `.bak` snapshot.
#[cfg(feature = "updater")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MigratedStateBackup {
    /// Path to the migrated profile file (for example, `config.toml`, `tabs.redb`, or `audit.redb`).
    pub target_path: PathBuf,
    /// Path to the sibling `.bak` snapshot created before migration.
    pub backup_path: PathBuf,
}

/// Sibling marker persisted during an upgrade so startup can verify healthy boot or roll back.
#[cfg(feature = "updater")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingUpgradeMarker {
    /// Semantic version of the newly installed binary.
    pub new_version: String,
    /// Semantic version of the previous binary preserved at `<exe>.old`.
    pub previous_version: String,
    /// Number of startup attempts observed since the upgrade was installed.
    pub boot_attempts: u32,
    /// Migrated profile files and their pre-upgrade `.bak` snapshots recorded during startup.
    #[serde(default)]
    pub migrated_backups: Vec<MigratedStateBackup>,
}

/// Sibling manifest preserved alongside `<exe>.old` after healthy startup so manual
/// `--rollback-update` can restore both the previous binary and migrated profile snapshots.
#[cfg(feature = "updater")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RollbackManifest {
    /// Semantic version of the newly installed binary.
    pub new_version: String,
    /// Semantic version of the previous binary preserved at `<exe>.old`.
    pub previous_version: String,
    /// Migrated profile files and their pre-upgrade `.bak` snapshots.
    #[serde(default)]
    pub migrated_backups: Vec<MigratedStateBackup>,
}

/// Outcome of inspecting the sibling pending-upgrade marker during startup.
#[cfg(feature = "updater")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeBootStatus {
    /// No pending upgrade marker was found; normal startup proceeds.
    None,
    /// First boot after an upgrade; marker `boot_attempts` was incremented and awaits healthy boot.
    PendingVerification(PendingUpgradeMarker),
    /// A prior boot failed before clearing the marker and `<exe>.old` (plus any recorded profile
    /// `.bak` snapshots) was restored automatically.
    RolledBack {
        /// Version that failed to complete healthy startup (if readable from the marker).
        failed_version: String,
        /// Previous version restored from `<exe>.old` (if readable from the marker).
        previous_version: String,
        /// Profile state files restored from their pre-upgrade `.bak` snapshots.
        restored_profile_files: Vec<PathBuf>,
    },
}

/// Computes the sibling `.old` rollback path for `target_exe` (compatible with Windows
/// running-executable rename semantics).
#[cfg(any(feature = "updater", test))]
#[must_use]
pub fn rollback_backup_path(target_exe: &Path) -> PathBuf {
    let mut os = target_exe.as_os_str().to_os_string();
    os.push(".old");
    PathBuf::from(os)
}

/// Computes the sibling `.browser-app.upgrade-pending.json` marker path for `target_exe`.
#[cfg(feature = "updater")]
#[must_use]
pub fn pending_upgrade_marker_path(target_exe: &Path) -> PathBuf {
    match target_exe.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            parent.join(PENDING_UPGRADE_MARKER_FILENAME)
        }
        _ => PathBuf::from(PENDING_UPGRADE_MARKER_FILENAME),
    }
}

/// Computes the sibling `.browser-app.rollback-manifest.json` path for `target_exe`.
#[cfg(feature = "updater")]
#[must_use]
pub fn rollback_manifest_path(target_exe: &Path) -> PathBuf {
    match target_exe.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(ROLLBACK_MANIFEST_FILENAME),
        _ => PathBuf::from(ROLLBACK_MANIFEST_FILENAME),
    }
}

#[cfg(feature = "updater")]
pub(super) fn write_pending_upgrade_marker(
    marker_path: &Path,
    marker: &PendingUpgradeMarker,
) -> Result<(), String> {
    validate_swap_path(marker_path, "pending-upgrade marker")?;
    let json = serde_json::to_vec_pretty(marker)
        .map_err(|err| format!("failed to serialize pending-upgrade marker: {err}"))?;
    browser_core::secure_fs::write_file_atomic(marker_path, &json).map_err(|err| {
        format!(
            "failed to persist pending-upgrade marker '{}': {err}",
            marker_path.display()
        )
    })
}

#[cfg(feature = "updater")]
fn write_rollback_manifest(
    manifest_path: &Path,
    manifest: &RollbackManifest,
) -> Result<(), String> {
    validate_swap_path(manifest_path, "rollback manifest")?;
    let json = serde_json::to_vec_pretty(manifest)
        .map_err(|err| format!("failed to serialize rollback manifest: {err}"))?;
    browser_core::secure_fs::write_file_atomic(manifest_path, &json).map_err(|err| {
        format!(
            "failed to persist rollback manifest '{}': {err}",
            manifest_path.display()
        )
    })
}

#[cfg(feature = "updater")]
pub(super) fn validate_migrated_backup_pair(record: &MigratedStateBackup) -> Result<(), String> {
    validate_swap_path(&record.target_path, "migrated profile target")?;
    validate_swap_path(&record.backup_path, "migrated profile backup")?;
    browser_core::path_guard::validate_output_file_path(
        &record.target_path,
        "migrated profile target",
    )
    .map_err(|err| err.to_string())?;
    browser_core::path_guard::validate_output_file_path(
        &record.backup_path,
        "migrated profile backup",
    )
    .map_err(|err| err.to_string())?;

    if !browser_core::is_valid_backup_path_for(&record.target_path, &record.backup_path) {
        let expected_backup = browser_core::backup_path_for(&record.target_path);
        return Err(format!(
            "migrated profile backup '{}' does not match expected sibling backup path '{}' or '<target>.v{{N}}.bak'",
            record.backup_path.display(),
            expected_backup.display()
        ));
    }
    Ok(())
}

#[cfg(feature = "updater")]
pub(super) fn restore_migrated_state_backups(
    backups: &[MigratedStateBackup],
) -> Result<Vec<PathBuf>, String> {
    for record in backups {
        validate_migrated_backup_pair(record)?;
        match fs::symlink_metadata(&record.backup_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(format!(
                        "migrated profile backup '{}' must be a regular file",
                        record.backup_path.display()
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to inspect migrated profile backup '{}': {err}",
                    record.backup_path.display()
                ));
            }
        }
    }

    let mut restored = Vec::new();
    for record in backups {
        match fs::symlink_metadata(&record.backup_path) {
            Ok(_) => {
                // Atomically copy `.bak` -> randomized sibling temp -> `sync_all` -> rename onto
                // `target_path` so `.bak` is never overwritten or deleted even if a restore fails.
                browser_core::secure_fs::create_atomic_backup(
                    &record.backup_path,
                    &record.target_path,
                )
                .map_err(|err| {
                    format!(
                        "failed to restore '{}' from '{}': {err}; pre-upgrade backup preserved intact",
                        record.target_path.display(),
                        record.backup_path.display()
                    )
                })?;
                restored.push(record.target_path.clone());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to inspect migrated profile backup '{}': {err}",
                    record.backup_path.display()
                ));
            }
        }
    }
    Ok(restored)
}

#[cfg(feature = "updater")]
fn append_unique_backups(
    dest: &mut Vec<MigratedStateBackup>,
    additions: &[MigratedStateBackup],
) -> bool {
    let mut changed = false;
    for item in additions {
        if !dest.contains(item) {
            dest.push(item.clone());
            changed = true;
        }
    }
    changed
}

/// Appends migrated profile `.bak` backup records to the active sibling pending-upgrade marker
/// on disk so both automatic rollback and manual `--rollback-update` can restore them.
#[cfg(feature = "updater")]
pub fn record_migrated_state_backups(
    target_exe: &Path,
    backups: &[MigratedStateBackup],
) -> Result<(), String> {
    if backups.is_empty() {
        return Ok(());
    }
    for record in backups {
        validate_migrated_backup_pair(record)?;
    }
    let marker_path = pending_upgrade_marker_path(target_exe);
    if !marker_path.exists() {
        return Ok(());
    }
    validate_swap_path(&marker_path, "pending-upgrade marker")?;
    let raw = fs::read(&marker_path).map_err(|err| {
        format!(
            "failed to read pending-upgrade marker '{}': {err}",
            marker_path.display()
        )
    })?;
    let mut marker: PendingUpgradeMarker = serde_json::from_slice(&raw).map_err(|err| {
        format!(
            "failed to parse pending-upgrade marker '{}': {err}",
            marker_path.display()
        )
    })?;
    if append_unique_backups(&mut marker.migrated_backups, backups) {
        write_pending_upgrade_marker(&marker_path, &marker)?;
    }
    Ok(())
}

#[cfg(feature = "updater")]
fn collect_rollback_backups(target_exe: &Path) -> Result<Vec<MigratedStateBackup>, String> {
    let mut backups = Vec::new();
    let marker_path = pending_upgrade_marker_path(target_exe);
    if marker_path.exists() {
        validate_swap_path(&marker_path, "pending-upgrade marker")?;
        if let Ok(raw) = fs::read(&marker_path)
            && let Ok(marker) = serde_json::from_slice::<PendingUpgradeMarker>(&raw)
        {
            append_unique_backups(&mut backups, &marker.migrated_backups);
        }
    }

    let manifest_path = rollback_manifest_path(target_exe);
    if manifest_path.exists() {
        validate_swap_path(&manifest_path, "rollback manifest")?;
        let raw = fs::read(&manifest_path).map_err(|err| {
            format!(
                "failed to read rollback manifest '{}': {err}",
                manifest_path.display()
            )
        })?;
        let manifest: RollbackManifest = serde_json::from_slice(&raw).map_err(|err| {
            format!(
                "failed to parse rollback manifest '{}': {err}",
                manifest_path.display()
            )
        })?;
        append_unique_backups(&mut backups, &manifest.migrated_backups);
    }

    Ok(backups)
}

#[cfg(any(feature = "updater", test))]
pub(super) fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("failed to remove '{}': {err}", path.display())),
    }
}

/// Computes a validated sibling `.rollback-tmp.<pid>.<seq>` path for displacing `target_exe`
/// during Windows-safe rollback swaps.
#[cfg(any(feature = "updater", test))]
pub(super) fn rollback_temp_path(target_exe: &Path, pid: u32, seq: u64) -> PathBuf {
    let name = format!("{ROLLBACK_TEMP_PREFIX}{pid}.{seq}");
    match target_exe.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

/// Best-effort startup cleanup that removes stale sibling `.rollback-tmp.*` files left behind
/// by Windows locked-file rollback swaps. Symlinks and directories are skipped.
#[cfg(any(feature = "updater", test))]
pub fn cleanup_stale_rollback_temp_files(target_exe: &Path) {
    let parent = match target_exe.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if !name_str.starts_with(ROLLBACK_TEMP_PREFIX) {
            continue;
        }
        let path = entry.path();
        if validate_swap_path(&path, "stale rollback temporary file").is_ok() {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Restores `<target_exe>.old` back to `target_exe` after a failed or unwanted upgrade.
///
/// On Unix, atomically overwrites `target_exe` in a single rename so there is no missing-binary
/// window. On Windows, uses a rename-aside sequence (`target_exe` -> `.rollback-tmp.<pid>.<seq>`,
/// `<target_exe>.old` -> `target_exe`) so rollback succeeds even while `target_exe` is running.
#[cfg(any(feature = "updater", test))]
pub fn rollback_binary_swap(target_exe: &Path) -> Result<(), String> {
    let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let displaced_path = rollback_temp_path(target_exe, std::process::id(), seq);
    rollback_binary_swap_with_rename(target_exe, &displaced_path, |src, dst| fs::rename(src, dst))
}

#[cfg(any(feature = "updater", test))]
pub(super) fn rollback_binary_swap_with_rename<F>(
    target_exe: &Path,
    displaced_path: &Path,
    mut rename_fn: F,
) -> Result<(), String>
where
    F: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    validate_swap_path(target_exe, "target executable")?;
    let backup_exe = rollback_backup_path(target_exe);
    validate_swap_path(&backup_exe, "rollback backup")?;
    validate_swap_path(displaced_path, "rollback temporary executable")?;

    if !backup_exe.exists() {
        return Err(format!(
            "no rollback backup found at '{}'",
            backup_exe.display()
        ));
    }

    #[cfg(unix)]
    {
        rename_fn(&backup_exe, target_exe).map_err(|err| {
            format!(
                "failed to restore rollback backup '{}' to '{}': {err}",
                backup_exe.display(),
                target_exe.display()
            )
        })?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let displaced = if target_exe.exists() {
            if fs::symlink_metadata(displaced_path).is_ok() {
                remove_file_if_exists(displaced_path)?;
            }
            rename_fn(target_exe, displaced_path).map_err(|err| {
                format!(
                    "failed to move active executable '{}' aside to '{}' during rollback: {err}",
                    target_exe.display(),
                    displaced_path.display()
                )
            })?;
            true
        } else {
            false
        };

        if let Err(err) = rename_fn(&backup_exe, target_exe) {
            if displaced {
                return match rename_fn(displaced_path, target_exe) {
                    Ok(()) => Err(format!(
                        "failed to restore rollback backup '{}' to '{}': {err}; restored previous executable cleanly",
                        backup_exe.display(),
                        target_exe.display()
                    )),
                    Err(restore_err) => Err(format!(
                        "failed to restore rollback backup '{}' to '{}': {err}; failed to restore displaced executable '{}': {restore_err}",
                        backup_exe.display(),
                        target_exe.display(),
                        displaced_path.display()
                    )),
                };
            }
            return Err(format!(
                "failed to restore rollback backup '{}' to '{}': {err}",
                backup_exe.display(),
                target_exe.display()
            ));
        }

        // Best-effort cleanup of the displaced executable; ignore locked-file errors on Windows.
        // Any remaining `.rollback-tmp.*` sibling file is cleaned up on the next healthy launch.
        if displaced {
            let _ = fs::remove_file(displaced_path);
        }

        Ok(())
    }
}

/// Checks the sibling pending-upgrade marker during startup.
///
/// - If no marker exists, returns [`UpgradeBootStatus::None`].
/// - If a marker exists with `boot_attempts == 0`, increments `boot_attempts` to `1` on disk and
///   returns [`UpgradeBootStatus::PendingVerification`].
/// - If a marker exists with `boot_attempts >= 1` (or cannot be parsed), assumes a prior launch
///   crashed before completing healthy initialization, atomically restores any recorded pre-upgrade
///   profile `.bak` snapshots, restores `<exe>.old`, removes the marker, and returns
///   [`UpgradeBootStatus::RolledBack`].
#[cfg(feature = "updater")]
pub fn begin_upgrade_boot_check(target_exe: &Path) -> Result<UpgradeBootStatus, String> {
    let marker_path = pending_upgrade_marker_path(target_exe);
    if !marker_path.exists() {
        return Ok(UpgradeBootStatus::None);
    }

    validate_swap_path(&marker_path, "pending-upgrade marker")?;
    let raw = fs::read(&marker_path).map_err(|err| {
        format!(
            "failed to read pending-upgrade marker '{}': {err}",
            marker_path.display()
        )
    })?;

    let manifest_path = rollback_manifest_path(target_exe);
    match serde_json::from_slice::<PendingUpgradeMarker>(&raw) {
        Ok(mut marker) if marker.boot_attempts == 0 => {
            marker.boot_attempts = 1;
            write_pending_upgrade_marker(&marker_path, &marker)?;
            Ok(UpgradeBootStatus::PendingVerification(marker))
        }
        Ok(marker) => {
            let backup_exe = rollback_backup_path(target_exe);
            validate_swap_path(target_exe, "target executable")?;
            validate_swap_path(&backup_exe, "rollback backup")?;
            if !backup_exe.exists() {
                return Err(format!(
                    "no rollback backup found at '{}'",
                    backup_exe.display()
                ));
            }
            let restored_profile_files = restore_migrated_state_backups(&marker.migrated_backups)?;
            rollback_binary_swap(target_exe)?;
            let _ = remove_file_if_exists(&marker_path);
            let _ = remove_file_if_exists(&manifest_path);
            Ok(UpgradeBootStatus::RolledBack {
                failed_version: marker.new_version,
                previous_version: marker.previous_version,
                restored_profile_files,
            })
        }
        Err(_) => {
            rollback_binary_swap(target_exe)?;
            let _ = remove_file_if_exists(&marker_path);
            let _ = remove_file_if_exists(&manifest_path);
            Ok(UpgradeBootStatus::RolledBack {
                failed_version: "unknown".to_owned(),
                previous_version: "previous".to_owned(),
                restored_profile_files: Vec::new(),
            })
        }
    }
}

/// Clears the pending-upgrade marker after healthy initialization while preserving
/// `<target_exe>.old` and any recorded migrated profile backup manifest so manual
/// `--rollback-update` remains available, and cleans up any stale `.rollback-tmp.*` sibling files.
#[cfg(feature = "updater")]
pub fn complete_upgrade_boot_check(target_exe: &Path) -> Result<(), String> {
    let marker_path = pending_upgrade_marker_path(target_exe);
    let manifest_path = rollback_manifest_path(target_exe);

    if marker_path.exists() {
        validate_swap_path(&marker_path, "pending-upgrade marker")?;
        if let Ok(raw) = fs::read(&marker_path)
            && let Ok(marker) = serde_json::from_slice::<PendingUpgradeMarker>(&raw)
        {
            if marker.migrated_backups.is_empty() {
                if validate_swap_path(&manifest_path, "rollback manifest").is_ok() {
                    let _ = remove_file_if_exists(&manifest_path);
                }
            } else {
                for record in &marker.migrated_backups {
                    validate_migrated_backup_pair(record)?;
                }
                let manifest = RollbackManifest {
                    new_version: marker.new_version,
                    previous_version: marker.previous_version,
                    migrated_backups: marker.migrated_backups,
                };
                write_rollback_manifest(&manifest_path, &manifest)?;
            }
        }
    }

    remove_file_if_exists(&marker_path)?;
    cleanup_stale_rollback_temp_files(target_exe);
    Ok(())
}

/// Restores `<target_exe>.old` alongside any recorded migrated profile `.bak` snapshots, then
/// removes the sibling pending-upgrade marker and rollback manifest.
#[cfg(feature = "updater")]
pub fn rollback_update_at(target_exe: &Path) -> Result<String, String> {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return Err(
            "in-place binary rollback is disabled on mobile targets; use the platform app store"
                .to_owned(),
        );
    }
    validate_swap_path(target_exe, "target executable")?;
    let backup_exe = rollback_backup_path(target_exe);
    validate_swap_path(&backup_exe, "rollback backup")?;
    if !backup_exe.exists() {
        return Err(format!(
            "no rollback backup found at '{}'",
            backup_exe.display()
        ));
    }

    let migrated_backups = collect_rollback_backups(target_exe)?;
    let restored_profile_files = restore_migrated_state_backups(&migrated_backups)?;

    rollback_binary_swap(target_exe)?;
    let marker_path = pending_upgrade_marker_path(target_exe);
    remove_file_if_exists(&marker_path)?;
    let manifest_path = rollback_manifest_path(target_exe);
    remove_file_if_exists(&manifest_path)?;

    if restored_profile_files.is_empty() {
        Ok(format!(
            "restored previous browser-app binary from '{}' and cleared any pending-upgrade marker",
            backup_exe.display()
        ))
    } else {
        let restored_list = restored_profile_files
            .iter()
            .map(|path| format!("'{}'", path.display()))
            .collect::<Vec<_>>()
            .join(", ");
        Ok(format!(
            "restored previous browser-app binary from '{}', restored pre-upgrade profile snapshots ({restored_list}), and cleared any pending-upgrade marker",
            backup_exe.display()
        ))
    }
}
