//! Descriptor-hardened staged file writes for atomic binary/artifact swaps.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use super::temp_files::create_exclusive_sibling_temp_file;

pub(super) fn write_staged_file_with_perm_applier<F>(
    target: &Path,
    suffix: &str,
    bytes: &[u8],
    apply_permissions: F,
) -> io::Result<PathBuf>
where
    F: FnOnce(&File) -> io::Result<()>,
{
    let (staged_path, mut file) = create_exclusive_sibling_temp_file(target, suffix)?;

    let stage_res = (|| -> io::Result<()> {
        file.write_all(bytes).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to write staged file '{}': {err}",
                    staged_path.display()
                ),
            )
        })?;
        file.sync_all().map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to sync staged file '{}': {err}",
                    staged_path.display()
                ),
            )
        })?;
        apply_permissions(&file).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to set permissions on staged file '{}': {err}",
                    staged_path.display()
                ),
            )
        })?;
        drop(file);
        Ok(())
    })();

    if let Err(err) = stage_res {
        let _ = fs::remove_file(&staged_path);
        return Err(err);
    }
    Ok(staged_path)
}

/// Creates an exclusive randomized sibling staged file next to `target`, writes and fsyncs
/// `bytes`, applies optional `permissions` directly on the open [`File`] handle before closing
/// it, and removes the staged file if any write, sync, or permission step fails.
///
/// Returns the path of the staged file on success so the caller can perform an atomic swap.
///
/// # Errors
///
/// Returns an [`io::Error`] if `target` fails validation or if creating, writing, syncing, or
/// updating permissions on the staged file fails.
pub fn write_staged_file(
    target: &Path,
    suffix: &str,
    bytes: &[u8],
    permissions: Option<fs::Permissions>,
) -> io::Result<PathBuf> {
    write_staged_file_with_perm_applier(target, suffix, bytes, |file| {
        if let Some(perms) = permissions {
            file.set_permissions(perms)?;
        }
        Ok(())
    })
}
