//! Exclusive randomized sibling temporary file creation with owner-only permissions.

use std::collections::hash_map::RandomState;
#[cfg(unix)]
use std::fs;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use super::permissions::PRIVATE_FILE_MODE;
use crate::path_guard::validate_output_file_path;

/// Maximum number of `ErrorKind::AlreadyExists` retries when creating an exclusive sibling
/// temporary file.
pub const MAX_TEMP_FILE_ATTEMPTS: usize = 64;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Generates an unpredictable 64-bit token derived from `std::collections::hash_map::RandomState`,
/// the current process ID, and a monotonic atomic counter.
fn next_random_token(seq: u64) -> u64 {
    let state = RandomState::new();
    let mut hasher = state.build_hasher();
    hasher.write_u32(std::process::id());
    hasher.write_u64(seq);
    hasher.finish()
}

/// Allocates the next monotonic temporary-file sequence number and an unpredictable 64-bit token.
pub(super) fn next_temp_seq_and_token() -> (u64, u64) {
    let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let token = next_random_token(seq);
    (seq, token)
}

fn open_exclusive_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(PRIVATE_FILE_MODE);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE)) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(err);
        }
    }
    Ok(file)
}

pub(super) fn create_exclusive_temp_file_with_generator<F>(
    max_attempts: usize,
    mut make_path: F,
) -> io::Result<(PathBuf, File)>
where
    F: FnMut(usize) -> io::Result<PathBuf>,
{
    let attempts = max_attempts.max(1);
    for attempt in 0..attempts {
        let candidate = make_path(attempt)?;
        match open_exclusive_private_file(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(io::Error::new(
                    err.kind(),
                    format!(
                        "failed to create exclusive temporary file '{}': {err}",
                        candidate.display()
                    ),
                ));
            }
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        format!("exhausted {attempts} attempts creating an exclusive temporary file"),
    ))
}

/// Creates a new sibling temporary file next to `target` with an unpredictable randomized name,
/// `OpenOptions::create_new(true)` (`O_EXCL`), and owner-only (`0o600`) Unix permissions.
///
/// Retries up to [`MAX_TEMP_FILE_ATTEMPTS`] times if a generated path collides with an existing
/// file or symlink (`ErrorKind::AlreadyExists`).
///
/// # Errors
///
/// Returns an [`io::Error`] if `target` fails validation, lacks a valid UTF-8 file name,
/// exhausts all retry attempts, or encounters any other filesystem error.
pub fn create_exclusive_sibling_temp_file(
    target: &Path,
    suffix: &str,
) -> io::Result<(PathBuf, File)> {
    validate_output_file_path(target, "target file")?;
    let file_name = target.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "target path must include a valid UTF-8 file name",
        )
    })?;
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty());
    let pid = std::process::id();

    create_exclusive_temp_file_with_generator(MAX_TEMP_FILE_ATTEMPTS, |_| {
        let (seq, token) = next_temp_seq_and_token();
        let tmp_name = format!(".{file_name}.{suffix}.{pid}.{seq}.{token:016x}.tmp");
        Ok(match parent {
            Some(dir) => dir.join(tmp_name),
            None => PathBuf::from(tmp_name),
        })
    })
}
