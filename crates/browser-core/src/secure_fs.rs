//! Shared Pure-Rust secure filesystem primitives for private directories, owner-only
//! file permission hardening, exclusive randomized temporary files, atomic writes/backups,
//! and descriptor-hardened staged binary writes.
//!
//! Uses only `std` primitives (`OpenOptions`, `DirBuilder`, `RandomState`, `AtomicU64`, and
//! `#[cfg(unix)]` permission/open extensions) so default, Windows, and `--no-default-features`
//! mobile builds incur zero additional crate dependencies and zero `unsafe` code.

use std::collections::hash_map::RandomState;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::path_guard::{validate_output_dir_path, validate_output_file_path};

/// Maximum number of `ErrorKind::AlreadyExists` retries when creating an exclusive sibling
/// temporary file.
pub const MAX_TEMP_FILE_ATTEMPTS: usize = 64;

/// Owner-only Unix mode (`rwx------`) enforced for private profile directories.
#[cfg(unix)]
pub const PRIVATE_DIR_MODE: u32 = 0o700;

/// Owner-only Unix mode (`rw-------`) enforced for private config, backup, and store files.
#[cfg(unix)]
pub const PRIVATE_FILE_MODE: u32 = 0o600;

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

/// Validates and recursively creates `dir` (and any missing parent segments) without following
/// symbolic links, enforcing Unix `0o700` permissions on newly created segments and on `dir`
/// itself.
///
/// Pre-existing ancestor directories above `dir` are never `chmod`'d so shared system roots
/// such as `/tmp` or `~/.config` retain their original permissions.
///
/// # Errors
///
/// Returns an [`io::Error`] if `dir` or its deepest existing ancestor is a symbolic link or
/// non-directory, contains traversal/`NUL` components, or if directory creation or permission
/// hardening fails.
pub fn ensure_private_dir(dir: &Path, label: &str) -> io::Result<()> {
    validate_output_dir_path(dir, label)?;

    let mut missing_dirs: Vec<PathBuf> = Vec::new();
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if ancestor.file_name().is_some() && meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("{label} ancestor must not be a symbolic link"),
                    ));
                }
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "{label} ancestor '{}' exists and is not a directory",
                            ancestor.display()
                        ),
                    ));
                }
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                missing_dirs.push(ancestor.to_path_buf());
            }
            Err(err) => {
                return Err(io::Error::new(
                    err.kind(),
                    format!(
                        "failed to inspect {label} ancestor '{}': {err}",
                        ancestor.display()
                    ),
                ));
            }
        }
    }

    for segment in missing_dirs.into_iter().rev() {
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(PRIVATE_DIR_MODE);
        }
        match builder.create(&segment) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(io::Error::new(
                    err.kind(),
                    format!("failed to create {label} '{}': {err}", segment.display()),
                ));
            }
        }
        verify_and_harden_dir(&segment, label)?;
    }

    verify_and_harden_dir(dir, label)
}

fn verify_and_harden_dir(dir: &Path, label: &str) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("failed to inspect {label} '{}': {err}", dir.display()),
        )
    })?;
    if dir.file_name().is_some() && meta.file_type().is_symlink() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("{label} '{}' must not be a symbolic link", dir.display()),
        ));
    }
    if !meta.is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("{label} '{}' is not a directory", dir.display()),
        ));
    }
    #[cfg(unix)]
    if dir.file_name().is_some() {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(PRIVATE_DIR_MODE)).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to restrict permissions on {label} '{}': {err}",
                    dir.display()
                ),
            )
        })?;
    }
    Ok(())
}

/// Validates `path`, rejects symbolic links and directories, and enforces owner-only `0o600`
/// permissions on `#[cfg(unix)]` via the open file descriptor (`O_NOFOLLOW` + `fchmod`).
///
/// On non-Unix platforms, validates path safety and verifies `path` is a regular file without
/// opening a competing file handle (avoiding Windows mandatory lock contention).
///
/// # Errors
///
/// Returns an [`io::Error`] if `path` is invalid, missing, a symbolic link, a directory, or
/// if restricting permissions fails.
pub fn harden_file_permissions(path: &Path, label: &str) -> io::Result<()> {
    validate_output_file_path(path, label)?;

    let meta = fs::symlink_metadata(path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("failed to inspect {label} '{}': {err}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("{label} '{}' must not be a symbolic link", path.display()),
        ));
    }
    if meta.is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("{label} '{}' must not be a directory", path.display()),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut options = OpenOptions::new();
        options.read(true);
        let nofollow = crate::path_guard::unix_o_nofollow_flag();
        if nofollow != 0 {
            options.custom_flags(nofollow);
        }
        let file = options.open(path).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to open {label} '{}' for permission hardening: {err}",
                    path.display()
                ),
            )
        })?;
        file.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))
            .map_err(|err| {
                io::Error::new(
                    err.kind(),
                    format!(
                        "failed to restrict permissions on {label} '{}': {err}",
                        path.display()
                    ),
                )
            })?;
    }

    Ok(())
}

/// Opens or creates a private read-write file at `path` with owner-only (`0o600`) Unix
/// permissions and `O_NOFOLLOW`, tightening existing files via `File::set_permissions` on
/// the open file descriptor.
///
/// # Errors
///
/// Returns an [`io::Error`] if `path` fails validation, cannot be opened, or permission
/// hardening fails.
pub fn open_private_read_write_file(path: &Path, label: &str) -> io::Result<File> {
    validate_output_file_path(path, label)?;

    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(PRIVATE_FILE_MODE);
        let nofollow = crate::path_guard::unix_o_nofollow_flag();
        if nofollow != 0 {
            options.custom_flags(nofollow);
        }
    }

    let file = options.open(path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("failed to open {label} file '{}': {err}", path.display()),
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))
            .map_err(|err| {
                io::Error::new(
                    err.kind(),
                    format!(
                        "failed to restrict permissions on {label} '{}': {err}",
                        path.display()
                    ),
                )
            })?;
    }

    Ok(file)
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

fn create_exclusive_temp_file_with_generator<F>(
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
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let token = next_random_token(seq);
        let tmp_name = format!(".{file_name}.{suffix}.{pid}.{seq}.{token:016x}.tmp");
        Ok(match parent {
            Some(dir) => dir.join(tmp_name),
            None => PathBuf::from(tmp_name),
        })
    })
}

/// Atomically renames `from` to `to`, using a bounded retry with remove-target fallback on
/// Windows where `fs::rename` does not overwrite an existing destination.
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
            match fs::rename(from, to) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if to.exists() && fs::remove_file(to).is_ok() {
                        match fs::rename(from, to) {
                            Ok(()) => return Ok(()),
                            Err(retry_err) => last_err = Some(retry_err),
                        }
                    } else {
                        last_err = Some(err);
                    }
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

fn write_staged_file_with_perm_applier<F>(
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

#[cfg(test)]
mod tests {
    use super::*;

    static SECURE_FS_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir(label: &str) -> PathBuf {
        let seq = SECURE_FS_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rust-browser-secure-fs-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test root dir");
        dir
    }

    #[test]
    fn exclusive_temp_file_retries_on_already_exists_and_succeeds() {
        let root = unique_test_dir("retry-ok");
        let existing_a = root.join("collision-0.tmp");
        let existing_b = root.join("collision-1.tmp");
        let fresh = root.join("fresh-2.tmp");
        fs::write(&existing_a, b"taken-0").expect("seed collision 0");
        fs::write(&existing_b, b"taken-1").expect("seed collision 1");

        let candidates = [existing_a.clone(), existing_b.clone(), fresh.clone()];
        let mut attempts_seen = 0usize;
        let (chosen_path, mut file) = create_exclusive_temp_file_with_generator(5, |idx| {
            attempts_seen += 1;
            Ok(candidates[idx].clone())
        })
        .expect("should succeed on third attempt");

        assert_eq!(attempts_seen, 3);
        assert_eq!(chosen_path, fresh);
        file.write_all(b"new-content").expect("write temp file");
        drop(file);
        assert_eq!(fs::read(&existing_a).expect("read a"), b"taken-0");
        assert_eq!(fs::read(&existing_b).expect("read b"), b"taken-1");
        assert_eq!(fs::read(&fresh).expect("read fresh"), b"new-content");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exclusive_temp_file_fails_when_retries_exhausted() {
        let root = unique_test_dir("retry-exhausted");
        let existing = root.join("always-taken.tmp");
        fs::write(&existing, b"occupied").expect("seed occupied file");

        let mut attempts_seen = 0usize;
        let err = create_exclusive_temp_file_with_generator(4, |_| {
            attempts_seen += 1;
            Ok(existing.clone())
        })
        .expect_err("exhausted retries must fail");

        assert_eq!(attempts_seen, 4);
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read(&existing).expect("existing untouched"),
            b"occupied"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exclusive_sibling_temp_files_use_distinct_randomized_names() {
        let root = unique_test_dir("randomized-names");
        let target = root.join("config.toml");

        let (p1, f1) =
            create_exclusive_sibling_temp_file(&target, "write").expect("create temp file 1");
        let (p2, f2) =
            create_exclusive_sibling_temp_file(&target, "write").expect("create temp file 2");
        drop(f1);
        drop(f2);

        assert_ne!(p1, p2);
        assert_eq!(p1.parent(), Some(root.as_path()));
        assert_eq!(p2.parent(), Some(root.as_path()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for path in [&p1, &p2] {
                let mode = fs::symlink_metadata(path)
                    .expect("stat temp file")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "temp file must be 0o600, got {mode:o}");
            }
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn staged_file_cleans_up_and_propagates_permission_error() {
        let root = unique_test_dir("staged-perm-err");
        let target = root.join("browser-app");
        fs::write(&target, b"old-binary").expect("write target");

        let err = write_staged_file_with_perm_applier(&target, "staged", b"new-binary", |_| {
            Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "simulated fchmod failure",
            ))
        })
        .expect_err("permission error must propagate");

        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("simulated fchmod failure"));

        // Verify no leftover staged temp files remain in root.
        let entries: Vec<_> = fs::read_dir(&root)
            .expect("read dir")
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(entries.len(), 1, "staged file must be cleaned up on error");
        assert_eq!(entries[0].to_str(), Some("browser-app"));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_dir_enforces_0700_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let root = unique_test_dir("private-dir");
        let nested = root.join("profiles").join("user-a");

        ensure_private_dir(&nested, "profile directory").expect("create private nested dir");
        for dir in [root.join("profiles"), nested.clone()] {
            let mode = fs::symlink_metadata(&dir)
                .expect("stat created dir")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "created dir must be 0o700, got {mode:o}");
        }

        // Relax existing dir to 0o755 and verify ensure_private_dir tightens it back to 0o700.
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o755))
            .expect("relax dir permissions");
        ensure_private_dir(&nested, "profile directory").expect("tighten existing dir");
        let tightened = fs::symlink_metadata(&nested)
            .expect("stat tightened dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(tightened, 0o700);

        // Reject direct symlink and symlinked ancestor.
        let link_dir = root.join("link-profile");
        symlink(&nested, &link_dir).expect("create dir symlink");
        assert!(ensure_private_dir(&link_dir, "profile directory").is_err());
        assert!(ensure_private_dir(&link_dir.join("child"), "profile directory").is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn harden_file_permissions_enforces_0600_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let root = unique_test_dir("harden-file");
        let file_path = root.join("store.redb");
        fs::write(&file_path, b"payload").expect("write store file");
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o644))
            .expect("set permissive 0o644");

        harden_file_permissions(&file_path, "test store").expect("harden store file");
        let mode = fs::symlink_metadata(&file_path)
            .expect("stat hardened file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let link_path = root.join("link.redb");
        symlink(&file_path, &link_path).expect("create file symlink");
        assert!(harden_file_permissions(&link_path, "test store").is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_backup_and_staged_file_apply_expected_unix_modes() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = unique_test_dir("atomic-modes");
        let cfg_path = root.join("config.toml");
        let bak_path = root.join("config.toml.bak");

        write_file_atomic(&cfg_path, b"schema_version = 1\n").expect("atomic write");
        create_atomic_backup(&cfg_path, &bak_path).expect("atomic backup");

        for path in [&cfg_path, &bak_path] {
            let mode = fs::symlink_metadata(path)
                .expect("stat file")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode,
                0o600,
                "{} must be 0o600, got {mode:o}",
                path.display()
            );
        }

        let bin_path = root.join("browser-app");
        fs::write(&bin_path, b"old-bin").expect("write old bin");
        let staged = write_staged_file(
            &bin_path,
            "staged",
            b"new-bin",
            Some(fs::Permissions::from_mode(0o755)),
        )
        .expect("write staged executable");
        let staged_mode = fs::symlink_metadata(&staged)
            .expect("stat staged file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(staged_mode, 0o755);
        assert_eq!(fs::read(&staged).expect("read staged"), b"new-bin");

        let _ = fs::remove_dir_all(&root);
    }
}
