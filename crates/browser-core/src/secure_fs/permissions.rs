//! Private directory creation, owner-only Unix permission hardening, and symlink-safe file open
//! helpers.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use crate::path_guard::{validate_output_dir_path, validate_output_file_path};

/// Owner-only Unix mode (`rwx------`) enforced for private profile directories.
#[cfg(unix)]
pub const PRIVATE_DIR_MODE: u32 = 0o700;

/// Owner-only Unix mode (`rw-------`) enforced for private config, backup, and store files.
#[cfg(unix)]
pub const PRIVATE_FILE_MODE: u32 = 0o600;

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
