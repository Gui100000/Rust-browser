//! Unconditional fail-closed filesystem path validation and safe file/directory helpers.
//!
//! Available in all builds (including `--no-default-features` mobile builds) without
//! introducing `unsafe` code or third-party C/POSIX bindings such as `libc`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Component, Path, PathBuf};

/// Returns the Pure-Rust target-matched `O_NOFOLLOW` flag for `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
pub(crate) const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        #[cfg(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))]
        {
            0o100_000
        }
        #[cfg(not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )))]
        {
            0o400_000
        }
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        0
    }
}

fn validate_basic_path_syntax(path: &Path, label: &str) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("{label} path must not be empty"),
        ));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("{label} path must not contain NUL bytes"),
        ));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("{label} path must not contain '..' traversal components"),
        ));
    }
    Ok(())
}

/// Inspects `dir`'s deepest existing ancestor (stopping at the first existing path so
/// platform-level root symlinks such as macOS `/var -> /private/var` do not break valid
/// subdirectories) and fails closed if that ancestor is a symbolic link or non-directory.
fn validate_existing_ancestor_dir(dir: &Path, label: &str) -> io::Result<()> {
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if ancestor.file_name().is_some() && meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("{label} parent directory must not be a symbolic link"),
                    ));
                }
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "{label} parent path '{}' exists and is not a directory",
                            ancestor.display()
                        ),
                    ));
                }
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(io::Error::new(
                    err.kind(),
                    format!(
                        "failed to inspect {label} parent directory '{}': {err}",
                        ancestor.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Validates a filesystem path before opening or writing an output file.
///
/// Fails closed on empty paths, embedded NUL bytes, `..` parent-directory traversal
/// components, symlinked parent directories/ancestors, symlink targets, and directories.
///
/// # Errors
///
/// Returns an [`io::Error`] if `path` violates any validation rule or cannot be inspected.
pub fn validate_output_file_path(path: &Path, label: &str) -> io::Result<()> {
    validate_basic_path_syntax(path, label)?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        validate_existing_ancestor_dir(parent, label)?;
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("{label} path must not be a symbolic link"),
                ));
            }
            if meta.is_dir() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("{label} path must not be a directory"),
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(io::Error::new(
                err.kind(),
                format!("failed to inspect {label} path '{}': {err}", path.display()),
            ));
        }
    }

    Ok(())
}

/// Validates a filesystem path before creating or writing into an output directory.
///
/// Fails closed on empty paths, embedded NUL bytes, `..` parent-directory traversal
/// components, symlinked parent directories/ancestors, symlink targets, and non-directory files.
///
/// # Errors
///
/// Returns an [`io::Error`] if `path` violates any validation rule or cannot be inspected.
pub fn validate_output_dir_path(path: &Path, label: &str) -> io::Result<()> {
    validate_basic_path_syntax(path, label)?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        validate_existing_ancestor_dir(parent, label)?;
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if path.file_name().is_some() && meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("{label} path must not be a symbolic link"),
                ));
            }
            if !meta.is_dir() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "{label} path '{}' exists and is not a directory",
                        path.display()
                    ),
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(io::Error::new(
                err.kind(),
                format!("failed to inspect {label} path '{}': {err}", path.display()),
            ));
        }
    }

    Ok(())
}

/// Validates and creates `path` (and any missing parent directories) without following
/// symbolic links, then verifies each created segment with [`fs::symlink_metadata`].
///
/// # Errors
///
/// Returns an [`io::Error`] if `path` or any ancestor fails validation, or if creating
/// or verifying any directory segment fails.
pub fn ensure_safe_output_dir(path: &Path, label: &str) -> io::Result<()> {
    validate_output_dir_path(path, label)?;

    let mut missing_dirs: Vec<PathBuf> = Vec::new();
    for ancestor in path.ancestors() {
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

    for dir in missing_dirs.into_iter().rev() {
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(io::Error::new(
                    err.kind(),
                    format!("failed to create {label} '{}': {err}", dir.display()),
                ));
            }
        }
        let meta = fs::symlink_metadata(&dir).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "failed to verify created {label} '{}': {err}",
                    dir.display()
                ),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("{label} must be a real directory, not a symbolic link"),
            ));
        }
    }

    Ok(())
}

/// Validates `path` and opens it for truncated writing with owner-only `0o600` permissions
/// and `O_NOFOLLOW` on Unix.
///
/// # Errors
///
/// Returns an [`io::Error`] if `path` fails validation or cannot be created/opened.
pub fn open_private_output_file(path: &Path, label: &str) -> io::Result<File> {
    validate_output_file_path(path, label)?;

    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
        let nofollow = unix_o_nofollow_flag();
        if nofollow != 0 {
            options.custom_flags(nofollow);
        }
    }
    options.open(path)
}

/// Validates `path` and opens it for append-only writing with owner-only `0o600` permissions
/// and `O_NOFOLLOW` on Unix.
///
/// # Errors
///
/// Returns an [`io::Error`] if `path` fails validation or cannot be created/opened.
pub fn open_private_append_file(path: &Path, label: &str) -> io::Result<File> {
    validate_output_file_path(path, label)?;

    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
        let nofollow = unix_o_nofollow_flag();
        if nofollow != 0 {
            options.custom_flags(nofollow);
        }
    }
    options.open(path)
}

/// Validates `path`, opens it for truncated writing (with `O_NOFOLLOW` on Unix), and writes
/// `bytes`.
///
/// # Errors
///
/// Returns an [`io::Error`] if `path` fails validation, cannot be opened, or writing fails.
pub fn write_safe_output_file(path: &Path, bytes: &[u8], label: &str) -> io::Result<()> {
    validate_output_file_path(path, label)?;

    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let nofollow = unix_o_nofollow_flag();
        if nofollow != 0 {
            options.custom_flags(nofollow);
        }
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rust-browser-path-guard-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir");
        dir
    }

    #[test]
    fn rejects_empty_nul_and_parent_dir_paths() {
        for bad in [
            Path::new(""),
            Path::new("bad\0file.json"),
            Path::new("nested/../escape.json"),
            Path::new("../escape.json"),
        ] {
            assert!(
                validate_output_file_path(bad, "test file").is_err(),
                "expected file validation error for {:?}",
                bad
            );
            assert!(
                validate_output_dir_path(bad, "test dir").is_err(),
                "expected dir validation error for {:?}",
                bad
            );
            assert!(
                ensure_safe_output_dir(bad, "test dir").is_err(),
                "expected ensure_safe_output_dir error for {:?}",
                bad
            );
        }
    }

    #[test]
    fn rejects_directory_as_file_and_file_as_directory() {
        let root = unique_temp_dir("type-mismatch");
        let existing_file = root.join("regular.txt");
        fs::write(&existing_file, b"hello").expect("write regular file");

        assert!(validate_output_file_path(&root, "test file").is_err());
        assert!(validate_output_dir_path(&existing_file, "test dir").is_err());
        assert!(ensure_safe_output_dir(&existing_file, "test dir").is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_targets_and_symlink_parents() {
        use std::os::unix::fs::symlink;

        let root = unique_temp_dir("symlinks");
        let real_dir = root.join("real_dir");
        fs::create_dir_all(&real_dir).expect("create real_dir");

        let real_file = real_dir.join("target.txt");
        fs::write(&real_file, b"untouched").expect("write target");

        let file_link = root.join("link.txt");
        symlink(&real_file, &file_link).expect("create file symlink");

        let dir_link = root.join("link_dir");
        symlink(&real_dir, &dir_link).expect("create dir symlink");

        assert!(validate_output_file_path(&file_link, "test file").is_err());
        assert!(open_private_output_file(&file_link, "test file").is_err());
        assert!(open_private_append_file(&file_link, "test file").is_err());
        assert!(write_safe_output_file(&file_link, b"clobber", "test file").is_err());
        assert_eq!(
            fs::read(&real_file).expect("read target"),
            b"untouched",
            "symlink target must never be clobbered"
        );

        assert!(validate_output_dir_path(&dir_link, "test dir").is_err());
        assert!(ensure_safe_output_dir(&dir_link, "test dir").is_err());
        assert!(validate_output_file_path(&dir_link.join("child.txt"), "test file").is_err());
        assert!(
            validate_output_file_path(&dir_link.join("missing").join("child.txt"), "test file")
                .is_err()
        );
        assert!(ensure_safe_output_dir(&dir_link.join("missing"), "test dir").is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn private_open_helpers_create_files_with_0600_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = unique_temp_dir("mode-0600");
        let out_path = root.join("export.json");
        let append_path = root.join("audit.jsonl");

        {
            let mut f = open_private_output_file(&out_path, "export").expect("open private output");
            f.write_all(b"{}").expect("write export");
        }
        {
            let mut f =
                open_private_append_file(&append_path, "audit").expect("open private append");
            f.write_all(b"{}\n").expect("write audit");
        }

        let out_mode = fs::symlink_metadata(&out_path)
            .expect("stat export")
            .permissions()
            .mode()
            & 0o777;
        let append_mode = fs::symlink_metadata(&append_path)
            .expect("stat audit")
            .permissions()
            .mode()
            & 0o777;

        assert_eq!(out_mode, 0o600);
        assert_eq!(append_mode, 0o600);

        let _ = fs::remove_dir_all(&root);
    }
}
