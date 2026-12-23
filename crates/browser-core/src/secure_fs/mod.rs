//! Shared Pure-Rust secure filesystem primitives for private directories, owner-only
//! file permission hardening, exclusive randomized temporary files, atomic writes/backups,
//! and descriptor-hardened staged binary writes.
//!
//! Uses only `std` primitives (`OpenOptions`, `DirBuilder`, `RandomState`, `AtomicU64`, and
//! `#[cfg(unix)]` permission/open extensions) so default, Windows, and `--no-default-features`
//! mobile builds incur zero additional crate dependencies and zero `unsafe` code.

mod atomic;
mod permissions;
mod staged;
mod temp_files;

#[cfg(test)]
mod tests;

pub use self::atomic::{
    create_atomic_backup, recover_prev_sibling_if_missing, rename_replace, write_file_atomic,
};
#[cfg(unix)]
pub use self::permissions::{PRIVATE_DIR_MODE, PRIVATE_FILE_MODE};
pub use self::permissions::{
    ensure_private_dir, harden_file_permissions, open_private_read_write_file,
};
pub use self::staged::write_staged_file;
pub use self::temp_files::{MAX_TEMP_FILE_ATTEMPTS, create_exclusive_sibling_temp_file};
