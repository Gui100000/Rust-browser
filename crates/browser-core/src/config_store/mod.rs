//! Versioned `config.toml` file loading, atomic `.bak` backup creation, sequential migration,
//! and atomic temp-file rename writes for [`BrowserConfig`](crate::config::BrowserConfig).

mod atomic_io;
mod backups;
mod store;

#[cfg(test)]
mod backup_tests;
#[cfg(test)]
mod tests;

pub use self::atomic_io::{create_atomic_backup, create_versioned_atomic_backup};
pub(crate) use self::atomic_io::{validate_config_file_path, write_file_atomic};
pub(crate) use self::backups::prune_old_versioned_backups;
pub use self::backups::{
    MAX_RETAINED_SCHEMA_BACKUPS, backup_path_for, is_valid_backup_path_for,
    remove_migration_backups, versioned_backup_path_for,
};
pub use self::store::{ConfigLoadReport, MAX_CONFIG_FILE_BYTES};
