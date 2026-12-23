//! Versioned [`BrowserConfig`] file loading, migration, and atomic persistence.

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use crate::config::{BrowserConfig, CONFIG_SCHEMA_VERSION};
use crate::error::CoreError;
use crate::secure_fs;

use super::atomic_io::ensure_config_parent_dir;
use super::{create_versioned_atomic_backup, validate_config_file_path, write_file_atomic};

/// Maximum permitted byte length for a persisted `config.toml` file (1 MiB).
pub const MAX_CONFIG_FILE_BYTES: usize = 1024 * 1024;

/// Result metadata returned when loading a [`BrowserConfig`] file from disk.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigLoadReport {
    /// Validated, migrated [`BrowserConfig`].
    pub config: BrowserConfig,
    /// Schema version found on disk (`None` if the file did not exist yet).
    pub source_schema_version: Option<u32>,
    /// Path to the pre-upgrade `.bak` snapshot created if a migration occurred.
    pub backup_path: Option<PathBuf>,
    /// Whether the file on disk was upgraded to [`CONFIG_SCHEMA_VERSION`].
    pub migrated: bool,
}

impl BrowserConfig {
    /// Loads and validates a [`BrowserConfig`] from `path`, returning [`BrowserConfig::default`]
    /// if the file does not exist yet.
    ///
    /// If the file on disk has an older schema version (including legacy unversioned TOML treated
    /// as version `0`), this method creates a verified atomic `.bak` backup before running
    /// sequential `vN -> vN+1` migrations and atomically writing the upgraded TOML back to `path`.
    ///
    /// Fails closed with [`CoreError::ConfigError`] without modifying disk state if the file
    /// declares a `schema_version` higher than [`CONFIG_SCHEMA_VERSION`], contains invalid TOML,
    /// or violates [`Self::validate`].
    pub fn load_or_migrate_file(path: impl AsRef<Path>) -> Result<ConfigLoadReport, CoreError> {
        let path = path.as_ref();
        validate_config_file_path(path)?;
        secure_fs::recover_prev_sibling_if_missing(path)
            .map_err(|err| CoreError::ConfigError(err.to_string()))?;

        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(ConfigLoadReport {
                    config: Self::default(),
                    source_schema_version: None,
                    backup_path: None,
                    migrated: false,
                });
            }
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to open config file '{}': {err}",
                    path.display()
                )));
            }
        };

        let mut raw = String::new();
        let mut limited = file.take((MAX_CONFIG_FILE_BYTES as u64) + 1);
        limited.read_to_string(&mut raw).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to read config file '{}': {err}",
                path.display()
            ))
        })?;
        // Close the read handle before creating backups or atomically replacing `path` (required on Windows).
        drop(limited);
        if raw.len() > MAX_CONFIG_FILE_BYTES {
            return Err(CoreError::ConfigError(format!(
                "config file '{}' exceeds maximum allowed size of {} bytes",
                path.display(),
                MAX_CONFIG_FILE_BYTES
            )));
        }

        let (config, raw_version) = Self::parse_and_migrate_toml(&raw)?;
        if raw_version < CONFIG_SCHEMA_VERSION {
            let backup = create_versioned_atomic_backup(path, raw_version)?;
            let upgraded_toml = config.to_toml()?;
            if let Err(err) = write_file_atomic(path, upgraded_toml.as_bytes()) {
                return Err(CoreError::ConfigError(format!(
                    "failed to write migrated config to '{}': {err}; pre-upgrade backup preserved at '{}'",
                    path.display(),
                    backup.display()
                )));
            }
            Ok(ConfigLoadReport {
                config,
                source_schema_version: Some(raw_version),
                backup_path: Some(backup),
                migrated: true,
            })
        } else {
            Ok(ConfigLoadReport {
                config,
                source_schema_version: Some(raw_version),
                backup_path: None,
                migrated: false,
            })
        }
    }

    /// Validates, safely creates any missing parent directory without following symlinks, and
    /// atomically persists this [`BrowserConfig`] to `path` via temp-file rename.
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), CoreError> {
        let path = path.as_ref();
        self.validate()?;
        validate_config_file_path(path)?;
        ensure_config_parent_dir(path)?;
        let encoded = self.to_toml()?;
        write_file_atomic(path, encoded.as_bytes())
    }
}
