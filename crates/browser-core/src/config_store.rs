//! Versioned `config.toml` file loading, atomic `.bak` backup creation, sequential migration,
//! and atomic temp-file rename writes for [`BrowserConfig`].

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::{BrowserConfig, CONFIG_SCHEMA_VERSION};
use crate::error::CoreError;

/// Maximum permitted byte length for a persisted `config.toml` file (1 MiB).
pub const MAX_CONFIG_FILE_BYTES: usize = 1024 * 1024;

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

/// Validates a filesystem path before reading, writing, or backing up a config file.
///
/// Fails closed on empty paths, NUL bytes, `..` parent-directory traversal components,
/// symbolic links, and directories.
pub(crate) fn validate_config_file_path(path: &Path) -> Result<(), CoreError> {
    if path.as_os_str().is_empty() {
        return Err(CoreError::ConfigError(
            "config file path must not be empty".to_owned(),
        ));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(CoreError::ConfigError(
            "config file path must not contain NUL bytes".to_owned(),
        ));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CoreError::ConfigError(
            "config file path must not contain '..' traversal components".to_owned(),
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(CoreError::ConfigError(
                    "config parent directory must not be a symbolic link".to_owned(),
                ));
            }
            Ok(_) | Err(_) => {}
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::ConfigError(
                    "config file path must not be a symbolic link".to_owned(),
                ));
            }
            if meta.is_dir() {
                return Err(CoreError::ConfigError(
                    "config file path must not be a directory".to_owned(),
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to inspect config file path: {err}"
            )));
        }
    }
    Ok(())
}

/// Safely validates and creates any missing parent directories for `path` without following
/// symbolic links.
///
/// Fails closed if the target parent directory or its deepest existing non-root ancestor is a
/// symbolic link or a non-directory file.
fn ensure_config_parent_dir(path: &Path) -> Result<(), CoreError> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };

    if parent
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CoreError::ConfigError(
            "config parent directory must not contain '..' traversal components".to_owned(),
        ));
    }

    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::ConfigError(
                    "config parent directory must not be a symbolic link".to_owned(),
                ));
            }
            if !meta.is_dir() {
                return Err(CoreError::ConfigError(format!(
                    "config parent path '{}' exists and is not a directory",
                    parent.display()
                )));
            }
            return Ok(());
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to inspect config parent directory '{}': {err}",
                parent.display()
            )));
        }
    }

    let mut missing_dirs: Vec<PathBuf> = Vec::new();
    for ancestor in parent.ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if ancestor.file_name().is_some() && meta.file_type().is_symlink() {
                    return Err(CoreError::ConfigError(
                        "config parent directory ancestor must not be a symbolic link".to_owned(),
                    ));
                }
                if !meta.is_dir() {
                    return Err(CoreError::ConfigError(format!(
                        "config parent ancestor '{}' exists and is not a directory",
                        ancestor.display()
                    )));
                }
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                missing_dirs.push(ancestor.to_path_buf());
            }
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to inspect config parent ancestor '{}': {err}",
                    ancestor.display()
                )));
            }
        }
    }

    for dir in missing_dirs.into_iter().rev() {
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to create config directory '{}': {err}",
                    dir.display()
                )));
            }
        }
        let meta = fs::symlink_metadata(&dir).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to verify created config directory '{}': {err}",
                dir.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CoreError::ConfigError(
                "config parent directory must be a real directory, not a symbolic link".to_owned(),
            ));
        }
    }

    Ok(())
}

/// Computes the sibling `.bak` backup path for `path` (e.g. `config.toml` -> `config.toml.bak`).
#[must_use]
pub fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

fn sibling_temp_path(target: &Path, suffix: &str) -> Result<PathBuf, CoreError> {
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CoreError::ConfigError("target path must include a file name".to_owned()))?;
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.{suffix}.{}.{seq}.tmp", std::process::id());
    Ok(match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    })
}

/// Creates a new sibling temporary file with owner-only (`0600`) permissions on Unix.
///
/// Uses `create_new(true)` so pre-existing paths or symlinks fail closed instead of being
/// truncated or followed.
fn create_private_temp_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

/// Atomically writes `bytes` to `target` via a sibling temporary file, `sync_all()`, and rename.
pub(crate) fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    validate_config_file_path(target)?;
    let tmp_path = sibling_temp_path(target, "write")?;
    let write_res = (|| -> Result<(), CoreError> {
        let mut file = create_private_temp_file(&tmp_path).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to create temporary file '{}': {err}",
                tmp_path.display()
            ))
        })?;
        file.write_all(bytes).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to write temporary file '{}': {err}",
                tmp_path.display()
            ))
        })?;
        file.sync_all().map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to sync temporary file '{}': {err}",
                tmp_path.display()
            ))
        })?;
        drop(file);
        rename_replace(&tmp_path, target)
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn rename_replace(from: &Path, to: &Path) -> Result<(), CoreError> {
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
        let err = last_err.unwrap_or_else(|| std::io::Error::other("unknown Windows rename error"));
        Err(CoreError::ConfigError(format!(
            "failed to atomically rename '{}' to '{}': {err}",
            from.display(),
            to.display()
        )))
    }
    #[cfg(not(target_os = "windows"))]
    {
        fs::rename(from, to).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to atomically rename '{}' to '{}': {err}",
                from.display(),
                to.display()
            ))
        })
    }
}

/// Creates a verified atomic `.bak` backup copy of `source` before an in-place schema upgrade.
///
/// Copies `source` into a sibling temporary file, syncs it to disk, verifies the written byte
/// length matches `source`, and atomically renames it to `<source>.bak`.
pub fn create_atomic_backup(source: &Path) -> Result<PathBuf, CoreError> {
    validate_config_file_path(source)?;
    let backup = backup_path_for(source);
    validate_config_file_path(&backup)?;

    let source_meta = fs::symlink_metadata(source).map_err(|err| {
        CoreError::ConfigError(format!(
            "failed to inspect source file '{}' for backup: {err}",
            source.display()
        ))
    })?;
    if source_meta.file_type().is_symlink() || source_meta.is_dir() {
        return Err(CoreError::ConfigError(
            "backup source must be a regular file".to_owned(),
        ));
    }
    let expected_len = source_meta.len();
    let tmp_path = sibling_temp_path(&backup, "bak")?;

    let copy_res = (|| -> Result<(), CoreError> {
        let mut src = File::open(source).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to open '{}' for pre-upgrade backup: {err}",
                source.display()
            ))
        })?;
        let mut dst = create_private_temp_file(&tmp_path).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to create backup temp file '{}': {err}",
                tmp_path.display()
            ))
        })?;
        let copied = std::io::copy(&mut src, &mut dst).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to copy '{}' into pre-upgrade backup: {err}",
                source.display()
            ))
        })?;
        drop(src);
        if copied != expected_len {
            return Err(CoreError::ConfigError(format!(
                "pre-upgrade backup size mismatch for '{}' (expected {expected_len} bytes, copied {copied})",
                source.display()
            )));
        }
        dst.sync_all().map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to sync pre-upgrade backup '{}': {err}",
                tmp_path.display()
            ))
        })?;
        drop(dst);
        rename_replace(&tmp_path, &backup)?;

        let verified_meta = fs::symlink_metadata(&backup).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to verify pre-upgrade backup '{}': {err}",
                backup.display()
            ))
        })?;
        if verified_meta.len() != expected_len {
            return Err(CoreError::ConfigError(format!(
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
    copy_res?;
    Ok(backup)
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
            let backup = create_atomic_backup(path)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static CFG_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_config_path(label: &str) -> PathBuf {
        let seq = CFG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "rust-browser-cfg-{label}-{}-{seq}.toml",
            std::process::id()
        ))
    }

    #[test]
    fn legacy_unversioned_config_file_backs_up_and_upgrades_to_v1() {
        let path = temp_config_path("legacy-v0");
        let backup = backup_path_for(&path);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&backup);

        let legacy_toml = r#"
execution_mode = "headless"
default_homepage = "https://example.org"

[privacy]
adblock_enabled = true
"#;
        fs::write(&path, legacy_toml).expect("write legacy config");

        let report = BrowserConfig::load_or_migrate_file(&path)
            .expect("legacy config should migrate cleanly");
        assert!(report.migrated);
        assert_eq!(report.source_schema_version, Some(0));
        assert_eq!(report.backup_path.as_deref(), Some(backup.as_path()));
        assert_eq!(report.config.schema_version, CONFIG_SCHEMA_VERSION);
        assert_eq!(
            report.config.execution_mode,
            crate::config::ExecutionMode::Headless
        );
        assert!(report.config.privacy.adblock_enabled);
        assert!(report.config.privacy.strict_taint_firewall);
        assert!(report.config.agent.zero_token_sleep_enabled);

        // Pre-upgrade .bak preserves exact legacy bytes.
        let backup_bytes = fs::read_to_string(&backup).expect("read .bak");
        assert_eq!(backup_bytes, legacy_toml);

        // Upgraded config on disk now has schema_version = 1 and reopens without re-migrating.
        let report2 = BrowserConfig::load_or_migrate_file(&path).expect("reopen upgraded config");
        assert!(!report2.migrated);
        assert_eq!(report2.source_schema_version, Some(CONFIG_SCHEMA_VERSION));
        assert_eq!(report2.backup_path, None);
        assert_eq!(report2.config, report.config);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&backup);
    }

    #[test]
    fn future_schema_version_fails_closed_without_modifying_disk() {
        let path = temp_config_path("future-v99");
        let backup = backup_path_for(&path);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&backup);

        let future_toml = "schema_version = 99\ndefault_homepage = \"https://example.org\"\n";
        fs::write(&path, future_toml).expect("write future config");

        let err = BrowserConfig::load_or_migrate_file(&path)
            .expect_err("future schema_version must fail closed");
        assert!(matches!(err, CoreError::ConfigError(_)));
        assert!(err.to_string().contains("99"));
        assert!(err.to_string().contains(".bak"));

        // Disk file untouched and no backup written.
        assert_eq!(fs::read_to_string(&path).expect("read"), future_toml);
        assert!(!backup.exists());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn partial_legacy_toml_with_omitted_tables_validates_and_fills_defaults() {
        let minimal = "default_homepage = \"https://www.rust-lang.org\"\n";
        let cfg = BrowserConfig::from_toml(minimal).expect("minimal legacy config should parse");
        assert_eq!(cfg.schema_version, CONFIG_SCHEMA_VERSION);
        assert_eq!(cfg.default_homepage, "https://www.rust-lang.org");
        assert!(cfg.privacy.strict_taint_firewall);
        assert!(cfg.agent.zero_token_sleep_enabled);
        assert_eq!(cfg.agent.circuit_breaker_max_repeats, 3);
    }

    #[test]
    fn config_path_validation_rejects_traversal_and_missing_file_returns_default() {
        let traversal = Path::new("/tmp/../etc/passwd");
        assert!(matches!(
            BrowserConfig::load_or_migrate_file(traversal),
            Err(CoreError::ConfigError(_))
        ));

        let missing = temp_config_path("does-not-exist");
        let _ = fs::remove_file(&missing);
        let report =
            BrowserConfig::load_or_migrate_file(&missing).expect("missing returns default");
        assert!(!report.migrated);
        assert_eq!(report.source_schema_version, None);
        assert_eq!(report.config, BrowserConfig::default());
    }

    #[test]
    fn save_to_file_creates_missing_parent_directories_and_reloads_identically() {
        let seq = CFG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "rust-browser-cfg-nested-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let config_path = root.join("nested").join("profile").join("config.toml");

        let mut cfg = BrowserConfig::default();
        cfg.accessibility.font_scale = 1.75;
        cfg.accessibility.high_contrast_mode = true;
        cfg.privacy.adblock_enabled = false;

        cfg.save_to_file(&config_path)
            .expect("save_to_file should create missing parent directories");
        assert!(config_path.is_file());

        let loaded = BrowserConfig::load_or_migrate_file(&config_path)
            .expect("saved config should reload cleanly");
        assert!(!loaded.migrated);
        assert_eq!(loaded.source_schema_version, Some(CONFIG_SCHEMA_VERSION));
        assert_eq!(loaded.config, cfg);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn save_to_file_rejects_regular_file_as_parent_directory() {
        let seq = CFG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let blocker = std::env::temp_dir().join(format!(
            "rust-browser-cfg-file-parent-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_file(&blocker);
        fs::write(&blocker, b"not a dir").expect("write blocker file");

        let nested = blocker.join("sub").join("config.toml");
        let err = BrowserConfig::default()
            .save_to_file(&nested)
            .expect_err("regular file in parent chain must fail closed");
        assert!(matches!(err, CoreError::ConfigError(_)));

        let _ = fs::remove_file(&blocker);
    }

    #[cfg(unix)]
    #[test]
    fn save_to_file_rejects_symlinked_parent_and_symlinked_ancestor_directories() {
        use std::os::unix::fs::symlink;

        let seq = CFG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "rust-browser-cfg-symlink-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let real_target = root.join("real");
        fs::create_dir_all(&real_target).expect("create real target");

        let link_dir = root.join("link");
        symlink(&real_target, &link_dir).expect("create symlinked dir");

        let direct_parent_cfg = link_dir.join("config.toml");
        let err_direct = BrowserConfig::default()
            .save_to_file(&direct_parent_cfg)
            .expect_err("symlinked parent dir must be rejected");
        assert!(matches!(err_direct, CoreError::ConfigError(_)));
        assert!(!real_target.join("config.toml").exists());

        let nested_under_link = link_dir.join("child").join("config.toml");
        let err_ancestor = BrowserConfig::default()
            .save_to_file(&nested_under_link)
            .expect_err("symlinked ancestor dir must be rejected");
        assert!(matches!(err_ancestor, CoreError::ConfigError(_)));
        assert!(!real_target.join("child").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn config_writes_backups_and_migrations_enforce_owner_only_0600_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let saved_path = temp_config_path("unix-perm-save");
        let _ = fs::remove_file(&saved_path);
        BrowserConfig::default()
            .save_to_file(&saved_path)
            .expect("save config");
        let saved_mode = fs::symlink_metadata(&saved_path)
            .expect("stat saved config")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            saved_mode, 0o600,
            "save_to_file must create config.toml with mode 0600, got {saved_mode:o}"
        );
        let _ = fs::remove_file(&saved_path);

        // Legacy v0 config starting at 0600 must keep 0600 after migration and produce 0600 .bak.
        let legacy_path = temp_config_path("unix-perm-migrate");
        let legacy_backup = backup_path_for(&legacy_path);
        let _ = fs::remove_file(&legacy_path);
        let _ = fs::remove_file(&legacy_backup);

        let legacy_toml =
            "execution_mode = \"headless\"\ndefault_homepage = \"https://example.org\"\n";
        fs::write(&legacy_path, legacy_toml).expect("write legacy config");
        fs::set_permissions(&legacy_path, fs::Permissions::from_mode(0o600))
            .expect("chmod legacy config 0600");

        let report =
            BrowserConfig::load_or_migrate_file(&legacy_path).expect("migrate legacy config");
        assert!(report.migrated);

        let migrated_mode = fs::symlink_metadata(&legacy_path)
            .expect("stat migrated config")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            migrated_mode, 0o600,
            "migrated config.toml must keep mode 0600, got {migrated_mode:o}"
        );

        let backup_mode = fs::symlink_metadata(&legacy_backup)
            .expect("stat backup config")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            backup_mode, 0o600,
            "config.toml.bak must be created with mode 0600, got {backup_mode:o}"
        );

        let _ = fs::remove_file(&legacy_path);
        let _ = fs::remove_file(&legacy_backup);
    }
}
