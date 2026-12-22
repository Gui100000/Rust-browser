//! Versioned `config.toml` file loading, atomic `.bak` backup creation, sequential migration,
//! and atomic temp-file rename writes for [`BrowserConfig`].

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use crate::config::{BrowserConfig, CONFIG_SCHEMA_VERSION};
use crate::error::CoreError;
use crate::path_guard::{ensure_safe_output_dir, validate_output_file_path};
use crate::secure_fs;

/// Maximum permitted byte length for a persisted `config.toml` file (1 MiB).
pub const MAX_CONFIG_FILE_BYTES: usize = 1024 * 1024;

/// Maximum number of versioned `<file>.v{N}.bak` pre-upgrade snapshots retained per target file.
pub const MAX_RETAINED_SCHEMA_BACKUPS: usize = 5;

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
    validate_output_file_path(path, "config file")
        .map_err(|err| CoreError::ConfigError(err.to_string()))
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

    ensure_safe_output_dir(parent, "config parent directory")
        .map_err(|err| CoreError::ConfigError(err.to_string()))
}

/// Computes the legacy sibling `.bak` backup path for `path` (e.g. `config.toml` -> `config.toml.bak`).
#[must_use]
pub fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

/// Computes a distinct schema-versioned sibling backup path for `path`
/// (e.g. `config.toml` at schema v0 -> `config.toml.v0.bak`).
#[must_use]
pub fn versioned_backup_path_for(path: &Path, schema_version: u32) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(".v{schema_version}.bak"));
    PathBuf::from(os)
}

/// Returns `true` if `candidate` is either the legacy `<target>.bak` path or a valid
/// schema-versioned `<target>.v{N}.bak` sibling of `target`.
#[must_use]
pub fn is_valid_backup_path_for(target: &Path, candidate: &Path) -> bool {
    if candidate == backup_path_for(target) {
        return true;
    }
    if candidate.parent() != target.parent() {
        return false;
    }
    let (Some(target_name), Some(cand_name)) = (
        target.file_name().and_then(|n| n.to_str()),
        candidate.file_name().and_then(|n| n.to_str()),
    ) else {
        return false;
    };
    parse_versioned_backup_suffix(target_name, cand_name).is_some()
}

fn parse_versioned_backup_suffix(target_name: &str, candidate_name: &str) -> Option<u32> {
    let rest = candidate_name.strip_prefix(target_name)?;
    let rest = rest.strip_prefix(".v")?;
    let digits = rest.strip_suffix(".bak")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn normalized_parent(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn is_same_sibling_path(a: &Path, b: &Path) -> bool {
    a.file_name().is_some()
        && a.file_name() == b.file_name()
        && normalized_parent(a) == normalized_parent(b)
}

/// Prunes the oldest `<target>.v{N}.bak` sibling backups when more than `max_retained` exist,
/// never following symbolic links and never removing `preserve`.
pub(crate) fn prune_old_versioned_backups(
    target: &Path,
    max_retained: usize,
    preserve: Option<&Path>,
) -> usize {
    let cap = max_retained.max(1);
    let Some(target_name) = target.file_name().and_then(|n| n.to_str()) else {
        return 0;
    };
    let parent = match target.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) => dir,
        None => Path::new("."),
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return 0;
    };

    let mut backups: Vec<(u32, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(ver) = parse_versioned_backup_suffix(target_name, name_str) else {
            continue;
        };
        let path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            backups.push((ver, path));
        }
    }

    if backups.len() <= cap {
        return 0;
    }
    backups.sort_by_key(|(ver, _)| *ver);
    let to_remove = backups.len().saturating_sub(cap);
    let mut removed = 0usize;
    for (_, path) in backups {
        if removed >= to_remove {
            break;
        }
        if preserve.is_some_and(|keep| is_same_sibling_path(keep, &path)) {
            continue;
        }
        if std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Atomically writes `bytes` to `target` via an exclusive randomized sibling temporary file,
/// `sync_all()`, and atomic rename.
pub(crate) fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    validate_config_file_path(target)?;
    secure_fs::write_file_atomic(target, bytes)
        .map_err(|err| CoreError::ConfigError(err.to_string()))
}

/// Creates a verified atomic `.bak` backup copy of `source` before an in-place schema upgrade.
///
/// Copies `source` into an exclusive randomized sibling temporary file, syncs it to disk,
/// verifies the written byte length matches `source`, and atomically renames it to `<source>.bak`.
pub fn create_atomic_backup(source: &Path) -> Result<PathBuf, CoreError> {
    validate_config_file_path(source)?;
    let backup = backup_path_for(source);
    validate_config_file_path(&backup)?;
    secure_fs::create_atomic_backup(source, &backup)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;
    Ok(backup)
}

/// Creates a verified atomic versioned backup copy (`<source>.v{schema_version}.bak`) of `source`
/// and prunes older versioned backups beyond [`MAX_RETAINED_SCHEMA_BACKUPS`].
pub fn create_versioned_atomic_backup(
    source: &Path,
    schema_version: u32,
) -> Result<PathBuf, CoreError> {
    validate_config_file_path(source)?;
    let backup = versioned_backup_path_for(source, schema_version);
    validate_config_file_path(&backup)?;
    secure_fs::create_atomic_backup(source, &backup)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;
    let _ = prune_old_versioned_backups(source, MAX_RETAINED_SCHEMA_BACKUPS, Some(&backup));
    Ok(backup)
}

/// Validates `path` against empty inputs, NUL bytes, `..` traversal, symbolic links, and
/// directories, then removes any sibling `<path>.bak` and `<path>.v{N}.bak` migration snapshots
/// present in the same directory.
///
/// Fails closed without removing files if `path` or any matched backup candidate is a symbolic
/// link, directory, or non-regular file. Leaves `path` itself and unrelated `.bak` files
/// untouched.
///
/// # Errors
/// Returns [`CoreError::ConfigError`] if path validation fails, a matched backup candidate is a
/// symbolic link or directory, or removing a backup snapshot fails.
pub fn remove_migration_backups(path: &Path) -> Result<usize, CoreError> {
    validate_output_file_path(path, "migration backup target")
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;

    let Some(target_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(CoreError::ConfigError(
            "migration backup target path must have a valid UTF-8 file name".to_owned(),
        ));
    };

    let parent = normalized_parent(path);
    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if parent.file_name().is_some() && meta.file_type().is_symlink() {
                return Err(CoreError::ConfigError(
                    "migration backup parent directory must not be a symbolic link".to_owned(),
                ));
            }
            if !meta.is_dir() {
                return Err(CoreError::ConfigError(format!(
                    "migration backup parent path '{}' exists and is not a directory",
                    parent.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to inspect migration backup directory '{}': {err}",
                parent.display()
            )));
        }
    }

    let legacy_backup_name = format!("{target_name}.bak");
    let entries = match std::fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to read migration backup directory '{}': {err}",
                parent.display()
            )));
        }
    };

    let mut candidates = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to inspect migration backup entry in '{}': {err}",
                parent.display()
            ))
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == legacy_backup_name
            || parse_versioned_backup_suffix(target_name, name_str).is_some()
        {
            candidates.push(entry.path());
        }
    }

    let mut validated = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        validate_output_file_path(&candidate, "migration backup")
            .map_err(|err| CoreError::ConfigError(err.to_string()))?;
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::ConfigError(
                        "migration backup path must not be a symbolic link".to_owned(),
                    ));
                }
                if meta.is_dir() || !meta.is_file() {
                    return Err(CoreError::ConfigError(
                        "migration backup path must be a regular file".to_owned(),
                    ));
                }
                validated.push(candidate);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to inspect migration backup '{}': {err}",
                    candidate.display()
                )));
            }
        }
    }

    let mut removed = 0usize;
    for candidate in validated {
        match std::fs::remove_file(&candidate) {
            Ok(()) => removed += 1,
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to remove migration backup '{}': {err}",
                    candidate.display()
                )));
            }
        }
    }

    Ok(removed)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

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
        let backup = versioned_backup_path_for(&path, 0);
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

        // Legacy v0 config starting at 0600 must keep 0600 after migration and produce 0600 .v0.bak.
        let legacy_path = temp_config_path("unix-perm-migrate");
        let legacy_backup = versioned_backup_path_for(&legacy_path, 0);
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

    #[test]
    fn chained_versioned_backups_preserve_distinct_files_and_enforce_bounded_retention() {
        let seq = CFG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "rust-browser-cfg-ver-bak-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create root");
        let cfg = root.join("config.toml");

        for ver in 0..7u32 {
            fs::write(&cfg, format!("schema_version = {ver}\n")).expect("write cfg");
            let bak = create_versioned_atomic_backup(&cfg, ver).expect("create versioned bak");
            assert_eq!(bak, versioned_backup_path_for(&cfg, ver));
            assert!(is_valid_backup_path_for(&cfg, &bak));
        }

        // Only the 5 most recent backups (v2..=v6) should remain; v0 and v1 were pruned.
        assert!(!versioned_backup_path_for(&cfg, 0).exists());
        assert!(!versioned_backup_path_for(&cfg, 1).exists());
        for ver in 2..7u32 {
            let bak = versioned_backup_path_for(&cfg, ver);
            assert!(bak.exists(), "expected v{ver} backup to be retained");
            assert_eq!(
                fs::read_to_string(&bak).expect("read bak"),
                format!("schema_version = {ver}\n")
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn load_or_migrate_file_recovers_missing_config_from_interrupted_prev_sibling() {
        let seq = CFG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "rust-browser-cfg-prev-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create root");
        let cfg = root.join("config.toml");
        let prev = root.join(".config.toml.999.0.000000000000000a.prev");
        fs::write(
            &prev,
            "schema_version = 1\ndefault_homepage = \"https://www.rust-lang.org\"\n",
        )
        .expect("write .prev");

        let report = BrowserConfig::load_or_migrate_file(&cfg).expect("should recover from .prev");
        assert!(!report.migrated);
        assert_eq!(report.config.default_homepage, "https://www.rust-lang.org");
        assert!(cfg.exists());
        assert!(!prev.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn is_same_sibling_path_matches_bare_relative_and_dot_prefixed_paths() {
        assert!(is_same_sibling_path(
            Path::new("config.toml.v0.bak"),
            Path::new("./config.toml.v0.bak")
        ));
        assert!(is_same_sibling_path(
            Path::new("./config.toml.v0.bak"),
            Path::new("config.toml.v0.bak")
        ));
        assert!(is_same_sibling_path(
            Path::new("/tmp/profile/config.toml.v0.bak"),
            Path::new("/tmp/profile/config.toml.v0.bak")
        ));
        assert!(!is_same_sibling_path(
            Path::new("config.toml.v0.bak"),
            Path::new("other/config.toml.v0.bak")
        ));
        assert!(!is_same_sibling_path(
            Path::new("config.toml.v0.bak"),
            Path::new("./config.toml.v1.bak")
        ));
    }

    #[test]
    fn remove_migration_backups_purges_legacy_and_versioned_snapshots_only() {
        let seq = CFG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "rust-browser-cfg-rm-bak-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create root");

        let target = root.join("tabs.redb");
        let legacy_bak = backup_path_for(&target);
        let v0_bak = versioned_backup_path_for(&target, 0);
        let v2_bak = versioned_backup_path_for(&target, 2);
        let unrelated_updater_bak = root.join("rust-browser.bak");
        let unrelated_audit = root.join("audit.redb");
        let unrelated_audit_bak = backup_path_for(&unrelated_audit);

        for file in [
            &target,
            &legacy_bak,
            &v0_bak,
            &v2_bak,
            &unrelated_updater_bak,
            &unrelated_audit,
            &unrelated_audit_bak,
        ] {
            fs::write(file, b"snapshot-bytes").expect("write fixture file");
        }

        let removed = remove_migration_backups(&target).expect("remove migration backups");
        assert_eq!(removed, 3, "expected .bak, .v0.bak, and .v2.bak removed");
        assert!(!legacy_bak.exists());
        assert!(!v0_bak.exists());
        assert!(!v2_bak.exists());
        assert!(target.exists(), "active target file must remain untouched");
        assert!(
            unrelated_updater_bak.exists(),
            "updater binary .bak must remain untouched"
        );
        assert!(
            unrelated_audit.exists() && unrelated_audit_bak.exists(),
            "unrelated store and its backup must remain untouched"
        );

        // Idempotent when no backups remain.
        assert_eq!(
            remove_migration_backups(&target).expect("second call should succeed"),
            0
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn remove_migration_backups_rejects_traversal_directories_and_symlinks() {
        let seq = CFG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "rust-browser-cfg-rm-bak-sec-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create root");

        // 1. Rejects '..' traversal.
        assert!(matches!(
            remove_migration_backups(Path::new("/tmp/../etc/passwd")),
            Err(CoreError::ConfigError(_))
        ));

        // 2. Rejects directory as target.
        assert!(matches!(
            remove_migration_backups(&root),
            Err(CoreError::ConfigError(_))
        ));

        // 3. Rejects directory disguised as <target>.bak without removing sibling backups.
        let target = root.join("profile.redb");
        fs::write(&target, b"active").expect("write target");
        let dir_bak = backup_path_for(&target);
        fs::create_dir(&dir_bak).expect("create dir at .bak");
        let valid_v0 = versioned_backup_path_for(&target, 0);
        fs::write(&valid_v0, b"v0").expect("write v0 bak");
        assert!(matches!(
            remove_migration_backups(&target),
            Err(CoreError::ConfigError(_))
        ));
        assert!(dir_bak.is_dir());
        assert!(
            valid_v0.exists(),
            "fail-closed validation must abort before deleting any candidates"
        );
        fs::remove_dir(&dir_bak).expect("remove dir_bak");

        // 4. On Unix, rejects symlinked target, symlinked parent, and symlinked .v0.bak candidate.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let outside = root.join("outside.txt");
            fs::write(&outside, b"keep-me").expect("write outside");

            let sym_target = root.join("sym.redb");
            symlink(&outside, &sym_target).expect("symlink target");
            assert!(matches!(
                remove_migration_backups(&sym_target),
                Err(CoreError::ConfigError(_))
            ));

            let sym_bak = versioned_backup_path_for(&target, 1);
            symlink(&outside, &sym_bak).expect("symlink .v1.bak");
            assert!(matches!(
                remove_migration_backups(&target),
                Err(CoreError::ConfigError(_))
            ));
            assert!(
                outside.exists(),
                "symlink target file must never be removed"
            );
            assert!(sym_bak.symlink_metadata().is_ok());

            let real_dir = root.join("real_dir");
            fs::create_dir(&real_dir).expect("create real_dir");
            let sym_dir = root.join("sym_dir");
            symlink(&real_dir, &sym_dir).expect("symlink parent dir");
            assert!(matches!(
                remove_migration_backups(&sym_dir.join("tabs.redb")),
                Err(CoreError::ConfigError(_))
            ));
        }

        let _ = fs::remove_dir_all(&root);
    }
}
