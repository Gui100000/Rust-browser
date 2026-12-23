use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::{BrowserConfig, CONFIG_SCHEMA_VERSION};
use crate::error::CoreError;

use super::{backup_path_for, versioned_backup_path_for};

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

    let report =
        BrowserConfig::load_or_migrate_file(&path).expect("legacy config should migrate cleanly");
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
    let report = BrowserConfig::load_or_migrate_file(&missing).expect("missing returns default");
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

    let legacy_toml = "execution_mode = \"headless\"\ndefault_homepage = \"https://example.org\"\n";
    fs::write(&legacy_path, legacy_toml).expect("write legacy config");
    fs::set_permissions(&legacy_path, fs::Permissions::from_mode(0o600))
        .expect("chmod legacy config 0600");

    let report = BrowserConfig::load_or_migrate_file(&legacy_path).expect("migrate legacy config");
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
