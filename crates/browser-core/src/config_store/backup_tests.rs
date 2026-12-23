use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::CoreError;

use super::backups::is_same_sibling_path;
use super::{
    backup_path_for, create_versioned_atomic_backup, is_valid_backup_path_for,
    remove_migration_backups, versioned_backup_path_for,
};

static BACKUP_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

#[test]
fn chained_versioned_backups_preserve_distinct_files_and_enforce_bounded_retention() {
    let seq = BACKUP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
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
    let seq = BACKUP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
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
    let seq = BACKUP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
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
