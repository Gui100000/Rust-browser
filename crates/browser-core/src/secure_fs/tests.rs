use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::atomic::rename_replace_two_phase_with;
use super::staged::write_staged_file_with_perm_applier;
use super::temp_files::create_exclusive_temp_file_with_generator;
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
    fs::set_permissions(&nested, fs::Permissions::from_mode(0o755)).expect("relax dir permissions");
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

#[test]
fn two_phase_swap_replaces_target_and_cleans_prev_sibling() {
    let root = unique_test_dir("two-phase-ok");
    let target = root.join("config.toml");
    let staged = root.join(".config.toml.write.tmp");
    fs::write(&target, b"old-config").expect("write old target");
    fs::write(&staged, b"new-config").expect("write staged file");

    let mut call_index = 0usize;
    rename_replace_two_phase_with(&staged, &target, |src, dst| {
        call_index += 1;
        if call_index == 1 {
            // Simulate Windows refusing to overwrite an existing destination directly.
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                "simulated Windows destination exists",
            ));
        }
        fs::rename(src, dst)
    })
    .expect("two-phase swap should succeed");

    assert_eq!(call_index, 3);
    assert_eq!(fs::read(&target).expect("read new target"), b"new-config");
    assert!(!staged.exists());
    let leftover_prev = fs::read_dir(&root)
        .expect("read root")
        .flatten()
        .any(|e| e.file_name().to_string_lossy().ends_with(".prev"));
    assert!(!leftover_prev, ".prev sibling must be removed after swap");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn two_phase_swap_restores_target_when_second_rename_fails() {
    let root = unique_test_dir("two-phase-rollback");
    let target = root.join("config.toml");
    let staged = root.join(".config.toml.write.tmp");
    fs::write(&target, b"original-safe-bytes").expect("write original target");
    fs::write(&staged, b"replacement-bytes").expect("write staged file");

    let mut call_index = 0usize;
    let err = rename_replace_two_phase_with(&staged, &target, |src, dst| {
        call_index += 1;
        match call_index {
            1 => Err(io::Error::new(
                ErrorKind::AlreadyExists,
                "simulated Windows destination exists",
            )),
            2 => fs::rename(src, dst), // Move target -> .prev
            3 => Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "simulated mid-swap failure",
            )),
            4 => fs::rename(src, dst), // Rollback .prev -> target
            _ => panic!("unexpected rename call"),
        }
    })
    .expect_err("mid-swap failure must return error");

    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert_eq!(
        fs::read(&target).expect("target must be restored from .prev"),
        b"original-safe-bytes"
    );
    assert!(
        staged.exists(),
        "staged temp file still present for caller cleanup"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn recover_prev_sibling_if_missing_restores_interrupted_swap() {
    let root = unique_test_dir("recover-prev");
    let target = root.join("config.toml");
    let prev = root.join(".config.toml.1234.0.0000000000000001.prev");
    fs::write(&prev, b"recovered-config").expect("write interrupted .prev");

    let recovered = recover_prev_sibling_if_missing(&target).expect("recovery should succeed");
    assert!(recovered);
    assert_eq!(
        fs::read(&target).expect("read recovered target"),
        b"recovered-config"
    );
    assert!(!prev.exists());

    // Calling again when target exists is a no-op.
    let recovered_again =
        recover_prev_sibling_if_missing(&target).expect("second recovery should be no-op");
    assert!(!recovered_again);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn recover_prev_sibling_if_missing_ignores_versioned_backup_prev_siblings() {
    let root = unique_test_dir("recover-prev-collision");
    let target = root.join("config.toml");
    let backup_prev = root.join(".config.toml.v1.bak.1234.0.0000000000000002.prev");
    let malformed_prev = root.join(".config.toml.notapid.0.0000000000000003.prev");
    let short_token_prev = root.join(".config.toml.1234.0.00000001.prev");
    fs::write(&backup_prev, b"stale-v1-backup").expect("write backup .prev");
    fs::write(&malformed_prev, b"malformed").expect("write malformed .prev");
    fs::write(&short_token_prev, b"short-token").expect("write short-token .prev");

    // None of the non-matching .prev siblings may be recovered into `config.toml`.
    let recovered =
        recover_prev_sibling_if_missing(&target).expect("recovery check should succeed");
    assert!(!recovered);
    assert!(!target.exists());
    assert!(backup_prev.exists());

    // When a genuine .prev sibling for `config.toml` exists alongside the versioned backup's
    // .prev sibling, only the genuine .prev sibling is recovered.
    let genuine_prev = root.join(".config.toml.1234.0.0000000000000001.prev");
    fs::write(&genuine_prev, b"genuine-config").expect("write genuine .prev");

    let recovered =
        recover_prev_sibling_if_missing(&target).expect("genuine recovery should succeed");
    assert!(recovered);
    assert_eq!(
        fs::read(&target).expect("read recovered target"),
        b"genuine-config"
    );
    assert!(!genuine_prev.exists());
    assert!(backup_prev.exists());

    let _ = fs::remove_dir_all(&root);
}
