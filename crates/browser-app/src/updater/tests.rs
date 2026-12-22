use std::fs;
use std::path::PathBuf;

#[cfg(feature = "updater")]
use browser_core::VerifiedUpdate;
#[cfg(all(feature = "updater", feature = "net"))]
use browser_core::{UpdateChannel, UpdateKeyRing, checked_current_utc_timestamp_ms};

#[cfg(feature = "updater")]
use super::gzip::crc32_ieee;
#[cfg(all(feature = "updater", feature = "net"))]
use super::remote::UpdaterHttpFetcher;
#[cfg(feature = "updater")]
use super::rollback::{
    restore_migrated_state_backups, validate_migrated_backup_pair, write_pending_upgrade_marker,
};
use super::rollback::{rollback_binary_swap_with_rename, rollback_temp_path};
#[cfg(feature = "updater")]
use super::swap::stage_and_swap_binary_with_limit;
use super::swap::{stage_executable_file, swap_staged_executable, swap_staged_executable_with_ops};
use super::*;

#[test]
fn version_banner_and_channel_parsing_work_in_all_feature_builds() {
    let banner = format_version_banner();
    assert!(banner.starts_with("browser-app "));
    assert!(banner.contains(APP_VERSION));
    assert!(banner.contains(current_target_triple()));

    assert_eq!(
        "stable".parse::<CliUpdateChannel>(),
        Ok(CliUpdateChannel::Stable)
    );
    assert_eq!(
        "PRERELEASE".parse::<CliUpdateChannel>(),
        Ok(CliUpdateChannel::Prerelease)
    );
    assert!("nightly".parse::<CliUpdateChannel>().is_err());

    let triple = current_target_triple();
    assert!(!triple.is_empty());
    #[cfg(all(target_arch = "aarch64", target_os = "android"))]
    assert_eq!(triple, "aarch64-linux-android");
    #[cfg(any(
        all(target_arch = "x86_64", target_os = "linux"),
        all(target_arch = "aarch64", target_os = "linux"),
        all(target_arch = "x86_64", target_os = "macos"),
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "windows"),
        all(target_arch = "aarch64", target_os = "windows"),
        all(target_arch = "aarch64", target_os = "android"),
    ))]
    assert_ne!(triple, "unknown-target");
}

#[cfg(feature = "updater")]
fn gzip_compress_for_test(raw: &[u8]) -> Vec<u8> {
    let deflate = miniz_oxide::deflate::compress_to_vec(raw, 6);
    let mut out = Vec::with_capacity(10 + deflate.len() + 8);
    // RFC 1952 minimal 10-byte gzip header (ID1, ID2, CM=8, FLG=0, MTIME=0, XFL=0, OS=255)
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
    out.extend_from_slice(&deflate);
    out.extend_from_slice(&crc32_ieee(raw).to_le_bytes());
    out.extend_from_slice(&((raw.len() as u64 & 0xffff_ffff) as u32).to_le_bytes());
    out
}

#[cfg(feature = "updater")]
#[test]
fn staged_binary_swap_verifies_hash_creates_old_backup_and_rolls_back() {
    use browser_core::{UpdateChannel, UpdateTargetArtifact, sha256_hex};

    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-swap-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let exe_path = dir.join("browser-app");
    let old_bytes = b"old-browser-app-v0.1.0";
    let new_bytes = b"new-browser-app-v0.2.0-verified";
    fs::write(&exe_path, old_bytes).expect("write initial exe");

    let verified = VerifiedUpdate {
        version: browser_core::UpdateVersion::new(0, 2, 0),
        channel: UpdateChannel::Stable,
        artifact: UpdateTargetArtifact {
            target: current_target_triple().to_owned(),
            url: "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/browser-app"
                .to_owned(),
            sha256: sha256_hex(new_bytes),
            size_bytes: new_bytes.len() as u64,
            archive_format: "bin".to_owned(),
        },
        key_id: "test-key-v1".to_owned(),
        published_at_utc: "2026-12-15T00:00:00Z".to_owned(),
    };

    // Tampered payload must fail closed without touching the existing binary.
    let tampered_err =
        stage_and_swap_binary(&exe_path, b"corrupted-binary-payload-000000", &verified)
            .expect_err("hash mismatch must abort before touching live binary");
    assert!(tampered_err.contains("SHA-256") || tampered_err.contains("mismatch"));
    assert_eq!(fs::read(&exe_path).expect("read original"), old_bytes);
    assert!(!rollback_backup_path(&exe_path).exists());
    assert!(!pending_upgrade_marker_path(&exe_path).exists());

    // Verified payload swaps atomically, writes pending-upgrade marker, and leaves `.old` intact.
    let report =
        stage_and_swap_binary(&exe_path, new_bytes, &verified).expect("swap should succeed");
    assert_eq!(report.verified_bytes, new_bytes.len() as u64);
    assert_eq!(report.installed_bytes, new_bytes.len() as u64);
    assert_eq!(fs::read(&exe_path).expect("read swapped"), new_bytes);
    assert_eq!(
        fs::read(&report.backup_exe).expect("read .old backup"),
        old_bytes
    );
    assert!(pending_upgrade_marker_path(&exe_path).exists());

    // Explicit rollback restores the previous binary cleanly.
    rollback_binary_swap(&exe_path).expect("rollback should restore previous binary");
    assert_eq!(fs::read(&exe_path).expect("read restored"), old_bytes);
    assert!(!report.backup_exe.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "updater")]
#[test]
fn bin_gz_decompresses_verifies_crc_rejects_bombs_and_unsupported_formats() {
    use browser_core::{UpdateChannel, UpdateTargetArtifact, sha256_hex};

    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-bingz-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let exe_path = dir.join("browser-app");
    let old_bytes = b"old-binary-v0.1.0";
    let raw_new_binary = vec![0x7f, b'E', b'L', b'F']
        .into_iter()
        .chain(std::iter::repeat_n(0x42u8, 128 * 1024))
        .collect::<Vec<u8>>();
    let gz_payload = gzip_compress_for_test(&raw_new_binary);
    fs::write(&exe_path, old_bytes).expect("write original exe");

    // 1. Decompression bomb exceeding cap must fail closed before touching live binary.
    let bomb_verified = VerifiedUpdate {
        version: browser_core::UpdateVersion::new(0, 2, 0),
        channel: UpdateChannel::Stable,
        artifact: UpdateTargetArtifact {
            target: current_target_triple().to_owned(),
            url: "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/rust-browser-v0.2.0.bin.gz".to_owned(),
            sha256: sha256_hex(&gz_payload),
            size_bytes: gz_payload.len() as u64,
            archive_format: "bin.gz".to_owned(),
        },
        key_id: "test-key-v1".to_owned(),
        published_at_utc: "2026-12-16T00:00:00Z".to_owned(),
    };
    let bomb_err =
        stage_and_swap_binary_with_limit(&exe_path, &gz_payload, &bomb_verified, 32 * 1024)
            .expect_err("oversized decompressed payload must be rejected");
    assert!(
        bomb_err.contains("exceeded maximum allowed size"),
        "unexpected bomb error: {bomb_err}"
    );
    assert_eq!(fs::read(&exe_path).expect("original intact"), old_bytes);
    assert!(!pending_upgrade_marker_path(&exe_path).exists());

    // 2. Corrupted gzip CRC-32 trailer must fail closed.
    let mut bad_crc_gz = gz_payload.clone();
    let trailer_idx = bad_crc_gz.len() - 6;
    bad_crc_gz[trailer_idx] ^= 0xff;
    let bad_crc_verified = VerifiedUpdate {
        artifact: UpdateTargetArtifact {
            sha256: sha256_hex(&bad_crc_gz),
            size_bytes: bad_crc_gz.len() as u64,
            ..bomb_verified.artifact.clone()
        },
        ..bomb_verified.clone()
    };
    let crc_err = stage_and_swap_binary(&exe_path, &bad_crc_gz, &bad_crc_verified)
        .expect_err("bad CRC-32 trailer must fail closed");
    assert!(
        crc_err.contains("CRC-32"),
        "unexpected CRC error: {crc_err}"
    );

    // 3. Unsupported archive formats (`tar.gz`, `zip`, unknown) must fail closed.
    for bad_fmt in ["tar.gz", "zip", "rar", ""] {
        let fmt_verified = VerifiedUpdate {
            artifact: UpdateTargetArtifact {
                archive_format: bad_fmt.to_owned(),
                ..bomb_verified.artifact.clone()
            },
            ..bomb_verified.clone()
        };
        let fmt_err = stage_and_swap_binary(&exe_path, &gz_payload, &fmt_verified)
            .expect_err("unsupported archive format must fail closed");
        assert!(
            fmt_err.contains("unsupported update archive format"),
            "unexpected format error for '{bad_fmt}': {fmt_err}"
        );
    }

    // 4. Valid `.bin.gz` payload decompresses cleanly and swaps atomically.
    let report = stage_and_swap_binary(&exe_path, &gz_payload, &bomb_verified)
        .expect("valid .bin.gz swap should succeed");
    assert_eq!(report.verified_bytes, gz_payload.len() as u64);
    assert_eq!(report.installed_bytes, raw_new_binary.len() as u64);
    assert_eq!(
        fs::read(&exe_path).expect("read decompressed exe"),
        raw_new_binary
    );
    assert_eq!(fs::read(&report.backup_exe).expect("read .old"), old_bytes);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "updater")]
#[test]
fn boot_check_clears_marker_on_healthy_startup_and_auto_rolls_back_on_crash() {
    use browser_core::{UpdateChannel, UpdateTargetArtifact, sha256_hex};

    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-boot-rollback-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let exe_path = dir.join("browser-app");
    let old_bytes = b"stable-v0.1.0";
    let new_bytes = b"upgraded-v0.2.0";
    fs::write(&exe_path, old_bytes).expect("write v0.1.0");

    let verified = VerifiedUpdate {
        version: browser_core::UpdateVersion::new(0, 2, 0),
        channel: UpdateChannel::Stable,
        artifact: UpdateTargetArtifact {
            target: current_target_triple().to_owned(),
            url: "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/browser-app"
                .to_owned(),
            sha256: sha256_hex(new_bytes),
            size_bytes: new_bytes.len() as u64,
            archive_format: "bin".to_owned(),
        },
        key_id: "test-key-v1".to_owned(),
        published_at_utc: "2026-12-16T00:00:00Z".to_owned(),
    };

    // Scenario A: Healthy startup clears marker, preserves `<exe>.old`, and cleans up stale
    // `.rollback-tmp.*` files so manual `--rollback-update` still works afterwards.
    stage_and_swap_binary(&exe_path, new_bytes, &verified).expect("swap v0.2.0");
    let stale_tmp = dir.join(".rollback-tmp.99999.0");
    fs::write(&stale_tmp, b"stale-windows-locked-exe").expect("write stale temp");
    let first_boot = begin_upgrade_boot_check(&exe_path).expect("first boot check");
    assert!(matches!(
        first_boot,
        UpgradeBootStatus::PendingVerification(ref m)
            if m.new_version == "0.2.0" && m.boot_attempts == 1
    ));
    complete_upgrade_boot_check(&exe_path).expect("complete healthy boot");
    assert!(!pending_upgrade_marker_path(&exe_path).exists());
    assert!(
        rollback_backup_path(&exe_path).exists(),
        "<exe>.old must be preserved after healthy boot for manual --rollback-update"
    );
    assert_eq!(
        fs::read(rollback_backup_path(&exe_path)).expect("read preserved .old"),
        old_bytes
    );
    assert!(
        !stale_tmp.exists(),
        "stale .rollback-tmp.* sibling file must be removed on healthy startup"
    );
    assert_eq!(fs::read(&exe_path).expect("v0.2.0 active"), new_bytes);
    assert_eq!(
        begin_upgrade_boot_check(&exe_path).expect("normal boot"),
        UpgradeBootStatus::None
    );

    // Manual `--rollback-update` still succeeds after one or more healthy launches.
    let post_boot_rollback =
        rollback_update_at(&exe_path).expect("manual rollback after healthy boot must succeed");
    assert!(post_boot_rollback.contains("restored previous browser-app binary"));
    assert_eq!(fs::read(&exe_path).expect("v0.1.0 restored"), old_bytes);
    assert!(!rollback_backup_path(&exe_path).exists());

    // A newer upgrade replaces any preserved `<exe>.old` cleanly.
    stage_and_swap_binary(&exe_path, new_bytes, &verified).expect("swap v0.2.0");
    complete_upgrade_boot_check(&exe_path).expect("complete healthy boot");
    let v3_bytes = b"upgraded-v0.3.0";
    let v3_verified = VerifiedUpdate {
        version: browser_core::UpdateVersion::new(0, 3, 0),
        artifact: UpdateTargetArtifact {
            sha256: sha256_hex(v3_bytes),
            size_bytes: v3_bytes.len() as u64,
            ..verified.artifact.clone()
        },
        ..verified.clone()
    };
    stage_and_swap_binary(&exe_path, v3_bytes, &v3_verified)
        .expect("newer upgrade replaces previous .old");
    assert_eq!(fs::read(&exe_path).expect("v0.3.0 active"), v3_bytes);
    assert_eq!(
        fs::read(rollback_backup_path(&exe_path)).expect(".old replaced with v0.2.0"),
        new_bytes
    );
    complete_upgrade_boot_check(&exe_path).expect("clear v0.3.0 pending marker");

    // Scenario B: Simulated crash during first boot triggers automatic rollback on next launch.
    fs::write(&exe_path, old_bytes).expect("reset to v0.1.0");
    let _ = fs::remove_file(rollback_backup_path(&exe_path));
    stage_and_swap_binary(&exe_path, new_bytes, &verified).expect("swap v0.2.0 again");
    let crashed_boot = begin_upgrade_boot_check(&exe_path).expect("first boot starts");
    assert!(matches!(
        crashed_boot,
        UpgradeBootStatus::PendingVerification(_)
    ));
    // Crash simulated by NOT calling `complete_upgrade_boot_check`.
    let recovery_boot = begin_upgrade_boot_check(&exe_path).expect("second boot rolls back");
    assert_eq!(
        recovery_boot,
        UpgradeBootStatus::RolledBack {
            failed_version: "0.2.0".to_owned(),
            previous_version: APP_VERSION.to_owned(),
            restored_profile_files: Vec::new(),
        }
    );
    assert_eq!(fs::read(&exe_path).expect("v0.1.0 restored"), old_bytes);
    assert!(!pending_upgrade_marker_path(&exe_path).exists());
    assert!(!rollback_backup_path(&exe_path).exists());

    // Scenario C: Manual `--rollback-update` restores backup and errors when no backup exists.
    stage_and_swap_binary(&exe_path, new_bytes, &verified).expect("swap for manual rollback");
    let msg = rollback_update_at(&exe_path).expect("manual rollback should succeed");
    assert!(msg.contains("restored previous browser-app binary"));
    assert_eq!(
        fs::read(&exe_path).expect("v0.1.0 restored manually"),
        old_bytes
    );
    assert!(!pending_upgrade_marker_path(&exe_path).exists());
    assert!(!rollback_backup_path(&exe_path).exists());

    let missing_err = rollback_update_at(&exe_path)
        .expect_err("manual rollback without .old backup must return an explicit error");
    assert!(missing_err.contains("no rollback backup found"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rollback_binary_swap_uses_atomic_overwrite_on_unix_rename_aside_on_windows_and_rejects_symlinks()
{
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-rename-aside-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let exe_path = dir.join("browser-app");
    let backup_path = rollback_backup_path(&exe_path);
    let displaced_path = rollback_temp_path(&exe_path, std::process::id(), 42);
    let current_bytes = b"current-v0.2.0";
    let old_bytes = b"backup-v0.1.0";

    // 1. On Unix, rollback overwrites target directly in a single atomic rename.
    //    On Windows, rollback uses rename-aside: target -> displaced_path, then backup -> target.
    fs::write(&exe_path, current_bytes).expect("write current");
    fs::write(&backup_path, old_bytes).expect("write backup");
    let mut ops: Vec<(PathBuf, PathBuf)> = Vec::new();
    rollback_binary_swap_with_rename(&exe_path, &displaced_path, |src, dst| {
        ops.push((src.to_path_buf(), dst.to_path_buf()));
        fs::rename(src, dst)
    })
    .expect("rollback should succeed");
    #[cfg(unix)]
    assert_eq!(ops, vec![(backup_path.clone(), exe_path.clone())]);
    #[cfg(not(unix))]
    assert_eq!(
        ops,
        vec![
            (exe_path.clone(), displaced_path.clone()),
            (backup_path.clone(), exe_path.clone()),
        ]
    );
    assert_eq!(fs::read(&exe_path).expect("restored exe"), old_bytes);
    assert!(!backup_path.exists());
    assert!(!displaced_path.exists());

    // 2. Rename error leaves current executable and backup intact cleanly.
    fs::write(&exe_path, current_bytes).expect("write current");
    fs::write(&backup_path, old_bytes).expect("write backup");
    #[cfg(unix)]
    {
        let err = rollback_binary_swap_with_rename(&exe_path, &displaced_path, |_src, _dst| {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "simulated rename failure",
            ))
        })
        .expect_err("rename failure must return error");
        assert!(err.contains("failed to restore rollback backup"));
        assert_eq!(
            fs::read(&exe_path).expect("original current exe intact"),
            current_bytes
        );
        assert_eq!(fs::read(&backup_path).expect("backup intact"), old_bytes);
        assert!(!displaced_path.exists());
    }
    #[cfg(not(unix))]
    {
        let mut call_idx = 0usize;
        let err = rollback_binary_swap_with_rename(&exe_path, &displaced_path, |src, dst| {
            call_idx += 1;
            if call_idx == 2 {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated second rename failure",
                ))
            } else {
                fs::rename(src, dst)
            }
        })
        .expect_err("second rename failure must return error");
        assert!(err.contains("restored previous executable cleanly"));
        assert_eq!(
            fs::read(&exe_path).expect("original current exe restored"),
            current_bytes
        );
        assert_eq!(fs::read(&backup_path).expect("backup intact"), old_bytes);
        assert!(!displaced_path.exists());
    }

    // 3. Traversal components in displaced path are rejected before touching files.
    let traversal_displaced = dir.join("..").join(".rollback-tmp.1.0");
    let traversal_err =
        rollback_binary_swap_with_rename(&exe_path, &traversal_displaced, |src, dst| {
            fs::rename(src, dst)
        })
        .expect_err("traversal displaced path must be rejected");
    assert!(traversal_err.contains(".."));
    assert_eq!(fs::read(&exe_path).expect("exe untouched"), current_bytes);

    // 4. Startup cleanup removes regular stale `.rollback-tmp.*` files on all platforms.
    let regular_stale = dir.join(".rollback-tmp.1234.5");
    fs::write(&regular_stale, b"stale").expect("write regular stale");
    cleanup_stale_rollback_temp_files(&exe_path);
    assert!(
        !regular_stale.exists(),
        "regular stale temp must be removed"
    );

    // 5. Symlinked displaced path is rejected before touching files and skipped by cleanup (Unix).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside_target = dir.join("outside-file");
        fs::write(&outside_target, b"do-not-touch").expect("write outside");
        let symlink_displaced = dir.join(".rollback-tmp.symlink.0");
        symlink(&outside_target, &symlink_displaced).expect("create symlink");
        let sym_err =
            rollback_binary_swap_with_rename(&exe_path, &symlink_displaced, |src, dst| {
                fs::rename(src, dst)
            })
            .expect_err("symlinked displaced path must be rejected");
        assert!(sym_err.contains("symbolic link"));
        assert_eq!(fs::read(&exe_path).expect("exe untouched"), current_bytes);
        assert_eq!(
            fs::read(&outside_target).expect("outside untouched"),
            b"do-not-touch"
        );

        cleanup_stale_rollback_temp_files(&exe_path);
        assert!(
            fs::symlink_metadata(&symlink_displaced).is_ok(),
            "symlink must not be removed by stale cleanup"
        );
        assert_eq!(
            fs::read(&outside_target).expect("outside still untouched"),
            b"do-not-touch"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn default_build_staging_atomic_swap_permission_preservation_and_rollback() {
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-default-swap-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let exe_path = dir.join("browser-app");
    let old_bytes = b"old-default-binary-v0.1.0";
    let new_bytes = b"new-default-binary-v0.2.0";
    fs::write(&exe_path, old_bytes).expect("write initial exe");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o750))
            .expect("set initial 0o750 mode");
    }

    let staged_path = stage_executable_file(&exe_path, new_bytes).expect("staging should succeed");
    assert!(staged_path.exists());
    assert_eq!(fs::read(&staged_path).expect("read staged"), new_bytes);

    let mut rename_ops: Vec<(PathBuf, PathBuf)> = Vec::new();
    let backup_exe = swap_staged_executable_with_ops(
        &exe_path,
        &staged_path,
        |src, dst| fs::hard_link(src, dst),
        |src, dst| {
            rename_ops.push((src.to_path_buf(), dst.to_path_buf()));
            fs::rename(src, dst)
        },
    )
    .expect("atomic swap should succeed");

    #[cfg(unix)]
    assert_eq!(
        rename_ops,
        vec![(staged_path.clone(), exe_path.clone())],
        "Unix swap must replace target_exe in a single atomic rename"
    );
    #[cfg(not(unix))]
    assert_eq!(
        rename_ops,
        vec![
            (exe_path.clone(), backup_exe.clone()),
            (staged_path.clone(), exe_path.clone()),
        ]
    );

    assert_eq!(fs::read(&exe_path).expect("read swapped exe"), new_bytes);
    assert_eq!(fs::read(&backup_exe).expect("read backup exe"), old_bytes);
    assert!(!staged_path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let swapped_mode = fs::symlink_metadata(&exe_path)
            .expect("stat swapped exe")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(swapped_mode, 0o750, "swapped exe must preserve 0o750 mode");
        let backup_mode = fs::symlink_metadata(&backup_exe)
            .expect("stat backup exe")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(backup_mode, 0o750, "backup exe must preserve 0o750 mode");
    }

    rollback_binary_swap(&exe_path).expect("rollback should restore old binary");
    assert_eq!(fs::read(&exe_path).expect("read restored exe"), old_bytes);
    assert!(!backup_exe.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn unix_swap_falls_back_to_fsynced_copy_when_hard_link_fails() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-hardlink-fallback-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let exe_path = dir.join("browser-app");
    let old_bytes = b"old-binary-on-exfat";
    let new_bytes = b"new-binary-on-exfat";
    fs::write(&exe_path, old_bytes).expect("write initial exe");
    fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o750)).expect("set 0o750 on exe");

    let staged_path = stage_executable_file(&exe_path, new_bytes).expect("staging should succeed");
    let mut rename_ops: Vec<(PathBuf, PathBuf)> = Vec::new();
    let backup_exe = swap_staged_executable_with_ops(
        &exe_path,
        &staged_path,
        |_src, _dst| {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "hard links unsupported on filesystem",
            ))
        },
        |src, dst| {
            rename_ops.push((src.to_path_buf(), dst.to_path_buf()));
            fs::rename(src, dst)
        },
    )
    .expect("copy fallback swap should succeed");

    assert_eq!(rename_ops, vec![(staged_path.clone(), exe_path.clone())]);
    assert_eq!(fs::read(&exe_path).expect("read swapped exe"), new_bytes);
    assert_eq!(
        fs::read(&backup_exe).expect("read copied backup"),
        old_bytes
    );
    let backup_mode = fs::symlink_metadata(&backup_exe)
        .expect("stat copied backup")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        backup_mode, 0o750,
        "fallback copy backup must preserve executable mode 0o750"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn unix_swap_rename_error_leaves_target_intact_and_cleans_up_staged_and_backup() {
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-unix-rename-err-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let exe_path = dir.join("browser-app");
    let backup_exe = rollback_backup_path(&exe_path);
    let old_bytes = b"intact-original-binary";
    let new_bytes = b"failed-activation-binary";
    fs::write(&exe_path, old_bytes).expect("write initial exe");

    let staged_path = stage_executable_file(&exe_path, new_bytes).expect("staging should succeed");
    let err = swap_staged_executable_with_ops(
        &exe_path,
        &staged_path,
        |src, dst| fs::hard_link(src, dst),
        |_src, _dst| {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "simulated atomic rename failure",
            ))
        },
    )
    .expect_err("rename error must fail closed");

    assert!(err.contains("previous executable left intact"));
    assert_eq!(
        fs::read(&exe_path).expect("original exe must remain intact"),
        old_bytes
    );
    assert!(
        !staged_path.exists(),
        "staged file must be removed on rename error"
    );
    assert!(
        !backup_exe.exists(),
        "newly created backup must be removed on rename error"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn staging_and_swap_reject_symlinks_directories_and_traversal_paths() {
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-path-guards-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    // Directory target must be rejected.
    let dir_err =
        stage_executable_file(&dir, b"payload").expect_err("directory target must be rejected");
    assert!(dir_err.contains("directory"));

    // Traversal path must be rejected.
    let traversal = dir.join("..").join("browser-app");
    let trav_err = stage_executable_file(&traversal, b"payload")
        .expect_err("traversal target must be rejected");
    assert!(trav_err.contains(".."));
    let swap_trav_err = swap_staged_executable(&traversal, &traversal)
        .expect_err("traversal swap path must be rejected");
    assert!(swap_trav_err.contains(".."));

    // Symlinked target and symlinked `.old` backup must be rejected on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = dir.join("outside-target");
        fs::write(&outside, b"do-not-overwrite").expect("write outside");

        let sym_exe = dir.join("browser-app-sym");
        symlink(&outside, &sym_exe).expect("create symlink exe");
        let sym_err = stage_executable_file(&sym_exe, b"payload")
            .expect_err("symlinked target exe must be rejected");
        assert!(sym_err.contains("symbolic link"));
        assert_eq!(
            fs::read(&outside).expect("outside untouched"),
            b"do-not-overwrite"
        );

        let real_exe = dir.join("browser-app-real");
        fs::write(&real_exe, b"real-v0.1.0").expect("write real exe");
        let sym_backup = rollback_backup_path(&real_exe);
        symlink(&outside, &sym_backup).expect("create symlink backup");
        let staged = stage_executable_file(&real_exe, b"real-v0.2.0").expect("stage");
        let backup_err = swap_staged_executable(&real_exe, &staged)
            .expect_err("symlinked .old backup must be rejected");
        assert!(backup_err.contains("symbolic link"));
        let _ = fs::remove_file(&staged);
        assert_eq!(
            fs::read(&real_exe).expect("real exe untouched"),
            b"real-v0.1.0"
        );
        assert_eq!(
            fs::read(&outside).expect("outside still untouched"),
            b"do-not-overwrite"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(all(feature = "updater", feature = "net"))]
#[test]
fn updater_enforces_https_only_policy_and_rejects_downgraded_final_url() {
    use std::collections::BTreeMap;

    use browser_core::{UpdateTargetArtifact, sha256_hex};
    use web_engine::{
        HttpFetchError, HttpFetcher, HttpResponse, HttpResponseMetadata, InMemoryHttpFetcher,
    };

    let fetcher = build_updater_http_fetcher();
    let policy = fetcher.navigation_policy();
    assert!(policy.https_only);
    assert_eq!(policy.allowed_schemes, vec!["https".to_owned()]);
    assert!(!policy.allow_about_blank);
    assert!(policy.block_private_networks);
    assert!(policy.block_https_downgrades);
    assert_eq!(fetcher.limits().max_body_bytes, UPDATER_MAX_BODY_BYTES);
    assert_eq!(fetcher.limits().read_timeout, UPDATER_READ_TIMEOUT);
    assert_eq!(
        updater_manifest_http_limits().max_body_bytes,
        browser_core::MAX_UPDATE_MANIFEST_BYTES
    );
    assert_eq!(
        updater_signature_http_limits().max_body_bytes,
        browser_core::MAX_UPDATE_SIGNATURE_BYTES
    );
    assert_eq!(
        web_engine::DEFAULT_MAX_RESPONSE_BODY_BYTES,
        10 * 1024 * 1024
    );

    let (key_hex, _) = browser_core::updater::sign_manifest_bytes(&[7u8; 32], "k1", b"{}")
        .expect("derive test key");
    let test_ring = UpdateKeyRing::from_hex_keys([("k1", key_hex)]).expect("test ring");

    let http_err = fetcher
        .get("http://example.org/update-manifest.json")
        .expect_err("updater fetcher must reject plaintext HTTP");
    assert!(matches!(http_err, HttpFetchError::DisallowedScheme { .. }));

    let (manifest_url, sig_url) = default_manifest_urls(CliUpdateChannel::Stable);

    // 1. Manifest response whose final_url downgraded to HTTP must be rejected.
    let downgraded_manifest_fetcher = InMemoryHttpFetcher::new().with_response(
        &manifest_url,
        HttpResponse {
            metadata: HttpResponseMetadata::from_headers(
                "http://evil.example/update-manifest.json".to_owned(),
                200,
                BTreeMap::new(),
            ),
            body: b"{}".to_vec(),
        },
    );
    let manifest_err = check_remote_update_with_fetcher(
        CliUpdateChannel::Stable,
        &downgraded_manifest_fetcher,
        &test_ring,
    )
    .expect_err("HTTP final_url on manifest must fail closed");
    assert!(
        manifest_err.contains("manifest redirect target rejected"),
        "unexpected manifest error: {manifest_err}"
    );

    // 2. Signature response whose final_url downgraded to HTTP must be rejected.
    let downgraded_sig_fetcher = InMemoryHttpFetcher::new()
        .with_response(
            &manifest_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    manifest_url.clone(),
                    200,
                    BTreeMap::new(),
                ),
                body: b"{}".to_vec(),
            },
        )
        .with_response(
            &sig_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    "http://evil.example/update-manifest.json.sig".to_owned(),
                    200,
                    BTreeMap::new(),
                ),
                body: b"00".to_vec(),
            },
        );
    let sig_err = check_remote_update_with_fetcher(
        CliUpdateChannel::Stable,
        &downgraded_sig_fetcher,
        &test_ring,
    )
    .expect_err("HTTP final_url on signature must fail closed");
    assert!(
        sig_err.contains("signature redirect target rejected"),
        "unexpected signature error: {sig_err}"
    );

    // 3. Artifact response whose final_url downgraded to HTTP must be rejected.
    let artifact_url =
        "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/browser-app";
    let payload = b"fake-binary";
    let verified = VerifiedUpdate {
        version: browser_core::UpdateVersion::new(0, 2, 0),
        channel: UpdateChannel::Stable,
        artifact: UpdateTargetArtifact {
            target: current_target_triple().to_owned(),
            url: artifact_url.to_owned(),
            sha256: sha256_hex(payload),
            size_bytes: payload.len() as u64,
            archive_format: "bin".to_owned(),
        },
        key_id: "test-key-v1".to_owned(),
        published_at_utc: "2026-12-16T00:00:00Z".to_owned(),
    };
    let downgraded_artifact_fetcher = InMemoryHttpFetcher::new().with_response(
        artifact_url,
        HttpResponse {
            metadata: HttpResponseMetadata::from_headers(
                "http://evil.example/browser-app".to_owned(),
                200,
                BTreeMap::new(),
            ),
            body: payload.to_vec(),
        },
    );
    let artifact_err =
        download_verified_artifact_with_fetcher(&verified, &downgraded_artifact_fetcher)
            .expect_err("HTTP final_url on artifact must fail closed");
    assert!(
        artifact_err.contains("artifact redirect target rejected"),
        "unexpected artifact error: {artifact_err}"
    );
}

#[cfg(all(feature = "updater", feature = "net"))]
#[test]
fn download_and_swap_handles_over_10_mib_bin_gz_payload() {
    use std::collections::BTreeMap;

    use browser_core::{UpdateTargetArtifact, sha256_hex};
    use web_engine::{HttpResponse, HttpResponseMetadata, InMemoryHttpFetcher};

    // Construct an >10 MiB compressed `.bin.gz` payload (11 MiB of pseudo-random incompressible bytes).
    let mut raw_binary = vec![0u8; 11 * 1024 * 1024];
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for byte in &mut raw_binary {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = (state & 0xff) as u8;
    }
    let gz_payload = gzip_compress_for_test(&raw_binary);
    assert!(
        gz_payload.len() > web_engine::DEFAULT_MAX_RESPONSE_BODY_BYTES,
        "compressed payload ({} bytes) must exceed the 10 MiB default web cap",
        gz_payload.len()
    );

    let artifact_url = "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/rust-browser-v0.2.0.bin.gz";
    let verified = VerifiedUpdate {
        version: browser_core::UpdateVersion::new(0, 2, 0),
        channel: UpdateChannel::Stable,
        artifact: UpdateTargetArtifact {
            target: current_target_triple().to_owned(),
            url: artifact_url.to_owned(),
            sha256: sha256_hex(&gz_payload),
            size_bytes: gz_payload.len() as u64,
            archive_format: "bin.gz".to_owned(),
        },
        key_id: "test-key-v1".to_owned(),
        published_at_utc: "2026-12-16T00:00:00Z".to_owned(),
    };

    let fetcher = InMemoryHttpFetcher::new().with_response(
        artifact_url,
        HttpResponse {
            metadata: HttpResponseMetadata::from_headers(
                artifact_url.to_owned(),
                200,
                BTreeMap::new(),
            ),
            body: gz_payload.clone(),
        },
    );

    let downloaded = download_verified_artifact_with_fetcher(&verified, &fetcher)
        .expect("over-10-MiB artifact download should succeed");
    assert_eq!(downloaded.len(), gz_payload.len());

    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-large-bingz-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let exe_path = dir.join("browser-app");
    fs::write(&exe_path, b"old-small-binary").expect("write old exe");

    let report = stage_and_swap_binary(&exe_path, &downloaded, &verified)
        .expect("large .bin.gz swap should succeed");
    assert_eq!(report.verified_bytes, gz_payload.len() as u64);
    assert_eq!(report.installed_bytes, raw_binary.len() as u64);
    assert_eq!(
        fs::read(&exe_path).expect("read swapped large exe"),
        raw_binary
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(all(feature = "updater", feature = "net"))]
#[test]
fn apply_remote_update_with_fetcher_end_to_end_and_adversarial_rejections() {
    use std::collections::BTreeMap;

    use browser_core::{
        UPDATE_MANIFEST_SCHEMA_VERSION, UpdateManifest, UpdateTargetArtifact, sha256_hex,
    };
    use web_engine::{HttpResponse, HttpResponseMetadata, InMemoryHttpFetcher};

    let (manifest_url, sig_url) = default_manifest_urls(CliUpdateChannel::Stable);
    let artifact_url =
        "https://github.com/Gui100000/Rust-browser/releases/download/v9.9.9/rust-browser.bin.gz";
    let now_ms = checked_current_utc_timestamp_ms().expect("utc timestamp");
    let expires_ms = now_ms + 30 * 24 * 60 * 60 * 1000;

    let make_signed = |seed: [u8; 32],
                       version: &str,
                       archive_format: &str,
                       payload: &[u8]|
     -> (Vec<u8>, Vec<u8>, UpdateKeyRing) {
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            current_target_triple().to_owned(),
            UpdateTargetArtifact {
                target: current_target_triple().to_owned(),
                url: artifact_url.to_owned(),
                sha256: sha256_hex(payload),
                size_bytes: payload.len() as u64,
                archive_format: archive_format.to_owned(),
            },
        );
        let manifest_bytes = serde_json::to_vec(&UpdateManifest {
            schema_version: UPDATE_MANIFEST_SCHEMA_VERSION,
            channel: UpdateChannel::Stable,
            version: version.to_owned(),
            published_at_utc: "2026-12-16T00:00:00Z".to_owned(),
            expires_at_utc_ms: Some(expires_ms),
            min_supported_version: Some("0.1.0".to_owned()),
            artifacts,
        })
        .expect("serialize manifest");
        let (pub_hex, env) =
            browser_core::updater::sign_manifest_bytes(&seed, "release-v1", &manifest_bytes)
                .expect("sign manifest");
        let sig_bytes = serde_json::to_vec(&env).expect("serialize signature");
        let ring = UpdateKeyRing::from_hex_keys([("release-v1", pub_hex)]).expect("ring");
        (manifest_bytes, sig_bytes, ring)
    };

    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-e2e-fetcher-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let exe_path = dir.join("browser-app");
    let old_bytes = b"old-browser-app-binary";
    fs::write(&exe_path, old_bytes).expect("write old exe");

    // 1. Oversized manifest (> 256 KiB) and oversized signature (> 16 KiB) fail closed.
    let (_, _, dummy_ring) = make_signed([5u8; 32], "9.9.9", "bin", b"x");
    let oversized_manifest_fetcher = InMemoryHttpFetcher::new().with_response(
        &manifest_url,
        HttpResponse {
            metadata: HttpResponseMetadata::from_headers(
                manifest_url.clone(),
                200,
                BTreeMap::new(),
            ),
            body: vec![b' '; browser_core::MAX_UPDATE_MANIFEST_BYTES + 1],
        },
    );
    let err = check_remote_update_with_fetcher(
        CliUpdateChannel::Stable,
        &oversized_manifest_fetcher,
        &dummy_ring,
    )
    .expect_err("oversized manifest must fail closed");
    assert!(err.contains("exceeded maximum allowed size"));

    let oversized_sig_fetcher = InMemoryHttpFetcher::new()
        .with_response(
            &manifest_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    manifest_url.clone(),
                    200,
                    BTreeMap::new(),
                ),
                body: b"{}".to_vec(),
            },
        )
        .with_response(
            &sig_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(sig_url.clone(), 200, BTreeMap::new()),
                body: vec![b' '; browser_core::MAX_UPDATE_SIGNATURE_BYTES + 1],
            },
        );
    let err = check_remote_update_with_fetcher(
        CliUpdateChannel::Stable,
        &oversized_sig_fetcher,
        &dummy_ring,
    )
    .expect_err("oversized signature must fail closed");
    assert!(err.contains("exceeded maximum allowed size"));

    // 2. Corrupted downloaded binary fails SHA-256 without touching live executable.
    let raw_new_binary = b"verified-new-browser-app-v9.9.9".to_vec();
    let gz_payload = gzip_compress_for_test(&raw_new_binary);
    let (manifest_bytes, sig_bytes, ring) = make_signed([13u8; 32], "9.9.9", "bin.gz", &gz_payload);
    let corrupted_fetcher = InMemoryHttpFetcher::new()
        .with_response(
            &manifest_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    manifest_url.clone(),
                    200,
                    BTreeMap::new(),
                ),
                body: manifest_bytes.clone(),
            },
        )
        .with_response(
            &sig_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(sig_url.clone(), 200, BTreeMap::new()),
                body: sig_bytes.clone(),
            },
        )
        .with_response(
            artifact_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    artifact_url.to_owned(),
                    200,
                    BTreeMap::new(),
                ),
                body: b"corrupted-payload".to_vec(),
            },
        );
    let err = apply_remote_update_with_fetcher(
        CliUpdateChannel::Stable,
        &exe_path,
        &corrupted_fetcher,
        &ring,
    )
    .expect_err("corrupted payload must fail closed");
    assert!(err.contains("mismatch") || err.contains("exceeded"));
    assert_eq!(fs::read(&exe_path).expect("original intact"), old_bytes);

    // 3. Happy-path end-to-end signed manifest + signature + .bin.gz download + atomic swap.
    let happy_fetcher = InMemoryHttpFetcher::new()
        .with_response(
            &manifest_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    manifest_url.clone(),
                    200,
                    BTreeMap::new(),
                ),
                body: manifest_bytes,
            },
        )
        .with_response(
            &sig_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(sig_url.clone(), 200, BTreeMap::new()),
                body: sig_bytes,
            },
        )
        .with_response(
            artifact_url,
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    artifact_url.to_owned(),
                    200,
                    BTreeMap::new(),
                ),
                body: gz_payload,
            },
        );
    let msg = apply_remote_update_with_fetcher(
        CliUpdateChannel::Stable,
        &exe_path,
        &happy_fetcher,
        &ring,
    )
    .expect("happy-path end-to-end signed update should succeed");
    assert!(msg.contains("updated browser-app to 9.9.9"));
    assert_eq!(fs::read(&exe_path).expect("swapped exe"), raw_new_binary);
    assert_eq!(
        fs::read(rollback_backup_path(&exe_path)).expect("backup exe"),
        old_bytes
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(all(unix, feature = "updater"))]
#[test]
fn stage_and_swap_binary_preserves_unix_executable_mode_and_0600_marker() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-unix-perms-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let exe_path = dir.join("browser-app");
    fs::write(&exe_path, b"old-bin-v0.1.0").expect("write old bin");
    fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o750))
        .expect("set 0o750 on target exe");

    let new_bytes = b"new-bin-v0.2.0";
    let verified = VerifiedUpdate {
        version: browser_core::UpdateVersion::new(0, 2, 0),
        channel: browser_core::UpdateChannel::Stable,
        published_at_utc: "2026-12-16T00:00:00Z".to_owned(),
        key_id: "test-key".to_owned(),
        artifact: browser_core::UpdateTargetArtifact {
            target: current_target_triple().to_owned(),
            url: "https://example.org/browser-app.bin".to_owned(),
            sha256: browser_core::sha256_hex(new_bytes),
            size_bytes: new_bytes.len() as u64,
            archive_format: "bin".to_owned(),
        },
    };

    stage_and_swap_binary(&exe_path, new_bytes, &verified)
        .expect("stage_and_swap_binary should succeed");

    let new_mode = fs::symlink_metadata(&exe_path)
        .expect("stat swapped exe")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        new_mode, 0o750,
        "swapped executable must preserve 0o750 mode, got {new_mode:o}"
    );

    let marker_mode = fs::symlink_metadata(pending_upgrade_marker_path(&exe_path))
        .expect("stat pending marker")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        marker_mode, 0o600,
        "pending-upgrade marker must have 0o600 mode, got {marker_mode:o}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "updater")]
#[test]
fn legacy_pending_marker_without_migrated_backups_deserializes_and_rolls_back_exe() {
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-legacy-marker-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let exe_path = dir.join("browser-app");
    let backup_exe = rollback_backup_path(&exe_path);
    let marker_path = pending_upgrade_marker_path(&exe_path);
    fs::write(&exe_path, b"new-v0.2.0").expect("write new exe");
    fs::write(&backup_exe, b"old-v0.1.0").expect("write old exe");

    // Legacy payload lacking `migrated_backups` must deserialize cleanly.
    let legacy_json = r#"{"new_version":"0.2.0","previous_version":"0.1.0","boot_attempts":1}"#;
    let parsed: PendingUpgradeMarker =
        serde_json::from_str(legacy_json).expect("legacy marker JSON must deserialize");
    assert!(parsed.migrated_backups.is_empty());
    fs::write(&marker_path, legacy_json).expect("write legacy marker");

    let status = begin_upgrade_boot_check(&exe_path).expect("legacy rollback should succeed");
    assert_eq!(
        status,
        UpgradeBootStatus::RolledBack {
            failed_version: "0.2.0".to_owned(),
            previous_version: "0.1.0".to_owned(),
            restored_profile_files: Vec::new(),
        }
    );
    assert_eq!(fs::read(&exe_path).expect("restored exe"), b"old-v0.1.0");
    assert!(!backup_exe.exists());
    assert!(!marker_path.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "updater")]
#[test]
fn automatic_and_manual_rollback_restore_recorded_profile_backups_and_preserve_manifest() {
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-profile-rollback-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let profile_dir = dir.join("profile");
    fs::create_dir_all(&profile_dir).expect("create profile dir");

    let exe_path = dir.join("browser-app");
    let backup_exe = rollback_backup_path(&exe_path);
    let marker_path = pending_upgrade_marker_path(&exe_path);
    let manifest_path = rollback_manifest_path(&exe_path);

    let config_path = profile_dir.join("config.toml");
    let tabs_path = profile_dir.join("tabs.redb");
    let audit_path = profile_dir.join("audit.redb");
    let backups = vec![
        MigratedStateBackup {
            target_path: config_path.clone(),
            backup_path: browser_core::backup_path_for(&config_path),
        },
        MigratedStateBackup {
            target_path: tabs_path.clone(),
            backup_path: browser_core::backup_path_for(&tabs_path),
        },
        MigratedStateBackup {
            target_path: audit_path.clone(),
            backup_path: browser_core::backup_path_for(&audit_path),
        },
    ];

    // 1. Automatic rollback after crash restores `<exe>.old` and all recorded `.bak` files.
    fs::write(&exe_path, b"new-v0.2.0").expect("write new exe");
    fs::write(&backup_exe, b"old-v0.1.0").expect("write old exe");
    fs::write(&config_path, b"schema_version = 2\n").expect("write migrated config");
    fs::write(
        browser_core::backup_path_for(&config_path),
        b"schema_version = 1\n",
    )
    .expect("write config bak");
    fs::write(&tabs_path, b"migrated-tabs-v2").expect("write migrated tabs");
    fs::write(
        browser_core::backup_path_for(&tabs_path),
        b"pre-upgrade-tabs-v1",
    )
    .expect("write tabs bak");
    fs::write(&audit_path, b"migrated-audit-v2").expect("write migrated audit");
    fs::write(
        browser_core::backup_path_for(&audit_path),
        b"pre-upgrade-audit-v1",
    )
    .expect("write audit bak");

    write_pending_upgrade_marker(
        &marker_path,
        &PendingUpgradeMarker {
            new_version: "0.2.0".to_owned(),
            previous_version: "0.1.0".to_owned(),
            boot_attempts: 0,
            migrated_backups: Vec::new(),
        },
    )
    .expect("write pending marker");

    assert!(matches!(
        begin_upgrade_boot_check(&exe_path).expect("first boot"),
        UpgradeBootStatus::PendingVerification(m) if m.boot_attempts == 1
    ));
    record_migrated_state_backups(&exe_path, &backups).expect("record profile backups");
    // Recording duplicates is idempotent.
    record_migrated_state_backups(&exe_path, &backups).expect("dedup profile backups");

    let status = begin_upgrade_boot_check(&exe_path).expect("automatic rollback");
    assert_eq!(
        status,
        UpgradeBootStatus::RolledBack {
            failed_version: "0.2.0".to_owned(),
            previous_version: "0.1.0".to_owned(),
            restored_profile_files: vec![
                config_path.clone(),
                tabs_path.clone(),
                audit_path.clone(),
            ],
        }
    );
    assert_eq!(fs::read(&exe_path).expect("restored exe"), b"old-v0.1.0");
    assert_eq!(
        fs::read(&config_path).expect("restored config"),
        b"schema_version = 1\n"
    );
    assert_eq!(
        fs::read(&tabs_path).expect("restored tabs"),
        b"pre-upgrade-tabs-v1"
    );
    assert_eq!(
        fs::read(&audit_path).expect("restored audit"),
        b"pre-upgrade-audit-v1"
    );
    assert!(!marker_path.exists());
    assert!(!backup_exe.exists());

    // 2. Healthy boot preserves `.browser-app.rollback-manifest.json` alongside `<exe>.old`
    //    so manual `--rollback-update` restores both binary and profile snapshots.
    fs::write(&exe_path, b"new-v0.2.0").expect("write new exe");
    fs::write(&backup_exe, b"old-v0.1.0").expect("write old exe");
    fs::write(&config_path, b"schema_version = 2\n").expect("write migrated config");
    fs::write(&tabs_path, b"migrated-tabs-v2").expect("write migrated tabs");
    fs::write(&audit_path, b"migrated-audit-v2").expect("write migrated audit");
    write_pending_upgrade_marker(
        &marker_path,
        &PendingUpgradeMarker {
            new_version: "0.2.0".to_owned(),
            previous_version: "0.1.0".to_owned(),
            boot_attempts: 0,
            migrated_backups: Vec::new(),
        },
    )
    .expect("write pending marker");
    let _ = begin_upgrade_boot_check(&exe_path).expect("boot check");
    record_migrated_state_backups(&exe_path, &backups).expect("record backups");
    complete_upgrade_boot_check(&exe_path).expect("complete healthy boot");

    assert!(!marker_path.exists(), "pending marker must be cleared");
    assert!(backup_exe.exists(), ".old binary must be preserved");
    assert!(
        manifest_path.exists(),
        "rollback manifest must be preserved after healthy boot"
    );

    let msg = rollback_update_at(&exe_path).expect("manual rollback should restore all files");
    assert!(msg.contains("restored previous browser-app binary"));
    assert!(msg.contains("config.toml"));
    assert!(msg.contains("tabs.redb"));
    assert!(msg.contains("audit.redb"));
    assert_eq!(fs::read(&exe_path).expect("restored exe"), b"old-v0.1.0");
    assert_eq!(
        fs::read(&config_path).expect("restored config"),
        b"schema_version = 1\n"
    );
    assert_eq!(
        fs::read(&tabs_path).expect("restored tabs"),
        b"pre-upgrade-tabs-v1"
    );
    assert_eq!(
        fs::read(&audit_path).expect("restored audit"),
        b"pre-upgrade-audit-v1"
    );
    assert!(!manifest_path.exists());
    assert!(!backup_exe.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "updater")]
#[test]
fn migrated_backup_validation_rejects_traversal_non_sibling_and_symlinks_without_deleting_bak() {
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-updater-backup-validation-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let target = dir.join("config.toml");
    let backup = browser_core::backup_path_for(&target);
    fs::write(&target, b"migrated").expect("write target");
    fs::write(&backup, b"original-bak").expect("write bak");

    // 1. Traversal rejected.
    let traversal = MigratedStateBackup {
        target_path: dir.join("..").join("config.toml"),
        backup_path: dir.join("..").join("config.toml.bak"),
    };
    assert!(validate_migrated_backup_pair(&traversal).is_err());

    // 2. Non-sibling backup path rejected.
    let wrong_sibling = MigratedStateBackup {
        target_path: target.clone(),
        backup_path: dir.join("other.bak"),
    };
    assert!(validate_migrated_backup_pair(&wrong_sibling).is_err());

    // 3. Symlinked `.bak` rejected on Unix without modifying `.bak` or target.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_target = dir.join("sym.toml");
        let sym_bak = browser_core::backup_path_for(&sym_target);
        fs::write(&sym_target, b"stay-untouched").expect("write sym target");
        symlink(&backup, &sym_bak).expect("create symlink bak");
        let pair = MigratedStateBackup {
            target_path: sym_target.clone(),
            backup_path: sym_bak,
        };
        assert!(restore_migrated_state_backups(&[pair]).is_err());
        assert_eq!(
            fs::read(&sym_target).expect("target untouched"),
            b"stay-untouched"
        );
        assert_eq!(fs::read(&backup).expect("bak untouched"), b"original-bak");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(all(feature = "updater", feature = "net"))]
#[test]
fn updater_http_fetcher_forwards_midflight_cancellation_across_all_routes() {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;
    use web_engine::HttpFetcher;
    use web_engine::net::FetchCancellation;

    let loopback_policy = web_engine::EngineNavigationPolicy {
        allowed_schemes: vec!["http".to_owned()],
        allow_about_blank: false,
        block_private_networks: false,
        block_https_downgrades: false,
        https_only: false,
        allowed_file_roots: Vec::new(),
    };
    let make_fetcher = |limits| {
        web_engine::PureRustHttpFetcher::new()
            .with_navigation_policy(loopback_policy.clone())
            .with_limits(limits)
    };
    let updater_fetcher = UpdaterHttpFetcher {
        manifest: make_fetcher(updater_manifest_http_limits()),
        signature: make_fetcher(updater_signature_http_limits()),
        artifact: make_fetcher(updater_http_limits()),
    };

    // Verify shared helper routes `.sig`, `.json`, and artifact URLs to their dedicated fetchers.
    assert!(std::ptr::eq(
        updater_fetcher.select_fetcher(&web_engine::HttpRequest::get(
            "https://updates.example.com/manifest.json.sig",
        )),
        &updater_fetcher.signature,
    ));
    assert!(std::ptr::eq(
        updater_fetcher.select_fetcher(&web_engine::HttpRequest::get(
            "https://updates.example.com/manifest.json",
        )),
        &updater_fetcher.manifest,
    ));
    assert!(std::ptr::eq(
        updater_fetcher.select_fetcher(&web_engine::HttpRequest::get(
            "https://updates.example.com/browser-app.bin",
        )),
        &updater_fetcher.artifact,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let (arrived_tx, arrived_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let server = thread::spawn(move || {
        for _ in 0..3 {
            let (stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream);
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap_or(0);
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let _ = arrived_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(3));
        }
    });

    let routes = ["/manifest.json.sig", "/manifest.json", "/browser-app.bin"];
    for path in routes {
        let cancel = FetchCancellation::new();
        let cancel_trigger = cancel.clone();
        let url = format!("http://127.0.0.1:{}{path}", addr.port());

        let req_result = thread::scope(|scope| {
            let fetch_handle = scope.spawn(|| {
                updater_fetcher.fetch_cancellable(&web_engine::HttpRequest::get(&url), &cancel)
            });
            arrived_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("server accepted updater request");
            cancel_trigger.cancel();
            let res = fetch_handle.join().expect("fetch thread");
            let _ = release_tx.send(());
            res
        });

        let err = req_result
            .expect_err("mid-flight cancel through UpdaterHttpFetcher must abort request");
        assert!(
            matches!(err, web_engine::HttpFetchError::Cancelled { .. }),
            "expected HttpFetchError::Cancelled for {path}, got {err:?}"
        );
    }

    server.join().expect("server thread");
}
