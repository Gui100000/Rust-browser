#[cfg(feature = "updater")]
mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "updater")]
use common::TempProfileDir;

static CLI_PROFILE_SEQ: AtomicU64 = AtomicU64::new(0);

fn browser_app_bin() -> &'static str {
    env!("CARGO_BIN_EXE_browser-app")
}

fn temp_profile_dir(label: &str) -> PathBuf {
    let seq = CLI_PROFILE_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "rust-browser-cli-profile-{label}-{}-{seq}",
        std::process::id()
    ))
}

#[cfg(feature = "updater")]
fn run_cmd_retrying_txtbsy(cmd: &mut Command, context: &str) -> std::process::Output {
    for attempt in 0..10 {
        match cmd.output() {
            Ok(out) => return out,
            Err(err)
                if err.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt + 1 < 10 =>
            {
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
            Err(err) => panic!("{context}: {err}"),
        }
    }
    unreachable!("retry loop returns or panics")
}

#[test]
fn cli_version_flags_print_version_and_target_and_exit_zero() {
    for flag in ["-V", "--version"] {
        let output = Command::new(browser_app_bin())
            .arg(flag)
            .output()
            .expect("browser-app --version should execute");
        assert!(
            output.status.success(),
            "expected exit code 0 for {flag}, stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("browser-app ") && stdout.contains(env!("CARGO_PKG_VERSION")),
            "expected version banner for {flag}, got: {stdout}"
        );
    }
}

#[cfg(feature = "persistence")]
#[test]
fn cli_profile_dir_loads_migrates_legacy_config_and_rejects_future_schema_and_traversal() {
    let dir = temp_profile_dir("legacy-config");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile dir");

    let config_path = dir.join("config.toml");
    let backup_path = dir.join("config.toml.v0.bak");
    let legacy_toml = r#"
execution_mode = "headless"
default_homepage = "https://example.org"

[privacy]
adblock_enabled = true
"#;
    fs::write(&config_path, legacy_toml).expect("write legacy config");

    // Launch 1: migrates legacy v0 config -> v1, writes .bak, and launches in Headless mode from config.
    let run1 = Command::new(browser_app_bin())
        .args([
            "--profile-dir",
            dir.to_str().expect("utf8 path"),
            "--dry-run",
        ])
        .output()
        .expect("run 1 should execute");
    assert!(
        run1.status.success(),
        "run 1 failed: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&run1.stdout);
    assert!(stdout1.contains("mode=Headless"));
    assert!(stdout1.contains("tabs=1"));
    assert!(
        backup_path.exists(),
        "legacy config must create .bak snapshot"
    );
    let upgraded_toml = fs::read_to_string(&config_path).expect("read migrated config");
    assert!(upgraded_toml.contains("schema_version = 1"));

    // Launch 2 against the same profile directory restores persisted state cleanly.
    let run2 = Command::new(browser_app_bin())
        .args([
            "--profile-dir",
            dir.to_str().expect("utf8 path"),
            "--dry-run",
        ])
        .output()
        .expect("run 2 should execute");
    assert!(
        run2.status.success(),
        "run 2 failed: {}",
        String::from_utf8_lossy(&run2.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&run2.stdout);
    assert!(stdout2.contains("mode=Headless"));
    assert!(stdout2.contains("tabs=1"));

    #[cfg(feature = "persistence")]
    {
        use browser_core::TabManager as _;

        assert!(dir.join("tabs.redb").exists(), "tabs.redb must be created");
        assert!(
            dir.join("audit.redb").exists(),
            "audit.redb must be created"
        );
        let reopened_tabs =
            browser_core::RedbTabManager::open(dir.join("tabs.redb"), "check").expect("open tabs");
        assert_eq!(
            reopened_tabs.schema_version().expect("tab schema"),
            browser_core::TAB_STORE_SCHEMA_VERSION
        );
        assert_eq!(reopened_tabs.list_tabs().len(), 1);
        let reopened_audit =
            browser_core::RedbAuditSink::open(dir.join("audit.redb")).expect("open audit");
        assert_eq!(
            reopened_audit.schema_version().expect("audit schema"),
            browser_core::AUDIT_STORE_SCHEMA_VERSION
        );
        assert!(
            !reopened_audit
                .try_snapshot()
                .expect("audit snapshot")
                .is_empty()
        );
    }

    // Future schema_version in config.toml must fail closed without modifying disk.
    let future_toml = "schema_version = 99\ndefault_homepage = \"https://example.org\"\n";
    fs::write(&config_path, future_toml).expect("write future config");
    let future_run = Command::new(browser_app_bin())
        .args([
            "--profile-dir",
            dir.to_str().expect("utf8 path"),
            "--dry-run",
        ])
        .output()
        .expect("future config run should execute");
    assert!(!future_run.status.success());
    let future_stderr = String::from_utf8_lossy(&future_run.stderr);
    assert!(future_stderr.contains("99"));
    assert_eq!(fs::read_to_string(&config_path).expect("read"), future_toml);

    // Path traversal in --profile-dir must fail closed.
    let traversal_run = Command::new(browser_app_bin())
        .args(["--profile-dir", "/tmp/../etc", "--dry-run"])
        .output()
        .expect("traversal run should execute");
    assert!(!traversal_run.status.success());
    assert!(String::from_utf8_lossy(&traversal_run.stderr).contains(".."));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(not(feature = "persistence"))]
#[test]
fn cli_without_persistence_fails_closed_for_explicit_profile_dir_and_warns_for_default() {
    let dir = temp_profile_dir("no-persistence");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile dir");

    // Explicit --profile-dir must fail closed with an error naming the `persistence` feature.
    let explicit_run = Command::new(browser_app_bin())
        .args([
            "--profile-dir",
            dir.to_str().expect("utf8 path"),
            "--dry-run",
        ])
        .output()
        .expect("browser-app --profile-dir without persistence should execute");
    assert!(
        !explicit_run.status.success(),
        "expected non-zero exit code when --profile-dir is used without persistence"
    );
    let explicit_stderr = String::from_utf8_lossy(&explicit_run.stderr);
    assert!(
        explicit_stderr.contains("persistence"),
        "expected error naming `persistence` feature, got: {explicit_stderr}"
    );
    assert!(
        explicit_run.stdout.is_empty(),
        "stdout must stay clean on profile error, got: {}",
        String::from_utf8_lossy(&explicit_run.stdout)
    );

    // Default profile (no --profile-dir) warns clearly on stderr and exits cleanly.
    let default_run = Command::new(browser_app_bin())
        .env("XDG_CONFIG_HOME", &dir)
        .env("XDG_DATA_HOME", &dir)
        .env("APPDATA", &dir)
        .env("LOCALAPPDATA", &dir)
        .env("HOME", &dir)
        .arg("--dry-run")
        .output()
        .expect("browser-app --dry-run without persistence should execute");
    assert!(
        default_run.status.success(),
        "expected default dry-run to succeed, stderr: {}",
        String::from_utf8_lossy(&default_run.stderr)
    );
    let default_stderr = String::from_utf8_lossy(&default_run.stderr);
    assert!(
        default_stderr.contains("persistence") && default_stderr.contains("tabs.redb"),
        "expected actionable persistence warning on stderr, got: {default_stderr}"
    );
    let default_stdout = String::from_utf8_lossy(&default_run.stdout);
    assert!(default_stdout.contains("Rust-browser initialized"));
    assert!(!default_stdout.contains("warning:"));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn cli_symlinked_default_profile_dir_warns_on_stderr_and_falls_back_cleanly() {
    use std::os::unix::fs::symlink;

    let dir = temp_profile_dir("symlink-default-profile");
    let _ = fs::remove_dir_all(&dir);
    let target_dir = dir.join("real-target");
    fs::create_dir_all(&target_dir).expect("create target dir");
    let symlinked_profile = dir.join("rust-browser");
    symlink(&target_dir, &symlinked_profile).expect("create symlinked default profile");

    let run = Command::new(browser_app_bin())
        .env("XDG_CONFIG_HOME", &dir)
        .env("XDG_DATA_HOME", &dir)
        .env("HOME", &dir)
        .arg("--dry-run")
        .output()
        .expect("browser-app --dry-run with symlinked default profile should execute");
    assert!(
        run.status.success(),
        "expected clean fallback exit 0, stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        stderr.contains("warning:") && stderr.contains("default profile directory"),
        "expected plain-language default profile warning on stderr, got: {stderr}"
    );
    assert!(
        stderr.contains("temporary") && stderr.contains("--profile-dir"),
        "expected temporary-settings notice and --profile-dir guidance on stderr, got: {stderr}"
    );

    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(stdout.contains("Rust-browser initialized"));
    assert!(
        !stdout.contains("warning:"),
        "warnings must never leak into stdout: {stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_update_channel_validation_and_help_text() {
    let help = Command::new(browser_app_bin())
        .arg("--help")
        .output()
        .expect("help should execute");
    assert!(help.status.success());
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(help_stdout.contains("--profile-dir"));
    assert!(help_stdout.contains("requires persistence"));
    assert!(help_stdout.contains("--version"));
    assert!(help_stdout.contains("--check-update"));
    assert!(help_stdout.contains("--apply-update"));
    assert!(help_stdout.contains("--rollback-update"));
    assert!(help_stdout.contains("--update-channel"));

    let bad_channel = Command::new(browser_app_bin())
        .args(["--update-channel", "invalid-channel", "--dry-run"])
        .output()
        .expect("invalid channel should execute");
    assert!(!bad_channel.status.success());
    assert!(String::from_utf8_lossy(&bad_channel.stderr).contains("stable"));
}

#[test]
fn cli_offline_blocks_check_update_and_apply_update_fail_closed() {
    for flag in ["--check-update", "--apply-update"] {
        let output = Command::new(browser_app_bin())
            .args(["--offline", flag, "--update-channel", "prerelease"])
            .output()
            .expect("browser-app --offline update command should execute");
        assert!(
            !output.status.success(),
            "expected non-zero exit code for --offline {flag}"
        );
        assert!(
            output.stdout.is_empty(),
            "stdout must stay clean on offline updater error for {flag}, got: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--offline") && stderr.contains(flag),
            "expected plain-language offline guard error naming {flag} and --offline, got: {stderr}"
        );
        assert!(
            stderr.contains("--rollback-update"),
            "expected guidance mentioning local --rollback-update, got: {stderr}"
        );
    }
}

#[test]
fn cli_offline_permits_rollback_update() {
    #[cfg(feature = "updater")]
    {
        let dir = temp_profile_dir("offline-rollback-allowed");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let exe_name = if cfg!(windows) {
            "browser-app.exe"
        } else {
            "browser-app"
        };
        let copied_exe = dir.join(exe_name);
        let backup_exe = dir.join(format!("{exe_name}.old"));
        let backup_sentinel = b"offline-restored-previous-binary";

        fs::copy(browser_app_bin(), &copied_exe).expect("copy browser-app binary");
        fs::write(&backup_exe, backup_sentinel).expect("write .old backup");

        let rollback = run_cmd_retrying_txtbsy(
            Command::new(&copied_exe).args(["--offline", "--rollback-update"]),
            "run --offline --rollback-update",
        );
        assert!(
            rollback.status.success(),
            "expected --offline --rollback-update to succeed, stderr: {}",
            String::from_utf8_lossy(&rollback.stderr)
        );
        assert!(
            String::from_utf8_lossy(&rollback.stdout)
                .contains("restored previous browser-app binary")
        );
        assert_eq!(
            fs::read(&copied_exe).expect("read restored binary"),
            backup_sentinel
        );
        assert!(!backup_exe.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(feature = "updater"))]
    {
        let output = Command::new(browser_app_bin())
            .args(["--offline", "--rollback-update"])
            .output()
            .expect("browser-app --offline --rollback-update should execute");
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("updater") && !stderr.contains("cannot run while --offline"),
            "expected --offline --rollback-update to reach rollback handler (not offline guard), got: {stderr}"
        );
    }
}

#[cfg(feature = "updater")]
#[test]
fn cli_rollback_update_and_boot_time_recovery_work_end_to_end() {
    let dir = temp_profile_dir("updater-boot-e2e");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let exe_name = if cfg!(windows) {
        "browser-app.exe"
    } else {
        "browser-app"
    };
    let copied_exe = dir.join(exe_name);
    let backup_exe = dir.join(format!("{exe_name}.old"));
    let marker_path = dir.join(".browser-app.upgrade-pending.json");
    let profile_dir = TempProfileDir::new("updater-boot-profile");

    fs::copy(browser_app_bin(), &copied_exe).expect("copy browser-app binary");

    // 1. `--rollback-update` with no `.old` backup returns an explicit error.
    let no_backup = run_cmd_retrying_txtbsy(
        Command::new(&copied_exe).arg("--rollback-update"),
        "run --rollback-update without backup",
    );
    assert!(!no_backup.status.success());
    assert!(
        String::from_utf8_lossy(&no_backup.stderr).contains("no rollback backup found"),
        "expected missing-backup error, got: {}",
        String::from_utf8_lossy(&no_backup.stderr)
    );

    // 2a. `--dry-run` must skip upgrade boot verification and leave marker + `.old` untouched.
    fs::write(&backup_exe, b"previous-version-backup").expect("write .old backup");
    fs::write(
        &marker_path,
        r#"{"new_version":"0.2.0","previous_version":"0.1.0","boot_attempts":0}"#,
    )
    .expect("write pending marker");
    let mut dry_run_cmd = Command::new(&copied_exe);
    profile_dir.apply_to_command(&mut dry_run_cmd);
    let dry_run = dry_run_cmd
        .args(["--headless", "--dry-run"])
        .output()
        .expect("dry-run should execute");
    assert!(
        dry_run.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
    assert!(
        marker_path.exists(),
        "--dry-run must not clear pending-upgrade marker"
    );
    assert!(backup_exe.exists(), "--dry-run must not remove .old backup");

    // 2b. Healthy non-dry-run startup clears pending-upgrade marker while preserving `.old`
    // so manual `--rollback-update` remains available.
    let mut healthy_cmd = Command::new(&copied_exe);
    profile_dir.apply_to_command(&mut healthy_cmd);
    let healthy_run = healthy_cmd
        .arg("--headless")
        .output()
        .expect("healthy boot should execute");
    assert!(
        healthy_run.status.success(),
        "healthy boot failed: {}",
        String::from_utf8_lossy(&healthy_run.stderr)
    );
    assert!(
        !marker_path.exists(),
        "healthy boot must clear pending-upgrade marker"
    );
    assert!(
        backup_exe.exists(),
        "healthy boot must preserve .old backup for manual --rollback-update"
    );

    // 3. Simulated prior boot crash (boot_attempts = 1) triggers automatic rollback on launch.
    let backup_sentinel = b"restored-previous-binary-sentinel";
    fs::write(&backup_exe, backup_sentinel).expect("write .old backup for crash recovery");
    fs::write(
        &marker_path,
        r#"{"new_version":"0.2.0","previous_version":"0.1.0","boot_attempts":1}"#,
    )
    .expect("write crashed marker");
    let mut crash_cmd = Command::new(&copied_exe);
    profile_dir.apply_to_command(&mut crash_cmd);
    let crash_recovery = crash_cmd
        .arg("--headless")
        .output()
        .expect("crash recovery boot should execute");
    assert!(!crash_recovery.status.success());
    let recovery_stderr = String::from_utf8_lossy(&crash_recovery.stderr);
    assert!(
        recovery_stderr.contains("automatically restored"),
        "expected automatic rollback message on stderr, got: {recovery_stderr}"
    );
    assert_eq!(
        fs::read(&copied_exe).expect("read restored binary"),
        backup_sentinel
    );
    assert!(!marker_path.exists());
    assert!(!backup_exe.exists());

    // 4. Manual `--rollback-update` restores `.old` and clears marker cleanly.
    fs::copy(browser_app_bin(), &copied_exe).expect("re-copy binary");
    fs::write(&backup_exe, backup_sentinel).expect("write .old backup for manual rollback");
    fs::write(
        &marker_path,
        r#"{"new_version":"0.2.0","previous_version":"0.1.0","boot_attempts":0}"#,
    )
    .expect("write pending marker");
    let manual_rb = Command::new(&copied_exe)
        .arg("--rollback-update")
        .output()
        .expect("manual rollback should execute");
    assert!(
        manual_rb.status.success(),
        "manual rollback failed: {}",
        String::from_utf8_lossy(&manual_rb.stderr)
    );
    assert!(
        String::from_utf8_lossy(&manual_rb.stdout).contains("restored previous browser-app binary")
    );
    assert_eq!(
        fs::read(&copied_exe).expect("read manually restored binary"),
        backup_sentinel
    );
    assert!(!marker_path.exists());
    assert!(!backup_exe.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(all(unix, feature = "persistence"))]
#[test]
fn cli_profile_dir_enforces_owner_only_unix_permissions_on_dir_config_and_redb_stores() {
    use std::os::unix::fs::PermissionsExt as _;

    // 1. Newly created leaf profile directory receives mode 0700 without altering parent dir.
    let parent_root = temp_profile_dir("unix-perm-parent");
    let _ = fs::remove_dir_all(&parent_root);
    fs::create_dir_all(&parent_root).expect("create parent root");
    fs::set_permissions(&parent_root, fs::Permissions::from_mode(0o755))
        .expect("set parent root to 0755");

    let fresh_profile = parent_root.join("fresh-profile");
    let fresh_run = Command::new(browser_app_bin())
        .args([
            "--profile-dir",
            fresh_profile.to_str().expect("utf8 path"),
            "--headless",
            "--dry-run",
        ])
        .output()
        .expect("fresh profile dry-run should execute");
    assert!(
        fresh_run.status.success(),
        "fresh profile dry-run failed: {}",
        String::from_utf8_lossy(&fresh_run.stderr)
    );

    let parent_mode = fs::symlink_metadata(&parent_root)
        .expect("stat parent root")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        parent_mode, 0o755,
        "shared parent directory permissions must not be altered, got {parent_mode:o}"
    );

    let fresh_dir_mode = fs::symlink_metadata(&fresh_profile)
        .expect("stat fresh profile dir")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        fresh_dir_mode, 0o700,
        "fresh profile directory must have mode 0700, got {fresh_dir_mode:o}"
    );

    for db_name in ["tabs.redb", "audit.redb"] {
        let db_path = fresh_profile.join(db_name);
        let db_mode = fs::symlink_metadata(&db_path)
            .unwrap_or_else(|err| panic!("stat {db_name}: {err}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            db_mode, 0o600,
            "{db_name} must have mode 0600, got {db_mode:o}"
        );
    }

    // 2. Pre-existing 0755 profile directory with 0600 legacy config tightens dir to 0700 and
    //    preserves 0600 on migrated config.toml, config.toml.bak, tabs.redb, and audit.redb.
    let existing_profile = parent_root.join("existing-profile");
    fs::create_dir(&existing_profile).expect("create existing profile dir");
    fs::set_permissions(&existing_profile, fs::Permissions::from_mode(0o755))
        .expect("set existing profile dir to 0755");

    let config_path = existing_profile.join("config.toml");
    let backup_path = existing_profile.join("config.toml.v0.bak");
    fs::write(
        &config_path,
        "execution_mode = \"headless\"\ndefault_homepage = \"https://example.org\"\n",
    )
    .expect("write legacy config");
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))
        .expect("set legacy config to 0600");

    let migrate_run = Command::new(browser_app_bin())
        .args([
            "--profile-dir",
            existing_profile.to_str().expect("utf8 path"),
            "--dry-run",
        ])
        .output()
        .expect("migration dry-run should execute");
    assert!(
        migrate_run.status.success(),
        "migration dry-run failed: {}",
        String::from_utf8_lossy(&migrate_run.stderr)
    );

    let tightened_dir_mode = fs::symlink_metadata(&existing_profile)
        .expect("stat existing profile dir")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        tightened_dir_mode, 0o700,
        "pre-existing profile dir must be tightened to 0700, got {tightened_dir_mode:o}"
    );

    for (label, path) in [
        ("config.toml", config_path),
        ("config.toml.v0.bak", backup_path),
        ("tabs.redb", existing_profile.join("tabs.redb")),
        ("audit.redb", existing_profile.join("audit.redb")),
        ("profile.redb", existing_profile.join("profile.redb")),
    ] {
        let mode = fs::symlink_metadata(&path)
            .unwrap_or_else(|err| panic!("stat {label}: {err}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{label} must have mode 0600, got {mode:o}");
    }

    let _ = fs::remove_dir_all(&parent_root);
}

#[cfg(all(feature = "updater", feature = "persistence"))]
#[test]
fn cli_early_profile_failure_increments_boot_attempts_and_auto_rolls_back_next_launch() {
    let dir = temp_profile_dir("updater-early-profile-fail");
    let _ = fs::remove_dir_all(&dir);
    let profile_dir = dir.join("broken-profile");
    fs::create_dir_all(&profile_dir).expect("create temp dirs");

    let exe_name = if cfg!(windows) {
        "browser-app.exe"
    } else {
        "browser-app"
    };
    let copied_exe = dir.join(exe_name);
    let backup_exe = dir.join(format!("{exe_name}.old"));
    let marker_path = dir.join(".browser-app.upgrade-pending.json");
    let backup_sentinel = b"previous-good-binary-v0.1.0";

    fs::copy(browser_app_bin(), &copied_exe).expect("copy browser-app binary");
    fs::write(&backup_exe, backup_sentinel).expect("write .old backup");
    fs::write(
        &marker_path,
        r#"{"new_version":"0.2.0","previous_version":"0.1.0","boot_attempts":0}"#,
    )
    .expect("write pending marker");
    fs::write(
        profile_dir.join("config.toml"),
        "this is = [malformed toml\n",
    )
    .expect("write malformed config");

    // Launch 1 fails during early `BrowserConfig::load_or_migrate_file`, leaving `boot_attempts = 1`.
    let fail_run = run_cmd_retrying_txtbsy(
        Command::new(&copied_exe).args([
            "--profile-dir",
            profile_dir.to_str().expect("utf8 path"),
            "--headless",
        ]),
        "broken config launch should execute",
    );
    assert!(!fail_run.status.success());
    let marker_json = fs::read_to_string(&marker_path).expect("marker must still exist");
    assert!(
        marker_json.contains("\"boot_attempts\": 1") || marker_json.contains("\"boot_attempts\":1"),
        "expected boot_attempts == 1 after early profile failure, got: {marker_json}"
    );
    assert!(backup_exe.exists());

    // Launch 2 detects `boot_attempts >= 1` before touching profile files and auto-rolls back.
    let recovery_run = Command::new(&copied_exe)
        .args([
            "--profile-dir",
            profile_dir.to_str().expect("utf8 path"),
            "--headless",
        ])
        .output()
        .expect("recovery launch should execute");
    assert!(!recovery_run.status.success());
    let recovery_stderr = String::from_utf8_lossy(&recovery_run.stderr);
    assert!(
        recovery_stderr.contains("automatically restored"),
        "expected automatic rollback message on stderr, got: {recovery_stderr}"
    );
    assert_eq!(
        fs::read(&copied_exe).expect("read restored binary"),
        backup_sentinel
    );
    assert!(!marker_path.exists());
    assert!(!backup_exe.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(all(feature = "updater", feature = "persistence"))]
#[test]
fn cli_automatic_and_manual_rollback_restore_binary_and_migrated_profile_snapshots() {
    use browser_core::{
        ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, AuditSink as _, TabManager as _,
        TrustLevel,
    };

    let dir = temp_profile_dir("updater-profile-snapshots");
    let _ = fs::remove_dir_all(&dir);
    let profile_dir = dir.join("profile");
    fs::create_dir_all(&profile_dir).expect("create temp dirs");

    let exe_name = if cfg!(windows) {
        "browser-app.exe"
    } else {
        "browser-app"
    };
    let copied_exe = dir.join(exe_name);
    let backup_exe = dir.join(format!("{exe_name}.old"));
    let marker_path = dir.join(".browser-app.upgrade-pending.json");
    let manifest_path = dir.join(".browser-app.rollback-manifest.json");
    let backup_sentinel = b"previous-good-binary-v0.1.0";

    let config_path = profile_dir.join("config.toml");
    let tabs_path = profile_dir.join("tabs.redb");
    let tabs_bak = profile_dir.join("tabs.redb.bak");
    let audit_path = profile_dir.join("audit.redb");
    let audit_bak = profile_dir.join("audit.redb.bak");

    let legacy_toml = "execution_mode = \"headless\"\ndefault_homepage = \"https://example.org\"\n";

    // Seed pre-upgrade redb stores and their `.bak` snapshots.
    let seed_pre_upgrade_profile = || {
        let _ = fs::remove_file(&config_path);
        let _ = fs::remove_file(profile_dir.join("config.toml.bak"));
        let _ = fs::remove_file(&tabs_path);
        let _ = fs::remove_file(&tabs_bak);
        let _ = fs::remove_file(&audit_path);
        let _ = fs::remove_file(&audit_bak);

        fs::write(&config_path, legacy_toml).expect("write legacy config.toml");

        {
            let mut tabs = browser_core::RedbTabManager::open(&tabs_path, "pre-upgrade")
                .expect("create pre-upgrade tabs.redb");
            tabs.create_tab("https://pre-upgrade.example")
                .expect("seed pre-upgrade tab");
        }
        fs::copy(&tabs_path, &tabs_bak).expect("snapshot tabs.redb.bak");
        {
            let mut tabs = browser_core::RedbTabManager::open(&tabs_path, "pre-upgrade")
                .expect("reopen tabs.redb");
            tabs.create_tab("https://post-upgrade.example")
                .expect("mutate tabs.redb after upgrade");
        }

        {
            let audit =
                browser_core::RedbAuditSink::open(&audit_path).expect("create pre-upgrade audit");
            audit.record(AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::TrustedSystem,
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                "pre-upgrade snapshot",
            ));
        }
        fs::copy(&audit_path, &audit_bak).expect("snapshot audit.redb.bak");
        {
            let audit = browser_core::RedbAuditSink::open(&audit_path).expect("reopen audit");
            audit.record(AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::TrustedSystem,
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                "post-upgrade mutation",
            ));
        }
    };

    let marker_with_store_backups = || {
        serde_json::json!({
            "new_version": "0.2.0",
            "previous_version": "0.1.0",
            "boot_attempts": 0,
            "migrated_backups": [
                {
                    "target_path": tabs_path,
                    "backup_path": tabs_bak,
                },
                {
                    "target_path": audit_path,
                    "backup_path": audit_bak,
                }
            ]
        })
    };

    // Part A: Automatic rollback after post-migration startup failure restores `<exe>.old`,
    // `config.toml`, `tabs.redb`, and `audit.redb`.
    seed_pre_upgrade_profile();
    fs::copy(browser_app_bin(), &copied_exe).expect("copy browser-app binary");
    fs::write(&backup_exe, backup_sentinel).expect("write .old backup");
    fs::write(
        &marker_path,
        serde_json::to_vec_pretty(&marker_with_store_backups()).expect("serialize marker"),
    )
    .expect("write pending marker");

    // Occupy a loopback TCP port so startup fails after migrating `config.toml`.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let occupied_addr = occupied.local_addr().expect("local addr").to_string();

    let crash_launch = run_cmd_retrying_txtbsy(
        Command::new(&copied_exe).args([
            "--profile-dir",
            profile_dir.to_str().expect("utf8 path"),
            "--mcp-http",
            &occupied_addr,
        ]),
        "launch with occupied port should execute",
    );
    assert!(!crash_launch.status.success());
    assert!(
        fs::read_to_string(&config_path)
            .expect("read migrated config")
            .contains("schema_version = 1"),
        "config.toml should have migrated before startup failure"
    );
    let updated_marker = fs::read_to_string(&marker_path).expect("read updated marker");
    assert!(
        updated_marker.contains("config.toml.v0.bak"),
        "migrated config.toml.v0.bak must be recorded in pending marker, got: {updated_marker}"
    );
    drop(occupied);

    // Next launch triggers automatic rollback of binary + all 3 profile snapshots.
    let auto_rb = Command::new(&copied_exe)
        .args([
            "--profile-dir",
            profile_dir.to_str().expect("utf8 path"),
            "--headless",
        ])
        .output()
        .expect("automatic rollback launch should execute");
    assert!(!auto_rb.status.success());
    let auto_stderr = String::from_utf8_lossy(&auto_rb.stderr);
    assert!(
        auto_stderr.contains("automatically restored") && auto_stderr.contains("config.toml"),
        "expected automatic rollback stderr listing restored profile snapshots, got: {auto_stderr}"
    );
    assert_eq!(
        fs::read(&copied_exe).expect("read restored binary"),
        backup_sentinel
    );
    assert_eq!(
        fs::read_to_string(&config_path).expect("read restored config"),
        legacy_toml
    );
    {
        let restored_tabs = browser_core::RedbTabManager::open(&tabs_path, "verify")
            .expect("restored tabs.redb must open cleanly");
        assert_eq!(restored_tabs.list_tabs().len(), 1);
        assert_eq!(
            restored_tabs.list_tabs()[0].url,
            "https://pre-upgrade.example"
        );
        let restored_audit = browser_core::RedbAuditSink::open(&audit_path)
            .expect("restored audit.redb must open cleanly");
        assert_eq!(
            restored_audit.try_snapshot().expect("audit snapshot").len(),
            1
        );
    }
    assert!(!marker_path.exists());
    assert!(!backup_exe.exists());

    // Part B: Healthy boot preserves `.browser-app.rollback-manifest.json` alongside `<exe>.old`,
    // and manual `--rollback-update` restores binary + `config.toml` + `tabs.redb` + `audit.redb`.
    seed_pre_upgrade_profile();
    fs::copy(browser_app_bin(), &copied_exe).expect("re-copy browser-app binary");
    fs::write(&backup_exe, backup_sentinel).expect("write .old backup");
    fs::write(
        &marker_path,
        serde_json::to_vec_pretty(&marker_with_store_backups()).expect("serialize marker"),
    )
    .expect("write pending marker");

    let healthy_run = run_cmd_retrying_txtbsy(
        Command::new(&copied_exe).args([
            "--profile-dir",
            profile_dir.to_str().expect("utf8 path"),
            "--headless",
        ]),
        "healthy upgraded boot should execute",
    );
    assert!(
        healthy_run.status.success(),
        "healthy boot failed: {}",
        String::from_utf8_lossy(&healthy_run.stderr)
    );
    assert!(!marker_path.exists(), "pending marker must be cleared");
    assert!(backup_exe.exists(), "<exe>.old must be preserved");
    assert!(
        manifest_path.exists(),
        "rollback manifest must be preserved alongside <exe>.old"
    );

    let manual_rb = Command::new(&copied_exe)
        .arg("--rollback-update")
        .output()
        .expect("manual --rollback-update should execute");
    assert!(
        manual_rb.status.success(),
        "manual rollback failed: {}",
        String::from_utf8_lossy(&manual_rb.stderr)
    );
    let manual_stdout = String::from_utf8_lossy(&manual_rb.stdout);
    assert!(manual_stdout.contains("restored previous browser-app binary"));
    assert!(manual_stdout.contains("config.toml"));
    assert!(manual_stdout.contains("tabs.redb"));
    assert!(manual_stdout.contains("audit.redb"));
    assert_eq!(
        fs::read(&copied_exe).expect("read manually restored binary"),
        backup_sentinel
    );
    assert_eq!(
        fs::read_to_string(&config_path).expect("read manually restored config"),
        legacy_toml
    );
    {
        let restored_tabs = browser_core::RedbTabManager::open(&tabs_path, "verify-manual")
            .expect("manually restored tabs.redb must open cleanly");
        assert_eq!(restored_tabs.list_tabs().len(), 1);
        assert_eq!(
            restored_tabs.list_tabs()[0].url,
            "https://pre-upgrade.example"
        );
        let restored_audit = browser_core::RedbAuditSink::open(&audit_path)
            .expect("manually restored audit.redb must open cleanly");
        assert_eq!(
            restored_audit.try_snapshot().expect("audit snapshot").len(),
            1
        );
    }
    assert!(!manifest_path.exists());
    assert!(!backup_exe.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(all(feature = "updater", feature = "persistence"))]
#[test]
fn cli_bookmark_commands_skip_boot_check_record_migrated_backups_and_preserve_upgrade() {
    let dir = temp_profile_dir("updater-bookmark-cli");
    let _ = fs::remove_dir_all(&dir);
    let profile_dir = dir.join("profile");
    fs::create_dir_all(&profile_dir).expect("create temp dirs");

    let exe_name = if cfg!(windows) {
        "browser-app.exe"
    } else {
        "browser-app"
    };
    let copied_exe = dir.join(exe_name);
    let backup_exe = dir.join(format!("{exe_name}.old"));
    let marker_path = dir.join(".browser-app.upgrade-pending.json");
    let manifest_path = dir.join(".browser-app.rollback-manifest.json");
    let backup_sentinel = b"previous-good-binary-v0.1.0";

    let config_path = profile_dir.join("config.toml");
    let config_bak = profile_dir.join("config.toml.v0.bak");
    let legacy_toml = "execution_mode = \"headless\"\ndefault_homepage = \"https://example.org\"\n";
    let export_path = dir.join("exported-bookmarks.html");
    let import_path = dir.join("import-bookmarks.html");
    let missing_import_path = dir.join("does-not-exist-bookmarks.html");

    fs::copy(browser_app_bin(), &copied_exe).expect("copy browser-app binary");
    fs::write(&backup_exe, backup_sentinel).expect("write .old backup");
    fs::write(
        &marker_path,
        r#"{"new_version":"0.2.0","previous_version":"0.1.0","boot_attempts":0}"#,
    )
    .expect("write pending marker");
    fs::write(&config_path, legacy_toml).expect("write legacy config.toml");
    fs::write(
        &import_path,
        "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><DT><A HREF=\"https://www.rust-lang.org\">Rust</A></DL>",
    )
    .expect("write bookmark import fixture");

    let assert_marker_boot_attempts_zero_with_config_bak = |stage: &str| {
        let raw = fs::read_to_string(&marker_path)
            .unwrap_or_else(|err| panic!("pending marker must remain after {stage}: {err}"));
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|err| {
            panic!("pending marker must stay valid JSON after {stage}: {err}")
        });
        assert_eq!(
            parsed["boot_attempts"].as_u64(),
            Some(0),
            "boot_attempts must stay 0 after {stage}, got: {raw}"
        );
        let recorded = parsed["migrated_backups"]
            .as_array()
            .is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry["backup_path"]
                        .as_str()
                        .is_some_and(|p| p.ends_with("config.toml.v0.bak"))
                })
            });
        assert!(
            recorded,
            "migrated config.toml.v0.bak must be recorded in pending marker after {stage}, got: {raw}"
        );
    };

    // 1. `--export-bookmarks` migrates legacy config.toml, records `.bak`, and leaves `boot_attempts == 0`.
    let export_run = run_cmd_retrying_txtbsy(
        Command::new(&copied_exe).args([
            "--profile-dir",
            profile_dir.to_str().expect("utf8 path"),
            "--export-bookmarks",
            export_path.to_str().expect("utf8 path"),
        ]),
        "bookmark export should execute",
    );
    assert!(
        export_run.status.success(),
        "bookmark export failed: {}",
        String::from_utf8_lossy(&export_run.stderr)
    );
    assert!(export_path.exists(), "bookmark export file must be written");
    assert!(config_bak.exists(), "legacy config backup must be created");
    assert!(
        fs::read_to_string(&config_path)
            .expect("read migrated config")
            .contains("schema_version = 1"),
        "config.toml must migrate to schema_version = 1"
    );
    assert_marker_boot_attempts_zero_with_config_bak("--export-bookmarks");

    // 2. `--import-bookmarks` succeeds without touching `boot_attempts`.
    let import_run = run_cmd_retrying_txtbsy(
        Command::new(&copied_exe).args([
            "--profile-dir",
            profile_dir.to_str().expect("utf8 path"),
            "--import-bookmarks",
            import_path.to_str().expect("utf8 path"),
        ]),
        "bookmark import should execute",
    );
    assert!(
        import_run.status.success(),
        "bookmark import failed: {}",
        String::from_utf8_lossy(&import_run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&import_run.stdout).contains("Imported 1 bookmarks"),
        "expected bookmark import summary, got: {}",
        String::from_utf8_lossy(&import_run.stdout)
    );
    assert_marker_boot_attempts_zero_with_config_bak("--import-bookmarks");

    // 3. A failing `--import-bookmarks` (missing file) must still leave `boot_attempts == 0` and never roll back.
    let failing_import_run = run_cmd_retrying_txtbsy(
        Command::new(&copied_exe).args([
            "--profile-dir",
            profile_dir.to_str().expect("utf8 path"),
            "--import-bookmarks",
            missing_import_path.to_str().expect("utf8 path"),
        ]),
        "failing bookmark import should execute",
    );
    assert!(
        !failing_import_run.status.success(),
        "missing bookmark import file must fail"
    );
    assert_marker_boot_attempts_zero_with_config_bak("failing --import-bookmarks");
    assert!(backup_exe.exists(), "<exe>.old must remain intact");
    assert_ne!(
        fs::read(&copied_exe).expect("read upgraded binary"),
        backup_sentinel,
        "failing bookmark import must not roll back upgraded binary"
    );

    // 4. Subsequent normal `--headless` launch confirms healthy startup without rolling back.
    let healthy_run = run_cmd_retrying_txtbsy(
        Command::new(&copied_exe).args([
            "--profile-dir",
            profile_dir.to_str().expect("utf8 path"),
            "--headless",
        ]),
        "subsequent headless launch should execute",
    );
    assert!(
        healthy_run.status.success(),
        "subsequent headless launch should succeed without rollback, stderr: {}",
        String::from_utf8_lossy(&healthy_run.stderr)
    );
    assert!(
        !marker_path.exists(),
        "pending marker must be cleared after healthy headless boot"
    );
    assert!(
        backup_exe.exists(),
        "<exe>.old must be preserved for manual rollback"
    );
    assert_ne!(
        fs::read(&copied_exe).expect("read upgraded binary after healthy boot"),
        backup_sentinel,
        "upgraded binary must remain active after healthy boot"
    );
    let manifest_raw = fs::read_to_string(&manifest_path)
        .expect("rollback manifest must be preserved alongside <exe>.old");
    assert!(
        manifest_raw.contains("config.toml.v0.bak"),
        "rollback manifest must preserve migrated config.toml.v0.bak, got: {manifest_raw}"
    );

    let _ = fs::remove_dir_all(&dir);
}
