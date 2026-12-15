use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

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

#[test]
fn cli_profile_dir_loads_migrates_legacy_config_and_rejects_future_schema_and_traversal() {
    let dir = temp_profile_dir("legacy-config");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile dir");

    let config_path = dir.join("config.toml");
    let backup_path = dir.join("config.toml.bak");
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

#[test]
fn cli_update_channel_validation_and_help_text() {
    let help = Command::new(browser_app_bin())
        .arg("--help")
        .output()
        .expect("help should execute");
    assert!(help.status.success());
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(help_stdout.contains("--profile-dir"));
    assert!(help_stdout.contains("--version"));
    assert!(help_stdout.contains("--check-update"));
    assert!(help_stdout.contains("--apply-update"));
    assert!(help_stdout.contains("--update-channel"));

    let bad_channel = Command::new(browser_app_bin())
        .args(["--update-channel", "invalid-channel", "--dry-run"])
        .output()
        .expect("invalid channel should execute");
    assert!(!bad_channel.status.success());
    assert!(String::from_utf8_lossy(&bad_channel.stderr).contains("stable"));
}
