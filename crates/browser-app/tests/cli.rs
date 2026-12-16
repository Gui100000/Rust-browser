mod common;

use std::process::Command;

use common::TempProfileDir;

fn browser_app_bin() -> &'static str {
    env!("CARGO_BIN_EXE_browser-app")
}

#[test]
fn cli_dry_run_initializes_in_gui_mode_and_prints_clean_status_summary() {
    let profile_dir = TempProfileDir::new("cli-dry-run");
    let mut cmd = Command::new(browser_app_bin());
    profile_dir.apply_to_command(&mut cmd);
    let output = cmd
        .arg("--dry-run")
        .output()
        .expect("browser-app --dry-run should execute");
    assert!(
        output.status.success(),
        "expected exit code 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected_profiles = format!(
        "desktop_profiles={}",
        browser_migrator::DESKTOP_PROFILES_ENABLED
    );
    assert!(stdout.contains("Rust-browser initialized"));
    assert!(!stdout.contains("Phase 1"));
    assert!(stdout.contains("host=Desktop"));
    assert!(stdout.contains("mode=GUI"));
    assert!(stdout.contains("layout=\"Desktop Multi-Pane\""));
    assert!(stdout.contains("tabs=1"));
    assert!(stdout.contains(&expected_profiles));
    assert!(stdout.contains("handoff=\"Human Mode\""));
}

#[test]
fn cli_gui_without_feature_or_display_server_exits_with_failure_and_guidance() {
    let profile_dir = TempProfileDir::new("cli-gui-no-display");
    let mut cmd = Command::new(browser_app_bin());
    profile_dir.apply_to_command(&mut cmd);
    let output = cmd
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .expect("browser-app default GUI mode should execute");
    assert!(
        !output.status.success(),
        "expected non-zero exit code when GUI cannot launch, stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--headless"),
        "expected --headless guidance on stderr, got: {stderr}"
    );
}

#[test]
fn cli_headless_flag_starts_in_headless_grounding_mode() {
    let profile_dir = TempProfileDir::new("cli-headless");
    let mut cmd = Command::new(browser_app_bin());
    profile_dir.apply_to_command(&mut cmd);
    let output = cmd
        .arg("--headless")
        .output()
        .expect("browser-app --headless should execute");
    assert!(
        output.status.success(),
        "expected exit code 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Rust-browser initialized"));
    assert!(stdout.contains("host=Desktop"));
    assert!(stdout.contains("mode=Headless"));
    assert!(stdout.contains("handoff=\"Headless Grounding\""));
}

#[test]
fn cli_unknown_arguments_fail_with_actionable_stderr_hint() {
    let gui_output = Command::new(browser_app_bin())
        .args(["--unknown-flag", "positional-arg"])
        .output()
        .expect("browser-app with unknown args should execute");
    assert!(!gui_output.status.success());
    let gui_stderr = String::from_utf8_lossy(&gui_output.stderr);
    assert!(gui_stderr.contains("--unknown-flag"));
    assert!(gui_stderr.contains("--help"));

    let headless_output = Command::new(browser_app_bin())
        .args(["--headless", "--extra"])
        .output()
        .expect("browser-app with mixed unknown args should execute");
    assert!(!headless_output.status.success());
    let headless_stderr = String::from_utf8_lossy(&headless_output.stderr);
    assert!(headless_stderr.contains("--extra"));
    assert!(headless_stderr.contains("--help"));
}

#[test]
fn cli_mcp_http_and_remote_debugging_port_dry_run_and_fail_closed() {
    let profile_dir = TempProfileDir::new("cli-transports-dry-run");
    let mut ok_cmd = Command::new(browser_app_bin());
    profile_dir.apply_to_command(&mut ok_cmd);
    let ok_output = ok_cmd
        .args([
            "--mcp-http",
            "127.0.0.1:8787",
            "--remote-debugging-port",
            "9222",
            "--dry-run",
        ])
        .output()
        .expect("browser-app live transport dry-run should execute");
    assert!(
        ok_output.status.success(),
        "expected exit code 0, stderr: {}",
        String::from_utf8_lossy(&ok_output.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok_output.stdout);
    assert!(stdout.contains("mode=Headless"));
    assert!(stdout.contains("http://127.0.0.1:8787/mcp"));
    assert!(stdout.contains("http://127.0.0.1:9222/json/version"));

    let non_loopback = Command::new(browser_app_bin())
        .args(["--mcp-http", "0.0.0.0:8787", "--dry-run"])
        .output()
        .expect("non-loopback --mcp-http should execute and fail closed");
    assert!(!non_loopback.status.success());
    assert!(String::from_utf8_lossy(&non_loopback.stderr).contains("non-loopback"));

    let zero_port = Command::new(browser_app_bin())
        .args(["--remote-debugging-port", "0", "--dry-run"])
        .output()
        .expect("port 0 --remote-debugging-port should execute and fail closed");
    assert!(!zero_port.status.success());
    assert!(String::from_utf8_lossy(&zero_port.stderr).contains("1..=65535"));
}
