use std::process::Command;

fn browser_app_bin() -> &'static str {
    env!("CARGO_BIN_EXE_browser-app")
}

#[test]
fn cli_default_starts_in_gui_mode_and_prints_status_summary() {
    let output = Command::new(browser_app_bin())
        .output()
        .expect("browser-app binary should execute");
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
    assert!(stdout.contains("Rust-browser Phase 1 initialized"));
    assert!(stdout.contains("host=Desktop"));
    assert!(stdout.contains("mode=Gui"));
    assert!(stdout.contains("layout=DesktopMultiPane"));
    assert!(stdout.contains("tabs=1"));
    assert!(stdout.contains(&expected_profiles));
    assert!(stdout.contains("handoff=\"Human Mode\""));
}

#[test]
fn cli_headless_flag_starts_in_headless_grounding_mode() {
    let output = Command::new(browser_app_bin())
        .arg("--headless")
        .output()
        .expect("browser-app --headless should execute");
    assert!(
        output.status.success(),
        "expected exit code 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("host=Desktop"));
    assert!(stdout.contains("mode=Headless"));
    assert!(stdout.contains("handoff=\"Headless Grounding\""));
}

#[test]
fn cli_unknown_arguments_fall_back_to_gui_unless_headless_present() {
    let gui_output = Command::new(browser_app_bin())
        .args(["--unknown-flag", "positional-arg"])
        .output()
        .expect("browser-app with unknown args should execute");
    assert!(gui_output.status.success());
    let gui_stdout = String::from_utf8_lossy(&gui_output.stdout);
    assert!(gui_stdout.contains("mode=Gui"));
    assert!(gui_stdout.contains("handoff=\"Human Mode\""));

    let headless_output = Command::new(browser_app_bin())
        .args(["--unknown-flag", "--headless", "--extra"])
        .output()
        .expect("browser-app with mixed args should execute");
    assert!(headless_output.status.success());
    let headless_stdout = String::from_utf8_lossy(&headless_output.stdout);
    assert!(headless_stdout.contains("mode=Headless"));
    assert!(headless_stdout.contains("handoff=\"Headless Grounding\""));
}
