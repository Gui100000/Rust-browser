//! End-to-end wiring tests for Wave 34E: desktop Action Log export clear persistence,
//! safe Pure-Rust disk export with symlink rejection, and multi-line JSON/NDJSON
//! Append/Replace import commands.

#![cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use browser_app::desktop_host::{process_desktop_frame, sync_shell_from_app};
use browser_app::{AppHostTarget, BrowserApp};
use browser_core::action_log::{
    ActionActorSegment, ActionLogFileFormat, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
    ImportMode,
};
use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};
use browser_ui::{BrowserDrawerKind, ChromeFocusTarget, ChromeRenderAction, HeadlessUiShell};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_test_dir(prefix: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-wave34e-{prefix}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

fn make_app_and_shell_with_profile(profile_dir: &std::path::Path) -> (BrowserApp, HeadlessUiShell) {
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Gui,
        ..BrowserConfig::default()
    };
    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1280, 800, 1.0),
    )
    .with_config_path(profile_dir.join("config.toml"));
    let mut live_shell = app.ui().clone();
    live_shell.open_drawer(BrowserDrawerKind::ActionLog);
    sync_shell_from_app(&app, &mut live_shell);
    (app, live_shell)
}

#[test]
fn clear_action_log_export_persists_across_sync_shell_from_app() {
    let root = unique_test_dir("clear-persist");
    let (mut app, mut live_shell) = make_app_and_shell_with_profile(&root);

    app.record_action_log(BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        "navigate",
        "Opened https://example.org",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));

    // Trigger export via shell command.
    let export_cmd = live_shell
        .action_log_viewer()
        .export_command(ActionLogFileFormat::Json);
    live_shell.push_action_log_command(export_cmd);
    process_desktop_frame(&mut app, &mut live_shell, &[], None);

    assert!(live_shell.action_log_viewer().last_export_payload.is_some());
    assert_eq!(
        live_shell.action_log_viewer().last_export_format,
        Some(ActionLogFileFormat::Json)
    );

    // Clear via ChromeRenderAction::ClearActionLogExport.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ClearActionLogExport],
        None,
    );
    assert!(app.ui().action_log_viewer().last_export_payload.is_none());
    assert!(live_shell.action_log_viewer().last_export_payload.is_none());
    assert!(live_shell.action_log_viewer().last_export_format.is_none());
    assert_eq!(live_shell.action_log_viewer().last_export_status(), None);

    // Subsequent sync_shell_from_app must NOT restore the cleared export payload.
    sync_shell_from_app(&app, &mut live_shell);
    assert!(live_shell.action_log_viewer().last_export_payload.is_none());
    assert!(live_shell.action_log_viewer().last_export_format.is_none());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn save_action_log_export_writes_file_syncs_status_and_preserves_focus() {
    let root = unique_test_dir("save-ok");
    let (mut app, mut live_shell) = make_app_and_shell_with_profile(&root);

    app.record_action_log(BrowserActionLogEntry::new(
        ActionActorSegment::AiAgent,
        "click",
        "Clicked submit button",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));

    // Export NDJSON first.
    let export_cmd = live_shell
        .action_log_viewer()
        .export_command(ActionLogFileFormat::Ndjson);
    live_shell.push_action_log_command(export_cmd);
    process_desktop_frame(&mut app, &mut live_shell, &[], None);

    let expected_payload = live_shell
        .action_log_viewer()
        .last_export_payload
        .clone()
        .expect("export payload populated");

    // Set live focus and search draft before saving to verify sync does not clobber them.
    live_shell.set_focus(ChromeFocusTarget::ActionLogPanel);
    live_shell
        .action_log_viewer_mut()
        .set_search_query("submit");

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::SaveActionLogExport],
        None,
    );

    let status = live_shell
        .action_log_viewer()
        .last_export_status()
        .expect("last_export_status must be synced after save");
    assert!(
        status.starts_with("Saved redacted NDJSON export to "),
        "unexpected status: {status}"
    );
    let saved_path = status
        .strip_prefix("Saved redacted NDJSON export to ")
        .expect("status prefix");
    let written = fs::read_to_string(saved_path).expect("saved export file must exist on disk");
    assert_eq!(written, expected_payload);

    // Live focus and search query must be preserved.
    assert_eq!(
        live_shell.focus_state().active_target,
        ChromeFocusTarget::ActionLogPanel
    );
    assert_eq!(live_shell.action_log_viewer().search_query, "submit");

    // ClearActionLogExport clears both payload and status.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ClearActionLogExport],
        None,
    );
    assert_eq!(live_shell.action_log_viewer().last_export_status(), None);
    assert!(live_shell.action_log_viewer().last_export_payload.is_none());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn save_action_log_export_rejects_non_dir_and_symlinked_export_dir_without_panicking() {
    // 1. Cross-platform: `exports` path is an existing regular file instead of a directory.
    let file_root = unique_test_dir("save-file-conflict");
    fs::write(file_root.join("exports"), b"not a directory").expect("create blocking file");
    let (mut app, mut live_shell) = make_app_and_shell_with_profile(&file_root);
    app.ui_mut()
        .action_log_viewer_mut()
        .record_export(ActionLogFileFormat::Json, "{\"entries\":[]}");
    sync_shell_from_app(&app, &mut live_shell);

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::SaveActionLogExport],
        None,
    );
    let err_status = live_shell
        .action_log_viewer()
        .last_export_status()
        .expect("error status recorded when exports path is a regular file");
    assert!(
        err_status.starts_with("Save failed:"),
        "expected concise Save failed status, got: {err_status}"
    );
    let _ = fs::remove_dir_all(&file_root);

    // 2. Unix: `exports` directory is a symbolic link -> rejected via symlink_metadata.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let sym_root = unique_test_dir("save-symlink-dir");
        let real_target = unique_test_dir("save-symlink-target");
        symlink(&real_target, sym_root.join("exports")).expect("create symlinked exports dir");

        let (mut sym_app, mut sym_shell) = make_app_and_shell_with_profile(&sym_root);
        sym_app
            .ui_mut()
            .action_log_viewer_mut()
            .record_export(ActionLogFileFormat::Json, "{\"entries\":[]}");
        sync_shell_from_app(&sym_app, &mut sym_shell);

        process_desktop_frame(
            &mut sym_app,
            &mut sym_shell,
            &[ChromeRenderAction::SaveActionLogExport],
            None,
        );
        let sym_status = sym_shell
            .action_log_viewer()
            .last_export_status()
            .expect("error status recorded for symlinked export dir");
        assert!(
            sym_status.contains("Save failed:") && sym_status.contains("symbolic link"),
            "expected symlink rejection status, got: {sym_status}"
        );
        assert!(
            fs::read_dir(&real_target)
                .expect("read target dir")
                .next()
                .is_none(),
            "no file may be written through a symlinked export directory"
        );

        let _ = fs::remove_dir_all(&sym_root);
        let _ = fs::remove_dir_all(&real_target);
    }
}

#[test]
fn multiline_json_replace_and_ndjson_append_import_commands_work_end_to_end() {
    let root = unique_test_dir("import-e2e");
    let (mut app, mut live_shell) = make_app_and_shell_with_profile(&root);

    app.record_action_log(BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        "navigate",
        "Initial entry before replace",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(live_shell.action_log_viewer().entries.len(), 1);

    // Export JSON to obtain a valid multi-line JSON bundle payload, then modify and Replace.
    let export_cmd = live_shell
        .action_log_viewer()
        .export_command(ActionLogFileFormat::Json);
    live_shell.push_action_log_command(export_cmd);
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    let json_payload = live_shell
        .action_log_viewer()
        .last_export_payload
        .clone()
        .expect("exported JSON")
        .replace(
            "Initial entry before replace",
            "Replaced via multi-line JSON",
        )
        .replace(",\"", ",\n\"");
    assert!(json_payload.contains('\n'));

    // Add a second entry so Replace demonstrably clears existing entries.
    app.record_action_log(BrowserActionLogEntry::new(
        ActionActorSegment::AiAgent,
        "click",
        "Transient entry to be replaced",
        ActionSeverity::Warning,
        ActionOutcome::Failed,
    ));
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(live_shell.action_log_viewer().entries.len(), 2);

    let replace_cmd = live_shell.action_log_viewer().import_command(
        ActionLogFileFormat::Json,
        json_payload,
        ImportMode::Replace,
    );
    live_shell.push_action_log_command(replace_cmd);
    process_desktop_frame(&mut app, &mut live_shell, &[], None);

    assert_eq!(live_shell.action_log_viewer().entries.len(), 1);
    assert_eq!(
        live_shell.action_log_viewer().entries[0].summary,
        "Replaced via multi-line JSON"
    );

    // Now export NDJSON and Append a modified copy.
    let ndjson_export_cmd = live_shell
        .action_log_viewer()
        .export_command(ActionLogFileFormat::Ndjson);
    live_shell.push_action_log_command(ndjson_export_cmd);
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    let ndjson_payload = live_shell
        .action_log_viewer()
        .last_export_payload
        .clone()
        .expect("exported NDJSON")
        .replace("Replaced via multi-line JSON", "Appended via NDJSON");

    let append_cmd = live_shell.action_log_viewer().import_command(
        ActionLogFileFormat::Ndjson,
        ndjson_payload,
        ImportMode::Append,
    );
    live_shell.push_action_log_command(append_cmd);
    process_desktop_frame(&mut app, &mut live_shell, &[], None);

    assert_eq!(live_shell.action_log_viewer().entries.len(), 2);
    assert!(
        live_shell
            .action_log_viewer()
            .entries
            .iter()
            .any(|e| e.summary == "Appended via NDJSON")
    );

    let _ = fs::remove_dir_all(&root);
}
