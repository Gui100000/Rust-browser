//! Integration tests for desktop media editor one-click viewport capture,
//! bookmarks/history/encrypted bundle migration workflows, and CLI bookmark flags.

#![forbid(unsafe_code)]

mod common;

use std::process::Command;

use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};
use browser_migrator::ExportSelection;
use browser_ui::UiShell;
use common::TempProfileDir;

fn browser_app_bin() -> &'static str {
    env!("CARGO_BIN_EXE_browser-app")
}

fn new_desktop_app() -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1280, 800, 1.0),
    )
}

#[test]
fn browser_app_capture_viewport_into_media_editor_loads_png_and_exits_empty_state() {
    let mut app = new_desktop_app();
    assert!(app.ui().media_editor().loaded_capture.is_none());

    let summary = app
        .capture_viewport_into_media_editor()
        .expect("capturing active viewport into media editor should succeed");
    assert!(summary.source_width > 0);
    assert!(summary.source_height > 0);
    assert!(app.ui().media_editor().loaded_capture.is_some());
}

#[test]
fn bookmarks_html_and_csv_round_trip_and_reject_unsafe_urls() {
    let mut source = new_desktop_app();
    source
        .add_bookmark("https://www.rust-lang.org/", "Rust Lang", "Dev")
        .expect("valid https bookmark should be added");
    source
        .add_bookmark("https://docs.rs/", "Docs RS", "Dev")
        .expect("valid https bookmark should be added");

    let html = source
        .export_bookmarks_html()
        .expect("HTML bookmark export should succeed");
    assert!(html.contains("NETSCAPE-Bookmark-file-1"));

    let mut html_target = new_desktop_app();
    let html_count = html_target
        .import_bookmarks_html(&html)
        .expect("HTML bookmark import should succeed");
    assert_eq!(html_count, 2);
    assert_eq!(html_target.ui().bookmarks().entries.len(), 2);

    // Unsafe javascript: URLs must be rejected on import.
    let unsafe_html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<DL><p>
<DT><A HREF="javascript:alert(1)">Bad</A>
</DL><p>"#;
    let err = html_target
        .import_bookmarks_html(unsafe_html)
        .expect_err("javascript: URL must be rejected during HTML import");
    assert!(!err.to_string().is_empty());

    let csv = source
        .export_bookmarks_csv()
        .expect("CSV bookmark export should succeed");
    assert!(csv.contains("title,url,folder"));

    let mut csv_target = new_desktop_app();
    let csv_count = csv_target
        .import_bookmarks_csv(&csv)
        .expect("CSV bookmark import should succeed");
    assert_eq!(csv_count, 2);
    assert_eq!(csv_target.ui().bookmarks().entries.len(), 2);
}

#[test]
fn history_csv_round_trip_imports_valid_entries() {
    let seed_csv = "\
url,title,visit_count
https://example.com/one,Example One,3
https://example.com/two,Example Two,1
";
    let mut source = new_desktop_app();
    let seeded = source
        .import_history_csv(seed_csv)
        .expect("history CSV seed import should succeed");
    assert_eq!(seeded, 2);
    assert_eq!(source.ui().history().entries.len(), 2);

    let exported = source
        .export_history_csv()
        .expect("history CSV export should succeed");
    assert!(exported.contains("url,title,visit_count"));

    let mut target = new_desktop_app();
    let imported = target
        .import_history_csv(&exported)
        .expect("history CSV round-trip import should succeed");
    assert_eq!(imported, 2);
    assert_eq!(target.ui().history().entries.len(), 2);
}

#[test]
fn encrypted_profile_bundle_round_trip_selective_categories_and_wrong_key_error() {
    let mut source = new_desktop_app();
    source
        .add_bookmark("https://doc.rust-lang.org/book/", "Rust Book", "Docs")
        .expect("bookmark add should succeed");
    source
        .import_history_csv("url,title,visit_count\nhttps://crates.io/,crates.io,2\n")
        .expect("history seed import should succeed");
    let default_adblock = source.ui().settings().adblock_enabled;
    source.ui_mut().settings_mut().adblock_enabled = !default_adblock;

    let sample_key = "correct-horse-battery-staple-42";
    let selection = ExportSelection {
        include_bookmarks: true,
        include_history: true,
        include_settings: true,
    };
    let bundle_json = source
        .export_encrypted_profile_bundle(sample_key, selection)
        .expect("encrypted bundle export should succeed");
    assert!(!bundle_json.contains(sample_key));

    // Wrong key must fail cleanly without leaking the key.
    let mut wrong_target = new_desktop_app();
    let wrong_key = "wrong-passphrase-value-99";
    let wrong_err = wrong_target
        .import_encrypted_profile_bundle(&bundle_json, wrong_key, selection)
        .expect_err("wrong passphrase must fail decryption")
        .to_string();
    assert!(!wrong_err.contains(wrong_key));
    assert!(!wrong_err.contains(sample_key));

    // Selective import: bookmarks only, leaving history empty and settings untouched.
    let mut selective_target = new_desktop_app();
    let bookmarks_only = ExportSelection {
        include_bookmarks: true,
        include_history: false,
        include_settings: false,
    };
    let (bookmarks_imported, history_imported, settings_applied) = selective_target
        .import_encrypted_profile_bundle(&bundle_json, sample_key, bookmarks_only)
        .expect("selective encrypted bundle import should succeed");
    assert_eq!(bookmarks_imported, 1);
    assert_eq!(history_imported, 0);
    assert!(!settings_applied);
    assert_eq!(selective_target.ui().bookmarks().entries.len(), 1);
    assert!(selective_target.ui().history().entries.is_empty());
    assert_eq!(
        selective_target.ui().settings().adblock_enabled,
        default_adblock
    );

    // Verify audit sink recorded redacted migration entries without leaking the passphrase or URLs.
    let records = selective_target.audit_sink().snapshot();
    assert!(
        records
            .iter()
            .any(|r| r.summary.contains("imported encrypted profile bundle"))
    );
    for record in &records {
        assert!(!record.summary.contains(sample_key));
        assert!(!record.summary.contains("doc.rust-lang.org"));
    }
}

#[cfg(feature = "gui-wgpu")]
#[test]
fn desktop_host_chrome_actions_capture_viewport_and_sync_migration_drawers() {
    use browser_app::desktop_host::{apply_chrome_action, sync_shell_from_app};
    use browser_core::{ControlMode, HandoffState};
    use browser_ui::{ChromeRenderAction, HeadlessUiShell};

    let mut app = new_desktop_app();
    let mut live_shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );

    // 1. One-click viewport capture into Media Editor.
    let err = apply_chrome_action(&mut app, &ChromeRenderAction::CaptureViewportToMediaEditor);
    assert!(err.is_none());
    sync_shell_from_app(&app, &mut live_shell);
    assert!(live_shell.media_editor().loaded_capture.is_some());

    // 2. Bookmarks HTML export via ChromeRenderAction.
    app.add_bookmark("https://www.rust-lang.org/", "Rust", "Dev")
        .expect("bookmark add should succeed");
    let err = apply_chrome_action(&mut app, &ChromeRenderAction::ExportBookmarksHtml);
    assert!(err.is_none());
    sync_shell_from_app(&app, &mut live_shell);
    let exported_html = live_shell
        .migration_feedback()
        .bookmarks_export
        .clone()
        .expect("bookmarks HTML export preview should be synced to live shell");
    assert!(exported_html.contains("NETSCAPE-Bookmark-file-1"));

    // 3. History CSV import & export via ChromeRenderAction.
    let err = apply_chrome_action(
        &mut app,
        &ChromeRenderAction::ImportHistoryCsv(
            "url,title,visit_count\nhttps://example.org/,Example Org,1\n".to_owned(),
        ),
    );
    assert!(err.is_none());
    let err = apply_chrome_action(&mut app, &ChromeRenderAction::ExportHistoryCsv);
    assert!(err.is_none());
    sync_shell_from_app(&app, &mut live_shell);
    assert!(
        live_shell
            .migration_feedback()
            .history_export
            .as_deref()
            .is_some_and(|csv| csv.contains("url,title,visit_count"))
    );

    // 4. Encrypted profile bundle export & import via ChromeRenderAction.
    let sample_key = "desktop-host-migration-key-77";
    let err = apply_chrome_action(
        &mut app,
        &ChromeRenderAction::ExportEncryptedBundle {
            passphrase: sample_key.to_owned(),
            include_bookmarks: true,
            include_history: true,
            include_settings: true,
        },
    );
    assert!(err.is_none());
    sync_shell_from_app(&app, &mut live_shell);
    let exported_bundle = live_shell
        .migration_feedback()
        .bundle_export
        .clone()
        .expect("encrypted bundle export preview should be synced");

    let mut fresh_app = new_desktop_app();
    let err = apply_chrome_action(
        &mut fresh_app,
        &ChromeRenderAction::ImportEncryptedBundle {
            payload: exported_bundle,
            passphrase: sample_key.to_owned(),
            include_bookmarks: true,
            include_history: true,
            include_settings: false,
        },
    );
    assert!(err.is_none());
    sync_shell_from_app(&fresh_app, &mut live_shell);
    assert_eq!(live_shell.bookmarks().entries.len(), 1);
    assert_eq!(live_shell.history().entries.len(), 1);
}

#[test]
fn cli_export_and_import_bookmarks_round_trip_html_and_csv() {
    let profile_dir = TempProfileDir::new("cli-bookmark-migration");
    std::fs::create_dir_all(profile_dir.path()).expect("should create temp profile dir");
    let html_in = profile_dir.path().join("seed-bookmarks.html");
    let html_out = profile_dir.path().join("exported-bookmarks.html");
    let csv_out = profile_dir.path().join("exported-bookmarks.csv");

    let sample_html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">
<TITLE>Bookmarks</TITLE>
<H1>Bookmarks</H1>
<DL><p>
    <DT><A HREF="https://www.rust-lang.org/">Rust Language</A>
    <DT><A HREF="https://docs.rs/">Docs.rs</A>
</DL><p>
"#;
    std::fs::write(&html_in, sample_html).expect("should write seed HTML bookmarks file");

    // 1. Import HTML bookmarks via CLI.
    let mut import_cmd = Command::new(browser_app_bin());
    profile_dir.apply_to_command(&mut import_cmd);
    let import_output = import_cmd
        .args(["--import-bookmarks", html_in.to_str().expect("utf8 path")])
        .output()
        .expect("browser-app --import-bookmarks should execute");
    assert!(
        import_output.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&import_output.stderr)
    );
    let import_stdout = String::from_utf8_lossy(&import_output.stdout);
    assert!(import_stdout.contains("Imported 2 bookmarks"));

    // 2. Export as HTML via CLI.
    let mut export_html_cmd = Command::new(browser_app_bin());
    profile_dir.apply_to_command(&mut export_html_cmd);
    let export_html_output = export_html_cmd
        .args(["--export-bookmarks", html_out.to_str().expect("utf8 path")])
        .output()
        .expect("browser-app --export-bookmarks HTML should execute");
    assert!(
        export_html_output.status.success(),
        "export HTML failed: {}",
        String::from_utf8_lossy(&export_html_output.stderr)
    );
    let exported_html = std::fs::read_to_string(&html_out).expect("exported HTML should exist");
    assert!(exported_html.contains("NETSCAPE-Bookmark-file-1"));

    // 3. Export as CSV via CLI.
    let mut export_csv_cmd = Command::new(browser_app_bin());
    profile_dir.apply_to_command(&mut export_csv_cmd);
    let export_csv_output = export_csv_cmd
        .args(["--export-bookmarks", csv_out.to_str().expect("utf8 path")])
        .output()
        .expect("browser-app --export-bookmarks CSV should execute");
    assert!(
        export_csv_output.status.success(),
        "export CSV failed: {}",
        String::from_utf8_lossy(&export_csv_output.stderr)
    );
    let exported_csv = std::fs::read_to_string(&csv_out).expect("exported CSV should exist");
    assert!(exported_csv.contains("title,url,folder"));
}

#[test]
fn cli_bookmark_migration_rejects_traversal_and_unsupported_extensions() {
    let profile_dir = TempProfileDir::new("cli-bookmark-reject");
    std::fs::create_dir_all(profile_dir.path()).expect("should create temp profile dir");

    // Parent directory traversal (`..`) must be rejected.
    let mut traversal_cmd = Command::new(browser_app_bin());
    profile_dir.apply_to_command(&mut traversal_cmd);
    let traversal_output = traversal_cmd
        .args(["--export-bookmarks", "../escape.html"])
        .output()
        .expect("browser-app with traversal path should execute");
    assert!(!traversal_output.status.success());
    let stderr = String::from_utf8_lossy(&traversal_output.stderr);
    assert!(stderr.contains("traversal") || stderr.contains(".."));

    // Unsupported extension must be rejected.
    let bad_ext = profile_dir.path().join("bookmarks.txt");
    let mut ext_cmd = Command::new(browser_app_bin());
    profile_dir.apply_to_command(&mut ext_cmd);
    let ext_output = ext_cmd
        .args(["--export-bookmarks", bad_ext.to_str().expect("utf8 path")])
        .output()
        .expect("browser-app with unsupported ext should execute");
    assert!(!ext_output.status.success());

    // Symlink target must be rejected on Unix.
    #[cfg(unix)]
    {
        let real_file = profile_dir.path().join("real.html");
        let link_file = profile_dir.path().join("link.html");
        std::fs::write(
            &real_file,
            "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p></DL><p>",
        )
        .expect("should write real file");
        std::os::unix::fs::symlink(&real_file, &link_file).expect("should create symlink");

        let mut sym_cmd = Command::new(browser_app_bin());
        profile_dir.apply_to_command(&mut sym_cmd);
        let sym_output = sym_cmd
            .args(["--import-bookmarks", link_file.to_str().expect("utf8 path")])
            .output()
            .expect("browser-app with symlink should execute");
        assert!(!sym_output.status.success());
        let sym_stderr = String::from_utf8_lossy(&sym_output.stderr);
        assert!(sym_stderr.contains("symbolic links"));
    }
}
