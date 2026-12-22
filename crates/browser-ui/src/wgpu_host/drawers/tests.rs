//! Unit tests for desktop utility drawers, scroll virtualization, and bounded export previews.

use browser_core::{
    ActionActorSegment, ActionLogFileFormat, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
    ControlMode, HandoffState, ViewportSize,
};

use crate::ai_inspector::{AgentActivityEntry, AgentActivityKind};
use crate::browsing::{
    BookmarkEntry, BrowserDrawerKind, DownloadItem, DownloadStatus, HistoryEntry,
};

use super::*;

fn collect_texts(shapes: &[egui::epaint::ClippedShape], out: &mut Vec<String>) {
    fn walk(shape: &egui::epaint::Shape, out: &mut Vec<String>) {
        match shape {
            egui::epaint::Shape::Text(text) => out.push(text.galley.text().to_owned()),
            egui::epaint::Shape::Vec(children) => {
                for child in children {
                    walk(child, out);
                }
            }
            _ => {}
        }
    }
    for clipped in shapes {
        walk(&clipped.shape, out);
    }
}

fn render_drawer_texts(
    shell: &mut HeadlessUiShell,
    drawer: BrowserDrawerKind,
    drawer_state: &mut ChromeDrawerInputState,
    viewport_height: f32,
) -> Vec<String> {
    let ctx = egui::Context::default();
    let mut render_result = ChromeRenderResult::default();
    let raw_input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(380.0, viewport_height),
        )),
        ..egui::RawInput::default()
    };
    let mut output = ctx.run_ui(raw_input, |ui| {
        egui::CentralPanel::default().show(ui, |ui| {
            render_utility_drawer(ui, shell, drawer, drawer_state, &mut render_result);
        });
    });
    output.textures_delta.clear();
    let mut texts = Vec::new();
    collect_texts(&output.shapes, &mut texts);
    texts
}

#[test]
fn settings_drawer_locks_strict_taint_firewall_and_zero_token_sleep_with_policy_note() {
    let ctx = egui::Context::default();
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let mut drawer_state = ChromeDrawerInputState {
        settings_open: true,
        ..ChromeDrawerInputState::default()
    };
    let mut render_result = ChromeRenderResult::default();
    let raw_input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(400.0, 800.0),
        )),
        ..egui::RawInput::default()
    };

    let mut output = ctx.run_ui(raw_input, |ui| {
        egui::CentralPanel::default().show(ui, |ui| {
            render_settings_drawer(ui, &mut shell, &mut drawer_state, &mut render_result);
        });
    });
    output.textures_delta.clear();

    let mut texts = Vec::new();
    collect_texts(&output.shapes, &mut texts);
    assert!(
        texts
            .iter()
            .any(|t| t.contains("Global Privacy Control (Sec-GPC)"))
    );
    assert!(texts.iter().any(|t| t.contains("Send Do Not Track (DNT)")));
    assert!(texts.iter().any(|t| t.contains("Ad & Tracker Blocker")));
    assert!(texts.iter().any(|t| t.contains("Strict Taint Firewall")));
    assert!(texts.iter().any(|t| t.contains("Zero-Token Sleep")));
    assert!(texts.iter().any(|t| {
        t.contains("Security policy enforces Strict Taint Firewall and Zero-Token Sleep.")
    }));
    assert!(render_result.actions.is_empty());
    assert!(shell.settings().global_privacy_control);
    assert!(!shell.settings().send_do_not_track);
    assert!(shell.settings().strict_taint_firewall);
    assert!(shell.settings().zero_token_sleep_enabled);
}

#[test]
fn truncate_utf8_prefix_respects_char_boundaries() {
    assert_eq!(truncate_utf8_prefix("hello", 10), ("hello", false));
    assert_eq!(truncate_utf8_prefix("hello", 5), ("hello", false));
    assert_eq!(truncate_utf8_prefix("hello", 3), ("hel", true));
    // '🦀' is 4 bytes in UTF-8; cutting at 2 or 3 bytes must back up to 0, cutting at 5 backs up to 4.
    let crabs = "🦀🦀";
    assert_eq!(truncate_utf8_prefix(crabs, 3), ("", true));
    assert_eq!(truncate_utf8_prefix(crabs, 4), ("🦀", true));
    assert_eq!(truncate_utf8_prefix(crabs, 7), ("🦀", true));
    assert_eq!(truncate_utf8_prefix(crabs, 8), (crabs, false));
}

#[test]
fn bookmarks_history_and_downloads_drawers_virtualize_1000_rows() {
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    for i in 0..1_000_u64 {
        shell.bookmarks_mut().entries.push(BookmarkEntry {
            id: i + 1,
            title: format!("BookmarkItem-{i:04}"),
            url: format!("https://example.org/bm/{i:04}"),
            folder: Some("Docs".to_owned()),
            created_at_ms: i,
        });
        shell.history_mut().entries.push(HistoryEntry {
            id: i + 1,
            title: format!("HistoryItem-{i:04}"),
            url: format!("https://example.org/hist/{i:04}"),
            visited_at_ms: i,
            visit_count: 1,
        });
        shell.downloads_mut().items.push(DownloadItem {
            id: i + 1,
            filename: format!("DownloadFile-{i:04}.bin"),
            source_url: format!("https://example.org/dl/{i:04}.bin"),
            status: DownloadStatus::Completed,
        });
    }

    let mut drawer_state = ChromeDrawerInputState::default();

    let bm_texts = render_drawer_texts(
        &mut shell,
        BrowserDrawerKind::Bookmarks,
        &mut drawer_state,
        420.0,
    );
    assert!(bm_texts.iter().any(|t| t.contains("BookmarkItem-0000")));
    assert!(!bm_texts.iter().any(|t| t.contains("BookmarkItem-0999")));
    let bm_rendered_count = bm_texts
        .iter()
        .filter(|t| t.contains("BookmarkItem-"))
        .count();
    assert!(
        bm_rendered_count < 40,
        "expected virtualized bookmarks count < 40, got {bm_rendered_count}"
    );

    let hist_texts = render_drawer_texts(
        &mut shell,
        BrowserDrawerKind::History,
        &mut drawer_state,
        420.0,
    );
    assert!(hist_texts.iter().any(|t| t.contains("HistoryItem-0000")));
    assert!(!hist_texts.iter().any(|t| t.contains("HistoryItem-0999")));
    let hist_rendered_count = hist_texts
        .iter()
        .filter(|t| t.contains("HistoryItem-"))
        .count();
    assert!(
        hist_rendered_count < 40,
        "expected virtualized history count < 40, got {hist_rendered_count}"
    );

    let dl_texts = render_drawer_texts(
        &mut shell,
        BrowserDrawerKind::Downloads,
        &mut drawer_state,
        420.0,
    );
    assert!(dl_texts.iter().any(|t| t.contains("DownloadFile-0000.bin")));
    assert!(!dl_texts.iter().any(|t| t.contains("DownloadFile-0999.bin")));
    let dl_rendered_count = dl_texts
        .iter()
        .filter(|t| t.contains("DownloadFile-"))
        .count();
    assert!(
        dl_rendered_count < 40,
        "expected virtualized downloads count < 40, got {dl_rendered_count}"
    );
}

#[test]
fn ai_inspector_and_action_log_drawers_virtualize_1000_rows_and_bound_export_preview() {
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );

    shell.ai_inspector_mut().max_entries = 1_000;
    for i in 0..1_000_usize {
        shell
            .ai_inspector_mut()
            .activity_stream
            .push(AgentActivityEntry {
                entry_id: (i + 1) as u64,
                timestamp_ms: i as u64,
                step_index: i,
                agent_id: "agent-alpha".to_owned(),
                bridge_channel: None,
                kind: AgentActivityKind::ToolCall,
                summary: format!("ActivityRow-{i:04}"),
                redacted: false,
            });
    }

    let mut action_entries = Vec::with_capacity(1_000);
    for i in 0..1_000_u64 {
        let mut entry = BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "navigate",
            format!("ActionLogRow-{i:04}"),
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        );
        entry.entry_id = i + 1;
        action_entries.push(entry);
    }
    shell.action_log_viewer_mut().sync_entries(action_entries);
    for i in 1..=200_u64 {
        shell.action_log_viewer_mut().toggle_select_entry(i);
    }

    // 128 KiB synthetic export payload with a unique tail sentinel.
    let mut big_payload = "A".repeat(128 * 1024);
    big_payload.push_str("TAIL_SENTINEL_MUST_NOT_RENDER");
    let expected_full_len = big_payload.len();
    shell
        .action_log_viewer_mut()
        .record_export(ActionLogFileFormat::Ndjson, big_payload);

    let mut drawer_state = ChromeDrawerInputState::default();

    // AI Inspector renders newest-first (ActivityRow-0999 visible, ActivityRow-0000 off-screen).
    let ai_texts = render_drawer_texts(
        &mut shell,
        BrowserDrawerKind::AiInspector,
        &mut drawer_state,
        900.0,
    );
    assert!(ai_texts.iter().any(|t| t.contains("ActivityRow-0999")));
    assert!(!ai_texts.iter().any(|t| t.contains("ActivityRow-0000")));
    let ai_rendered_count = ai_texts
        .iter()
        .filter(|t| t.contains("ActivityRow-"))
        .count();
    assert!(
        ai_rendered_count < 40,
        "expected virtualized activity stream count < 40, got {ai_rendered_count}"
    );

    // Action Log virtualizes rows and bounds the 128 KiB export preview without mutating full payload.
    let log_texts = render_drawer_texts(
        &mut shell,
        BrowserDrawerKind::ActionLog,
        &mut drawer_state,
        600.0,
    );
    assert!(log_texts.iter().any(|t| t.contains("ActionLogRow-0000")));
    assert!(!log_texts.iter().any(|t| t.contains("ActionLogRow-0999")));
    let log_rendered_count = log_texts
        .iter()
        .filter(|t| t.contains("ActionLogRow-"))
        .count();
    assert!(
        log_rendered_count < 40,
        "expected virtualized action log count < 40, got {log_rendered_count}"
    );
    assert!(
        !log_texts
            .iter()
            .any(|t| t.contains("TAIL_SENTINEL_MUST_NOT_RENDER")),
        "export preview must truncate beyond 8 KiB"
    );
    assert!(
        log_texts
            .iter()
            .any(|t| t.contains(&format!("{expected_full_len} bytes"))),
        "truncation note must report full payload byte size"
    );
    assert_eq!(
        shell
            .action_log_viewer()
            .last_export_payload
            .as_deref()
            .map(str::len),
        Some(expected_full_len),
        "full export payload must remain intact in ActionLogViewerModel"
    );
}

#[test]
fn settings_drawer_clear_browsing_data_separates_history_from_open_tabs_and_emits_scoped_action() {
    fn find_text_rect(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<egui::Rect> {
        fn walk(shape: &egui::epaint::Shape, needle: &str) -> Option<egui::Rect> {
            match shape {
                egui::epaint::Shape::Text(text) if text.galley.text() == needle => {
                    Some(text.visual_bounding_rect())
                }
                egui::epaint::Shape::Vec(children) => children.iter().find_map(|c| walk(c, needle)),
                _ => None,
            }
        }
        shapes.iter().find_map(|cs| walk(&cs.shape, needle))
    }

    let ctx = egui::Context::default();
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 960, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let mut drawer_state = ChromeDrawerInputState {
        settings_open: true,
        ..ChromeDrawerInputState::default()
    };
    assert!(
        drawer_state.clear_data_scope.history && !drawer_state.clear_data_scope.open_tabs,
        "default Settings clear_data_scope must keep open tabs unchecked"
    );

    let screen_rect = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(420.0, 1200.0));
    let mut render_result = ChromeRenderResult::default();
    let mut output = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(screen_rect),
            ..egui::RawInput::default()
        },
        |ui| {
            drawer_state.begin_drawer_focus_frame();
            egui::CentralPanel::default().show(ui, |ui| {
                render_settings_drawer(ui, &mut shell, &mut drawer_state, &mut render_result);
            });
        },
    );
    output.textures_delta.clear();

    let mut texts = Vec::new();
    collect_texts(&output.shapes, &mut texts);
    assert!(
        texts.iter().any(|t| t == "Clear Browsing Data"),
        "Settings drawer must render Clear Browsing Data section"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("Browsing history (keeps open tabs)")),
        "history checkbox must explicitly state it keeps open tabs"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("Close all open tabs (optional")),
        "open-tabs checkbox must be explicitly separated and marked optional"
    );
    assert!(
        !drawer_state.focusable_ids.is_empty(),
        "Settings drawer controls must register keyboard focusable IDs"
    );

    let btn_rect = find_text_rect(&output.shapes, "Clear Selected Data")
        .expect("Clear Selected Data button must be rendered");
    let click_pos = btn_rect.center();

    // Simulate pointer press + release on Clear Selected Data with default scope (open_tabs=false).
    let mut click_result = ChromeRenderResult::default();
    for pressed in [true, false] {
        let mut frame = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(screen_rect),
                events: vec![
                    egui::Event::PointerMoved(click_pos),
                    egui::Event::PointerButton {
                        pos: click_pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                ..egui::RawInput::default()
            },
            |ui| {
                drawer_state.begin_drawer_focus_frame();
                egui::CentralPanel::default().show(ui, |ui| {
                    render_settings_drawer(ui, &mut shell, &mut drawer_state, &mut click_result);
                });
            },
        );
        frame.textures_delta.clear();
    }
    assert_eq!(
        click_result.actions,
        vec![ChromeRenderAction::ClearBrowsingData(
            ClearBrowsingDataScope::session_only()
        )],
        "clicking Clear Selected Data with default scope must emit session_only (open_tabs=false)"
    );

    // Enable open_tabs and verify Clear Selected Data emits ClearBrowsingDataScope::all().
    drawer_state.clear_data_scope.open_tabs = true;
    let mut all_result = ChromeRenderResult::default();
    for pressed in [true, false] {
        let mut frame = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(screen_rect),
                events: vec![
                    egui::Event::PointerMoved(click_pos),
                    egui::Event::PointerButton {
                        pos: click_pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                ..egui::RawInput::default()
            },
            |ui| {
                drawer_state.begin_drawer_focus_frame();
                egui::CentralPanel::default().show(ui, |ui| {
                    render_settings_drawer(ui, &mut shell, &mut drawer_state, &mut all_result);
                });
            },
        );
        frame.textures_delta.clear();
    }
    assert_eq!(
        all_result.actions,
        vec![ChromeRenderAction::ClearBrowsingData(
            ClearBrowsingDataScope::all()
        )],
        "clicking Clear Selected Data with open_tabs checked must emit ClearBrowsingDataScope::all()"
    );
}

#[test]
fn media_editor_empty_state_renders_and_emits_capture_viewport_action() {
    let ctx = egui::Context::default();
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let mut drawer_state = ChromeDrawerInputState::default();
    let screen_rect = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(420.0, 640.0));

    // Pass 1: locate the "Capture Current Viewport" button and verify empty-state text.
    let mut first_result = ChromeRenderResult::default();
    let mut first_out = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(screen_rect),
            ..egui::RawInput::default()
        },
        |ui| {
            drawer_state.begin_drawer_focus_frame();
            egui::CentralPanel::default().show(ui, |ui| {
                crate::wgpu_host::media_and_metadata::render_media_editor_drawer(
                    ui,
                    &mut shell,
                    &mut drawer_state,
                    &mut first_result,
                );
            });
        },
    );
    first_out.textures_delta.clear();

    let mut texts = Vec::new();
    collect_texts(&first_out.shapes, &mut texts);
    assert!(
        texts.iter().any(|t| t.contains("Capture Current Viewport")),
        "empty media editor drawer must show Capture Current Viewport button"
    );

    let capture_btn_rect = first_out
        .shapes
        .iter()
        .find_map(|clipped| {
            let mut found = None;
            fn find_text(shape: &egui::epaint::Shape, out: &mut Option<egui::Rect>) {
                match shape {
                    egui::epaint::Shape::Text(text)
                        if text.galley.text().contains("Capture Current Viewport") =>
                    {
                        *out = Some(text.visual_bounding_rect());
                    }
                    egui::epaint::Shape::Vec(children) => {
                        for child in children {
                            find_text(child, out);
                        }
                    }
                    _ => {}
                }
            }
            find_text(&clipped.shape, &mut found);
            found
        })
        .expect("Capture Current Viewport button text should be rendered");

    // Pass 2: click the button and verify ChromeRenderAction::CaptureViewportToMediaEditor is emitted.
    let click_pos = capture_btn_rect.center();
    let mut click_result = ChromeRenderResult::default();
    for pressed in [true, false] {
        let mut frame = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(screen_rect),
                events: vec![
                    egui::Event::PointerMoved(click_pos),
                    egui::Event::PointerButton {
                        pos: click_pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                ..egui::RawInput::default()
            },
            |ui| {
                drawer_state.begin_drawer_focus_frame();
                egui::CentralPanel::default().show(ui, |ui| {
                    crate::wgpu_host::media_and_metadata::render_media_editor_drawer(
                        ui,
                        &mut shell,
                        &mut drawer_state,
                        &mut click_result,
                    );
                });
            },
        );
        frame.textures_delta.clear();
    }
    assert_eq!(
        click_result.actions,
        vec![ChromeRenderAction::CaptureViewportToMediaEditor],
        "clicking Capture Current Viewport must emit CaptureViewportToMediaEditor"
    );
}

#[test]
fn bookmarks_history_and_settings_drawers_render_migration_controls() {
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.migration_feedback_mut().bookmarks_status =
        Some("Exported 2 bookmarks as Netscape HTML.".to_owned());
    shell.migration_feedback_mut().history_status =
        Some("Exported 3 history entries as CSV.".to_owned());
    shell.migration_feedback_mut().bundle_status =
        Some("Encrypted profile bundle ready.".to_owned());

    let mut drawer_state = ChromeDrawerInputState::default();
    let bookmark_texts = render_drawer_texts(
        &mut shell,
        BrowserDrawerKind::Bookmarks,
        &mut drawer_state,
        900.0,
    );
    assert!(bookmark_texts.iter().any(|t| t.contains("Export HTML")));
    assert!(bookmark_texts.iter().any(|t| t.contains("Import HTML")));
    assert!(bookmark_texts.iter().any(|t| t.contains("Export CSV")));
    assert!(bookmark_texts.iter().any(|t| t.contains("Import CSV")));
    assert!(
        bookmark_texts
            .iter()
            .any(|t| t.contains("Exported 2 bookmarks as Netscape HTML."))
    );

    let history_texts = render_drawer_texts(
        &mut shell,
        BrowserDrawerKind::History,
        &mut drawer_state,
        900.0,
    );
    assert!(history_texts.iter().any(|t| t.contains("Export CSV")));
    assert!(history_texts.iter().any(|t| t.contains("Import CSV")));
    assert!(
        history_texts
            .iter()
            .any(|t| t.contains("Exported 3 history entries as CSV."))
    );

    let ctx = egui::Context::default();
    let mut render_result = ChromeRenderResult::default();
    let mut output = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(420.0, 1800.0),
            )),
            ..egui::RawInput::default()
        },
        |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                render_settings_drawer(ui, &mut shell, &mut drawer_state, &mut render_result);
            });
        },
    );
    output.textures_delta.clear();
    let mut settings_texts = Vec::new();
    collect_texts(&output.shapes, &mut settings_texts);
    assert!(
        settings_texts
            .iter()
            .any(|t| t.contains("Encrypted Profile Backup & Restore"))
    );
    assert!(
        settings_texts
            .iter()
            .any(|t| t.contains("Export Encrypted Bundle"))
    );
    assert!(
        settings_texts
            .iter()
            .any(|t| t.contains("Import Encrypted Bundle"))
    );
}

#[test]
fn migration_actions_and_drawer_state_redact_sensitive_fields_in_debug() {
    let sentinel = "never-appear-in-debug-99182";
    let action = ChromeRenderAction::ExportEncryptedBundle {
        passphrase: sentinel.to_owned(),
        include_bookmarks: true,
        include_history: true,
        include_settings: false,
    };
    let action_repr = format!("{action:?}");
    assert!(action_repr.contains("[REDACTED]"));
    assert!(!action_repr.contains(sentinel));

    let import_action = ChromeRenderAction::ImportEncryptedBundle {
        payload: sentinel.to_owned(),
        passphrase: sentinel.to_owned(),
        include_bookmarks: true,
        include_history: false,
        include_settings: false,
    };
    let import_repr = format!("{import_action:?}");
    assert!(import_repr.contains("[REDACTED]"));
    assert!(!import_repr.contains(sentinel));

    let drawer_state = ChromeDrawerInputState {
        migration_passphrase_draft: sentinel.to_owned(),
        migration_bundle_draft: sentinel.to_owned(),
        bookmark_import_draft: sentinel.to_owned(),
        ..ChromeDrawerInputState::default()
    };
    let state_repr = format!("{drawer_state:?}");
    assert!(state_repr.contains("[REDACTED]"));
    assert!(!state_repr.contains(sentinel));
}

fn find_exact_text_rect(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<egui::Rect> {
    fn walk(shape: &egui::epaint::Shape, needle: &str) -> Option<egui::Rect> {
        match shape {
            egui::epaint::Shape::Text(text) if text.galley.text() == needle => {
                Some(text.visual_bounding_rect())
            }
            egui::epaint::Shape::Vec(children) => children.iter().find_map(|c| walk(c, needle)),
            _ => None,
        }
    }
    shapes.iter().find_map(|cs| walk(&cs.shape, needle))
}

fn click_in_action_log_drawer(
    ctx: &egui::Context,
    screen_rect: egui::Rect,
    pos: egui::Pos2,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
) -> (ChromeRenderResult, Vec<egui::OutputCommand>) {
    let mut render_result = ChromeRenderResult::default();
    let mut commands = Vec::new();
    for pressed in [true, false] {
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(screen_rect),
                events: vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                ..egui::RawInput::default()
            },
            |ui| {
                drawer_state.begin_drawer_focus_frame();
                egui::CentralPanel::default().show(ui, |ui| {
                    render_utility_drawer(
                        ui,
                        shell,
                        BrowserDrawerKind::ActionLog,
                        drawer_state,
                        &mut render_result,
                    );
                });
            },
        );
        out.textures_delta.clear();
        commands.extend(out.platform_output.commands);
    }
    (render_result, commands)
}

#[test]
fn action_log_drawer_renders_findings_metadata_and_emits_copy_save_clear_and_import_commands() {
    use crate::action_log_ui::ActionLogCommand;
    use crate::input::ShellActionCommand;

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 960, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let mut e1 = BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        "navigate",
        "Opened docs page",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    );
    e1.entry_id = 1;
    e1.timestamp_ms = 1_700_000_001;

    let mut e2 = BrowserActionLogEntry::new(
        ActionActorSegment::AiAgent,
        "form.submit",
        "Blocked form submission",
        ActionSeverity::Blocked,
        ActionOutcome::DeniedByPolicy,
    )
    .with_error_code("TAINT_DENIED");
    e2.entry_id = 2;
    e2.timestamp_ms = 1_700_000_002;

    shell.action_log_viewer_mut().sync_entries(vec![e1, e2]);
    let export_payload = "{\"schema_version\":1,\"entries\":[{\"entry_id\":1}]}\n".to_owned();
    shell
        .action_log_viewer_mut()
        .record_export(ActionLogFileFormat::Json, export_payload.clone());
    shell.action_log_viewer_mut().set_last_export_status(Some(
        "Saved redacted JSON export to /tmp/test.json".to_owned(),
    ));

    let mut drawer_state = ChromeDrawerInputState {
        action_log_import_draft: "{\n  \"schema_version\": 1,\n  \"entries\": []\n}".to_owned(),
        action_log_import_format: ActionLogFileFormat::Json,
        action_log_import_mode: ImportMode::Replace,
        ..ChromeDrawerInputState::default()
    };

    let ctx = egui::Context::default();
    let screen_rect = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(520.0, 1600.0));
    let mut first_result = ChromeRenderResult::default();
    let mut first_out = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(screen_rect),
            ..egui::RawInput::default()
        },
        |ui| {
            drawer_state.begin_drawer_focus_frame();
            egui::CentralPanel::default().show(ui, |ui| {
                render_utility_drawer(
                    ui,
                    &mut shell,
                    BrowserDrawerKind::ActionLog,
                    &mut drawer_state,
                    &mut first_result,
                );
            });
        },
    );
    first_out.textures_delta.clear();

    let mut texts = Vec::new();
    collect_texts(&first_out.shapes, &mut texts);

    // Findings are rendered below error_analysis_badge().
    let finding = shell
        .action_log_viewer()
        .findings()
        .first()
        .expect("policy denial entry must produce a finding")
        .clone();
    assert!(texts.iter().any(|t| t.contains(&finding.title)));
    assert!(texts.iter().any(|t| t.contains(&finding.detail)));
    assert!(texts.iter().any(|t| t.contains(&finding.recommendation)));

    // Entry metadata (severity, outcome, error_code, timestamp_ms) is rendered.
    assert!(
        texts.iter().any(|t| t.contains("Blocked")
            && t.contains("Denied by Policy")
            && t.contains("TAINT_DENIED")
            && t.contains("1700000002")),
        "rendered row must include severity, outcome, error_code, and timestamp_ms"
    );
    // Export status is displayed.
    assert!(
        texts
            .iter()
            .any(|t| t.contains("Saved redacted JSON export to /tmp/test.json"))
    );

    // Clicking Copy queues full payload onto egui clipboard output commands.
    let copy_rect = find_exact_text_rect(&first_out.shapes, "Copy").expect("Copy button");
    let (_, copy_cmds) = click_in_action_log_drawer(
        &ctx,
        screen_rect,
        copy_rect.center(),
        &mut shell,
        &mut drawer_state,
    );
    assert!(
        copy_cmds.iter().any(
            |cmd| matches!(cmd, egui::OutputCommand::CopyText(text) if text == &export_payload)
        ),
        "Copy button must copy full export payload"
    );

    // Clicking Save to Disk emits ChromeRenderAction::SaveActionLogExport.
    let save_rect =
        find_exact_text_rect(&first_out.shapes, "Save to Disk").expect("Save to Disk button");
    let (save_res, _) = click_in_action_log_drawer(
        &ctx,
        screen_rect,
        save_rect.center(),
        &mut shell,
        &mut drawer_state,
    );
    assert_eq!(
        save_res.actions,
        vec![ChromeRenderAction::SaveActionLogExport]
    );

    // Clicking Clear emits ChromeRenderAction::ClearActionLogExport.
    let clear_rect = find_exact_text_rect(&first_out.shapes, "Clear").expect("Clear button");
    let (clear_res, _) = click_in_action_log_drawer(
        &ctx,
        screen_rect,
        clear_rect.center(),
        &mut shell,
        &mut drawer_state,
    );
    assert_eq!(
        clear_res.actions,
        vec![ChromeRenderAction::ClearActionLogExport]
    );

    // Clicking Import emits multi-line JSON Replace import command.
    let import_rect = find_exact_text_rect(&first_out.shapes, "Import").expect("Import button");
    let _ = click_in_action_log_drawer(
        &ctx,
        screen_rect,
        import_rect.center(),
        &mut shell,
        &mut drawer_state,
    );
    let drained = shell.drain_shell_commands();
    assert!(
        drained.iter().any(|cmd| matches!(
            cmd,
            ShellActionCommand::ActionLog(inner)
                if matches!(
                    inner.as_ref(),
                    ActionLogCommand::Import {
                        format: ActionLogFileFormat::Json,
                        payload,
                        mode: ImportMode::Replace,
                    } if payload.contains('\n') && payload.contains("\"schema_version\": 1")
                )
        )),
        "Import button must emit multi-line JSON Replace command, got {drained:?}"
    );
}

#[test]
fn action_log_drawer_severity_outcome_toggles_and_delete_filtered_guardrails() {
    use crate::action_log_ui::ActionLogCommand;
    use crate::input::ShellActionCommand;

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 960, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let mut e1 = BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        "navigate",
        "Opened page",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    );
    e1.entry_id = 1;
    let mut e2 = BrowserActionLogEntry::new(
        ActionActorSegment::AiAgent,
        "click",
        "Click failed",
        ActionSeverity::Error,
        ActionOutcome::Failed,
    );
    e2.entry_id = 2;
    shell.action_log_viewer_mut().sync_entries(vec![e1, e2]);

    let mut drawer_state = ChromeDrawerInputState::default();
    let ctx = egui::Context::default();
    let screen_rect = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(520.0, 1200.0));
    let mut first_result = ChromeRenderResult::default();
    let mut first_out = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(screen_rect),
            ..egui::RawInput::default()
        },
        |ui| {
            drawer_state.begin_drawer_focus_frame();
            egui::CentralPanel::default().show(ui, |ui| {
                render_utility_drawer(
                    ui,
                    &mut shell,
                    BrowserDrawerKind::ActionLog,
                    &mut drawer_state,
                    &mut first_result,
                );
            });
        },
    );
    first_out.textures_delta.clear();

    // Toggle Error severity filter button.
    let err_rect = find_exact_text_rect(&first_out.shapes, "Error").expect("Error filter button");
    let _ = click_in_action_log_drawer(
        &ctx,
        screen_rect,
        err_rect.center(),
        &mut shell,
        &mut drawer_state,
    );
    assert!(
        shell
            .action_log_viewer()
            .is_severity_selected(ActionSeverity::Error)
    );
    assert_eq!(shell.action_log_viewer().visible_entries().len(), 1);

    // Click Delete Filtered while 1 entry is visible -> emits DeleteByFilter.
    let del_filtered_rect =
        find_exact_text_rect(&first_out.shapes, "Delete Filtered").expect("Delete Filtered button");
    let _ = click_in_action_log_drawer(
        &ctx,
        screen_rect,
        del_filtered_rect.center(),
        &mut shell,
        &mut drawer_state,
    );
    let cmds = shell.drain_shell_commands();
    assert!(
        cmds.iter().any(|cmd| matches!(
            cmd,
            ShellActionCommand::ActionLog(inner)
                if matches!(inner.as_ref(), ActionLogCommand::DeleteByFilter { .. })
        )),
        "Delete Filtered must emit DeleteByFilter when entries are visible"
    );

    // Toggle all actor segments off -> Delete Filtered must be disabled and emit nothing.
    shell
        .action_log_viewer_mut()
        .set_segment_enabled(ActionActorSegment::Human, false);
    shell
        .action_log_viewer_mut()
        .set_segment_enabled(ActionActorSegment::AiAgent, false);
    shell
        .action_log_viewer_mut()
        .set_segment_enabled(ActionActorSegment::NonAgenticLlm, false);
    assert!(shell.action_log_viewer().visible_entries().is_empty());

    let _ = click_in_action_log_drawer(
        &ctx,
        screen_rect,
        del_filtered_rect.center(),
        &mut shell,
        &mut drawer_state,
    );
    assert!(
        shell.drain_shell_commands().is_empty(),
        "Delete Filtered must be disabled when all actor segments are off"
    );
}

#[test]
fn download_progress_fraction_clamps_and_handles_indeterminate() {
    assert_eq!(browsing::download_progress_fraction(0, None), None);
    assert_eq!(browsing::download_progress_fraction(512, None), None);
    assert_eq!(browsing::download_progress_fraction(0, Some(0)), Some(0.0));
    assert_eq!(
        browsing::download_progress_fraction(100, Some(0)),
        Some(0.0)
    );
    assert_eq!(
        browsing::download_progress_fraction(512, Some(1024)),
        Some(0.5)
    );
    assert_eq!(
        browsing::download_progress_fraction(4096, Some(1024)),
        Some(1.0)
    );
}

#[test]
fn downloads_drawer_renders_progress_and_emits_lifecycle_actions() {
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.downloads_mut().items = vec![
        DownloadItem {
            id: 1,
            filename: "active-known.zip".to_owned(),
            source_url: "https://example.org/active-known.zip".to_owned(),
            status: DownloadStatus::InProgress {
                received_bytes: 512,
                total_bytes: Some(1024),
            },
        },
        DownloadItem {
            id: 2,
            filename: "active-indeterminate.bin".to_owned(),
            source_url: "https://example.org/active-indeterminate.bin".to_owned(),
            status: DownloadStatus::InProgress {
                received_bytes: 256,
                total_bytes: None,
            },
        },
        DownloadItem {
            id: 3,
            filename: "paused-file.iso".to_owned(),
            source_url: "https://example.org/paused-file.iso".to_owned(),
            status: DownloadStatus::Paused,
        },
        DownloadItem {
            id: 4,
            filename: "done-report.pdf".to_owned(),
            source_url: "https://example.org/done-report.pdf".to_owned(),
            status: DownloadStatus::Completed,
        },
        DownloadItem {
            id: 5,
            filename: "failed-upload.tar".to_owned(),
            source_url: "https://example.org/failed-upload.tar".to_owned(),
            status: DownloadStatus::Failed {
                reason: "timeout".to_owned(),
            },
        },
    ];

    let mut drawer_state = ChromeDrawerInputState::default();
    let ctx = egui::Context::default();
    let screen_rect = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(420.0, 720.0));
    let mut initial_result = ChromeRenderResult::default();
    let mut first_out = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(screen_rect),
            ..egui::RawInput::default()
        },
        |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                render_utility_drawer(
                    ui,
                    &mut shell,
                    BrowserDrawerKind::Downloads,
                    &mut drawer_state,
                    &mut initial_result,
                );
            });
        },
    );
    first_out.textures_delta.clear();

    let mut texts = Vec::new();
    collect_texts(&first_out.shapes, &mut texts);
    assert!(texts.iter().any(|t| t.contains("50%")), "texts={texts:?}");
    assert!(
        texts.iter().any(|t| t.contains("Transferring...")),
        "texts={texts:?}"
    );
    assert!(texts.iter().any(|t| t == "Pause"), "texts={texts:?}");
    assert!(texts.iter().any(|t| t == "Resume"), "texts={texts:?}");
    assert!(texts.iter().any(|t| t == "Open"), "texts={texts:?}");
    assert!(texts.iter().any(|t| t == "Retry"), "texts={texts:?}");
    assert!(texts.iter().any(|t| t == "Cancel"), "texts={texts:?}");

    // Helper to click a button by exact label and capture emitted ChromeRenderActions.
    let click_label = |label: &str,
                       shell: &mut HeadlessUiShell,
                       drawer_state: &mut ChromeDrawerInputState|
     -> Vec<ChromeRenderAction> {
        let mut probe_result = ChromeRenderResult::default();
        let mut probe_out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(screen_rect),
                ..egui::RawInput::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    render_utility_drawer(
                        ui,
                        shell,
                        BrowserDrawerKind::Downloads,
                        drawer_state,
                        &mut probe_result,
                    );
                });
            },
        );
        probe_out.textures_delta.clear();
        let rect = find_exact_text_rect(&probe_out.shapes, label)
            .unwrap_or_else(|| panic!("expected button `{label}` to be rendered"));
        let pos = rect.center();
        let mut actions = Vec::new();
        for pressed in [true, false] {
            let mut step_result = ChromeRenderResult::default();
            let raw_input = egui::RawInput {
                screen_rect: Some(screen_rect),
                events: vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                ..egui::RawInput::default()
            };
            let mut step_out = ctx.run_ui(raw_input, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    render_utility_drawer(
                        ui,
                        shell,
                        BrowserDrawerKind::Downloads,
                        drawer_state,
                        &mut step_result,
                    );
                });
            });
            step_out.textures_delta.clear();
            actions.extend(step_result.actions);
        }
        actions
    };

    assert!(
        click_label("Pause", &mut shell, &mut drawer_state)
            .contains(&ChromeRenderAction::PauseDownload(1))
    );
    assert!(
        click_label("Resume", &mut shell, &mut drawer_state)
            .contains(&ChromeRenderAction::ResumeDownload(3))
    );
    assert!(
        click_label("Open", &mut shell, &mut drawer_state)
            .contains(&ChromeRenderAction::OpenDownload(4))
    );
    assert!(
        click_label("Retry", &mut shell, &mut drawer_state)
            .contains(&ChromeRenderAction::RetryDownload(5))
    );
}

#[test]
fn ai_inspector_drawer_renders_circuit_breaker_metadata_unsilence_and_inspected_summary() {
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 900, 1.0),
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent,
        },
    );
    shell.ai_inspector_mut().circuit_breaker = crate::ai_inspector::CircuitBreakerTelemetry {
        tripped: true,
        max_repeats: 3,
        tab_id: Some(2),
    };
    shell
        .ai_inspector_mut()
        .record_checkpoint(crate::ai_inspector::AgentCheckpointSummary {
            checkpoint_id: 11,
            step_index: 4,
            label: "Before form submit".to_owned(),
            created_at_ms: 1_700_000_123,
            url: "https://example.org/checkout".to_owned(),
        });
    shell
        .ai_inspector_mut()
        .record_activity(AgentActivityEntry {
            entry_id: 99,
            timestamp_ms: 1_700_000_456,
            agent_id: "planner-1".to_owned(),
            bridge_channel: Some("mcp".to_owned()),
            kind: AgentActivityKind::ToolCall,
            summary: "Clicked submit".to_owned(),
            step_index: 5,
            redacted: false,
        });
    let _ = shell
        .ai_inspector_mut()
        .silence_chat_participant("noisy-agent", "rate noise");
    shell.ai_inspector_mut().last_inspected_participant =
        Some(crate::ai_inspector::InspectedParticipantSummary {
            participant_id: "worker-7".to_owned(),
            role: Some("AI Agent".to_owned()),
            is_banned: false,
            is_terminated: false,
            is_silenced: true,
            recent_message_count: 12,
        });

    let mut drawer_state = ChromeDrawerInputState::default();
    let texts = render_drawer_texts(
        &mut shell,
        BrowserDrawerKind::AiInspector,
        &mut drawer_state,
        1_200.0,
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("Circuit Breaker: Tripped (Tab 2)")),
        "texts={texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("https://example.org/checkout") && t.contains("1700000123")),
        "texts={texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("[Tool Call]") && t.contains("1700000456")),
        "texts={texts:?}"
    );
    assert!(
        texts.iter().any(|t| t == "Unsilence"),
        "expected Unsilence button in texts={texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("Inspected Participant: worker-7")),
        "texts={texts:?}"
    );
    assert!(
        texts.iter().any(|t| t.contains("Recent messages: 12")),
        "texts={texts:?}"
    );
}
