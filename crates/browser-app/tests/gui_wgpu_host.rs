//! Headless integration tests verifying [`BrowserApp`] <-> [`WgpuEguiUiHost`] coordination
//! when `browser-app` is compiled with `--features gui-wgpu`.

#![cfg(feature = "gui-wgpu")]
#![forbid(unsafe_code)]

use std::process::Command;

use browser_app::{AppHostTarget, BrowserApp, PreAuthRequest};
use browser_core::{
    ActionSensitivity, BrowserConfig, ControlMode, ExecutionMode, HandoffState, TabManager,
    TrustLevel, ViewportSize,
};
use browser_ui::{
    DesktopAccessKitAdapter, GraphicsStackProfile, RecordingAccessKitSink, SafeAreaInsets,
    SurfaceAttachmentState, UiHost, UiHostCommand, UiShell, WgpuEguiUiHost, WgpuHostConfig,
};

fn drain_host_bridge(app: &mut BrowserApp, host: &mut WgpuEguiUiHost) -> Vec<UiHostCommand> {
    let commands = app.drain_host_commands();
    for command in &commands {
        if let Some(event) = host
            .apply_command(*command)
            .expect("host command should succeed")
        {
            app.process_host_event(event);
        }
    }
    commands
}

#[test]
fn browser_app_and_wgpu_host_round_trip_attach_resize_and_detach_commands() {
    let initial_viewport = ViewportSize::new(1440, 900, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        initial_viewport,
    );
    let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
        initial_viewport,
        ..WgpuHostConfig::default()
    });

    // 1. Initial Gui startup enqueues AttachSurface
    let attach_cmds = drain_host_bridge(&mut app, &mut host);
    assert_eq!(
        attach_cmds,
        vec![UiHostCommand::AttachSurface {
            viewport: initial_viewport,
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        }]
    );
    assert_eq!(
        host.attachment_state(),
        SurfaceAttachmentState::Attached {
            viewport: initial_viewport,
            scale_factor: 1.0,
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        }
    );
    assert_eq!(app.surface_attachment_state(), host.attachment_state());
    assert_eq!(host.attach_count(), 1);
    assert_eq!(host.event_loop_generation(), 1);

    // 2. Viewport resize in Gui mode enqueues UpdateViewport
    let resized_viewport = ViewportSize::new(1920, 1080, 2.0);
    app.handle_viewport_resize(resized_viewport, SafeAreaInsets::default());
    let resize_cmds = drain_host_bridge(&mut app, &mut host);
    assert_eq!(
        resize_cmds,
        vec![UiHostCommand::UpdateViewport {
            viewport: resized_viewport,
        }]
    );
    assert_eq!(
        host.attachment_state(),
        SurfaceAttachmentState::Attached {
            viewport: resized_viewport,
            scale_factor: 2.0,
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        }
    );
    assert_eq!(app.layout().viewport, resized_viewport);
    assert!(matches!(
        app.surface_attachment_state(),
        SurfaceAttachmentState::Attached {
            scale_factor,
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
            ..
        } if (scale_factor - 2.0).abs() < f32::EPSILON
    ));

    // 3. Hot-swap to Headless enqueues DetachSurface
    app.hot_swap_mode(ExecutionMode::Headless);
    let detach_cmds = drain_host_bridge(&mut app, &mut host);
    assert_eq!(detach_cmds, vec![UiHostCommand::DetachSurface]);
    assert_eq!(host.attachment_state(), SurfaceAttachmentState::Detached);
    assert_eq!(
        app.surface_attachment_state(),
        SurfaceAttachmentState::Detached
    );
    assert_eq!(host.detach_count(), 1);
    assert_eq!(host.event_loop_generation(), 1);
}

#[test]
fn repeated_headless_gui_hot_swaps_preserve_tabs_and_keep_event_loop_generation_one() {
    let viewport = ViewportSize::new(1280, 800, 1.5);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        viewport,
    );
    let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
        initial_viewport: viewport,
        ..WgpuHostConfig::default()
    });

    let tab_id = app
        .open_tab("https://www.rust-lang.org")
        .expect("public https tab should open");
    assert_eq!(app.tabs().list_tabs().len(), 2);
    assert_eq!(host.event_loop_generation(), 1);

    for cycle in 1..=4_u64 {
        app.hot_swap_mode(ExecutionMode::Gui);
        let gui_cmds = drain_host_bridge(&mut app, &mut host);
        assert_eq!(gui_cmds.len(), 1);
        assert!(matches!(gui_cmds[0], UiHostCommand::AttachSurface { .. }));
        assert!(host.attachment_state().is_attached());
        assert!(app.surface_attachment_state().is_attached());
        assert_eq!(host.attach_count(), cycle);
        assert_eq!(host.event_loop_generation(), 1);
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab_id));

        app.hot_swap_mode(ExecutionMode::Headless);
        let headless_cmds = drain_host_bridge(&mut app, &mut host);
        assert_eq!(headless_cmds, vec![UiHostCommand::DetachSurface]);
        assert!(host.attachment_state().is_detached());
        assert!(app.surface_attachment_state().is_detached());
        assert_eq!(host.detach_count(), cycle);
        assert_eq!(host.event_loop_generation(), 1);
        assert_eq!(app.tabs().list_tabs().len(), 2);
    }
}

#[test]
fn headless_render_chrome_frame_driven_by_browser_app_renders_tabs_and_safety_prompt() {
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    let root_tab = app
        .open_tab("https://www.rust-lang.org")
        .expect("root tab should open");
    let _child_tab = app
        .open_child_tab(root_tab, "https://doc.rust-lang.org/book/")
        .expect("child tab should open");

    let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
        initial_viewport: viewport,
        ..WgpuHostConfig::default()
    });
    let _ = drain_host_bridge(&mut app, &mut host);
    assert!(host.attachment_state().is_attached());

    // 1. Render base desktop chrome with multiple tabs
    let (mut base_output, base_result) = host.render_chrome_frame(app.ui_mut(), Default::default());
    assert!(
        !base_output.shapes.is_empty(),
        "egui should emit chrome shapes for BrowserApp shell"
    );
    base_output.textures_delta.clear();
    assert!(!base_result.safety_prompt_visible);
    assert!(base_result.viewport_rect_points.is_some());

    // 2. Trigger a granular pre-authorization SafetyPromptModel through BrowserApp
    let _decision = app
        .evaluate_agent_action_pre_auth(PreAuthRequest::new(
            "https://checkout.example",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            "Submit payment form on checkout.example",
        ))
        .expect("pre-auth evaluation should succeed");
    assert!(app.ui().active_safety_prompt().is_some());

    let (mut modal_output, modal_result) =
        host.render_chrome_frame(app.ui_mut(), Default::default());
    assert!(!modal_output.shapes.is_empty());
    modal_output.textures_delta.clear();
    assert!(
        modal_result.safety_prompt_visible,
        "SafetyPromptModel modal should render in desktop chrome"
    );
}

#[test]
fn desktop_accesskit_adapter_forwards_live_updates_when_attached_and_stops_when_detached() {
    let viewport = ViewportSize::new(1440, 900, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    let mut adapter = DesktopAccessKitAdapter::new();

    // Before attach, nothing is forwarded.
    assert!(!adapter.is_attached());
    assert_eq!(adapter.flush_pending(), 0);
    assert_eq!(adapter.forwarded_count(), 0);

    // Attach adapter to BrowserApp's UI shell -> initial TreeUpdate is forwarded immediately.
    let initial_forwarded =
        adapter.attach_accessibility_adapter(app.ui_mut(), Box::new(RecordingAccessKitSink::new()));
    assert!(adapter.is_attached());
    assert!(app.ui().is_accessibility_attached());
    assert!(initial_forwarded >= 1);
    let count_after_attach = adapter.forwarded_count();
    assert_eq!(count_after_attach, initial_forwarded as u64);

    // Live UI mutation while attached -> forwards live TreeUpdate.
    app.ui_mut().sync_handoff(HandoffState::Active {
        mode: ControlMode::AutonomousAgent,
    });
    let live_forwarded = adapter.flush_pending();
    assert_eq!(live_forwarded, 1);
    assert_eq!(adapter.forwarded_count(), count_after_attach + 1);

    // Detach -> stops forwarding cleanly on subsequent mutations.
    adapter.detach_accessibility_adapter(app.ui_mut());
    assert!(!adapter.is_attached());
    assert!(!app.ui().is_accessibility_attached());

    app.ui_mut().sync_handoff(HandoffState::Active {
        mode: ControlMode::HumanGui,
    });
    assert_eq!(adapter.flush_pending(), 0);
    assert_eq!(adapter.forwarded_count(), count_after_attach + 1);

    // Re-attach -> resumes forwarding cleanly with a fresh tree update.
    let reattach_forwarded =
        adapter.attach_accessibility_adapter(app.ui_mut(), Box::new(RecordingAccessKitSink::new()));
    assert!(adapter.is_attached());
    assert!(reattach_forwarded >= 1);
    assert_eq!(
        adapter.forwarded_count(),
        count_after_attach + 1 + reattach_forwarded as u64
    );
}

#[test]
fn cli_dry_run_initializes_gui_host_without_requiring_display_server() {
    let output = Command::new(env!("CARGO_BIN_EXE_browser-app"))
        .arg("--dry-run")
        .output()
        .expect("browser-app --dry-run should execute");
    assert!(
        output.status.success(),
        "expected exit code 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Rust-browser initialized"));
    assert!(!stdout.contains("Phase 1"));
    assert!(stdout.contains("host=Desktop"));
    assert!(stdout.contains("mode=GUI"));
}

#[test]
fn cli_gui_without_display_server_exits_with_failure_and_guidance() {
    let output = Command::new(env!("CARGO_BIN_EXE_browser-app"))
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .arg("--gui")
        .output()
        .expect("browser-app --gui without display server should execute");
    assert!(!output.status.success());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("DISPLAY") || stderr.contains("--headless"),
        "expected display server guidance on stderr, got: {stderr}"
    );
}

#[test]
fn desktop_dispatch_drains_all_chrome_and_drawer_commands_surfaces_errors_and_preserves_accesskit() {
    use browser_app::desktop_dispatch::{process_desktop_frame, sync_shell_from_app};
    use browser_core::{ActionLogFileFormat, AgentAutonomyLevel, TabManager};
    use browser_ui::{
        ActionLogCommand, AgentTranslationOverrideMode, AiInspectorCommand,
        ChromeRenderAction, GranularSettingsModel, LivePoliteness, MediaCaptureKind,
        LoadedMediaCaptureSummary, UiShell,
    };

    let viewport = ViewportSize::new(1440, 900, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );

    // Seed bookmark, history, download, and capture state so drawer mutations can be exercised.
    let bm = app
        .add_bookmark("https://www.rust-lang.org", "Rust", "Dev")
        .expect("bookmark should be added");
    let dl = app
        .register_download("https://www.rust-lang.org/archive.tar.gz", "archive.tar.gz", None)
        .expect("download should be registered");
    app.navigate_active_tab("https://www.rust-lang.org")
        .expect("initial navigation should succeed");
    app.navigate_active_tab("https://docs.rs")
        .expect("second navigation should succeed");

    let mut live_shell = app.ui().clone();
    let mut adapter = DesktopAccessKitAdapter::new();
    let initial_forwarded = adapter.attach_accessibility_adapter(
        &mut live_shell,
        Box::new(RecordingAccessKitSink::new()),
    );
    assert!(adapter.is_attached());
    assert!(live_shell.is_accessibility_attached());
    assert!(initial_forwarded >= 1);

    // 1. Navigation & Tab controls via queued ShellActionCommand::BrowserControl
    let _ = live_shell.navigate_back();
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert_eq!(
        app.tabs().active_tab().map(|t| t.url.as_str()),
        Some("https://www.rust-lang.org")
    );
    assert_eq!(live_shell.url_bar().value, "https://www.rust-lang.org");
    assert!(live_shell.navigation_state().can_go_forward);

    let _ = live_shell.navigate_forward();
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert_eq!(
        app.tabs().active_tab().map(|t| t.url.as_str()),
        Some("https://docs.rs")
    );

    let _ = live_shell.new_tab();
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert_eq!(app.tabs().list_tabs().len(), 2);
    assert_eq!(live_shell.tab_tree().nodes.len(), 2);

    // 2. Settings mutation via ChromeRenderAction::UpdateSettings propagates to PureRustWebEngine
    let updated_settings = GranularSettingsModel {
        font_scale: 1.5,
        prefers_reduced_motion: true,
        high_contrast_mode: true,
        autonomy_level: AgentAutonomyLevel::ReadOnly,
        adblock_enabled: false,
        strict_taint_firewall: true,
        zero_token_sleep_enabled: true,
        ..app.settings().clone()
    };
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::UpdateSettings(Box::new(
            updated_settings.clone(),
        ))],
    );
    assert_eq!(app.settings().font_scale, 1.5);
    assert!(app.settings().prefers_reduced_motion);
    assert!(app.settings().high_contrast_mode);
    assert_eq!(app.settings().autonomy_level, AgentAutonomyLevel::ReadOnly);
    assert_eq!(
        app.media_query_context().prefers_contrast,
        browser_app::PreferredContrast::More
    );
    assert_eq!(
        app.media_query_context().prefers_reduced_motion,
        browser_app::PreferredReducedMotion::Reduce
    );
    // Subsequent sync does not revert settings
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(live_shell.settings().font_scale, 1.5);
    assert!(live_shell.settings().high_contrast_mode);

    // 3. Browsing store mutations (RemoveBookmark, RemoveHistoryEntry, ClearHistory, RemoveDownload)
    let first_history_id = app.browsing_history_store().list()[0].id.0;
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[
            ChromeRenderAction::RemoveBookmark(bm.id.0),
            ChromeRenderAction::RemoveHistoryEntry(first_history_id),
            ChromeRenderAction::RemoveDownload(dl.id.0),
        ],
    );
    assert!(app.bookmark_store().list().is_empty());
    assert!(live_shell.bookmarks().entries.is_empty());
    assert!(app.download_registry().list().is_empty());
    assert!(live_shell.downloads().items.is_empty());

    process_desktop_frame(&mut app, &mut live_shell, &[ChromeRenderAction::ClearHistory]);
    assert!(app.browsing_history_store().list().is_empty());
    assert!(live_shell.history().entries.is_empty());

    // 4. Translation Override, AI Inspector, Action Log, Tab Context, Media Editor, Metadata Inspector
    let _ = live_shell.set_agent_translation_override_original_language();
    live_shell.push_ai_inspector_command(AiInspectorCommand::PauseAgent {
        reason: "Inspecting step".to_owned(),
    });
    live_shell.push_action_log_command(ActionLogCommand::Export {
        format: ActionLogFileFormat::Ndjson,
        filter: browser_core::ActionLogFilter::all(),
    });
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert_eq!(
        app.ui().translation_override().active_mode,
        AgentTranslationOverrideMode::OriginalLanguage
    );
    assert_eq!(
        live_shell.translation_override().active_mode,
        AgentTranslationOverrideMode::OriginalLanguage
    );
    assert!(matches!(
        app.orchestrator().handoff().state(),
        HandoffState::WaitingForHuman { .. }
    ));

    // 5. Blocked URL & invalid drawer commands surface redacted errors without panicking
    let _ = live_shell.navigate_to_url("http://127.0.0.1/admin?token=super_secret_token_42");
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    let announcement = live_shell.latest_announcement();
    assert_eq!(announcement.politeness, LivePoliteness::Assertive);
    assert!(
        announcement.message.contains("Navigation error"),
        "expected Navigation error announcement, got: {}",
        announcement.message
    );
    assert!(!announcement.message.contains("super_secret_token_42"));

    // Invalid metadata file ref surfaces inline error on metadata_inspector
    let _ = live_shell.request_file_metadata_inspection("missing-file-ref-999");
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert!(live_shell.metadata_inspector().last_error.is_some());

    // Invalid media edit on unloaded capture surfaces inline error on media_editor
    live_shell.load_media_capture(LoadedMediaCaptureSummary {
        capture_id: "nonexistent-capture".to_owned(),
        kind: MediaCaptureKind::Screenshot,
        source_format: "png".to_owned(),
        source_width: 640,
        source_height: 480,
        source_fps: None,
        frame_count: None,
    });
    let _ = live_shell.apply_and_export_media_edit();
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert!(live_shell.media_editor().validation_error.is_some());

    // 6. AccessKitBridge remains attached across all frame syncs!
    assert!(adapter.is_attached());
    assert!(live_shell.is_accessibility_attached());
}
