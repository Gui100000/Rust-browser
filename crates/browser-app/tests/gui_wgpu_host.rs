//! Headless integration tests verifying [`BrowserApp`] <-> [`WgpuEguiUiHost`] coordination
//! when `browser-app` is compiled with `--features gui-wgpu`.

#![cfg(feature = "gui-wgpu")]
#![forbid(unsafe_code)]

mod common;

use std::process::Command;

use common::TempProfileDir;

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
    let profile_dir = TempProfileDir::new("gui-wgpu-dry-run");
    let output = Command::new(env!("CARGO_BIN_EXE_browser-app"))
        .arg("--profile-dir")
        .arg(profile_dir.path())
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

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn cli_gui_without_display_server_exits_with_failure_and_guidance() {
    let profile_dir = TempProfileDir::new("gui-wgpu-no-display");
    let output = Command::new(env!("CARGO_BIN_EXE_browser-app"))
        .arg("--profile-dir")
        .arg(profile_dir.path())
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

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn cli_gui_wayland_only_exits_with_failure_and_xwayland_guidance() {
    for display_env in [None, Some("")] {
        let profile_dir = TempProfileDir::new("gui-wgpu-wayland-only");
        let mut command = Command::new(env!("CARGO_BIN_EXE_browser-app"));
        command
            .arg("--profile-dir")
            .arg(profile_dir.path())
            .env("WAYLAND_DISPLAY", "wayland-0")
            .arg("--gui");
        match display_env {
            Some(value) => {
                command.env("DISPLAY", value);
            }
            None => {
                command.env_remove("DISPLAY");
            }
        }

        let output = command
            .output()
            .expect("browser-app --gui with WAYLAND_DISPLAY only should execute");
        assert!(
            !output.status.success(),
            "expected non-zero exit code for Wayland-only session (DISPLAY={display_env:?})"
        );

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("X11") && stderr.contains("XWayland"),
            "expected X11/XWayland requirement guidance on stderr, got: {stderr}"
        );
        assert!(
            stderr.contains("--headless") && stderr.contains("--dry-run"),
            "expected --headless and --dry-run guidance on stderr, got: {stderr}"
        );
        assert!(
            !stderr.contains("EventLoopCreation"),
            "Wayland-only check must return before winit EventLoop creation, got: {stderr}"
        );
    }
}
