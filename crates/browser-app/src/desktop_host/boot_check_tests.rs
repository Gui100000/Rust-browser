use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};
use browser_ui::{DesktopLoopCallbackEvent, WgpuHostProxy};

use super::{handle_desktop_loop_event, prepare_desktop_live_shell, run_desktop_gui};
use crate::{AppHostTarget, BrowserApp};

#[test]
fn run_desktop_gui_dry_run_skips_boot_ready_callback() {
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);

    let exit = run_desktop_gui(
        &mut app,
        viewport,
        true,
        Some(Box::new(move || {
            calls_clone.fetch_add(1, Ordering::SeqCst);
        })),
    );
    assert_eq!(exit, std::process::ExitCode::SUCCESS);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "dry-run must never invoke the boot-ready callback"
    );
}

#[test]
fn handle_desktop_loop_event_invokes_boot_ready_once_on_first_frame_presented() {
    use browser_ui::UiHostEvent;

    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    let mut shell = prepare_desktop_live_shell(&mut app);
    let proxy = WgpuHostProxy::recording();

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let mut on_boot_ready: Option<Box<dyn FnOnce()>> = Some(Box::new(move || {
        calls_clone.fetch_add(1, Ordering::SeqCst);
    }));

    // Pre-presentation events (including ProxyReady) must never trigger boot completion.
    handle_desktop_loop_event(
        &mut app,
        &mut shell,
        DesktopLoopCallbackEvent::ProxyReady,
        &proxy,
        &mut on_boot_ready,
    );
    handle_desktop_loop_event(
        &mut app,
        &mut shell,
        DesktopLoopCallbackEvent::FrameActions(&[]),
        &proxy,
        &mut on_boot_ready,
    );
    handle_desktop_loop_event(
        &mut app,
        &mut shell,
        DesktopLoopCallbackEvent::ViewportResized(ViewportSize::new(1024, 768, 1.0)),
        &proxy,
        &mut on_boot_ready,
    );
    handle_desktop_loop_event(
        &mut app,
        &mut shell,
        DesktopLoopCallbackEvent::BackgroundWakeup,
        &proxy,
        &mut on_boot_ready,
    );
    handle_desktop_loop_event(
        &mut app,
        &mut shell,
        DesktopLoopCallbackEvent::ThemeChanged { prefers_dark: true },
        &proxy,
        &mut on_boot_ready,
    );
    handle_desktop_loop_event(
        &mut app,
        &mut shell,
        DesktopLoopCallbackEvent::HostEvent(UiHostEvent::SurfaceDetached),
        &proxy,
        &mut on_boot_ready,
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "on_boot_ready must not fire before FirstFramePresented"
    );
    assert!(
        on_boot_ready.is_some(),
        "on_boot_ready callback must remain armed until FirstFramePresented"
    );

    // First FirstFramePresented invokes callback once; subsequent ones are no-ops.
    handle_desktop_loop_event(
        &mut app,
        &mut shell,
        DesktopLoopCallbackEvent::FirstFramePresented,
        &proxy,
        &mut on_boot_ready,
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(on_boot_ready.is_none());

    handle_desktop_loop_event(
        &mut app,
        &mut shell,
        DesktopLoopCallbackEvent::FirstFramePresented,
        &proxy,
        &mut on_boot_ready,
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn pending_upgrade_marker_persists_until_first_frame_presented() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let temp_dir = std::env::temp_dir().join(format!(
        "rust-browser-first-frame-boot-check-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir_all(&temp_dir).expect("create temp test dir");
    let marker_path = temp_dir.join("pending-upgrade.json");
    fs::write(&marker_path, b"{\"boot_attempts\":1}").expect("write pending marker");
    assert!(marker_path.exists());

    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    let mut shell = prepare_desktop_live_shell(&mut app);
    let proxy = WgpuHostProxy::recording();

    let marker_for_cb = marker_path.clone();
    let mut on_boot_ready: Option<Box<dyn FnOnce()>> = Some(Box::new(move || {
        let _ = fs::remove_file(&marker_for_cb);
    }));

    // ProxyReady fires before window/surface init; an early failure before
    // FirstFramePresented must leave pending-upgrade.json intact on disk.
    handle_desktop_loop_event(
        &mut app,
        &mut shell,
        DesktopLoopCallbackEvent::ProxyReady,
        &proxy,
        &mut on_boot_ready,
    );
    assert!(
        marker_path.exists(),
        "ProxyReady must leave pending-upgrade.json intact on disk"
    );
    assert!(
        on_boot_ready.is_some(),
        "on_boot_ready must remain armed until FirstFramePresented"
    );

    // Once the first GPU frame is actually presented, the boot-ready callback clears it.
    handle_desktop_loop_event(
        &mut app,
        &mut shell,
        DesktopLoopCallbackEvent::FirstFramePresented,
        &proxy,
        &mut on_boot_ready,
    );
    assert!(
        !marker_path.exists(),
        "FirstFramePresented must clear pending-upgrade.json"
    );
    assert!(on_boot_ready.is_none());

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn format_desktop_host_startup_error_surfaces_adapter_fallback_and_recovery_guidance() {
    let candidates = browser_ui::wgpu_host::plan_adapter_candidates_with_env(
        &browser_ui::WgpuHostConfig::default(),
        None,
    );
    let details = browser_ui::wgpu_host::format_adapter_unavailable_diagnostic(&candidates, true);
    let msg = super::format_desktop_host_startup_error(
        &browser_ui::WgpuHostError::AdapterUnavailable(details),
    );

    assert!(msg.contains("no compatible GPU adapter was found"));
    assert!(msg.contains("Software fallback was attempted"));
    assert!(msg.contains("--headless"));
    assert!(msg.contains("--dry-run"));
    assert!(msg.contains("WGPU_BACKEND"));
    assert!(msg.contains("WGPU_POWER_PREF"));
}

#[test]
fn host_event_updates_attachment_and_background_wakeup_auto_attaches_on_waiting_for_human() {
    use browser_core::{HandoffReason, HandoffState};
    use browser_ui::{SurfaceAttachmentState, UiHostCommand, UiHostEvent};

    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    let mut shell = prepare_desktop_live_shell(&mut app);
    let proxy = WgpuHostProxy::recording();
    let mut on_boot_ready: Option<Box<dyn FnOnce()>> = None;

    // Forward SurfaceDetached host event through DesktopLoopCallbackEvent::HostEvent.
    handle_desktop_loop_event(
        &mut app,
        &mut shell,
        DesktopLoopCallbackEvent::HostEvent(UiHostEvent::SurfaceDetached),
        &proxy,
        &mut on_boot_ready,
    );
    assert_eq!(
        app.surface_attachment_state(),
        SurfaceAttachmentState::Detached
    );

    // Background transport triggers WaitingForHuman while surface is detached.
    let active_tab = browser_core::TabManager::active_tab(app.tabs())
        .expect("active tab")
        .id;
    app.orchestrator_mut().trigger_human_handoff(
        active_tab,
        HandoffReason::ManualEmergencyStop,
        "approval required",
    );
    assert!(matches!(
        app.orchestrator().handoff().state(),
        HandoffState::WaitingForHuman { .. }
    ));

    let _ = proxy.drain_recorded_commands();
    handle_desktop_loop_event(
        &mut app,
        &mut shell,
        DesktopLoopCallbackEvent::BackgroundWakeup,
        &proxy,
        &mut on_boot_ready,
    );
    let cmds = proxy.drain_recorded_commands();
    assert!(
        cmds.iter()
            .any(|cmd| matches!(cmd, UiHostCommand::AttachSurface { .. })),
        "BackgroundWakeup while detached + WaitingForHuman must auto-enqueue AttachSurface; got {cmds:?}"
    );
}
