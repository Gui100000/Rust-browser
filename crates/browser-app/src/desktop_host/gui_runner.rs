use std::sync::Arc;

use browser_core::ViewportSize;
use browser_ui::{
    DesktopLoopCallbackEvent, GraphicsStackProfile, UiHostCommand, WgpuEguiUiHost, WgpuHostConfig,
};

use crate::desktop_background_nav::BackgroundNavigationCoordinator;
use crate::desktop_host_sync::{
    desktop_display_status, drain_bridge_commands, format_desktop_host_startup_error,
    format_display_preflight_error, prepare_desktop_live_shell,
};
use crate::desktop_hotswap::ActiveLoopbackBridge;
use crate::{BrowserApp, BrowserAppSession};

use super::desktop_host_raster::{ScrollRasterWorker, present_active_page_frame};
use super::loop_events::{
    handle_desktop_loop_event_internal, handle_desktop_session_loop_event_internal,
};

/// Initializes the persistent main-thread [`WgpuEguiUiHost`] backed by a shared
/// [`BrowserAppSession`], enabling live background MCP HTTP, CDP, and MCP stdio transports to
/// mutate tabs, trigger `WaitingForHuman`, wake the GUI immediately, and re-attach a detached
/// surface via `POST /control/attach` or automatic handoff escalation.
pub fn run_desktop_gui_session(
    session: Arc<BrowserAppSession>,
    initial_viewport: ViewportSize,
    dry_run: bool,
    mut on_boot_ready: Option<Box<dyn FnOnce()>>,
) -> std::process::ExitCode {
    let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
        initial_viewport,
        ..WgpuHostConfig::default()
    });
    if let Ok(mut app) = session.app().lock() {
        let _applied = drain_bridge_commands(&mut app, &mut host);
    }

    if dry_run {
        return std::process::ExitCode::SUCCESS;
    }

    if let Some(err_msg) = format_display_preflight_error(desktop_display_status()) {
        eprintln!("{err_msg}");
        return std::process::ExitCode::FAILURE;
    }

    let mut live_shell = match session.app().lock() {
        Ok(mut app) => {
            let shell = prepare_desktop_live_shell(&mut app);
            let _ = present_active_page_frame(&app, &mut host);
            shell
        }
        Err(_) => {
            eprintln!("Rust-browser desktop GUI session lock poisoned during startup");
            return std::process::ExitCode::FAILURE;
        }
    };
    let mut nav_coordinator = BackgroundNavigationCoordinator::new();
    let mut scroll_worker = ScrollRasterWorker::new();
    let mut loopback_bridge: Option<ActiveLoopbackBridge> = None;

    let session_for_loop = Arc::clone(&session);
    let result =
        host.run_desktop_event_loop_with_handler(&mut live_shell, |shell, event, proxy| {
            if matches!(event, DesktopLoopCallbackEvent::ProxyReady) {
                let wakeup_proxy = proxy.clone();
                session_for_loop.set_wakeup_callback(Some(Arc::new(move |_reason| {
                    let _ = wakeup_proxy.request_app_wakeup();
                })));
                let attach_proxy = proxy.clone();
                session_for_loop.set_attach_callback(Some(Arc::new(move |viewport| {
                    attach_proxy
                        .send_command(UiHostCommand::AttachSurface {
                            viewport,
                            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
                        })
                        .map_err(|err| err.to_string())
                })));
                let shutdown_proxy = proxy.clone();
                session_for_loop.set_shutdown_callback(Some(Arc::new(move || {
                    let _ = shutdown_proxy.send_command(UiHostCommand::Shutdown);
                })));
            }
            handle_desktop_session_loop_event_internal(
                &session_for_loop,
                shell,
                event,
                proxy,
                &mut on_boot_ready,
                Some(&mut nav_coordinator),
                Some(&mut scroll_worker),
                Some(&mut loopback_bridge),
            );
        });

    session.set_wakeup_callback(None);
    session.set_attach_callback(None);
    session.set_shutdown_callback(None);

    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{}", format_desktop_host_startup_error(&err));
            std::process::ExitCode::FAILURE
        }
    }
}

/// Initializes the persistent main-thread [`WgpuEguiUiHost`], drains initial host bridge
/// commands, and launches the desktop `winit` event loop when not in dry-run mode and a
/// display server is available.
///
/// When `on_boot_ready` is provided, it is invoked at most once after the event loop presents
/// its first real GPU frame ([`DesktopLoopCallbackEvent::FirstFramePresented`]). It is never
/// invoked in `dry_run` mode or when no display server is available.
pub fn run_desktop_gui(
    app: &mut BrowserApp,
    initial_viewport: ViewportSize,
    dry_run: bool,
    mut on_boot_ready: Option<Box<dyn FnOnce()>>,
) -> std::process::ExitCode {
    let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
        initial_viewport,
        ..WgpuHostConfig::default()
    });
    let _applied = drain_bridge_commands(app, &mut host);

    if dry_run {
        return std::process::ExitCode::SUCCESS;
    }

    if let Some(err_msg) = format_display_preflight_error(desktop_display_status()) {
        eprintln!("{err_msg}");
        return std::process::ExitCode::FAILURE;
    }

    let mut live_shell = prepare_desktop_live_shell(app);
    let mut nav_coordinator = BackgroundNavigationCoordinator::new();
    let mut scroll_worker = ScrollRasterWorker::new();
    let mut loopback_bridge: Option<ActiveLoopbackBridge> = None;
    let _ = present_active_page_frame(app, &mut host);
    match host.run_desktop_event_loop_with_handler(&mut live_shell, |shell, event, proxy| {
        handle_desktop_loop_event_internal(
            app,
            shell,
            event,
            proxy,
            &mut on_boot_ready,
            Some(&mut nav_coordinator),
            Some(&mut scroll_worker),
            Some(&mut loopback_bridge),
            None,
        );
    }) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{}", format_desktop_host_startup_error(&err));
            std::process::ExitCode::FAILURE
        }
    }
}
