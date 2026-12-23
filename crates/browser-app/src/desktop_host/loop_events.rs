use browser_core::{HandoffState, TabManager};
use browser_ui::{
    DesktopLoopCallbackEvent, GraphicsStackProfile, HeadlessUiShell, SafeAreaInsets, UiHostCommand,
    UiShell, WgpuHostProxy,
};
use web_engine::WebEngineBackend;

use crate::desktop_background_nav::{
    BackgroundNavigationCoordinator, BackgroundNavigationKind, try_dispatch_background_navigation,
};
use crate::desktop_host_sync::{apply_async_handoff_resolutions, sync_shell_from_app};
use crate::desktop_hotswap::{ActiveLoopbackBridge, handle_host_event};
use crate::live_session::AsyncHandoffResolutionRequest;
use crate::{BrowserApp, BrowserAppSession};

use super::desktop_host_raster::{ScrollRasterWorker, send_sync_viewport_frame_or_log};
use super::frame::process_desktop_frame_internal;

/// Dispatches a single desktop event-loop callback event and invokes `on_boot_ready` once
/// when [`DesktopLoopCallbackEvent::FirstFramePresented`] signals that the first GPU frame
/// was presented on screen.
#[cfg(test)]
pub(crate) fn handle_desktop_loop_event(
    app: &mut BrowserApp,
    shell: &mut HeadlessUiShell,
    event: DesktopLoopCallbackEvent<'_>,
    proxy: &WgpuHostProxy,
    on_boot_ready: &mut Option<Box<dyn FnOnce()>>,
) {
    handle_desktop_loop_event_with_coordinator(app, shell, event, proxy, on_boot_ready, None);
}

/// Dispatches a single desktop event-loop callback event with an optional
/// [`BackgroundNavigationCoordinator`] for off-main-thread network navigations and
/// [`DesktopLoopCallbackEvent::BackgroundWakeup`] draining.
#[cfg(test)]
pub(crate) fn handle_desktop_loop_event_with_coordinator(
    app: &mut BrowserApp,
    shell: &mut HeadlessUiShell,
    event: DesktopLoopCallbackEvent<'_>,
    proxy: &WgpuHostProxy,
    on_boot_ready: &mut Option<Box<dyn FnOnce()>>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
) {
    handle_desktop_loop_event_internal(
        app,
        shell,
        event,
        proxy,
        on_boot_ready,
        nav_coordinator,
        None,
        None,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_desktop_loop_event_internal(
    app: &mut BrowserApp,
    shell: &mut HeadlessUiShell,
    event: DesktopLoopCallbackEvent<'_>,
    proxy: &WgpuHostProxy,
    on_boot_ready: &mut Option<Box<dyn FnOnce()>>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    scroll_worker: Option<&mut ScrollRasterWorker>,
    loopback_bridge: Option<&mut Option<ActiveLoopbackBridge>>,
    pending_async_resolutions: Option<&mut Vec<AsyncHandoffResolutionRequest>>,
) {
    match event {
        DesktopLoopCallbackEvent::ProxyReady => {
            for command in app.drain_host_commands() {
                if let Err(err) = proxy.send_command(command) {
                    eprintln!("Rust-browser initial host bridge command skipped: {err}");
                }
            }
            if let Some(coordinator) = nav_coordinator
                && app.web_engine().current_url() == "about:blank"
                && let Some((active_id, url)) =
                    app.tabs().active_tab().map(|tab| (tab.id, tab.url.clone()))
                && app.can_offload_network_url(&url)
                && matches!(
                    try_dispatch_background_navigation(
                        app,
                        coordinator,
                        active_id,
                        BackgroundNavigationKind::NavigateToUrl,
                        &url,
                        Some(proxy),
                    ),
                    Ok(true)
                )
            {
                sync_shell_from_app(app, shell);
            }
            send_sync_viewport_frame_or_log(app, proxy, scroll_worker.as_deref(), "initial");
        }
        DesktopLoopCallbackEvent::FirstFramePresented => {
            if let Some(callback) = on_boot_ready.take() {
                callback();
            }
        }
        DesktopLoopCallbackEvent::FrameActions(actions) => {
            process_desktop_frame_internal(
                app,
                shell,
                actions,
                Some(proxy),
                nav_coordinator,
                scroll_worker,
                loopback_bridge,
                pending_async_resolutions,
            );
        }
        DesktopLoopCallbackEvent::ViewportResized(viewport) => {
            app.handle_viewport_resize(viewport, SafeAreaInsets::default());
            shell.update_viewport(viewport, SafeAreaInsets::default());
            send_sync_viewport_frame_or_log(app, proxy, scroll_worker.as_deref(), "resized");
        }
        DesktopLoopCallbackEvent::BackgroundWakeup => {
            if let Some(coordinator) = nav_coordinator {
                let _ = coordinator.drain_results(app, shell, Some(proxy));
            }
            sync_shell_from_app(app, shell);
            for command in app.drain_host_commands() {
                if let Err(err) = proxy.send_command(command) {
                    eprintln!("Rust-browser wakeup host bridge command skipped: {err}");
                }
            }
            let waiting_for_human = matches!(
                app.orchestrator().handoff().state(),
                HandoffState::WaitingForHuman { .. }
            );
            if waiting_for_human && app.surface_attachment_state().is_detached() {
                let viewport = app.ui().layout().viewport;
                if let Err(err) = proxy.send_command(UiHostCommand::AttachSurface {
                    viewport,
                    stack: GraphicsStackProfile::UnifiedWgpu30Egui,
                }) {
                    eprintln!("Rust-browser handoff escalation attach skipped: {err}");
                }
            } else if app.surface_attachment_state().is_attached() {
                send_sync_viewport_frame_or_log(app, proxy, scroll_worker.as_deref(), "wakeup");
            }
        }
        DesktopLoopCallbackEvent::ThemeChanged { prefers_dark } => {
            app.set_system_color_scheme(prefers_dark);
            shell.set_system_prefers_dark(Some(prefers_dark));
            sync_shell_from_app(app, shell);
            send_sync_viewport_frame_or_log(app, proxy, scroll_worker.as_deref(), "theme-changed");
        }
        DesktopLoopCallbackEvent::HostEvent(host_event) => {
            handle_host_event(app, shell, host_event, proxy, loopback_bridge);
        }
    }
}

/// Dispatches a single desktop event-loop callback event against a shared [`BrowserAppSession`],
/// reconciling async orchestrator handoff transitions before `BackgroundWakeup` and forwarding
/// any GUI safety-prompt resolutions to `session.async_orchestrator()` strictly after releasing
/// the [`BrowserApp`] mutex to prevent lock-order deadlocks.
pub fn handle_desktop_session_loop_event(
    session: &BrowserAppSession,
    shell: &mut HeadlessUiShell,
    event: DesktopLoopCallbackEvent<'_>,
    proxy: &WgpuHostProxy,
    on_boot_ready: &mut Option<Box<dyn FnOnce()>>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    loopback_bridge: Option<&mut Option<ActiveLoopbackBridge>>,
) {
    handle_desktop_session_loop_event_internal(
        session,
        shell,
        event,
        proxy,
        on_boot_ready,
        nav_coordinator,
        None,
        loopback_bridge,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_desktop_session_loop_event_internal(
    session: &BrowserAppSession,
    shell: &mut HeadlessUiShell,
    event: DesktopLoopCallbackEvent<'_>,
    proxy: &WgpuHostProxy,
    on_boot_ready: &mut Option<Box<dyn FnOnce()>>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    scroll_worker: Option<&mut ScrollRasterWorker>,
    loopback_bridge: Option<&mut Option<ActiveLoopbackBridge>>,
) {
    if matches!(event, DesktopLoopCallbackEvent::BackgroundWakeup) {
        let _ = session.reconcile_from_async_orchestrator();
    }
    let mut pending_async_resolutions = Vec::new();
    if let Ok(mut app) = session.app().lock() {
        handle_desktop_loop_event_internal(
            &mut app,
            shell,
            event,
            proxy,
            on_boot_ready,
            nav_coordinator,
            scroll_worker,
            loopback_bridge,
            Some(&mut pending_async_resolutions),
        );
    }
    if !pending_async_resolutions.is_empty() {
        apply_async_handoff_resolutions(session, &pending_async_resolutions, shell);
    }
}
