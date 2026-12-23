use browser_core::TabManager;
use browser_ui::{ChromeRenderAction, HeadlessUiShell, WgpuHostProxy};

use crate::BrowserApp;
use crate::desktop_background_nav::BackgroundNavigationCoordinator;
use crate::desktop_host_commands::drain_live_shell_commands;
use crate::desktop_host_sync::{
    async_handoff_request_for_prompt, record_redacted_desktop_error, sync_media_editor_reset_state,
    sync_shell_from_app,
};
use crate::desktop_hotswap::ActiveLoopbackBridge;
use crate::live_session::AsyncHandoffResolutionRequest;

use super::chrome_actions::apply_chrome_action_internal;
use super::desktop_host_raster::{
    ScrollRasterWorker, apply_coalesced_scroll, dispatch_viewport_frame_refresh,
};

/// Processes a single rendered desktop chrome frame:
/// 1. Drains all queued [`browser_ui::ShellActionCommand`] variants from `live_shell` into [`BrowserApp`].
/// 2. Applies all emitted [`ChromeRenderAction`] items to [`BrowserApp`] (avoiding duplicate
///    pre-auth resolution when a `PreAuthDecision*` shell command already resolved the prompt).
/// 3. Drains any queued [`browser_ui::UiHostCommand`] items from [`BrowserApp::host_bridge`] and
///    forwards them through `host_proxy` when provided.
/// 4. Synchronizes authoritative [`BrowserApp`] state back onto `live_shell` without detaching
///    its attached `AccessKitBridge`.
/// 5. Publishes any redacted error or polite completion status announcement on `live_shell`.
pub fn process_desktop_frame(
    app: &mut BrowserApp,
    live_shell: &mut HeadlessUiShell,
    actions: &[ChromeRenderAction],
    host_proxy: Option<&WgpuHostProxy>,
) {
    process_desktop_frame_with_coordinator(app, live_shell, actions, host_proxy, None);
}

/// Processes a single rendered desktop chrome frame using an optional
/// [`BackgroundNavigationCoordinator`] so HTTP/HTTPS navigations, history traversals, reloads,
/// and tab switches execute off the `winit` main thread without blocking frame presentation.
pub fn process_desktop_frame_with_coordinator(
    app: &mut BrowserApp,
    live_shell: &mut HeadlessUiShell,
    actions: &[ChromeRenderAction],
    host_proxy: Option<&WgpuHostProxy>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
) {
    process_desktop_frame_internal(
        app,
        live_shell,
        actions,
        host_proxy,
        nav_coordinator,
        None,
        None,
        None,
    );
}

/// Processes a single rendered desktop chrome frame using optional off-thread navigation and
/// strictly single-slot latest-wins scroll rasterization workers.
pub fn process_desktop_frame_with_workers(
    app: &mut BrowserApp,
    live_shell: &mut HeadlessUiShell,
    actions: &[ChromeRenderAction],
    host_proxy: Option<&WgpuHostProxy>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    scroll_worker: Option<&mut ScrollRasterWorker>,
) {
    process_desktop_frame_internal(
        app,
        live_shell,
        actions,
        host_proxy,
        nav_coordinator,
        scroll_worker,
        None,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn process_desktop_frame_internal(
    app: &mut BrowserApp,
    live_shell: &mut HeadlessUiShell,
    actions: &[ChromeRenderAction],
    host_proxy: Option<&WgpuHostProxy>,
    mut nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    scroll_worker: Option<&mut ScrollRasterWorker>,
    mut loopback_bridge: Option<&mut Option<ActiveLoopbackBridge>>,
    mut pending_async_resolutions: Option<&mut Vec<AsyncHandoffResolutionRequest>>,
) {
    let mut errors: Vec<String> = Vec::new();
    let mut status_announcements: Vec<String> = Vec::new();
    let mut pre_auth_resolved_via_command = false;
    let mut media_edits_reset = false;
    let mut needs_viewport_frame_refresh = false;
    let mut needs_scroll_raster = false;

    drain_live_shell_commands(
        app,
        live_shell,
        host_proxy,
        nav_coordinator.as_deref_mut(),
        &mut pre_auth_resolved_via_command,
        &mut media_edits_reset,
        &mut needs_viewport_frame_refresh,
        &mut status_announcements,
        &mut errors,
    );

    let mut pending_scroll_dx = 0.0f32;
    let mut pending_scroll_dy = 0.0f32;
    let mut has_pending_scroll = false;

    for action in actions {
        if let ChromeRenderAction::ScrollViewport { delta_x, delta_y } = action {
            if delta_x.is_finite() {
                pending_scroll_dx += *delta_x;
            }
            if delta_y.is_finite() {
                pending_scroll_dy += *delta_y;
            }
            has_pending_scroll = true;
            continue;
        }
        if has_pending_scroll {
            if apply_coalesced_scroll(app, pending_scroll_dx, pending_scroll_dy) {
                needs_scroll_raster = true;
            }
            pending_scroll_dx = 0.0;
            pending_scroll_dy = 0.0;
            has_pending_scroll = false;
        }
        if pre_auth_resolved_via_command
            && let ChromeRenderAction::ResolveSafetyPrompt { action, pre_auth } = action
        {
            if let Some(pending) = pending_async_resolutions.as_deref_mut()
                && let Some(req) = async_handoff_request_for_prompt(
                    *action,
                    *pre_auth,
                    app.tabs().session_id().0.clone(),
                )
            {
                pending.push(req);
            }
            continue;
        }
        if apply_chrome_action_internal(
            app,
            action,
            host_proxy,
            nav_coordinator.as_deref_mut(),
            loopback_bridge.as_deref_mut(),
            pending_async_resolutions.as_deref_mut(),
            Some(&mut status_announcements),
            &mut errors,
        ) {
            needs_viewport_frame_refresh = true;
        }
    }
    if has_pending_scroll && apply_coalesced_scroll(app, pending_scroll_dx, pending_scroll_dy) {
        needs_scroll_raster = true;
    }

    if let Some(proxy) = host_proxy {
        for command in app.drain_host_commands() {
            if let Err(err) = proxy.send_command(command) {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.host_bridge",
                    &err.to_string(),
                ));
            }
        }
        dispatch_viewport_frame_refresh(
            app,
            proxy,
            needs_viewport_frame_refresh,
            needs_scroll_raster,
            scroll_worker,
            &mut errors,
        );
    }

    sync_shell_from_app(app, live_shell);
    if nav_coordinator
        .as_deref()
        .is_some_and(BackgroundNavigationCoordinator::has_pending_select_tab)
    {
        let mut nav = live_shell.navigation_state();
        nav.is_loading = true;
        live_shell.set_navigation_state(nav);
    }

    if media_edits_reset {
        sync_media_editor_reset_state(app, live_shell);
    }

    if let Some(last_error) = errors.last() {
        live_shell.announce_error_status(last_error.clone());
    } else if let Some(last_status) = status_announcements.last() {
        live_shell.announce_polite_status(last_status.clone());
    }
}
