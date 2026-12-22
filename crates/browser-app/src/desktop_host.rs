//! Desktop `egui 0.38` + `wgpu 30` + `winit 0.30` event-loop action dispatcher, shell command
//! drainer, structured redacted error surfacing, and authoritative state synchronization for
//! [`BrowserApp`].

use std::sync::Arc;

use browser_core::{
    BookmarkId, ControlMode, DownloadId, HandoffState, HistoryEntryId, TabManager, TabState,
    TrustLevel, ViewportSize,
};
use browser_ui::{
    ChromeRenderAction, DesktopLoopCallbackEvent, GraphicsStackProfile, HeadlessUiShell,
    InputEvent, PreAuthDecisionCommand, PreAuthDecisionWithMessage, SafeAreaInsets,
    SafetyPromptActionKind, SafetyPromptModel, UiHostCommand, UiShell, WgpuEguiUiHost,
    WgpuHostConfig, WgpuHostProxy,
};
use web_engine::WebEngineBackend;

#[path = "desktop_host_raster.rs"]
mod desktop_host_raster;

pub use crate::desktop_background_nav::BackgroundNavigationCoordinator;
use crate::desktop_background_nav::{
    BackgroundNavigationKind, dispatch_select_tab, try_dispatch_background_navigation,
};
use crate::desktop_host_commands::{
    apply_desktop_clear_browsing_data, apply_desktop_clear_history,
    apply_desktop_export_bookmarks_csv, apply_desktop_export_bookmarks_html,
    apply_desktop_export_encrypted_bundle, apply_desktop_export_history_csv,
    apply_desktop_import_bookmarks_csv, apply_desktop_import_bookmarks_html,
    apply_desktop_import_encrypted_bundle, apply_desktop_import_history_csv,
    apply_desktop_viewport_capture_to_media_editor, drain_live_shell_commands,
};
use crate::desktop_host_sync::{
    apply_async_handoff_resolutions, async_handoff_request_for_prompt, desktop_display_status,
    format_desktop_host_startup_error, format_display_preflight_error, prepare_desktop_live_shell,
    sync_media_editor_reset_state,
};
pub use crate::desktop_host_sync::{drain_bridge_commands, sync_shell_from_app};
pub(crate) use crate::desktop_host_sync::{
    record_desktop_core_error, record_redacted_desktop_error,
};
use crate::desktop_host_viewport::{
    handle_desktop_viewport_click, handle_desktop_viewport_text_input,
};
use crate::desktop_hotswap::{ActiveLoopbackBridge, detach_to_background, handle_host_event};
use crate::live_session::AsyncHandoffResolutionRequest;
use crate::{BrowserApp, BrowserAppSession};
pub use desktop_host_raster::{
    ScrollRasterStats, ScrollRasterWorker, present_active_page_frame,
    present_active_page_frame_with_buffer, send_active_page_frame,
};
use desktop_host_raster::{
    apply_coalesced_scroll, dispatch_viewport_frame_refresh, send_sync_viewport_frame_or_log,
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
fn process_desktop_frame_internal(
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

/// Translates a [`ChromeRenderAction`] emitted by `egui 0.38` chrome into [`BrowserApp`]
/// state mutations without panicking, recording redacted errors on failure.
pub fn apply_chrome_action(app: &mut BrowserApp, action: &ChromeRenderAction) -> Option<String> {
    let mut errors = Vec::new();
    let _ = apply_chrome_action_collecting_errors(app, action, None, None, None, &mut errors);
    errors.pop()
}

pub(crate) fn apply_chrome_action_collecting_errors(
    app: &mut BrowserApp,
    action: &ChromeRenderAction,
    host_proxy: Option<&WgpuHostProxy>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    loopback_bridge: Option<&mut Option<ActiveLoopbackBridge>>,
    errors: &mut Vec<String>,
) -> bool {
    apply_chrome_action_internal(
        app,
        action,
        host_proxy,
        nav_coordinator,
        loopback_bridge,
        None,
        errors,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_chrome_action_internal(
    app: &mut BrowserApp,
    action: &ChromeRenderAction,
    host_proxy: Option<&WgpuHostProxy>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    loopback_bridge: Option<&mut Option<ActiveLoopbackBridge>>,
    pending_async_resolutions: Option<&mut Vec<AsyncHandoffResolutionRequest>>,
    errors: &mut Vec<String>,
) -> bool {
    match action {
        ChromeRenderAction::SelectTab(tab_id) => {
            dispatch_select_tab(app, *tab_id, host_proxy, nav_coordinator, errors)
        }
        ChromeRenderAction::RequestControlMode(mode) => {
            if let HandoffState::WaitingForHuman { reason, .. } =
                app.orchestrator().handoff().state()
            {
                if *mode == ControlMode::HumanGui {
                    app.ui_mut()
                        .open_safety_prompt(SafetyPromptModel::from_handoff_reason(reason));
                }
                let handoff_state = app.orchestrator().handoff().state();
                app.ui_mut().sync_handoff(handoff_state);
                false
            } else {
                // Keep the desktop window and open tabs alive when switching to HeadlessGrounding
                // from the GUI chrome instead of detaching/destroying the OS window.
                app.orchestrator_mut().switch_control_mode(*mode);
                let handoff_state = app.orchestrator().handoff().state();
                app.ui_mut().sync_handoff(handoff_state);
                if *mode == ControlMode::HeadlessGrounding {
                    app.ui_mut().announce_polite_status(
                        "Headless Grounding active — window kept open with all tabs preserved. Select Return to Human Browsing or AI Agent Mode anytime."
                            .to_owned(),
                    );
                    false
                } else {
                    true
                }
            }
        }
        ChromeRenderAction::EmergencyStop => {
            if let Some(coord) = nav_coordinator {
                let _ = coord.cancel_all();
                app.clear_all_tabs_loading();
            }
            let _outcome = app.handle_input_command(InputEvent::EmergencyStopHotkey);
            false
        }
        ChromeRenderAction::ResolveSafetyPrompt { action, pre_auth } => {
            if let Some(decision) = *pre_auth {
                let rationale = if matches!(decision, PreAuthDecisionCommand::Deny) {
                    "denied via desktop GUI"
                } else {
                    "approved via desktop GUI"
                };
                let payload = PreAuthDecisionWithMessage {
                    decision,
                    human_message: None,
                };
                if let Err(err) = app.handle_pre_auth_decision_with_message(
                    payload,
                    TrustLevel::UserDirect,
                    rationale,
                ) {
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.resolve_safety_prompt",
                        &err.to_string(),
                    ));
                }
                if let Some(pending) = pending_async_resolutions
                    && let Some(req) = async_handoff_request_for_prompt(
                        *action,
                        *pre_auth,
                        app.tabs().session_id().0.clone(),
                    )
                {
                    pending.push(req);
                }
            } else {
                match action {
                    SafetyPromptActionKind::TakeManualControl => {
                        if matches!(
                            app.orchestrator().handoff().state(),
                            HandoffState::WaitingForHuman { .. }
                        ) {
                            if let Err(err) = app
                                .orchestrator_mut()
                                .resume_from_human(Some(ControlMode::HumanGui))
                            {
                                errors.push(record_redacted_desktop_error(
                                    app,
                                    "desktop.take_manual_control",
                                    &err.to_string(),
                                ));
                                return false;
                            }
                        } else {
                            app.orchestrator_mut()
                                .switch_control_mode(ControlMode::HumanGui);
                        }
                        if let Some(active_tab) = app.tabs().active_tab()
                            && active_tab.state == TabState::WaitingForHuman
                        {
                            let active_id = active_tab.id;
                            let _ = app.tabs.set_tab_state(active_id, TabState::Ready);
                        }
                        app.reset_emergency_stop();
                        app.ui_mut().dismiss_safety_prompt();
                        let handoff_state = app.orchestrator().handoff().state();
                        app.ui_mut().sync_handoff(handoff_state);
                        let tabs = app.tabs().list_tabs();
                        app.ui_mut().sync_tabs(&tabs);
                        if let Some(pending) = pending_async_resolutions
                            && let Some(req) = async_handoff_request_for_prompt(
                                *action,
                                None,
                                app.tabs().session_id().0.clone(),
                            )
                        {
                            pending.push(req);
                        }
                    }
                    SafetyPromptActionKind::ResumeAgent => {
                        if matches!(
                            app.orchestrator().handoff().state(),
                            HandoffState::WaitingForHuman { .. }
                        ) && let Err(err) = app.orchestrator_mut().resume_from_human(None)
                        {
                            errors.push(record_redacted_desktop_error(
                                app,
                                "desktop.resume_agent",
                                &err.to_string(),
                            ));
                            return false;
                        }
                        if let Some(active_tab) = app.tabs().active_tab()
                            && active_tab.state == TabState::WaitingForHuman
                        {
                            let active_id = active_tab.id;
                            let _ = app.tabs.set_tab_state(active_id, TabState::Ready);
                        }
                        app.reset_emergency_stop();
                        app.ui_mut().dismiss_safety_prompt();
                        let handoff_state = app.orchestrator().handoff().state();
                        app.ui_mut().sync_handoff(handoff_state);
                        let tabs = app.tabs().list_tabs();
                        app.ui_mut().sync_tabs(&tabs);
                        if let Some(pending) = pending_async_resolutions
                            && let Some(req) = async_handoff_request_for_prompt(
                                *action,
                                None,
                                app.tabs().session_id().0.clone(),
                            )
                        {
                            pending.push(req);
                        }
                    }
                    SafetyPromptActionKind::Approve | SafetyPromptActionKind::Deny => {
                        if matches!(
                            app.orchestrator().handoff().state(),
                            HandoffState::WaitingForHuman { .. }
                        ) {
                            let decision = if matches!(action, SafetyPromptActionKind::Deny) {
                                PreAuthDecisionCommand::Deny
                            } else {
                                PreAuthDecisionCommand::AllowOnce
                            };
                            let rationale = if matches!(decision, PreAuthDecisionCommand::Deny) {
                                "denied via desktop GUI"
                            } else {
                                "approved via desktop GUI"
                            };
                            let payload = PreAuthDecisionWithMessage {
                                decision,
                                human_message: None,
                            };
                            if let Err(err) = app.handle_pre_auth_decision_with_message(
                                payload,
                                TrustLevel::UserDirect,
                                rationale,
                            ) {
                                errors.push(record_redacted_desktop_error(
                                    app,
                                    "desktop.resolve_safety_prompt",
                                    &err.to_string(),
                                ));
                            }
                        } else {
                            app.ui_mut().dismiss_safety_prompt();
                        }
                        if let Some(pending) = pending_async_resolutions
                            && let Some(req) = async_handoff_request_for_prompt(
                                *action,
                                None,
                                app.tabs().session_id().0.clone(),
                            )
                        {
                            pending.push(req);
                        }
                    }
                    SafetyPromptActionKind::Dismiss => {
                        app.ui_mut().dismiss_safety_prompt();
                    }
                }
            }
            false
        }
        ChromeRenderAction::DismissSafetyPrompt => {
            let _outcome = app.handle_input_command(InputEvent::DismissOverlay);
            false
        }
        ChromeRenderAction::UpdateSettings(settings) => {
            let mut candidate = app.config().clone();
            settings.apply_to_config(&mut candidate);
            if let Err(err) = candidate.validate() {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.update_settings",
                    &format!("Settings update rejected by security policy ({err})"),
                ));
                return false;
            }
            if let Err(err) = app.update_settings((**settings).clone()) {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.update_settings",
                    &format!(
                        "Could not save settings to config.toml; changes apply to this session only ({err})"
                    ),
                ));
            }
            true
        }
        ChromeRenderAction::ToggleActiveTabBookmark => {
            if let Err(err) = app.toggle_bookmark_for_active_tab("General") {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.toggle_bookmark",
                    &err.to_string(),
                ));
            }
            false
        }
        ChromeRenderAction::RemoveBookmark(id) => {
            if app.remove_bookmark(BookmarkId(*id)).is_none() {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.remove_bookmark",
                    &format!("bookmark {id} was not found"),
                ));
            }
            false
        }
        ChromeRenderAction::RemoveHistoryEntry(id) => {
            if !app.remove_history_entry(HistoryEntryId(*id)) {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.remove_history_entry",
                    &format!("history entry {id} was not found"),
                ));
            }
            false
        }
        ChromeRenderAction::ClearHistory => apply_desktop_clear_history(app, errors),
        ChromeRenderAction::CancelDownload(id) => {
            if let Err(err) = app.cancel_download(DownloadId(*id)) {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.cancel_download",
                    &err.to_string(),
                ));
            }
            false
        }
        ChromeRenderAction::RemoveDownload(id) => {
            if app.remove_download(DownloadId(*id)).is_none() {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.remove_download",
                    &format!("download {id} was not found"),
                ));
            }
            false
        }
        ChromeRenderAction::RevokePreAuthorization(grant_id) => {
            match app.revoke_pre_authorization(grant_id) {
                Ok(true) => {}
                Ok(false) => {
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.revoke_pre_authorization",
                        "pre-authorization grant was not found or already revoked",
                    ));
                }
                Err(err) => {
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.revoke_pre_authorization",
                        &err.to_string(),
                    ));
                }
            }
            false
        }
        ChromeRenderAction::ClearBrowsingData(scope) => {
            apply_desktop_clear_browsing_data(app, *scope, errors)
        }
        ChromeRenderAction::DetachToBackground => {
            detach_to_background(app, host_proxy, loopback_bridge, errors)
        }
        ChromeRenderAction::SelectRecentInspectedFile(idx) => {
            if !app.select_recent_inspected_file(*idx) {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.select_recent_inspected_file",
                    &format!("recent inspected file index {idx} is out of range"),
                ));
            }
            false
        }
        ChromeRenderAction::CaptureViewportToMediaEditor => {
            apply_desktop_viewport_capture_to_media_editor(app, errors)
        }
        ChromeRenderAction::ExportBookmarksHtml => apply_desktop_export_bookmarks_html(app, errors),
        ChromeRenderAction::ImportBookmarksHtml(html) => {
            apply_desktop_import_bookmarks_html(app, html, errors)
        }
        ChromeRenderAction::ExportBookmarksCsv => apply_desktop_export_bookmarks_csv(app, errors),
        ChromeRenderAction::ImportBookmarksCsv(csv_data) => {
            apply_desktop_import_bookmarks_csv(app, csv_data, errors)
        }
        ChromeRenderAction::ExportHistoryCsv => apply_desktop_export_history_csv(app, errors),
        ChromeRenderAction::ImportHistoryCsv(csv_data) => {
            apply_desktop_import_history_csv(app, csv_data, errors)
        }
        ChromeRenderAction::ExportEncryptedBundle {
            passphrase,
            include_bookmarks,
            include_history,
            include_settings,
        } => apply_desktop_export_encrypted_bundle(
            app,
            passphrase,
            *include_bookmarks,
            *include_history,
            *include_settings,
            errors,
        ),
        ChromeRenderAction::ImportEncryptedBundle {
            payload,
            passphrase,
            include_bookmarks,
            include_history,
            include_settings,
        } => apply_desktop_import_encrypted_bundle(
            app,
            payload,
            passphrase,
            *include_bookmarks,
            *include_history,
            *include_settings,
            errors,
        ),
        ChromeRenderAction::ScrollViewport { delta_x, delta_y } => {
            apply_coalesced_scroll(app, *delta_x, *delta_y)
        }
        ChromeRenderAction::ClickViewport { local_x, local_y } => handle_desktop_viewport_click(
            app,
            *local_x,
            *local_y,
            host_proxy,
            nav_coordinator,
            errors,
        ),
        ChromeRenderAction::ViewportTextInput {
            text,
            backspace_count,
        } => handle_desktop_viewport_text_input(app, text, *backspace_count),
    }
}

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
fn handle_desktop_loop_event_internal(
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
fn handle_desktop_session_loop_event_internal(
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

#[cfg(test)]
pub(crate) use crate::desktop_host_sync::{
    DesktopDisplayStatus, classify_unix_display_status, sync_shell_from_app_with_stats,
};

#[cfg(test)]
#[path = "desktop_host_tests.rs"]
mod tests;

#[cfg(test)]
mod boot_check_tests {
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
        let details =
            browser_ui::wgpu_host::format_adapter_unavailable_diagnostic(&candidates, true);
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
}
