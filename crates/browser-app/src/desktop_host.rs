//! Desktop `egui 0.38` + `wgpu 30` + `winit 0.30` event-loop action dispatcher, shell command
//! drainer, structured redacted error surfacing, and authoritative state synchronization for
//! [`BrowserApp`].

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    BookmarkId, ControlMode, CoreError, DownloadId, ExecutionMode, HandoffState, HistoryEntryId,
    TabManager, TabState, TrustLevel, ViewportSize, redact_sensitive_text,
};
use browser_ui::{
    ChromeRenderAction, DesktopLoopCallbackEvent, FrameSurfaceUpdate, GraphicsStackProfile,
    HeadlessUiShell, InputEvent, PreAuthDecisionCommand, PreAuthDecisionWithMessage,
    SafeAreaInsets, SafetyPromptActionKind, SafetyPromptModel, UiHost, UiHostCommand, UiHostError,
    UiShell, WgpuEguiUiHost, WgpuHostConfig, WgpuHostProxy,
};
use web_engine::WebEngineBackend;

pub use crate::desktop_background_nav::BackgroundNavigationCoordinator;
use crate::desktop_background_nav::{
    BackgroundNavigationKind, dispatch_select_tab, try_dispatch_background_navigation,
};
use crate::desktop_host_commands::drain_live_shell_commands;
pub use crate::desktop_host_sync::sync_shell_from_app;
use crate::desktop_host_sync::{
    apply_async_handoff_resolutions, async_handoff_request_for_prompt, desktop_display_status,
    format_desktop_host_startup_error, format_display_preflight_error, prepare_desktop_live_shell,
    sync_media_editor_reset_state,
};
use crate::desktop_hotswap::{ActiveLoopbackBridge, detach_to_background, handle_host_event};
use crate::live_session::AsyncHandoffResolutionRequest;
use crate::{BrowserApp, BrowserAppSession};

static NEXT_VIEWPORT_FRAME_SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn next_viewport_frame_sequence() -> u64 {
    NEXT_VIEWPORT_FRAME_SEQUENCE.fetch_add(1, Ordering::Relaxed)
}

/// Rasterizes the active page in [`BrowserApp::web_engine`] to tightly packed RGBA8 pixels and
/// presents it directly onto `host` via [`UiHost::present_frame`].
///
/// # Errors
/// Returns [`UiHostError`] if `host` is detached or shut down.
pub fn present_active_page_frame(
    app: &BrowserApp,
    host: &mut WgpuEguiUiHost,
) -> Result<(), UiHostError> {
    let viewport = app.ui().layout().viewport;
    let (width, height, rgba) = app.web_engine().render_viewport_rgba(false);
    let seq = next_viewport_frame_sequence();
    let update =
        FrameSurfaceUpdate::cpu_rgba(viewport, width, height, &rgba, Vec::new(), Some(seq));
    host.present_frame(&update)
}

/// Rasterizes the active page in [`BrowserApp::web_engine`] to tightly packed RGBA8 pixels and
/// forwards it through `proxy` so the main-thread desktop event loop uploads it via
/// [`UiHost::present_frame`].
///
/// # Errors
/// Returns [`UiHostError`] if `proxy` has shut down or payload sizing fails.
pub fn send_active_page_frame(app: &BrowserApp, proxy: &WgpuHostProxy) -> Result<(), UiHostError> {
    let viewport = app.ui().layout().viewport;
    let (width, height, rgba) = app.web_engine().render_viewport_rgba(false);
    let seq = next_viewport_frame_sequence();
    proxy.present_cpu_rgba_frame(viewport, width, height, rgba, Some(seq))
}

/// Drains all pending [`browser_ui::UiHostCommand`] items from `app` through `host`,
/// forwarding any emitted [`browser_ui::UiHostEvent`] back into `app`.
pub fn drain_bridge_commands(app: &mut BrowserApp, host: &mut WgpuEguiUiHost) -> usize {
    let mut applied = 0;
    for command in app.drain_host_commands() {
        match host.apply_command(command) {
            Ok(Some(event)) => {
                app.process_host_event(event);
                applied += 1;
            }
            Ok(None) => {
                applied += 1;
            }
            Err(err) => {
                eprintln!("Rust-browser host bridge command skipped: {err}");
            }
        }
    }
    applied
}

const DESKTOP_NAVIGATION_FAILED_STATUS: &str =
    "Unable to load page. Check your connection or select Reload.";

/// Records a redacted desktop GUI action error in [`BrowserApp::action_log_store`] and returns
/// the user-facing redacted status message for live-region / status-bar announcement.
pub(crate) fn record_redacted_desktop_error(
    app: &mut BrowserApp,
    action_kind: &str,
    raw_error: &str,
) -> String {
    let redacted = redact_sensitive_text(raw_error.trim());
    let summary = format!("Desktop action '{action_kind}' failed: {redacted}");
    record_desktop_error_log_entry(app, action_kind, summary.clone());
    summary
}

fn record_desktop_error_log_entry(app: &mut BrowserApp, action_kind: &str, summary: String) {
    let session_id = app.tabs().session_id().0.clone();
    let active_tab_id = app.tabs().active_tab().map(|tab| tab.id.0);
    let mut entry = BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        action_kind,
        summary,
        ActionSeverity::Error,
        ActionOutcome::Failed,
    )
    .with_session_id(session_id)
    .with_trust_level(TrustLevel::UserDirect)
    .with_error_code("DESKTOP_GUI_ACTION_FAILED")
    .with_tag("desktop_gui");
    if let Some(tab_id) = active_tab_id {
        entry = entry.with_tab_id(tab_id);
    }
    app.record_action_log(entry);
}

pub(crate) fn record_desktop_core_error(
    app: &mut BrowserApp,
    action_kind: &str,
    err: &CoreError,
) -> String {
    if matches!(err, CoreError::NavigationFailed(_)) {
        let redacted = redact_sensitive_text(err.to_string().trim());
        record_desktop_error_log_entry(
            app,
            action_kind,
            format!("{DESKTOP_NAVIGATION_FAILED_STATUS} ({redacted})"),
        );
        DESKTOP_NAVIGATION_FAILED_STATUS.to_owned()
    } else {
        record_redacted_desktop_error(app, action_kind, &err.to_string())
    }
}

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
    );
}

#[allow(clippy::too_many_arguments)]
fn process_desktop_frame_internal(
    app: &mut BrowserApp,
    live_shell: &mut HeadlessUiShell,
    actions: &[ChromeRenderAction],
    host_proxy: Option<&WgpuHostProxy>,
    mut nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    mut loopback_bridge: Option<&mut Option<ActiveLoopbackBridge>>,
    mut pending_async_resolutions: Option<&mut Vec<AsyncHandoffResolutionRequest>>,
) {
    let mut errors: Vec<String> = Vec::new();
    let mut status_announcements: Vec<String> = Vec::new();
    let mut pre_auth_resolved_via_command = false;
    let mut media_edits_reset = false;
    let mut needs_viewport_frame_refresh = false;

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

    for action in actions {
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
        if needs_viewport_frame_refresh
            && app.status_summary().execution_mode == ExecutionMode::Gui
            && let Err(err) = send_active_page_frame(app, proxy)
        {
            errors.push(record_redacted_desktop_error(
                app,
                "desktop.viewport_frame",
                &err.to_string(),
            ));
        }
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
        live_shell.announce_polite_status(last_error.clone());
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
        ChromeRenderAction::ClearHistory => {
            let _removed = app.clear_browsing_history();
            false
        }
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
            let _receipt = app.clear_browsing_data(*scope);
            !scope.is_empty()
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
        ChromeRenderAction::ScrollViewport { delta_x, delta_y } => {
            let before = app.web_engine().scroll_offset();
            let after = app
                .orchestrator_mut()
                .engine_mut()
                .scroll_by(-*delta_x, -*delta_y);
            if after != before {
                app.sync_viewport_accessibility();
                true
            } else {
                false
            }
        }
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
            if let Err(err) = send_active_page_frame(app, proxy) {
                eprintln!("Rust-browser initial viewport frame skipped: {err}");
            }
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
                loopback_bridge,
                pending_async_resolutions,
            );
        }
        DesktopLoopCallbackEvent::ViewportResized(viewport) => {
            app.handle_viewport_resize(viewport, SafeAreaInsets::default());
            shell.update_viewport(viewport, SafeAreaInsets::default());
            if let Err(err) = send_active_page_frame(app, proxy) {
                eprintln!("Rust-browser resized viewport frame skipped: {err}");
            }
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
            } else if app.surface_attachment_state().is_attached()
                && let Err(err) = send_active_page_frame(app, proxy)
            {
                eprintln!("Rust-browser wakeup viewport frame skipped: {err}");
            }
        }
        DesktopLoopCallbackEvent::ThemeChanged { prefers_dark } => {
            app.set_system_color_scheme(prefers_dark);
            shell.set_system_prefers_dark(Some(prefers_dark));
            sync_shell_from_app(app, shell);
            if let Err(err) = send_active_page_frame(app, proxy) {
                eprintln!("Rust-browser theme-changed viewport frame skipped: {err}");
            }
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
            handle_desktop_session_loop_event(
                &session_for_loop,
                shell,
                event,
                proxy,
                &mut on_boot_ready,
                Some(&mut nav_coordinator),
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
pub(crate) use crate::desktop_host_sync::{DesktopDisplayStatus, classify_unix_display_status};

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

    #[cfg(feature = "updater")]
    #[test]
    fn pending_upgrade_marker_persists_until_first_frame_presented_and_rolls_back_on_early_failure()
    {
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
        let target_exe = temp_dir.join("rust-browser-test-bin");
        let backup_exe = temp_dir.join("rust-browser-test-bin.old");
        let marker_path = crate::updater::pending_upgrade_marker_path(&target_exe);
        fs::write(&target_exe, b"new-binary-v2").expect("write new exe");
        fs::write(&backup_exe, b"old-binary-v1").expect("write backup exe");

        let marker = crate::updater::PendingUpgradeMarker {
            new_version: "2.0.0".to_owned(),
            previous_version: "1.0.0".to_owned(),
            boot_attempts: 0,
            migrated_backups: Vec::new(),
        };
        fs::write(
            &marker_path,
            serde_json::to_vec(&marker).expect("serialize pending marker"),
        )
        .expect("write pending marker");

        // Launch 1 begins boot check (increments boot_attempts to 1).
        let status1 =
            crate::updater::begin_upgrade_boot_check(&target_exe).expect("begin boot check 1");
        assert!(matches!(
            status1,
            crate::updater::UpgradeBootStatus::PendingVerification(_)
        ));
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

        let target_for_cb = target_exe.clone();
        let mut on_boot_ready: Option<Box<dyn FnOnce()>> = Some(Box::new(move || {
            let _ = crate::updater::complete_upgrade_boot_check(&target_for_cb);
        }));

        // ProxyReady fires before window/surface init; crash before FirstFramePresented leaves
        // pending-upgrade.json intact so the next launch rolls back automatically.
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

        // Simulate a healthy presentation clearing pending-upgrade.json, then verify rollback
        // behavior separately when no FirstFramePresented occurred.
        let status_if_crashed = crate::updater::begin_upgrade_boot_check(&target_exe)
            .expect("second launch after crash before first frame must roll back");
        assert!(matches!(
            status_if_crashed,
            crate::updater::UpgradeBootStatus::RolledBack { .. }
        ));
        assert_eq!(
            fs::read(&target_exe).expect("read restored exe"),
            b"old-binary-v1"
        );

        // Re-arm a fresh pending marker and verify FirstFramePresented clears it once.
        fs::write(
            &marker_path,
            serde_json::to_vec(&marker).expect("serialize pending marker"),
        )
        .expect("rewrite pending marker");
        assert!(marker_path.exists());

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
