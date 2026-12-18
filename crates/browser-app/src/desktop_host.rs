//! Desktop `egui 0.38` + `wgpu 30` + `winit 0.30` event-loop action dispatcher, shell command
//! drainer, structured redacted error surfacing, and authoritative state synchronization for
//! [`BrowserApp`].

use std::sync::atomic::{AtomicU64, Ordering};

use agent_mcp::BridgeChannelId;
use browser_core::action_log::{
    ActionActorSegment, ActionLogFileFormat, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    BookmarkId, ControlMode, CoreError, DownloadId, ExecutionMode, GrantDuration, HandoffState,
    HistoryEntryId, PreAuthorizationGrant, TabManager, TabState, TrustLevel, ViewportSize,
    redact_sensitive_text,
};
use browser_ui::{
    AiInspectorCommand, BrowserControlCommand, BrowserDrawerKind, ChromeRenderAction,
    DesktopLoopCallbackEvent, FrameSurfaceUpdate, GraphicsStackProfile, HeadlessUiShell,
    InputEvent, LoopbackControlBridge, PreAuthDecisionCommand, PreAuthGrantSummary, SafeAreaInsets,
    SafetyPromptActionKind, SafetyPromptModel, ShellActionCommand, UiCommand, UiHost,
    UiHostCommand, UiHostError, UiShell, WgpuEguiUiHost, WgpuHostConfig, WgpuHostError,
    WgpuHostProxy,
};
use web_engine::WebEngineBackend;

pub use crate::desktop_background_nav::BackgroundNavigationCoordinator;
use crate::desktop_background_nav::{
    BackgroundNavigationKind, dispatch_select_tab, dispatch_viewport_activation_with_coordinator,
    handle_desktop_browser_control_with_coordinator, try_dispatch_background_navigation,
};
use crate::{ActionLogCommandOutcome, BrowserApp};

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
/// 1. Drains all queued [`ShellActionCommand`] variants from `live_shell` into [`BrowserApp`].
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
    process_desktop_frame_internal(app, live_shell, actions, host_proxy, nav_coordinator, None);
}

fn process_desktop_frame_internal(
    app: &mut BrowserApp,
    live_shell: &mut HeadlessUiShell,
    actions: &[ChromeRenderAction],
    host_proxy: Option<&WgpuHostProxy>,
    mut nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    mut loopback_bridge: Option<&mut Option<LoopbackControlBridge>>,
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
            && matches!(
                action,
                ChromeRenderAction::ResolveSafetyPrompt {
                    pre_auth: Some(_),
                    ..
                }
            )
        {
            continue;
        }
        if apply_chrome_action_collecting_errors(
            app,
            action,
            host_proxy,
            nav_coordinator.as_deref_mut(),
            loopback_bridge.as_deref_mut(),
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

/// Drains all queued [`ShellActionCommand`] variants from `live_shell` and dispatches them to
/// authoritative [`BrowserApp`] handlers with [`TrustLevel::UserDirect`].
#[allow(clippy::too_many_arguments)]
fn drain_live_shell_commands(
    app: &mut BrowserApp,
    live_shell: &mut HeadlessUiShell,
    host_proxy: Option<&WgpuHostProxy>,
    mut nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    pre_auth_resolved: &mut bool,
    media_edits_reset: &mut bool,
    needs_viewport_frame_refresh: &mut bool,
    status_announcements: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    for command in live_shell.drain_shell_commands() {
        match command {
            ShellActionCommand::Core(ui_cmd) => {
                if dispatch_core_ui_command(
                    app,
                    ui_cmd,
                    host_proxy,
                    nav_coordinator.as_deref_mut(),
                    errors,
                ) {
                    *needs_viewport_frame_refresh = true;
                }
            }
            ShellActionCommand::BrowserControl(control_cmd) => {
                if let Some(coord) = nav_coordinator.as_deref_mut()
                    && handle_desktop_browser_control_with_coordinator(
                        app,
                        control_cmd.clone(),
                        host_proxy,
                        coord,
                        needs_viewport_frame_refresh,
                        errors,
                    )
                {
                    continue;
                }
                let refreshes_page = matches!(
                    control_cmd,
                    BrowserControlCommand::NavigateToUrl { .. }
                        | BrowserControlCommand::NavigateBack
                        | BrowserControlCommand::NavigateForward
                        | BrowserControlCommand::ReloadPage
                        | BrowserControlCommand::NewTab
                        | BrowserControlCommand::CloseTab(_)
                );
                if let Err(err) = app.handle_browser_control_command(control_cmd) {
                    if refreshes_page && matches!(err, CoreError::NavigationFailed(_)) {
                        *needs_viewport_frame_refresh = true;
                    }
                    errors.push(record_desktop_core_error(
                        app,
                        "desktop.browser_control",
                        &err,
                    ));
                } else if refreshes_page {
                    *needs_viewport_frame_refresh = true;
                }
            }
            ShellActionCommand::PreAuthDecision(decision) => {
                *pre_auth_resolved = true;
                let rationale = if matches!(decision, PreAuthDecisionCommand::Deny) {
                    "denied via desktop GUI"
                } else {
                    "approved via desktop GUI"
                };
                if let Err(err) =
                    app.resolve_pre_auth_decision(decision, TrustLevel::UserDirect, rationale)
                {
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.pre_auth_decision",
                        &err.to_string(),
                    ));
                }
            }
            ShellActionCommand::PreAuthDecisionWithMessage(payload) => {
                *pre_auth_resolved = true;
                let default_rationale = match payload.decision {
                    PreAuthDecisionCommand::Deny => "denied via desktop GUI",
                    _ => "approved via desktop GUI",
                };
                let rationale = payload
                    .human_message
                    .as_deref()
                    .filter(|msg| !msg.trim().is_empty())
                    .unwrap_or(default_rationale)
                    .to_owned();
                if let Err(err) = app.handle_pre_auth_decision_with_message(
                    payload,
                    TrustLevel::UserDirect,
                    &rationale,
                ) {
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.pre_auth_decision_with_message",
                        &err.to_string(),
                    ));
                }
            }
            ShellActionCommand::TabContext(tab_ctx_cmd) => {
                if let Err(err) =
                    app.handle_tab_context_command(tab_ctx_cmd, TrustLevel::UserDirect)
                {
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.tab_context",
                        &err.to_string(),
                    ));
                }
            }
            ShellActionCommand::AiInspector(inspector_cmd) => {
                let Some(active_tab_id) = app.tabs().active_tab().map(|tab| tab.id) else {
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.ai_inspector",
                        "no active tab available for AI Inspector command",
                    ));
                    continue;
                };
                if let Some(selected) = live_shell.ai_inspector().selected_bridge_channel.clone() {
                    app.ui_mut()
                        .ai_inspector_mut()
                        .set_selected_bridge_channel(Some(selected));
                }
                let entry_channel =
                    if let AiInspectorCommand::RedactEntry { entry_id } = &inspector_cmd {
                        live_shell
                            .ai_inspector()
                            .activity_stream
                            .iter()
                            .chain(app.ui().ai_inspector().activity_stream.iter())
                            .find(|entry| entry.entry_id == *entry_id)
                            .and_then(|entry| entry.bridge_channel.as_deref())
                            .map(str::trim)
                            .filter(|ch| !ch.is_empty())
                            .map(str::to_owned)
                    } else {
                        None
                    };
                let resolved_channel = entry_channel
                    .or_else(|| {
                        live_shell
                            .ai_inspector()
                            .active_bridge_channel()
                            .map(str::to_owned)
                    })
                    .or_else(|| {
                        app.ui()
                            .ai_inspector()
                            .active_bridge_channel()
                            .map(str::to_owned)
                    })
                    .map(BridgeChannelId::new);
                if let Err(err) = app.handle_ai_inspector_command(
                    inspector_cmd,
                    active_tab_id,
                    resolved_channel.as_ref(),
                    TrustLevel::UserDirect,
                ) {
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.ai_inspector",
                        &err.to_string(),
                    ));
                }
            }
            ShellActionCommand::TranslationOverride(translation_cmd) => {
                if let Err(err) =
                    app.handle_translation_override_command(translation_cmd, TrustLevel::UserDirect)
                {
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.translation_override",
                        &err.to_string(),
                    ));
                }
            }
            ShellActionCommand::MultiAgentChatModeration(moderation_cmd) => {
                if let Err(err) =
                    app.handle_chat_moderation_command(moderation_cmd, TrustLevel::UserDirect)
                {
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.multi_agent_chat_moderation",
                        &err.to_string(),
                    ));
                }
            }
            ShellActionCommand::ActionLog(action_log_cmd) => {
                match app.handle_action_log_command(*action_log_cmd) {
                    Ok(ActionLogCommandOutcome::Exported { format, payload }) => {
                        let byte_len = payload.len();
                        let format_label = match format {
                            ActionLogFileFormat::Json => "JSON",
                            ActionLogFileFormat::Ndjson => "NDJSON",
                        };
                        app.ui_mut()
                            .action_log_viewer_mut()
                            .record_export(format, payload);
                        status_announcements.push(format!(
                            "Exported redacted action log as {format_label} ({byte_len} bytes)"
                        ));
                    }
                    Ok(_) => {}
                    Err(err) => {
                        errors.push(record_redacted_desktop_error(
                            app,
                            "desktop.action_log",
                            &err.to_string(),
                        ));
                    }
                }
            }
            ShellActionCommand::PostCaptureMediaEdit(media_cmd) => {
                let is_reset = matches!(
                    media_cmd,
                    browser_ui::PostCaptureMediaEditCommand::ResetEdits { .. }
                );
                match app.handle_media_editor_command(media_cmd, TrustLevel::UserDirect) {
                    Ok(_) => {
                        if is_reset {
                            *media_edits_reset = true;
                        }
                    }
                    Err(err) => {
                        errors.push(record_redacted_desktop_error(
                            app,
                            "desktop.media_editor",
                            &err.to_string(),
                        ));
                    }
                }
            }
            ShellActionCommand::FileMetadataInspect(metadata_cmd) => {
                if let Err(err) =
                    app.handle_metadata_inspector_command(metadata_cmd, TrustLevel::UserDirect)
                {
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.metadata_inspector",
                        &err.to_string(),
                    ));
                }
            }
        }
    }
}

fn dispatch_core_ui_command(
    app: &mut BrowserApp,
    command: UiCommand,
    host_proxy: Option<&WgpuHostProxy>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    errors: &mut Vec<String>,
) -> bool {
    match command {
        UiCommand::EmergencyStop => {
            if let Some(coord) = nav_coordinator {
                let _ = coord.cancel_all();
                app.clear_all_tabs_loading();
            }
            let _outcome = app.handle_input_command(InputEvent::EmergencyStopHotkey);
            false
        }
        UiCommand::SelectTab { tab_id } => {
            dispatch_select_tab(app, tab_id, host_proxy, nav_coordinator, errors)
        }
        UiCommand::ToggleTabExpanded { tab_id, expanded } => {
            if let Err(err) = app.tabs.set_tab_expanded(tab_id, expanded) {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.toggle_tab_expanded",
                    &err.to_string(),
                ));
            } else {
                let tabs = app.tabs().list_tabs();
                app.ui_mut().sync_tabs(&tabs);
            }
            false
        }
        UiCommand::ResolveSafetyPrompt { action } => apply_chrome_action_collecting_errors(
            app,
            &ChromeRenderAction::ResolveSafetyPrompt {
                action,
                pre_auth: None,
            },
            host_proxy,
            nav_coordinator,
            None,
            errors,
        ),
        UiCommand::DismissSafetyPrompt => {
            let _outcome = app.handle_input_command(InputEvent::DismissOverlay);
            false
        }
        UiCommand::ActivateViewportNode { node_id } => {
            if let Some(coord) = nav_coordinator {
                let outcome = app.activate_viewport_node_deferring_navigation(node_id);
                dispatch_viewport_activation_with_coordinator(
                    app, outcome, host_proxy, coord, errors,
                )
            } else {
                let _ = app.execute_viewport_node_activation(node_id);
                true
            }
        }
        UiCommand::PerformViewportAccessibilityAction { node_id, action } => {
            if let Some(coord) = nav_coordinator {
                let outcome =
                    app.perform_viewport_accessibility_action_deferring_navigation(node_id, action);
                dispatch_viewport_activation_with_coordinator(
                    app, outcome, host_proxy, coord, errors,
                )
            } else {
                let _ = app.execute_viewport_accessibility_action(node_id, action);
                true
            }
        }
        UiCommand::FocusUrlBar => false,
    }
}

/// Translates a [`ChromeRenderAction`] emitted by `egui 0.38` chrome into [`BrowserApp`]
/// state mutations without panicking, recording redacted errors on failure.
pub fn apply_chrome_action(app: &mut BrowserApp, action: &ChromeRenderAction) -> Option<String> {
    let mut errors = Vec::new();
    let _ = apply_chrome_action_collecting_errors(app, action, None, None, None, &mut errors);
    errors.pop()
}

fn apply_chrome_action_collecting_errors(
    app: &mut BrowserApp,
    action: &ChromeRenderAction,
    host_proxy: Option<&WgpuHostProxy>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    loopback_bridge: Option<&mut Option<LoopbackControlBridge>>,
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
                if let Err(err) =
                    app.resolve_pre_auth_decision(decision, TrustLevel::UserDirect, rationale)
                {
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.resolve_safety_prompt",
                        &err.to_string(),
                    ));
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
                    }
                    SafetyPromptActionKind::Approve
                    | SafetyPromptActionKind::Deny
                    | SafetyPromptActionKind::Dismiss => {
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
            if let HandoffState::WaitingForHuman { reason, .. } =
                app.orchestrator().handoff().state()
            {
                app.ui_mut()
                    .open_safety_prompt(SafetyPromptModel::from_handoff_reason(reason));
                let handoff_state = app.orchestrator().handoff().state();
                app.ui_mut().sync_handoff(handoff_state);
                return false;
            }
            app.orchestrator_mut()
                .switch_control_mode(ControlMode::HeadlessGrounding);
            let handoff_state = app.orchestrator().handoff().state();
            app.ui_mut().sync_handoff(handoff_state);
            if let Some(proxy) = host_proxy {
                if let Some(bridge_slot) = loopback_bridge
                    && bridge_slot.is_none()
                {
                    match LoopbackControlBridge::bind_ephemeral(
                        proxy.clone(),
                        app.ui().layout().viewport,
                        GraphicsStackProfile::UnifiedWgpu30Egui,
                    ) {
                        Ok(bridge) => {
                            let addr = bridge.local_addr();
                            eprintln!(
                                "Rust-browser detached to background mode. Local recovery bridge listening on {addr} (send ATTACH to re-open window or SHUTDOWN to exit)."
                            );
                            *bridge_slot = Some(bridge);
                        }
                        Err(err) => {
                            errors.push(record_redacted_desktop_error(
                                app,
                                "desktop.detach_background_bridge",
                                &err.to_string(),
                            ));
                            return false;
                        }
                    }
                }
                if let Err(err) = proxy.send_command(UiHostCommand::DetachSurface) {
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.detach_to_background",
                        &err.to_string(),
                    ));
                }
            }
            false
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

fn handoff_switch_matches_state(shell: &HeadlessUiShell, state: HandoffState) -> bool {
    let sw = shell.handoff_switch();
    match state {
        HandoffState::Active { mode } => !sw.waiting_for_human && sw.active_mode == mode,
        HandoffState::WaitingForHuman {
            reason,
            previous_mode,
            token_emissions_suspended,
        } => {
            sw.waiting_for_human
                && sw.waiting_reason == Some(reason)
                && sw.active_mode == previous_mode
                && sw.zero_token_sleep_active == token_emissions_suspended
        }
    }
}

fn sync_media_editor_reset_state(app: &BrowserApp, shell: &mut HeadlessUiShell) {
    let src = app.ui().media_editor();
    let dst = shell.media_editor_mut();
    dst.zoom_factor = src.zoom_factor;
    dst.focal_anchor = src.focal_anchor;
    dst.target_width = src.target_width;
    dst.target_height = src.target_height;
    dst.resize_mode = src.resize_mode;
    dst.target_fps = src.target_fps;
    dst.export_format = src.export_format;
}

/// Synchronizes authoritative [`BrowserApp`] UI state onto the live [`HeadlessUiShell`]
/// owned by the desktop event loop without replacing its attached `AccessKitBridge`.
pub fn sync_shell_from_app(app: &BrowserApp, shell: &mut HeadlessUiShell) {
    // 1. Tabs, URL bar, and navigation state
    shell.sync_tabs(&app.tabs().list_tabs());
    shell.set_navigation_state(app.ui().navigation_state());

    // 2. Handoff state (only emit handoff announcement when state actually changed)
    let handoff_state = app.orchestrator().handoff().state();
    if !handoff_switch_matches_state(shell, handoff_state) {
        shell.sync_handoff(handoff_state);
    }

    // 3. Compatibility notices, settings, and OS theme preference
    shell.sync_compatibility_notices(app.ui().compatibility_notices().to_vec());
    if shell.settings() != app.settings() {
        shell.update_settings(app.settings().clone());
    }
    if shell.system_prefers_dark() != app.ui().system_prefers_dark() {
        shell.set_system_prefers_dark(app.ui().system_prefers_dark());
    }

    // 4. Emergency stop, safety prompt, active drawer, tab sidebar, and focus state
    let app_emergency_stop = app.ui().emergency_stop_triggered();
    if shell.emergency_stop_triggered() != app_emergency_stop {
        shell.set_emergency_stop_triggered(app_emergency_stop);
    }
    match app.ui().active_safety_prompt().cloned() {
        Some(prompt) => {
            if shell.active_safety_prompt() != Some(&prompt) {
                shell.open_safety_prompt(prompt);
            }
        }
        None => {
            if shell.active_safety_prompt().is_some() {
                shell.dismiss_safety_prompt();
            }
        }
    }
    if shell.is_tab_sidebar_collapsed() != app.ui().is_tab_sidebar_collapsed() {
        shell.set_tab_sidebar_collapsed(app.ui().is_tab_sidebar_collapsed());
    }
    if let Some(drawer) = app.ui().active_drawer()
        && shell.active_drawer() != Some(drawer)
    {
        shell.open_drawer(drawer);
    }
    let app_focus_target = app.ui().focus_state().active_target;
    if shell.focus_state().active_target != app_focus_target {
        shell.set_focus(app_focus_target);
    }

    // 5. Browsing drawers: Bookmarks, History, Downloads (preserve active filter queries)
    let bm_filter = shell.bookmarks().filter_query.clone();
    shell.bookmarks_mut().entries = app.ui().bookmarks().entries.clone();
    shell.bookmarks_mut().set_filter_query(bm_filter);

    let hist_filter = shell.history().filter_query.clone();
    shell.history_mut().entries = app.ui().history().entries.clone();
    shell.history_mut().set_filter_query(hist_filter);

    let dl_entries = app.ui().downloads().items.clone();
    let dl_model = shell.downloads_mut();
    dl_model.items = dl_entries;
    let dl_len = dl_model.items.len();
    dl_model.selected_index = dl_model.selected_index.filter(|&idx| idx < dl_len);

    // 5b. Active pre-authorization grants for Settings drawer
    if let Ok(grants) = app.orchestrator().pre_authorization_store().list_grants() {
        let summaries = grants
            .into_iter()
            .filter(PreAuthorizationGrant::is_active)
            .map(summarize_pre_auth_grant)
            .collect();
        shell.sync_pre_auth_grants(summaries);
    }

    // 6. Dual Tab Context panel (preserve user input drafts)
    let app_tab_ctx = app.ui().tab_context_panel();
    shell
        .tab_context_panel_mut()
        .set_active_tab(app_tab_ctx.active_tab_id);
    if let Some(ctx) = app_tab_ctx.active_context().cloned() {
        shell.sync_tab_context(ctx);
    }
    shell.tab_context_panel_mut().last_error = app_tab_ctx.last_error.clone();

    // 7. Live AI Inspector & Multi-Agent Chat Moderation (preserve user input drafts)
    let app_ai = app.ui().ai_inspector();
    {
        let dst = shell.ai_inspector_mut();
        dst.is_paused = app_ai.is_paused;
        dst.active_agent_id = app_ai.active_agent_id.clone();
        if dst.selected_bridge_channel.is_none() {
            dst.selected_bridge_channel = app_ai.selected_bridge_channel.clone();
        }
        dst.activity_stream = app_ai.activity_stream.clone();
        dst.checkpoints = app_ai.checkpoints.clone();
        dst.silenced_participants = app_ai.silenced_participants.clone();
        dst.last_moderation_error = app_ai.last_moderation_error.clone();
    }
    shell.sync_multi_agent_banned_participants(app_ai.banned_participants.clone());

    // 8. Segmented Action Log viewer (preserve active filter/search/selection)
    if shell.active_drawer() == Some(BrowserDrawerKind::ActionLog) {
        let synced_revision = shell.action_log_viewer().synced_revision();
        if let Some((revision, entries)) =
            app.action_log_store().snapshot_if_changed(synced_revision)
        {
            shell
                .action_log_viewer_mut()
                .sync_entries_with_revision(revision, entries);
        }
    }
    {
        let app_log = app.ui().action_log_viewer();
        let dst_log = shell.action_log_viewer_mut();
        if app_log.export_revision() != dst_log.export_revision() {
            dst_log.sync_export_from(app_log);
        }
    }

    // 9. Agent Translation Override (preserve custom_language_draft)
    let app_trans = app.ui().translation_override();
    shell.sync_agent_translation_override(app_trans.active_mode.clone());
    shell.translation_override_mut().last_error = app_trans.last_error.clone();

    // 10. Post-Capture Media Editor (preserve in-progress slider/dimension edits unless capture changed)
    let app_media = app.ui().media_editor();
    let capture_changed = shell.media_editor().loaded_capture != app_media.loaded_capture;
    if capture_changed {
        if let Some(capture) = app_media.loaded_capture.clone() {
            shell.load_media_capture(capture);
        } else {
            shell.media_editor_mut().loaded_capture = None;
        }
    }
    shell.media_editor_mut().validation_error = app_media.validation_error.clone();
    shell.media_editor_mut().last_export_status = app_media.last_export_status.clone();

    // 11. Universal File Metadata Inspector (preserve file_ref_draft)
    let app_meta = app.ui().metadata_inspector();
    {
        let dst = shell.metadata_inspector_mut();
        dst.active_file = app_meta.active_file.clone();
        dst.recent_files = app_meta.recent_files.clone();
        dst.last_error = app_meta.last_error.clone();
    }

    // 12. Projected web viewport accessibility subtree
    if let Some(subtree) = app.ui().viewport_accessibility().cloned()
        && shell.viewport_accessibility() != Some(&subtree)
    {
        shell.mount_viewport_accessibility(subtree);
    }
}

fn summarize_pre_auth_grant(grant: PreAuthorizationGrant) -> PreAuthGrantSummary {
    let duration_label = match &grant.duration {
        GrantDuration::AllowOnce => "Once".to_owned(),
        GrantDuration::AllowTimes { remaining } => format!("{remaining} remaining"),
        GrantDuration::AllowForSession { .. } => "Session".to_owned(),
        GrantDuration::AllowPermanently => "Permanent".to_owned(),
    };
    PreAuthGrantSummary {
        grant_id: grant.grant_id,
        origin: grant.scope.origin,
        action_kind: grant.scope.action_kind,
        duration_label,
        max_risk_label: grant.max_risk_level.to_string(),
    }
}

/// Classification of the desktop display environment for the compiled `gui-wgpu` backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
pub(crate) enum DesktopDisplayStatus {
    /// A supported desktop display server is available (X11/XWayland on Linux/BSD, or native
    /// windowing on macOS/Windows).
    Available,
    /// Only `WAYLAND_DISPLAY` is set while `DISPLAY` is unset or empty; this build compiles
    /// `winit` with X11 only to preserve the zero-`cc` Pure-Rust policy.
    WaylandOnlyUnsupported,
    /// Neither `DISPLAY` nor `WAYLAND_DISPLAY` is set to a non-empty value.
    Unavailable,
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn is_non_empty_display_var(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|v| v.to_str().map_or(!v.is_empty(), |s| !s.trim().is_empty()))
}

/// Classifies Linux/BSD display-server availability from `DISPLAY` and `WAYLAND_DISPLAY`.
///
/// Non-empty `DISPLAY` is checked first so both native X11 and XWayland sessions (where both
/// `DISPLAY` and `WAYLAND_DISPLAY` are set) resolve to [`DesktopDisplayStatus::Available`].
#[cfg(any(all(unix, not(target_os = "macos")), test))]
pub(crate) fn classify_unix_display_status(
    display: Option<&std::ffi::OsStr>,
    wayland_display: Option<&std::ffi::OsStr>,
) -> DesktopDisplayStatus {
    if is_non_empty_display_var(display) {
        DesktopDisplayStatus::Available
    } else if is_non_empty_display_var(wayland_display) {
        DesktopDisplayStatus::WaylandOnlyUnsupported
    } else {
        DesktopDisplayStatus::Unavailable
    }
}

/// Formats a plain-language display-server preflight error message when the compiled `gui-wgpu`
/// backend cannot open a desktop window, or `None` when a supported display server is available.
#[must_use]
pub(crate) fn format_display_preflight_error(status: DesktopDisplayStatus) -> Option<&'static str> {
    match status {
        DesktopDisplayStatus::Available => None,
        DesktopDisplayStatus::WaylandOnlyUnsupported => Some(
            "Rust-browser desktop GUI could not open a window: only a Wayland display was detected (WAYLAND_DISPLAY is set, but DISPLAY is unset or empty).\n\
             This build requires an X11 or XWayland display server to preserve the 100% Pure-Rust policy. Enable XWayland (so DISPLAY is set), or run without a GUI window using --headless, --mcp-http <ADDR>, --remote-debugging-port <PORT>, or --dry-run.",
        ),
        DesktopDisplayStatus::Unavailable => Some(
            "Rust-browser desktop GUI could not open a window: no X11 desktop display server was detected (DISPLAY is unset or empty).\n\
             Start inside an X11 or XWayland graphical session, or run without a GUI window using --headless, --mcp-http <ADDR>, --remote-debugging-port <PORT>, or --dry-run.",
        ),
    }
}

/// Inspects the current desktop environment to determine whether a supported display server is
/// available for the compiled `gui-wgpu` backend.
fn desktop_display_status() -> DesktopDisplayStatus {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let display = std::env::var_os("DISPLAY");
        let wayland_display = std::env::var_os("WAYLAND_DISPLAY");
        classify_unix_display_status(display.as_deref(), wayland_display.as_deref())
    }
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    {
        DesktopDisplayStatus::Available
    }
}

/// Mounts the initial web viewport accessibility subtree on `app`, clones the UI shell, and
/// synchronizes authoritative [`BrowserApp`] state onto the live desktop shell.
pub(crate) fn prepare_desktop_live_shell(app: &mut BrowserApp) -> HeadlessUiShell {
    app.sync_viewport_accessibility();
    let mut live_shell = app.ui().clone();
    sync_shell_from_app(app, &mut live_shell);
    live_shell
}

/// Dispatches a single desktop event-loop callback event and invokes `on_boot_ready` once
/// when [`DesktopLoopCallbackEvent::ProxyReady`] signals that the desktop window host is ready.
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
    );
}

fn handle_desktop_loop_event_internal(
    app: &mut BrowserApp,
    shell: &mut HeadlessUiShell,
    event: DesktopLoopCallbackEvent<'_>,
    proxy: &WgpuHostProxy,
    on_boot_ready: &mut Option<Box<dyn FnOnce()>>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    loopback_bridge: Option<&mut Option<LoopbackControlBridge>>,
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
        }
        DesktopLoopCallbackEvent::ThemeChanged { prefers_dark } => {
            app.set_system_color_scheme(prefers_dark);
            shell.set_system_prefers_dark(Some(prefers_dark));
            sync_shell_from_app(app, shell);
            if let Err(err) = send_active_page_frame(app, proxy) {
                eprintln!("Rust-browser theme-changed viewport frame skipped: {err}");
            }
        }
    }
}

/// Formats a plain-language startup error message for [`run_desktop_gui`] when the desktop
/// `winit`/`wgpu` host exits with a [`WgpuHostError`].
pub(crate) fn format_desktop_host_startup_error(err: &WgpuHostError) -> String {
    match err {
        WgpuHostError::AdapterUnavailable(details) => format!(
            "Rust-browser desktop GUI could not open a window because no compatible GPU adapter was found.\n{details}"
        ),
        other => format!(
            "Rust-browser desktop GUI host exited without window: {other}\n\
             Pass --headless for Headless Grounding mode or --dry-run to validate startup."
        ),
    }
}

/// Initializes the persistent main-thread [`WgpuEguiUiHost`], drains initial host bridge
/// commands, and launches the desktop `winit` event loop when not in dry-run mode and a
/// display server is available.
///
/// When `on_boot_ready` is provided, it is invoked at most once after the event loop reaches
/// [`DesktopLoopCallbackEvent::ProxyReady`]. It is never invoked in `dry_run` mode or when
/// no display server is available.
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
    let mut loopback_bridge: Option<LoopbackControlBridge> = None;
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
    fn handle_desktop_loop_event_invokes_boot_ready_once_on_proxy_ready() {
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

        // Non-ProxyReady events must not trigger boot completion.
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
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // First ProxyReady invokes callback once; subsequent ProxyReady is a no-op.
        handle_desktop_loop_event(
            &mut app,
            &mut shell,
            DesktopLoopCallbackEvent::ProxyReady,
            &proxy,
            &mut on_boot_ready,
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        handle_desktop_loop_event(
            &mut app,
            &mut shell,
            DesktopLoopCallbackEvent::ProxyReady,
            &proxy,
            &mut on_boot_ready,
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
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
}
