//! Desktop `gui-wgpu` action/command dispatch, redacted error surfacing, and full
//! [`HeadlessUiShell`] synchronization for [`BrowserApp`].
//!
//! Keeps [`crate::BrowserApp`] as the single authoritative owner of tabs, settings, browsing
//! stores, AI Inspector, Dual Tab Context, Action Log, Translation Override, Media Editor, and
//! File Metadata Inspector while synchronizing state onto the live desktop shell without
//! detaching its [`browser_ui::AccessKitBridge`].

use std::fmt;

use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    BookmarkId, ControlMode, DownloadId, ExecutionMode, HandoffState, HistoryEntryId, TabId,
    TabManager, TrustLevel, redact_sensitive_text,
};
use browser_ui::{
    ChromeFocusTarget, ChromeRenderAction, HeadlessUiShell, InputEvent, LivePoliteness,
    PreAuthDecisionCommand, SafetyPromptActionKind, ShellActionCommand, UiCommand, UiShell,
    WgpuEguiUiHost,
};

use crate::BrowserApp;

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
                let redacted = redact_sensitive_text(&err.to_string());
                eprintln!("Rust-browser host bridge command skipped: {redacted}");
            }
        }
    }
    applied
}

/// Processes a single desktop GUI frame's queued [`ShellActionCommand`] items and
/// [`ChromeRenderAction`] events against `app`, then synchronizes authoritative state back onto
/// `live_shell` without detaching its `AccessKitBridge`.
pub fn process_desktop_frame(
    app: &mut BrowserApp,
    live_shell: &mut HeadlessUiShell,
    actions: &[ChromeRenderAction],
) {
    let _ = drain_desktop_shell_commands(app, live_shell);
    for action in actions {
        apply_chrome_action(app, live_shell, action);
    }
    sync_shell_from_app(app, live_shell);
}

/// Records a redacted desktop error in [`BrowserApp::action_log_store`] and surfaces an assertive
/// live-region status announcement on both `app.ui_mut()` and `live_shell` without panicking.
pub fn surface_desktop_error(
    app: &mut BrowserApp,
    live_shell: &mut HeadlessUiShell,
    context: &str,
    err: &dyn fmt::Display,
) -> String {
    let redacted_detail = redact_sensitive_text(&err.to_string());
    let message = format!("{context}: {redacted_detail}");
    let session_id = app.tabs().session_id().0.clone();
    let active_tab_id = app.tabs().active_tab().map(|tab| tab.id);

    let mut entry = BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        "desktop.ui.error",
        message.clone(),
        ActionSeverity::Error,
        ActionOutcome::Failed,
    )
    .with_actor_id("desktop_gui")
    .with_session_id(session_id);
    if let Some(tab_id) = active_tab_id {
        entry = entry.with_tab_id(tab_id.0);
    }
    let _ = app.record_action_log(entry);
    app.ui_mut()
        .announce_status(message.clone(), LivePoliteness::Assertive);
    live_shell.announce_status(message.clone(), LivePoliteness::Assertive);
    message
}

/// Drains all queued [`ShellActionCommand`] variants from `live_shell` in FIFO order and routes
/// each command to its authoritative [`BrowserApp`] handler using [`TrustLevel::UserDirect`].
///
/// Returns the number of commands drained and dispatched.
pub fn drain_desktop_shell_commands(
    app: &mut BrowserApp,
    live_shell: &mut HeadlessUiShell,
) -> usize {
    let queued = live_shell.drain_shell_commands();
    let count = queued.len();

    for cmd in queued {
        match cmd {
            ShellActionCommand::Core(ui_cmd) => {
                apply_core_ui_command(app, live_shell, ui_cmd);
            }
            ShellActionCommand::BrowserControl(control_cmd) => {
                if let Err(err) = app.handle_browser_control_command(control_cmd) {
                    let _ = surface_desktop_error(app, live_shell, "Navigation error", &err);
                }
            }
            ShellActionCommand::PreAuthDecision(decision) => {
                let rationale = match decision {
                    PreAuthDecisionCommand::Deny => "Denied via desktop GUI",
                    _ => "Approved via desktop GUI",
                };
                if let Err(err) =
                    app.resolve_pre_auth_decision(decision, TrustLevel::UserDirect, rationale)
                {
                    let _ = surface_desktop_error(app, live_shell, "Pre-authorization error", &err);
                }
            }
            ShellActionCommand::PreAuthDecisionWithMessage(payload) => {
                let default_rationale = match payload.decision {
                    PreAuthDecisionCommand::Deny => "Denied via desktop GUI",
                    _ => "Approved via desktop GUI",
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
                    let _ = surface_desktop_error(app, live_shell, "Pre-authorization error", &err);
                }
            }
            ShellActionCommand::TabContext(tab_ctx_cmd) => {
                if let Err(err) = app.handle_tab_context_command(tab_ctx_cmd, TrustLevel::UserDirect)
                {
                    let message =
                        surface_desktop_error(app, live_shell, "Dual tab context error", &err);
                    app.ui_mut().tab_context_panel_mut().last_error = Some(message);
                }
            }
            ShellActionCommand::AiInspector(ai_cmd) => {
                let active_tab_id = app.tabs().active_tab().map_or(TabId(0), |tab| tab.id);
                if let Err(err) = app.handle_ai_inspector_command(
                    ai_cmd,
                    active_tab_id,
                    None,
                    TrustLevel::UserDirect,
                ) {
                    let _ = surface_desktop_error(app, live_shell, "AI Inspector error", &err);
                }
            }
            ShellActionCommand::TranslationOverride(translation_cmd) => {
                if let Err(err) =
                    app.handle_translation_override_command(translation_cmd, TrustLevel::UserDirect)
                {
                    let message =
                        surface_desktop_error(app, live_shell, "Translation override error", &err);
                    app.ui_mut().translation_override_mut().last_error = Some(message);
                }
            }
            ShellActionCommand::MultiAgentChatModeration(moderation_cmd) => {
                if let Err(err) =
                    app.handle_chat_moderation_command(moderation_cmd, TrustLevel::UserDirect)
                {
                    let message =
                        surface_desktop_error(app, live_shell, "Chat moderation error", &err);
                    app.ui_mut().ai_inspector_mut().last_moderation_error = Some(message);
                }
            }
            ShellActionCommand::ActionLog(action_log_cmd) => {
                if let Err(err) = app.handle_action_log_command(*action_log_cmd) {
                    let _ = surface_desktop_error(app, live_shell, "Action log error", &err);
                }
            }
            ShellActionCommand::PostCaptureMediaEdit(media_cmd) => {
                if let Err(err) = app.handle_media_editor_command(media_cmd, TrustLevel::UserDirect)
                {
                    let message =
                        surface_desktop_error(app, live_shell, "Media editor error", &err);
                    app.ui_mut().media_editor_mut().validation_error = Some(message);
                }
            }
            ShellActionCommand::FileMetadataInspect(metadata_cmd) => {
                if let Err(err) =
                    app.handle_metadata_inspector_command(metadata_cmd, TrustLevel::UserDirect)
                {
                    let message =
                        surface_desktop_error(app, live_shell, "Metadata inspector error", &err);
                    app.ui_mut().metadata_inspector_mut().last_error = Some(message);
                }
            }
        }
    }

    count
}

fn apply_core_ui_command(
    app: &mut BrowserApp,
    live_shell: &mut HeadlessUiShell,
    command: UiCommand,
) {
    match command {
        UiCommand::SelectTab { tab_id } => {
            if let Err(err) = app.activate_tab(tab_id) {
                let _ = surface_desktop_error(app, live_shell, "Tab activation error", &err);
            }
        }
        UiCommand::ToggleTabExpanded { tab_id, expanded } => {
            if let Err(err) = app.tabs.set_tab_expanded(tab_id, expanded) {
                let _ = surface_desktop_error(app, live_shell, "Tab tree error", &err);
            } else {
                app.ui.sync_tabs(&app.tabs.list_tabs());
            }
        }
        UiCommand::EmergencyStop => {
            let _ = app.handle_input_command(InputEvent::EmergencyStopHotkey);
        }
        UiCommand::ResolveSafetyPrompt { action } => {
            resolve_non_pre_auth_safety_prompt(app, live_shell, action);
        }
        UiCommand::DismissSafetyPrompt => {
            let _ = app.handle_input_command(InputEvent::DismissOverlay);
        }
        UiCommand::FocusUrlBar => {
            app.ui_mut().set_focus(ChromeFocusTarget::UrlBar);
        }
        UiCommand::ActivateViewportNode { .. }
        | UiCommand::PerformViewportAccessibilityAction { .. } => {}
    }
}

/// Translates a [`ChromeRenderAction`] emitted by `egui 0.38` chrome into [`BrowserApp`]
/// state mutations, surfacing any errors as redacted status announcements without panicking.
pub fn apply_chrome_action(
    app: &mut BrowserApp,
    live_shell: &mut HeadlessUiShell,
    action: &ChromeRenderAction,
) {
    match action {
        ChromeRenderAction::SelectTab(tab_id) => {
            if let Err(err) = app.activate_tab(*tab_id) {
                let _ = surface_desktop_error(app, live_shell, "Tab activation error", &err);
            }
        }
        ChromeRenderAction::RequestControlMode(mode) => {
            if *mode == ControlMode::HeadlessGrounding {
                app.hot_swap_mode(ExecutionMode::Headless);
            } else {
                app.orchestrator_mut().switch_control_mode(*mode);
                let handoff_state = app.orchestrator().handoff().state();
                app.ui_mut().sync_handoff(handoff_state);
            }
        }
        ChromeRenderAction::EmergencyStop => {
            let _ = app.handle_input_command(InputEvent::EmergencyStopHotkey);
        }
        ChromeRenderAction::ResolveSafetyPrompt { action, pre_auth } => {
            if let Some(decision) = *pre_auth {
                if app.pending_pre_auth.is_some() {
                    let rationale = if matches!(decision, PreAuthDecisionCommand::Deny) {
                        "denied via desktop GUI"
                    } else {
                        "approved via desktop GUI"
                    };
                    if let Err(err) =
                        app.resolve_pre_auth_decision(decision, TrustLevel::UserDirect, rationale)
                    {
                        let _ =
                            surface_desktop_error(app, live_shell, "Pre-authorization error", &err);
                    }
                }
            } else {
                resolve_non_pre_auth_safety_prompt(app, live_shell, *action);
            }
        }
        ChromeRenderAction::DismissSafetyPrompt => {
            let _ = app.handle_input_command(InputEvent::DismissOverlay);
        }
        ChromeRenderAction::UpdateSettings(settings) => {
            app.update_settings((**settings).clone());
        }
        ChromeRenderAction::RemoveBookmark(id) => {
            if app.remove_bookmark(BookmarkId(*id)).is_none() {
                let _ = surface_desktop_error(
                    app,
                    live_shell,
                    "Bookmark error",
                    &format!("bookmark {id} was not found"),
                );
            }
        }
        ChromeRenderAction::RemoveHistoryEntry(id) => {
            if !app.remove_history_entry(HistoryEntryId(*id)) {
                let _ = surface_desktop_error(
                    app,
                    live_shell,
                    "History error",
                    &format!("history entry {id} was not found"),
                );
            }
        }
        ChromeRenderAction::ClearHistory => {
            let _ = app.clear_browsing_history();
        }
        ChromeRenderAction::RemoveDownload(id) => {
            if app.remove_download(DownloadId(*id)).is_none() {
                let _ = surface_desktop_error(
                    app,
                    live_shell,
                    "Download error",
                    &format!("download {id} was not found"),
                );
            }
        }
    }
}

fn resolve_non_pre_auth_safety_prompt(
    app: &mut BrowserApp,
    live_shell: &mut HeadlessUiShell,
    action: SafetyPromptActionKind,
) {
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
                    let _ = surface_desktop_error(app, live_shell, "Handoff resume error", &err);
                }
            } else {
                app.orchestrator_mut()
                    .switch_control_mode(ControlMode::HumanGui);
            }
            app.reset_emergency_stop();
            app.ui_mut().dismiss_safety_prompt();
            let handoff_state = app.orchestrator().handoff().state();
            app.ui_mut().sync_handoff(handoff_state);
        }
        SafetyPromptActionKind::ResumeAgent => {
            if matches!(
                app.orchestrator().handoff().state(),
                HandoffState::WaitingForHuman { .. }
            ) && let Err(err) = app.orchestrator_mut().resume_from_human(None)
            {
                let _ = surface_desktop_error(app, live_shell, "Handoff resume error", &err);
            }
            app.reset_emergency_stop();
            app.ui_mut().dismiss_safety_prompt();
            let handoff_state = app.orchestrator().handoff().state();
            app.ui_mut().sync_handoff(handoff_state);
        }
        SafetyPromptActionKind::Approve
        | SafetyPromptActionKind::Deny
        | SafetyPromptActionKind::Dismiss => {
            app.ui_mut().dismiss_safety_prompt();
        }
    }
}

/// Synchronizes authoritative [`BrowserApp`] UI state onto the live [`HeadlessUiShell`]
/// owned by the desktop event loop without replacing or detaching its attached `AccessKitBridge`.
pub fn sync_shell_from_app(app: &BrowserApp, shell: &mut HeadlessUiShell) {
    // 1. Tabs, URL bar, navigation state, handoff, notices, and settings
    shell.sync_tabs(&app.tabs().list_tabs());
    shell.set_navigation_state(app.ui().navigation_state());
    shell.sync_handoff(app.orchestrator().handoff().state());
    shell.sync_compatibility_notices(app.ui().compatibility_notices().to_vec());
    shell.update_settings(app.settings().clone());

    if !app.ui().emergency_stop_triggered() && shell.emergency_stop_triggered() {
        shell.reset_emergency_stop();
    }

    // 2. Blocking safety prompt modal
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

    // 3. Browsing drawers (Bookmarks, History, Downloads) preserving user filter queries
    let bookmark_filter = shell.bookmarks().filter_query.clone();
    shell.bookmarks_mut().entries = app.ui().bookmarks().entries.clone();
    shell.bookmarks_mut().set_filter_query(bookmark_filter);

    let history_filter = shell.history().filter_query.clone();
    shell.history_mut().entries = app.ui().history().entries.clone();
    shell.history_mut().set_filter_query(history_filter);

    shell.downloads_mut().items = app.ui().downloads().items.clone();
    let dl_len = shell.downloads().items.len();
    shell.downloads_mut().selected_index =
        shell.downloads().selected_index.filter(|&idx| idx < dl_len);

    // 4. Dual Tab Context panel (preserving live input drafts)
    if let Some(ctx) = app.ui().tab_context_panel().active_context().cloned() {
        shell.sync_tab_context(ctx);
    }
    shell.tab_context_panel_mut().last_error = app.ui().tab_context_panel().last_error.clone();

    // 5. Live AI Inspector & Multi-Agent Chat Moderation (preserving user drafts)
    let src_ai = app.ui().ai_inspector();
    {
        let dst_ai = shell.ai_inspector_mut();
        dst_ai.is_paused = src_ai.is_paused;
        dst_ai.active_agent_id = src_ai.active_agent_id.clone();
        dst_ai.activity_stream = src_ai.activity_stream.clone();
        dst_ai.checkpoints = src_ai.checkpoints.clone();
        dst_ai.silenced_participants = src_ai.silenced_participants.clone();
        dst_ai.last_moderation_error = src_ai.last_moderation_error.clone();
    }
    shell.sync_multi_agent_banned_participants(src_ai.banned_participants.clone());

    // 6. Segmented Action Log viewer
    shell.sync_action_log(app.action_log_store().snapshot());

    // 7. Agent Translation Override (preserving custom language draft)
    shell.sync_agent_translation_override(app.ui().translation_override().active_mode.clone());
    shell.translation_override_mut().last_error =
        app.ui().translation_override().last_error.clone();

    // 8. Post-Capture Media Editor (preserving slider/format drafts when same capture is loaded)
    let src_media = app.ui().media_editor();
    if shell.media_editor().loaded_capture != src_media.loaded_capture {
        if let Some(capture) = src_media.loaded_capture.clone() {
            shell.load_media_capture(capture);
        } else {
            shell.media_editor_mut().loaded_capture = None;
        }
    }
    shell.media_editor_mut().validation_error = src_media.validation_error.clone();
    shell.media_editor_mut().last_export_status = src_media.last_export_status.clone();

    // 9. Universal File Metadata Inspector (preserving file_ref_draft)
    let src_meta = app.ui().metadata_inspector();
    {
        let dst_meta = shell.metadata_inspector_mut();
        dst_meta.active_file = src_meta.active_file.clone();
        dst_meta.recent_files = src_meta.recent_files.clone();
        dst_meta.last_error = src_meta.last_error.clone();
    }

    // 10. Preserve any assertive status/error announcement surfaced on app.ui()
    let app_announcement = app.ui().latest_announcement();
    if app_announcement.politeness == LivePoliteness::Assertive
        && !app_announcement.message.is_empty()
        && shell.latest_announcement().message != app_announcement.message
    {
        shell.announce_status(app_announcement.message.clone(), LivePoliteness::Assertive);
    }
}
