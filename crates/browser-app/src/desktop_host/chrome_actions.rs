use browser_core::{
    BookmarkId, ControlMode, DownloadId, HandoffState, HistoryEntryId, TabManager, TabState,
    TrustLevel,
};
use browser_ui::{
    ChromeRenderAction, InputEvent, PreAuthDecisionCommand, PreAuthDecisionWithMessage,
    SafetyPromptActionKind, UiShell, WgpuHostProxy,
};

use crate::BrowserApp;
use crate::desktop_background_nav::{BackgroundNavigationCoordinator, dispatch_select_tab};
use crate::desktop_host_commands::{
    apply_desktop_clear_action_log_export, apply_desktop_clear_browsing_data,
    apply_desktop_clear_history, apply_desktop_export_bookmarks_csv,
    apply_desktop_export_bookmarks_html, apply_desktop_export_encrypted_bundle,
    apply_desktop_export_history_csv, apply_desktop_import_bookmarks_csv,
    apply_desktop_import_bookmarks_html, apply_desktop_import_encrypted_bundle,
    apply_desktop_import_history_csv, apply_desktop_request_control_mode,
    apply_desktop_revoke_all_pre_authorizations, apply_desktop_revoke_pre_authorization,
    apply_desktop_save_action_log_export, apply_desktop_toggle_tab_expanded,
    apply_desktop_viewport_capture_to_media_editor,
};
use crate::desktop_host_sync::{async_handoff_request_for_prompt, record_redacted_desktop_error};
use crate::desktop_host_viewport::{
    handle_desktop_viewport_click, handle_desktop_viewport_text_input,
    handle_desktop_viewport_zoom, handle_desktop_viewport_zoom_reset,
};
use crate::desktop_hotswap::{ActiveLoopbackBridge, detach_to_background};
use crate::live_session::AsyncHandoffResolutionRequest;

use super::desktop_host_raster::apply_coalesced_scroll;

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
        None,
        errors,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_chrome_action_internal(
    app: &mut BrowserApp,
    action: &ChromeRenderAction,
    host_proxy: Option<&WgpuHostProxy>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    loopback_bridge: Option<&mut Option<ActiveLoopbackBridge>>,
    pending_async_resolutions: Option<&mut Vec<AsyncHandoffResolutionRequest>>,
    status_announcements: Option<&mut Vec<String>>,
    errors: &mut Vec<String>,
) -> bool {
    match action {
        ChromeRenderAction::SelectTab(tab_id) => {
            dispatch_select_tab(app, *tab_id, host_proxy, nav_coordinator, errors)
        }
        ChromeRenderAction::ToggleTabExpanded { tab_id, expanded } => {
            apply_desktop_toggle_tab_expanded(app, *tab_id, *expanded, errors)
        }
        ChromeRenderAction::RequestControlMode(mode) => {
            apply_desktop_request_control_mode(app, *mode, status_announcements)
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
        ChromeRenderAction::PauseDownload(_)
        | ChromeRenderAction::ResumeDownload(_)
        | ChromeRenderAction::RetryDownload(_)
        | ChromeRenderAction::OpenDownload(_) => {
            crate::download_controls::apply_desktop_download_action(app, action, errors)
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
            apply_desktop_revoke_pre_authorization(app, grant_id, errors)
        }
        ChromeRenderAction::RevokeAllPreAuthorizations => {
            apply_desktop_revoke_all_pre_authorizations(app, errors)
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
        ChromeRenderAction::ZoomViewport { delta } => handle_desktop_viewport_zoom(app, *delta),
        ChromeRenderAction::ResetViewportZoom => handle_desktop_viewport_zoom_reset(app),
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
        ChromeRenderAction::ClearActionLogExport => apply_desktop_clear_action_log_export(app),
        ChromeRenderAction::SaveActionLogExport => {
            apply_desktop_save_action_log_export(app, errors)
        }
    }
}
