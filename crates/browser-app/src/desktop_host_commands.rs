//! Shell action command draining and core UI command dispatch for the desktop host.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use agent_mcp::{BridgeChannelId, ParticipantRole};
use browser_core::action_log::ActionLogFileFormat;
use browser_core::path_guard::{ensure_safe_output_dir, open_private_output_file};
use browser_core::{
    ClearBrowsingDataScope, ControlMode, CoreError, HandoffState, TabId, TabManager, TrustLevel,
    redact_sensitive_text,
};
use browser_migrator::ExportSelection;
use browser_ui::{
    AiInspectorCommand, BrowserControlCommand, ChromeRenderAction, HeadlessUiShell, InputEvent,
    InspectedParticipantSummary, PreAuthDecisionCommand, PreAuthDecisionWithMessage,
    SafetyPromptModel, ShellActionCommand, UiCommand, UiShell, WgpuHostProxy,
};

use crate::desktop_background_nav::{
    BackgroundNavigationCoordinator, dispatch_select_tab,
    dispatch_viewport_activation_with_coordinator, handle_desktop_browser_control_with_coordinator,
};
use crate::desktop_host::{
    apply_chrome_action_collecting_errors, record_desktop_core_error, record_redacted_desktop_error,
};
use crate::{ActionLogCommandOutcome, BrowserApp, ChatModerationOutcome};

/// Drains all queued [`ShellActionCommand`] variants from `live_shell` and dispatches them to
/// authoritative [`BrowserApp`] handlers with [`TrustLevel::UserDirect`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn drain_live_shell_commands(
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
                    status_announcements,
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
                        | BrowserControlCommand::UpdateFindQuery { .. }
                        | BrowserControlCommand::FindNextMatch
                        | BrowserControlCommand::FindPreviousMatch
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
                let triggers_viewport_refresh = matches!(
                    inspector_cmd,
                    AiInspectorCommand::RollbackAgentSteps { .. }
                        | AiInspectorCommand::RestoreCheckpoint { .. }
                );
                match app.handle_ai_inspector_command(
                    inspector_cmd,
                    active_tab_id,
                    resolved_channel.as_ref(),
                    TrustLevel::UserDirect,
                ) {
                    Ok(_) => {
                        if triggers_viewport_refresh {
                            *needs_viewport_frame_refresh = true;
                        }
                    }
                    Err(err) => {
                        errors.push(record_redacted_desktop_error(
                            app,
                            "desktop.ai_inspector",
                            &err.to_string(),
                        ));
                    }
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
                match app.handle_chat_moderation_command(moderation_cmd, TrustLevel::UserDirect) {
                    Ok(ChatModerationOutcome::Inspected {
                        participant_id,
                        role,
                        is_banned,
                        is_terminated,
                        is_silenced,
                        recent_message_count,
                    }) => {
                        let role_label = role.map(|r| match r {
                            ParticipantRole::Human => "Human".to_owned(),
                            ParticipantRole::AiAgent => "AI Agent".to_owned(),
                            ParticipantRole::NonAgenticLlm => "Non-Agentic LLM".to_owned(),
                        });
                        app.ui_mut().ai_inspector_mut().last_inspected_participant =
                            Some(InspectedParticipantSummary {
                                participant_id,
                                role: role_label,
                                is_banned,
                                is_terminated,
                                is_silenced,
                                recent_message_count,
                            });
                    }
                    Ok(_) => {}
                    Err(err) => {
                        errors.push(record_redacted_desktop_error(
                            app,
                            "desktop.multi_agent_chat_moderation",
                            &err.to_string(),
                        ));
                    }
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
    status_announcements: &mut Vec<String>,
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
        UiCommand::RequestControlMode { mode } => {
            apply_desktop_request_control_mode(app, mode, Some(status_announcements))
        }
        UiCommand::SelectTab { tab_id } => {
            dispatch_select_tab(app, tab_id, host_proxy, nav_coordinator, errors)
        }
        UiCommand::ToggleTabExpanded { tab_id, expanded } => {
            apply_desktop_toggle_tab_expanded(app, tab_id, expanded, errors)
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
        UiCommand::ZoomIn => app.zoom_viewport_by(browser_ui::VIEWPORT_ZOOM_STEP_FACTOR),
        UiCommand::ZoomOut => app.zoom_viewport_by(1.0 / browser_ui::VIEWPORT_ZOOM_STEP_FACTOR),
        UiCommand::ResetZoom => app.reset_viewport_zoom(),
    }
}

/// Handles a desktop control-mode switch request.
///
/// While [`HandoffState::WaitingForHuman`] is active, clicking ANY control mode (`HumanGui`,
/// `Collaborative`, `AutonomousAgent`, or `HeadlessGrounding`) reopens
/// [`SafetyPromptModel::from_handoff_reason`] without bypassing `WaitingForHuman` and announces a
/// clear polite status message explaining why the mode switch is gated.
pub(crate) fn apply_desktop_request_control_mode(
    app: &mut BrowserApp,
    mode: ControlMode,
    status_announcements: Option<&mut Vec<String>>,
) -> bool {
    if let HandoffState::WaitingForHuman { reason, .. } = app.orchestrator().handoff().state() {
        app.ui_mut()
            .open_safety_prompt(SafetyPromptModel::from_handoff_reason(reason));
        let handoff_state = app.orchestrator().handoff().state();
        app.ui_mut().sync_handoff(handoff_state);
        let target_label = match mode {
            ControlMode::HumanGui => "Human",
            ControlMode::Collaborative => "Collaborative AI",
            ControlMode::AutonomousAgent => "AI Agent",
            ControlMode::HeadlessGrounding => "Headless Grounding",
        };
        let status = format!(
            "Mode switch to {target_label} is paused while awaiting human review. Resolve the safety prompt to take manual control or resume."
        );
        app.ui_mut().announce_polite_status(status.clone());
        if let Some(announcements) = status_announcements {
            announcements.push(status);
        }
        false
    } else {
        // Keep the desktop window and open tabs alive when switching to HeadlessGrounding
        // from the GUI chrome instead of detaching/destroying the OS window.
        app.orchestrator_mut().switch_control_mode(mode);
        let handoff_state = app.orchestrator().handoff().state();
        app.ui_mut().sync_handoff(handoff_state);
        if mode == ControlMode::HeadlessGrounding {
            let status = "Headless Grounding active — window kept open with all tabs preserved. Select Return to Human Browsing or AI Agent Mode anytime.".to_owned();
            app.ui_mut().announce_polite_status(status.clone());
            if let Some(announcements) = status_announcements {
                announcements.push(status);
            }
            false
        } else {
            true
        }
    }
}

/// Updates a parent tab's expanded/collapsed branch state in [`BrowserApp::tabs`] and synchronizes
/// the updated tab tree onto [`BrowserApp::ui_mut`].
pub(crate) fn apply_desktop_toggle_tab_expanded(
    app: &mut BrowserApp,
    tab_id: TabId,
    expanded: bool,
    errors: &mut Vec<String>,
) -> bool {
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

/// Revokes an active pre-authorization grant from the desktop Settings drawer, recording a
/// redacted error when the grant is missing or revocation fails.
pub(crate) fn apply_desktop_revoke_pre_authorization(
    app: &mut BrowserApp,
    grant_id: &str,
    errors: &mut Vec<String>,
) -> bool {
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

/// Revokes all active pre-authorization grants and wipes grant-bound cookies from the desktop
/// Settings drawer, recording a redacted error if revocation fails.
pub(crate) fn apply_desktop_revoke_all_pre_authorizations(
    app: &mut BrowserApp,
    errors: &mut Vec<String>,
) -> bool {
    if let Err(err) = app.revoke_all_pre_authorizations() {
        errors.push(record_redacted_desktop_error(
            app,
            "desktop.revoke_all_pre_authorizations",
            &err.to_string(),
        ));
    }
    false
}

/// Routes desktop `ClearHistory` through [`BrowserApp::try_clear_browsing_data`] for history-only
/// scope, surfacing any disk commit or backup-cleanup failure via [`record_redacted_desktop_error`].
pub(crate) fn apply_desktop_clear_history(app: &mut BrowserApp, errors: &mut Vec<String>) -> bool {
    let scope = ClearBrowsingDataScope {
        history: true,
        ..ClearBrowsingDataScope::default()
    };
    clear_browsing_data_with_redacted_error(
        app,
        scope,
        "desktop.clear_history",
        "Could not erase saved browsing history on disk",
        errors,
    )
}

/// Routes desktop Settings `ClearBrowsingData` through [`BrowserApp::try_clear_browsing_data`],
/// surfacing any disk commit or backup-cleanup failure via [`record_redacted_desktop_error`].
pub(crate) fn apply_desktop_clear_browsing_data(
    app: &mut BrowserApp,
    scope: ClearBrowsingDataScope,
    errors: &mut Vec<String>,
) -> bool {
    clear_browsing_data_with_redacted_error(
        app,
        scope,
        "desktop.clear_browsing_data",
        "Could not erase selected browsing data on disk",
        errors,
    )
}

fn clear_browsing_data_with_redacted_error(
    app: &mut BrowserApp,
    scope: ClearBrowsingDataScope,
    action_kind: &str,
    plain_error_prefix: &str,
    errors: &mut Vec<String>,
) -> bool {
    if let Err(err) = app.try_clear_browsing_data(scope) {
        errors.push(record_redacted_desktop_error(
            app,
            action_kind,
            &format!(
                "{plain_error_prefix}; please close other browser windows or check storage permissions ({err})"
            ),
        ));
        return false;
    }
    !scope.is_empty()
}

pub(crate) fn apply_desktop_viewport_capture_to_media_editor(
    app: &mut BrowserApp,
    errors: &mut Vec<String>,
) -> bool {
    match app.capture_viewport_into_media_editor() {
        Ok(summary) => {
            app.ui_mut().announce_polite_status(format!(
                "Captured viewport screenshot ({}x{} px) into Media Editor.",
                summary.source_width, summary.source_height
            ));
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.capture_viewport_to_media_editor",
                &err.to_string(),
            );
            app.ui_mut().media_editor_mut().validation_error = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

pub(crate) fn apply_desktop_export_bookmarks_html(
    app: &mut BrowserApp,
    errors: &mut Vec<String>,
) -> bool {
    match app.export_bookmarks_html() {
        Ok(html) => {
            let bytes = html.len();
            let count = app.bookmark_store().list().len();
            let status = format!("Exported {count} bookmarks as Netscape HTML ({bytes} bytes).");
            let fb = app.ui_mut().migration_feedback_mut();
            fb.bookmarks_export = Some(html);
            fb.bookmarks_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.bookmarks_export",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().bookmarks_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

pub(crate) fn apply_desktop_import_bookmarks_html(
    app: &mut BrowserApp,
    html: &str,
    errors: &mut Vec<String>,
) -> bool {
    match app.import_bookmarks_html(html) {
        Ok(count) => {
            let status = format!("Imported {count} bookmarks from Netscape HTML.");
            app.ui_mut().migration_feedback_mut().bookmarks_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.bookmarks_import",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().bookmarks_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

pub(crate) fn apply_desktop_export_bookmarks_csv(
    app: &mut BrowserApp,
    errors: &mut Vec<String>,
) -> bool {
    match app.export_bookmarks_csv() {
        Ok(csv_data) => {
            let bytes = csv_data.len();
            let count = app.bookmark_store().list().len();
            let status = format!("Exported {count} bookmarks as CSV ({bytes} bytes).");
            let fb = app.ui_mut().migration_feedback_mut();
            fb.bookmarks_export = Some(csv_data);
            fb.bookmarks_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.bookmarks_export",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().bookmarks_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

pub(crate) fn apply_desktop_import_bookmarks_csv(
    app: &mut BrowserApp,
    csv_data: &str,
    errors: &mut Vec<String>,
) -> bool {
    match app.import_bookmarks_csv(csv_data) {
        Ok(count) => {
            let status = format!("Imported {count} bookmarks from CSV.");
            app.ui_mut().migration_feedback_mut().bookmarks_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.bookmarks_import",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().bookmarks_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

pub(crate) fn apply_desktop_export_history_csv(
    app: &mut BrowserApp,
    errors: &mut Vec<String>,
) -> bool {
    match app.export_history_csv() {
        Ok(csv_data) => {
            let bytes = csv_data.len();
            let count = app.browsing_history_store().list().len();
            let status = format!("Exported {count} history entries as CSV ({bytes} bytes).");
            let fb = app.ui_mut().migration_feedback_mut();
            fb.history_export = Some(csv_data);
            fb.history_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.history_export",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().history_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

pub(crate) fn apply_desktop_import_history_csv(
    app: &mut BrowserApp,
    csv_data: &str,
    errors: &mut Vec<String>,
) -> bool {
    match app.import_history_csv(csv_data) {
        Ok(count) => {
            let status = format!("Imported {count} history entries from CSV.");
            app.ui_mut().migration_feedback_mut().history_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.history_import",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().history_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

pub(crate) fn apply_desktop_export_encrypted_bundle(
    app: &mut BrowserApp,
    passphrase: &str,
    include_bookmarks: bool,
    include_history: bool,
    include_settings: bool,
    errors: &mut Vec<String>,
) -> bool {
    let selection = ExportSelection {
        include_bookmarks,
        include_history,
        include_settings,
    };
    match app.export_encrypted_profile_bundle(passphrase, selection) {
        Ok(encoded) => {
            let bytes = encoded.len();
            let status = format!("Created encrypted profile bundle ({bytes} bytes).");
            let fb = app.ui_mut().migration_feedback_mut();
            fb.bundle_export = Some(encoded);
            fb.bundle_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.bundle_export",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().bundle_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_desktop_import_encrypted_bundle(
    app: &mut BrowserApp,
    payload: &str,
    passphrase: &str,
    include_bookmarks: bool,
    include_history: bool,
    include_settings: bool,
    errors: &mut Vec<String>,
) -> bool {
    let selection = ExportSelection {
        include_bookmarks,
        include_history,
        include_settings,
    };
    match app.import_encrypted_profile_bundle(payload, passphrase, selection) {
        Ok((bookmarks, history, settings_applied)) => {
            let settings_label = if settings_applied {
                "settings updated"
            } else {
                "settings unchanged"
            };
            let status = format!(
                "Restored encrypted profile bundle ({bookmarks} bookmarks, {history} history entries, {settings_label})."
            );
            app.ui_mut().migration_feedback_mut().bundle_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
            settings_applied
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.bundle_import",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().bundle_status = Some(user_msg.clone());
            errors.push(user_msg);
            false
        }
    }
}

static ACTION_LOG_EXPORT_SAVE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Clears the retained Action Log export preview and status on authoritative [`BrowserApp`] state
/// so [`crate::desktop_host::sync_shell_from_app`] does not restore it on the next frame.
pub(crate) fn apply_desktop_clear_action_log_export(app: &mut BrowserApp) -> bool {
    app.ui_mut().action_log_viewer_mut().clear_last_export();
    false
}

/// Resolves the safe local export directory for desktop Action Log disk exports.
pub(crate) fn default_action_log_export_dir(app: &BrowserApp) -> PathBuf {
    if let Some(parent) = app
        .config_path()
        .and_then(Path::parent)
        .filter(|dir| !dir.as_os_str().is_empty())
    {
        parent.join("exports")
    } else {
        std::env::temp_dir().join("rust-browser-action-log-exports")
    }
}

/// Saves the retained redacted Action Log export payload to a local file inside the safe export
/// directory, rejecting symlinked directories/files via `std::fs::symlink_metadata` and recording
/// the saved path or a concise redacted error in `last_export_status`.
pub(crate) fn apply_desktop_save_action_log_export(
    app: &mut BrowserApp,
    errors: &mut Vec<String>,
) -> bool {
    let export_dir = default_action_log_export_dir(app);
    save_action_log_export_to_dir(app, &export_dir, errors)
}

pub(crate) fn save_action_log_export_to_dir(
    app: &mut BrowserApp,
    export_dir: &Path,
    errors: &mut Vec<String>,
) -> bool {
    let (format, payload) = {
        let viewer = app.ui().action_log_viewer();
        let (Some(format), Some(payload)) = (
            viewer.last_export_format,
            viewer.last_export_payload.as_deref(),
        ) else {
            let status = "No exported action log to save. Export JSON or NDJSON first.".to_owned();
            app.ui_mut()
                .action_log_viewer_mut()
                .set_last_export_status(Some(status));
            return false;
        };
        (format, payload.to_owned())
    };

    let (ext, format_label) = match format {
        ActionLogFileFormat::Json => ("json", "JSON"),
        ActionLogFileFormat::Ndjson => ("ndjson", "NDJSON"),
    };

    if let Err(err) = ensure_safe_output_dir(export_dir, "action log export directory") {
        record_action_log_save_error(app, &err.to_string(), errors);
        return false;
    }

    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = ACTION_LOG_EXPORT_SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
    let target_path = export_dir.join(format!("action-log-export-{ts_ms}-{seq}.{ext}"));

    let write_result = open_private_output_file(&target_path, "action log export file")
        .and_then(|mut file| file.write_all(payload.as_bytes()));

    match write_result {
        Ok(()) => {
            let status = format!(
                "Saved redacted {format_label} export to {}",
                target_path.display()
            );
            app.ui_mut()
                .action_log_viewer_mut()
                .set_last_export_status(Some(status.clone()));
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            record_action_log_save_error(app, &err.to_string(), errors);
        }
    }
    false
}

fn record_action_log_save_error(app: &mut BrowserApp, raw_error: &str, errors: &mut Vec<String>) {
    let user_msg = record_redacted_desktop_error(app, "desktop.action_log_save", raw_error);
    let redacted = redact_sensitive_text(raw_error.trim());
    let concise = format!("Save failed: {redacted}");
    app.ui_mut()
        .action_log_viewer_mut()
        .set_last_export_status(Some(concise));
    errors.push(user_msg);
}
