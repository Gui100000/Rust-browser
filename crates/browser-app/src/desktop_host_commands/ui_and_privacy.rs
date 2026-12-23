//! Desktop UI control-mode, tab-tree, pre-authorization revocation, browsing-data erasure, and
//! viewport capture handlers.

use browser_core::{ClearBrowsingDataScope, ControlMode, HandoffState, TabId, TabManager};
use browser_ui::{SafetyPromptModel, UiShell};

use crate::BrowserApp;
use crate::desktop_host::record_redacted_desktop_error;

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

/// Captures the active viewport screenshot into the desktop Media Editor and records any failure.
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
