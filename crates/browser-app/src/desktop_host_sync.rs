//! Authoritative [`BrowserApp`] -> [`HeadlessUiShell`] synchronization and desktop display-server
//! preflight helpers extracted from [`crate::desktop_host`] to keep every source module strictly
//! under 1,000 production lines.

use browser_core::{
    ControlMode, GrantDuration, HandoffResolution, HandoffState, HumanAuthorizationDecision,
    PreAuthorizationGrant, TabManager,
};
use browser_ui::{
    BrowserDrawerKind, HeadlessUiShell, PreAuthDecisionCommand, PreAuthDecisionWithMessage,
    PreAuthGrantSummary, SafetyPromptActionKind, SafetyPromptModel, UiShell, WgpuHostError,
};

use crate::desktop_host::record_redacted_desktop_error;
use crate::live_session::GuiAsyncHandoffResolution;
use crate::{BrowserApp, BrowserAppSession};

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

pub(crate) fn sync_media_editor_reset_state(app: &BrowserApp, shell: &mut HeadlessUiShell) {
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
            if let HandoffState::WaitingForHuman { reason, .. } = handoff_state {
                if shell.active_safety_prompt().is_none() {
                    shell.open_safety_prompt(SafetyPromptModel::from_handoff_reason(reason));
                }
            } else if shell.active_safety_prompt().is_some() {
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
pub(crate) fn desktop_display_status() -> DesktopDisplayStatus {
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

/// Formats a plain-language startup error message for desktop GUI hosts when the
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

/// Builds a [`GuiAsyncHandoffResolution`] payload for a desktop safety-prompt action while
/// holding [`BrowserApp`] so the caller can dispatch it to `async_orchestrator` after releasing
/// the [`BrowserApp`] mutex.
pub(crate) fn build_async_resolution_for_safety_prompt(
    app: &BrowserApp,
    action: SafetyPromptActionKind,
    pre_auth: Option<PreAuthDecisionCommand>,
) -> Option<GuiAsyncHandoffResolution> {
    let tab_id = app.tabs().active_tab().map(|tab| tab.id);
    if let Some(decision) = pre_auth {
        let rationale = if matches!(decision, PreAuthDecisionCommand::Deny) {
            "denied via desktop GUI"
        } else {
            "approved via desktop GUI"
        };
        let payload = PreAuthDecisionWithMessage {
            decision,
            human_message: Some(rationale.to_owned()),
        };
        let session_id = app.tabs().session_id().0.clone();
        let response = payload.to_human_authorization_response(session_id).ok()?;
        return Some(GuiAsyncHandoffResolution {
            tab_id,
            decision: response.decision,
            override_mode: None,
            human_message: response.human_message,
        });
    }
    match action {
        SafetyPromptActionKind::TakeManualControl => Some(GuiAsyncHandoffResolution {
            tab_id,
            decision: HumanAuthorizationDecision::AllowOnce,
            override_mode: Some(ControlMode::HumanGui),
            human_message: Some("human operator took manual control via desktop GUI".to_owned()),
        }),
        SafetyPromptActionKind::ResumeAgent => Some(GuiAsyncHandoffResolution {
            tab_id,
            decision: HumanAuthorizationDecision::AllowOnce,
            override_mode: None,
            human_message: Some("human operator resumed agent via desktop GUI".to_owned()),
        }),
        SafetyPromptActionKind::Approve => Some(GuiAsyncHandoffResolution {
            tab_id,
            decision: HumanAuthorizationDecision::AllowOnce,
            override_mode: None,
            human_message: Some("approved via desktop GUI".to_owned()),
        }),
        SafetyPromptActionKind::Deny => Some(GuiAsyncHandoffResolution {
            tab_id,
            decision: HumanAuthorizationDecision::Deny,
            override_mode: None,
            human_message: Some("denied via desktop GUI".to_owned()),
        }),
        SafetyPromptActionKind::Dismiss => None,
    }
}

/// Builds a fallback [`GuiAsyncHandoffResolution`] when a `PreAuthDecision*` shell command
/// resolved the handoff without a same-frame `ChromeRenderAction::ResolveSafetyPrompt`.
pub(crate) fn build_fallback_async_resolution_from_command(
    app: &BrowserApp,
) -> GuiAsyncHandoffResolution {
    let (decision, rationale) = match app.orchestrator().handoff().last_resolution() {
        Some(HandoffResolution::Denied { .. } | HandoffResolution::Cancelled) => (
            HumanAuthorizationDecision::Deny,
            "denied via desktop GUI command",
        ),
        _ => (
            HumanAuthorizationDecision::AllowOnce,
            "approved via desktop GUI command",
        ),
    };
    GuiAsyncHandoffResolution {
        tab_id: app.tabs().active_tab().map(|tab| tab.id),
        decision,
        override_mode: None,
        human_message: Some(rationale.to_owned()),
    }
}

/// Applies queued [`GuiAsyncHandoffResolution`] entries to `session.async_orchestrator()`
/// strictly outside the [`BrowserApp`] mutex, then reconciles and syncs `shell` if state changed
/// or an error occurred.
pub(crate) fn flush_pending_async_handoff_resolutions(
    session: &BrowserAppSession,
    shell: &mut HeadlessUiShell,
    pending_async_resolutions: &[GuiAsyncHandoffResolution],
) {
    if pending_async_resolutions.is_empty() {
        return;
    }
    let mut resolved_any = false;
    let mut async_errors = Vec::new();
    for request in pending_async_resolutions {
        match session.resolve_async_handoff_from_gui(request) {
            Ok(true) => resolved_any = true,
            Ok(false) => {}
            Err(err) => async_errors.push(err.to_string()),
        }
    }
    if resolved_any {
        let _ = session.reconcile_from_async_orchestrator();
    }
    if (resolved_any || !async_errors.is_empty())
        && let Ok(mut app) = session.app().lock()
    {
        let mut last_error = None;
        for raw_err in async_errors {
            last_error = Some(record_redacted_desktop_error(
                &mut app,
                "desktop.resolve_async_handoff",
                &raw_err,
            ));
        }
        sync_shell_from_app(&app, shell);
        if let Some(err_msg) = last_error {
            shell.announce_polite_status(err_msg);
        }
    }
}
