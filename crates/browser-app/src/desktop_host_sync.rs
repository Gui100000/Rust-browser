//! Authoritative [`BrowserApp`] -> [`HeadlessUiShell`] synchronization and desktop display-server
//! preflight helpers extracted from [`crate::desktop_host`] to keep every source module strictly
//! under 1,000 production lines.

use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    CircuitBreakerStatus, ControlMode, CoreError, GrantDuration, HandoffState,
    PreAuthorizationGrant, TabManager, TrustLevel, redact_sensitive_text,
};
use browser_ui::{
    BrowserDrawerKind, CircuitBreakerTelemetry, HeadlessUiShell, PreAuthDecisionCommand,
    PreAuthGrantSummary, SafetyPromptActionKind, UiShell, WgpuEguiUiHost, WgpuHostError,
};

use crate::live_session::AsyncHandoffResolutionRequest;
use crate::{BrowserApp, BrowserAppSession};

#[path = "desktop_host_errors.rs"]
mod desktop_host_errors;

pub(crate) use desktop_host_errors::DesktopErrorFormatter;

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

/// Records a redacted desktop GUI action error in [`BrowserApp::action_log_store`] and returns
/// concise plain-language user copy for assertive live-region / status-bar announcement.
pub(crate) fn record_redacted_desktop_error(
    app: &mut BrowserApp,
    action_kind: &str,
    raw_error: &str,
) -> String {
    let redacted = redact_sensitive_text(raw_error.trim());
    let log_summary = format!("Desktop action '{action_kind}' failed: {redacted}");
    record_desktop_error_log_entry(app, action_kind, log_summary);
    DesktopErrorFormatter::format_action_error(action_kind, raw_error).to_owned()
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
    let redacted = redact_sensitive_text(err.to_string().trim());
    let user_message = DesktopErrorFormatter::format_core_error(err);
    record_desktop_error_log_entry(app, action_kind, format!("{user_message} ({redacted})"));
    user_message.to_owned()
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

/// Per-call clone/update counters emitted by [`sync_shell_from_app_with_stats`] for regression
/// testing dirty-tracked synchronization.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShellSyncStats {
    pub(crate) compatibility_notices_cloned: usize,
    pub(crate) bookmarks_cloned: usize,
    pub(crate) history_cloned: usize,
    pub(crate) downloads_cloned: usize,
    pub(crate) pre_auth_grants_synced: usize,
    pub(crate) oauth_clients_synced: usize,
    pub(crate) authorized_cookies_synced: usize,
    pub(crate) tab_context_cloned: usize,
    pub(crate) ai_inspector_cloned: usize,
    pub(crate) translation_override_cloned: usize,
    pub(crate) media_editor_cloned: usize,
    pub(crate) metadata_inspector_cloned: usize,
    pub(crate) viewport_accessibility_cloned: usize,
}

#[cfg(test)]
impl ShellSyncStats {
    pub(crate) const fn total_collection_clones(&self) -> usize {
        self.compatibility_notices_cloned
            + self.bookmarks_cloned
            + self.history_cloned
            + self.downloads_cloned
            + self.pre_auth_grants_synced
            + self.oauth_clients_synced
            + self.authorized_cookies_synced
            + self.tab_context_cloned
            + self.ai_inspector_cloned
            + self.translation_override_cloned
            + self.media_editor_cloned
            + self.metadata_inspector_cloned
            + self.viewport_accessibility_cloned
    }
}

/// Synchronizes authoritative [`BrowserApp`] UI state onto the live [`HeadlessUiShell`]
/// owned by the desktop event loop without replacing its attached `AccessKitBridge`.
pub fn sync_shell_from_app(app: &BrowserApp, shell: &mut HeadlessUiShell) {
    let _ = sync_shell_from_app_with_stats(app, shell);
}

/// Dirty-tracked implementation of [`sync_shell_from_app`] that skips cloning unchanged drawer,
/// inspector, compatibility, and accessibility collections while preserving active user input
/// drafts, filter queries, selection indices, and `AccessKitBridge` attachment.
pub(crate) fn sync_shell_from_app_with_stats(
    app: &BrowserApp,
    shell: &mut HeadlessUiShell,
) -> ShellSyncStats {
    let mut stats = ShellSyncStats::default();

    // 1. Tabs, URL bar, and navigation state
    shell.sync_tabs(&app.tabs().list_tabs());
    let app_nav = app.ui().navigation_state();
    if shell.navigation_state() != app_nav {
        shell.set_navigation_state(app_nav);
    }

    // 2. Handoff state (only emit handoff announcement when state actually changed)
    let handoff_state = app.orchestrator().handoff().state();
    if !handoff_switch_matches_state(shell, handoff_state) {
        shell.sync_handoff(handoff_state);
    }

    // 3. Compatibility notices, settings, and OS theme preference
    let app_notices = app.ui().compatibility_notices();
    if shell.compatibility_notices() != app_notices {
        shell.sync_compatibility_notices(app_notices.to_vec());
        stats.compatibility_notices_cloned += 1;
    }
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
    let mut prompt_dismissed = false;
    match app.ui().active_safety_prompt() {
        Some(app_prompt) => {
            let same_identity = shell
                .active_safety_prompt()
                .is_some_and(|live_prompt| live_prompt.same_prompt_identity(app_prompt));
            if same_identity {
                shell.sync_active_safety_prompt_lang(&app_prompt.lang);
            } else {
                shell.open_safety_prompt(app_prompt.clone());
            }
        }
        None => {
            if shell.active_safety_prompt().is_some() {
                shell.dismiss_safety_prompt();
                prompt_dismissed = true;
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
    let app_find = app.ui().find_in_page();
    if shell.find_in_page() != app_find {
        shell.set_find_in_page(app_find.clone());
    }
    let engine_zoom = app.web_engine().viewport_zoom();
    if (shell.viewport_zoom() - engine_zoom).abs() > f32::EPSILON {
        shell.set_viewport_zoom(engine_zoom);
    }
    let app_focus_revision = app.ui().focus_revision();
    let app_focus_advanced = shell
        .last_synced_app_focus_revision()
        .is_none_or(|synced| app_focus_revision > synced);
    if app_focus_advanced {
        let app_focus_target = app.ui().focus_state().active_target;
        if !prompt_dismissed && shell.focus_state().active_target != app_focus_target {
            shell.set_focus(app_focus_target);
        }
        shell.set_last_synced_app_focus_revision(app_focus_revision);
    }

    // 5. Browsing drawers: Bookmarks, History, Downloads (preserve active filter queries)
    let app_bookmarks = &app.ui().bookmarks().entries;
    if &shell.bookmarks().entries != app_bookmarks {
        let bm_filter = shell.bookmarks().filter_query.clone();
        shell.bookmarks_mut().entries = app_bookmarks.clone();
        shell.bookmarks_mut().set_filter_query(bm_filter);
        stats.bookmarks_cloned += 1;
    }

    let app_history = &app.ui().history().entries;
    if &shell.history().entries != app_history {
        let hist_filter = shell.history().filter_query.clone();
        shell.history_mut().entries = app_history.clone();
        shell.history_mut().set_filter_query(hist_filter);
        stats.history_cloned += 1;
    }

    let app_downloads = &app.ui().downloads().items;
    if &shell.downloads().items != app_downloads {
        let dl_entries = app_downloads.clone();
        let dl_model = shell.downloads_mut();
        dl_model.items = dl_entries;
        let dl_len = dl_model.items.len();
        dl_model.selected_index = dl_model.selected_index.filter(|&idx| idx < dl_len);
        stats.downloads_cloned += 1;
    }

    // 5b. Active pre-authorization grants and display-safe vault snapshots for Settings drawer
    if let Ok(grants) = app.orchestrator().pre_authorization_store().list_grants() {
        let has_active = grants.iter().any(PreAuthorizationGrant::is_active);
        if has_active || !shell.pre_auth_grants().is_empty() {
            let summaries: Vec<PreAuthGrantSummary> = grants
                .into_iter()
                .filter(PreAuthorizationGrant::is_active)
                .map(summarize_pre_auth_grant)
                .collect();
            if shell.pre_auth_grants() != summaries.as_slice() {
                shell.sync_pre_auth_grants(summaries);
                stats.pre_auth_grants_synced += 1;
            }
        }
    }
    if let Ok(clients) = app.list_oauth_clients()
        && shell.oauth_clients() != clients.as_slice()
    {
        shell.sync_oauth_clients(clients);
        stats.oauth_clients_synced += 1;
    }
    if let Ok(cookies) = app.list_authorized_cookies()
        && shell.authorized_cookies() != cookies.as_slice()
    {
        shell.sync_authorized_cookies(cookies);
        stats.authorized_cookies_synced += 1;
    }

    // 5c. Migration drawer export previews and status feedback
    let app_migration = app.ui().migration_feedback();
    if shell.migration_feedback() != app_migration {
        *shell.migration_feedback_mut() = app_migration.clone();
    }

    // 6. Dual Tab Context panel (preserve user input drafts)
    let app_tab_ctx = app.ui().tab_context_panel();
    if shell.tab_context_panel().active_tab_id != app_tab_ctx.active_tab_id {
        shell
            .tab_context_panel_mut()
            .set_active_tab(app_tab_ctx.active_tab_id);
    }
    if let Some(app_ctx) = app_tab_ctx.active_context()
        && shell.tab_context_panel().active_context() != Some(app_ctx)
    {
        shell.sync_tab_context(app_ctx.clone());
        stats.tab_context_cloned += 1;
    }
    if shell.tab_context_panel().last_error != app_tab_ctx.last_error {
        shell.tab_context_panel_mut().last_error = app_tab_ctx.last_error.clone();
        stats.tab_context_cloned += 1;
    }

    // 7. Live AI Inspector & Multi-Agent Chat Moderation (preserve user input drafts)
    let app_ai = app.ui().ai_inspector();
    let active_tab_id = app.tabs().active_tab().map(|tab| tab.id);
    let cb_telemetry = match app.orchestrator().circuit_breaker_status(active_tab_id) {
        Some(CircuitBreakerStatus::Tripped { .. }) => CircuitBreakerTelemetry {
            tripped: true,
            max_repeats: app.orchestrator().config().circuit_breaker_max_repeats,
            tab_id: active_tab_id.map(|id| id.0),
        },
        Some(CircuitBreakerStatus::Closed { .. }) => CircuitBreakerTelemetry {
            tripped: false,
            max_repeats: app.orchestrator().config().circuit_breaker_max_repeats,
            tab_id: active_tab_id.map(|id| id.0),
        },
        None => CircuitBreakerTelemetry::default(),
    };
    let mut ai_changed = false;
    {
        let dst = shell.ai_inspector_mut();
        dst.is_paused = app_ai.is_paused;
        if dst.circuit_breaker != cb_telemetry {
            dst.circuit_breaker = cb_telemetry;
            ai_changed = true;
        }
        if dst.active_agent_id != app_ai.active_agent_id {
            dst.active_agent_id = app_ai.active_agent_id.clone();
            ai_changed = true;
        }
        if dst.selected_bridge_channel.is_none() && app_ai.selected_bridge_channel.is_some() {
            dst.selected_bridge_channel = app_ai.selected_bridge_channel.clone();
            ai_changed = true;
        }
        if dst.activity_stream != app_ai.activity_stream {
            dst.activity_stream = app_ai.activity_stream.clone();
            ai_changed = true;
        }
        if dst.checkpoints != app_ai.checkpoints {
            dst.checkpoints = app_ai.checkpoints.clone();
            ai_changed = true;
        }
        if dst.silenced_participants != app_ai.silenced_participants {
            dst.silenced_participants = app_ai.silenced_participants.clone();
            ai_changed = true;
        }
        if dst.last_moderation_error != app_ai.last_moderation_error {
            dst.last_moderation_error = app_ai.last_moderation_error.clone();
            ai_changed = true;
        }
        if dst.last_inspected_participant != app_ai.last_inspected_participant {
            dst.last_inspected_participant = app_ai.last_inspected_participant.clone();
            ai_changed = true;
        }
    }
    if shell.ai_inspector().banned_participants != app_ai.banned_participants {
        shell.sync_multi_agent_banned_participants(app_ai.banned_participants.clone());
        ai_changed = true;
    }
    if ai_changed {
        stats.ai_inspector_cloned += 1;
    }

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
        } else if dst_log.last_export_status != app_log.last_export_status {
            dst_log
                .last_export_status
                .clone_from(&app_log.last_export_status);
        }
    }

    // 9. Agent Translation Override (preserve custom_language_draft)
    let app_trans = app.ui().translation_override();
    let mut trans_changed = false;
    if shell.translation_override().active_mode != app_trans.active_mode {
        shell.sync_agent_translation_override(app_trans.active_mode.clone());
        trans_changed = true;
    }
    if shell.translation_override().last_error != app_trans.last_error {
        shell.translation_override_mut().last_error = app_trans.last_error.clone();
        trans_changed = true;
    }
    if trans_changed {
        stats.translation_override_cloned += 1;
    }

    // 10. Post-Capture Media Editor (preserve in-progress slider/dimension edits unless capture changed)
    let app_media = app.ui().media_editor();
    let mut media_changed = false;
    let capture_changed = shell.media_editor().loaded_capture != app_media.loaded_capture;
    if capture_changed {
        if let Some(capture) = app_media.loaded_capture.clone() {
            shell.load_media_capture(capture);
        } else {
            shell.media_editor_mut().loaded_capture = None;
        }
        media_changed = true;
    }
    if shell.media_editor().validation_error != app_media.validation_error {
        shell.media_editor_mut().validation_error = app_media.validation_error.clone();
        media_changed = true;
    }
    if shell.media_editor().last_export_status != app_media.last_export_status {
        shell.media_editor_mut().last_export_status = app_media.last_export_status.clone();
        media_changed = true;
    }
    if media_changed {
        stats.media_editor_cloned += 1;
    }

    // 11. Universal File Metadata Inspector (preserve file_ref_draft)
    let app_meta = app.ui().metadata_inspector();
    let mut meta_changed = false;
    {
        let dst = shell.metadata_inspector_mut();
        if dst.active_file != app_meta.active_file {
            dst.active_file = app_meta.active_file.clone();
            meta_changed = true;
        }
        if dst.recent_files != app_meta.recent_files {
            dst.recent_files = app_meta.recent_files.clone();
            meta_changed = true;
        }
        if dst.last_error != app_meta.last_error {
            dst.last_error = app_meta.last_error.clone();
            meta_changed = true;
        }
    }
    if meta_changed {
        stats.metadata_inspector_cloned += 1;
    }

    // 12. Projected web viewport accessibility subtree (compare before cloning)
    if let Some(app_subtree) = app.ui().viewport_accessibility()
        && shell.viewport_accessibility() != Some(app_subtree)
    {
        shell.mount_viewport_accessibility(app_subtree.clone());
        stats.viewport_accessibility_cloned += 1;
    }

    stats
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
        actor: grant.scope.actor,
        human_rationale: grant.human_rationale,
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

/// Maps a desktop GUI [`SafetyPromptActionKind`] and optional [`PreAuthDecisionCommand`] to an
/// [`AsyncHandoffResolutionRequest`] executed against `async_orchestrator` after releasing the
/// [`BrowserApp`] mutex.
pub(crate) fn async_handoff_request_for_prompt(
    action: SafetyPromptActionKind,
    pre_auth: Option<PreAuthDecisionCommand>,
    session_id: String,
) -> Option<AsyncHandoffResolutionRequest> {
    if let Some(decision) = pre_auth {
        let rationale = if matches!(decision, PreAuthDecisionCommand::Deny) {
            "denied via desktop GUI"
        } else {
            "approved via desktop GUI"
        };
        return Some(AsyncHandoffResolutionRequest::PreAuth {
            decision,
            human_message: None,
            override_mode: None,
            rationale: rationale.to_owned(),
            session_id,
        });
    }
    match action {
        SafetyPromptActionKind::TakeManualControl => Some(AsyncHandoffResolutionRequest::Resume {
            override_mode: Some(ControlMode::HumanGui),
            rationale: "take manual control via desktop GUI".to_owned(),
        }),
        SafetyPromptActionKind::ResumeAgent => Some(AsyncHandoffResolutionRequest::Resume {
            override_mode: None,
            rationale: "resumed agent via desktop GUI".to_owned(),
        }),
        SafetyPromptActionKind::Approve => Some(AsyncHandoffResolutionRequest::PreAuth {
            decision: PreAuthDecisionCommand::AllowOnce,
            human_message: None,
            override_mode: None,
            rationale: "approved via desktop GUI".to_owned(),
            session_id,
        }),
        SafetyPromptActionKind::Deny => Some(AsyncHandoffResolutionRequest::PreAuth {
            decision: PreAuthDecisionCommand::Deny,
            human_message: None,
            override_mode: None,
            rationale: "denied via desktop GUI".to_owned(),
            session_id,
        }),
        SafetyPromptActionKind::Dismiss => None,
    }
}

/// Applies queued desktop GUI handoff resolutions to `session.async_orchestrator()` strictly
/// outside the [`BrowserApp`] mutex, then reconciles the updated async state back into `app`
/// and `shell`.
pub(crate) fn apply_async_handoff_resolutions(
    session: &BrowserAppSession,
    requests: &[AsyncHandoffResolutionRequest],
    shell: &mut HeadlessUiShell,
) {
    let mut resolved_any = false;
    let mut async_errors: Vec<String> = Vec::new();
    for request in requests {
        match session.resolve_async_handoff_from_gui(request) {
            Ok(true) => resolved_any = true,
            Ok(false) => {}
            Err(err) => async_errors.push(err),
        }
    }
    if resolved_any {
        let _ = session.reconcile_from_async_orchestrator();
    }
    if (resolved_any || !async_errors.is_empty())
        && let Ok(mut app) = session.app().lock()
    {
        let mut last_status = None;
        for err in &async_errors {
            last_status = Some(record_redacted_desktop_error(
                &mut app,
                "desktop.resolve_async_handoff",
                err,
            ));
        }
        sync_shell_from_app(&app, shell);
        if let Some(status) = last_status {
            shell.announce_error_status(status);
        }
    }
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
