//! Headless end-to-end tests verifying desktop GUI action & `ShellActionCommand` dispatch,
//! bidirectional state sync, error redaction, and AccessKit preservation across
//! [`super::process_desktop_frame`] and [`super::sync_shell_from_app`].

use browser_core::action_log::{ActionLogFilter, ActionOutcome, ActionSeverity};
use browser_core::{
    AgentAutonomyLevel, BrowserConfig, ExecutionMode, TabManager, TrustLevel, ViewportSize,
};
use browser_ui::{
    ActionLogCommand, AgentTranslationOverrideMode, AiInspectorCommand, BrowserControlCommand,
    ChatModerationAction, ChatModerationCommand, ChromeRenderAction, FileMetadataInspectorCommand,
    GranularSettingsModel, HeadlessUiShell, PostCaptureMediaEditCommand, ShellActionCommand,
    TabContextCommand, TranslationOverrideCommand, UiShell,
};
use web_engine::{PreferredContrast, PreferredReducedMotion};

use crate::desktop_host::{process_desktop_frame, sync_shell_from_app};
use crate::{AppHostTarget, BrowserApp};

fn make_desktop_app_and_shell() -> (BrowserApp, HeadlessUiShell) {
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Gui,
        ..BrowserConfig::default()
    };
    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1280, 800, 1.0),
    );
    let mut live_shell = app.ui().clone();
    sync_shell_from_app(&app, &mut live_shell);
    (app, live_shell)
}

#[test]
fn desktop_navigation_and_tab_actions_persist_across_sync() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    assert_eq!(app.tabs().list_tabs().len(), 1);

    // 1. Open new tab + navigate via live_shell BrowserControl commands (empty ChromeRenderAction slice)
    let _ = live_shell.new_tab();
    let _ = live_shell.navigate_to_url("https://www.rust-lang.org");
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert_eq!(app.tabs().list_tabs().len(), 2);
    assert_eq!(live_shell.tab_tree().nodes.len(), 2);
    assert_eq!(live_shell.url_bar().value, "https://www.rust-lang.org");

    // 2. Navigate to second URL -> back/forward/reload/stop
    let _ = live_shell.navigate_to_url("https://crates.io");
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert_eq!(live_shell.url_bar().value, "https://crates.io");
    assert!(live_shell.navigation_state().can_go_back);

    let _ = live_shell.navigate_back();
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert_eq!(live_shell.url_bar().value, "https://www.rust-lang.org");
    assert!(live_shell.navigation_state().can_go_forward);

    let _ = live_shell.navigate_forward();
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert_eq!(live_shell.url_bar().value, "https://crates.io");

    let _ = live_shell.reload_page();
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    let _ = live_shell.stop_loading();
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert!(!live_shell.navigation_state().is_loading);

    // 3. Close the second tab and confirm first tab remains active
    let active_id = app.tabs().active_tab().expect("active tab").id;
    let _ = live_shell.close_tab(active_id);
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert_eq!(app.tabs().list_tabs().len(), 1);
    assert_eq!(live_shell.tab_tree().nodes.len(), 1);

    // Re-sync preserves authoritative state
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(live_shell.tab_tree().nodes.len(), 1);
}

#[test]
fn desktop_settings_update_persists_all_fields_and_propagates_wcag_media_preferences() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();

    let updated = GranularSettingsModel {
        font_scale: 1.5,
        prefers_reduced_motion: true,
        high_contrast_mode: true,
        autonomy_level: AgentAutonomyLevel::Autonomous,
        adblock_enabled: false,
        strict_taint_firewall: false,
        zero_token_sleep_enabled: false,
        ..GranularSettingsModel::default()
    };

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::UpdateSettings(Box::new(
            updated.clone(),
        ))],
    );

    assert_eq!(app.ui().settings(), &updated);
    assert_eq!(live_shell.settings(), &updated);
    assert_eq!(
        app.web_engine().media_query_context().prefers_contrast,
        PreferredContrast::More
    );
    assert_eq!(
        app.web_engine()
            .media_query_context()
            .prefers_reduced_motion,
        PreferredReducedMotion::Reduce
    );

    // Repeated sync must NOT revert settings
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(live_shell.settings(), &updated);
}

#[test]
fn desktop_browsing_store_mutations_remove_bookmarks_history_and_downloads() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();

    // Seed bookmark, history, and download through BrowserApp
    let _ = live_shell.navigate_to_url("https://doc.rust-lang.org");
    process_desktop_frame(&mut app, &mut live_shell, &[]);

    let _bm = app
        .add_bookmark("https://doc.rust-lang.org", "Rust Docs", "Reference")
        .expect("bookmark should add");
    let _dl = app
        .register_download(
            "https://doc.rust-lang.org/book.pdf",
            "rust-book.pdf",
            Some("application/pdf".to_owned()),
        )
        .expect("download should register");
    sync_shell_from_app(&app, &mut live_shell);

    assert_eq!(live_shell.bookmarks().entries.len(), 1);
    assert!(!live_shell.history().entries.is_empty());
    assert_eq!(live_shell.downloads().items.len(), 1);

    let bookmark_id = live_shell.bookmarks().entries[0].id;
    let history_id = live_shell.history().entries[0].id;
    let download_id = live_shell.downloads().items[0].id;

    // Remove bookmark, history entry, and download via ChromeRenderAction
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[
            ChromeRenderAction::RemoveBookmark(bookmark_id),
            ChromeRenderAction::RemoveHistoryEntry(history_id),
            ChromeRenderAction::RemoveDownload(download_id),
        ],
    );
    assert!(live_shell.bookmarks().entries.is_empty());
    assert!(live_shell.history().entries.is_empty());
    assert!(live_shell.downloads().items.is_empty());

    // Record another history visit and test ClearHistory
    let _ = live_shell.navigate_to_url("https://www.rust-lang.org");
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert!(!live_shell.history().entries.is_empty());

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ClearHistory],
    );
    assert!(live_shell.history().entries.is_empty());
}

#[test]
fn desktop_drawer_shell_commands_drain_and_route_to_browser_app_handlers() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();

    // 1. TranslationOverride via live_shell command queue (empty ChromeRenderAction slice!)
    let _ = live_shell
        .set_agent_translation_override_language("fr")
        .expect("valid BCP-47 tag");
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert_eq!(
        live_shell.translation_override().active_mode,
        AgentTranslationOverrideMode::UserRequestedLanguage("fr".to_owned())
    );

    // Reset to default English
    let _ = live_shell.set_agent_translation_override_default_english();
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert_eq!(
        live_shell.translation_override().active_mode,
        AgentTranslationOverrideMode::DefaultEnglish
    );

    // 2. MultiAgentChatModeration (silence -> ban -> unban)
    live_shell.push_chat_moderation_command(ChatModerationCommand {
        participant_id: "noisy-agent".to_owned(),
        action: ChatModerationAction::SilenceParticipant,
        reason: Some("rate limit".to_owned()),
        intended_trust: TrustLevel::UserDirect,
    });
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert!(
        live_shell
            .ai_inspector()
            .silenced_participants
            .iter()
            .any(|participant| participant == "noisy-agent")
    );

    live_shell.push_chat_moderation_command(ChatModerationCommand {
        participant_id: "noisy-agent".to_owned(),
        action: ChatModerationAction::BanParticipant,
        reason: Some("spam".to_owned()),
        intended_trust: TrustLevel::UserDirect,
    });
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert!(
        live_shell
            .ai_inspector()
            .banned_participants
            .iter()
            .any(|p| p.participant_id == "noisy-agent")
    );

    live_shell.push_chat_moderation_command(ChatModerationCommand {
        participant_id: "noisy-agent".to_owned(),
        action: ChatModerationAction::UnbanParticipant,
        reason: None,
        intended_trust: TrustLevel::UserDirect,
    });
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert!(
        !live_shell
            .ai_inspector()
            .banned_participants
            .iter()
            .any(|p| p.participant_id == "noisy-agent")
    );

    // 3. TabContextCommand (set agent setting on active tab)
    let active_tab_id = app.tabs().active_tab().expect("active tab").id;
    live_shell.push_tab_context_command(TabContextCommand::SetAgentSetting {
        tab_id: active_tab_id,
        key: "tone".to_owned(),
        value: "concise".to_owned(),
    });
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert!(live_shell.tab_context_panel().active_context().is_some());

    // 4. AiInspectorCommand (pause -> resume)
    live_shell.push_ai_inspector_command(AiInspectorCommand::PauseAgent {
        reason: "human review".to_owned(),
    });
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert!(live_shell.ai_inspector().is_paused);

    live_shell.push_ai_inspector_command(AiInspectorCommand::ResumeAgent);
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert!(!live_shell.ai_inspector().is_paused);

    // 5. ActionLogCommand (clear all)
    live_shell.push_action_log_command(ActionLogCommand::ClearAll);
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert!(live_shell.action_log_viewer().entries.is_empty());

    // 6. PostCaptureMediaEditCommand (reset edits on missing capture surfaces redacted error)
    live_shell.push_media_edit_command(PostCaptureMediaEditCommand::ResetEdits {
        capture_id: "missing-capture".to_owned(),
    });
    process_desktop_frame(&mut app, &mut live_shell, &[]);

    // 7. FileMetadataInspect (load invalid ref -> surfaces redacted error cleanly)
    live_shell.push_metadata_inspector_command(FileMetadataInspectorCommand::InspectFile {
        file_ref: "nonexistent-file-id".to_owned(),
        intended_trust: TrustLevel::UserDirect,
    });
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert!(
        live_shell
            .latest_announcement()
            .message
            .contains("desktop.metadata_inspector"),
        "expected metadata inspector error announcement, got: {}",
        live_shell.latest_announcement().message
    );

    // 8. TranslationOverride invalid language code surfaces redacted error cleanly
    live_shell.push_translation_override_command(
        TranslationOverrideCommand::SetAgentTranslationOverride {
            override_mode: AgentTranslationOverrideMode::UserRequestedLanguage(
                "invalid!!lang".to_owned(),
            ),
            intended_trust: TrustLevel::UserDirect,
        },
    );
    process_desktop_frame(&mut app, &mut live_shell, &[]);
    assert!(
        live_shell
            .latest_announcement()
            .message
            .contains("desktop.translation_override"),
        "expected translation override error announcement, got: {}",
        live_shell.latest_announcement().message
    );
}

#[test]
fn desktop_errors_are_redacted_announced_and_logged_without_panicking() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();

    // Navigate to a blocked SSRF loopback URL containing a secret query token
    live_shell.push_shell_command(ShellActionCommand::BrowserControl(
        BrowserControlCommand::NavigateToUrl {
            url: "http://127.0.0.1/admin?token=supersecret123".to_owned(),
        },
    ));
    process_desktop_frame(&mut app, &mut live_shell, &[]);

    let announcement = &live_shell.latest_announcement().message;
    assert!(
        announcement.contains("desktop.browser_control"),
        "expected desktop.browser_control error announcement, got: {announcement}"
    );
    assert!(
        !announcement.contains("supersecret123"),
        "secret token leaked into status announcement: {announcement}"
    );

    let failed_entries = app.query_action_logs(&ActionLogFilter::all());
    assert!(
        failed_entries.iter().any(|entry| {
            entry.action_kind == "desktop.browser_control"
                && entry.severity == ActionSeverity::Error
                && entry.outcome == ActionOutcome::Failed
                && entry.error_code.as_deref() == Some("DESKTOP_GUI_ACTION_FAILED")
                && !entry.summary.contains("supersecret123")
        }),
        "expected redacted UserDirect error log entry for desktop.browser_control"
    );
}

#[test]
fn sync_shell_from_app_preserves_attached_accesskit_bridge() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    live_shell.attach_accessibility_adapter();
    assert!(live_shell.is_accessibility_attached());

    let _ = live_shell.new_tab();
    let _ = live_shell.navigate_to_url("https://www.rust-lang.org");
    process_desktop_frame(&mut app, &mut live_shell, &[]);

    assert!(
        live_shell.is_accessibility_attached(),
        "sync_shell_from_app must never detach AccessKitBridge"
    );
    assert_eq!(
        live_shell.accessibility_snapshot().url_bar.value,
        "https://www.rust-lang.org"
    );
}
