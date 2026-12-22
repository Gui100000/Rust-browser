//! Headless end-to-end tests verifying desktop GUI action & `ShellActionCommand` dispatch,
//! bidirectional state sync, error redaction, and AccessKit preservation across
//! [`super::process_desktop_frame`] and [`super::sync_shell_from_app`].

use agent_mcp::{BridgeChannelId, BridgeMessageRequest, ParticipantDescriptor, ParticipantRole};
use browser_core::action_log::{
    ActionActorSegment, ActionLogFileFormat, ActionLogFilter, ActionOutcome, ActionSeverity,
    BrowserActionLogEntry,
};
use browser_core::{
    AgentAutonomyLevel, BrowserConfig, ControlMode, ExecutionMode, HandoffReason, HandoffState,
    TabManager, TabState, TrustLevel, ViewportSize,
};
use browser_ui::{
    ActionLogCommand, AgentTranslationOverrideMode, AiInspectorCommand, BrowserControlCommand,
    ChatModerationAction, ChatModerationCommand, ChromeRenderAction, FileMetadataInspectorCommand,
    GranularSettingsModel, HeadlessUiShell, InputEvent, PostCaptureMediaEditCommand,
    SafeAreaInsets, SafetyPromptActionKind, ShellActionCommand, TabContextCommand,
    TranslationOverrideCommand, UiHost, UiHostCommand, UiShell, WgpuEguiUiHost, WgpuHostProxy,
};
use web_engine::{PreferredContrast, PreferredReducedMotion};

use crate::desktop_host::{prepare_desktop_live_shell, process_desktop_frame, sync_shell_from_app};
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
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert_eq!(app.tabs().list_tabs().len(), 2);
    assert_eq!(live_shell.tab_tree().nodes.len(), 2);
    assert_eq!(live_shell.url_bar().value, "https://www.rust-lang.org");

    // 2. Navigate to second URL -> back/forward/reload/stop
    let _ = live_shell.navigate_to_url("https://crates.io");
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert_eq!(live_shell.url_bar().value, "https://crates.io");
    assert!(live_shell.navigation_state().can_go_back);

    let _ = live_shell.navigate_back();
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert_eq!(live_shell.url_bar().value, "https://www.rust-lang.org");
    assert!(live_shell.navigation_state().can_go_forward);

    let _ = live_shell.navigate_forward();
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert_eq!(live_shell.url_bar().value, "https://crates.io");

    let _ = live_shell.reload_page();
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    let _ = live_shell.stop_loading();
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert!(!live_shell.navigation_state().is_loading);

    // 3. Close the second tab and confirm first tab remains active
    let active_id = app.tabs().active_tab().expect("active tab").id;
    let _ = live_shell.close_tab(active_id);
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert_eq!(app.tabs().list_tabs().len(), 1);
    assert_eq!(live_shell.tab_tree().nodes.len(), 1);

    // Re-sync preserves authoritative state
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(live_shell.tab_tree().nodes.len(), 1);
}

#[test]
fn desktop_settings_update_persists_all_fields_and_propagates_wcag_media_preferences() {
    use web_engine::WebEngineBackend as _;

    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    assert!(!app.web_engine().adblock_enabled());

    let updated = GranularSettingsModel {
        font_scale: 1.5,
        prefers_reduced_motion: true,
        high_contrast_mode: true,
        autonomy_level: AgentAutonomyLevel::Autonomous,
        adblock_enabled: true,
        strict_taint_firewall: true,
        zero_token_sleep_enabled: true,
        ..GranularSettingsModel::default()
    };

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::UpdateSettings(Box::new(
            updated.clone(),
        ))],
        None,
    );

    assert_eq!(app.ui().settings(), &updated);
    assert_eq!(live_shell.settings(), &updated);
    assert!(app.web_engine().adblock_enabled());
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

    // Disabling adblock propagates live back to PureRustWebEngine.
    let mut disabled = updated.clone();
    disabled.adblock_enabled = false;
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::UpdateSettings(Box::new(
            disabled.clone(),
        ))],
        None,
    );
    assert!(!app.web_engine().adblock_enabled());
    assert_eq!(live_shell.settings(), &disabled);

    // Repeated sync must NOT revert settings
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(live_shell.settings(), &disabled);
}

#[test]
fn desktop_settings_update_rejects_disabling_safety_invariants_without_mutating_state() {
    use web_engine::WebEngineBackend as _;

    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    let initial_settings = app.settings().clone();
    assert!(!app.web_engine().adblock_enabled());

    for (strict_taint_firewall, zero_token_sleep_enabled) in [(false, true), (true, false)] {
        let mut invalid = initial_settings.clone();
        invalid.adblock_enabled = true;
        invalid.strict_taint_firewall = strict_taint_firewall;
        invalid.zero_token_sleep_enabled = zero_token_sleep_enabled;
        // Simulate a stale/tampered UI shell before the desktop frame processes the action.
        live_shell.update_settings(invalid.clone());

        process_desktop_frame(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::UpdateSettings(Box::new(invalid))],
            None,
        );

        // Authoritative state and live web engine must remain untouched, and live_shell must revert.
        assert_eq!(app.settings(), &initial_settings);
        assert_eq!(live_shell.settings(), &initial_settings);
        assert!(app.config().privacy.strict_taint_firewall);
        assert!(app.config().agent.zero_token_sleep_enabled);
        assert!(!app.web_engine().adblock_enabled());

        let entries = app.action_log_store().snapshot();
        let error_entry = entries
            .iter()
            .rev()
            .find(|entry| entry.action_kind == "desktop.update_settings")
            .expect("expected desktop.update_settings rejection entry in action log");
        assert_eq!(error_entry.severity, ActionSeverity::Error);
        assert_eq!(error_entry.outcome, ActionOutcome::Failed);
        assert!(
            error_entry.summary.contains("rejected by security policy"),
            "expected security policy rejection summary, got: {}",
            error_entry.summary
        );

        let announcement = &live_shell.latest_announcement().message;
        assert!(
            announcement.contains("rejected by security policy"),
            "expected security policy rejection status announcement, got: {announcement}"
        );
    }
}

#[test]
fn desktop_browsing_store_mutations_remove_bookmarks_history_and_downloads() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();

    // Seed bookmark, history, and download through BrowserApp
    let _ = live_shell.navigate_to_url("https://doc.rust-lang.org");
    process_desktop_frame(&mut app, &mut live_shell, &[], None);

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
        None,
    );
    assert!(live_shell.bookmarks().entries.is_empty());
    assert!(live_shell.history().entries.is_empty());
    assert!(live_shell.downloads().items.is_empty());

    // Record another history visit and test ClearHistory
    let _ = live_shell.navigate_to_url("https://www.rust-lang.org");
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert!(!live_shell.history().entries.is_empty());

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ClearHistory],
        None,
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
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert_eq!(
        live_shell.translation_override().active_mode,
        AgentTranslationOverrideMode::UserRequestedLanguage("fr".to_owned())
    );

    // Reset to default English
    let _ = live_shell.set_agent_translation_override_default_english();
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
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
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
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
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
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
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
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
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert!(live_shell.tab_context_panel().active_context().is_some());

    // 4. AiInspectorCommand (pause -> resume)
    live_shell.push_ai_inspector_command(AiInspectorCommand::PauseAgent {
        reason: "human review".to_owned(),
    });
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert!(live_shell.ai_inspector().is_paused);

    live_shell.push_ai_inspector_command(AiInspectorCommand::ResumeAgent);
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert!(!live_shell.ai_inspector().is_paused);

    // 5. ActionLogCommand (clear all)
    live_shell.push_action_log_command(ActionLogCommand::ClearAll);
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert!(live_shell.action_log_viewer().entries.is_empty());

    // 6. PostCaptureMediaEditCommand (reset edits on missing capture surfaces redacted error)
    live_shell.push_media_edit_command(PostCaptureMediaEditCommand::ResetEdits {
        capture_id: "missing-capture".to_owned(),
    });
    process_desktop_frame(&mut app, &mut live_shell, &[], None);

    // 7. FileMetadataInspect (load invalid ref -> surfaces plain-language error cleanly)
    live_shell.push_metadata_inspector_command(FileMetadataInspectorCommand::InspectFile {
        file_ref: "nonexistent-file-id".to_owned(),
        intended_trust: TrustLevel::UserDirect,
    });
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    let meta_announcement = live_shell.latest_announcement();
    assert_eq!(
        meta_announcement.severity,
        browser_ui::AnnouncementSeverity::Error
    );
    assert!(
        meta_announcement
            .message
            .contains("Could not inspect that file")
            && !meta_announcement.message.contains("desktop."),
        "expected plain-language metadata inspector error announcement, got: {}",
        meta_announcement.message
    );

    // 8. TranslationOverride invalid language code surfaces plain-language error cleanly
    live_shell.push_translation_override_command(
        TranslationOverrideCommand::SetAgentTranslationOverride {
            override_mode: AgentTranslationOverrideMode::UserRequestedLanguage(
                "invalid!!lang".to_owned(),
            ),
            intended_trust: TrustLevel::UserDirect,
        },
    );
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    let trans_announcement = live_shell.latest_announcement();
    assert_eq!(
        trans_announcement.severity,
        browser_ui::AnnouncementSeverity::Error
    );
    assert!(
        trans_announcement
            .message
            .contains("Could not update the translation language")
            && !trans_announcement.message.contains("desktop."),
        "expected plain-language translation override error announcement, got: {}",
        trans_announcement.message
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
    process_desktop_frame(&mut app, &mut live_shell, &[], None);

    let announcement = live_shell.latest_announcement();
    assert_eq!(
        announcement.severity,
        browser_ui::AnnouncementSeverity::Error
    );
    assert_eq!(announcement.role, browser_ui::AccessibleRole::Alert);
    assert_eq!(
        announcement.politeness,
        browser_ui::LivePoliteness::Assertive
    );
    assert!(
        announcement
            .message
            .contains("Navigation blocked by security policy"),
        "expected plain-language blocked-navigation announcement, got: {}",
        announcement.message
    );
    assert!(
        !announcement.message.contains("desktop.")
            && !announcement.message.contains("Desktop action '"),
        "announcement must not expose raw desktop action keys: {}",
        announcement.message
    );
    assert!(
        !announcement.message.contains("supersecret123"),
        "query credential must not leak into status announcement"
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
    process_desktop_frame(&mut app, &mut live_shell, &[], None);

    assert!(
        live_shell.is_accessibility_attached(),
        "sync_shell_from_app must never detach AccessKitBridge"
    );
    assert_eq!(
        live_shell.accessibility_snapshot().url_bar.value,
        "https://www.rust-lang.org"
    );
}

#[test]
fn desktop_headless_button_keeps_window_attached_preserves_tabs_and_allows_return_to_human() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    let tab_id = app
        .open_tab("https://www.rust-lang.org")
        .expect("open second tab before switching to Headless");
    let tab_count_before = app.tabs().list_tabs().len();

    // Simulate initial surface attachment completed before frame loop.
    let mut host = WgpuEguiUiHost::default();
    for cmd in app.drain_host_commands() {
        if let Ok(Some(ev)) = host.apply_command(cmd) {
            app.process_host_event(ev);
        }
    }
    assert!(host.attachment_state().is_attached());

    let proxy = WgpuHostProxy::recording();
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::RequestControlMode(
            ControlMode::HeadlessGrounding,
        )],
        Some(&proxy),
    );

    assert!(
        app.drain_host_commands().is_empty(),
        "process_desktop_frame must drain HostBridgeState commands continuously"
    );
    let forwarded = proxy.drain_recorded_commands();
    assert!(
        !forwarded.contains(&UiHostCommand::DetachSurface),
        "clicking Headless in desktop GUI must NOT emit DetachSurface or close the window: {forwarded:?}"
    );
    assert!(host.attachment_state().is_attached());
    assert_eq!(host.event_loop_generation(), 1);
    assert_eq!(app.status_summary().execution_mode, ExecutionMode::Gui);
    assert_eq!(
        app.orchestrator().handoff().state(),
        HandoffState::Active {
            mode: ControlMode::HeadlessGrounding,
        }
    );
    assert_eq!(
        live_shell.handoff_switch().active_mode,
        ControlMode::HeadlessGrounding
    );
    assert_eq!(app.tabs().list_tabs().len(), tab_count_before);
    assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab_id));

    // Returning to Human browsing mode from Headless Grounding works cleanly in-window.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::RequestControlMode(
            ControlMode::HumanGui,
        )],
        Some(&proxy),
    );
    assert!(host.attachment_state().is_attached());
    assert_eq!(
        app.orchestrator().handoff().state(),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        }
    );
    assert_eq!(
        live_shell.handoff_switch().active_mode,
        ControlMode::HumanGui
    );
    assert_eq!(app.tabs().list_tabs().len(), tab_count_before);
    assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab_id));
}

#[test]
fn desktop_emergency_stop_opens_modal_reopens_on_human_click_and_recovers_safely() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::AutonomousAgent);
    sync_shell_from_app(&app, &mut live_shell);

    // 1. Clicking Emergency Stop opens SafetyPromptModel and enters WaitingForHuman.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::EmergencyStop],
        None,
    );
    assert_eq!(
        app.orchestrator().handoff().state(),
        HandoffState::WaitingForHuman {
            reason: HandoffReason::ManualEmergencyStop,
            previous_mode: ControlMode::AutonomousAgent,
            token_emissions_suspended: true,
        }
    );
    assert!(
        live_shell.active_safety_prompt().is_some(),
        "EmergencyStop must open blocking SafetyPromptModel"
    );

    // 2. Escape dismisses the modal while keeping WaitingForHuman fail-closed.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::DismissSafetyPrompt],
        None,
    );
    assert!(live_shell.active_safety_prompt().is_none());
    assert!(matches!(
        app.orchestrator().handoff().state(),
        HandoffState::WaitingForHuman { .. }
    ));

    // 3. Clicking Human while WaitingForHuman is active re-opens the recovery modal
    //    without bypassing WaitingForHuman.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::RequestControlMode(
            ControlMode::HumanGui,
        )],
        None,
    );
    assert!(matches!(
        app.orchestrator().handoff().state(),
        HandoffState::WaitingForHuman { .. }
    ));
    assert!(
        live_shell.active_safety_prompt().is_some(),
        "clicking Human during WaitingForHuman must re-open recovery SafetyPromptModel"
    );

    // 4. Resolving TakeManualControl exits WaitingForHuman and clears the modal.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ResolveSafetyPrompt {
            action: SafetyPromptActionKind::TakeManualControl,
            pre_auth: None,
        }],
        None,
    );
    assert_eq!(
        app.orchestrator().handoff().state(),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        }
    );
    assert!(live_shell.active_safety_prompt().is_none());
    assert!(!app.ui().emergency_stop_triggered());
    assert_eq!(
        app.tabs().active_tab().expect("active tab").state,
        TabState::Ready
    );

    // 5. Direct UiCommand::EmergencyStop via handle_input_command also opens SafetyPromptModel
    //    and ResumeAgent exits WaitingForHuman and clears the modal.
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::AutonomousAgent);
    let _ = app.handle_input_command(InputEvent::EmergencyStopHotkey);
    sync_shell_from_app(&app, &mut live_shell);
    assert!(live_shell.active_safety_prompt().is_some());

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ResolveSafetyPrompt {
            action: SafetyPromptActionKind::ResumeAgent,
            pre_auth: None,
        }],
        None,
    );
    assert_eq!(
        app.orchestrator().handoff().state(),
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent,
        }
    );
    assert!(live_shell.active_safety_prompt().is_none());
    assert!(!app.ui().emergency_stop_triggered());
}

#[test]
fn desktop_ai_inspector_routes_pause_resume_redact_and_directive_with_bridge_channel_id() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    let channel = BridgeChannelId::new("a2a-bridge");

    app.bridge_register_participant(ParticipantDescriptor::new(
        "planner-1",
        ParticipantRole::AiAgent,
        "Planner 1",
        TrustLevel::ExternalToolOutput,
        vec!["inspect".to_owned()],
    ))
    .expect("register planner");
    app.bridge_register_participant(ParticipantDescriptor::new(
        "worker-2",
        ParticipantRole::AiAgent,
        "Worker 2",
        TrustLevel::ExternalToolOutput,
        vec!["inspect".to_owned()],
    ))
    .expect("register worker");

    let sent = app
        .bridge_send_message(BridgeMessageRequest {
            channel_id: channel.clone(),
            sender_id: "planner-1".to_owned(),
            recipient_id: Some("worker-2".to_owned()),
            trust_level: TrustLevel::ExternalToolOutput,
            payload_summary: "Inspect checkout cart details".to_owned(),
            payload_body: "Inspect checkout cart details".to_owned(),
            source_sequence_id: None,
            requested_capability: None,
            writes_state: false,
        })
        .expect("bridge message should send");
    sync_shell_from_app(&app, &mut live_shell);

    assert_eq!(
        live_shell.ai_inspector().active_bridge_channel(),
        Some("a2a-bridge")
    );

    // 1. Pause reaches MultiAgentBridge on "a2a-bridge"
    live_shell.push_ai_inspector_command(AiInspectorCommand::PauseAgent {
        reason: "human inspection".to_owned(),
    });
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert!(
        app.multi_agent_bridge()
            .inspect_live_stream(0, 20)
            .paused_channels
            .contains(&channel),
        "PauseAgent must pause the selected MultiAgentBridge channel"
    );

    // 2. Resume reaches MultiAgentBridge on "a2a-bridge"
    live_shell.push_ai_inspector_command(AiInspectorCommand::ResumeAgent);
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert!(
        !app.multi_agent_bridge()
            .inspect_live_stream(0, 20)
            .paused_channels
            .contains(&channel),
        "ResumeAgent must resume the selected MultiAgentBridge channel"
    );

    // 3. RedactEntry reaches MultiAgentBridge on "a2a-bridge"
    live_shell.push_ai_inspector_command(AiInspectorCommand::RedactEntry {
        entry_id: sent.sequence_id,
    });
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    let snapshot_after_redact = app.bridge_inspect_stream(0, 20);
    let redacted_msg = snapshot_after_redact
        .messages
        .iter()
        .find(|m| m.sequence_id == sent.sequence_id)
        .expect("original bridge message should exist");
    assert_eq!(redacted_msg.payload_summary, "[REDACTED]");

    // 4. InjectDirective reaches MultiAgentBridge on "a2a-bridge"
    live_shell.push_ai_inspector_command(AiInspectorCommand::InjectDirective {
        directive: "Confirm shipping total before submitting".to_owned(),
    });
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    let snapshot_after_directive = app.bridge_inspect_stream(0, 20);
    assert!(
        snapshot_after_directive.messages.iter().any(|m| {
            m.channel_id == channel
                && m.payload_summary
                    .contains("Confirm shipping total before submitting")
        }),
        "InjectDirective must inject a human directive onto the selected MultiAgentBridge channel"
    );
}

#[test]
fn desktop_action_log_export_surfaces_payload_in_viewer_and_announces_status() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    app.record_action_log(BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        "navigate",
        "Opened https://example.org/?token=topsecret999",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));
    sync_shell_from_app(&app, &mut live_shell);

    live_shell.push_action_log_command(ActionLogCommand::Export {
        format: ActionLogFileFormat::Json,
        filter: ActionLogFilter::all(),
    });
    process_desktop_frame(&mut app, &mut live_shell, &[], None);

    assert_eq!(
        live_shell.action_log_viewer().last_export_format,
        Some(ActionLogFileFormat::Json)
    );
    let payload = live_shell
        .action_log_viewer()
        .last_export_payload
        .as_deref()
        .expect("export payload must be stored in viewer model");
    assert!(payload.contains("navigate"));
    assert!(
        !payload.contains("topsecret999"),
        "exported action log payload must be redacted"
    );
    let announcement = &live_shell.latest_announcement().message;
    assert!(
        announcement.contains("Exported redacted action log as JSON"),
        "expected polite export announcement, got: {announcement}"
    );
}

#[test]
fn desktop_window_resized_callback_syncs_browser_app_and_web_engine_viewport_metrics() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    let mut host = WgpuEguiUiHost::default();
    let _ = host
        .attach_surface(ViewportSize::new(1280, 800, 1.0))
        .expect("attach should succeed");

    let resized = host.handle_window_resized(2880, 1800, 2.0, |viewport| {
        app.handle_viewport_resize(viewport, SafeAreaInsets::default());
        live_shell.update_viewport(viewport, SafeAreaInsets::default());
    });

    assert_eq!(resized, ViewportSize::new(1440, 900, 2.0));
    let engine_metrics = app.web_engine().viewport_metrics();
    assert_eq!(engine_metrics.width, 1440);
    assert_eq!(engine_metrics.height, 900);
    assert!((engine_metrics.scale_factor - 2.0).abs() < f32::EPSILON);
    assert_eq!(
        live_shell.layout().viewport,
        ViewportSize::new(1440, 900, 2.0)
    );
}

#[test]
fn desktop_process_frame_executes_viewport_activation_and_set_value_actions() {
    use browser_ui::{
        AccessKitBridge, AccessibilityActionKind, InputEvent, InputOutcome, ShellActionCommand,
    };
    use web_engine::WebEngineBackend;

    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    let html = r#"<html><head><title>A11y Form</title></head><body>
        <input id="agree" type="checkbox" role="checkbox" aria-checked="false" />
        <input id="email" type="text" value="" />
        <a id="docs" href="about:blank">Docs</a>
    </body></html>"#;
    app.orchestrator_mut()
        .engine_mut()
        .load_html("https://example.org/form", html);
    app.sync_viewport_accessibility();
    sync_shell_from_app(&app, &mut live_shell);

    let graph = app.orchestrator().engine().extract_semantic_graph();
    let checkbox_id = graph
        .nodes
        .iter()
        .find(|(_, n)| n.attributes.get("id").map(String::as_str) == Some("agree"))
        .map(|(id, _)| id.0)
        .expect("checkbox node");
    let textbox_id = graph
        .nodes
        .iter()
        .find(|(_, n)| n.attributes.get("id").map(String::as_str) == Some("email"))
        .map(|(id, _)| id.0)
        .expect("textbox node");

    // 1. Accessibility Click on checkbox toggles aria-checked="true" inside PureRustWebEngine.
    let click_outcome = live_shell.handle_input_command(InputEvent::AccessibilityAction {
        target_node_id: AccessKitBridge::VIEWPORT_NODE_ID_BASE + checkbox_id,
        action: AccessibilityActionKind::Click,
    });
    if let InputOutcome::Command(cmd) = click_outcome {
        live_shell.push_shell_command(ShellActionCommand::Core(cmd));
    }
    process_desktop_frame(&mut app, &mut live_shell, &[], None);

    let updated_sub = live_shell
        .viewport_accessibility()
        .expect("viewport subtree");
    assert_eq!(updated_sub.nodes[&checkbox_id].checked, Some(true));

    // 2. Accessibility SetValue on textbox updates DOM value attribute and refreshes subtree.
    let val_outcome = live_shell.handle_input_command(InputEvent::AccessibilityAction {
        target_node_id: AccessKitBridge::VIEWPORT_NODE_ID_BASE + textbox_id,
        action: AccessibilityActionKind::SetValue {
            value: "ada@example.org".to_owned(),
        },
    });
    if let InputOutcome::Command(cmd) = val_outcome {
        live_shell.push_shell_command(ShellActionCommand::Core(cmd));
    }
    process_desktop_frame(&mut app, &mut live_shell, &[], None);

    let updated_sub_2 = live_shell
        .viewport_accessibility()
        .expect("viewport subtree");
    assert_eq!(
        updated_sub_2.nodes[&textbox_id].value.as_deref(),
        Some("ada@example.org")
    );
}

#[test]
fn desktop_omnibox_bare_domain_rasterizes_and_presents_non_empty_rgba_frame_to_wgpu_host() {
    use std::fmt::Write as _;
    use std::sync::Arc;

    use browser_ui::{FrameSurfaceUpdate, ViewportSurfaceBinding};
    use web_engine::InMemoryHttpFetcher;

    use crate::desktop_host::{
        drain_bridge_commands, present_active_page_frame, send_active_page_frame,
    };

    let (mut app, mut live_shell) = make_desktop_app_and_shell();

    // Seed deterministic HTML pages via InMemoryHttpFetcher so the test exercises real HTTP
    // fetch + html5ever + layout + CpuSoftwareRenderer/vello_cpu rasterization without network I/O.
    // Include enough block paragraph elements so the laid-out document exceeds viewport height
    // under both Taffy (`layout` feature) and the `--no-default-features` fallback layout.
    let mut tall_paragraphs = String::new();
    for idx in 1..=50 {
        let _ = writeln!(
            tall_paragraphs,
            "<p>Search result #{idx}: Pure Rust browser rendering and scrolling verification.</p>"
        );
    }
    let google_html = format!(
        r#"<html><head><title>Google</title></head><body>
            <header style="width: 800px; height: 80px;"><h1>Google Search</h1></header>
            <main style="width: 800px; height: 1800px;">
                <input id="q" type="text" value="Pure Rust browser" style="width: 400px; height: 40px;" />
                <button style="width: 120px; height: 36px;">Search</button>
                {tall_paragraphs}
            </main>
        </body></html>"#
    );
    let fetcher = InMemoryHttpFetcher::new()
        .with_html(
            "https://google.com",
            &google_html,
            std::collections::BTreeMap::new(),
        )
        .with_html(
            "https://example.org",
            r#"<html><head><title>Example</title></head><body><main><h1>Example Domain</h1></main></body></html>"#,
            std::collections::BTreeMap::new(),
        );
    app.with_http_fetcher(Arc::new(fetcher));

    let mut host = WgpuEguiUiHost::default();
    assert!(drain_bridge_commands(&mut app, &mut host) >= 1);
    assert!(host.attachment_state().is_attached());

    // 1. Startup frame presentation binds a real CPU RGBA texture immediately.
    present_active_page_frame(&app, &mut host).expect("startup frame should present");
    assert_eq!(host.presented_frames(), 1);
    assert!(matches!(
        host.viewport_textures().active_binding(),
        Some(ViewportSurfaceBinding::CpuFallback { .. })
    ));

    // 2. Typing bare domain `google.com` in the desktop omnibox normalizes to `https://google.com`,
    //    fetches/rasterizes the page, and queues a non-empty RGBA frame on WgpuHostProxy.
    let proxy = WgpuHostProxy::recording();
    let _ = live_shell.navigate_to_url("google.com");
    process_desktop_frame(&mut app, &mut live_shell, &[], Some(&proxy));

    assert_eq!(
        app.tabs().active_tab().map(|t| t.url.as_str()),
        Some("https://google.com")
    );
    assert_eq!(live_shell.url_bar().value, "https://google.com");

    let frames = proxy.drain_recorded_frames();
    assert_eq!(
        frames.len(),
        1,
        "omnibox navigation must emit a rendered RGBA frame"
    );
    let nav_frame = &frames[0];
    assert!(nav_frame.width > 0 && nav_frame.height > 0);
    assert_eq!(
        nav_frame.rgba_bytes.len(),
        (nav_frame.width as usize) * (nav_frame.height as usize) * 4
    );
    assert!(
        nav_frame.rgba_bytes.iter().any(|&b| b != 0),
        "rendered RGBA frame must contain non-zero pixel data"
    );

    // Present the rasterized frame onto WgpuEguiUiHost and confirm binding & chrome render.
    let update = FrameSurfaceUpdate::cpu_rgba(
        nav_frame.viewport,
        nav_frame.width,
        nav_frame.height,
        &nav_frame.rgba_bytes,
        Vec::new(),
        nav_frame.frame_sequence,
    );
    host.present_frame(&update)
        .expect("navigated page RGBA frame should present to WgpuEguiUiHost");
    assert_eq!(host.presented_frames(), 2);
    assert!(matches!(
        host.viewport_textures().active_binding(),
        Some(ViewportSurfaceBinding::CpuFallback { width, height, .. })
            if width == nav_frame.width && height == nav_frame.height
    ));

    // 3. Reload emits a refreshed RGBA frame.
    let _ = live_shell.reload_page();
    process_desktop_frame(&mut app, &mut live_shell, &[], Some(&proxy));
    assert_eq!(proxy.drain_recorded_frames().len(), 1);

    // 4. Scroll emits a refreshed RGBA frame when the page scrolls.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ScrollViewport {
            delta_x: 0.0,
            delta_y: -120.0,
        }],
        Some(&proxy),
    );
    let (_, scroll_y) = app.web_engine().scroll_offset();
    assert!(scroll_y > 0.0, "scrolling down must advance scroll_y");
    assert_eq!(proxy.drain_recorded_frames().len(), 1);

    // 5. Tab switch emits a refreshed RGBA frame.
    let first_tab = app.tabs().active_tab().expect("first tab").id;
    let second_tab = app
        .open_tab("https://example.org")
        .expect("second tab should open");
    assert_ne!(first_tab, second_tab);
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::SelectTab(first_tab)],
        Some(&proxy),
    );
    assert_eq!(proxy.drain_recorded_frames().len(), 1);

    // 6. Resize emits a refreshed RGBA frame at the new dimensions.
    let resized = ViewportSize::new(1024, 640, 1.0);
    app.handle_viewport_resize(resized, SafeAreaInsets::default());
    live_shell.update_viewport(resized, SafeAreaInsets::default());
    send_active_page_frame(&app, &proxy).expect("resized frame should enqueue");
    let resized_frames = proxy.drain_recorded_frames();
    assert_eq!(resized_frames.len(), 1);
    assert_eq!(resized_frames[0].width, 1024);
    assert_eq!(resized_frames[0].height, 640);
}

#[test]
fn classify_unix_display_status_handles_x11_xwayland_wayland_only_empty_and_unset() {
    use std::ffi::OsStr;

    use crate::desktop_host::{DesktopDisplayStatus, classify_unix_display_status};

    // Native X11: DISPLAY set, WAYLAND_DISPLAY unset -> Available
    assert_eq!(
        classify_unix_display_status(Some(OsStr::new(":0")), None),
        DesktopDisplayStatus::Available
    );

    // XWayland: both DISPLAY and WAYLAND_DISPLAY set -> Available
    assert_eq!(
        classify_unix_display_status(Some(OsStr::new(":0")), Some(OsStr::new("wayland-0"))),
        DesktopDisplayStatus::Available
    );

    // Wayland-only: DISPLAY unset, WAYLAND_DISPLAY set -> WaylandOnlyUnsupported
    assert_eq!(
        classify_unix_display_status(None, Some(OsStr::new("wayland-0"))),
        DesktopDisplayStatus::WaylandOnlyUnsupported
    );

    // Wayland-only with empty DISPLAY="": -> WaylandOnlyUnsupported
    assert_eq!(
        classify_unix_display_status(Some(OsStr::new("")), Some(OsStr::new("wayland-0"))),
        DesktopDisplayStatus::WaylandOnlyUnsupported
    );

    // Wayland-only with whitespace-only DISPLAY="   ": -> WaylandOnlyUnsupported
    assert_eq!(
        classify_unix_display_status(Some(OsStr::new("   ")), Some(OsStr::new("wayland-0"))),
        DesktopDisplayStatus::WaylandOnlyUnsupported
    );

    // Empty DISPLAY="" and unset WAYLAND_DISPLAY -> Unavailable
    assert_eq!(
        classify_unix_display_status(Some(OsStr::new("")), None),
        DesktopDisplayStatus::Unavailable
    );

    // Unset DISPLAY and empty WAYLAND_DISPLAY="" -> Unavailable
    assert_eq!(
        classify_unix_display_status(None, Some(OsStr::new(""))),
        DesktopDisplayStatus::Unavailable
    );

    // Both empty -> Unavailable
    assert_eq!(
        classify_unix_display_status(Some(OsStr::new("")), Some(OsStr::new(""))),
        DesktopDisplayStatus::Unavailable
    );

    // Both unset -> Unavailable
    assert_eq!(
        classify_unix_display_status(None, None),
        DesktopDisplayStatus::Unavailable
    );
}

#[test]
fn desktop_update_settings_persists_all_fields_to_config_toml_and_reloads() {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use browser_core::CONFIG_SCHEMA_VERSION;
    use browser_ui::{ShortcutAction, ShortcutBinding};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!(
        "rust-browser-desktop-cfg-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&root);
    let config_path = root.join("profile").join("config.toml");

    let (app, mut live_shell) = make_desktop_app_and_shell();
    let mut app = app.with_config_path(&config_path);
    assert_eq!(app.config_path(), Some(config_path.as_path()));

    let mut updated = GranularSettingsModel {
        adblock_enabled: false,
        strict_taint_firewall: true,
        zero_token_sleep_enabled: true,
        autonomy_level: AgentAutonomyLevel::Autonomous,
        high_contrast_mode: true,
        font_scale: 1.8,
        prefers_reduced_motion: true,
        ui_language: "fr-CA".to_owned(),
        ..GranularSettingsModel::default()
    };
    updated.remap_shortcut(
        ShortcutAction::ToggleTabSidebar,
        ShortcutBinding::new("Y", true, false, false, false),
    );

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::UpdateSettings(Box::new(
            updated.clone(),
        ))],
        None,
    );

    assert!(
        config_path.is_file(),
        "UpdateSettings must create missing parent directory and write config.toml"
    );
    assert!(!web_engine::WebEngineBackend::adblock_enabled(
        app.web_engine()
    ));
    let raw_toml = fs::read_to_string(&config_path).expect("read persisted config.toml");
    assert!(raw_toml.contains("schema_version = 1"));

    let reloaded = BrowserConfig::load_or_migrate_file(&config_path)
        .expect("persisted config.toml must reload cleanly");
    assert_eq!(reloaded.source_schema_version, Some(CONFIG_SCHEMA_VERSION));
    assert!(!reloaded.migrated);
    let reloaded_settings = GranularSettingsModel::from_config(&reloaded.config);
    assert_eq!(reloaded_settings, updated);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn desktop_update_settings_write_failure_records_redacted_error_and_announces_status() {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir_as_config = std::env::temp_dir().join(format!(
        "rust-browser-desktop-cfg-fail-Bearer-secret123-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir_as_config);
    fs::create_dir_all(&dir_as_config).expect("create directory occupying config path");

    let (app, mut live_shell) = make_desktop_app_and_shell();
    // Point config_path directly at an existing directory so save_to_file fails closed.
    let mut app = app.with_config_path(&dir_as_config);

    let updated = GranularSettingsModel {
        high_contrast_mode: true,
        font_scale: 1.5,
        ..GranularSettingsModel::default()
    };

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::UpdateSettings(Box::new(
            updated.clone(),
        ))],
        None,
    );

    // Settings still apply in-memory for the active session.
    assert_eq!(app.settings(), &updated);
    assert_eq!(live_shell.settings(), &updated);

    // A redacted desktop error entry must be recorded in action_log_store.
    let entries = app.action_log_store().snapshot();
    let error_entry = entries
        .iter()
        .rev()
        .find(|entry| entry.action_kind == "desktop.update_settings")
        .expect("expected desktop.update_settings failure entry in action log");
    assert_eq!(error_entry.severity, ActionSeverity::Error);
    assert_eq!(error_entry.outcome, ActionOutcome::Failed);
    assert!(
        error_entry.summary.contains("Could not save settings"),
        "expected plain-language failure summary, got: {}",
        error_entry.summary
    );

    // Live-region status announcement must surface the failure instead of failing silently.
    let announcement = &live_shell.latest_announcement().message;
    assert!(
        announcement.contains("Could not save settings"),
        "expected failure status announcement, got: {announcement}"
    );

    let _ = fs::remove_dir_all(&dir_as_config);
}

#[test]
fn desktop_gui_startup_and_process_frame_mount_and_update_viewport_accessibility_without_hot_swap()
{
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use web_engine::InMemoryHttpFetcher;

    let fetcher = InMemoryHttpFetcher::new()
        .with_html(
            "https://start.example/home",
            "<html><head><title>Start Home</title></head><body><main><h1>Welcome Home</h1></main></body></html>",
            BTreeMap::new(),
        )
        .with_html(
            "https://next.example/docs",
            "<html><head><title>Next Docs</title></head><body><main><h1>API Reference</h1></main></body></html>",
            BTreeMap::new(),
        );

    let config = BrowserConfig {
        execution_mode: ExecutionMode::Gui,
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1280, 800, 1.0),
    );
    app.with_http_fetcher(Arc::new(fetcher));

    // Startup mounts viewport accessibility without calling hot_swap_mode.
    let mut live_shell = prepare_desktop_live_shell(&mut app);
    assert!(
        live_shell.viewport_accessibility().is_some(),
        "desktop GUI startup must mount viewport accessibility on live_shell without hot_swap_mode"
    );

    // Navigating through process_desktop_frame refreshes live_shell.viewport_accessibility().
    let _ = live_shell.navigate_to_url("https://start.example/home");
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    let home_subtree = live_shell
        .viewport_accessibility()
        .expect("viewport subtree mounted after first navigation");
    assert!(
        home_subtree
            .nodes
            .values()
            .any(|node| node.name.contains("Welcome Home")),
        "expected 'Welcome Home' in mounted viewport accessibility subtree"
    );

    let _ = live_shell.navigate_to_url("https://next.example/docs");
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    let docs_subtree = live_shell
        .viewport_accessibility()
        .expect("viewport subtree updated after second navigation");
    assert!(
        docs_subtree
            .nodes
            .values()
            .any(|node| node.name.contains("API Reference")),
        "expected 'API Reference' in updated viewport accessibility subtree"
    );
    assert!(
        !docs_subtree
            .nodes
            .values()
            .any(|node| node.name.contains("Welcome Home")),
        "stale page content must be replaced in updated viewport accessibility subtree"
    );
}

#[test]
fn desktop_scroll_viewport_action_resyncs_viewport_accessibility_on_app_and_live_shell() {
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Gui,
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1024, 360, 1.0),
    );
    let mut html = String::from("<html><head><title>Tall Desktop</title></head><body><main>");
    for i in 0..30 {
        html.push_str(&format!("<p style=\"height: 40px;\">Item {i}</p>"));
    }
    html.push_str("<button style=\"height: 40px;\">Footer Button</button></main></body></html>");
    app.web_engine_mut()
        .load_html("https://desktop-scroll.example", &html);

    let mut live_shell = prepare_desktop_live_shell(&mut app);
    let before_subtree = live_shell
        .viewport_accessibility()
        .expect("initial viewport subtree")
        .clone();
    assert_eq!(before_subtree.scroll_y, 0.0);
    let footer_id = before_subtree
        .nodes
        .values()
        .find(|n| n.name.contains("Footer Button"))
        .expect("footer button")
        .id;
    let before_y = before_subtree.nodes[&footer_id]
        .viewport_bounds
        .expect("before bounds")
        .y;

    // Negative delta_y wheel event scrolls down (scroll_by(-delta_x, -delta_y)).
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ScrollViewport {
            delta_x: 0.0,
            delta_y: -150.0,
        }],
        None,
    );
    assert!((app.web_engine().scroll_offset().1 - 150.0).abs() < 0.01);
    let app_subtree = app
        .ui()
        .viewport_accessibility()
        .expect("updated viewport subtree on app after scroll");
    assert!((app_subtree.scroll_y - 150.0).abs() < 0.01);
    let after_subtree = live_shell
        .viewport_accessibility()
        .expect("updated viewport subtree after scroll");
    assert!((after_subtree.scroll_y - 150.0).abs() < 0.01);
    let after_y = after_subtree.nodes[&footer_id]
        .viewport_bounds
        .expect("after bounds")
        .y;
    assert!(
        (after_y - (before_y - 150.0)).abs() < 0.01,
        "expected viewport_bounds.y to shift by -150.0 (before={before_y}, after={after_y})"
    );
}

#[test]
fn desktop_navigation_failures_paint_about_error_and_announce_plain_language_while_policy_blocks_do_not()
 {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use browser_ui::UiCommand;
    use web_engine::{
        HttpFetchError, HttpFetcher, HttpRequest, HttpResponse, HttpResponseMetadata,
        WebEngineBackend,
    };

    #[derive(Clone)]
    enum RouteOutcome {
        Html { final_url: String, body: String },
        Err(HttpFetchError),
    }

    struct ToggleFetcher {
        routes: Mutex<BTreeMap<String, RouteOutcome>>,
    }

    impl ToggleFetcher {
        fn new() -> Self {
            Self {
                routes: Mutex::new(BTreeMap::new()),
            }
        }

        fn set_html(&self, url: &str, final_url: &str, body: &str) {
            self.routes.lock().expect("routes").insert(
                url.to_owned(),
                RouteOutcome::Html {
                    final_url: final_url.to_owned(),
                    body: body.to_owned(),
                },
            );
        }

        fn set_error(&self, url: &str, err: HttpFetchError) {
            self.routes
                .lock()
                .expect("routes")
                .insert(url.to_owned(), RouteOutcome::Err(err));
        }
    }

    impl HttpFetcher for ToggleFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            let outcome = self
                .routes
                .lock()
                .expect("routes")
                .get(&request.url)
                .cloned()
                .unwrap_or_else(|| {
                    RouteOutcome::Err(HttpFetchError::DnsResolutionFailed {
                        redacted_url: request.url.clone(),
                        reason: "dns lookup failed".to_owned(),
                    })
                });
            match outcome {
                RouteOutcome::Html { final_url, body } => Ok(HttpResponse {
                    metadata: HttpResponseMetadata {
                        final_url,
                        status_code: 200,
                        content_type: Some("text/html; charset=utf-8".to_owned()),
                        content_language: None,
                        x_robots_tag: None,
                        tdm_reservation: None,
                        tdm_policy: None,
                        headers: BTreeMap::new(),
                        raw_headers: Vec::new(),
                    },
                    body: body.into_bytes(),
                }),
                RouteOutcome::Err(err) => Err(err),
            }
        }
    }

    let fetcher = Arc::new(ToggleFetcher::new());
    fetcher.set_html(
        "https://alpha.example/one",
        "https://alpha.example/one",
        "<html><head><title>Alpha</title></head><body><h1>Alpha</h1></body></html>",
    );
    fetcher.set_html(
        "https://alpha.example/two",
        "https://alpha.example/two",
        "<html><head><title>Beta</title></head><body><h1>Beta</h1></body></html>",
    );
    fetcher.set_html(
        "https://tab2.example/home",
        "https://tab2.example/home",
        "<html><head><title>Tab Two</title></head><body><h1>Tab Two</h1></body></html>",
    );

    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
    let proxy = WgpuHostProxy::recording();

    // Seed history: alpha/one -> alpha/two.
    let _ = live_shell.navigate_to_url("https://alpha.example/one");
    process_desktop_frame(&mut app, &mut live_shell, &[], Some(&proxy));
    let _ = live_shell.navigate_to_url("https://alpha.example/two");
    process_desktop_frame(&mut app, &mut live_shell, &[], Some(&proxy));
    let _ = proxy.drain_recorded_frames();

    // 1. Omnibox DNS failure paints about:error and publishes plain-language announcement.
    fetcher.set_error(
        "https://offline.example/secret?token=leaked_secret_42",
        HttpFetchError::DnsResolutionFailed {
            redacted_url: "https://offline.example/secret".to_owned(),
            reason: "NXDOMAIN".to_owned(),
        },
    );
    let _ = live_shell.navigate_to_url("https://offline.example/secret?token=leaked_secret_42");
    process_desktop_frame(&mut app, &mut live_shell, &[], Some(&proxy));
    assert_eq!(app.web_engine().current_url(), "about:error");
    assert_eq!(
        proxy.drain_recorded_frames().len(),
        1,
        "omnibox NavigationFailed must emit a viewport frame for about:error"
    );
    let omnibox_msg = live_shell.latest_announcement().message.clone();
    assert!(
        omnibox_msg.contains("Unable to load page"),
        "expected plain-language announcement, got: {omnibox_msg}"
    );
    assert!(
        !omnibox_msg.contains("Desktop action 'desktop.browser_control' failed:")
            && !omnibox_msg.contains("leaked_secret_42")
            && !omnibox_msg.contains("NXDOMAIN"),
        "announcement must not contain raw desktop prefix or engine internals: {omnibox_msg}"
    );

    // 2. Navigate back failure paints about:error.
    fetcher.set_error(
        "https://alpha.example/one",
        HttpFetchError::DnsResolutionFailed {
            redacted_url: "https://alpha.example/one".to_owned(),
            reason: "offline".to_owned(),
        },
    );
    let _ = live_shell.navigate_back();
    process_desktop_frame(&mut app, &mut live_shell, &[], Some(&proxy));
    assert_eq!(app.web_engine().current_url(), "about:error");
    assert_eq!(
        proxy.drain_recorded_frames().len(),
        1,
        "NavigateBack NavigationFailed must repaint about:error"
    );

    // 2b. Restore alpha/one, navigate back successfully, then break alpha/two and verify NavigateForward paints about:error.
    fetcher.set_html(
        "https://alpha.example/one",
        "https://alpha.example/one",
        "<html><head><title>Alpha</title></head><body><h1>Alpha</h1></body></html>",
    );
    let _ = live_shell.navigate_back();
    process_desktop_frame(&mut app, &mut live_shell, &[], Some(&proxy));
    let _ = proxy.drain_recorded_frames();

    fetcher.set_error(
        "https://alpha.example/two",
        HttpFetchError::DnsResolutionFailed {
            redacted_url: "https://alpha.example/two".to_owned(),
            reason: "offline".to_owned(),
        },
    );
    let _ = live_shell.navigate_forward();
    process_desktop_frame(&mut app, &mut live_shell, &[], Some(&proxy));
    assert_eq!(app.web_engine().current_url(), "about:error");
    assert_eq!(
        proxy.drain_recorded_frames().len(),
        1,
        "NavigateForward NavigationFailed must repaint about:error"
    );

    // 3. Reload failure paints about:error.
    fetcher.set_error(
        "https://alpha.example/one",
        HttpFetchError::DnsResolutionFailed {
            redacted_url: "https://alpha.example/one".to_owned(),
            reason: "offline".to_owned(),
        },
    );
    let _ = live_shell.reload_page();
    process_desktop_frame(&mut app, &mut live_shell, &[], Some(&proxy));
    assert_eq!(app.web_engine().current_url(), "about:error");
    assert_eq!(
        proxy.drain_recorded_frames().len(),
        1,
        "ReloadPage NavigationFailed must repaint about:error"
    );

    // 4. Open second tab (healthy), then break tab1 and verify SelectTab via UiCommand and ChromeRenderAction repaint about:error.
    let tab1_id = app.tabs().active_tab().expect("tab1").id;
    let tab2_id = app
        .open_tab("https://tab2.example/home")
        .expect("open healthy tab2");
    assert_ne!(tab1_id, tab2_id);
    sync_shell_from_app(&app, &mut live_shell);
    let _ = proxy.drain_recorded_frames();

    live_shell.push_shell_command(ShellActionCommand::Core(UiCommand::SelectTab {
        tab_id: tab1_id,
    }));
    process_desktop_frame(&mut app, &mut live_shell, &[], Some(&proxy));
    assert_eq!(app.web_engine().current_url(), "about:error");
    assert_eq!(
        proxy.drain_recorded_frames().len(),
        1,
        "UiCommand::SelectTab NavigationFailed must repaint about:error"
    );
    assert!(
        !live_shell
            .latest_announcement()
            .message
            .contains("Desktop action 'desktop.select_tab' failed:")
    );

    // Restore healthy tab2 then test ChromeRenderAction::SelectTab failure.
    app.activate_tab(tab2_id).expect("restore tab2");
    let _ = proxy.drain_recorded_frames();
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::SelectTab(tab1_id)],
        Some(&proxy),
    );
    assert_eq!(app.web_engine().current_url(), "about:error");
    assert_eq!(
        proxy.drain_recorded_frames().len(),
        1,
        "ChromeRenderAction::SelectTab NavigationFailed must repaint about:error"
    );

    // 5. Policy block (SSRF loopback) does NOT repaint about:error and keeps tab2 visible.
    app.activate_tab(tab2_id).expect("restore tab2");
    let _ = proxy.drain_recorded_frames();
    let _ = live_shell.navigate_to_url("http://127.0.0.1/internal");
    process_desktop_frame(&mut app, &mut live_shell, &[], Some(&proxy));
    assert_eq!(
        app.web_engine().current_url(),
        "https://tab2.example/home",
        "policy block must leave previous page loaded"
    );
    assert_eq!(
        proxy.drain_recorded_frames().len(),
        0,
        "policy block must not emit a viewport repaint frame"
    );
}

mod background_navigation_tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use browser_core::{HandoffState, TabManager, TabState};
    use browser_ui::{ChromeRenderAction, DesktopLoopCallbackEvent, WgpuHostProxy};
    use web_engine::net::FetchCancellation;
    use web_engine::{
        HttpFetchError, HttpFetcher, HttpRequest, HttpResponse, HttpResponseMetadata,
        WebEngineBackend,
    };

    use super::make_desktop_app_and_shell;
    use crate::desktop_host::{
        BackgroundNavigationCoordinator, handle_desktop_loop_event_with_coordinator,
        process_desktop_frame_with_coordinator, sync_shell_from_app,
    };

    struct Gate {
        released: Mutex<bool>,
        cv: Condvar,
    }

    impl Gate {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                released: Mutex::new(false),
                cv: Condvar::new(),
            })
        }

        fn release(&self) {
            let mut guard = self.released.lock().expect("gate lock");
            *guard = true;
            self.cv.notify_all();
        }

        fn wait_or_cancel(&self, cancellation: &FetchCancellation) -> bool {
            let mut guard = self.released.lock().expect("gate lock");
            let deadline = Instant::now() + Duration::from_secs(15);
            while !*guard {
                if cancellation.is_cancelled() {
                    return false;
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return false;
                }
                let wait_step = remaining.min(Duration::from_millis(5));
                let (next_guard, _) = self.cv.wait_timeout(guard, wait_step).expect("gate wait");
                guard = next_guard;
            }
            !cancellation.is_cancelled()
        }
    }

    struct DelayedRoute {
        gate: Option<Arc<Gate>>,
        html: Option<String>,
        error_reason: Option<String>,
    }

    struct DelayedTestFetcher {
        routes: Mutex<BTreeMap<String, DelayedRoute>>,
        started_urls: Mutex<Vec<String>>,
        started_cv: Condvar,
        cancellations: Mutex<BTreeMap<String, FetchCancellation>>,
    }

    impl DelayedTestFetcher {
        fn new() -> Self {
            Self {
                routes: Mutex::new(BTreeMap::new()),
                started_urls: Mutex::new(Vec::new()),
                started_cv: Condvar::new(),
                cancellations: Mutex::new(BTreeMap::new()),
            }
        }

        fn add_route(&self, url: &str, html: &str, gate: Option<Arc<Gate>>) {
            self.routes.lock().expect("routes").insert(
                url.to_owned(),
                DelayedRoute {
                    gate,
                    html: Some(html.to_owned()),
                    error_reason: None,
                },
            );
        }

        fn add_error_route(&self, url: &str, reason: &str, gate: Option<Arc<Gate>>) {
            self.routes.lock().expect("routes").insert(
                url.to_owned(),
                DelayedRoute {
                    gate,
                    html: None,
                    error_reason: Some(reason.to_owned()),
                },
            );
        }

        fn wait_until_started(&self, url: &str) {
            let mut guard = self.started_urls.lock().expect("started");
            let deadline = Instant::now() + Duration::from_secs(10);
            while !guard.iter().any(|u| u == url) {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    panic!("timed out waiting for background fetch of {url} to start");
                }
                let (next_guard, _) = self
                    .started_cv
                    .wait_timeout(guard, remaining)
                    .expect("started wait");
                guard = next_guard;
            }
        }

        fn cancellation_for(&self, url: &str) -> Option<FetchCancellation> {
            self.cancellations
                .lock()
                .expect("cancellations")
                .get(url)
                .cloned()
        }
    }

    impl HttpFetcher for DelayedTestFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            self.fetch_cancellable(request, &FetchCancellation::new())
        }

        fn fetch_cancellable(
            &self,
            request: &HttpRequest,
            cancellation: &FetchCancellation,
        ) -> Result<HttpResponse, HttpFetchError> {
            if request.url.ends_with("/robots.txt") {
                return Err(HttpFetchError::Io {
                    redacted_url: request.url.clone(),
                    reason: "no robots.txt".to_owned(),
                });
            }
            // Record cancellation handle before signaling `started_urls` so callers
            // waking from `wait_until_started` always observe `cancellation_for(url)`.
            self.cancellations
                .lock()
                .expect("cancellations")
                .insert(request.url.clone(), cancellation.clone());
            self.started_urls
                .lock()
                .expect("started")
                .push(request.url.clone());
            self.started_cv.notify_all();

            let (gate, html, error_reason) = {
                let guard = self.routes.lock().expect("routes");
                let route = guard.get(&request.url).ok_or_else(|| HttpFetchError::Io {
                    redacted_url: request.url.clone(),
                    reason: "unmapped route".to_owned(),
                })?;
                (
                    route.gate.clone(),
                    route.html.clone(),
                    route.error_reason.clone(),
                )
            };

            if let Some(gate) = gate
                && !gate.wait_or_cancel(cancellation)
            {
                return Err(HttpFetchError::Cancelled {
                    redacted_url: request.url.clone(),
                });
            }

            if let Some(reason) = error_reason {
                return Err(HttpFetchError::Io {
                    redacted_url: request.url.clone(),
                    reason,
                });
            }

            Ok(HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    request.url.clone(),
                    200,
                    BTreeMap::from([(
                        "content-type".to_owned(),
                        "text/html; charset=utf-8".to_owned(),
                    )]),
                ),
                body: html.unwrap_or_default().into_bytes(),
            })
        }
    }

    fn wait_for_wakeup(proxy: &WgpuHostProxy) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if proxy.recorded_wakeup_count() > 0 {
                let _ = proxy.take_recorded_wakeups();
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("timed out waiting for WgpuHostProxy wakeup");
    }

    #[test]
    fn desktop_background_navigation_dispatches_non_blocking_and_commits_on_wakeup() {
        let fetcher = Arc::new(DelayedTestFetcher::new());
        let gate_one = Gate::new();
        let gate_two = Gate::new();
        let gate_reload = Gate::new();
        fetcher.add_route(
            "https://slow.example/one",
            "<html><head><title>Page One</title></head><body><h1>One</h1></body></html>",
            Some(Arc::clone(&gate_one)),
        );
        fetcher.add_route(
            "https://slow.example/two",
            "<html><head><title>Page Two</title></head><body><h1>Two</h1></body></html>",
            Some(Arc::clone(&gate_two)),
        );

        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        let proxy = WgpuHostProxy::recording();
        let mut coordinator = BackgroundNavigationCoordinator::new();
        let mut boot_cb = None;

        // 1. NavigateToUrl returns immediately without blocking while fetch is gated.
        let _ = live_shell.navigate_to_url("https://slow.example/one");
        let start = Instant::now();
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "process_desktop_frame_with_coordinator must return immediately"
        );
        assert!(live_shell.navigation_state().is_loading);
        assert_eq!(
            app.tabs().active_tab().map(|t| t.state.clone()),
            Some(TabState::Loading)
        );

        fetcher.wait_until_started("https://slow.example/one");
        gate_one.release();
        wait_for_wakeup(&proxy);

        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert!(!live_shell.navigation_state().is_loading);
        assert_eq!(
            app.tabs().active_tab().map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
        assert_eq!(app.web_engine().current_url(), "https://slow.example/one");
        assert_eq!(live_shell.url_bar().value, "https://slow.example/one");
        assert_eq!(proxy.drain_recorded_frames().len(), 1);

        // 2. Navigate to page two, then test Back, Forward, and Reload off the main thread.
        let _ = live_shell.navigate_to_url("https://slow.example/two");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(live_shell.navigation_state().is_loading);
        gate_two.release();
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(app.web_engine().current_url(), "https://slow.example/two");
        assert!(!live_shell.navigation_state().is_loading);
        let _ = proxy.drain_recorded_frames();

        // Back (non-blocking -> wakeup -> committed).
        let _ = live_shell.navigate_back();
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(live_shell.navigation_state().is_loading);
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(app.web_engine().current_url(), "https://slow.example/one");
        assert!(!live_shell.navigation_state().is_loading);

        // Forward (non-blocking -> wakeup -> committed).
        let _ = live_shell.navigate_forward();
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(live_shell.navigation_state().is_loading);
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(app.web_engine().current_url(), "https://slow.example/two");
        assert!(!live_shell.navigation_state().is_loading);

        // Reload (non-blocking -> sets is_loading -> clears is_loading on wakeup).
        fetcher.add_route(
            "https://slow.example/two",
            "<html><head><title>Page Two Reloaded</title></head><body><h1>Two Reloaded</h1></body></html>",
            Some(Arc::clone(&gate_reload)),
        );
        let _ = live_shell.reload_page();
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(live_shell.navigation_state().is_loading);
        gate_reload.release();
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert!(!live_shell.navigation_state().is_loading);
        assert_eq!(
            app.tabs().active_tab().map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
    }

    #[test]
    fn desktop_stop_loading_and_emergency_stop_cancel_active_fetch_immediately() {
        let fetcher = Arc::new(DelayedTestFetcher::new());
        let gate_slow = Gate::new();
        let gate_emerg = Gate::new();
        fetcher.add_route(
            "https://initial.example/",
            "<html><head><title>Initial</title></head><body><h1>Initial</h1></body></html>",
            None,
        );
        fetcher.add_route(
            "https://stalled.example/load",
            "<html><head><title>Should Not Load</title></head><body><h1>Nope</h1></body></html>",
            Some(Arc::clone(&gate_slow)),
        );
        fetcher.add_route(
            "https://stalled.example/emergency",
            "<html><head><title>Emergency</title></head><body><h1>Nope</h1></body></html>",
            Some(Arc::clone(&gate_emerg)),
        );

        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        app.navigate_active_tab("https://initial.example/")
            .expect("initial page loads");
        sync_shell_from_app(&app, &mut live_shell);

        let proxy = WgpuHostProxy::recording();
        let mut coordinator = BackgroundNavigationCoordinator::new();
        let mut boot_cb = None;

        // 1. Start slow load, then click StopLoading.
        let _ = live_shell.navigate_to_url("https://stalled.example/load");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(live_shell.navigation_state().is_loading);
        fetcher.wait_until_started("https://stalled.example/load");

        let _ = live_shell.stop_loading();
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(!live_shell.navigation_state().is_loading);
        assert_eq!(
            app.tabs().active_tab().map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
        assert!(
            fetcher
                .cancellation_for("https://stalled.example/load")
                .expect("cancellation handle")
                .is_cancelled()
        );

        // Drain the cancelled wakeup and confirm the initial page stayed intact.
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(app.web_engine().current_url(), "https://initial.example/");
        assert!(!live_shell.navigation_state().is_loading);

        // 2. Start another slow load, then trigger EmergencyStop.
        let _ = live_shell.navigate_to_url("https://stalled.example/emergency");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(live_shell.navigation_state().is_loading);
        fetcher.wait_until_started("https://stalled.example/emergency");

        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::EmergencyStop],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(!live_shell.navigation_state().is_loading);
        assert!(
            matches!(
                app.orchestrator().handoff().state(),
                HandoffState::WaitingForHuman {
                    token_emissions_suspended: true,
                    ..
                }
            ),
            "EmergencyStop must activate Zero-Token Sleep immediately"
        );
        assert!(
            fetcher
                .cancellation_for("https://stalled.example/emergency")
                .expect("emergency cancellation handle")
                .is_cancelled()
        );
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(app.web_engine().current_url(), "https://initial.example/");
    }

    #[test]
    fn desktop_superseding_navigation_and_tab_switch_reject_stale_worker_results() {
        let fetcher = Arc::new(DelayedTestFetcher::new());
        let gate_old = Gate::new();
        let gate_new = Gate::new();
        let gate_tab2 = Gate::new();
        fetcher.add_route(
            "https://race.example/old",
            "<html><head><title>Old</title></head><body><h1>Old</h1></body></html>",
            Some(Arc::clone(&gate_old)),
        );
        fetcher.add_route(
            "https://race.example/new",
            "<html><head><title>New</title></head><body><h1>New</h1></body></html>",
            Some(Arc::clone(&gate_new)),
        );
        fetcher.add_route(
            "https://tab2.example/slow",
            "<html><head><title>Tab Two</title></head><body><h1>Tab Two</h1></body></html>",
            Some(Arc::clone(&gate_tab2)),
        );

        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        let proxy = WgpuHostProxy::recording();
        let mut coordinator = BackgroundNavigationCoordinator::new();
        let mut boot_cb = None;

        // Start old navigation, then supersede it with new navigation before old completes.
        let _ = live_shell.navigate_to_url("https://race.example/old");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        fetcher.wait_until_started("https://race.example/old");

        let _ = live_shell.navigate_to_url("https://race.example/new");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(
            fetcher
                .cancellation_for("https://race.example/old")
                .expect("old cancellation")
                .is_cancelled()
        );
        fetcher.wait_until_started("https://race.example/new");

        // Release both; drain wakeups until the newer page commits, then drain any late stale wakeup.
        gate_new.release();
        gate_old.release();
        let deadline = Instant::now() + Duration::from_secs(10);
        while app.web_engine().current_url() != "https://race.example/new" {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for superseding navigation to commit"
            );
            wait_for_wakeup(&proxy);
            handle_desktop_loop_event_with_coordinator(
                &mut app,
                &mut live_shell,
                DesktopLoopCallbackEvent::BackgroundWakeup,
                &proxy,
                &mut boot_cb,
                Some(&mut coordinator),
            );
        }
        std::thread::sleep(Duration::from_millis(20));
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(app.web_engine().current_url(), "https://race.example/new");
        assert_eq!(live_shell.url_bar().value, "https://race.example/new");
        assert!(!live_shell.navigation_state().is_loading);

        // Open tab2 (without triggering network yet), select it asynchronously, then close tab2 mid-load.
        let tab1_id = app.tabs().active_tab().expect("tab1").id;
        let tab2_id = app
            .open_tab_without_engine_sync("https://tab2.example/slow")
            .expect("tab2 created");
        app.tabs
            .activate_tab(tab1_id)
            .expect("tab1 remains active before SelectTab");
        sync_shell_from_app(&app, &mut live_shell);
        let _ = proxy.take_recorded_wakeups();

        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::SelectTab(tab2_id)],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(live_shell.navigation_state().is_loading);
        fetcher.wait_until_started("https://tab2.example/slow");

        let _ = live_shell.close_tab(tab2_id);
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(
            fetcher
                .cancellation_for("https://tab2.example/slow")
                .expect("tab2 cancellation")
                .is_cancelled()
        );
        gate_tab2.release();
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab1_id));
        assert_eq!(app.web_engine().current_url(), "https://race.example/new");
    }

    #[test]
    fn desktop_cross_tab_switch_prevents_viewport_origin_spoofing() {
        let fetcher = Arc::new(DelayedTestFetcher::new());
        let gate_attacker = Gate::new();
        fetcher.add_route(
            "https://attacker.example/spoof",
            "<html><head><title>Spoofed</title></head><body><h1>Spoofed</h1></body></html>",
            Some(Arc::clone(&gate_attacker)),
        );
        fetcher.add_route(
            "https://attacker.example/prequeued",
            "<html><head><title>Prequeued</title></head><body><h1>Prequeued</h1></body></html>",
            None,
        );

        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        let proxy = WgpuHostProxy::recording();
        let mut coordinator = BackgroundNavigationCoordinator::new();
        let mut boot_cb = None;

        let tab1_id = app.tabs().active_tab().expect("tab1").id;
        let tab2_id = app
            .open_tab_without_engine_sync("about:blank")
            .expect("tab2 created");
        app.tabs.activate_tab(tab1_id).expect("activate tab1");
        sync_shell_from_app(&app, &mut live_shell);

        // Part A: In-flight fetch on tab1 is cancelled when switching synchronously to tab2.
        let _ = live_shell.navigate_to_url("https://attacker.example/spoof");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        fetcher.wait_until_started("https://attacker.example/spoof");
        assert_eq!(
            app.tabs().get_tab(tab1_id).map(|t| t.state.clone()),
            Some(TabState::Loading)
        );

        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::SelectTab(tab2_id)],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(
            fetcher
                .cancellation_for("https://attacker.example/spoof")
                .expect("attacker cancellation")
                .is_cancelled(),
            "switching to tab2 must cancel tab1's in-flight fetch"
        );
        assert_eq!(
            app.tabs().get_tab(tab1_id).map(|t| t.state.clone()),
            Some(TabState::Ready),
            "tab1 loading state must be cleared on cross-tab switch"
        );
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab2_id));
        assert_eq!(app.web_engine().current_url(), "about:blank");

        let _ = proxy.drain_recorded_frames();
        gate_attacker.release();
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab2_id));
        assert_eq!(app.web_engine().current_url(), "about:blank");
        assert!(proxy.drain_recorded_frames().is_empty());

        // Part B: Even when tab1's worker already queued Completed before switching, drain_results
        // must discard it without overwriting tab2's viewport.
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::SelectTab(tab1_id)],
            Some(&proxy),
            Some(&mut coordinator),
        );
        let _ = proxy.take_recorded_wakeups();
        let _ = live_shell.navigate_to_url("https://attacker.example/prequeued");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        wait_for_wakeup(&proxy);

        // Switch to tab2 before draining tab1's already-queued result.
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::SelectTab(tab2_id)],
            Some(&proxy),
            Some(&mut coordinator),
        );
        let _ = proxy.drain_recorded_frames();

        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab2_id));
        assert_eq!(app.web_engine().current_url(), "about:blank");
        assert_eq!(
            app.tabs().get_tab(tab1_id).map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
        assert!(proxy.drain_recorded_frames().is_empty());
    }

    #[test]
    fn desktop_rapid_select_tab_prevents_hijacking_and_policy_rejection_preserves_generation() {
        let fetcher = Arc::new(DelayedTestFetcher::new());
        let gate_tab1 = Gate::new();
        let gate_tab2 = Gate::new();
        let gate_tab3 = Gate::new();
        fetcher.add_route(
            "https://tab1.example/page",
            "<html><head><title>Tab One</title></head><body><h1>Tab One</h1></body></html>",
            Some(Arc::clone(&gate_tab1)),
        );
        fetcher.add_route(
            "https://tab2.example/slow",
            "<html><head><title>Tab Two</title></head><body><h1>Tab Two</h1></body></html>",
            Some(Arc::clone(&gate_tab2)),
        );
        fetcher.add_route(
            "https://tab3.example/fast",
            "<html><head><title>Tab Three</title></head><body><h1>Tab Three</h1></body></html>",
            Some(Arc::clone(&gate_tab3)),
        );

        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        let proxy = WgpuHostProxy::recording();
        let mut coordinator = BackgroundNavigationCoordinator::new();
        let mut boot_cb = None;

        let tab1_id = app.tabs().active_tab().expect("tab1").id;
        let tab2_id = app
            .open_tab_without_engine_sync("https://tab2.example/slow")
            .expect("tab2");
        let tab3_id = app
            .open_tab_without_engine_sync("https://tab3.example/fast")
            .expect("tab3");
        let blocked_tab_id = app
            .open_tab_without_engine_sync("http://insecure.example/blocked")
            .expect("blocked tab");
        let strict_policy = app
            .web_engine()
            .navigation_policy()
            .clone()
            .with_https_only(true);
        *app.orchestrator_mut().engine_mut() =
            web_engine::PureRustWebEngine::new().with_navigation_policy(strict_policy);
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        app.tabs.activate_tab(tab1_id).expect("activate tab1");
        sync_shell_from_app(&app, &mut live_shell);

        // 1. Policy-rejected SelectTab must keep tab1 active and must NOT advance selection_generation
        // or cancel tab1's in-flight navigation.
        let _ = live_shell.navigate_to_url("https://tab1.example/page");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        fetcher.wait_until_started("https://tab1.example/page");

        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::SelectTab(blocked_tab_id)],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab1_id));
        assert!(
            !fetcher
                .cancellation_for("https://tab1.example/page")
                .expect("tab1 cancellation")
                .is_cancelled(),
            "policy-rejected SelectTab must not cancel tab1's in-flight navigation"
        );
        gate_tab1.release();
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab1_id));
        assert_eq!(app.web_engine().current_url(), "https://tab1.example/page");

        // 2. Rapid SelectTab(tab2) followed by SelectTab(tab3): tab2 is cancelled and cannot
        // hijack tab3 even if tab2's worker finishes after tab3 commits.
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::SelectTab(tab2_id)],
            Some(&proxy),
            Some(&mut coordinator),
        );
        fetcher.wait_until_started("https://tab2.example/slow");
        assert_eq!(
            app.tabs().get_tab(tab2_id).map(|t| t.state.clone()),
            Some(TabState::Loading)
        );

        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::SelectTab(tab3_id)],
            Some(&proxy),
            Some(&mut coordinator),
        );
        fetcher.wait_until_started("https://tab3.example/fast");
        assert!(
            fetcher
                .cancellation_for("https://tab2.example/slow")
                .expect("tab2 cancellation")
                .is_cancelled(),
            "selecting tab3 must cancel pending SelectTab(tab2)"
        );
        assert_eq!(
            app.tabs().get_tab(tab2_id).map(|t| t.state.clone()),
            Some(TabState::Ready),
            "tab2 loading state must be cleared when superseded by tab3"
        );

        gate_tab3.release();
        let deadline = Instant::now() + Duration::from_secs(10);
        while app.tabs().active_tab().map(|t| t.id) != Some(tab3_id) {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for SelectTab(tab3) background navigation to commit"
            );
            wait_for_wakeup(&proxy);
            handle_desktop_loop_event_with_coordinator(
                &mut app,
                &mut live_shell,
                DesktopLoopCallbackEvent::BackgroundWakeup,
                &proxy,
                &mut boot_cb,
                Some(&mut coordinator),
            );
        }
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab3_id));
        assert_eq!(app.web_engine().current_url(), "https://tab3.example/fast");

        gate_tab2.release();
        std::thread::sleep(Duration::from_millis(20));
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(
            app.tabs().active_tab().map(|t| t.id),
            Some(tab3_id),
            "stale SelectTab(tab2) must never hijack tab3"
        );
        assert_eq!(app.web_engine().current_url(), "https://tab3.example/fast");
        assert_eq!(
            app.tabs().get_tab(tab2_id).map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
    }

    #[test]
    fn desktop_cross_tab_error_does_not_clobber_active_viewport() {
        let fetcher = Arc::new(DelayedTestFetcher::new());
        fetcher.add_error_route("https://broken.example/fail", "connection refused", None);

        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        let proxy = WgpuHostProxy::recording();
        let mut coordinator = BackgroundNavigationCoordinator::new();
        let mut boot_cb = None;

        let tab1_id = app.tabs().active_tab().expect("tab1").id;
        let tab2_id = app
            .open_tab_without_engine_sync("about:blank")
            .expect("tab2");
        app.tabs.activate_tab(tab1_id).expect("activate tab1");
        sync_shell_from_app(&app, &mut live_shell);

        // Queue a failing navigation on tab1 and wait until the worker has queued the Failed result.
        let _ = proxy.take_recorded_wakeups();
        let _ = live_shell.navigate_to_url("https://broken.example/fail");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        wait_for_wakeup(&proxy);

        // Switch to tab2 before draining tab1's failure result.
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::SelectTab(tab2_id)],
            Some(&proxy),
            Some(&mut coordinator),
        );
        let _ = proxy.drain_recorded_frames();
        let announcement_before = live_shell.latest_announcement().message.clone();

        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab2_id));
        assert_eq!(
            app.web_engine().current_url(),
            "about:blank",
            "stale tab1 error must not clobber tab2 with about:error"
        );
        assert_eq!(
            app.tabs().get_tab(tab1_id).map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
        assert!(proxy.drain_recorded_frames().is_empty());
        assert_eq!(
            live_shell.latest_announcement().message,
            announcement_before,
            "stale cross-tab error must not announce into active tab"
        );

        // Direct defense-in-depth check: BrowserApp::apply_background_navigation_error on a
        // non-active tab clears loading without loading about:error into the active viewport.
        app.begin_tab_loading(tab1_id);
        let err = app.apply_background_navigation_error(
            tab1_id,
            "https://broken.example/direct",
            &web_engine::EngineError::NavigationFailed {
                url: "https://broken.example/direct".to_owned(),
                reason: "connection reset".to_owned(),
            },
        );
        assert!(matches!(err, browser_core::CoreError::NavigationFailed(_)));
        assert_eq!(app.web_engine().current_url(), "about:blank");
        assert_eq!(
            app.tabs().get_tab(tab1_id).map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
    }

    #[test]
    fn desktop_new_tab_and_active_close_tab_cancel_mid_load_fetches() {
        let fetcher = Arc::new(DelayedTestFetcher::new());
        let gate_slow = Gate::new();
        let gate_select = Gate::new();
        fetcher.add_route(
            "https://slow.example/newtab-race",
            "<html><head><title>Slow</title></head><body><h1>Slow</h1></body></html>",
            Some(Arc::clone(&gate_slow)),
        );
        fetcher.add_route(
            "https://slow.example/close-race",
            "<html><head><title>Close Race</title></head><body><h1>Close Race</h1></body></html>",
            Some(Arc::clone(&gate_select)),
        );

        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        let proxy = WgpuHostProxy::recording();
        let mut coordinator = BackgroundNavigationCoordinator::new();
        let mut boot_cb = None;

        let tab1_id = app.tabs().active_tab().expect("tab1").id;

        // 1. Start slow navigation on tab1, then press NewTab mid-load.
        let _ = live_shell.navigate_to_url("https://slow.example/newtab-race");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        fetcher.wait_until_started("https://slow.example/newtab-race");

        let _ = live_shell.new_tab();
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        let new_tab_id = app.tabs().active_tab().expect("new tab").id;
        assert_ne!(new_tab_id, tab1_id);
        assert!(
            fetcher
                .cancellation_for("https://slow.example/newtab-race")
                .expect("newtab cancellation")
                .is_cancelled(),
            "NewTab mid-load must cancel tab1's in-flight fetch"
        );
        assert_eq!(
            app.tabs().get_tab(tab1_id).map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
        assert_eq!(app.web_engine().current_url(), "about:blank");

        let _ = proxy.drain_recorded_frames();
        gate_slow.release();
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(new_tab_id));
        assert_eq!(app.web_engine().current_url(), "about:blank");
        assert!(proxy.drain_recorded_frames().is_empty());

        // 2. Pending SelectTab(tab3) while new_tab_id is active, then CloseTab(new_tab_id) closes
        // the active tab -> pending SelectTab(tab3) must be cancelled and never hijack.
        let tab3_id = app
            .open_tab_without_engine_sync("https://slow.example/close-race")
            .expect("tab3");
        app.tabs.activate_tab(new_tab_id).expect("activate new_tab");
        sync_shell_from_app(&app, &mut live_shell);
        let _ = proxy.take_recorded_wakeups();

        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::SelectTab(tab3_id)],
            Some(&proxy),
            Some(&mut coordinator),
        );
        fetcher.wait_until_started("https://slow.example/close-race");

        let _ = live_shell.close_tab(new_tab_id);
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(
            fetcher
                .cancellation_for("https://slow.example/close-race")
                .expect("close-race cancellation")
                .is_cancelled(),
            "closing active tab must cancel pending cross-tab SelectTab"
        );
        assert_eq!(
            app.tabs().get_tab(tab3_id).map(|t| t.state.clone()),
            Some(TabState::Ready)
        );

        let active_after_close = app.tabs().active_tab().expect("active after close").id;
        let url_after_close = app.web_engine().current_url().to_owned();
        gate_select.release();
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(
            app.tabs().active_tab().map(|t| t.id),
            Some(active_after_close)
        );
        assert_eq!(app.web_engine().current_url(), url_after_close);
    }

    #[test]
    fn desktop_loop_theme_changed_syncs_web_engine_media_query_and_honors_theme_preference_overrides()
     {
        use browser_core::ThemePreference;
        use browser_ui::UiShell;
        use web_engine::PreferredColorScheme;

        use crate::desktop_host::{handle_desktop_loop_event, process_desktop_frame};

        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        let proxy = WgpuHostProxy::recording();
        let mut boot_cb: Option<Box<dyn FnOnce()>> = None;

        // 1. Default System preference with no OS hint starts in Light mode.
        assert_eq!(
            app.media_query_context().prefers_color_scheme,
            PreferredColorScheme::Light
        );
        assert_eq!(live_shell.system_prefers_dark(), None);
        assert!(!live_shell.resolved_dark_mode());

        // 2. OS theme changes to Dark -> updates media query, shell, and presents a refreshed frame.
        handle_desktop_loop_event(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::ThemeChanged { prefers_dark: true },
            &proxy,
            &mut boot_cb,
        );
        assert_eq!(
            app.media_query_context().prefers_color_scheme,
            PreferredColorScheme::Dark
        );
        assert_eq!(live_shell.system_prefers_dark(), Some(true));
        assert!(live_shell.resolved_dark_mode());
        assert_eq!(
            proxy.drain_recorded_frames().len(),
            1,
            "ThemeChanged must emit a refreshed RGBA viewport frame"
        );

        // 3. Explicit Light override wins over OS dark preference.
        let mut light_settings = live_shell.settings().clone();
        light_settings.theme_preference = ThemePreference::Light;
        process_desktop_frame(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::UpdateSettings(Box::new(light_settings))],
            Some(&proxy),
        );
        assert_eq!(
            app.media_query_context().prefers_color_scheme,
            PreferredColorScheme::Light
        );
        assert_eq!(live_shell.system_prefers_dark(), Some(true));
        assert!(!live_shell.resolved_dark_mode());
        assert_eq!(proxy.drain_recorded_frames().len(), 1);

        // 4. Explicit Dark override wins even when OS switches to Light.
        let mut dark_settings = live_shell.settings().clone();
        dark_settings.theme_preference = ThemePreference::Dark;
        process_desktop_frame(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::UpdateSettings(Box::new(dark_settings))],
            Some(&proxy),
        );
        assert_eq!(
            app.media_query_context().prefers_color_scheme,
            PreferredColorScheme::Dark
        );
        let _ = proxy.drain_recorded_frames();

        handle_desktop_loop_event(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::ThemeChanged {
                prefers_dark: false,
            },
            &proxy,
            &mut boot_cb,
        );
        assert_eq!(
            app.media_query_context().prefers_color_scheme,
            PreferredColorScheme::Dark
        );
        assert_eq!(live_shell.system_prefers_dark(), Some(false));
        assert!(live_shell.resolved_dark_mode());
        assert_eq!(proxy.drain_recorded_frames().len(), 1);

        // 5. Returning to System follows the recorded OS Light preference.
        let mut system_settings = live_shell.settings().clone();
        system_settings.theme_preference = ThemePreference::System;
        process_desktop_frame(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::UpdateSettings(Box::new(
                system_settings,
            ))],
            Some(&proxy),
        );
        assert_eq!(
            app.media_query_context().prefers_color_scheme,
            PreferredColorScheme::Light
        );
        assert!(!live_shell.resolved_dark_mode());
    }

    struct BlockingGate {
        released: Mutex<bool>,
        cv: Condvar,
    }

    impl BlockingGate {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                released: Mutex::new(false),
                cv: Condvar::new(),
            })
        }

        fn release(&self) {
            let mut guard = self.released.lock().expect("blocking gate lock");
            *guard = true;
            self.cv.notify_all();
        }

        fn wait(&self) {
            let mut guard = self.released.lock().expect("blocking gate lock");
            let deadline = Instant::now() + Duration::from_secs(10);
            while !*guard {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let (next_guard, _) = self
                    .cv
                    .wait_timeout(guard, remaining)
                    .expect("blocking gate wait");
                guard = next_guard;
            }
        }
    }

    struct ConcurrencyTrackingFetcher {
        gate: Arc<BlockingGate>,
        active: std::sync::atomic::AtomicUsize,
        peak_active: std::sync::atomic::AtomicUsize,
        started_count: std::sync::atomic::AtomicUsize,
        started_cv: Condvar,
        started_mu: Mutex<()>,
    }

    impl ConcurrencyTrackingFetcher {
        fn new(gate: Arc<BlockingGate>) -> Self {
            Self {
                gate,
                active: std::sync::atomic::AtomicUsize::new(0),
                peak_active: std::sync::atomic::AtomicUsize::new(0),
                started_count: std::sync::atomic::AtomicUsize::new(0),
                started_cv: Condvar::new(),
                started_mu: Mutex::new(()),
            }
        }

        fn wait_for_started_count(&self, target: usize) {
            let mut guard = self.started_mu.lock().expect("started_mu");
            let deadline = Instant::now() + Duration::from_secs(10);
            while self.started_count.load(std::sync::atomic::Ordering::SeqCst) < target {
                let remaining = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !remaining.is_zero(),
                    "timed out waiting for {target} fetches to start"
                );
                let (next_guard, _) = self
                    .started_cv
                    .wait_timeout(guard, remaining)
                    .expect("started_cv wait");
                guard = next_guard;
            }
        }
    }

    impl HttpFetcher for ConcurrencyTrackingFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            self.fetch_cancellable(request, &FetchCancellation::new())
        }

        fn fetch_cancellable(
            &self,
            request: &HttpRequest,
            cancellation: &FetchCancellation,
        ) -> Result<HttpResponse, HttpFetchError> {
            use std::sync::atomic::Ordering;

            if request.url.ends_with("/robots.txt") {
                return Err(HttpFetchError::Io {
                    redacted_url: request.url.clone(),
                    reason: "no robots.txt".to_owned(),
                });
            }

            let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak_active.fetch_max(cur, Ordering::SeqCst);
            {
                let _started_guard = self.started_mu.lock().expect("started_mu");
                self.started_count.fetch_add(1, Ordering::SeqCst);
                self.started_cv.notify_all();
            }

            self.gate.wait();
            self.active.fetch_sub(1, Ordering::SeqCst);

            if cancellation.is_cancelled() {
                return Err(HttpFetchError::Cancelled {
                    redacted_url: request.url.clone(),
                });
            }

            let body = format!(
                "<html><head><title>{}</title></head><body><h1>{}</h1></body></html>",
                request.url, request.url
            );
            Ok(HttpResponse {
                metadata: HttpResponseMetadata {
                    final_url: request.url.clone(),
                    status_code: 200,
                    content_type: Some("text/html; charset=utf-8".to_owned()),
                    content_language: None,
                    x_robots_tag: None,
                    tdm_reservation: None,
                    tdm_policy: None,
                    headers: BTreeMap::new(),
                    raw_headers: Vec::new(),
                },
                body: body.into_bytes(),
            })
        }
    }

    #[test]
    fn desktop_worker_pool_bounds_concurrency_clamps_size_and_completes_non_cancelled_navigation() {
        use std::sync::atomic::Ordering;

        // Verify default and clamped pool sizes (2..=8).
        assert_eq!(BackgroundNavigationCoordinator::new().worker_count(), 4);
        assert_eq!(
            BackgroundNavigationCoordinator::with_pool_config(0, 4).worker_count(),
            2
        );
        assert_eq!(
            BackgroundNavigationCoordinator::with_pool_config(1, 4).worker_count(),
            2
        );
        assert_eq!(
            BackgroundNavigationCoordinator::with_pool_config(32, 4).worker_count(),
            8
        );

        let gate = BlockingGate::new();
        let fetcher = Arc::new(ConcurrencyTrackingFetcher::new(Arc::clone(&gate)));
        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        let proxy = WgpuHostProxy::recording();
        let mut coordinator = BackgroundNavigationCoordinator::with_pool_config(2, 16);
        let mut boot_cb = None;

        // Fire 6 rapid navigations (3x the 2-worker pool cap). Wait for the
        // first navigation to enter the fetcher so worker #1 is deterministically
        // occupied before subsequent navigations supersede it; worker #2 is then
        // guaranteed to start at least the final non-cancelled navigation.
        for idx in 1..=6 {
            let url = format!("https://burst.example/page-{idx}");
            let _ = live_shell.navigate_to_url(&url);
            process_desktop_frame_with_coordinator(
                &mut app,
                &mut live_shell,
                &[],
                Some(&proxy),
                Some(&mut coordinator),
            );
            if idx == 1 {
                fetcher.wait_for_started_count(1);
            }
        }

        fetcher.wait_for_started_count(2);
        std::thread::sleep(Duration::from_millis(25));
        assert!(
            fetcher.peak_active.load(Ordering::SeqCst) <= 2,
            "active fetches must never exceed fixed worker pool cap of 2"
        );

        gate.release();
        let deadline = Instant::now() + Duration::from_secs(10);
        while app.web_engine().current_url() != "https://burst.example/page-6" {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for final non-cancelled navigation to complete"
            );
            wait_for_wakeup(&proxy);
            handle_desktop_loop_event_with_coordinator(
                &mut app,
                &mut live_shell,
                DesktopLoopCallbackEvent::BackgroundWakeup,
                &proxy,
                &mut boot_cb,
                Some(&mut coordinator),
            );
        }

        assert!(
            fetcher.peak_active.load(Ordering::SeqCst) <= 2,
            "peak concurrency must remain bounded at <= 2 across entire burst"
        );
        let active_tab = app.tabs().active_tab().expect("active tab");
        assert_eq!(active_tab.state, TabState::Ready);
        assert!(!coordinator.has_any_in_flight());
    }

    #[test]
    fn desktop_coordinator_drop_cancels_active_drains_queued_and_joins_all_workers() {
        let fetcher = Arc::new(DelayedTestFetcher::new());
        let gate1 = Gate::new();
        let gate2 = Gate::new();
        let gate3 = Gate::new();
        fetcher.add_route(
            "https://drop.example/1",
            "<html><body>1</body></html>",
            Some(Arc::clone(&gate1)),
        );
        fetcher.add_route(
            "https://drop.example/2",
            "<html><body>2</body></html>",
            Some(Arc::clone(&gate2)),
        );
        fetcher.add_route(
            "https://drop.example/3",
            "<html><body>3</body></html>",
            Some(Arc::clone(&gate3)),
        );

        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        let proxy = WgpuHostProxy::recording();
        let mut coordinator = BackgroundNavigationCoordinator::with_pool_config(2, 8);

        let _ = live_shell.navigate_to_url("https://drop.example/1");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        fetcher.wait_until_started("https://drop.example/1");

        let _ = live_shell.navigate_to_url("https://drop.example/2");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        fetcher.wait_until_started("https://drop.example/2");

        let cancel2 = fetcher
            .cancellation_for("https://drop.example/2")
            .expect("cancel handle for /2");
        assert!(!cancel2.is_cancelled());

        // Drop the coordinator while /2 is active; Drop must cancel /2, close & drain the queue,
        // and join every worker thread cleanly without hanging.
        let drop_start = Instant::now();
        drop(coordinator);
        assert!(
            drop_start.elapsed() < Duration::from_secs(5),
            "Drop must join all worker threads promptly after cancelling active fetches"
        );
        assert!(
            cancel2.is_cancelled(),
            "Drop must cancel active in-flight fetches"
        );
        assert!(
            fetcher.cancellation_for("https://drop.example/3").is_none(),
            "unstarted queued requests must never run after Drop"
        );
    }

    #[test]
    fn desktop_queue_saturation_prunes_cancelled_and_zero_worker_failure_never_strands_tabs() {
        // Part A: Queue saturation rejects cleanly without stranding tabs, and pruning cancelled
        // entries frees capacity for subsequent navigations.
        let gate = BlockingGate::new();
        let fetcher = Arc::new(ConcurrencyTrackingFetcher::new(Arc::clone(&gate)));
        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        let proxy = WgpuHostProxy::recording();
        let mut coordinator = BackgroundNavigationCoordinator::with_pool_config(2, 1);
        let tab1_id = app.tabs().active_tab().expect("tab1").id;
        let tab2_id = app
            .open_tab_without_engine_sync("https://sat.example/tab2")
            .expect("tab2");
        app.tabs.activate_tab(tab1_id).expect("activate tab1");
        sync_shell_from_app(&app, &mut live_shell);

        // Occupy both workers with blocking fetches.
        let _ = live_shell.navigate_to_url("https://sat.example/w1");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        fetcher.wait_for_started_count(1);

        let _ = live_shell.navigate_to_url("https://sat.example/w2");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        fetcher.wait_for_started_count(2);

        // Fill the 1-slot pending queue with an uncancelled request on tab1.
        let _ = live_shell.navigate_to_url("https://sat.example/queued");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert_eq!(coordinator.queued_len(), 1);
        assert!(coordinator.has_in_flight(tab1_id));

        // Now trigger SelectTab(tab2) while both workers are busy and the 1-slot queue is full of
        // an uncancelled request -> must reject cleanly without stranding tab2 in Loading or
        // inserting tab2 into in_flight.
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::SelectTab(tab2_id)],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(
            !coordinator.has_in_flight(tab2_id),
            "rejected saturated request must not be inserted into in_flight"
        );
        assert_eq!(
            app.tabs().get_tab(tab2_id).map(|t| t.state.clone()),
            Some(TabState::Ready),
            "rejected saturated request must not strand tab2 in Loading state"
        );
        assert!(
            app.action_log_store()
                .snapshot()
                .iter()
                .any(|entry| entry.summary.contains("saturated")),
            "queue saturation must record a redacted error in action log"
        );

        // Cancel the queued request (StopLoading cancels all in-flight requests, marking the
        // queued item cancelled). The next navigation must prune that cancelled entry and succeed.
        let _ = live_shell.stop_loading();
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert_eq!(coordinator.queued_len(), 1);
        assert!(!coordinator.has_any_in_flight());

        let _ = live_shell.navigate_to_url("https://sat.example/after-prune");
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(
            coordinator.has_in_flight(tab1_id),
            "enqueue must prune already-cancelled queued items before rejecting new work"
        );
        assert_eq!(coordinator.queued_len(), 1);

        gate.release();
        drop(coordinator);

        // Part B: Zero-worker startup failure rejects cleanly without stranding in_flight or tab
        // loading state.
        let (mut app_zero, mut shell_zero) = make_desktop_app_and_shell();
        app_zero.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        let mut zero_coord = BackgroundNavigationCoordinator::with_zero_workers_for_test(4);
        assert_eq!(zero_coord.worker_count(), 0);
        let zero_tab_id = app_zero.tabs().active_tab().expect("active tab").id;

        let _ = shell_zero.navigate_to_url("https://zero-workers.example/page");
        process_desktop_frame_with_coordinator(
            &mut app_zero,
            &mut shell_zero,
            &[],
            Some(&proxy),
            Some(&mut zero_coord),
        );
        assert!(
            !zero_coord.has_any_in_flight(),
            "zero-worker coordinator must not insert into in_flight"
        );
        assert_eq!(
            app_zero
                .tabs()
                .get_tab(zero_tab_id)
                .map(|t| t.state.clone()),
            Some(TabState::Ready),
            "zero-worker failure must not strand tab in Loading state"
        );
        assert!(
            shell_zero
                .latest_announcement()
                .message
                .contains("Unable to load page"),
            "zero-worker failure must surface plain-language status announcement"
        );
    }

    #[test]
    fn desktop_close_active_tab_offloads_fallback_fetch_and_supports_stop_cancellation() {
        let fetcher = Arc::new(DelayedTestFetcher::new());
        let gate_fallback = Gate::new();
        let gate_cancel = Gate::new();
        fetcher.add_route(
            "https://fallback.example/slow",
            "<html><head><title>Fallback Page</title></head><body><h1>Fallback Loaded</h1></body></html>",
            Some(Arc::clone(&gate_fallback)),
        );
        fetcher.add_route(
            "https://fallback.example/cancel",
            "<html><head><title>Cancel Page</title></head><body><h1>Should Cancel</h1></body></html>",
            Some(Arc::clone(&gate_cancel)),
        );

        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        let proxy = WgpuHostProxy::recording();
        let mut coordinator = BackgroundNavigationCoordinator::new();
        let mut boot_cb = None;

        // Open a fallback remote tab (without blocking engine sync) and an active blank tab.
        let fallback_tab_id = app
            .open_tab_without_engine_sync("https://fallback.example/slow")
            .expect("open fallback tab");
        let active_tab_id = app
            .open_tab_without_engine_sync("about:blank")
            .expect("open active blank tab");
        // Close the initial default tab so only fallback_tab_id and active_tab_id remain.
        let initial_tab_id = app.tabs().list_tabs()[0].id;
        app.close_tab(initial_tab_id).expect("close initial tab");
        app.tabs
            .activate_tab(active_tab_id)
            .expect("activate blank tab");
        sync_shell_from_app(&app, &mut live_shell);
        let _ = proxy.drain_recorded_frames();
        let _ = proxy.take_recorded_wakeups();

        // Closing active_tab_id must return immediately without waiting for gate_fallback.
        let _ = live_shell.close_tab(active_tab_id);
        let close_start = Instant::now();
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(
            close_start.elapsed() < Duration::from_secs(2),
            "CloseTab must not block GUI thread while fallback tab fetches over HTTP"
        );
        assert_eq!(app.tabs().list_tabs().len(), 1);
        assert_eq!(live_shell.tab_tree().nodes.len(), 1);
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(fallback_tab_id));
        assert_eq!(
            app.tabs().get_tab(fallback_tab_id).map(|t| t.state.clone()),
            Some(TabState::Loading)
        );
        assert!(live_shell.navigation_state().is_loading);
        assert!(coordinator.has_in_flight(fallback_tab_id));
        fetcher.wait_until_started("https://fallback.example/slow");

        // Release the gate and drain results on BackgroundWakeup -> page commits & frame refreshes.
        gate_fallback.release();
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(
            app.web_engine().current_url(),
            "https://fallback.example/slow"
        );
        assert_eq!(
            app.tabs().get_tab(fallback_tab_id).map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
        assert!(!live_shell.navigation_state().is_loading);
        assert!(!coordinator.has_any_in_flight());
        assert!(
            !proxy.drain_recorded_frames().is_empty(),
            "completed fallback fetch must present an updated viewport frame"
        );
        let subtree = live_shell
            .viewport_accessibility()
            .expect("viewport accessibility subtree");
        assert!(
            subtree
                .nodes
                .values()
                .any(|node| node.name.contains("Fallback Loaded")),
            "viewport accessibility subtree must reflect completed fallback page"
        );

        // Verify StopLoading cancels a CloseTab-initiated fallback fetch cleanly.
        let cancel_fallback_id = app
            .open_tab_without_engine_sync("https://fallback.example/cancel")
            .expect("open cancel fallback tab");
        let top_tab_id = app
            .open_tab_without_engine_sync("about:blank")
            .expect("open top tab");
        // Close fallback_tab_id first so closing top_tab_id falls back to cancel_fallback_id.
        let _ = live_shell.close_tab(fallback_tab_id);
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(top_tab_id));
        let _ = proxy.take_recorded_wakeups();

        let _ = live_shell.close_tab(top_tab_id);
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        fetcher.wait_until_started("https://fallback.example/cancel");
        assert!(coordinator.has_in_flight(cancel_fallback_id));

        let _ = live_shell.stop_loading();
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(
            fetcher
                .cancellation_for("https://fallback.example/cancel")
                .expect("cancel token")
                .is_cancelled()
        );
        assert_eq!(
            app.tabs()
                .get_tab(cancel_fallback_id)
                .map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
        assert!(!live_shell.navigation_state().is_loading);
        gate_cancel.release();
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_ne!(
            app.web_engine().current_url(),
            "https://fallback.example/cancel",
            "cancelled CloseTab fallback fetch must not commit after StopLoading"
        );
    }

    #[test]
    fn desktop_close_inactive_background_tab_does_not_refetch_active_tab() {
        let fetcher = Arc::new(DelayedTestFetcher::new());
        let gate_active = Gate::new();
        fetcher.add_route(
            "https://active.example/page",
            "<html><head><title>Active</title></head><body><h1>Active Page</h1></body></html>",
            Some(Arc::clone(&gate_active)),
        );
        fetcher.add_route(
            "https://bg.example/other",
            "<html><head><title>Background</title></head><body><h1>BG</h1></body></html>",
            None,
        );

        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        let proxy = WgpuHostProxy::recording();
        let mut coordinator = BackgroundNavigationCoordinator::new();

        // Set up an active remote tab (without fetching) and an inactive background tab.
        let active_tab_id = app
            .open_tab_without_engine_sync("https://active.example/page")
            .expect("active tab");
        let bg_tab_id = app
            .open_tab_without_engine_sync("https://bg.example/other")
            .expect("bg tab");
        app.tabs
            .activate_tab(active_tab_id)
            .expect("activate active_tab");
        sync_shell_from_app(&app, &mut live_shell);

        // Close the inactive background tab while gate_active is still closed.
        let _ = live_shell.close_tab(bg_tab_id);
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );

        assert!(app.tabs().get_tab(bg_tab_id).is_none());
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(active_tab_id));
        assert_eq!(
            app.tabs().get_tab(active_tab_id).map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
        assert!(
            !coordinator.has_any_in_flight(),
            "closing an inactive background tab must not enqueue a fetch for the active tab"
        );
        assert!(
            fetcher
                .cancellation_for("https://active.example/page")
                .is_none(),
            "active tab URL must never be redundantly fetched when closing an inactive tab"
        );
        gate_active.release();
    }

    #[test]
    fn desktop_viewport_link_activation_offloads_http_redacts_policy_blocks_and_cancels_cleanly() {
        use browser_ui::{
            AccessKitBridge, AccessibilityActionKind, HeadlessUiShell, InputEvent, InputOutcome,
            SafetyPromptActionKind, ShellActionCommand, UiCommand, ViewportNodeRole,
        };

        let fetcher = Arc::new(DelayedTestFetcher::new());
        let gate_async = Gate::new();
        let gate_a11y = Gate::new();
        fetcher.add_route(
            "https://target.example/async-link",
            "<html><head><title>Async Destination</title></head><body><h1>Async Destination</h1></body></html>",
            Some(Arc::clone(&gate_async)),
        );
        fetcher.add_route(
            "https://a11y.example/click-link",
            "<html><head><title>A11y Destination</title></head><body><h1>A11y Destination</h1></body></html>",
            Some(Arc::clone(&gate_a11y)),
        );

        let (mut app, mut live_shell) = make_desktop_app_and_shell();
        app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);
        let proxy = WgpuHostProxy::recording();
        let mut coordinator = BackgroundNavigationCoordinator::new();
        let mut boot_cb = None;

        let initial_html = r#"<html><head><title>Start</title></head><body>
            <a href="https://target.example/async-link">Async Link</a>
            <a href="https://a11y.example/click-link">A11y Link</a>
            <a href="http://127.0.0.1/admin?token=rawcred99">Blocked Link</a>
            <input type="checkbox" aria-label="Accept Terms" />
            <a href="about:blank">Local Blank</a>
        </body></html>"#;
        app.orchestrator_mut()
            .engine_mut()
            .load_html("https://start.example/", initial_html);
        let active_tab_id = app.tabs().active_tab().expect("active tab").id;
        app.tabs
            .update_tab_url(active_tab_id, "https://start.example/")
            .expect("set initial url");
        app.sync_viewport_accessibility();
        sync_shell_from_app(&app, &mut live_shell);

        let subtree = app
            .ui()
            .viewport_accessibility()
            .expect("viewport accessibility subtree");
        let async_link_id = subtree
            .nodes
            .values()
            .find(|n| n.role == ViewportNodeRole::Link && n.name == "Async Link")
            .expect("Async Link node")
            .id;
        let a11y_link_id = subtree
            .nodes
            .values()
            .find(|n| n.role == ViewportNodeRole::Link && n.name == "A11y Link")
            .expect("A11y Link node")
            .id;
        let blocked_link_id = subtree
            .nodes
            .values()
            .find(|n| n.role == ViewportNodeRole::Link && n.name == "Blocked Link")
            .expect("Blocked Link node")
            .id;
        let checkbox_id = subtree
            .nodes
            .values()
            .find(|n| n.role == ViewportNodeRole::CheckBox && n.name == "Accept Terms")
            .expect("Accept Terms checkbox node")
            .id;
        let about_link_id = subtree
            .nodes
            .values()
            .find(|n| n.role == ViewportNodeRole::Link && n.name == "Local Blank")
            .expect("Local Blank link node")
            .id;

        let queue_viewport_click = |shell: &mut HeadlessUiShell, local_id: u64| {
            let outcome = shell.handle_input_command(InputEvent::AccessibilityAction {
                target_node_id: AccessKitBridge::VIEWPORT_NODE_ID_BASE + local_id,
                action: AccessibilityActionKind::Click,
            });
            match outcome {
                InputOutcome::Command(cmd) => {
                    shell.push_shell_command(ShellActionCommand::Core(cmd));
                }
                other => panic!("expected viewport Click command, got {other:?}"),
            }
        };

        // 1. Policy-blocked link (loopback SSRF with query credential) fails closed with redaction
        //    and never dispatches to the background worker pool.
        queue_viewport_click(&mut live_shell, blocked_link_id);
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(
            !coordinator.has_any_in_flight(),
            "policy-blocked link must never enqueue a background fetch"
        );
        assert_eq!(
            app.tabs().get_tab(active_tab_id).map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
        let announcement = live_shell.latest_announcement();
        assert_eq!(
            announcement.severity,
            browser_ui::AnnouncementSeverity::Error
        );
        assert_eq!(announcement.role, browser_ui::AccessibleRole::Alert);
        assert_eq!(
            announcement.politeness,
            browser_ui::LivePoliteness::Assertive
        );
        assert!(
            announcement
                .message
                .contains("Navigation blocked by security policy")
                && !announcement.message.contains("desktop.")
                && !announcement.message.contains("Desktop action '"),
            "policy block must announce plain-language navigation error, got: {}",
            announcement.message
        );
        assert!(
            !announcement.message.contains("rawcred99"),
            "sensitive query credential must be redacted from status announcement"
        );

        // 2. Non-link checkbox control executes synchronously, updates accessibility, and repaints.
        let _ = proxy.drain_recorded_frames();
        queue_viewport_click(&mut live_shell, checkbox_id);
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(!coordinator.has_any_in_flight());
        assert_eq!(
            live_shell
                .viewport_accessibility()
                .and_then(|s| s.nodes.get(&checkbox_id))
                .and_then(|n| n.checked),
            Some(true),
            "checkbox activation must toggle aria-checked synchronously"
        );
        assert!(
            !proxy.drain_recorded_frames().is_empty(),
            "local DOM mutation must refresh the viewport frame"
        );

        // 3. PerformViewportAccessibilityAction(Click) on an HTTPS link offloads asynchronously
        //    and cancels cleanly on StopLoading.
        let _ = proxy.take_recorded_wakeups();
        live_shell.push_shell_command(ShellActionCommand::Core(
            UiCommand::PerformViewportAccessibilityAction {
                node_id: a11y_link_id,
                action: AccessibilityActionKind::Click,
            },
        ));
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(coordinator.has_in_flight(active_tab_id));
        assert!(live_shell.navigation_state().is_loading);
        assert_eq!(
            app.tabs().get_tab(active_tab_id).map(|t| t.state.clone()),
            Some(TabState::Loading)
        );
        fetcher.wait_until_started("https://a11y.example/click-link");

        let _ = live_shell.stop_loading();
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(
            fetcher
                .cancellation_for("https://a11y.example/click-link")
                .expect("a11y link cancellation")
                .is_cancelled()
        );
        assert!(!coordinator.has_any_in_flight());
        assert_eq!(
            app.tabs().get_tab(active_tab_id).map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
        gate_a11y.release();
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(app.web_engine().current_url(), "https://start.example/");

        // 4. ActivateViewportNode on an HTTPS link offloads asynchronously, cancels on
        //    EmergencyStop, and when allowed to complete commits history, accessibility, and frame.
        let _ = proxy.take_recorded_wakeups();
        queue_viewport_click(&mut live_shell, async_link_id);
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(coordinator.has_in_flight(active_tab_id));
        assert!(live_shell.navigation_state().is_loading);
        fetcher.wait_until_started("https://target.example/async-link");

        // Cancel via UiCommand::EmergencyStop first.
        live_shell.push_shell_command(ShellActionCommand::Core(UiCommand::EmergencyStop));
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(
            fetcher
                .cancellation_for("https://target.example/async-link")
                .expect("async link cancellation")
                .is_cancelled()
        );
        assert!(!coordinator.has_any_in_flight());
        assert!(!live_shell.navigation_state().is_loading);
        assert_eq!(
            app.tabs().get_tab(active_tab_id).map(|t| t.state.clone()),
            Some(TabState::WaitingForHuman)
        );
        // Take manual control to exit EmergencyStop and release gate so a fresh activation completes.
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::TakeManualControl,
                pre_auth: None,
            }],
            Some(&proxy),
            Some(&mut coordinator),
        );
        gate_async.release();
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        sync_shell_from_app(&app, &mut live_shell);

        // Now trigger ActivateViewportNode again and let it complete cleanly.
        let _ = proxy.drain_recorded_frames();
        let _ = proxy.take_recorded_wakeups();
        queue_viewport_click(&mut live_shell, async_link_id);
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(coordinator.has_in_flight(active_tab_id));
        wait_for_wakeup(&proxy);
        handle_desktop_loop_event_with_coordinator(
            &mut app,
            &mut live_shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut boot_cb,
            Some(&mut coordinator),
        );
        assert_eq!(
            app.web_engine().current_url(),
            "https://target.example/async-link"
        );
        assert_eq!(
            app.tabs().get_tab(active_tab_id).map(|t| t.state.clone()),
            Some(TabState::Ready)
        );
        assert!(live_shell.navigation_state().can_go_back);
        assert!(
            !proxy.drain_recorded_frames().is_empty(),
            "completed async link navigation must emit a viewport frame"
        );
        assert!(
            live_shell
                .viewport_accessibility()
                .expect("updated subtree")
                .nodes
                .values()
                .any(|n| n.name.contains("Async Destination"))
        );

        // 5. Local `about:` link executes synchronously without entering BackgroundNavigationCoordinator.
        app.orchestrator_mut()
            .engine_mut()
            .load_html("https://start.example/", initial_html);
        app.sync_viewport_accessibility();
        sync_shell_from_app(&app, &mut live_shell);
        let _ = proxy.drain_recorded_frames();
        queue_viewport_click(&mut live_shell, about_link_id);
        process_desktop_frame_with_coordinator(
            &mut app,
            &mut live_shell,
            &[],
            Some(&proxy),
            Some(&mut coordinator),
        );
        assert!(!coordinator.has_any_in_flight());
        assert_eq!(app.web_engine().current_url(), "about:blank");
        assert!(
            !proxy.drain_recorded_frames().is_empty(),
            "synchronous about: link navigation must refresh viewport frame"
        );
    }
}

#[test]
fn format_display_preflight_error_provides_wayland_and_headless_guidance() {
    use crate::desktop_host::{DesktopDisplayStatus, format_display_preflight_error};

    assert!(format_display_preflight_error(DesktopDisplayStatus::Available).is_none());

    let wayland_msg = format_display_preflight_error(DesktopDisplayStatus::WaylandOnlyUnsupported)
        .expect("WaylandOnlyUnsupported must return an error message");
    assert!(wayland_msg.contains("WAYLAND_DISPLAY"));
    assert!(wayland_msg.contains("XWayland"));
    assert!(wayland_msg.contains("--headless"));
    assert!(wayland_msg.contains("--mcp-http"));
    assert!(wayland_msg.contains("--remote-debugging-port"));

    let unavailable_msg = format_display_preflight_error(DesktopDisplayStatus::Unavailable)
        .expect("Unavailable must return an error message");
    assert!(unavailable_msg.contains("DISPLAY"));
    assert!(unavailable_msg.contains("--headless"));
    assert!(unavailable_msg.contains("--mcp-http"));
    assert!(unavailable_msg.contains("--remote-debugging-port"));
}

#[test]
fn desktop_chrome_toggle_bookmark_and_cancel_download_route_end_to_end() {
    use browser_ui::DownloadStatus;

    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    let _ = app.open_tab("https://docs.rs").expect("open tab");
    sync_shell_from_app(&app, &mut live_shell);
    assert!(live_shell.bookmarks().entries.is_empty());

    // 1. ToggleActiveTabBookmark adds a bookmark and syncs it into live_shell.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ToggleActiveTabBookmark],
        None,
    );
    assert_eq!(live_shell.bookmarks().entries.len(), 1);
    assert_eq!(live_shell.bookmarks().entries[0].url, "https://docs.rs");

    // Second toggle removes the bookmark cleanly.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ToggleActiveTabBookmark],
        None,
    );
    assert!(live_shell.bookmarks().entries.is_empty());

    // 2. CancelDownload cancels an active download and syncs Cancelled status.
    let item = app
        .register_download(
            "https://example.org/file.bin",
            "file.bin",
            Some("application/octet-stream".to_owned()),
        )
        .expect("register download");
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(live_shell.downloads().active_count(), 1);

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::CancelDownload(item.id.0)],
        None,
    );
    assert_eq!(live_shell.downloads().active_count(), 0);
    assert_eq!(
        live_shell.downloads().items[0].status,
        DownloadStatus::Cancelled
    );

    // Cancelling an unknown download ID records a redacted desktop error without panicking.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::CancelDownload(999_999)],
        None,
    );
    assert!(
        app.action_log_store()
            .snapshot()
            .iter()
            .any(|e| e.action_kind == "desktop.cancel_download"
                && e.severity == ActionSeverity::Error)
    );
}

#[test]
fn desktop_chrome_syncs_and_revokes_pre_auth_grants_and_clears_browsing_data() {
    use browser_core::{
        ActionRiskLevel, ClearBrowsingDataScope, GrantDuration, PreAuthorizationScope, TrustLevel,
    };

    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    let _ = app.open_tab("https://example.org").expect("open tab");

    // 1. Mint a pre-authorization grant and verify sync_shell_from_app surfaces it.
    let scope =
        PreAuthorizationScope::new("https://api.example.org", "form_submit", None).expect("scope");
    let grant = app
        .orchestrator()
        .pre_authorization_store()
        .grant(
            TrustLevel::UserDirect,
            scope,
            GrantDuration::AllowPermanently,
            ActionRiskLevel::Medium,
            "approved for test",
        )
        .expect("grant");
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(live_shell.pre_auth_grants().len(), 1);
    assert_eq!(live_shell.pre_auth_grants()[0].grant_id, grant.grant_id);
    assert_eq!(
        live_shell.pre_auth_grants()[0].origin,
        "https://api.example.org"
    );
    assert_eq!(live_shell.pre_auth_grants()[0].duration_label, "Permanent");

    // 2. RevokePreAuthorization revokes the grant and clears it from live_shell.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::RevokePreAuthorization(
            grant.grant_id.clone(),
        )],
        None,
    );
    assert!(live_shell.pre_auth_grants().is_empty());
    assert!(
        !app.orchestrator()
            .pre_authorization_store()
            .is_grant_active(&grant.grant_id)
            .expect("is_grant_active")
    );

    // Revoking a non-existent grant records a redacted error without leaking raw grant ID.
    let fake_secret_grant = "secret-grant-token-xyz-999";
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::RevokePreAuthorization(
            fake_secret_grant.to_owned(),
        )],
        None,
    );
    let err_entry = app
        .action_log_store()
        .snapshot()
        .into_iter()
        .rev()
        .find(|e| e.action_kind == "desktop.revoke_pre_authorization")
        .expect("expected revoke error entry");
    assert!(!err_entry.summary.contains(fake_secret_grant));

    // 3. ClearBrowsingData clears selected scope (history + cookies, preserving tabs when open_tabs=false).
    let _ = app
        .navigate_active_tab("about:blank")
        .expect("navigate about:blank");
    sync_shell_from_app(&app, &mut live_shell);
    assert!(!app.tabs().list_tabs().is_empty());
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ClearBrowsingData(
            ClearBrowsingDataScope::session_only(),
        )],
        None,
    );
    assert!(live_shell.history().entries.is_empty());
    assert!(
        !app.tabs().list_tabs().is_empty(),
        "session_only scope must preserve open tabs"
    );
}

#[test]
fn desktop_chrome_detach_to_background_emits_detach_surface_while_preserving_in_window_headless() {
    use browser_core::{ControlMode, HandoffState};
    use browser_ui::{UiHostCommand, WgpuHostProxy};

    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    let proxy = WgpuHostProxy::recording();

    // PR #379 invariant: top-bar Headless button keeps the window open (no DetachSurface).
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::RequestControlMode(
            ControlMode::HeadlessGrounding,
        )],
        Some(&proxy),
    );
    assert_eq!(
        app.orchestrator().handoff().state(),
        HandoffState::Active {
            mode: ControlMode::HeadlessGrounding,
        }
    );
    assert!(
        !proxy
            .drain_recorded_commands()
            .contains(&UiHostCommand::DetachSurface),
        "PR #379 in-window Headless mode must not emit DetachSurface"
    );

    // Explicit Settings DetachToBackground emits UiHostCommand::DetachSurface via WgpuHostProxy.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::DetachToBackground],
        Some(&proxy),
    );
    assert!(
        proxy
            .drain_recorded_commands()
            .contains(&UiHostCommand::DetachSurface),
        "explicit DetachToBackground must emit UiHostCommand::DetachSurface"
    );
}

#[test]
fn sync_shell_from_app_propagates_emergency_stop_drawers_sidebar_and_focus() {
    use browser_ui::{BrowserDrawerKind, ChromeFocusTarget};

    let (mut app, mut live_shell) = make_desktop_app_and_shell();

    // 1. Trigger emergency stop on app.ui(), open a drawer, collapse sidebar, and move focus.
    let _ = app.handle_input_command(InputEvent::EmergencyStopHotkey);
    app.ui_mut().open_drawer(BrowserDrawerKind::Bookmarks);
    app.ui_mut().set_tab_sidebar_collapsed(true);
    app.ui_mut().set_focus(ChromeFocusTarget::UrlBar);

    assert!(app.ui().emergency_stop_triggered());
    assert!(!live_shell.emergency_stop_triggered());

    sync_shell_from_app(&app, &mut live_shell);

    assert!(
        live_shell.emergency_stop_triggered(),
        "sync_shell_from_app must propagate emergency_stop_triggered = true"
    );
    assert_eq!(
        live_shell.active_drawer(),
        Some(BrowserDrawerKind::Bookmarks),
        "sync_shell_from_app must propagate active_drawer"
    );
    assert!(
        live_shell.is_tab_sidebar_collapsed(),
        "sync_shell_from_app must propagate tab_sidebar_collapsed = true"
    );
    assert_eq!(
        live_shell.focus_state().active_target,
        ChromeFocusTarget::UrlBar,
        "sync_shell_from_app must propagate focus_state"
    );

    // 2. Clear emergency stop, expand sidebar, and shift focus to WebViewport.
    app.reset_emergency_stop();
    app.ui_mut().set_tab_sidebar_collapsed(false);
    app.ui_mut().set_focus(ChromeFocusTarget::WebViewport);

    sync_shell_from_app(&app, &mut live_shell);

    assert!(
        !live_shell.emergency_stop_triggered(),
        "sync_shell_from_app must propagate emergency_stop_triggered = false"
    );
    assert!(
        !live_shell.is_tab_sidebar_collapsed(),
        "sync_shell_from_app must propagate tab_sidebar_collapsed = false"
    );
    assert_eq!(
        live_shell.focus_state().active_target,
        ChromeFocusTarget::WebViewport,
        "sync_shell_from_app must propagate updated focus_state"
    );
}

#[test]
fn desktop_host_rollback_and_restore_checkpoint_trigger_viewport_frame_refresh() {
    use agent_mcp::{McpServerInterface, McpToolCall};

    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::Collaborative);
    let tab_id = app.tabs().active_tab().expect("active tab").id;

    for url in [
        "https://desk.example/one",
        "https://desk.example/two",
        "https://desk.example/three",
        "https://desk.example/four",
    ] {
        app.orchestrator_mut()
            .handle_tool_call(
                McpToolCall::navigate(url, TrustLevel::UserDirect).with_tab_id(tab_id),
            )
            .expect("agent navigate");
    }
    let _ = app
        .tabs_mut()
        .update_tab_url(tab_id, "https://desk.example/four".to_owned());
    sync_shell_from_app(&app, &mut live_shell);

    // 1. RollbackAgentSteps sets needs_viewport_frame_refresh = true and syncs tab URL.
    live_shell.push_shell_command(ShellActionCommand::AiInspector(
        AiInspectorCommand::RollbackAgentSteps {
            steps: 1,
            reason: "Undo step four".to_owned(),
        },
    ));
    let mut pre_auth_resolved = false;
    let mut media_edits_reset = false;
    let mut needs_refresh = false;
    let mut announcements = Vec::new();
    let mut errors = Vec::new();
    crate::desktop_host_commands::drain_live_shell_commands(
        &mut app,
        &mut live_shell,
        None,
        None,
        &mut pre_auth_resolved,
        &mut media_edits_reset,
        &mut needs_refresh,
        &mut announcements,
        &mut errors,
    );
    assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    assert!(
        needs_refresh,
        "RollbackAgentSteps must set needs_viewport_frame_refresh = true"
    );
    assert_eq!(
        app.tabs().get_tab(tab_id).map(|t| t.url.as_str()),
        Some("https://desk.example/three")
    );

    // 2. RestoreCheckpoint sets needs_viewport_frame_refresh = true and syncs tab URL.
    let cp_id = app
        .list_action_checkpoints(tab_id)
        .expect("checkpoints")
        .first()
        .expect("first checkpoint for step one")
        .id
        .0;
    live_shell.push_shell_command(ShellActionCommand::AiInspector(
        AiInspectorCommand::RestoreCheckpoint {
            checkpoint_id: cp_id,
            reason: "Restore step one".to_owned(),
        },
    ));
    let mut needs_refresh_cp = false;
    crate::desktop_host_commands::drain_live_shell_commands(
        &mut app,
        &mut live_shell,
        None,
        None,
        &mut pre_auth_resolved,
        &mut media_edits_reset,
        &mut needs_refresh_cp,
        &mut announcements,
        &mut errors,
    );
    assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    assert!(
        needs_refresh_cp,
        "RestoreCheckpoint must set needs_viewport_frame_refresh = true"
    );
    assert_eq!(
        app.tabs().get_tab(tab_id).map(|t| t.url.as_str()),
        Some("https://desk.example/one")
    );

    // 3. Failed rollback (e.g. steps = 0) must NOT set needs_viewport_frame_refresh.
    live_shell.push_shell_command(ShellActionCommand::AiInspector(
        AiInspectorCommand::RollbackAgentSteps {
            steps: 0,
            reason: "Invalid".to_owned(),
        },
    ));
    let mut needs_refresh_fail = false;
    crate::desktop_host_commands::drain_live_shell_commands(
        &mut app,
        &mut live_shell,
        None,
        None,
        &mut pre_auth_resolved,
        &mut media_edits_reset,
        &mut needs_refresh_fail,
        &mut announcements,
        &mut errors,
    );
    assert!(!errors.is_empty(), "expected rollback error for steps=0");
    assert!(
        !needs_refresh_fail,
        "failed RollbackAgentSteps must not trigger viewport refresh"
    );
}

#[cfg(feature = "persistence")]
#[test]
fn desktop_clear_history_and_clear_browsing_data_persist_erasure_purge_bak_and_surface_errors() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use browser_core::{ClearBrowsingDataScope, backup_path_for, versioned_backup_path_for};

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let profile_dir = std::env::temp_dir().join(format!(
        "rust-browser-desktop-erasure-{}-{unique}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&profile_dir);
    fs::create_dir_all(&profile_dir).expect("create temp profile dir");

    let options = crate::ProfileBootstrapOptions {
        strict_lock: true,
        require_persistence: true,
        execution_mode_override: Some(ExecutionMode::Gui),
        offline: true,
        ..crate::ProfileBootstrapOptions::default()
    };
    let (mut app, report) = BrowserApp::open_with_profile(
        AppHostTarget::Desktop,
        &profile_dir,
        ViewportSize::new(1280, 800, 1.0),
        &options,
    )
    .expect("open persistent desktop profile");
    assert!(report.persistence_attached);

    let mut live_shell = prepare_desktop_live_shell(&mut app);

    // Navigate to a URL so history is recorded in both tabs.redb and profile.redb.
    let secret_url = "https://private.example.org/account?token=super-secret-token-42";
    let _ = app
        .open_tab("https://private.example.org/account")
        .expect("open tab");
    let _ = app
        .navigate_active_tab(secret_url)
        .expect("navigate active tab");
    sync_shell_from_app(&app, &mut live_shell);
    assert!(!live_shell.history().entries.is_empty());

    // Create sibling .bak and .v{N}.bak migration snapshots plus an unrelated updater .bak.
    let tabs_path = profile_dir.join("tabs.redb");
    let audit_path = profile_dir.join("audit.redb");
    let profile_path = profile_dir.join("profile.redb");
    let config_path = profile_dir.join("config.toml");
    let updater_bak = profile_dir.join("rust-browser.bak");

    let tabs_bak = backup_path_for(&tabs_path);
    let tabs_v0_bak = versioned_backup_path_for(&tabs_path, 0);
    let audit_bak = backup_path_for(&audit_path);
    let audit_v0_bak = versioned_backup_path_for(&audit_path, 0);
    let profile_bak = backup_path_for(&profile_path);
    let profile_v1_bak = versioned_backup_path_for(&profile_path, 1);
    let config_bak = backup_path_for(&config_path);
    let config_v0_bak = versioned_backup_path_for(&config_path, 0);

    for snap in [
        &tabs_bak,
        &tabs_v0_bak,
        &audit_bak,
        &audit_v0_bak,
        &profile_bak,
        &profile_v1_bak,
        &config_bak,
        &config_v0_bak,
        &updater_bak,
    ] {
        fs::write(snap, b"pre-migration-snapshot").expect("write snapshot fixture");
    }

    // 1. ChromeRenderAction::ClearHistory routes through try_clear_browsing_data(history=true):
    //    clears persisted history, purges tabs.redb*.bak, keeps open tabs and other .bak files.
    let tab_count_before = app.tabs().list_tabs().len();
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ClearHistory],
        None,
    );
    assert!(live_shell.history().entries.is_empty());
    assert_eq!(
        app.tabs().list_tabs().len(),
        tab_count_before,
        "ClearHistory must preserve open tabs"
    );
    assert!(!tabs_bak.exists(), "tabs.redb.bak must be purged");
    assert!(!tabs_v0_bak.exists(), "tabs.redb.v0.bak must be purged");
    assert!(
        audit_path.exists(),
        "active audit.redb must remain untouched"
    );
    assert!(
        audit_bak.exists() && profile_bak.exists() && config_bak.exists(),
        "non-all ClearHistory must leave audit/profile/config backups until ClearBrowsingDataScope::all()"
    );
    assert!(
        updater_bak.exists(),
        "updater binary .bak must remain untouched"
    );

    // 2. ChromeRenderAction::ClearBrowsingData(all()) purges audit/profile/config .bak snapshots too,
    //    while preserving active audit.redb and unrelated updater .bak.
    fs::write(&tabs_bak, b"recreated-tabs-bak").expect("write tabs bak");
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ClearBrowsingData(
            ClearBrowsingDataScope::all(),
        )],
        None,
    );
    assert!(app.tabs().list_tabs().is_empty());
    for purged in [
        &tabs_bak,
        &audit_bak,
        &audit_v0_bak,
        &profile_bak,
        &profile_v1_bak,
        &config_bak,
        &config_v0_bak,
    ] {
        assert!(
            !purged.exists(),
            "expected {} to be purged on ClearBrowsingDataScope::all()",
            purged.display()
        );
    }
    assert!(
        audit_path.exists(),
        "active audit.redb must never be removed by user erasure"
    );
    assert!(
        updater_bak.exists(),
        "updater binary .bak must never be removed by user erasure"
    );

    // 3. Planting a directory at tabs.redb.bak forces a real fail-closed erasure error and
    //    verifies plain-language redacted error surfacing without raw Debug formatting or URLs.
    fs::create_dir(&tabs_bak).expect("plant directory at tabs.redb.bak");
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ClearHistory],
        None,
    );
    let hist_err = app
        .action_log_store()
        .snapshot()
        .into_iter()
        .rev()
        .find(|e| e.action_kind == "desktop.clear_history")
        .expect("expected desktop.clear_history error log entry");
    assert!(
        hist_err
            .summary
            .contains("Could not erase saved browsing history on disk"),
        "expected plain-language commit-error copy, got: {}",
        hist_err.summary
    );
    assert!(!hist_err.summary.contains("ConfigError("));
    assert!(!hist_err.summary.contains("super-secret-token-42"));
    assert!(!hist_err.summary.contains("Secret Account Title"));

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ClearBrowsingData(
            ClearBrowsingDataScope::session_only(),
        )],
        None,
    );
    let scoped_err = app
        .action_log_store()
        .snapshot()
        .into_iter()
        .rev()
        .find(|e| e.action_kind == "desktop.clear_browsing_data")
        .expect("expected desktop.clear_browsing_data error log entry");
    assert!(
        scoped_err
            .summary
            .contains("Could not erase selected browsing data on disk"),
        "expected plain-language commit-error copy, got: {}",
        scoped_err.summary
    );
    assert!(!scoped_err.summary.contains("ConfigError("));
    assert!(!scoped_err.summary.contains("super-secret-token-42"));
    assert!(!scoped_err.summary.contains("Secret Account Title"));

    drop(app);
    let _ = fs::remove_dir_all(&profile_dir);
}

#[test]
fn wave_33k_sync_shell_from_app_skips_unchanged_collection_clones_and_preserves_drafts_and_accesskit()
 {
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    app.web_engine_mut().load_html(
        "https://example.org/dirty-sync",
        r#"<html><body><main style="height: 600px;"><h1>Dirty Sync Test</h1><button>Click Me</button></main></body></html>"#,
    );
    app.sync_viewport_accessibility();
    let _ = app.toggle_bookmark_for_active_tab("General");

    let mut live_shell = prepare_desktop_live_shell(&mut app);
    live_shell.attach_accessibility_adapter();
    assert!(live_shell.is_accessibility_attached());

    // Seed active user filter queries and input drafts that sync must never clobber.
    live_shell
        .bookmarks_mut()
        .set_filter_query("rust".to_owned());
    live_shell.history_mut().set_filter_query("docs".to_owned());
    live_shell.translation_override_mut().custom_language_draft = "ja-JP".to_owned();
    live_shell.metadata_inspector_mut().file_ref_draft = "/tmp/report.pdf".to_owned();

    // First sync brings everything in line.
    let _ = super::sync_shell_from_app_with_stats(&app, &mut live_shell);

    let bm_ptr = live_shell.bookmarks().entries.as_ptr();
    let hist_ptr = live_shell.history().entries.as_ptr();
    let dl_ptr = live_shell.downloads().items.as_ptr();
    let notices_ptr = live_shell.compatibility_notices().as_ptr();
    let ai_stream_ptr = live_shell.ai_inspector().activity_stream.as_ptr();
    let meta_recent_ptr = live_shell.metadata_inspector().recent_files.as_ptr();

    // Clean-frame sync must perform zero collection clones and preserve all allocation pointers,
    // user filter queries, input drafts, and AccessKitBridge attachment.
    let clean_stats = super::sync_shell_from_app_with_stats(&app, &mut live_shell);
    assert_eq!(
        clean_stats.total_collection_clones(),
        0,
        "unchanged frame must perform zero collection clones; got {clean_stats:?}"
    );
    assert_eq!(live_shell.bookmarks().entries.as_ptr(), bm_ptr);
    assert_eq!(live_shell.history().entries.as_ptr(), hist_ptr);
    assert_eq!(live_shell.downloads().items.as_ptr(), dl_ptr);
    assert_eq!(live_shell.compatibility_notices().as_ptr(), notices_ptr);
    assert_eq!(
        live_shell.ai_inspector().activity_stream.as_ptr(),
        ai_stream_ptr
    );
    assert_eq!(
        live_shell.metadata_inspector().recent_files.as_ptr(),
        meta_recent_ptr
    );
    assert_eq!(live_shell.bookmarks().filter_query, "rust");
    assert_eq!(live_shell.history().filter_query, "docs");
    assert_eq!(
        live_shell.translation_override().custom_language_draft,
        "ja-JP"
    );
    assert_eq!(
        live_shell.metadata_inspector().file_ref_draft,
        "/tmp/report.pdf"
    );
    assert!(live_shell.is_accessibility_attached());

    // Mutate only bookmarks + translation override; only those dirty sections should clone,
    // and user filter queries/drafts/AccessKitBridge must remain intact.
    let _ = app.toggle_bookmark_for_active_tab("General");
    app.ui_mut()
        .sync_agent_translation_override(AgentTranslationOverrideMode::OriginalLanguage);

    let dirty_stats = super::sync_shell_from_app_with_stats(&app, &mut live_shell);
    assert_eq!(dirty_stats.bookmarks_cloned, 1);
    assert_eq!(dirty_stats.translation_override_cloned, 1);
    assert_eq!(dirty_stats.history_cloned, 0);
    assert_eq!(dirty_stats.downloads_cloned, 0);
    assert_eq!(dirty_stats.ai_inspector_cloned, 0);
    assert_eq!(dirty_stats.metadata_inspector_cloned, 0);
    assert_eq!(dirty_stats.viewport_accessibility_cloned, 0);
    assert_eq!(live_shell.bookmarks().entries, app.ui().bookmarks().entries);
    assert_eq!(
        live_shell.translation_override().active_mode,
        AgentTranslationOverrideMode::OriginalLanguage
    );
    assert_eq!(live_shell.bookmarks().filter_query, "rust");
    assert_eq!(
        live_shell.translation_override().custom_language_draft,
        "ja-JP"
    );
    assert!(live_shell.is_accessibility_attached());
}

#[test]
fn wave_33k_scroll_burst_coalesces_deltas_and_dispatches_off_thread_with_monotonic_sequences() {
    let viewport = ViewportSize::new(640, 360, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    app.web_engine_mut().load_html(
        "https://example.org/scroll-burst",
        r#"<html><body><main style="height: 2400px;"><h1>Top</h1><p style="margin-top: 1800px;">Bottom</p></main></body></html>"#,
    );
    app.sync_viewport_accessibility();

    let mut live_shell = prepare_desktop_live_shell(&mut app);
    let proxy = WgpuHostProxy::recording();
    let mut scroll_worker = super::ScrollRasterWorker::new();

    // Burst of 5 ScrollViewport events (including one non-finite NaN that must be ignored)
    // coalesces into a single scroll_by(+120.0) and a single off-thread raster job.
    let burst = [
        ChromeRenderAction::ScrollViewport {
            delta_x: 0.0,
            delta_y: -30.0,
        },
        ChromeRenderAction::ScrollViewport {
            delta_x: f32::NAN,
            delta_y: f32::NAN,
        },
        ChromeRenderAction::ScrollViewport {
            delta_x: 0.0,
            delta_y: -40.0,
        },
        ChromeRenderAction::ScrollViewport {
            delta_x: 0.0,
            delta_y: -50.0,
        },
    ];
    super::process_desktop_frame_with_workers(
        &mut app,
        &mut live_shell,
        &burst,
        Some(&proxy),
        None,
        Some(&mut scroll_worker),
    );
    assert!((app.web_engine().scroll_offset().1 - 120.0).abs() < 0.01);
    assert_eq!(scroll_worker.stats().submitted, 1);

    scroll_worker.flush_for_test();
    let first_frames = proxy.drain_recorded_frames();
    assert_eq!(first_frames.len(), 1);
    let seq1 = first_frames[0]
        .frame_sequence
        .expect("off-thread scroll frame must carry sequence");

    // A second scroll burst produces a strictly higher monotonic frame sequence.
    super::process_desktop_frame_with_workers(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ScrollViewport {
            delta_x: 0.0,
            delta_y: -80.0,
        }],
        Some(&proxy),
        None,
        Some(&mut scroll_worker),
    );
    assert!((app.web_engine().scroll_offset().1 - 200.0).abs() < 0.01);
    scroll_worker.flush_for_test();
    let second_frames = proxy.drain_recorded_frames();
    assert_eq!(second_frames.len(), 1);
    let seq2 = second_frames[0]
        .frame_sequence
        .expect("second off-thread scroll frame must carry sequence");
    assert!(seq2 > seq1, "expected monotonic sequences: {seq1} < {seq2}");
}

#[test]
fn wave_33k_scroll_raster_worker_drops_stale_frames_when_superseded_by_newer_sequence() {
    let viewport = ViewportSize::new(640, 360, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    app.web_engine_mut().load_html(
        "https://example.org/stale-drop",
        r#"<html><body><main style="height: 2400px;"><h1>Stale Drop</h1></main></body></html>"#,
    );

    let proxy = WgpuHostProxy::recording();
    let mut scroll_worker = super::ScrollRasterWorker::new();

    // Advance the worker's latest known sync sequence far ahead before submitting an older
    // scroll job via direct submission, or submit a burst then immediately supersede with a
    // higher sync sequence.
    let mut submitted_seqs = Vec::new();
    for step in 0..8 {
        app.orchestrator_mut()
            .engine_mut()
            .scroll_by(0.0, 25.0 + step as f32);
        let seq = scroll_worker
            .submit_active_page(&app, &proxy)
            .expect("submit scroll job");
        submitted_seqs.push(seq);
    }
    let superseding_seq = submitted_seqs
        .last()
        .copied()
        .unwrap_or(0)
        .saturating_add(100);
    scroll_worker.record_sync_frame_sequence(superseding_seq);
    scroll_worker.flush_for_test();

    let stats = scroll_worker.stats();
    assert_eq!(stats.submitted, 8);
    assert!(
        stats.superseded + stats.dropped_stale > 0,
        "rapid burst superseded by newer sync sequence must drop or supersede stale jobs: {stats:?}"
    );
    for frame in proxy.drain_recorded_frames() {
        let seq = frame.frame_sequence.unwrap_or(0);
        assert!(
            seq <= superseding_seq,
            "worker must never invent out-of-order sequences above {superseding_seq}, got {seq}"
        );
    }
}

#[test]
fn wave_33k_present_active_page_frame_with_buffer_reuses_rgba_allocation() {
    let viewport = ViewportSize::new(320, 200, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    app.web_engine_mut().load_html(
        "https://example.org/desktop-pool",
        r#"<html><body><main style="height: 900px;"><button>Pooled</button></main></body></html>"#,
    );

    let mut host = WgpuEguiUiHost::new(browser_ui::WgpuHostConfig {
        initial_viewport: viewport,
        ..browser_ui::WgpuHostConfig::default()
    });
    assert!(
        super::drain_bridge_commands(&mut app, &mut host) >= 1,
        "initial bridge commands should attach the desktop surface"
    );
    let mut rgba_pool = Vec::new();

    super::present_active_page_frame_with_buffer(&app, &mut host, &mut rgba_pool)
        .expect("first pooled desktop frame should present");
    let ptr1 = rgba_pool.as_ptr();
    let cap1 = rgba_pool.capacity();
    assert_eq!(rgba_pool.len(), 320 * 200 * 4);

    app.orchestrator_mut().engine_mut().scroll_by(0.0, 60.0);
    super::present_active_page_frame_with_buffer(&app, &mut host, &mut rgba_pool)
        .expect("second pooled desktop frame should present");
    assert_eq!(rgba_pool.as_ptr(), ptr1);
    assert_eq!(rgba_pool.capacity(), cap1);
}

#[test]
fn desktop_error_formatter_maps_all_core_error_variants_to_plain_language_and_logs_details() {
    use browser_core::{CoreError, TabId};

    let (mut app, _) = make_desktop_app_and_shell();
    let variants = [
        CoreError::TabNotFound(TabId(7)),
        CoreError::ConfigError("invalid setting value".to_owned()),
        CoreError::WaitingForHuman,
        CoreError::TaintBlocked("untrusted click".to_owned()),
        CoreError::InvalidTransition("cannot resume".to_owned()),
        CoreError::NavigationBlocked("http://127.0.0.1/?token=leaked_core_99".to_owned()),
        CoreError::NavigationFailed("DNS NXDOMAIN".to_owned()),
        CoreError::SkillParseError("bad frontmatter".to_owned()),
        CoreError::HookBlocked("policy denied".to_owned()),
    ];

    for (idx, err) in variants.iter().enumerate() {
        let action_kind = format!("desktop.core_case_{idx}");
        let msg = super::record_desktop_core_error(&mut app, &action_kind, err);
        assert!(!msg.trim().is_empty(), "empty copy for {err:?}");
        assert!(
            !msg.contains("Desktop action '")
                && !msg.contains("desktop.")
                && !msg.contains("leaked_core_99")
                && !msg.contains("NXDOMAIN"),
            "user copy leaked internal prefix or detail: {msg}"
        );

        let entries = app.query_action_logs(&ActionLogFilter::all());
        assert!(
            entries.iter().any(|entry| {
                entry.action_kind == action_kind
                    && entry.severity == ActionSeverity::Error
                    && entry.outcome == ActionOutcome::Failed
                    && entry.error_code.as_deref() == Some("DESKTOP_GUI_ACTION_FAILED")
                    && !entry.summary.contains("leaked_core_99")
            }),
            "structured action log must preserve raw action_kind '{action_kind}' and redact secrets"
        );
    }
}

#[test]
fn desktop_error_formatter_maps_all_action_contexts_to_plain_language_and_separates_logs() {
    let (mut app, _) = make_desktop_app_and_shell();
    let contexts = [
        "desktop.browser_control",
        "desktop.select_tab",
        "desktop.toggle_tab_expanded",
        "desktop.viewport_link",
        "desktop.viewport_frame",
        "desktop.host_bridge",
        "desktop.resolve_safety_prompt",
        "desktop.take_manual_control",
        "desktop.resume_agent",
        "desktop.resolve_async_handoff",
        "desktop.pre_auth_decision",
        "desktop.pre_auth_decision_with_message",
        "desktop.update_settings",
        "desktop.toggle_bookmark",
        "desktop.remove_bookmark",
        "desktop.remove_history_entry",
        "desktop.cancel_download",
        "desktop.remove_download",
        "desktop.revoke_pre_authorization",
        "desktop.tab_context",
        "desktop.ai_inspector",
        "desktop.translation_override",
        "desktop.multi_agent_chat_moderation",
        "desktop.action_log",
        "desktop.media_editor",
        "desktop.metadata_inspector",
        "desktop.select_recent_inspected_file",
        "desktop.detach_background_bridge",
        "desktop.detach_to_background",
        "desktop.unknown_future_action",
    ];

    for action_kind in contexts {
        let msg = super::record_redacted_desktop_error(
            &mut app,
            action_kind,
            "internal failure https://example.org/?api_key=redacted_val_42",
        );
        assert!(!msg.trim().is_empty(), "empty copy for {action_kind}");
        assert!(
            !msg.contains("Desktop action '")
                && !msg.contains("desktop.")
                && !msg.contains("redacted_val_42"),
            "user copy leaked internal prefix or detail for {action_kind}: {msg}"
        );

        let entries = app.query_action_logs(&ActionLogFilter::all());
        assert!(
            entries.iter().any(|entry| {
                entry.action_kind == action_kind
                    && entry.severity == ActionSeverity::Error
                    && entry.outcome == ActionOutcome::Failed
                    && entry.summary.contains(action_kind)
                    && !entry.summary.contains("redacted_val_42")
            }),
            "action log must preserve raw action_kind '{action_kind}' and redacted technical detail"
        );
    }

    let scheme_msg = super::record_redacted_desktop_error(
        &mut app,
        "desktop.viewport_link",
        "Link navigation was blocked because this URL scheme is not allowed.",
    );
    assert!(
        scheme_msg.contains("Link navigation was blocked")
            && scheme_msg.contains("URL scheme is not allowed"),
        "expected scheme block notice, got: {scheme_msg}"
    );
    let policy_msg = super::record_redacted_desktop_error(
        &mut app,
        "desktop.viewport_link",
        "Link navigation was blocked by browser security policy.",
    );
    assert!(
        policy_msg.contains("Link navigation was blocked by browser security policy"),
        "expected policy block notice, got: {policy_msg}"
    );
}

#[test]
fn desktop_frame_announces_errors_assertively_and_routine_status_politely_without_stealing_focus() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    live_shell.set_focus(browser_ui::ChromeFocusTarget::UrlBar);
    let focus_before = live_shell.focus_state().clone();

    // Error path emits assertive Alert with AnnouncementSeverity::Error and preserves focus.
    live_shell.push_shell_command(ShellActionCommand::BrowserControl(
        BrowserControlCommand::NavigateToUrl {
            url: "http://127.0.0.1/blocked".to_owned(),
        },
    ));
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    let err_ann = live_shell.latest_announcement();
    assert_eq!(err_ann.severity, browser_ui::AnnouncementSeverity::Error);
    assert_eq!(err_ann.role, browser_ui::AccessibleRole::Alert);
    assert_eq!(err_ann.politeness, browser_ui::LivePoliteness::Assertive);
    assert_eq!(
        live_shell.focus_state().active_target,
        focus_before.active_target
    );

    // Routine status announcement remains polite Info.
    live_shell.push_action_log_command(ActionLogCommand::Export {
        format: ActionLogFileFormat::Json,
        filter: ActionLogFilter::all(),
    });
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    let info_ann = live_shell.latest_announcement();
    assert_eq!(info_ann.severity, browser_ui::AnnouncementSeverity::Info);
    assert_eq!(info_ann.role, browser_ui::AccessibleRole::Status);
    assert_eq!(info_ann.politeness, browser_ui::LivePoliteness::Polite);
}

#[test]
fn desktop_waiting_for_human_all_four_mode_clicks_reopen_safety_prompt_with_polite_status() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::AutonomousAgent);
    sync_shell_from_app(&app, &mut live_shell);

    // Enter WaitingForHuman via EmergencyStop and dismiss the modal with Escape.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::EmergencyStop],
        None,
    );
    assert!(matches!(
        app.orchestrator().handoff().state(),
        HandoffState::WaitingForHuman { .. }
    ));

    for mode in [
        ControlMode::HumanGui,
        ControlMode::Collaborative,
        ControlMode::AutonomousAgent,
        ControlMode::HeadlessGrounding,
    ] {
        process_desktop_frame(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::DismissSafetyPrompt],
            None,
        );
        assert!(live_shell.active_safety_prompt().is_none());

        process_desktop_frame(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::RequestControlMode(mode)],
            None,
        );

        assert!(
            matches!(
                app.orchestrator().handoff().state(),
                HandoffState::WaitingForHuman { .. }
            ),
            "clicking {mode:?} during WaitingForHuman must never bypass WaitingForHuman"
        );
        assert!(
            live_shell.active_safety_prompt().is_some(),
            "clicking {mode:?} during WaitingForHuman must reopen SafetyPromptModel"
        );
        let ann = live_shell.latest_announcement();
        assert_eq!(
            ann.politeness,
            browser_ui::LivePoliteness::Polite,
            "mode switch gate announcement for {mode:?} must be polite"
        );
        assert!(
            !ann.message.trim().is_empty()
                && ann.message.contains("paused")
                && ann.message.contains("safety prompt"),
            "expected clear paused mode gate status for {mode:?}, got: {}",
            ann.message
        );
    }
}

#[test]
fn desktop_toggle_tab_expanded_and_sidebar_collapse_round_trip() {
    let (mut app, mut live_shell) = make_desktop_app_and_shell();
    let root_id = app.tabs().active_tab().expect("root tab").id;
    let child_id = app
        .tabs
        .create_child_tab(root_id, "https://doc.rust-lang.org/book/")
        .expect("child tab");
    let tabs = app.tabs().list_tabs();
    app.ui_mut().sync_tabs(&tabs);
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(live_shell.tab_tree().visible_nodes().len(), 2);

    // 1. Collapse parent tab via ChromeRenderAction::ToggleTabExpanded.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ToggleTabExpanded {
            tab_id: root_id,
            expanded: false,
        }],
        None,
    );
    let collapsed_visible = live_shell.tab_tree().visible_nodes();
    assert_eq!(collapsed_visible.len(), 1);
    assert_eq!(collapsed_visible[0].tab_id, root_id);
    assert!(collapsed_visible[0].has_children);
    assert!(!collapsed_visible[0].expanded);

    // 2. Re-expand parent tab via ChromeRenderAction::ToggleTabExpanded.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ToggleTabExpanded {
            tab_id: root_id,
            expanded: true,
        }],
        None,
    );
    let expanded_visible = live_shell.tab_tree().visible_nodes();
    assert_eq!(expanded_visible.len(), 2);
    assert!(expanded_visible.iter().any(|n| n.tab_id == child_id));
    assert!(expanded_visible[0].expanded);

    // 3. Invalid tab ID records a redacted error without panicking.
    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ToggleTabExpanded {
            tab_id: browser_core::TabId(999_999),
            expanded: false,
        }],
        None,
    );
    assert_eq!(
        live_shell.latest_announcement().severity,
        browser_ui::AnnouncementSeverity::Error
    );

    // 4. Docked sidebar collapse via live_shell.toggle_tab_sidebar_collapsed() persists across sync.
    assert!(!live_shell.is_tab_sidebar_collapsed());
    live_shell.toggle_tab_sidebar_collapsed();
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert!(app.ui().is_tab_sidebar_collapsed());
    assert!(live_shell.is_tab_sidebar_collapsed());

    live_shell.toggle_tab_sidebar_collapsed();
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert!(!app.ui().is_tab_sidebar_collapsed());
    assert!(!live_shell.is_tab_sidebar_collapsed());
}
