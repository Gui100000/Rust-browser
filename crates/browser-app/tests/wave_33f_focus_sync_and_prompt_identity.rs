#![cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
#![forbid(unsafe_code)]

//! Wave 33F regression tests verifying that `sync_shell_from_app` gates focus updates by
//! monotonic `focus_revision` and compares `SafetyPromptModel` by semantic identity so routine
//! desktop events (`FrameActions`, `BackgroundWakeup`, `ThemeChanged`) preserve local keyboard /
//! AccessKit focus and active Safety Prompt drafts while still propagating explicit app focus
//! updates, genuinely new Safety Prompts, and prompt dismissals.

use browser_app::desktop_host::{process_desktop_frame, sync_shell_from_app};
use browser_app::{AppHostTarget, BrowserApp, PreAuthRequest};
use browser_core::{
    ActionSensitivity, BrowserConfig, ExecutionMode, HandoffReason, PreAuthorizationDecision,
    TaintDecision, TrustLevel, ViewportSize,
};
use browser_ui::{
    AccessibilityActionKind, ChromeFocusTarget, HeadlessUiShell, InputEvent, InputOutcome,
    SafetyPromptActionKind, SafetyPromptModel,
};

const HANDOFF_SWITCH_NODE_ID: u64 = 4;
const SETTINGS_PANEL_NODE_ID: u64 = 6;

fn setup_desktop_app_and_shell() -> (BrowserApp, HeadlessUiShell) {
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    let mut live_shell = app.ui().clone();
    sync_shell_from_app(&app, &mut live_shell);
    (app, live_shell)
}

#[test]
fn local_keyboard_and_accesskit_focus_survive_frame_wakeup_and_theme_syncs() {
    let (mut app, mut live_shell) = setup_desktop_app_and_shell();

    // 1. Move focus locally via keyboard (Tab / Shift+Tab).
    assert_eq!(
        live_shell.focus_state().active_target,
        ChromeFocusTarget::UrlBar
    );
    let outcome = live_shell.handle_input_command(InputEvent::FocusNext);
    let moved_target = match outcome {
        InputOutcome::FocusChanged { target } => target,
        other => panic!("expected FocusChanged on Tab, got {other:?}"),
    };
    assert_ne!(moved_target, ChromeFocusTarget::UrlBar);

    // FrameActions (empty frame), BackgroundWakeup-equivalent sync, and ThemeChanged must keep focus.
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    assert_eq!(live_shell.focus_state().active_target, moved_target);

    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(live_shell.focus_state().active_target, moved_target);

    app.set_system_color_scheme(true);
    live_shell.set_system_prefers_dark(Some(true));
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(live_shell.focus_state().active_target, moved_target);

    // 2. Move focus locally via AccessKit AccessibilityAction::Focus.
    let ak_outcome = live_shell.handle_input_command(InputEvent::AccessibilityAction {
        target_node_id: HANDOFF_SWITCH_NODE_ID,
        action: AccessibilityActionKind::Focus,
    });
    assert_eq!(
        ak_outcome,
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::HandoffSwitch,
        }
    );

    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    sync_shell_from_app(&app, &mut live_shell);
    app.set_system_color_scheme(false);
    live_shell.set_system_prefers_dark(Some(false));
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(
        live_shell.focus_state().active_target,
        ChromeFocusTarget::HandoffSwitch
    );

    // 3. Explicit app.ui().set_focus advances focus_revision and propagates once.
    app.ui_mut().set_focus(ChromeFocusTarget::BackButton);
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(
        live_shell.focus_state().active_target,
        ChromeFocusTarget::BackButton
    );

    // 4. Subsequent local focus changes survive further syncs again.
    assert_eq!(
        live_shell.handle_input_command(InputEvent::AccessibilityAction {
            target_node_id: SETTINGS_PANEL_NODE_ID,
            action: AccessibilityActionKind::Focus,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::SettingsPanel,
        }
    );
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(
        live_shell.focus_state().active_target,
        ChromeFocusTarget::SettingsPanel
    );
}

#[test]
fn safety_prompt_draft_focus_and_sequence_survive_routine_syncs_and_lang_updates() {
    let (mut app, mut live_shell) = setup_desktop_app_and_shell();

    // Move local focus away from UrlBar before the prompt opens so we can verify prior focus
    // restoration when the prompt is later dismissed.
    assert_eq!(
        live_shell.handle_input_command(InputEvent::AccessibilityAction {
            target_node_id: HANDOFF_SWITCH_NODE_ID,
            action: AccessibilityActionKind::Focus,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::HandoffSwitch,
        }
    );

    // Open a pre-authorization Safety Prompt on app.ui().
    let req = PreAuthRequest::new(
        "https://checkout.example.com",
        "payment.submit",
        ActionSensitivity::PaymentOrDestructive,
        TrustLevel::ExternalToolOutput,
        "Submit order payment",
    )
    .with_taint_source("dom:form#checkout");
    let decision = app
        .evaluate_agent_action_pre_auth(req)
        .expect("pre-auth evaluation should succeed");
    assert!(matches!(
        decision,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));

    let seq_before_open = live_shell.announcement_sequence();
    sync_shell_from_app(&app, &mut live_shell);
    assert_eq!(
        live_shell.focus_state().active_target,
        ChromeFocusTarget::SafetyPromptAction(0)
    );
    let seq_after_open = live_shell.announcement_sequence();
    assert_eq!(
        seq_after_open,
        seq_before_open + 1,
        "opening a new Safety Prompt must emit exactly one assertive announcement"
    );

    // Focus SafetyPromptMessageInput and type a Human -> Agent draft locally on live_shell.
    assert_eq!(
        live_shell.handle_input_command(InputEvent::FocusPrevious),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::SafetyPromptMessageInput,
        }
    );
    let note = "Only allow once for order #1234";
    assert!(matches!(
        live_shell.handle_input_command(InputEvent::SetSafetyPromptHumanMessage {
            message: note.to_owned(),
        }),
        InputOutcome::SafetyPromptMessageUpdated { valid: true, .. }
    ));

    // Routine FrameActions, BackgroundWakeup, and ThemeChanged must keep draft, focus, and sequence.
    process_desktop_frame(&mut app, &mut live_shell, &[], None);
    sync_shell_from_app(&app, &mut live_shell);
    app.set_system_color_scheme(true);
    live_shell.set_system_prefers_dark(Some(true));
    sync_shell_from_app(&app, &mut live_shell);

    assert_eq!(
        live_shell.focus_state().active_target,
        ChromeFocusTarget::SafetyPromptMessageInput
    );
    assert_eq!(
        live_shell
            .active_safety_prompt()
            .expect("prompt remains open")
            .human_message_draft,
        note
    );
    assert_eq!(live_shell.announcement_sequence(), seq_after_open);

    // Tab to Allow Once (action index 1) and update prompt language in place on app.ui().
    assert_eq!(
        live_shell.handle_input_command(InputEvent::FocusNext),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::SafetyPromptAction(0),
        }
    );
    assert_eq!(
        live_shell.handle_input_command(InputEvent::FocusNext),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::SafetyPromptAction(1),
        }
    );
    if let Some(app_prompt) = app.ui_mut().active_safety_prompt_mut() {
        app_prompt.set_lang("fr-FR");
    }
    sync_shell_from_app(&app, &mut live_shell);

    let live_prompt = live_shell
        .active_safety_prompt()
        .expect("prompt remains open after lang sync");
    assert_eq!(live_prompt.lang, "fr-FR");
    assert_eq!(live_prompt.announcement.lang, "fr-FR");
    assert_eq!(live_prompt.human_message_draft, note);
    assert_eq!(live_prompt.focused_action_index, 1);
    assert_eq!(
        live_shell.focus_state().active_target,
        ChromeFocusTarget::SafetyPromptAction(1)
    );
    assert_eq!(live_shell.announcement_sequence(), seq_after_open);

    // Opening a genuinely different Safety Prompt on app.ui() replaces the prompt, resets focus
    // to the default safe action (index 0), clears the old draft, and emits one announcement.
    let new_prompt = SafetyPromptModel::from_taint_decision(
        &TaintDecision::RequireHumanApproval {
            reason: "untrusted credential export".to_owned(),
        },
        "dom:button#export",
    )
    .expect("taint prompt");
    app.ui_mut().open_safety_prompt(new_prompt);
    sync_shell_from_app(&app, &mut live_shell);

    let replaced = live_shell
        .active_safety_prompt()
        .expect("new prompt should be open");
    assert!(replaced.human_message_draft.is_empty());
    assert_eq!(replaced.focused_action_index, 0);
    assert_eq!(
        replaced.default_safe_action().map(|a| a.kind),
        Some(SafetyPromptActionKind::Deny)
    );
    assert_eq!(
        live_shell.focus_state().active_target,
        ChromeFocusTarget::SafetyPromptAction(0)
    );
    assert_eq!(live_shell.announcement_sequence(), seq_after_open + 1);

    // Dismissing the Safety Prompt on app.ui() dismisses it on live_shell and restores prior focus.
    app.ui_mut().dismiss_safety_prompt();
    sync_shell_from_app(&app, &mut live_shell);
    assert!(live_shell.active_safety_prompt().is_none());
    assert_eq!(
        live_shell.focus_state().active_target,
        ChromeFocusTarget::HandoffSwitch
    );
}

#[test]
fn fresh_uncloned_shell_syncs_initial_app_focus_then_preserves_local_moves() {
    let (mut app, _) = setup_desktop_app_and_shell();
    app.ui_mut().set_focus(ChromeFocusTarget::ForwardButton);

    // A freshly constructed shell (not cloned from app.ui()) has last_synced_app_focus_revision = None,
    // so the first sync applies app.ui()'s focus target.
    let mut fresh_shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        browser_core::HandoffState::Active {
            mode: browser_core::ControlMode::HumanGui,
        },
    );
    assert_eq!(fresh_shell.last_synced_app_focus_revision(), None);
    sync_shell_from_app(&app, &mut fresh_shell);
    assert_eq!(
        fresh_shell.focus_state().active_target,
        ChromeFocusTarget::ForwardButton
    );
    assert_eq!(
        fresh_shell.last_synced_app_focus_revision(),
        Some(app.ui().focus_revision())
    );

    // Local focus changes after initial sync are preserved across routine syncs.
    fresh_shell.set_focus(ChromeFocusTarget::ReloadStopButton);
    sync_shell_from_app(&app, &mut fresh_shell);
    assert_eq!(
        fresh_shell.focus_state().active_target,
        ChromeFocusTarget::ReloadStopButton
    );

    // Opening a handoff Safety Prompt on app.ui() still takes focus immediately.
    app.ui_mut()
        .open_safety_prompt(SafetyPromptModel::from_handoff_reason(
            HandoffReason::TwoFactorAuth,
        ));
    sync_shell_from_app(&app, &mut fresh_shell);
    assert_eq!(
        fresh_shell.focus_state().active_target,
        ChromeFocusTarget::SafetyPromptAction(0)
    );
}
