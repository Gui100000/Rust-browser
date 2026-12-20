#![cfg(feature = "gui-wgpu")]
#![forbid(unsafe_code)]

//! End-to-end `BrowserApp` + `HeadlessUiShell` + `process_desktop_frame` regression tests
//! verifying single-dispatch keyboard pre-authorization with human message preservation and
//! `pre_auth_resolved_via_command` deduplication hardening (for both `pre_auth: Some(_)` and
//! `pre_auth: None`).

use browser_app::desktop_host::{process_desktop_frame, sync_shell_from_app};
use browser_app::{AppHostTarget, BrowserApp, PreAuthRequest};
use browser_core::{
    ActionSensitivity, AuditEventKind, BrowserConfig, ExecutionMode, HandoffReason, HandoffState,
    PreAuthorizationDecision, TabManager, TrustLevel, ViewportSize,
};
use browser_ui::{
    ChromeFocusTarget, ChromeRenderAction, HeadlessUiShell, InputEvent, InputOutcome,
    PreAuthDecisionCommand, PreAuthDecisionWithMessage, SafetyPromptActionKind, ShellActionCommand,
    UiCommand,
};

fn setup_waiting_pre_auth_app() -> (BrowserApp, HeadlessUiShell) {
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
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
    let active_tab = app.tabs().active_tab().expect("active tab").id;
    app.orchestrator_mut().trigger_human_handoff(
        active_tab,
        HandoffReason::PaymentConfirmation,
        "payment pre-authorization required",
    );
    assert!(matches!(
        app.orchestrator().handoff().state(),
        HandoffState::WaitingForHuman { .. }
    ));
    assert!(app.has_pending_pre_auth());

    let mut live_shell = app.ui().clone();
    sync_shell_from_app(&app, &mut live_shell);
    (app, live_shell)
}

#[test]
fn keyboard_activation_single_dispatches_pre_auth_with_message_and_zero_duplicates() {
    for (tabs_after_input, expected_kind, expected_decision, note, expected_grants) in [
        (
            1usize,
            SafetyPromptActionKind::Deny,
            PreAuthDecisionCommand::Deny,
            "Please ask before submitting payments",
            0usize,
        ),
        (
            2usize,
            SafetyPromptActionKind::Approve,
            PreAuthDecisionCommand::AllowOnce,
            "Approved once for this checkout only",
            1usize,
        ),
    ] {
        let (mut app, mut live_shell) = setup_waiting_pre_auth_app();
        let audit_before = app.orchestrator().audit_sink().snapshot().len();

        // Shift+Tab into SafetyPromptMessageInput, verify ActivateFocused does not dismiss,
        // and set human message draft.
        assert_eq!(
            live_shell.handle_input_command(InputEvent::FocusPrevious),
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::SafetyPromptMessageInput,
            }
        );
        assert_eq!(
            live_shell.handle_input_command(InputEvent::ActivateFocused),
            InputOutcome::Unhandled,
            "ActivateFocused while SafetyPromptMessageInput is focused must be unhandled"
        );
        assert!(matches!(
            live_shell.handle_input_command(InputEvent::SetSafetyPromptHumanMessage {
                message: note.to_owned(),
            }),
            InputOutcome::SafetyPromptMessageUpdated { valid: true, .. }
        ));

        // Tab to target button (1 -> Deny, 2 -> AllowOnce) and activate via keyboard.
        for _ in 0..tabs_after_input {
            let _ = live_shell.handle_input_command(InputEvent::FocusNext);
        }
        assert_eq!(
            live_shell.handle_input_command(InputEvent::ActivateFocused),
            InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
                action: expected_kind,
            })
        );

        // Process the frame with the unified ChromeRenderAction::ResolveSafetyPrompt.
        let actions = [ChromeRenderAction::ResolveSafetyPrompt {
            action: expected_kind,
            pre_auth: Some(expected_decision),
        }];
        process_desktop_frame(&mut app, &mut live_shell, &actions, None);

        assert!(!app.has_pending_pre_auth());
        assert!(live_shell.active_safety_prompt().is_none());
        assert!(
            !matches!(
                app.orchestrator().handoff().state(),
                HandoffState::WaitingForHuman { .. }
            ),
            "WaitingForHuman must be cleared after single-dispatch resolution"
        );
        assert_eq!(
            app.pre_authorization_store()
                .list_grants()
                .expect("list grants")
                .len(),
            expected_grants
        );

        // Verify zero desktop errors (a duplicate fallback call would fail or log a second decision).
        let error_entries: Vec<_> = app
            .action_log_store()
            .snapshot()
            .into_iter()
            .filter(|e| e.error_code.as_deref() == Some("DESKTOP_GUI_ACTION_FAILED"))
            .collect();
        assert!(
            error_entries.is_empty(),
            "zero duplicate fallback errors expected, got: {error_entries:?}"
        );

        // Verify exactly one SensitiveAction audit entry with the human message preserved.
        let new_sensitive_audits: Vec<_> = app
            .orchestrator()
            .audit_sink()
            .snapshot()
            .into_iter()
            .skip(audit_before)
            .filter(|rec| rec.event == AuditEventKind::SensitiveAction)
            .collect();
        assert_eq!(
            new_sensitive_audits.len(),
            1,
            "expected exactly one pre-auth audit record, got: {new_sensitive_audits:?}"
        );
        assert!(
            new_sensitive_audits[0].summary.contains(note),
            "human message must be preserved in audit summary; got: {}",
            new_sensitive_audits[0].summary
        );
    }
}

#[test]
fn pre_auth_resolved_via_command_skips_same_frame_resolve_safety_prompt_with_pre_auth_none() {
    let (mut app, mut live_shell) = setup_waiting_pre_auth_app();
    let audit_before = app.orchestrator().audit_sink().snapshot().len();

    // Queue a PreAuthDecisionWithMessage shell command AND pass a same-frame
    // ChromeRenderAction::ResolveSafetyPrompt with `pre_auth: None`.
    live_shell.push_shell_command(ShellActionCommand::PreAuthDecisionWithMessage(
        PreAuthDecisionWithMessage {
            decision: PreAuthDecisionCommand::Deny,
            human_message: Some("Single dispatch only".to_owned()),
        },
    ));
    let actions = [ChromeRenderAction::ResolveSafetyPrompt {
        action: SafetyPromptActionKind::Deny,
        pre_auth: None,
    }];

    process_desktop_frame(&mut app, &mut live_shell, &actions, None);

    assert!(!app.has_pending_pre_auth());
    let error_entries: Vec<_> = app
        .action_log_store()
        .snapshot()
        .into_iter()
        .filter(|e| e.error_code.as_deref() == Some("DESKTOP_GUI_ACTION_FAILED"))
        .collect();
    assert!(
        error_entries.is_empty(),
        "zero duplicate fallback errors expected, got: {error_entries:?}"
    );
    let new_sensitive_audits: Vec<_> = app
        .orchestrator()
        .audit_sink()
        .snapshot()
        .into_iter()
        .skip(audit_before)
        .filter(|rec| rec.event == AuditEventKind::SensitiveAction)
        .collect();
    assert_eq!(
        new_sensitive_audits.len(),
        1,
        "ResolveSafetyPrompt {{ pre_auth: None }} must be skipped when pre_auth_resolved_via_command is true"
    );
    assert!(
        new_sensitive_audits[0]
            .summary
            .contains("Single dispatch only"),
        "expected drafted message in single audit entry, got: {}",
        new_sensitive_audits[0].summary
    );
}
