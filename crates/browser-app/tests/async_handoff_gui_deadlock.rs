#![cfg(feature = "gui-wgpu")]
#![forbid(unsafe_code)]

//! End-to-end regression tests verifying that async MCP orchestrator `WaitingForHuman` handoffs
//! mirror into `BrowserApp.orchestrator`, auto-attach detached desktop windows on
//! `BackgroundWakeup`, preserve the waiting badge and safety prompt across `sync_shell_from_app`
//! redraws, and wake parked `HandoffWaitGate::wait_until_resumed` waiters when resolved via
//! desktop GUI `ChromeRenderAction::ResolveSafetyPrompt` or `ShellActionCommand` without
//! deadlocking.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};

use agent_mcp::{HandoffGateEvent, OrchestratorHost};
use browser_app::desktop_host::{handle_desktop_session_loop_event, sync_shell_from_app};
use browser_app::{AppHostTarget, BrowserApp, BrowserAppSession, PreAuthRequest};
use browser_core::{
    ActionSensitivity, AuditEventKind, BrowserConfig, ControlMode, ExecutionMode, HandoffReason,
    HandoffState, PreAuthorizationDecision, TabId, TabManager, TrustLevel, ViewportSize,
};
use browser_ui::{
    ChromeRenderAction, DesktopLoopCallbackEvent, HeadlessUiShell, PreAuthDecisionCommand,
    PreAuthDecisionWithMessage, SafetyPromptActionKind, ShellActionCommand, SurfaceAttachmentState,
    UiHostCommand, UiHostEvent, UiShell, WgpuHostProxy,
};

struct CondvarWaker {
    state: Mutex<bool>,
    cvar: Condvar,
}

impl Wake for CondvarWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if let Ok(mut notified) = self.state.lock() {
            *notified = true;
            self.cvar.notify_all();
        }
    }
}

fn await_future_with_timeout<F: Future>(fut: F, timeout: Duration) -> Option<F::Output> {
    let mut fut = Box::pin(fut);
    let signal = Arc::new(CondvarWaker {
        state: Mutex::new(false),
        cvar: Condvar::new(),
    });
    let waker = Waker::from(Arc::clone(&signal));
    let mut cx = Context::from_waker(&waker);
    let deadline = Instant::now() + timeout;

    loop {
        if let Poll::Ready(output) = Pin::as_mut(&mut fut).poll(&mut cx) {
            return Some(output);
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let remaining = deadline.saturating_duration_since(now);
        let Ok(mut notified) = signal.state.lock() else {
            return None;
        };
        if !*notified {
            let (guard, _) = signal
                .cvar
                .wait_timeout(notified, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            notified = guard;
        }
        *notified = false;
    }
}

fn setup_async_session_in_autonomous_mode() -> (Arc<BrowserAppSession>, HeadlessUiShell, TabId) {
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::AutonomousAgent);
    let active_tab = app.tabs().active_tab().expect("active tab").id;
    let mut shell = app.ui().clone();
    sync_shell_from_app(&app, &mut shell);
    let session = app.into_live_session();
    (session, shell, active_tab)
}

#[test]
fn async_waiting_for_human_auto_attaches_detached_window_and_preserves_waiting_badge() {
    let (session, mut shell, active_tab) = setup_async_session_in_autonomous_mode();
    let proxy = WgpuHostProxy::recording();

    // Detach the desktop surface as if the user switched to background headless mode.
    handle_desktop_session_loop_event(
        &session,
        &mut shell,
        DesktopLoopCallbackEvent::HostEvent(UiHostEvent::SurfaceDetached),
        &proxy,
    );
    {
        let app = session.app().lock().expect("lock app");
        assert_eq!(
            app.surface_attachment_state(),
            SurfaceAttachmentState::Detached
        );
    }

    // Escalate the active tab in async_orchestrator to WaitingForHuman.
    session
        .async_orchestrator()
        .trigger_human_handoff(
            active_tab,
            HandoffReason::PaymentConfirmation,
            "Confirm checkout payment",
        )
        .expect("async trigger_human_handoff should succeed");
    assert!(matches!(
        session.async_orchestrator().tab_handoff_state(active_tab),
        Ok(HandoffState::WaitingForHuman {
            reason: HandoffReason::PaymentConfirmation,
            ..
        })
    ));

    // Dispatch BackgroundWakeup on the desktop event loop.
    let _ = proxy.drain_recorded_commands();
    handle_desktop_session_loop_event(
        &session,
        &mut shell,
        DesktopLoopCallbackEvent::BackgroundWakeup,
        &proxy,
    );

    // 1. Detached desktop window must emit UiHostCommand::AttachSurface.
    let cmds = proxy.drain_recorded_commands();
    assert!(
        cmds.iter()
            .any(|cmd| matches!(cmd, UiHostCommand::AttachSurface { .. })),
        "BackgroundWakeup must emit UiHostCommand::AttachSurface when async tab enters WaitingForHuman; got {cmds:?}"
    );

    // 2. BrowserApp.orchestrator must mirror WaitingForHuman.
    {
        let app = session.app().lock().expect("lock app");
        assert!(
            matches!(
                app.orchestrator().handoff().state(),
                HandoffState::WaitingForHuman {
                    reason: HandoffReason::PaymentConfirmation,
                    previous_mode: ControlMode::AutonomousAgent,
                    ..
                }
            ),
            "app.orchestrator() must mirror WaitingForHuman from async_orchestrator; got {:?}",
            app.orchestrator().handoff().state()
        );
        // 3. Repeated sync_shell_from_app redraws must preserve waiting_for_human and prompt.
        for _ in 0..3 {
            sync_shell_from_app(&app, &mut shell);
            assert!(
                shell.handoff_switch().waiting_for_human,
                "sync_shell_from_app must preserve waiting_for_human == true across redraws"
            );
            assert!(
                shell.active_safety_prompt().is_some(),
                "sync_shell_from_app must keep safety prompt open while WaitingForHuman"
            );
        }
    }
}

#[test]
fn resolve_safety_prompt_actions_unblock_async_handoff_wait_gate_and_audit() {
    let cases = [
        (
            "Approve (pre_auth: None)",
            ChromeRenderAction::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::Approve,
                pre_auth: None,
            },
            ControlMode::AutonomousAgent,
        ),
        (
            "Deny (pre_auth: None)",
            ChromeRenderAction::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::Deny,
                pre_auth: None,
            },
            ControlMode::HumanGui,
        ),
        (
            "TakeManualControl",
            ChromeRenderAction::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::TakeManualControl,
                pre_auth: None,
            },
            ControlMode::HumanGui,
        ),
        (
            "ResumeAgent",
            ChromeRenderAction::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::ResumeAgent,
                pre_auth: None,
            },
            ControlMode::AutonomousAgent,
        ),
        (
            "Approve (pre_auth: AllowOnce)",
            ChromeRenderAction::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::Approve,
                pre_auth: Some(PreAuthDecisionCommand::AllowOnce),
            },
            ControlMode::AutonomousAgent,
        ),
        (
            "Deny (pre_auth: Deny)",
            ChromeRenderAction::ResolveSafetyPrompt {
                action: SafetyPromptActionKind::Deny,
                pre_auth: Some(PreAuthDecisionCommand::Deny),
            },
            ControlMode::HumanGui,
        ),
    ];

    for (label, resolve_action, expected_mode) in cases {
        let (session, mut shell, active_tab) = setup_async_session_in_autonomous_mode();
        let proxy = WgpuHostProxy::recording();

        // Trigger async WaitingForHuman and reconcile into BrowserApp + shell.
        session
            .async_orchestrator()
            .trigger_human_handoff(
                active_tab,
                HandoffReason::FormSubmissionApproval,
                "Approve async form submission",
            )
            .expect("trigger async handoff");
        assert!(session.reconcile_from_async_orchestrator());
        {
            let app = session.app().lock().expect("lock app");
            sync_shell_from_app(&app, &mut shell);
        }
        assert!(shell.handoff_switch().waiting_for_human, "{label}");
        assert!(shell.active_safety_prompt().is_some(), "{label}");

        let audit_before = session
            .app()
            .lock()
            .expect("lock app")
            .orchestrator()
            .audit_sink()
            .snapshot()
            .len();

        // Park a background thread awaiting HandoffWaitGate::wait_until_resumed().
        let gate = session
            .handoff_gate(Some(active_tab))
            .expect("handoff gate for active tab");
        assert!(gate.is_suspended(), "{label}: gate should start suspended");
        let waiter = thread::spawn(move || {
            await_future_with_timeout(gate.wait_until_resumed(), Duration::from_secs(3))
        });

        // Resolve the safety prompt through the desktop GUI session event handler.
        let actions = [resolve_action];
        handle_desktop_session_loop_event(
            &session,
            &mut shell,
            DesktopLoopCallbackEvent::FrameActions(&actions),
            &proxy,
        );

        // Verify the parked HandoffWaitGate waiter unblocked immediately.
        let gate_event = waiter
            .join()
            .expect("waiter thread should not panic")
            .unwrap_or_else(|| {
                panic!("{label}: HandoffWaitGate::wait_until_resumed deadlocked/timed out")
            });
        assert_eq!(gate_event, HandoffGateEvent::Resumed, "{label}");

        // Verify async_orchestrator transitioned to the expected active ControlMode.
        assert_eq!(
            session
                .async_orchestrator()
                .tab_handoff_state(active_tab)
                .expect("tab handoff state"),
            HandoffState::Active {
                mode: expected_mode
            },
            "{label}: unexpected async_orchestrator mode"
        );

        // Verify BrowserApp, shell, and redacted audit records are synchronized.
        let app = session.app().lock().expect("lock app");
        assert_eq!(
            app.orchestrator().handoff().state(),
            HandoffState::Active {
                mode: expected_mode
            },
            "{label}: app.orchestrator() mode should match async_orchestrator"
        );
        assert!(
            !shell.handoff_switch().waiting_for_human,
            "{label}: shell waiting badge must clear after resolution"
        );
        assert!(
            shell.active_safety_prompt().is_none(),
            "{label}: safety prompt must dismiss after resolution"
        );
        let new_handoff_audits: Vec<_> = app
            .orchestrator()
            .audit_sink()
            .snapshot()
            .into_iter()
            .skip(audit_before)
            .filter(|rec| rec.event == AuditEventKind::HandoffResolved)
            .collect();
        assert!(
            !new_handoff_audits.is_empty(),
            "{label}: expected at least one HandoffResolved audit record"
        );
    }
}

#[test]
fn pre_auth_shell_command_with_secret_redacts_audit_and_unblocks_async_wait_gate() {
    let (session, mut shell, active_tab) = setup_async_session_in_autonomous_mode();
    let proxy = WgpuHostProxy::recording();

    // Register a pending pre-authorization request on BrowserApp alongside async WaitingForHuman.
    {
        let mut app = session.app().lock().expect("lock app");
        let decision = app
            .evaluate_agent_action_pre_auth(PreAuthRequest::new(
                "https://checkout.example.com",
                "payment.submit",
                ActionSensitivity::PaymentOrDestructive,
                TrustLevel::ExternalToolOutput,
                "Submit payment",
            ))
            .expect("pre-auth evaluation");
        assert!(matches!(
            decision,
            PreAuthorizationDecision::RequiresHumanApproval { .. }
        ));
    }
    session
        .async_orchestrator()
        .trigger_human_handoff(
            active_tab,
            HandoffReason::PaymentConfirmation,
            "Payment confirmation required",
        )
        .expect("trigger async handoff");
    assert!(session.reconcile_from_async_orchestrator());
    {
        let app = session.app().lock().expect("lock app");
        sync_shell_from_app(&app, &mut shell);
    }

    let gate = session
        .handoff_gate(Some(active_tab))
        .expect("handoff gate for active tab");
    let waiter = thread::spawn(move || {
        await_future_with_timeout(gate.wait_until_resumed(), Duration::from_secs(3))
    });

    // Queue a PreAuthDecisionWithMessage shell command containing a secret bearer token,
    // plus a same-frame ResolveSafetyPrompt action (single-dispatch path).
    let raw_secret = "sk-live-supersecret99999";
    shell.push_shell_command(ShellActionCommand::PreAuthDecisionWithMessage(
        PreAuthDecisionWithMessage {
            decision: PreAuthDecisionCommand::Deny,
            human_message: Some(format!("Denied; leaked token {raw_secret}")),
        },
    ));
    let actions = [ChromeRenderAction::ResolveSafetyPrompt {
        action: SafetyPromptActionKind::Deny,
        pre_auth: Some(PreAuthDecisionCommand::Deny),
    }];
    handle_desktop_session_loop_event(
        &session,
        &mut shell,
        DesktopLoopCallbackEvent::FrameActions(&actions),
        &proxy,
    );

    let gate_event = waiter
        .join()
        .expect("waiter thread should not panic")
        .expect("HandoffWaitGate must unblock when shell pre-auth command resolves prompt");
    assert_eq!(gate_event, HandoffGateEvent::Resumed);
    assert_eq!(
        session
            .async_orchestrator()
            .tab_handoff_state(active_tab)
            .expect("tab handoff state"),
        HandoffState::Active {
            mode: ControlMode::HumanGui
        }
    );

    let app = session.app().lock().expect("lock app");
    assert!(!app.has_pending_pre_auth());
    let audit_records = app.orchestrator().audit_sink().snapshot();
    assert!(
        audit_records
            .iter()
            .any(|rec| rec.event == AuditEventKind::HandoffResolved),
        "expected HandoffResolved audit record"
    );
    for rec in &audit_records {
        assert!(
            !rec.summary.contains(raw_secret),
            "raw secret must be redacted from audit summary: {}",
            rec.summary
        );
    }
    let desktop_errors: Vec<_> = app
        .action_log_store()
        .snapshot()
        .into_iter()
        .filter(|entry| entry.error_code.as_deref() == Some("DESKTOP_GUI_ACTION_FAILED"))
        .collect();
    assert!(
        desktop_errors.is_empty(),
        "expected zero duplicate desktop errors, got: {desktop_errors:?}"
    );
}
