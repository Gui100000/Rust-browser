use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{
    BrowserConfig, ControlMode, ExecutionMode, HandoffReason, HandoffResolution, HandoffState,
    TabManager, ViewportSize,
};
use browser_ui::UiShell;

#[test]
fn reconcile_from_async_orchestrator_mirrors_waiting_for_human_and_active_into_app_orchestrator() {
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
    let session = app.into_live_session();

    // Escalate async orchestrator tab to WaitingForHuman.
    session
        .async_orchestrator()
        .trigger_human_handoff(
            active_tab,
            HandoffReason::PaymentConfirmation,
            "Confirm checkout payment",
        )
        .expect("async handoff trigger should succeed");

    assert!(
        session.reconcile_from_async_orchestrator(),
        "reconciling WaitingForHuman transition should report state change"
    );
    {
        let guard = session.app().lock().expect("lock app");
        assert!(
            matches!(
                guard.orchestrator().handoff().state(),
                HandoffState::WaitingForHuman {
                    reason: HandoffReason::PaymentConfirmation,
                    previous_mode: ControlMode::AutonomousAgent,
                    ..
                }
            ),
            "app.orchestrator() must mirror WaitingForHuman state; got {:?}",
            guard.orchestrator().handoff().state()
        );
        assert!(guard.ui().handoff_switch().waiting_for_human);
        assert!(guard.ui().active_safety_prompt().is_some());
    }

    // Resolve async orchestrator back to Active and verify reconciliation mirrors Active.
    session
        .async_orchestrator()
        .resolve_handoff(active_tab, HandoffResolution::Approved, None)
        .expect("async handoff resolve should succeed");
    assert!(
        session.reconcile_from_async_orchestrator(),
        "reconciling Active transition should report state change"
    );
    {
        let guard = session.app().lock().expect("lock app");
        assert_eq!(
            guard.orchestrator().handoff().state(),
            HandoffState::Active {
                mode: ControlMode::AutonomousAgent
            }
        );
        assert!(!guard.ui().handoff_switch().waiting_for_human);
        assert!(guard.ui().active_safety_prompt().is_none());
    }
}

#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
mod desktop_gui_tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    use agent_mcp::HandoffGateEvent;
    use browser_app::desktop_host::{handle_desktop_session_loop_event, sync_shell_from_app};
    use browser_app::{AppHostTarget, BrowserApp, BrowserAppSession};
    use browser_core::{
        ActorIdentity, AuditEventKind, BrowserConfig, ControlMode, ExecutionMode, HandoffReason,
        HandoffState, TabId, TabManager, TrustLevel, ViewportSize,
    };
    use browser_ui::{
        ChromeRenderAction, DesktopLoopCallbackEvent, HeadlessUiShell, PreAuthDecisionCommand,
        SafetyPromptActionKind, SurfaceAttachmentState, UiHostCommand, UiHostEvent, UiShell,
        WgpuHostProxy,
    };

    struct CountingWake {
        wakes: AtomicUsize,
    }

    impl CountingWake {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                wakes: AtomicUsize::new(0),
            })
        }

        fn count(&self) -> usize {
            self.wakes.load(Ordering::SeqCst)
        }
    }

    impl Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn poll_once<F: Future + Unpin>(fut: &mut F, counter: &Arc<CountingWake>) -> Poll<F::Output> {
        let waker = Waker::from(Arc::clone(counter));
        let mut cx = Context::from_waker(&waker);
        Pin::new(fut).poll(&mut cx)
    }

    fn build_gui_session() -> (Arc<BrowserAppSession>, HeadlessUiShell, TabId) {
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
        (app.into_live_session(), shell, active_tab)
    }

    #[test]
    fn detached_background_wakeup_auto_attaches_and_sync_shell_preserves_waiting_badge_and_prompt()
    {
        let (session, mut shell, active_tab) = build_gui_session();
        let proxy = WgpuHostProxy::recording();
        let mut on_boot_ready: Option<Box<dyn FnOnce()>> = None;

        // 1. Detach desktop surface.
        handle_desktop_session_loop_event(
            &session,
            &mut shell,
            DesktopLoopCallbackEvent::HostEvent(UiHostEvent::SurfaceDetached),
            &proxy,
            &mut on_boot_ready,
            None,
            None,
        );
        assert_eq!(
            session
                .app()
                .lock()
                .expect("lock app")
                .surface_attachment_state(),
            SurfaceAttachmentState::Detached
        );

        // 2. Escalate async MCP orchestrator tab to WaitingForHuman while surface is detached.
        session
            .async_orchestrator()
            .trigger_human_handoff(
                active_tab,
                HandoffReason::TwoFactorAuth,
                "Complete 2FA challenge",
            )
            .expect("trigger async handoff");

        let _ = proxy.drain_recorded_commands();
        handle_desktop_session_loop_event(
            &session,
            &mut shell,
            DesktopLoopCallbackEvent::BackgroundWakeup,
            &proxy,
            &mut on_boot_ready,
            None,
            None,
        );

        let commands = proxy.drain_recorded_commands();
        assert!(
            commands
                .iter()
                .any(|cmd| matches!(cmd, UiHostCommand::AttachSurface { .. })),
            "BackgroundWakeup on detached window during async WaitingForHuman must emit AttachSurface; got {commands:?}"
        );
        assert!(
            shell.handoff_switch().waiting_for_human,
            "shell waiting badge must be true after BackgroundWakeup"
        );
        assert!(
            shell.active_safety_prompt().is_some(),
            "shell safety prompt must be open after BackgroundWakeup"
        );

        // 3. Repeated redraw sync_shell_from_app calls must preserve waiting badge and open prompt.
        for _ in 0..3 {
            let guard = session.app().lock().expect("lock app");
            sync_shell_from_app(&guard, &mut shell);
            assert!(
                shell.handoff_switch().waiting_for_human,
                "sync_shell_from_app must preserve waiting_for_human across redraws"
            );
            assert!(
                shell.active_safety_prompt().is_some(),
                "sync_shell_from_app must preserve open safety prompt across redraws"
            );
        }
    }

    #[test]
    fn resolve_safety_prompt_actions_unblock_async_handoff_wait_gate_and_record_audit() {
        let cases = [
            (
                "approve",
                SafetyPromptActionKind::Approve,
                None,
                ControlMode::AutonomousAgent,
            ),
            (
                "deny",
                SafetyPromptActionKind::Deny,
                None,
                ControlMode::HumanGui,
            ),
            (
                "take_manual_control",
                SafetyPromptActionKind::TakeManualControl,
                None,
                ControlMode::HumanGui,
            ),
            (
                "resume_agent",
                SafetyPromptActionKind::ResumeAgent,
                None,
                ControlMode::AutonomousAgent,
            ),
            (
                "pre_auth_allow_once",
                SafetyPromptActionKind::Approve,
                Some(PreAuthDecisionCommand::AllowOnce),
                ControlMode::AutonomousAgent,
            ),
        ];

        for (label, action, pre_auth, expected_mode) in cases {
            let (session, mut shell, active_tab) = build_gui_session();
            let proxy = WgpuHostProxy::recording();
            let mut on_boot_ready: Option<Box<dyn FnOnce()>> = None;

            // Trigger async WaitingForHuman and reconcile into app + shell.
            session
                .async_orchestrator()
                .trigger_human_handoff(
                    active_tab,
                    HandoffReason::PaymentConfirmation,
                    "Approve checkout action",
                )
                .expect("trigger async handoff");
            let _ = session.reconcile_from_async_orchestrator();
            {
                let guard = session.app().lock().expect("lock app");
                sync_shell_from_app(&guard, &mut shell);
            }
            assert!(
                shell.handoff_switch().waiting_for_human,
                "{label}: shell must be in waiting state before resolution"
            );
            assert!(
                shell.active_safety_prompt().is_some(),
                "{label}: safety prompt must be open before resolution"
            );

            // Park a future on HandoffWaitGate::wait_until_resumed().
            let gate = session
                .async_orchestrator()
                .tab_handoff_gate(active_tab)
                .expect("active tab must have a handoff gate");
            assert!(gate.is_suspended(), "{label}: gate must be suspended");
            let wake_counter = CountingWake::new();
            let mut wait_fut = gate.wait_until_resumed();
            assert_eq!(
                poll_once(&mut wait_fut, &wake_counter),
                Poll::Pending,
                "{label}: gate future must be Pending while waiting for human"
            );
            assert_eq!(wake_counter.count(), 0);

            let audit_count_before = session.async_orchestrator().audit_records().len();

            // Dispatch ResolveSafetyPrompt through desktop session loop handler.
            let frame_actions = [ChromeRenderAction::ResolveSafetyPrompt { action, pre_auth }];
            handle_desktop_session_loop_event(
                &session,
                &mut shell,
                DesktopLoopCallbackEvent::FrameActions(&frame_actions),
                &proxy,
                &mut on_boot_ready,
                None,
                None,
            );

            // HandoffWaitGate must wake cleanly and resolve to Resumed.
            assert!(
                !gate.is_suspended(),
                "{label}: gate must no longer be suspended after ResolveSafetyPrompt"
            );
            assert_eq!(
                wake_counter.count(),
                1,
                "{label}: HandoffWaitGate must wake exactly once"
            );
            assert_eq!(
                poll_once(&mut wait_fut, &wake_counter),
                Poll::Ready(HandoffGateEvent::Resumed),
                "{label}: wait_until_resumed must resolve to Resumed"
            );

            // Both async_orchestrator and app.orchestrator must reflect Active { expected_mode }.
            assert_eq!(
                session
                    .async_orchestrator()
                    .tab_handoff_state(active_tab)
                    .expect("async tab handoff state"),
                HandoffState::Active {
                    mode: expected_mode
                },
                "{label}: async_orchestrator must transition to {expected_mode:?}"
            );
            {
                let guard = session.app().lock().expect("lock app");
                assert_eq!(
                    guard.orchestrator().handoff().state(),
                    HandoffState::Active {
                        mode: expected_mode
                    },
                    "{label}: app.orchestrator must mirror {expected_mode:?}"
                );
            }
            assert!(
                !shell.handoff_switch().waiting_for_human,
                "{label}: shell waiting badge must clear after resolution"
            );
            assert!(
                shell.active_safety_prompt().is_none(),
                "{label}: shell safety prompt must dismiss after resolution"
            );

            // A redacted AuditRecord must be recorded on the shared audit sink.
            let records = session.async_orchestrator().audit_records();
            assert!(
                records.len() > audit_count_before,
                "{label}: audit sink must record resolution"
            );
            let gui_audit = records[audit_count_before..].iter().find(|rec| {
                rec.event == AuditEventKind::HandoffResolved
                    && rec.actor == ActorIdentity::Human
                    && rec.trust == TrustLevel::UserDirect
                    && rec.tab_id == Some(active_tab)
                    && rec.summary.contains("desktop GUI safety prompt")
            });
            assert!(
                gui_audit.is_some(),
                "{label}: expected redacted desktop GUI HandoffResolved audit record; got {:?}",
                &records[audit_count_before..]
            );
        }
    }

    #[test]
    fn dismiss_safety_prompt_keeps_async_handoff_wait_gate_suspended_fail_closed() {
        let (session, mut shell, active_tab) = build_gui_session();
        let proxy = WgpuHostProxy::recording();
        let mut on_boot_ready: Option<Box<dyn FnOnce()>> = None;

        session
            .async_orchestrator()
            .trigger_human_handoff(
                active_tab,
                HandoffReason::CaptchaDetected,
                "Solve CAPTCHA challenge",
            )
            .expect("trigger async handoff");
        let _ = session.reconcile_from_async_orchestrator();
        {
            let guard = session.app().lock().expect("lock app");
            sync_shell_from_app(&guard, &mut shell);
        }

        let gate = session
            .async_orchestrator()
            .tab_handoff_gate(active_tab)
            .expect("active tab handoff gate");
        let wake_counter = CountingWake::new();
        let mut wait_fut = gate.wait_until_resumed();
        assert_eq!(poll_once(&mut wait_fut, &wake_counter), Poll::Pending);

        let frame_actions = [ChromeRenderAction::ResolveSafetyPrompt {
            action: SafetyPromptActionKind::Dismiss,
            pre_auth: None,
        }];
        handle_desktop_session_loop_event(
            &session,
            &mut shell,
            DesktopLoopCallbackEvent::FrameActions(&frame_actions),
            &proxy,
            &mut on_boot_ready,
            None,
            None,
        );

        assert!(
            gate.is_suspended(),
            "Dismiss must keep HandoffWaitGate suspended fail-closed"
        );
        assert_eq!(wake_counter.count(), 0);
        assert_eq!(poll_once(&mut wait_fut, &wake_counter), Poll::Pending);
        assert!(matches!(
            session.async_orchestrator().tab_handoff_state(active_tab),
            Ok(HandoffState::WaitingForHuman { .. })
        ));
    }
}
