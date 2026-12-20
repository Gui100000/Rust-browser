use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

use agent_mcp::{
    AgentError, AsyncCdpBridge, AsyncGroundingEndpoint, AsyncMcpServerInterface, CdpCommand,
    GroundingRequest, HandoffGateEvent, McpServerInterface, McpToolCall, SharedStateOrchestrator,
    SyncOrchestratorAsyncAdapter,
};
use browser_core::{ControlMode, CoreError, HandoffReason, HandoffResolution, TabId, TrustLevel};
use serde_json::json;
use web_engine::MockWebEngine;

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

#[test]
fn handoff_wait_future_is_pending_during_waiting_for_human_and_wakes_once_on_resume_and_resolve() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let gate = orch
        .tab_handoff_gate(TabId(1))
        .expect("default TabId(1) should have a handoff gate");

    // Trigger WaitingForHuman via trigger_human_handoff.
    orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
    assert!(gate.is_suspended());

    let counter = CountingWake::new();
    let mut fut = gate.wait_until_resumed();
    assert_eq!(poll_once(&mut fut, &counter), Poll::Pending);
    assert_eq!(gate.active_waiter_count(), 1);
    assert_eq!(counter.count(), 0, "must emit zero spurious wakeups");

    // Repeated polling while still WaitingForHuman emits 0 wakeups and keeps 1 waiter slot.
    assert_eq!(poll_once(&mut fut, &counter), Poll::Pending);
    assert_eq!(gate.active_waiter_count(), 1);
    assert_eq!(counter.count(), 0);

    // Resuming via resume_from_human wakes the waiter exactly once.
    orch.resume_from_human(Some(ControlMode::AutonomousAgent))
        .expect("resume_from_human should succeed");
    assert!(!gate.is_suspended());
    assert_eq!(counter.count(), 1, "must wake exactly once on resume");
    assert_eq!(
        poll_once(&mut fut, &counter),
        Poll::Ready(HandoffGateEvent::Resumed)
    );
    assert_eq!(gate.active_waiter_count(), 0);

    // Trigger WaitingForHuman via taint HITL pause and resolve via resolve_handoff(Denied).
    let err = orch
        .handle_tool_call(McpToolCall::navigate(
            "https://example.org/tainted",
            TrustLevel::UntrustedWebContent,
        ))
        .expect_err("untrusted navigation must require human approval");
    assert!(matches!(err, AgentError::HumanApprovalRequired(_)));
    assert!(gate.is_suspended());

    let counter2 = CountingWake::new();
    let mut fut2 = gate.wait_until_resumed();
    assert_eq!(poll_once(&mut fut2, &counter2), Poll::Pending);
    assert_eq!(counter2.count(), 0);

    orch.resolve_handoff(
        HandoffResolution::Denied {
            reason: Some("operator declined".to_owned()),
        },
        None,
    )
    .expect("resolve_handoff should succeed");
    assert_eq!(
        counter2.count(),
        1,
        "must wake exactly once on resolve_handoff"
    );
    assert_eq!(
        poll_once(&mut fut2, &counter2),
        Poll::Ready(HandoffGateEvent::Resumed)
    );
    assert_eq!(gate.active_waiter_count(), 0);
}

#[test]
fn emergency_stop_suspends_active_tab_gate_and_resumes_cleanly() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let gate = orch
        .tab_handoff_gate(TabId(1))
        .expect("TabId(1) gate should exist");

    orch.emergency_stop();
    assert!(gate.is_suspended());

    let counter = CountingWake::new();
    let mut fut = gate.wait_until_resumed();
    assert_eq!(poll_once(&mut fut, &counter), Poll::Pending);
    assert_eq!(counter.count(), 0);

    orch.resume_from_human(Some(ControlMode::AutonomousAgent))
        .expect("resume should succeed");
    assert_eq!(counter.count(), 1);
    assert_eq!(
        poll_once(&mut fut, &counter),
        Poll::Ready(HandoffGateEvent::Resumed)
    );
}

#[test]
fn per_tab_isolation_suspending_or_closing_tab_2_does_not_suspend_tab_1() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    orch.register_tab(TabId(2));

    let gate1 = orch
        .tab_handoff_gate(TabId(1))
        .expect("TabId(1) gate should exist");
    let gate2 = orch
        .tab_handoff_gate(TabId(2))
        .expect("TabId(2) gate should exist");

    // Trip the 3-action anti-loop circuit breaker on Tab 2.
    orch.handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(TabId(2)))
        .expect("probe 1 on tab 2 should pass");
    orch.handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(TabId(2)))
        .expect("probe 2 on tab 2 should pass");
    let trip_err = orch
        .handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(TabId(2)))
        .expect_err("probe 3 on tab 2 must trip circuit breaker");
    assert_eq!(trip_err, AgentError::CircuitBreakerTripped);

    // Tab 2's gate is suspended, while Tab 1's gate remains open and resolves immediately.
    assert!(gate2.is_suspended());
    assert!(!gate1.is_suspended());

    let counter1 = CountingWake::new();
    let mut fut1 = gate1.wait_until_resumed();
    assert_eq!(
        poll_once(&mut fut1, &counter1),
        Poll::Ready(HandoffGateEvent::Resumed)
    );
    assert_eq!(counter1.count(), 0);

    let counter2 = CountingWake::new();
    let mut fut2 = gate2.wait_until_resumed();
    assert_eq!(poll_once(&mut fut2, &counter2), Poll::Pending);
    assert_eq!(gate2.active_waiter_count(), 1);
    assert_eq!(counter2.count(), 0);

    // Closing Tab 2 wakes Tab 2's waiters with TabClosed without affecting Tab 1.
    orch.close_tab(TabId(2))
        .expect("closing TabId(2) should succeed");
    assert_eq!(counter2.count(), 1);
    assert_eq!(
        poll_once(&mut fut2, &counter2),
        Poll::Ready(HandoffGateEvent::TabClosed)
    );
    assert_eq!(gate2.active_waiter_count(), 0);
    assert!(!gate1.is_closed());
    assert_eq!(
        orch.tab_handoff_gate(TabId(2)).unwrap_err(),
        AgentError::Core(CoreError::TabNotFound(TabId(2)))
    );
}

#[test]
fn cancellation_of_1000_pending_waiters_leaves_zero_active_waiters() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    orch.trigger_human_handoff(TabId(1), HandoffReason::TwoFactorAuth, "Complete 2FA");
    let gate = orch
        .tab_handoff_gate(TabId(1))
        .expect("TabId(1) gate should exist");
    let counter = CountingWake::new();

    {
        let mut pending = Vec::with_capacity(1_000);
        for _ in 0..1_000 {
            let mut fut = gate.wait_until_resumed();
            assert_eq!(poll_once(&mut fut, &counter), Poll::Pending);
            pending.push(fut);
        }
        assert_eq!(gate.active_waiter_count(), 1_000);
    }

    assert_eq!(
        gate.active_waiter_count(),
        0,
        "all 1,000 cancelled waiters must clean up their Waker slots on Drop"
    );
    assert_eq!(counter.count(), 0);
}

#[test]
fn sync_orchestrator_async_adapter_completes_protocols_and_awaits_gate_without_holding_lock() {
    let shared = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let adapter = SyncOrchestratorAsyncAdapter::new(Arc::clone(&shared));
    let counter = CountingWake::new();

    // 1. AsyncMcpServerInterface::handle_tool_call
    let mut mcp_fut = adapter.handle_tool_call(McpToolCall::navigate(
        "https://www.rust-lang.org",
        TrustLevel::UserDirect,
    ));
    let mcp_resp = match poll_once(&mut mcp_fut, &counter) {
        Poll::Ready(Ok(resp)) => resp,
        other => panic!("expected Ready(Ok(_)), got {other:?}"),
    };
    assert!(mcp_resp.success);
    assert_eq!(mcp_resp.payload["url"], "https://www.rust-lang.org");

    // 2. AsyncCdpBridge::send_command
    let mut cdp_fut = adapter.send_command(CdpCommand {
        id: 42,
        method: "Page.navigate".to_owned(),
        params: json!({ "url": "https://docs.rs" }),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    });
    let cdp_resp = match poll_once(&mut cdp_fut, &counter) {
        Poll::Ready(Ok(resp)) => resp,
        other => panic!("expected Ready(Ok(_)), got {other:?}"),
    };
    assert_eq!(cdp_resp.id, 42);
    assert_eq!(cdp_resp.result["url"], "https://docs.rs");

    // 3. AsyncGroundingEndpoint::ground
    let mut ground_fut = adapter.ground(GroundingRequest {
        url: "https://crates.io".to_owned(),
        include_set_of_mark: true,
        viewport_width: 1280,
        viewport_height: 720,
        trust: TrustLevel::UserDirect,
        tab_id: None,
        channel_selection: None,
        include_full_bundle: false,
    });
    let ground_resp = match poll_once(&mut ground_fut, &counter) {
        Poll::Ready(Ok(resp)) => resp,
        other => panic!("expected Ready(Ok(_)), got {other:?}"),
    };
    assert_eq!(ground_resp.url, "https://crates.io");
    assert!(ground_resp.set_of_mark.is_some());

    // 4. wait_for_handoff_resolution parks cleanly without holding the orchestrator mutex across .await
    {
        let mut orch = shared.lock().expect("lock should not be poisoned");
        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
    }

    let wait_counter = CountingWake::new();
    let mut wait_fut = adapter.wait_for_handoff_resolution(TabId(1));
    assert!(matches!(
        poll_once(&mut wait_fut, &wait_counter),
        Poll::Pending
    ));
    assert_eq!(wait_counter.count(), 0);

    // If the mutex were held across `.await`, `try_lock()` here would fail with WouldBlock!
    {
        let mut orch = shared
            .try_lock()
            .expect("orchestrator mutex must NOT be held across HandoffWaitGate::wait_until_resumed().await");
        orch.resume_from_human(Some(ControlMode::AutonomousAgent))
            .expect("resume should succeed");
    }

    assert_eq!(wait_counter.count(), 1);
    let event = match poll_once(&mut wait_fut, &wait_counter) {
        Poll::Ready(Ok(ev)) => ev,
        other => panic!("expected Ready(Ok(Resumed)), got {other:?}"),
    };
    assert_eq!(event, HandoffGateEvent::Resumed);
}
