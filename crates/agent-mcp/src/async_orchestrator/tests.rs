use std::sync::Arc;

use browser_core::{
    AuditEventKind, ControlMode, CoreError, HandoffReason, HandoffResolution, HandoffState,
    LlmProviderId, StoragePartitionId, TabId, TrustLevel, VaultConfig,
};
use serde_json::json;
use web_engine::AsyncWebEngineBackend;

use crate::handoff_gate::HandoffGateEvent;
use crate::protocol::{
    AgentError, AsyncCdpBridge, AsyncGroundingEndpoint, AsyncMcpServerInterface, CdpCommand,
    GroundingRequest, McpToolCall,
};

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;

use browser_core::{
    ByokProviderRef, DEFAULT_RIGHTS_USER_AGENT, OfflineRightsFetcher, OriginRightsBundle,
    RightsPolicyEvaluator, VaultKeyHandle,
};
use web_engine::{
    AsyncMockWebEngineFactory, AsyncPureRustWebEngineFactory, CompatibilityDiagnostic, EngineError,
    SemanticGraph, SetOfMarkOverlay,
};

use super::*;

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
        self.wakes.load(AtomicOrdering::SeqCst)
    }
}

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, AtomicOrdering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, AtomicOrdering::SeqCst);
    }
}

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected future to complete immediately"),
    }
}

#[test]
fn sixteen_concurrent_mock_tabs_navigate_and_extract_with_full_isolation() {
    let orch = Arc::new(AsyncSharedStateOrchestrator::new(
        AsyncMockWebEngineFactory::new(),
    ));
    for i in 1..=16u64 {
        orch.register_tab(TabId(i), StoragePartitionId(format!("session-16:tab-{i}")))
            .expect("tab should register");
    }
    assert_eq!(orch.tab_count(), 16);
    assert_eq!(orch.active_tab_id(), Some(TabId(1)));

    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(16);
        for i in 1..=16u64 {
            let orch = Arc::clone(&orch);
            handles.push(scope.spawn(move || {
                let url = format!("https://tab-{i}.example.org/page-{i}");
                let resp = poll_ready(
                    orch.handle_tool_call(
                        McpToolCall::navigate(url.clone(), TrustLevel::UserDirect)
                            .with_tab_id(TabId(i)),
                    ),
                )
                .expect("concurrent tab navigation should succeed");
                assert!(resp.success);
                assert_eq!(resp.payload["tab_id"], json!(i));
                assert_eq!(resp.payload["url"], json!(url));

                let diff_resp = poll_ready(orch.handle_tool_call(McpToolCall {
                    tool_name: "get_semantic_diff".to_owned(),
                    arguments: json!({ "refresh": true }),
                    trust: TrustLevel::UserDirect,
                    tab_id: Some(TabId(i)),
                    actor: None,
                    correlation_id: None,
                }))
                .expect("semantic diff extraction should succeed");
                assert!(diff_resp.success);
                assert_eq!(diff_resp.payload["url"], json!(url));
            }));
        }
        for h in handles {
            h.join().expect("worker thread must not panic");
        }
    });

    // Verify every tab retained its own isolated origin, semantic graph, and partition.
    for i in 1..=16u64 {
        let session = orch.tab_session(TabId(i)).expect("tab exists");
        assert_eq!(
            session.last_origin().as_deref(),
            Some(format!("https://tab-{i}.example.org").as_str())
        );
        assert_eq!(
            session.storage_partition(),
            &StoragePartitionId(format!("session-16:tab-{i}"))
        );
        let graph = session.last_graph().expect("graph populated");
        assert!(!graph.nodes.is_empty());
        assert_eq!(
            session.handoff_state(),
            HandoffState::Active {
                mode: ControlMode::AutonomousAgent,
            }
        );
    }
}

#[test]
fn sixteen_concurrent_pure_rust_engine_tabs_run_in_parallel() {
    let orch = Arc::new(AsyncSharedStateOrchestrator::new(
        AsyncPureRustWebEngineFactory::new(),
    ));
    for i in 1..=16u64 {
        orch.register_tab(TabId(i), StoragePartitionId(format!("pure-rust:tab-{i}")))
            .expect("tab should register");
    }

    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(16);
        for i in 1..=16u64 {
            let orch = Arc::clone(&orch);
            handles.push(scope.spawn(move || {
                let url = format!("https://pure-{i}.example.org/doc");
                let grounded = poll_ready(orch.ground(GroundingRequest {
                    url: url.clone(),
                    include_set_of_mark: true,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust: TrustLevel::UserDirect,
                    tab_id: Some(TabId(i)),
                    channel_selection: None,
                    include_full_bundle: false,
                }))
                .expect("grounding should succeed on isolated PureRustWebEngine");
                assert_eq!(grounded.url, url);
                assert!(grounded.set_of_mark.is_some());
            }));
        }
        for h in handles {
            h.join().expect("worker thread must not panic");
        }
    });

    for i in 1..=16u64 {
        let session = orch.tab_session(TabId(i)).expect("tab exists");
        assert_eq!(
            session.last_origin().as_deref(),
            Some(format!("https://pure-{i}.example.org").as_str())
        );
    }
}

#[test]
fn circuit_breaker_on_tab_2_suspends_only_tab_2_and_wakes_exactly_once_on_resolve() {
    let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    orch.register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
        .expect("tab 1 registers");
    orch.register_tab(TabId(2), StoragePartitionId("p2".to_owned()))
        .expect("tab 2 registers");

    // Navigate both tabs initially.
    poll_ready(
        orch.handle_tool_call(
            McpToolCall::navigate("https://tab1.example.org", TrustLevel::UserDirect)
                .with_tab_id(TabId(1)),
        ),
    )
    .expect("tab 1 navigate");
    poll_ready(
        orch.handle_tool_call(
            McpToolCall::navigate("https://tab2.example.org", TrustLevel::UserDirect)
                .with_tab_id(TabId(2)),
        ),
    )
    .expect("tab 2 navigate");

    // Trip MerkleCircuitBreaker on Tab 2 via 3 consecutive noop_probe calls.
    for _ in 0..2 {
        poll_ready(orch.handle_tool_call(
            McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(TabId(2)),
        ))
        .expect("first 2 probes should succeed");
    }
    let trip_err =
        poll_ready(orch.handle_tool_call(
            McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(TabId(2)),
        ))
        .expect_err("3rd probe on Tab 2 must trip circuit breaker");
    assert_eq!(trip_err, AgentError::CircuitBreakerTripped);

    // Tab 2 is now in WaitingForHuman with a pending elicitation for TabId(2).
    assert!(matches!(
        orch.tab_handoff_state(TabId(2)).expect("tab 2 state"),
        HandoffState::WaitingForHuman {
            reason: HandoffReason::CircuitBreakerTripped,
            ..
        }
    ));
    let elicitation = orch
        .tab_pending_elicitation(TabId(2))
        .expect("tab 2 exists")
        .expect("tab 2 has pending elicitation");
    assert_eq!(elicitation.tab_id, TabId(2));
    assert_eq!(elicitation.reason, HandoffReason::CircuitBreakerTripped);

    // Park a waiter on Tab 2's HandoffWaitGate using a custom counting Waker.
    let wake_counter = CountingWake::new();
    let waker = Waker::from(Arc::clone(&wake_counter));
    let mut cx = Context::from_waker(&waker);
    let mut tab2_wait = orch.await_handoff_resume(TabId(2));
    assert_eq!(tab2_wait.as_mut().poll(&mut cx), Poll::Pending);
    assert_eq!(wake_counter.count(), 0);
    let gate2 = orch.tab_handoff_gate(TabId(2)).expect("tab 2 gate");
    assert_eq!(gate2.active_waiter_count(), 1);

    // Tab 2 rejects further MCP calls under Zero-Token Sleep.
    let sleep_err = poll_ready(
        orch.handle_tool_call(
            McpToolCall::navigate("https://tab2.example.org/next", TrustLevel::UserDirect)
                .with_tab_id(TabId(2)),
        ),
    )
    .expect_err("Tab 2 must enforce Zero-Token Sleep");
    assert_eq!(sleep_err, AgentError::ZeroTokenSleepActive);

    // Meanwhile, Tab 1 continues serving async MCP, CDP, and grounding calls unimpeded!
    let tab1_mcp = poll_ready(
        orch.handle_tool_call(
            McpToolCall::navigate("https://tab1.example.org/step-2", TrustLevel::UserDirect)
                .with_tab_id(TabId(1)),
        ),
    )
    .expect("Tab 1 MCP must remain unimpeded");
    assert!(tab1_mcp.success);

    let tab1_cdp = poll_ready(orch.send_command(CdpCommand {
        id: 7,
        method: "Page.navigate".to_owned(),
        params: json!({ "url": "https://tab1.example.org/step-3" }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    }))
    .expect("Tab 1 CDP must remain unimpeded");
    assert_eq!(tab1_cdp.id, 7);

    let tab1_ground = poll_ready(orch.ground(GroundingRequest {
        url: "https://tab1.example.org/step-4".to_owned(),
        include_set_of_mark: true,
        viewport_width: 1024,
        viewport_height: 768,
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        channel_selection: None,
        include_full_bundle: false,
    }))
    .expect("Tab 1 grounding must remain unimpeded");
    assert_eq!(tab1_ground.url, "https://tab1.example.org/step-4");
    assert_eq!(
        wake_counter.count(),
        0,
        "Tab 1 traffic must cause 0 spurious wakeups on Tab 2"
    );

    // Resolving Tab 2's handoff wakes its parked future exactly once.
    let resumed_mode = orch
        .resolve_handoff(TabId(2), HandoffResolution::Approved, None)
        .expect("resolve_handoff should succeed");
    assert_eq!(resumed_mode, ControlMode::AutonomousAgent);
    assert_eq!(wake_counter.count(), 1, "must wake exactly once");
    assert_eq!(gate2.active_waiter_count(), 0);
    assert_eq!(
        tab2_wait.as_mut().poll(&mut cx),
        Poll::Ready(HandoffGateEvent::Resumed)
    );
    assert_eq!(wake_counter.count(), 1, "0 extra wakeups after poll");
}

#[test]
fn dropping_parked_waiters_leaks_zero_wakers_and_close_tab_wakes_with_tab_closed() {
    let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    orch.register_tab(TabId(10), StoragePartitionId("p10".to_owned()))
        .expect("tab 10 registers");
    orch.emergency_stop_tab(TabId(10));

    let gate = orch.tab_handoff_gate(TabId(10)).expect("tab 10 gate");
    let counter = CountingWake::new();
    let waker = Waker::from(Arc::clone(&counter));
    let mut cx = Context::from_waker(&waker);

    // Drop 500 parked futures and confirm 0 leaked wakers.
    {
        let mut parked = Vec::with_capacity(500);
        for _ in 0..500 {
            let mut f = orch.await_handoff_resume(TabId(10));
            assert_eq!(f.as_mut().poll(&mut cx), Poll::Pending);
            parked.push(f);
        }
        assert_eq!(gate.active_waiter_count(), 500);
    }
    assert_eq!(gate.active_waiter_count(), 0);
    assert_eq!(counter.count(), 0);

    // Park one waiter, then close the tab -> wakes once with HandoffGateEvent::TabClosed.
    let mut wait_fut = orch.await_handoff_resume(TabId(10));
    assert_eq!(wait_fut.as_mut().poll(&mut cx), Poll::Pending);
    assert_eq!(gate.active_waiter_count(), 1);

    orch.close_tab(TabId(10)).expect("close_tab should succeed");
    assert_eq!(counter.count(), 1);
    assert_eq!(gate.active_waiter_count(), 0);
    assert_eq!(
        wait_fut.as_mut().poll(&mut cx),
        Poll::Ready(HandoffGateEvent::TabClosed)
    );

    // Closed tab rejects subsequent requests with CoreError::TabNotFound.
    let err = poll_ready(orch.handle_tool_call(
        McpToolCall::navigate("https://example.org", TrustLevel::UserDirect).with_tab_id(TabId(10)),
    ))
    .expect_err("closed tab must be rejected");
    assert_eq!(err, AgentError::Core(CoreError::TabNotFound(TabId(10))));
}

#[test]
fn enforces_taint_firewall_rights_policy_cross_origin_reset_vault_and_audit_sink() {
    let fetcher = OfflineRightsFetcher::new().with_origin(
        "https://blocked.example.org",
        OriginRightsBundle {
            robots_txt: Some("User-agent: *\nDisallow: /private/\n".to_owned()),
            tdmrep_json: None,
        },
    );
    let rights = RightsPolicyEvaluator::new(DEFAULT_RIGHTS_USER_AGENT, Arc::new(fetcher));

    let vault = VaultConfig {
        providers: vec![
            ByokProviderRef::new(
                LlmProviderId::new("openai").expect("valid provider"),
                Some("https://api.openai.com/v1".to_owned()),
                VaultKeyHandle::new("keyring-openai-prod").expect("valid handle"),
            )
            .expect("valid provider ref"),
        ],
    };

    let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_rights_evaluator(rights)
        .with_vault_config(vault);

    orch.register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
        .expect("tab 1 registers");

    // 1. Fail-closed taint firewall: UntrustedWebContent navigation escalates to HITL.
    let taint_err = poll_ready(
        orch.handle_tool_call(
            McpToolCall::navigate("https://example.org", TrustLevel::UntrustedWebContent)
                .with_tab_id(TabId(1)),
        ),
    )
    .expect_err("untrusted navigation must require human approval");
    assert!(matches!(taint_err, AgentError::HumanApprovalRequired(_)));

    // Resolve handoff so Tab 1 resumes.
    orch.resolve_handoff(TabId(1), HandoffResolution::Approved, None)
        .expect("resolve handoff");

    // 2. RightsPolicyEvaluator blocks robots.txt-disallowed path in autonomous mode.
    let rights_err = poll_ready(
        orch.handle_tool_call(
            McpToolCall::navigate(
                "https://blocked.example.org/private/secret",
                TrustLevel::UserDirect,
            )
            .with_tab_id(TabId(1)),
        ),
    )
    .expect_err("robots.txt opt-out must block autonomous navigation");
    assert!(matches!(rights_err, AgentError::RightsOptOutBlocked { .. }));

    // 3. Cross-origin navigation resets semantic_diff baseline.
    let nav_a = poll_ready(
        orch.handle_tool_call(
            McpToolCall::navigate("https://origin-a.example.org/home", TrustLevel::UserDirect)
                .with_tab_id(TabId(1)),
        ),
    )
    .expect("origin A navigation");
    assert!(
        nav_a.payload["semantic_diff"]["previous_root_hash"]
            .as_u64()
            .is_some()
    );

    let nav_b = poll_ready(
        orch.handle_tool_call(
            McpToolCall::navigate("https://origin-b.example.org/home", TrustLevel::UserDirect)
                .with_tab_id(TabId(1)),
        ),
    )
    .expect("origin B navigation");
    assert_eq!(
        nav_b.payload["semantic_diff"]["previous_root_hash"],
        json!(SemanticGraph::default().merkle_root_hash()),
        "cross-origin navigation must reset semantic_diff baseline to empty graph"
    );

    // 4. BYOK vault metadata access: UserDirect allowed, UntrustedWebContent denied fail-closed.
    let byok_ok = poll_ready(orch.handle_tool_call(McpToolCall {
        tool_name: "request_byok_credential".to_owned(),
        arguments: json!({ "provider": "openai" }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    }))
    .expect("trusted BYOK metadata lookup should succeed");
    assert_eq!(byok_ok.payload["authorized"], json!(true));
    assert_eq!(byok_ok.payload["secret_exposed"], json!(false));

    let byok_denied = poll_ready(orch.handle_tool_call(McpToolCall {
        tool_name: "request_byok_credential".to_owned(),
        arguments: json!({ "provider": "openai" }),
        trust: TrustLevel::UntrustedWebContent,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    }))
    .expect_err("untrusted BYOK credential access must be denied fail-closed");
    assert!(matches!(byok_denied, AgentError::TaintDenied(_)));

    // 5. Non-pausable AuditSink recorded all events including during handoff.
    let records = orch.audit_records();
    assert!(
        records
            .iter()
            .any(|r| r.event == AuditEventKind::HandoffTriggered)
    );
    assert!(
        records
            .iter()
            .any(|r| r.event == AuditEventKind::HandoffResolved)
    );
    assert!(
        records
            .iter()
            .any(|r| r.event == AuditEventKind::TaintDecision)
    );
}

/// Custom engine whose Tab 2 navigation suspends on an external gate, proving that
/// `AsyncSharedStateOrchestrator` holds zero locks across `.await` and Tab 1 completes
/// while Tab 2's navigation future is suspended mid-flight.
struct GatedTestEngine {
    tab_key: u64,
    gate: Arc<HandoffWaitGate>,
    url: Mutex<Option<String>>,
}

impl AsyncWebEngineBackend for GatedTestEngine {
    fn navigate(&self, url: &str) -> web_engine::BoxFuture<'_, Result<(), EngineError>> {
        let url = url.to_owned();
        let gate = Arc::clone(&self.gate);
        Box::pin(async move {
            if self.tab_key == 2 {
                let _ = gate.wait_until_resumed().await;
            }
            *self.url.lock().unwrap_or_else(PoisonError::into_inner) = Some(url);
            Ok(())
        })
    }

    fn current_url(&self) -> web_engine::BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            self.url
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        })
    }

    fn extract_semantic_graph(&self) -> web_engine::BoxFuture<'_, SemanticGraph> {
        Box::pin(async move {
            let mut g = SemanticGraph::default();
            g.title = format!("Tab {}", self.tab_key);
            g
        })
    }

    fn evaluate_script(
        &self,
        _script: &str,
    ) -> web_engine::BoxFuture<'_, Result<String, EngineError>> {
        Box::pin(async move { Ok("ok".to_owned()) })
    }

    fn capture_set_of_mark(&self) -> web_engine::BoxFuture<'_, SetOfMarkOverlay> {
        Box::pin(async move { SetOfMarkOverlay::default() })
    }

    fn diagnostics(&self) -> web_engine::BoxFuture<'_, Vec<CompatibilityDiagnostic>> {
        Box::pin(async move { Vec::new() })
    }
}

struct GatedTestEngineFactory {
    tab2_nav_gate: Arc<HandoffWaitGate>,
}

impl WebEngineFactory for GatedTestEngineFactory {
    type Engine = GatedTestEngine;

    fn create_engine(&self, tab_key: u64) -> Self::Engine {
        GatedTestEngine {
            tab_key,
            gate: Arc::clone(&self.tab2_nav_gate),
            url: Mutex::new(None),
        }
    }
}

#[test]
fn suspended_tab_2_engine_future_does_not_block_tab_1_or_registry() {
    let nav_gate = Arc::new(HandoffWaitGate::new_suspended());
    let orch = AsyncSharedStateOrchestrator::new(GatedTestEngineFactory {
        tab2_nav_gate: Arc::clone(&nav_gate),
    });
    orch.register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
        .expect("tab 1");
    orch.register_tab(TabId(2), StoragePartitionId("p2".to_owned()))
        .expect("tab 2");

    let mut cx = Context::from_waker(Waker::noop());

    // Start Tab 2 navigation; it parks mid-flight inside `engine.navigate().await`.
    let mut tab2_nav = orch.handle_tool_call(
        McpToolCall::navigate("https://slow-tab2.example.org", TrustLevel::UserDirect)
            .with_tab_id(TabId(2)),
    );
    assert!(matches!(
        Pin::new(&mut tab2_nav).poll(&mut cx),
        Poll::Pending
    ));

    // While Tab 2 is suspended inside `.await`, Tab 1 navigates and registers a new Tab 3
    // with zero deadlock or cross-tab contention.
    let tab1_resp = poll_ready(
        orch.handle_tool_call(
            McpToolCall::navigate("https://fast-tab1.example.org", TrustLevel::UserDirect)
                .with_tab_id(TabId(1)),
        ),
    )
    .expect("Tab 1 must complete while Tab 2 is suspended mid-await");
    assert!(tab1_resp.success);

    orch.register_tab(TabId(3), StoragePartitionId("p3".to_owned()))
        .expect("registry write lock must remain unblocked while Tab 2 awaits");

    // Release Tab 2's engine gate and complete Tab 2's navigation.
    nav_gate.notify_resumed();
    match Pin::new(&mut tab2_nav).poll(&mut cx) {
        Poll::Ready(Ok(resp)) => {
            assert!(resp.success);
            assert_eq!(resp.payload["url"], json!("https://slow-tab2.example.org"));
        }
        other => panic!("expected Tab 2 navigation to finish, got {other:?}"),
    }
}

struct BarrierOnDomReadyHook {
    barrier: Arc<std::sync::Barrier>,
}

impl browser_core::LifecycleHook for BarrierOnDomReadyHook {
    fn name(&self) -> &'static str {
        "barrier-on-dom-ready"
    }

    fn on_event(&self, event: &browser_core::LifecycleEvent) -> browser_core::HookDecision {
        if matches!(event, browser_core::LifecycleEvent::OnDomReady { .. }) {
            self.barrier.wait();
        }
        browser_core::HookDecision::Continue
    }
}

#[test]
fn concurrent_multi_tab_navigate_runs_commit_navigate_in_parallel_under_read_core() {
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let orch = Arc::new(AsyncSharedStateOrchestrator::new(
        AsyncMockWebEngineFactory::new(),
    ));
    orch.register_hook(BarrierOnDomReadyHook { barrier });
    orch.register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
        .expect("tab 1");
    orch.register_tab(TabId(2), StoragePartitionId("p2".to_owned()))
        .expect("tab 2");

    // Both threads enter `commit_navigate` -> `OnDomReady` simultaneously.
    // If `navigate` held `write_core()`, the 2-party barrier would deadlock.
    let orch1 = Arc::clone(&orch);
    let orch2 = Arc::clone(&orch);
    let t1 = std::thread::spawn(move || {
        poll_ready(
            orch1.handle_tool_call(
                McpToolCall::navigate("https://tab1.example.org", TrustLevel::UserDirect)
                    .with_tab_id(TabId(1)),
            ),
        )
    });
    let t2 = std::thread::spawn(move || {
        poll_ready(
            orch2.handle_tool_call(
                McpToolCall::navigate("https://tab2.example.org", TrustLevel::UserDirect)
                    .with_tab_id(TabId(2)),
            ),
        )
    });

    let r1 = t1
        .join()
        .expect("tab 1 thread")
        .expect("tab 1 navigate succeeds");
    let r2 = t2
        .join()
        .expect("tab 2 thread")
        .expect("tab 2 navigate succeeds");
    assert!(r1.success);
    assert!(r2.success);

    let events = orch.drain_subscription_events(&crate::SubscriptionFilter::default());
    assert_eq!(events.len(), 2);
}

struct BarrierNormalizer {
    entered: Arc<std::sync::Barrier>,
    release: Arc<std::sync::Barrier>,
}

impl file_normalizer::DocumentNormalizer for BarrierNormalizer {
    fn supports_mime(&self, mime_type: &str) -> bool {
        file_normalizer::PlainTextNormalizer.supports_mime(mime_type)
    }

    fn normalize(
        &self,
        input: &file_normalizer::NormalizationInput,
    ) -> Result<file_normalizer::NormalizedBundle, file_normalizer::NormalizerError> {
        self.entered.wait();
        self.release.wait();
        file_normalizer::PlainTextNormalizer.normalize(input)
    }
}

#[test]
fn grounding_runs_document_normalizer_with_zero_orchestrator_locks_held() {
    let entered = Arc::new(std::sync::Barrier::new(3));
    let release = Arc::new(std::sync::Barrier::new(3));
    let orch = Arc::new(
        AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new()).with_normalizer(
            BarrierNormalizer {
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            },
        ),
    );
    orch.register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
        .expect("tab 1");
    orch.register_tab(TabId(2), StoragePartitionId("p2".to_owned()))
        .expect("tab 2");

    let orch1 = Arc::clone(&orch);
    let orch2 = Arc::clone(&orch);
    let t1 = std::thread::spawn(move || {
        poll_ready(orch1.ground(GroundingRequest {
            url: "https://ground-tab1.example.org".to_owned(),
            tab_id: Some(TabId(1)),
            trust: TrustLevel::UserDirect,
            include_set_of_mark: false,
            viewport_width: 800,
            viewport_height: 600,
            channel_selection: None,
            include_full_bundle: false,
        }))
    });
    let t2 = std::thread::spawn(move || {
        poll_ready(orch2.ground(GroundingRequest {
            url: "https://ground-tab2.example.org".to_owned(),
            tab_id: Some(TabId(2)),
            trust: TrustLevel::UserDirect,
            include_set_of_mark: false,
            viewport_width: 800,
            viewport_height: 600,
            channel_selection: None,
            include_full_bundle: false,
        }))
    });

    // Wait until BOTH Tab 1 and Tab 2 are concurrently inside `DocumentNormalizer::normalize`.
    entered.wait();

    // While both tabs are actively inside `normalize()`, verify that neither `core` (write lock)
    // nor either tab's `session.state` lock is held.
    orch.set_client_capabilities(crate::ClientCapabilities {
        supports_input_required: true,
        ..crate::ClientCapabilities::default()
    });
    assert!(orch.client_capabilities().supports_input_required);
    assert!(matches!(
        orch.tab_handoff_state(TabId(1)),
        Ok(HandoffState::Active { .. })
    ));
    assert!(matches!(
        orch.tab_handoff_state(TabId(2)),
        Ok(HandoffState::Active { .. })
    ));

    // Release both normalizer calls so grounding completes.
    release.wait();

    let r1 = t1
        .join()
        .expect("tab 1 thread")
        .expect("tab 1 ground succeeds");
    let r2 = t2
        .join()
        .expect("tab 2 thread")
        .expect("tab 2 ground succeeds");
    assert_eq!(r1.url, "https://ground-tab1.example.org");
    assert_eq!(r2.url, "https://ground-tab2.example.org");
    assert!(r1.projected_bundle.is_some());
    assert!(r2.projected_bundle.is_some());
    assert!(r1.normalized_bundle.is_none());
    assert!(r2.normalized_bundle.is_none());
}

struct RecordingBreakerHook {
    trips: Arc<std::sync::Mutex<Vec<(TabId, u32, u64)>>>,
}

impl browser_core::LifecycleHook for RecordingBreakerHook {
    fn name(&self) -> &'static str {
        "recording-breaker"
    }

    fn on_event(&self, event: &browser_core::LifecycleEvent) -> browser_core::HookDecision {
        if let browser_core::LifecycleEvent::OnCircuitBreakerTrip {
            tab_id,
            consecutive_repeats,
            root_hash,
        } = *event
            && let Ok(mut guard) = self.trips.lock()
        {
            guard.push((tab_id, consecutive_repeats, root_hash));
        }
        browser_core::HookDecision::Continue
    }
}

#[test]
fn sync_and_async_circuit_breaker_rollback_and_hook_parity_across_navigate_cdp_and_ground() {
    use crate::{CdpBridge, GroundingEndpoint, McpServerInterface, SharedStateOrchestrator};
    use browser_core::AgentConfig;
    use web_engine::MockWebEngine;

    let cfg = AgentConfig {
        circuit_breaker_max_repeats: 2,
        ..AgentConfig::default()
    };

    let checkpoint_summary = |cps: &[crate::ActionCheckpoint]| -> Vec<(String, u64)> {
        cps.iter()
            .map(|cp| (cp.url.clone(), cp.semantic_root_hash))
            .collect()
    };
    let assert_checkpoint_parity =
        |sync_cps: &[crate::ActionCheckpoint],
         async_cps: &[crate::ActionCheckpoint],
         expected_stability_hash: u64| {
            assert_eq!(sync_cps.len(), 2);
            assert_eq!(checkpoint_summary(sync_cps), checkpoint_summary(async_cps));
            assert_eq!(
                sync_cps[1].pre_action_snapshot.stability_root_hash,
                expected_stability_hash
            );
            assert_eq!(
                async_cps[1].pre_action_snapshot.stability_root_hash,
                expected_stability_hash
            );
        };

    // 1. MCP navigate parity.
    let sync_nav_trips = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut sync_nav = SharedStateOrchestrator::with_config(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
        cfg.clone(),
    );
    sync_nav.register_hook(RecordingBreakerHook {
        trips: Arc::clone(&sync_nav_trips),
    });
    sync_nav.register_tab(TabId(1));

    let async_nav_trips = Arc::new(std::sync::Mutex::new(Vec::new()));
    let async_nav =
        AsyncSharedStateOrchestrator::with_config(AsyncMockWebEngineFactory::new(), cfg.clone());
    async_nav.register_hook(RecordingBreakerHook {
        trips: Arc::clone(&async_nav_trips),
    });
    async_nav
        .register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
        .expect("async nav tab");

    for _ in 0..2 {
        assert!(
            sync_nav
                .handle_tool_call(
                    McpToolCall::navigate("https://repeat.example.org", TrustLevel::UserDirect)
                        .with_tab_id(TabId(1)),
                )
                .is_ok()
        );
        assert!(
            poll_ready(
                async_nav.handle_tool_call(
                    McpToolCall::navigate("https://repeat.example.org", TrustLevel::UserDirect)
                        .with_tab_id(TabId(1)),
                ),
            )
            .is_ok()
        );
    }
    let sync_err = sync_nav
        .handle_tool_call(
            McpToolCall::navigate("https://repeat.example.org", TrustLevel::UserDirect)
                .with_tab_id(TabId(1)),
        )
        .expect_err("sync nav trips breaker");
    let async_err = poll_ready(
        async_nav.handle_tool_call(
            McpToolCall::navigate("https://repeat.example.org", TrustLevel::UserDirect)
                .with_tab_id(TabId(1)),
        ),
    )
    .expect_err("async nav trips breaker");
    assert!(matches!(sync_err, AgentError::CircuitBreakerTripped));
    assert!(matches!(async_err, AgentError::CircuitBreakerTripped));
    assert_eq!(
        *sync_nav_trips.lock().expect("sync nav trips"),
        *async_nav_trips.lock().expect("async nav trips")
    );
    assert_eq!(sync_nav_trips.lock().expect("sync nav trips").len(), 1);
    let nav_trip_hash = sync_nav_trips.lock().expect("sync nav trips")[0].2;
    assert_checkpoint_parity(
        &sync_nav
            .list_action_checkpoints(TabId(1))
            .expect("sync nav cps"),
        &async_nav
            .resolve_session(Some(TabId(1)))
            .expect("async nav session")
            .action_checkpoints(),
        nav_trip_hash,
    );

    // 2. CDP Page.navigate + Page.reload parity.
    let sync_cdp_trips = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut sync_cdp = SharedStateOrchestrator::with_config(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
        cfg.clone(),
    );
    sync_cdp.register_hook(RecordingBreakerHook {
        trips: Arc::clone(&sync_cdp_trips),
    });
    sync_cdp.register_tab(TabId(1));

    let async_cdp_trips = Arc::new(std::sync::Mutex::new(Vec::new()));
    let async_cdp =
        AsyncSharedStateOrchestrator::with_config(AsyncMockWebEngineFactory::new(), cfg.clone());
    async_cdp.register_hook(RecordingBreakerHook {
        trips: Arc::clone(&async_cdp_trips),
    });
    async_cdp
        .register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
        .expect("async cdp tab");

    let nav_cmd = CdpCommand {
        id: 1,
        method: "Page.navigate".to_owned(),
        params: serde_json::json!({ "url": "https://cdp-repeat.example.org" }),
        trust: TrustLevel::UserDirect,
        actor: None,
        correlation_id: None,
        tab_id: Some(TabId(1)),
    };
    let reload_cmd = CdpCommand {
        id: 2,
        method: "Page.reload".to_owned(),
        params: serde_json::json!({}),
        trust: TrustLevel::UserDirect,
        actor: None,
        correlation_id: None,
        tab_id: Some(TabId(1)),
    };
    for _ in 0..2 {
        assert!(sync_cdp.dispatch_cdp(nav_cmd.clone()).is_ok());
        assert!(poll_ready(async_cdp.send_command(nav_cmd.clone())).is_ok());
    }
    assert!(matches!(
        sync_cdp.dispatch_cdp(reload_cmd.clone()),
        Err(AgentError::CircuitBreakerTripped)
    ));
    assert!(matches!(
        poll_ready(async_cdp.send_command(reload_cmd)),
        Err(AgentError::CircuitBreakerTripped)
    ));
    assert_eq!(
        *sync_cdp_trips.lock().expect("sync cdp trips"),
        *async_cdp_trips.lock().expect("async cdp trips")
    );
    assert_eq!(sync_cdp_trips.lock().expect("sync cdp trips").len(), 1);
    let cdp_trip_hash = sync_cdp_trips.lock().expect("sync cdp trips")[0].2;
    assert_checkpoint_parity(
        &sync_cdp
            .list_action_checkpoints(TabId(1))
            .expect("sync cdp cps"),
        &async_cdp
            .resolve_session(Some(TabId(1)))
            .expect("async cdp session")
            .action_checkpoints(),
        cdp_trip_hash,
    );

    // 3. Grounding parity.
    let sync_ground_trips = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut sync_ground = SharedStateOrchestrator::with_config(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
        cfg.clone(),
    );
    sync_ground.register_hook(RecordingBreakerHook {
        trips: Arc::clone(&sync_ground_trips),
    });
    sync_ground.register_tab(TabId(1));

    let async_ground_trips = Arc::new(std::sync::Mutex::new(Vec::new()));
    let async_ground =
        AsyncSharedStateOrchestrator::with_config(AsyncMockWebEngineFactory::new(), cfg);
    async_ground.register_hook(RecordingBreakerHook {
        trips: Arc::clone(&async_ground_trips),
    });
    async_ground
        .register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
        .expect("async ground tab");

    let req = GroundingRequest {
        url: "https://ground-repeat.example.org".to_owned(),
        tab_id: Some(TabId(1)),
        trust: TrustLevel::UserDirect,
        include_set_of_mark: false,
        viewport_width: 800,
        viewport_height: 600,
        channel_selection: None,
        include_full_bundle: false,
    };
    for _ in 0..2 {
        assert!(sync_ground.ground(req.clone()).is_ok());
        assert!(poll_ready(async_ground.ground(req.clone())).is_ok());
    }
    assert!(matches!(
        sync_ground.ground(req.clone()),
        Err(AgentError::CircuitBreakerTripped)
    ));
    assert!(matches!(
        poll_ready(async_ground.ground(req)),
        Err(AgentError::CircuitBreakerTripped)
    ));
    assert_eq!(
        *sync_ground_trips.lock().expect("sync ground trips"),
        *async_ground_trips.lock().expect("async ground trips")
    );
    assert_eq!(
        sync_ground_trips.lock().expect("sync ground trips").len(),
        1
    );
    let ground_trip_hash = sync_ground_trips.lock().expect("sync ground trips")[0].2;
    assert_checkpoint_parity(
        &sync_ground
            .list_action_checkpoints(TabId(1))
            .expect("sync ground cps"),
        &async_ground
            .resolve_session(Some(TabId(1)))
            .expect("async ground session")
            .action_checkpoints(),
        ground_trip_hash,
    );
}

#[test]
fn navigate_human_enforces_policy_per_tab_isolation_and_audit_logging() {
    let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    orch.register_tab(TabId(1), StoragePartitionId("human:tab-1".to_owned()))
        .expect("tab 1 should register");
    orch.register_tab(TabId(2), StoragePartitionId("human:tab-2".to_owned()))
        .expect("tab 2 should register");

    // Valid human navigation on Tab 1 succeeds without mutating Tab 2.
    let url =
        poll_ready(orch.navigate_human("https://human-tab1.example.org/docs", Some(TabId(1))))
            .expect("human navigation on tab 1 should succeed");
    assert_eq!(url, "https://human-tab1.example.org/docs");

    let tab1_url = poll_ready(
        orch.tab_session(TabId(1))
            .expect("tab 1 session")
            .engine()
            .current_url(),
    );
    let tab2_url = poll_ready(
        orch.tab_session(TabId(2))
            .expect("tab 2 session")
            .engine()
            .current_url(),
    );
    assert_eq!(
        tab1_url.as_deref(),
        Some("https://human-tab1.example.org/docs")
    );
    assert_eq!(tab2_url.as_deref(), Some("about:blank"));

    // NavigationPolicy blocks dangerous schemes and loopback SSRF on Tab 2.
    let js_err = poll_ready(orch.navigate_human("javascript:alert(1)", Some(TabId(2))))
        .expect_err("javascript: scheme must be blocked");
    assert!(matches!(js_err, AgentError::NavigationBlocked(_)));

    let ssrf_err = poll_ready(orch.navigate_human("http://127.0.0.1/admin", Some(TabId(2))))
        .expect_err("loopback SSRF must be blocked");
    assert!(matches!(ssrf_err, AgentError::NavigationBlocked(_)));

    // Unknown tab returns TabNotFound and still logs an audit record.
    let missing_err = poll_ready(orch.navigate_human("https://example.org", Some(TabId(99))))
        .expect_err("unregistered tab must fail");
    assert!(matches!(
        missing_err,
        AgentError::Core(CoreError::TabNotFound(TabId(99)))
    ));

    // Verify compliance AuditSink records for allowed, blocked, and tab-not-found navigations.
    let records = orch.audit_sink_arc().snapshot();
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::Navigation
            && r.tab_id == Some(TabId(1))
            && matches!(r.outcome, AuditOutcome::Allowed)
            && r.summary
                .contains("human navigated to https://human-tab1.example.org/docs")
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::Navigation
            && r.tab_id == Some(TabId(2))
            && matches!(r.outcome, AuditOutcome::Denied { .. })
            && r.summary.contains("javascript:alert(1)")
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::Navigation
            && r.tab_id == Some(TabId(99))
            && matches!(r.outcome, AuditOutcome::Error { .. })
    }));
}

#[test]
fn switch_control_mode_and_resume_from_human_enforce_per_tab_isolation_and_gate_wakeup() {
    let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    orch.register_tab(TabId(1), StoragePartitionId("mode:tab-1".to_owned()))
        .expect("tab 1 should register");
    orch.register_tab(TabId(2), StoragePartitionId("mode:tab-2".to_owned()))
        .expect("tab 2 should register");

    orch.set_active_tab(TabId(1)).expect("activate tab 1");
    poll_ready(orch.subscribe_resource("browser://tabs/1/dom")).expect("tab 1 subscription");
    orch.set_active_tab(TabId(2)).expect("activate tab 2");
    poll_ready(orch.subscribe_resource("browser://tabs/2/dom")).expect("tab 2 subscription");

    // Switching Tab 1 to HumanGui pauses only Tab 1's subscriptions; Tab 2 stays AutonomousAgent.
    orch.switch_control_mode(TabId(1), ControlMode::HumanGui)
        .expect("switch_control_mode on tab 1");
    assert_eq!(
        orch.tab_session(TabId(1)).expect("tab 1").handoff_state(),
        HandoffState::Active {
            mode: ControlMode::HumanGui
        }
    );
    assert_eq!(
        orch.tab_session(TabId(2)).expect("tab 2").handoff_state(),
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent
        }
    );
    assert!(
        orch.tab_session(TabId(1))
            .expect("tab 1")
            .subscriptions()
            .iter()
            .all(|s| s.paused_for_human)
    );
    assert!(
        orch.tab_session(TabId(2))
            .expect("tab 2")
            .subscriptions()
            .iter()
            .all(|s| !s.paused_for_human)
    );

    // Unregistered tab fails closed with TabNotFound.
    assert!(matches!(
        orch.switch_control_mode(TabId(99), ControlMode::HumanGui),
        Err(AgentError::Core(CoreError::TabNotFound(TabId(99))))
    ));

    // Trigger human handoff on Tab 1 and park a waiter on its HandoffWaitGate.
    orch.trigger_human_handoff(
        TabId(1),
        HandoffReason::UserRequested,
        "Human review required on tab 1",
    )
    .expect("trigger handoff on tab 1");
    assert!(matches!(
        orch.tab_session(TabId(1)).expect("tab 1").handoff_state(),
        HandoffState::WaitingForHuman { .. }
    ));
    assert_eq!(
        orch.tab_session(TabId(2)).expect("tab 2").handoff_state(),
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent
        }
    );

    // Security invariant: switch_control_mode must never bypass WaitingForHuman.
    orch.switch_control_mode(TabId(1), ControlMode::AutonomousAgent)
        .expect("switch_control_mode call succeeds without bypassing gate");
    assert!(matches!(
        orch.tab_session(TabId(1)).expect("tab 1").handoff_state(),
        HandoffState::WaitingForHuman { .. }
    ));
    assert!(
        orch.tab_session(TabId(1))
            .expect("tab 1")
            .pending_elicitation()
            .is_some()
    );

    let wake_counter = CountingWake::new();
    let waker = Waker::from(Arc::clone(&wake_counter));
    let mut cx = Context::from_waker(&waker);
    let mut wait_fut = orch.await_handoff_resume(TabId(1));
    assert_eq!(wait_fut.as_mut().poll(&mut cx), Poll::Pending);
    assert_eq!(wake_counter.count(), 0);

    // Resuming Tab 1 wakes its HandoffWaitGate, unpauses its subscriptions, and records audit.
    let next_mode = orch
        .resume_from_human(TabId(1), Some(ControlMode::AutonomousAgent))
        .expect("resume_from_human on tab 1");
    assert_eq!(next_mode, ControlMode::AutonomousAgent);
    assert_eq!(wake_counter.count(), 1);
    assert_eq!(
        wait_fut.as_mut().poll(&mut cx),
        Poll::Ready(HandoffGateEvent::Resumed)
    );
    assert!(
        orch.tab_session(TabId(1))
            .expect("tab 1")
            .pending_elicitation()
            .is_none()
    );
    assert!(
        orch.tab_session(TabId(1))
            .expect("tab 1")
            .subscriptions()
            .iter()
            .all(|s| !s.paused_for_human)
    );

    // Calling resume_from_human on Tab 2 (not waiting) returns InvalidTransition.
    assert!(matches!(
        orch.resume_from_human(TabId(2), None),
        Err(AgentError::Core(CoreError::InvalidTransition(_)))
    ));

    let records = orch.audit_sink_arc().snapshot();
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::HandoffResolved
            && r.tab_id == Some(TabId(1))
            && matches!(r.outcome, AuditOutcome::Approved)
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::HandoffResolved
            && r.tab_id == Some(TabId(2))
            && matches!(r.outcome, AuditOutcome::Error { .. })
    }));
}

#[test]
fn circuit_breaker_status_sync_async_parity_across_default_tripped_and_reset_states() {
    use browser_core::CircuitBreakerStatus;
    use web_engine::MockWebEngine;

    use crate::orchestrator::SharedStateOrchestrator;
    use crate::protocol::McpServerInterface;

    let config = AgentConfig {
        circuit_breaker_max_repeats: 3,
        ..AgentConfig::default()
    };
    let mut sync_orch = SharedStateOrchestrator::with_config(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
        config.clone(),
    );
    let async_orch =
        AsyncSharedStateOrchestrator::with_config(AsyncMockWebEngineFactory::new(), config);

    // Before any tab is registered, async orchestrator returns None for both None and explicit tab IDs.
    assert_eq!(async_orch.circuit_breaker_status(None), None);
    assert_eq!(async_orch.circuit_breaker_status(Some(TabId(99))), None);
    assert_eq!(sync_orch.circuit_breaker_status(Some(TabId(99))), None);

    // Register Tabs 1 and 2 on both orchestrators (sync already starts with active TabId(1)).
    sync_orch.register_tab(TabId(2));
    async_orch
        .register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
        .expect("tab 1 should register");
    async_orch
        .register_tab(TabId(2), StoragePartitionId("p2".to_owned()))
        .expect("tab 2 should register");

    let expected_closed = Some(CircuitBreakerStatus::Closed {
        consecutive_no_op_actions: 0,
    });
    assert_eq!(sync_orch.circuit_breaker_status(None), expected_closed);
    assert_eq!(async_orch.circuit_breaker_status(None), expected_closed);
    assert_eq!(
        sync_orch.circuit_breaker_status(Some(TabId(1))),
        expected_closed
    );
    assert_eq!(
        async_orch.circuit_breaker_status(Some(TabId(1))),
        expected_closed
    );
    assert_eq!(
        sync_orch.circuit_breaker_status(Some(TabId(2))),
        expected_closed
    );
    assert_eq!(
        async_orch.circuit_breaker_status(Some(TabId(2))),
        expected_closed
    );

    // Navigate both tabs initially so both orchestrators start from an identical baseline.
    for (tab_id, url) in [
        (TabId(1), "https://tab1.example.org"),
        (TabId(2), "https://tab2.example.org"),
    ] {
        sync_orch
            .handle_tool_call(
                McpToolCall::navigate(url, TrustLevel::UserDirect).with_tab_id(tab_id),
            )
            .expect("sync navigate should succeed");
        poll_ready(async_orch.handle_tool_call(
            McpToolCall::navigate(url, TrustLevel::UserDirect).with_tab_id(tab_id),
        ))
        .expect("async navigate should succeed");
    }

    // Trip the circuit breaker on Tab 2 via 3 consecutive noop_probe calls on both orchestrators.
    for _ in 0..2 {
        sync_orch
            .handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(TabId(2)))
            .expect("sync first 2 probes should succeed");
        poll_ready(async_orch.handle_tool_call(
            McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(TabId(2)),
        ))
        .expect("async first 2 probes should succeed");
    }
    assert_eq!(
        sync_orch
            .handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(TabId(2)))
            .expect_err("sync 3rd probe should trip circuit breaker"),
        AgentError::CircuitBreakerTripped
    );
    assert_eq!(
        poll_ready(async_orch.handle_tool_call(
            McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(TabId(2)),
        ))
        .expect_err("async 3rd probe should trip circuit breaker"),
        AgentError::CircuitBreakerTripped
    );

    let expected_tripped = Some(CircuitBreakerStatus::Tripped {
        consecutive_no_op_actions: 3,
    });
    assert_eq!(
        sync_orch.circuit_breaker_status(Some(TabId(2))),
        expected_tripped
    );
    assert_eq!(
        async_orch.circuit_breaker_status(Some(TabId(2))),
        expected_tripped
    );
    // Tab 1 (still active) remains Closed on both orchestrators.
    assert_eq!(sync_orch.circuit_breaker_status(None), expected_closed);
    assert_eq!(async_orch.circuit_breaker_status(None), expected_closed);
    assert_eq!(
        sync_orch.circuit_breaker_status(Some(TabId(1))),
        expected_closed
    );
    assert_eq!(
        async_orch.circuit_breaker_status(Some(TabId(1))),
        expected_closed
    );

    // Switching active tab to Tab 2 causes `None` to report Tab 2's Tripped status on both.
    sync_orch
        .set_active_tab(TabId(2))
        .expect("sync set_active_tab should succeed");
    async_orch
        .set_active_tab(TabId(2))
        .expect("async set_active_tab should succeed");
    assert_eq!(sync_orch.circuit_breaker_status(None), expected_tripped);
    assert_eq!(async_orch.circuit_breaker_status(None), expected_tripped);

    // Resolving human handoff resets the circuit breaker back to Closed on both orchestrators.
    sync_orch
        .resolve_handoff(HandoffResolution::Approved, None)
        .expect("sync resolve_handoff should succeed");
    async_orch
        .resolve_handoff(TabId(2), HandoffResolution::Approved, None)
        .expect("async resolve_handoff should succeed");
    assert_eq!(sync_orch.circuit_breaker_status(None), expected_closed);
    assert_eq!(async_orch.circuit_breaker_status(None), expected_closed);
    assert_eq!(
        sync_orch.circuit_breaker_status(Some(TabId(2))),
        expected_closed
    );
    assert_eq!(
        async_orch.circuit_breaker_status(Some(TabId(2))),
        expected_closed
    );
}

#[test]
fn reconciliation_epoch_tracks_mutations_and_skips_read_only_calls() {
    use crate::{AsyncOrchestratorHost, McpJsonRpcDispatcher, OrchestratorHost};

    let orch = Arc::new(AsyncSharedStateOrchestrator::new(
        AsyncMockWebEngineFactory::new(),
    ));
    assert_eq!(orch.reconciliation_epoch(), 0);

    // 1. Tab registration increments epoch.
    orch.register_tab(TabId(1), StoragePartitionId("epoch:tab-1".to_owned()))
        .expect("tab 1 should register");
    let e_after_reg1 = orch.reconciliation_epoch();
    assert!(e_after_reg1 > 0, "register_tab must increment epoch");

    orch.register_tab(TabId(2), StoragePartitionId("epoch:tab-2".to_owned()))
        .expect("tab 2 should register");
    let e_after_reg2 = orch.reconciliation_epoch();
    assert!(e_after_reg2 > e_after_reg1);

    // 2. Read-only MCP JSON-RPC (ping, tools/list) and CDP (DOM.getDocument) must leave epoch unchanged.
    let host = AsyncOrchestratorHost::new(Arc::clone(&orch));
    let dispatcher = McpJsonRpcDispatcher::new();
    let ping = host
        .dispatch_mcp_json_sync(
            &dispatcher,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}"#,
        )
        .expect("host should dispatch ping");
    assert!(ping.is_some());
    assert_eq!(
        orch.reconciliation_epoch(),
        e_after_reg2,
        "read-only MCP ping must not increment reconciliation_epoch"
    );

    let tools_list = host
        .dispatch_mcp_json_sync(
            &dispatcher,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        )
        .expect("host should dispatch tools/list");
    assert!(tools_list.is_some());
    assert_eq!(
        orch.reconciliation_epoch(),
        e_after_reg2,
        "read-only MCP tools/list must not increment reconciliation_epoch"
    );

    let dom_doc = poll_ready(orch.send_command(CdpCommand {
        id: 3,
        method: "DOM.getDocument".to_owned(),
        params: json!({}),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    }))
    .expect("DOM.getDocument should succeed");
    assert_eq!(dom_doc.id, 3);
    assert_eq!(
        orch.reconciliation_epoch(),
        e_after_reg2,
        "read-only CDP DOM.getDocument must not increment reconciliation_epoch"
    );

    // 3. set_active_tab increments epoch.
    orch.set_active_tab(TabId(2))
        .expect("set_active_tab should succeed");
    let e_after_active = orch.reconciliation_epoch();
    assert!(
        e_after_active > e_after_reg2,
        "set_active_tab must increment reconciliation_epoch"
    );

    // 4. Navigation increments epoch (twice so rollback has history).
    poll_ready(
        orch.handle_tool_call(
            McpToolCall::navigate("https://epoch-1.example.org/a", TrustLevel::UserDirect)
                .with_tab_id(TabId(2)),
        ),
    )
    .expect("first navigation should succeed");
    let e_after_nav1 = orch.reconciliation_epoch();
    assert!(
        e_after_nav1 > e_after_active,
        "navigate must increment reconciliation_epoch"
    );

    poll_ready(
        orch.handle_tool_call(
            McpToolCall::navigate("https://epoch-2.example.org/b", TrustLevel::UserDirect)
                .with_tab_id(TabId(2)),
        ),
    )
    .expect("second navigation should succeed");
    let e_after_nav2 = orch.reconciliation_epoch();
    assert!(e_after_nav2 > e_after_nav1);

    // 5. Rollback increments epoch.
    orch.rollback_agent_steps(TabId(2), 1, "undo second navigation")
        .expect("rollback should succeed");
    let e_after_rollback = orch.reconciliation_epoch();
    assert!(
        e_after_rollback > e_after_nav2,
        "rollback must increment reconciliation_epoch"
    );

    // 6. Control mode switch increments epoch.
    orch.switch_control_mode(TabId(2), ControlMode::Collaborative)
        .expect("switch_control_mode should succeed");
    let e_after_mode = orch.reconciliation_epoch();
    assert!(
        e_after_mode > e_after_rollback,
        "switch_control_mode must increment reconciliation_epoch"
    );

    // 7. Handoff trigger and resolution increment epoch.
    orch.trigger_human_handoff(TabId(2), HandoffReason::UserRequested, "check form")
        .expect("trigger_human_handoff should succeed");
    let e_after_handoff = orch.reconciliation_epoch();
    assert!(
        e_after_handoff > e_after_mode,
        "trigger_human_handoff must increment reconciliation_epoch"
    );

    orch.resolve_handoff(TabId(2), HandoffResolution::Approved, None)
        .expect("resolve_handoff should succeed");
    let e_after_resolve = orch.reconciliation_epoch();
    assert!(
        e_after_resolve > e_after_handoff,
        "resolve_handoff must increment reconciliation_epoch"
    );

    // 8. close_tab increments epoch.
    orch.close_tab(TabId(2)).expect("close_tab should succeed");
    let e_after_close = orch.reconciliation_epoch();
    assert!(
        e_after_close > e_after_resolve,
        "close_tab must increment reconciliation_epoch"
    );
}
