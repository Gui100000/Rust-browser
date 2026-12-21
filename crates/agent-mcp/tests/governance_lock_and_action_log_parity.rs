//! Regression, parity, lock-freedom, and action-log integration tests for
//! [`SharedStateOrchestrator`], [`AsyncSharedStateOrchestrator`], and
//! [`SyncOrchestratorAsyncAdapter`].

#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use agent_mcp::{
    AgentError, AsyncCdpBridge, AsyncGroundingEndpoint, AsyncMcpServerInterface,
    AsyncSharedStateOrchestrator, CdpBridge, CdpCommand, ClientCapabilities, GroundingEndpoint,
    GroundingRequest, McpServerInterface, McpToolCall, McpToolOutcome, SharedStateOrchestrator,
    SubscriptionFilter, SyncOrchestratorAsyncAdapter,
};
use browser_core::{
    ActionLogFilter, ActionOutcome, ActorIdentity, ControlMode, CoreError, HandoffReason,
    HandoffResolution, HandoffState, HookDecision, HumanAuthorizationDecision,
    HumanAuthorizationResponse, LifecycleEvent, LifecycleHook, SandboxExecutionPolicy,
    StoragePartitionId, TabId, TrustLevel, WasiExecutionRequest, WasiExecutionResult,
    WasiResourceLimits, WasiSandbox,
};
use serde_json::json;
use web_engine::{AsyncMockWebEngineFactory, AsyncWebEngineBackend, MockWebEngine};

fn block_on_ready<F: Future + Unpin>(mut fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Pin::new(&mut fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected mock future to resolve immediately"),
    }
}

fn new_async_orch_with_tab(
    mode: ControlMode,
) -> (
    AsyncSharedStateOrchestrator<AsyncMockWebEngineFactory>,
    TabId,
) {
    let orch =
        AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new()).with_initial_mode(mode);
    let tab = TabId(1);
    orch.register_tab(tab, StoragePartitionId(format!("tab-{}", tab.0)))
        .expect("register tab 1");
    (orch, tab)
}

fn make_grounding_request(url: &str, trust: TrustLevel) -> GroundingRequest {
    GroundingRequest {
        url: url.to_owned(),
        include_set_of_mark: false,
        viewport_width: 1280,
        viewport_height: 720,
        trust,
        tab_id: None,
        channel_selection: None,
        include_full_bundle: false,
    }
}

fn make_cdp_navigate(id: u64, url: &str, trust: TrustLevel) -> CdpCommand {
    CdpCommand {
        id,
        method: "Page.navigate".to_owned(),
        params: json!({ "url": url }),
        trust,
        tab_id: None,
        actor: None,
        correlation_id: None,
    }
}

#[test]
fn handoff_status_and_resume_handoff_work_during_zero_token_sleep_sync_and_async() {
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let (async_orch, tab) = new_async_orch_with_tab(ControlMode::AutonomousAgent);

    sync_orch.set_client_capabilities(ClientCapabilities {
        supports_input_required: true,
        supports_subscriptions_listen: false,
    });
    async_orch.set_client_capabilities(ClientCapabilities {
        supports_input_required: true,
        supports_subscriptions_listen: false,
    });

    // Trigger Zero-Token Sleep via untrusted navigation on both orchestrators.
    let sync_outcome = sync_orch
        .call_tool_v2(McpToolCall::navigate(
            "https://example.org/checkout",
            TrustLevel::UntrustedWebContent,
        ))
        .expect("sync call_tool_v2 should return InputRequired");
    let async_outcome = block_on_ready(async_orch.call_tool_v2(McpToolCall::navigate(
        "https://example.org/checkout",
        TrustLevel::UntrustedWebContent,
    )))
    .expect("async call_tool_v2 should return InputRequired");

    let (sync_ticket, async_ticket) = match (sync_outcome, async_outcome) {
        (
            McpToolOutcome::InputRequired { ticket: s, .. },
            McpToolOutcome::InputRequired { ticket: a, .. },
        ) => (s, a),
        other => panic!("expected InputRequired on both orchestrators, got {other:?}"),
    };

    // Calling handoff_status while WaitingForHuman must succeed (not ZeroTokenSleepActive).
    let status_call = |handoff_id: &str| McpToolCall {
        tool_name: "handoff_status".to_owned(),
        arguments: json!({ "handoff_id": handoff_id, "wait_secs": 0 }),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    };

    let sync_status = sync_orch
        .handle_tool_call(status_call(&sync_ticket.handoff_id))
        .expect("sync handoff_status must succeed during Zero-Token Sleep");
    let async_status =
        block_on_ready(async_orch.handle_tool_call(status_call(&async_ticket.handoff_id)))
            .expect("async handoff_status must succeed during Zero-Token Sleep");
    assert_eq!(sync_status.payload["status"], "waiting_for_human");
    assert_eq!(async_status.payload["status"], "waiting_for_human");

    // Resolve handoff on both orchestrators, then call resume_handoff.
    sync_orch
        .resolve_handoff(HandoffResolution::Approved, None)
        .expect("sync resolve_handoff should succeed");
    let _ =
        block_on_ready(async_orch.resolve_handoff_async(tab, HandoffResolution::Approved, None))
            .expect("async resolve_handoff_async should succeed");

    let resume_call = |handoff_id: &str, request_state: &str| McpToolCall {
        tool_name: "resume_handoff".to_owned(),
        arguments: json!({
            "handoff_id": handoff_id,
            "request_state": request_state,
        }),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    };

    let sync_resume = sync_orch
        .handle_tool_call(resume_call(
            &sync_ticket.handoff_id,
            &sync_ticket.request_state,
        ))
        .expect("sync resume_handoff should succeed");
    let async_resume = block_on_ready(async_orch.handle_tool_call(resume_call(
        &async_ticket.handoff_id,
        &async_ticket.request_state,
    )))
    .expect("async resume_handoff should succeed");

    assert!(sync_resume.success);
    assert!(async_resume.success);
    assert_eq!(sync_resume.payload["status"], "resumed");
    assert_eq!(async_resume.payload["status"], "resumed");
}

#[test]
fn privileged_mcp_tool_rejects_unregistered_tab_id_sync_and_async() {
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let (async_orch, _) = new_async_orch_with_tab(ControlMode::AutonomousAgent);

    let missing_tab = TabId(9999);
    let call = McpToolCall {
        tool_name: "action_log_query".to_owned(),
        arguments: json!({ "limit": 5 }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(missing_tab),
        actor: None,
        correlation_id: None,
    };

    let sync_err = sync_orch
        .handle_tool_call(call.clone())
        .expect_err("sync privileged tool with unknown tab_id must fail");
    let async_err = block_on_ready(async_orch.handle_tool_call(call))
        .expect_err("async privileged tool with unknown tab_id must fail");

    assert!(
        matches!(sync_err, AgentError::Core(CoreError::TabNotFound(t)) if t == missing_tab),
        "expected sync TabNotFound({missing_tab:?}), got {sync_err:?}"
    );
    assert!(
        matches!(async_err, AgentError::Core(CoreError::TabNotFound(t)) if t == missing_tab),
        "expected async TabNotFound({missing_tab:?}), got {async_err:?}"
    );
}

#[test]
fn async_close_tab_removes_active_handoff_ticket() {
    let (async_orch, _tab1) = new_async_orch_with_tab(ControlMode::AutonomousAgent);
    let tab2 = TabId(2);
    async_orch
        .register_tab(tab2, StoragePartitionId(format!("tab-{}", tab2.0)))
        .expect("register tab 2");

    let mut call =
        McpToolCall::navigate("https://example.org/login", TrustLevel::UntrustedWebContent);
    call.tab_id = Some(tab2);
    let _ = block_on_ready(async_orch.call_tool_v2(call))
        .expect("call_tool_v2 should return waiting outcome");

    assert!(
        async_orch.active_handoff_ticket(tab2).is_some(),
        "handoff ticket must be registered for tab2"
    );

    async_orch
        .close_tab(tab2)
        .expect("close_tab should succeed for secondary tab");

    assert!(
        async_orch.active_handoff_ticket(tab2).is_none(),
        "closing a tab must clear its active handoff ticket"
    );
}

#[test]
fn async_resolve_handoff_and_with_response_refresh_live_engine_state() {
    let (async_orch, tab) = new_async_orch_with_tab(ControlMode::AutonomousAgent);

    // Baseline navigation.
    block_on_ready(async_orch.handle_tool_call(McpToolCall::navigate(
        "https://example.org/step-1",
        TrustLevel::UserDirect,
    )))
    .expect("initial navigate should succeed");

    // Pause for human handoff.
    async_orch
        .trigger_human_handoff(tab, HandoffReason::ManualEmergencyStop, "Review step 2")
        .expect("trigger_human_handoff should succeed");
    let ticket1 = async_orch
        .active_handoff_ticket(tab)
        .expect("ticket1 should exist");

    // Simulate the human navigating the live async engine while paused.
    let session = async_orch.tab_session(tab).expect("active session");
    block_on_ready(
        session
            .engine()
            .navigate("https://example.org/step-2-human"),
    )
    .expect("direct async engine navigate should succeed");

    let new_state =
        block_on_ready(async_orch.resolve_handoff_async(tab, HandoffResolution::Approved, None))
            .expect("resolve_handoff_async should succeed");
    assert_eq!(
        new_state,
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent
        }
    );

    let resumed1 = block_on_ready(async_orch.handle_tool_call(McpToolCall {
        tool_name: "resume_handoff".to_owned(),
        arguments: json!({
            "handoff_id": ticket1.handoff_id,
            "request_state": ticket1.request_state,
        }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(tab),
        actor: None,
        correlation_id: None,
    }))
    .expect("resume_handoff 1 should succeed");
    assert_eq!(resumed1.payload["url"], "https://example.org/step-2-human");
    assert_ne!(
        resumed1.payload["semantic_diff"]["previous_root_hash"],
        resumed1.payload["semantic_diff"]["current_root_hash"],
        "resolve_handoff_async must diff against live post-handoff async engine graph"
    );

    // Trigger another handoff and test resolve_handoff_with_response_async.
    async_orch
        .trigger_human_handoff(tab, HandoffReason::ManualEmergencyStop, "Review step 3")
        .expect("second trigger_human_handoff should succeed");
    let ticket2 = async_orch
        .active_handoff_ticket(tab)
        .expect("ticket2 should exist");
    block_on_ready(
        session
            .engine()
            .navigate("https://example.org/step-3-human"),
    )
    .expect("second direct async engine navigate should succeed");

    let receipt = block_on_ready(async_orch.resolve_handoff_with_response_async(
        tab,
        HumanAuthorizationResponse {
            decision: HumanAuthorizationDecision::AllowOnce,
            human_message: Some("Human completed verification".to_owned()),
        },
        None,
    ))
    .expect("resolve_handoff_with_response_async should succeed");
    assert_eq!(receipt.next_mode, ControlMode::AutonomousAgent);

    let resumed2 = block_on_ready(async_orch.handle_tool_call(McpToolCall {
        tool_name: "resume_handoff".to_owned(),
        arguments: json!({
            "handoff_id": ticket2.handoff_id,
            "request_state": ticket2.request_state,
        }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(tab),
        actor: None,
        correlation_id: None,
    }))
    .expect("resume_handoff 2 should succeed");
    assert_eq!(resumed2.payload["url"], "https://example.org/step-3-human");
    assert_ne!(
        resumed2.payload["semantic_diff"]["previous_root_hash"],
        resumed2.payload["semantic_diff"]["current_root_hash"],
        "resolve_handoff_with_response_async must diff against live post-handoff async engine graph"
    );
}

#[test]
fn async_rollback_and_restore_checkpoint_navigate_live_engine() {
    let (async_orch, tab) = new_async_orch_with_tab(ControlMode::AutonomousAgent);

    block_on_ready(async_orch.handle_tool_call(McpToolCall::navigate(
        "https://example.org/page-a",
        TrustLevel::UserDirect,
    )))
    .expect("navigate page-a should succeed");
    block_on_ready(async_orch.handle_tool_call(McpToolCall::navigate(
        "https://example.org/page-b",
        TrustLevel::UserDirect,
    )))
    .expect("navigate page-b should succeed");
    block_on_ready(async_orch.handle_tool_call(McpToolCall::navigate(
        "https://example.org/page-c",
        TrustLevel::UserDirect,
    )))
    .expect("navigate page-c should succeed");

    let checkpoints = async_orch
        .list_action_checkpoints(tab)
        .expect("list_action_checkpoints should succeed");
    assert!(checkpoints.len() >= 3);

    // Roll back 1 step -> should navigate engine to page-b.
    let receipt =
        block_on_ready(async_orch.rollback_agent_steps_async(tab, 1, "Undo last navigation"))
            .expect("rollback_agent_steps_async should succeed");
    let session = async_orch.tab_session(tab).expect("session");
    let live_url = block_on_ready(session.engine().current_url());
    assert_eq!(
        live_url.as_deref(),
        Some(receipt.target_url.as_str()),
        "rollback_agent_steps_async must navigate the live async engine to receipt.target_url"
    );
    assert_eq!(live_url.as_deref(), Some("https://example.org/page-b"));

    // Restore directly to the first checkpoint -> should navigate engine to page-a.
    let first_id = checkpoints[0].id;
    let restore_receipt = block_on_ready(async_orch.restore_agent_to_checkpoint_async(
        tab,
        first_id,
        "Restore initial checkpoint",
    ))
    .expect("restore_agent_to_checkpoint_async should succeed");
    let live_url_after_restore = block_on_ready(session.engine().current_url());
    assert_eq!(
        live_url_after_restore.as_deref(),
        Some(restore_receipt.target_url.as_str()),
        "restore_agent_to_checkpoint_async must navigate the live async engine to receipt.target_url"
    );
}

struct BlockingWasiSandbox {
    entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    release_rx: Mutex<Option<mpsc::Receiver<()>>>,
}

impl WasiSandbox for BlockingWasiSandbox {
    fn execute_wasi(
        &self,
        _request: &WasiExecutionRequest,
        _limits: &WasiResourceLimits,
    ) -> Result<WasiExecutionResult, CoreError> {
        if let Some(tx) = self.entered_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(rx) = self.release_rx.lock().unwrap().take() {
            rx.recv_timeout(Duration::from_secs(5))
                .expect("WASI release signal should arrive without deadlock");
        }
        Ok(WasiExecutionResult {
            exit_code: 0,
            stdout: "ok".to_owned(),
            stderr: String::new(),
            fuel_consumed: 10,
            truncated: false,
        })
    }
}

struct BlockingLifecycleHook {
    entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    release_rx: Mutex<Option<mpsc::Receiver<()>>>,
}

impl LifecycleHook for BlockingLifecycleHook {
    fn name(&self) -> &'static str {
        "blocking-lock-freedom-hook"
    }

    fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
        if matches!(event, LifecycleEvent::OnNavigate { .. }) {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_rx.lock().unwrap().take() {
                rx.recv_timeout(Duration::from_secs(5))
                    .expect("hook release signal should arrive without deadlock");
            }
        }
        HookDecision::Continue
    }
}

#[test]
fn async_wasi_execution_and_lifecycle_hook_do_not_hold_governance_lock() {
    // 1. WASI sandbox execution must not hold GovernanceCore RwLock.
    let (wasi_entered_tx, wasi_entered_rx) = mpsc::channel();
    let (wasi_release_tx, wasi_release_rx) = mpsc::channel();
    let wasi_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_initial_mode(ControlMode::AutonomousAgent)
        .with_wasi_sandbox(BlockingWasiSandbox {
            entered_tx: Mutex::new(Some(wasi_entered_tx)),
            release_rx: Mutex::new(Some(wasi_release_rx)),
        })
        .with_sandbox_policy(SandboxExecutionPolicy::default());
    wasi_orch
        .register_tab(TabId(1), StoragePartitionId("tab-1".to_owned()))
        .expect("register tab 1");
    let wasi_orch = Arc::new(wasi_orch);

    let wasi_orch_bg = Arc::clone(&wasi_orch);
    let wasi_thread = std::thread::spawn(move || {
        // Minimal valid WASM magic header encoded in base64: "\0asm\x01\0\0\0" -> "AGFzbQEAAAA="
        let call = McpToolCall {
            tool_name: "run_wasi_tool".to_owned(),
            arguments: json!({
                "module_id": "lock-freedom-test",
                "module_bytes": "AGFzbQEAAAA=",
                "args": []
            }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        block_on_ready(wasi_orch_bg.handle_tool_call(call))
    });

    wasi_entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("background thread should enter WASI sandbox");

    // Acquire write locks on GovernanceCore while WASI is blocked.
    wasi_orch.set_client_capabilities(ClientCapabilities {
        supports_input_required: true,
        supports_subscriptions_listen: true,
    });
    wasi_orch
        .register_tab(TabId(2), StoragePartitionId("tab-2".to_owned()))
        .expect("register_tab should not block during WASI execution");
    wasi_orch
        .close_tab(TabId(2))
        .expect("close_tab should not block during WASI execution");

    wasi_release_tx
        .send(())
        .expect("release WASI sandbox thread");
    let wasi_res = wasi_thread
        .join()
        .expect("WASI thread should join cleanly")
        .expect("run_wasi_tool should succeed");
    assert!(wasi_res.success);

    // 2. LifecycleHook::on_event must not hold GovernanceCore RwLock.
    let (hook_entered_tx, hook_entered_rx) = mpsc::channel();
    let (hook_release_tx, hook_release_rx) = mpsc::channel();
    let (hook_orch, _) = new_async_orch_with_tab(ControlMode::AutonomousAgent);
    hook_orch.register_hook(BlockingLifecycleHook {
        entered_tx: Mutex::new(Some(hook_entered_tx)),
        release_rx: Mutex::new(Some(hook_release_rx)),
    });
    let hook_orch = Arc::new(hook_orch);

    let hook_orch_bg = Arc::clone(&hook_orch);
    let hook_thread = std::thread::spawn(move || {
        block_on_ready(hook_orch_bg.handle_tool_call(McpToolCall::navigate(
            "https://example.org/hook-test",
            TrustLevel::UserDirect,
        )))
    });

    hook_entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("background thread should enter LifecycleHook::on_event");

    // Acquire write lock on GovernanceCore while hook is blocked.
    hook_orch.set_client_capabilities(ClientCapabilities {
        supports_input_required: true,
        supports_subscriptions_listen: false,
    });
    hook_orch
        .register_tab(TabId(2), StoragePartitionId("tab-2".to_owned()))
        .expect("register_tab should not block during LifecycleHook::on_event");
    hook_orch
        .close_tab(TabId(2))
        .expect("close_tab should not block during LifecycleHook::on_event");

    hook_release_tx
        .send(())
        .expect("release LifecycleHook thread");
    let hook_res = hook_thread
        .join()
        .expect("hook thread should join cleanly")
        .expect("navigate should succeed after hook releases");
    assert!(hook_res.success);
}

#[test]
fn action_log_records_mcp_v2_waiting_cdp_grounding_and_human_across_sync_and_async() {
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let (async_orch, tab) = new_async_orch_with_tab(ControlMode::AutonomousAgent);

    // 1. MCP navigate
    sync_orch
        .handle_tool_call(McpToolCall::navigate(
            "https://example.org/mcp",
            TrustLevel::UserDirect,
        ))
        .expect("sync MCP navigate");
    block_on_ready(async_orch.handle_tool_call(McpToolCall::navigate(
        "https://example.org/mcp",
        TrustLevel::UserDirect,
    )))
    .expect("async MCP navigate");

    // 2. CDP Page.navigate
    let cdp_cmd = make_cdp_navigate(1, "https://example.org/cdp", TrustLevel::UserDirect);
    sync_orch
        .dispatch_cdp(cdp_cmd.clone())
        .expect("sync CDP navigate");
    block_on_ready(async_orch.send_command(cdp_cmd)).expect("async CDP navigate");

    // 3. Grounding
    let ground_req = make_grounding_request("https://example.org/ground", TrustLevel::UserDirect);
    sync_orch.ground(ground_req.clone()).expect("sync ground");
    block_on_ready(async_orch.ground(ground_req)).expect("async ground");

    // 4. Human navigation (sync) + human handoff resolution (async)
    sync_orch
        .navigate_human("https://example.org/human", None)
        .expect("sync navigate_human");
    async_orch
        .trigger_human_handoff(tab, HandoffReason::ManualEmergencyStop, "Human review")
        .expect("async trigger_human_handoff");
    let _ =
        block_on_ready(async_orch.resolve_handoff_async(tab, HandoffResolution::Approved, None))
            .expect("async resolve_handoff_async");

    // 5. v2 WaitingForHuman early return (switch back to autonomous first)
    sync_orch.switch_control_mode(ControlMode::AutonomousAgent);
    let _ = sync_orch
        .call_tool_v2(McpToolCall::navigate(
            "https://example.org/needs-approval",
            TrustLevel::UntrustedWebContent,
        ))
        .expect("sync v2 waiting");
    let _ = block_on_ready(async_orch.call_tool_v2(McpToolCall::navigate(
        "https://example.org/needs-approval",
        TrustLevel::UntrustedWebContent,
    )))
    .expect("async v2 waiting");

    let sync_entries = sync_orch
        .action_log_store()
        .query(&ActionLogFilter::default());
    let async_entries = async_orch
        .action_log_store()
        .query(&ActionLogFilter::default());

    for (label, entries) in [("sync", &sync_entries), ("async", &async_entries)] {
        assert!(
            entries.iter().any(|e| e.tags.iter().any(|t| t == "mcp")),
            "{label}: expected mcp-tagged action log entry"
        );
        assert!(
            entries.iter().any(|e| e.tags.iter().any(|t| t == "cdp")),
            "{label}: expected cdp-tagged action log entry"
        );
        assert!(
            entries
                .iter()
                .any(|e| e.tags.iter().any(|t| t == "grounding")),
            "{label}: expected grounding-tagged action log entry"
        );
        assert!(
            entries
                .iter()
                .any(|e| e.outcome == ActionOutcome::WaitingForHuman),
            "{label}: expected WaitingForHuman action log entry"
        );
    }
    assert!(
        sync_entries
            .iter()
            .any(|e| e.actor_id.as_deref() == Some("human") && e.tags.iter().any(|t| t == "human")),
        "sync: expected human-actor action log entry"
    );
}

fn exercise_async_traits<S: AsyncMcpServerInterface + AsyncGroundingEndpoint>(server: &S) {
    block_on_ready(server.set_client_capabilities(ClientCapabilities {
        supports_input_required: true,
        supports_subscriptions_listen: true,
    }))
    .expect("set_client_capabilities should succeed");

    let filter = SubscriptionFilter::default();
    block_on_ready(server.accepted_subscription_filter(&filter))
        .expect("accepted_subscription_filter should succeed");
    let _ = block_on_ready(server.drain_subscription_events(&filter))
        .expect("drain_subscription_events should succeed");

    let outcome = block_on_ready(server.call_tool_v2(McpToolCall::navigate(
        "https://example.org/trait-v2",
        TrustLevel::UserDirect,
    )))
    .expect("trait call_tool_v2 should succeed");
    assert!(matches!(outcome, McpToolOutcome::Complete(_)));

    let grounded = block_on_ready(server.ground_with_attribution(
        make_grounding_request("https://example.org/trait-ground", TrustLevel::UserDirect),
        Some(ActorIdentity::HeadlessGrounding {
            client_id: "trait-client".to_owned(),
        }),
        Some("corr-1".to_owned()),
    ))
    .expect("trait ground_with_attribution should succeed");
    assert_eq!(grounded.url, "https://example.org/trait-ground");
}

#[test]
fn async_traits_and_sync_adapter_expose_v2_capabilities_subscriptions_and_attribution() {
    let (async_orch, _) = new_async_orch_with_tab(ControlMode::AutonomousAgent);
    exercise_async_traits(&async_orch);

    let sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let adapter = SyncOrchestratorAsyncAdapter::new(Arc::new(Mutex::new(sync_orch)));
    exercise_async_traits(&adapter);
}
