//! Sync/async parity integration test suite for Wave 21E:
//! - Unified pausable `InMemoryHookBus` inside `GovernanceCore`
//! - Double `emergency_stop()` (`OnHandoff` once, hook pause, subscription queue clear) + `emergency_stop_tab`
//! - `resolve_handoff` with `Option<ControlMode>` -> `Result<ControlMode, AgentError>` & hook unpause
//! - `navigate_human`, `switch_control_mode`, `resume_from_human`
//! - `download`, `run_wasi_tool`, and single-dispatch `OnCircuitBreakerTrip`
//! - Policy constructors & accessors (`with_policies`, `with_policies_and_config`, `skill_registry`,
//!   `taint_firewall`, `navigation_policy`, `hook_bus`, `audit_sink_arc`)

#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, AsyncCdpBridge, AsyncGroundingEndpoint, AsyncMcpServerInterface,
    AsyncSharedStateOrchestrator, CdpBridge, CdpCommand, GroundingEndpoint, GroundingRequest,
    McpServerInterface, McpToolCall, SharedStateOrchestrator, SubscriptionFilter,
};
use browser_core::{
    ActionSensitivity, AgentConfig, ControlMode, DefaultTaintFirewall, HandoffReason,
    HandoffResolution, HandoffState, HookDecision, InMemoryAuditSink, LifecycleEvent,
    LifecycleHook, NavigationPolicy, SkillRegistry, StoragePartitionId, TabId, TaintDecision,
    TrustLevel,
};
use serde_json::json;
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn block_on_ready<F: Future + Unpin>(mut fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Pin::new(&mut fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected mock future to resolve immediately"),
    }
}

struct EventRecorderHook {
    events: Arc<Mutex<Vec<String>>>,
}

impl EventRecorderHook {
    fn new(events: Arc<Mutex<Vec<String>>>) -> Self {
        Self { events }
    }
}

impl LifecycleHook for EventRecorderHook {
    fn name(&self) -> &'static str {
        "wave21e-event-recorder"
    }

    fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
        let label = match event {
            LifecycleEvent::OnNavigate { url, .. } => format!("OnNavigate:{url}"),
            LifecycleEvent::OnDomReady { url, .. } => format!("OnDomReady:{url}"),
            LifecycleEvent::OnDownload { url, .. } => format!("OnDownload:{url}"),
            LifecycleEvent::OnHandoff { tab_id, reason, .. } => {
                format!("OnHandoff:{}:{reason:?}", tab_id.0)
            }
            LifecycleEvent::OnCircuitBreakerTrip {
                tab_id,
                consecutive_repeats,
                ..
            } => format!("OnCircuitBreakerTrip:{}:{consecutive_repeats}", tab_id.0),
            LifecycleEvent::On4ChannelNormalized { .. } => "On4ChannelNormalized".to_owned(),
            LifecycleEvent::OnSensitiveAction { action, .. } => {
                format!("OnSensitiveAction:{action}")
            }
        };
        self.events.lock().unwrap().push(label);
        HookDecision::Continue
    }
}

fn new_async_with_tab(tab_id: TabId) -> AsyncSharedStateOrchestrator<AsyncMockWebEngineFactory> {
    let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    orch.register_tab(tab_id, StoragePartitionId(format!("p-{}", tab_id.0)))
        .expect("tab should register");
    orch
}

#[test]
fn set_paused_suppresses_hooks_on_both_sync_and_async_orchestrators() {
    let sync_events = Arc::new(Mutex::new(Vec::new()));
    let async_events = Arc::new(Mutex::new(Vec::new()));

    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    sync_orch.register_hook(EventRecorderHook::new(Arc::clone(&sync_events)));

    let async_orch = new_async_with_tab(TabId(1));
    async_orch.register_hook(EventRecorderHook::new(Arc::clone(&async_events)));

    // Pause both via the shared GovernanceCore::hook_bus handle.
    sync_orch.hook_bus().set_paused(true);
    async_orch.hook_bus().set_paused(true);
    assert!(sync_orch.hook_bus().is_paused());
    assert!(async_orch.hook_bus().is_paused());

    let nav_paused = McpToolCall::navigate("https://example.org/paused", TrustLevel::UserDirect)
        .with_tab_id(TabId(1));
    sync_orch
        .handle_tool_call(nav_paused.clone())
        .expect("sync nav while hook_bus paused");
    block_on_ready(async_orch.handle_tool_call(nav_paused))
        .expect("async nav while hook_bus paused");

    assert!(
        sync_events.lock().unwrap().is_empty(),
        "sync hook_bus.set_paused(true) must suppress all hooks"
    );
    assert!(
        async_events.lock().unwrap().is_empty(),
        "async hook_bus.set_paused(true) must suppress all hooks"
    );

    // Unpause both -> hooks resume firing identically.
    sync_orch.hook_bus().set_paused(false);
    async_orch.hook_bus().set_paused(false);
    assert!(!sync_orch.hook_bus().is_paused());
    assert!(!async_orch.hook_bus().is_paused());

    let nav_resumed = McpToolCall::navigate("https://example.org/resumed", TrustLevel::UserDirect)
        .with_tab_id(TabId(1));
    sync_orch
        .handle_tool_call(nav_resumed.clone())
        .expect("sync nav after unpause");
    block_on_ready(async_orch.handle_tool_call(nav_resumed)).expect("async nav after unpause");

    assert_eq!(*sync_events.lock().unwrap(), *async_events.lock().unwrap());
    assert_eq!(
        *sync_events.lock().unwrap(),
        vec![
            "OnNavigate:https://example.org/resumed",
            "OnDomReady:https://example.org/resumed",
        ]
    );
}

#[test]
fn double_emergency_stop_emits_on_handoff_once_pauses_hooks_and_clears_subscriptions() {
    let sync_events = Arc::new(Mutex::new(Vec::new()));
    let async_events = Arc::new(Mutex::new(Vec::new()));

    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    sync_orch.register_hook(EventRecorderHook::new(Arc::clone(&sync_events)));

    let async_orch = new_async_with_tab(TabId(1));
    async_orch.register_hook(EventRecorderHook::new(Arc::clone(&async_events)));

    // Enqueue a subscription event on both orchestrators by subscribing & navigating.
    let sub_uri = "browser://tabs/1/semantic-graph";
    sync_orch
        .subscribe_resource(sub_uri)
        .expect("sync subscribe");
    block_on_ready(async_orch.subscribe_resource(sub_uri)).expect("async subscribe");

    let nav = McpToolCall::navigate("https://example.org/before-stop", TrustLevel::UserDirect)
        .with_tab_id(TabId(1));
    sync_orch.handle_tool_call(nav.clone()).expect("sync nav");
    block_on_ready(async_orch.handle_tool_call(nav)).expect("async nav");

    sync_events.lock().unwrap().clear();
    async_events.lock().unwrap().clear();

    // Call emergency_stop twice in a row on both orchestrators.
    sync_orch.emergency_stop();
    sync_orch.emergency_stop();
    async_orch.emergency_stop();
    async_orch.emergency_stop();

    assert!(sync_orch.hook_bus().is_paused());
    assert!(async_orch.hook_bus().is_paused());
    assert_eq!(*sync_events.lock().unwrap(), *async_events.lock().unwrap());
    assert_eq!(
        *sync_events.lock().unwrap(),
        vec!["OnHandoff:1:ManualEmergencyStop"],
        "double emergency_stop must emit OnHandoff exactly once"
    );

    // Resolving restores hook dispatch; queued pre-stop subscription events were cleared
    // (only the post-resolve HandoffResumed wakeup event may exist, not ResourceUpdated).
    let sync_mode = sync_orch
        .resolve_handoff(HandoffResolution::Approved, None)
        .expect("sync resolve");
    let async_mode = async_orch
        .resolve_handoff(TabId(1), HandoffResolution::Approved, None)
        .expect("async resolve");
    assert_eq!(sync_mode, ControlMode::AutonomousAgent);
    assert_eq!(async_mode, ControlMode::AutonomousAgent);
    assert!(!sync_orch.hook_bus().is_paused());
    assert!(!async_orch.hook_bus().is_paused());

    let filter = SubscriptionFilter::default();
    let sync_drained = sync_orch.drain_subscription_events(&filter);
    let async_drained = async_orch.drain_subscription_events(&filter);
    assert!(
        sync_drained.iter().all(|e| !matches!(
            e,
            agent_mcp::SubscriptionEvent::SemanticDiffAvailable { .. }
        )),
        "emergency_stop must clear queued SemanticDiffAvailable events on sync"
    );
    assert!(
        async_drained.iter().all(|e| !matches!(
            e,
            agent_mcp::SubscriptionEvent::SemanticDiffAvailable { .. }
        )),
        "emergency_stop must clear queued SemanticDiffAvailable events on async"
    );
}

#[test]
fn emergency_stop_halts_all_tabs_while_emergency_stop_tab_isolates_one_tab() {
    let async_events = Arc::new(Mutex::new(Vec::new()));
    let orch = new_async_with_tab(TabId(1));
    orch.register_tab(TabId(2), StoragePartitionId("p-2".to_owned()))
        .expect("tab 2 registers");
    orch.register_hook(EventRecorderHook::new(Arc::clone(&async_events)));

    // Single-tab isolation: stopping Tab 2 leaves Tab 1 active and hook bus unpaused.
    orch.emergency_stop_tab(TabId(2));
    assert!(matches!(
        orch.tab_handoff_state(TabId(2)).unwrap(),
        HandoffState::WaitingForHuman {
            reason: HandoffReason::ManualEmergencyStop,
            ..
        }
    ));
    assert!(matches!(
        orch.tab_handoff_state(TabId(1)).unwrap(),
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent
        }
    ));
    assert!(!orch.hook_bus().is_paused());

    // Resolve Tab 2, then trigger global emergency_stop -> both tabs halt and hooks pause.
    let mode2 = orch
        .resolve_handoff(TabId(2), HandoffResolution::Approved, None)
        .expect("resolve tab 2");
    assert_eq!(mode2, ControlMode::AutonomousAgent);

    async_events.lock().unwrap().clear();
    orch.emergency_stop();
    orch.emergency_stop();
    assert!(matches!(
        orch.tab_handoff_state(TabId(1)).unwrap(),
        HandoffState::WaitingForHuman { .. }
    ));
    assert!(matches!(
        orch.tab_handoff_state(TabId(2)).unwrap(),
        HandoffState::WaitingForHuman { .. }
    ));
    assert!(orch.hook_bus().is_paused());
    assert_eq!(
        *async_events.lock().unwrap(),
        vec![
            "OnHandoff:1:ManualEmergencyStop",
            "OnHandoff:2:ManualEmergencyStop",
        ]
    );

    // Resolving only Tab 1 keeps hook_bus paused because Tab 2 is still waiting.
    orch.resolve_handoff(TabId(1), HandoffResolution::Approved, None)
        .expect("resolve tab 1");
    assert!(orch.hook_bus().is_paused());

    // Resolving Tab 2 unpauses hook_bus.
    orch.resolve_handoff(TabId(2), HandoffResolution::Approved, None)
        .expect("resolve tab 2");
    assert!(!orch.hook_bus().is_paused());
}

#[test]
fn resolve_handoff_override_mode_and_resume_from_human_parity() {
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let async_orch = new_async_with_tab(TabId(1));

    // Denied with None -> fail-closed to HumanGui.
    sync_orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "solve captcha");
    async_orch
        .trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "solve captcha")
        .unwrap();

    let sync_denied = sync_orch
        .resolve_handoff(
            HandoffResolution::Denied {
                reason: Some("declined".to_owned()),
            },
            None,
        )
        .unwrap();
    let async_denied = async_orch
        .resolve_handoff(
            TabId(1),
            HandoffResolution::Denied {
                reason: Some("declined".to_owned()),
            },
            None,
        )
        .unwrap();
    assert_eq!(sync_denied, ControlMode::HumanGui);
    assert_eq!(async_denied, ControlMode::HumanGui);

    // Approved with explicit override_mode -> transitions to requested mode.
    sync_orch.trigger_human_handoff(TabId(1), HandoffReason::UserRequested, "confirm");
    async_orch
        .trigger_human_handoff(TabId(1), HandoffReason::UserRequested, "confirm")
        .unwrap();

    let sync_override = sync_orch
        .resume_from_human(Some(ControlMode::AutonomousAgent))
        .unwrap();
    let async_override = async_orch
        .resume_from_human(TabId(1), Some(ControlMode::AutonomousAgent))
        .unwrap();
    assert_eq!(sync_override, ControlMode::AutonomousAgent);
    assert_eq!(async_override, ControlMode::AutonomousAgent);
}

#[test]
fn navigate_human_and_switch_control_mode_parity() {
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let async_orch = new_async_with_tab(TabId(1));

    // switch_control_mode switches active mode cleanly.
    sync_orch.switch_control_mode(ControlMode::HumanGui);
    async_orch
        .switch_control_mode(TabId(1), ControlMode::HumanGui)
        .unwrap();
    assert_eq!(
        sync_orch.handoff().state(),
        HandoffState::Active {
            mode: ControlMode::HumanGui
        }
    );
    assert_eq!(
        async_orch.tab_handoff_state(TabId(1)).unwrap(),
        HandoffState::Active {
            mode: ControlMode::HumanGui
        }
    );

    // navigate_human validates URL policy (rejects javascript: scheme) and navigates valid URLs.
    let sync_bad = sync_orch
        .navigate_human("javascript:alert(1)", Some(TabId(1)))
        .expect_err("sync navigate_human must block javascript:");
    let async_bad =
        block_on_ready(async_orch.navigate_human("javascript:alert(1)", Some(TabId(1))))
            .expect_err("async navigate_human must block javascript:");
    assert!(matches!(sync_bad, AgentError::NavigationBlocked(_)));
    assert!(matches!(async_bad, AgentError::NavigationBlocked(_)));

    let sync_url = sync_orch
        .navigate_human("https://example.org/human", Some(TabId(1)))
        .expect("sync navigate_human");
    let async_url =
        block_on_ready(async_orch.navigate_human("https://example.org/human", Some(TabId(1))))
            .expect("async navigate_human");
    assert_eq!(sync_url, async_url);
    assert_eq!(sync_url, "https://example.org/human");

    // Security invariant: switch_control_mode must NEVER bypass WaitingForHuman.
    sync_orch.trigger_human_handoff(TabId(1), HandoffReason::UserRequested, "wait");
    async_orch
        .trigger_human_handoff(TabId(1), HandoffReason::UserRequested, "wait")
        .unwrap();

    sync_orch.switch_control_mode(ControlMode::AutonomousAgent);
    async_orch
        .switch_control_mode(TabId(1), ControlMode::AutonomousAgent)
        .unwrap();
    assert!(matches!(
        sync_orch.handoff().state(),
        HandoffState::WaitingForHuman { .. }
    ));
    assert!(matches!(
        async_orch.tab_handoff_state(TabId(1)).unwrap(),
        HandoffState::WaitingForHuman { .. }
    ));
}

#[test]
fn download_and_run_wasi_tool_parity_via_governance_core() {
    let sync_events = Arc::new(Mutex::new(Vec::new()));
    let async_events = Arc::new(Mutex::new(Vec::new()));

    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    sync_orch.register_hook(EventRecorderHook::new(Arc::clone(&sync_events)));

    let async_orch = new_async_with_tab(TabId(1));
    async_orch.register_hook(EventRecorderHook::new(Arc::clone(&async_events)));

    let download_call = McpToolCall {
        tool_name: "download".to_owned(),
        arguments: json!({
            "url": "https://example.org/report.pdf",
            "filename": "report.pdf",
        }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    };
    let sync_dl = sync_orch
        .handle_tool_call(download_call.clone())
        .expect("sync download");
    let async_dl =
        block_on_ready(async_orch.handle_tool_call(download_call)).expect("async download");
    assert_eq!(sync_dl.payload, async_dl.payload);
    assert_eq!(*sync_events.lock().unwrap(), *async_events.lock().unwrap());
    assert_eq!(
        *sync_events.lock().unwrap(),
        vec!["OnDownload:https://example.org/report.pdf"]
    );

    let wasi_call = McpToolCall {
        tool_name: "run_wasi_tool".to_owned(),
        arguments: json!({
            "module_id": "markdown_formatter",
            "args": ["--format"],
        }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    };
    let sync_wasi = sync_orch
        .handle_tool_call(wasi_call.clone())
        .expect("sync run_wasi_tool");
    let async_wasi =
        block_on_ready(async_orch.handle_tool_call(wasi_call)).expect("async run_wasi_tool");
    assert_eq!(sync_wasi.success, async_wasi.success);
    assert_eq!(sync_wasi.payload, async_wasi.payload);
}

#[test]
fn on_circuit_breaker_trip_dispatches_exactly_once_across_all_paths() {
    let cfg = AgentConfig {
        circuit_breaker_max_repeats: 2,
        ..AgentConfig::default()
    };

    let sync_events = Arc::new(Mutex::new(Vec::new()));
    let async_events = Arc::new(Mutex::new(Vec::new()));

    let mut sync_orch = SharedStateOrchestrator::with_config(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
        cfg.clone(),
    );
    sync_orch.register_hook(EventRecorderHook::new(Arc::clone(&sync_events)));

    let async_orch =
        AsyncSharedStateOrchestrator::with_config(AsyncMockWebEngineFactory::new(), cfg);
    async_orch
        .register_tab(TabId(1), StoragePartitionId("p-1".to_owned()))
        .unwrap();
    async_orch.register_hook(EventRecorderHook::new(Arc::clone(&async_events)));

    let count_trips = |events: &Arc<Mutex<Vec<String>>>| -> usize {
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("OnCircuitBreakerTrip:"))
            .count()
    };

    // 1. noop_probe trips on repeat threshold -> exactly 1 OnCircuitBreakerTrip.
    // Sync seeds Tab 1 with initial_graph so 2nd probe trips; async starts blank so 3rd probe trips.
    let probe = McpToolCall {
        tool_name: "noop_probe".to_owned(),
        arguments: json!({}),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    };
    let _ = sync_orch.handle_tool_call(probe.clone());
    let sync_err = sync_orch.handle_tool_call(probe.clone()).unwrap_err();
    let _ = block_on_ready(async_orch.handle_tool_call(probe.clone()));
    let _ = block_on_ready(async_orch.handle_tool_call(probe.clone()));
    let async_err = block_on_ready(async_orch.handle_tool_call(probe)).unwrap_err();
    assert_eq!(sync_err, AgentError::CircuitBreakerTripped);
    assert_eq!(async_err, AgentError::CircuitBreakerTripped);
    assert_eq!(count_trips(&sync_events), 1);
    assert_eq!(count_trips(&async_events), 1);

    // Reset handoff and test CDP Page.navigate trip -> exactly 1 more OnCircuitBreakerTrip.
    sync_orch.resume_from_human(None).unwrap();
    async_orch.resume_from_human(TabId(1), None).unwrap();
    sync_events.lock().unwrap().clear();
    async_events.lock().unwrap().clear();

    let cdp_nav = CdpCommand {
        id: 1,
        method: "Page.navigate".to_owned(),
        params: json!({ "url": "https://same.example.org/page" }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    };
    let _ = sync_orch.dispatch_cdp(cdp_nav.clone());
    let _ = sync_orch.dispatch_cdp(cdp_nav.clone());
    let sync_cdp_err = sync_orch.dispatch_cdp(cdp_nav.clone()).unwrap_err();
    let _ = block_on_ready(async_orch.send_command(cdp_nav.clone()));
    let _ = block_on_ready(async_orch.send_command(cdp_nav.clone()));
    let async_cdp_err = block_on_ready(async_orch.send_command(cdp_nav)).unwrap_err();
    assert_eq!(sync_cdp_err, AgentError::CircuitBreakerTripped);
    assert_eq!(async_cdp_err, AgentError::CircuitBreakerTripped);
    assert_eq!(count_trips(&sync_events), 1);
    assert_eq!(count_trips(&async_events), 1);

    // Reset handoff and test ground() trip -> exactly 1 more OnCircuitBreakerTrip.
    sync_orch.resume_from_human(None).unwrap();
    async_orch.resume_from_human(TabId(1), None).unwrap();
    sync_events.lock().unwrap().clear();
    async_events.lock().unwrap().clear();

    let ground_req = GroundingRequest {
        url: "https://ground.example.org/static".to_owned(),
        include_set_of_mark: false,
        viewport_width: 800,
        viewport_height: 600,
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        channel_selection: None,
        include_full_bundle: false,
    };
    let _ = sync_orch.ground(ground_req.clone());
    let _ = sync_orch.ground(ground_req.clone());
    let sync_g_err = sync_orch.ground(ground_req.clone()).unwrap_err();
    let _ = block_on_ready(async_orch.ground(ground_req.clone()));
    let _ = block_on_ready(async_orch.ground(ground_req.clone()));
    let async_g_err = block_on_ready(async_orch.ground(ground_req)).unwrap_err();
    assert_eq!(sync_g_err, AgentError::CircuitBreakerTripped);
    assert_eq!(async_g_err, AgentError::CircuitBreakerTripped);
    assert_eq!(count_trips(&sync_events), 1);
    assert_eq!(count_trips(&async_events), 1);
}

#[test]
fn policy_constructors_and_accessors_parity() {
    let nav_policy = NavigationPolicy::default();
    let cfg = AgentConfig {
        hooks_enabled: true,
        skills_enabled: true,
        ..AgentConfig::default()
    };

    let sync_orch = SharedStateOrchestrator::with_policies(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
        DefaultTaintFirewall::new(true),
        nav_policy.clone(),
    );
    let async_orch = AsyncSharedStateOrchestrator::with_policies(
        AsyncMockWebEngineFactory::new(),
        DefaultTaintFirewall::new(true),
        nav_policy.clone(),
    );
    assert_eq!(
        *sync_orch.navigation_policy(),
        async_orch.navigation_policy()
    );
    assert_eq!(
        sync_orch.skill_registry().list().len(),
        async_orch.skill_registry().list().len()
    );
    assert_eq!(
        sync_orch.taint_firewall().evaluate(
            TrustLevel::UntrustedWebContent,
            ActionSensitivity::CredentialAccess
        ),
        async_orch.taint_firewall().evaluate(
            TrustLevel::UntrustedWebContent,
            ActionSensitivity::CredentialAccess
        )
    );
    assert!(matches!(
        async_orch.taint_firewall().evaluate(
            TrustLevel::UntrustedWebContent,
            ActionSensitivity::CredentialAccess
        ),
        TaintDecision::Deny { .. }
    ));

    let shared_sink = Arc::new(InMemoryAuditSink::new());
    let async_with_cfg = AsyncSharedStateOrchestrator::with_policies_and_config(
        AsyncMockWebEngineFactory::new(),
        DefaultTaintFirewall::new(true),
        nav_policy,
        cfg,
    )
    .with_audit_sink_arc(shared_sink);
    async_with_cfg
        .register_tab(TabId(1), StoragePartitionId("p-1".to_owned()))
        .unwrap();
    async_with_cfg.emergency_stop();
    assert!(
        !async_with_cfg.audit_sink_arc().snapshot().is_empty(),
        "audit_sink_arc must expose live recorded audit entries"
    );
}
