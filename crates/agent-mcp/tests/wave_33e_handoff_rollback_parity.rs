//! Wave 33E integration tests for unified sync/async handoff transitions, resume_handoff
//! correlation, active-tab human navigation commit, and bounded DOM/CookieJar rollback.

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use agent_mcp::rollback::MAX_RETAINED_ENGINE_SNAPSHOT_BYTES;
use agent_mcp::{
    ActionActor, ActionRollbackJournal, ActionSnapshot, AsyncMcpServerInterface,
    AsyncSharedStateOrchestrator, McpServerInterface, McpToolCall, McpToolOutcome,
    SharedStateOrchestrator, SubscriptionFilter,
};
use browser_core::{
    ActorIdentity, AgentConfig, ControlMode, HandoffReason, HandoffResolution, HandoffState,
    HookDecision, LifecycleEvent, LifecycleHook, StoragePartitionId, TabId, TrustLevel,
};
use serde_json::json;
use web_engine::net::{
    CookieJar, HttpFetchError, HttpFetcher, HttpMethod, HttpRequest, HttpResponse,
    HttpResponseMetadata,
};
use web_engine::{
    AsyncMockWebEngineFactory, AsyncWebEngineBackend, CompatibilityDiagnostic, EngineError,
    EngineStateSnapshot, MockWebEngine, PureRustWebEngine, SemanticGraph, SetOfMarkOverlay,
    SyncToAsyncEngine, WebEngineBackend, WebEngineFactory,
};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(fut);
    loop {
        if let Poll::Ready(val) = fut.as_mut().poll(&mut cx) {
            return val;
        }
        std::thread::yield_now();
    }
}

struct CountingHandoffHook {
    handoff_events: Arc<AtomicUsize>,
    all_events: Arc<AtomicUsize>,
}

impl LifecycleHook for CountingHandoffHook {
    fn name(&self) -> &str {
        "counting-handoff-hook"
    }

    fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
        self.all_events.fetch_add(1, Ordering::SeqCst);
        if matches!(event, LifecycleEvent::OnHandoff { .. }) {
            self.handoff_events.fetch_add(1, Ordering::SeqCst);
        }
        HookDecision::Continue
    }
}

/// Offline deterministic `HttpFetcher` with a real `CookieJar` so `PureRustWebEngine` tests
/// work without the `net` feature or external network access.
struct StaticHtmlCookieFetcher {
    jar: Arc<CookieJar>,
}

impl HttpFetcher for StaticHtmlCookieFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        let html = format!(
            "<html><head><title>Page {}</title></head><body><h1>{}</h1></body></html>",
            request.url, request.url
        );
        Ok(HttpResponse {
            metadata: HttpResponseMetadata::from_raw_headers(
                request.url.clone(),
                200,
                vec![(
                    "content-type".to_owned(),
                    "text/html; charset=utf-8".to_owned(),
                )],
            ),
            body: html.into_bytes(),
        })
    }

    fn cookie_jar(&self) -> Option<&Arc<CookieJar>> {
        Some(&self.jar)
    }
}

struct PureRustWithJarFactory {
    jar: Arc<CookieJar>,
}

impl WebEngineFactory for PureRustWithJarFactory {
    type Engine = SyncToAsyncEngine<PureRustWebEngine>;

    fn create_engine(&self, _tab_id: u64) -> Self::Engine {
        let fetcher = StaticHtmlCookieFetcher {
            jar: Arc::clone(&self.jar),
        };
        SyncToAsyncEngine::new(PureRustWebEngine::new().with_http_fetcher(Box::new(fetcher)))
    }
}

/// Minimal custom backend that intentionally leaves `capture_engine_state` and
/// `restore_engine_state` at their default no-op implementations to test fallback `navigate`.
#[derive(Default)]
struct FallbackNavigateOnlyEngine {
    url: String,
    navigations: Arc<Mutex<Vec<String>>>,
}

impl WebEngineBackend for FallbackNavigateOnlyEngine {
    fn navigate(&mut self, url: &str) -> Result<(), EngineError> {
        self.url = url.to_owned();
        self.navigations
            .lock()
            .expect("navigations lock")
            .push(url.to_owned());
        Ok(())
    }

    fn current_url(&self) -> &str {
        &self.url
    }

    fn extract_semantic_graph(&self) -> SemanticGraph {
        let mut graph = SemanticGraph::default();
        graph.url = self.url.clone();
        graph.title = format!("Page {}", self.url);
        graph
    }

    fn evaluate_script(&mut self, _script: &str) -> Result<String, EngineError> {
        Ok(String::new())
    }

    fn capture_set_of_mark(&self, viewport_width: u32, viewport_height: u32) -> SetOfMarkOverlay {
        SetOfMarkOverlay {
            viewport_width,
            viewport_height,
            items: Vec::new(),
        }
    }

    fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
        Vec::new()
    }
}

struct FallbackFactory {
    navigations: Arc<Mutex<Vec<String>>>,
}

impl WebEngineFactory for FallbackFactory {
    type Engine = SyncToAsyncEngine<FallbackNavigateOnlyEngine>;

    fn create_engine(&self, _tab_id: u64) -> Self::Engine {
        SyncToAsyncEngine::new(FallbackNavigateOnlyEngine {
            url: String::new(),
            navigations: Arc::clone(&self.navigations),
        })
    }
}

#[test]
fn sync_and_async_handoff_lifecycle_and_override_mode_parity() {
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::Collaborative);
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::default());
    let tab_id = TabId(1);
    async_orch
        .register_tab(tab_id, StoragePartitionId("default".to_owned()))
        .expect("register async tab 1");

    // 1. switch_control_mode parity
    sync_orch.switch_control_mode(ControlMode::HumanGui);
    async_orch
        .switch_control_mode(tab_id, ControlMode::HumanGui)
        .expect("async switch_control_mode");
    assert_eq!(
        sync_orch.handoff().state(),
        HandoffState::Active {
            mode: ControlMode::HumanGui
        }
    );
    assert_eq!(
        async_orch.tab_handoff_state(tab_id).expect("state"),
        HandoffState::Active {
            mode: ControlMode::HumanGui
        }
    );

    // 2. navigate_human parity
    sync_orch
        .navigate_human("https://human.example/dashboard", Some(tab_id))
        .expect("sync navigate_human");
    block_on(async_orch.navigate_human("https://human.example/dashboard", Some(tab_id)))
        .expect("async navigate_human");
    assert_eq!(
        sync_orch.engine().current_url(),
        "https://human.example/dashboard"
    );
    assert_eq!(
        block_on(
            async_orch
                .tab_session(tab_id)
                .expect("session")
                .engine()
                .current_url()
        )
        .as_deref(),
        Some("https://human.example/dashboard")
    );

    // 3. trigger handoff + resolve with override_mode parity
    sync_orch.trigger_human_handoff(tab_id, HandoffReason::UserRequested, "Review");
    async_orch
        .trigger_human_handoff(tab_id, HandoffReason::UserRequested, "Review")
        .expect("async trigger handoff");

    let sync_mode = sync_orch
        .resolve_handoff(
            HandoffResolution::Approved,
            Some(ControlMode::Collaborative),
        )
        .expect("sync resolve");
    let async_mode = block_on(async_orch.resolve_handoff_async(
        tab_id,
        HandoffResolution::Approved,
        Some(ControlMode::Collaborative),
    ))
    .expect("async resolve");
    assert_eq!(sync_mode, ControlMode::Collaborative);
    assert_eq!(async_mode, ControlMode::Collaborative);

    // 4. resume_from_human parity
    sync_orch.trigger_human_handoff(tab_id, HandoffReason::UserRequested, "Check");
    async_orch
        .trigger_human_handoff(tab_id, HandoffReason::UserRequested, "Check")
        .expect("async trigger 2");
    let sync_resumed = sync_orch
        .resume_from_human(Some(ControlMode::AutonomousAgent))
        .expect("sync resume");
    let async_resumed = async_orch
        .resume_from_human(tab_id, Some(ControlMode::AutonomousAgent))
        .expect("async resume");
    assert_eq!(sync_resumed, ControlMode::AutonomousAgent);
    assert_eq!(async_resumed, ControlMode::AutonomousAgent);
}

#[test]
fn async_handoff_and_emergency_stop_emit_once_pause_hooks_and_clear_tab_subscriptions() {
    let config = AgentConfig {
        hooks_enabled: true,
        ..AgentConfig::default()
    };
    let orch =
        AsyncSharedStateOrchestrator::with_config(AsyncMockWebEngineFactory::default(), config);
    let tab1 = TabId(1);
    let tab2 = TabId(2);
    orch.register_tab(tab1, StoragePartitionId("p1".to_owned()))
        .expect("open tab 1");
    orch.register_tab(tab2, StoragePartitionId("p2".to_owned()))
        .expect("open tab 2");

    let handoff_count = Arc::new(AtomicUsize::new(0));
    let all_count = Arc::new(AtomicUsize::new(0));
    orch.register_hook(CountingHandoffHook {
        handoff_events: Arc::clone(&handoff_count),
        all_events: Arc::clone(&all_count),
    });

    // Subscribe to both tabs and trigger navigations to enqueue subscription events.
    block_on(async {
        let _ = orch
            .subscribe_resource("browser://tabs/1/semantic_graph")
            .await
            .expect("sub tab1");
        let _ = orch
            .subscribe_resource("browser://tabs/2/semantic_graph")
            .await
            .expect("sub tab2");
        orch.handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://one.example/page" }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab1),
            actor: Some(ActorIdentity::Human),
            correlation_id: None,
        })
        .await
        .expect("nav tab1");
        orch.handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://two.example/page" }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab2),
            actor: Some(ActorIdentity::Human),
            correlation_id: None,
        })
        .await
        .expect("nav tab2");
    });

    // Trigger handoff on tab1 -> OnHandoff emitted once, hooks paused, tab1 events cleared, tab2 preserved.
    orch.set_active_tab(tab1).expect("active tab1");
    orch.trigger_human_handoff(tab1, HandoffReason::UserRequested, "Pause tab 1")
        .expect("trigger tab 1");
    assert_eq!(handoff_count.load(Ordering::SeqCst), 1);

    // Re-entrant trigger_human_handoff on already-waiting tab1 must NOT re-emit OnHandoff.
    orch.trigger_human_handoff(tab1, HandoffReason::UserRequested, "Second pause")
        .expect("re-entrant trigger");
    assert_eq!(
        handoff_count.load(Ordering::SeqCst),
        1,
        "OnHandoff must be emitted only when entering WaitingForHuman"
    );

    // Subscription events for tab1 were cleared; tab2 events remain.
    let drained = orch.drain_subscription_events(&SubscriptionFilter::default());
    assert!(
        drained.iter().all(|ev| ev.tab_id() != tab1),
        "tab1 subscription events must be cleared on handoff entry"
    );
    assert!(
        drained.iter().any(|ev| ev.tab_id() == tab2),
        "tab2 subscription events must not be wiped by tab1 handoff"
    );

    // Resolve tab1 handoff -> hooks unpause because no waiting tabs remain.
    orch.resolve_handoff(tab1, HandoffResolution::Approved, None)
        .expect("resolve tab1");
    // Fresh emergency_stop halts both active tabs (tab1 & tab2 -> +2 OnHandoff events).
    orch.emergency_stop();
    assert_eq!(handoff_count.load(Ordering::SeqCst), 3);
    // Calling emergency_stop again while all tabs are already waiting must NOT re-emit OnHandoff.
    orch.emergency_stop();
    assert_eq!(
        handoff_count.load(Ordering::SeqCst),
        3,
        "re-entrant emergency_stop must not re-emit OnHandoff"
    );
}

#[test]
fn async_handle_tool_call_resume_handoff_resolves_tab_from_handoff_id() {
    let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::default());
    let tab1 = TabId(1);
    let tab2 = TabId(2);
    orch.register_tab(tab1, StoragePartitionId("p1".to_owned()))
        .expect("tab1");
    orch.register_tab(tab2, StoragePartitionId("p2".to_owned()))
        .expect("tab2");
    orch.set_active_tab(tab1).expect("active tab1");

    // Trigger handoff on tab2 (non-active tab!) and capture its handoff_id.
    orch.trigger_human_handoff(tab2, HandoffReason::UserRequested, "Need login on tab 2")
        .expect("trigger tab2");
    let outcome = block_on(orch.call_tool_v2(McpToolCall {
        tool_name: "handoff_status".to_owned(),
        arguments: json!({}),
        trust: TrustLevel::UserDirect,
        tab_id: Some(tab2),
        actor: Some(ActorIdentity::Human),
        correlation_id: None,
    }))
    .expect("handoff_status");
    let (handoff_id, request_state) = match outcome {
        McpToolOutcome::InputRequired { ticket, .. }
        | McpToolOutcome::WaitingForHumanFallback { ticket } => {
            (ticket.handoff_id, ticket.request_state)
        }
        McpToolOutcome::Complete(resp) => (
            resp.payload["ticket"]["handoff_id"]
                .as_str()
                .expect("ticket.handoff_id")
                .to_owned(),
            resp.payload["ticket"]["request_state"]
                .as_str()
                .expect("ticket.request_state")
                .to_owned(),
        ),
    };

    // Resolve tab2 handoff, while active tab is STILL tab1.
    block_on(orch.resolve_handoff_async(tab2, HandoffResolution::Approved, None))
        .expect("resolve tab2");

    // Now put tab1 into WaitingForHuman so if handle_tool_call_inner wrongly checked active tab1,
    // resume_handoff for tab2's ticket would erroneously fail with HumanApprovalRequired!
    orch.trigger_human_handoff(tab1, HandoffReason::UserRequested, "Tab 1 waiting")
        .expect("trigger tab1");

    // Call handle_tool_call("resume_handoff") with tab_id: None -> must resolve tab2 via handoff_id!
    let resumed = block_on(orch.handle_tool_call(McpToolCall {
        tool_name: "resume_handoff".to_owned(),
        arguments: json!({
            "handoff_id": handoff_id,
            "request_state": request_state,
        }),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: Some(ActorIdentity::Human),
        correlation_id: None,
    }))
    .expect("resume_handoff must resolve target tab from handoff_id");
    assert!(resumed.success);
    assert_eq!(resumed.payload["tab_id"], json!(tab2.0));
}

#[test]
fn sync_resolve_handoff_commits_human_navigated_url_and_graph_on_active_tab() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://login.example/signin",
        "<html><head><title>Sign In</title></head><body><h1>Sign In</h1></body></html>",
    );
    let mut orch = SharedStateOrchestrator::new(engine, ControlMode::Collaborative);
    let tab1 = orch.active_tab_id();

    orch.trigger_human_handoff(tab1, HandoffReason::UserRequested, "Complete 2FA");
    let ticket = orch
        .active_handoff_ticket(tab1)
        .expect("active handoff ticket")
        .clone();

    // Human navigates the active engine directly to a brand new URL & DOM during handoff.
    orch.engine_mut().load_html(
        "https://login.example/authenticated-home",
        "<html><head><title>Authenticated Home</title></head><body><h1>Welcome Back</h1></body></html>",
    );

    orch.resolve_handoff(HandoffResolution::Approved, None)
        .expect("resolve handoff");

    // Active tab's committed URL and post-handoff semantic graph must reflect the new URL & DOM.
    let targets = orch.tab_targets_snapshot();
    assert_eq!(
        targets
            .iter()
            .find(|t| t.tab_id == tab1)
            .map(|t| t.url.as_str()),
        Some("https://login.example/authenticated-home")
    );
    let resume_resp = orch
        .handle_tool_call(McpToolCall {
            tool_name: "resume_handoff".to_owned(),
            arguments: json!({
                "handoff_id": ticket.handoff_id,
                "request_state": ticket.request_state,
            }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab1),
            actor: Some(ActorIdentity::Human),
            correlation_id: None,
        })
        .expect("resume_handoff");
    assert!(resume_resp.success);
    assert_eq!(
        resume_resp.payload["url"],
        json!("https://login.example/authenticated-home")
    );
    assert!(
        resume_resp.payload["total_changed_nodes"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "post-handoff semantic diff must capture human navigation to new URL and DOM: {:?}",
        resume_resp.payload
    );
}

#[test]
fn sync_and_async_rollback_restore_dom_and_cookie_jar_and_fallback_to_navigate() {
    // 1. Sync rollback on PureRustWebEngine with CookieJar
    let sync_jar = Arc::new(CookieJar::new());
    let sync_fetcher = StaticHtmlCookieFetcher {
        jar: Arc::clone(&sync_jar),
    };
    let mut sync_engine = PureRustWebEngine::new().with_http_fetcher(Box::new(sync_fetcher));
    sync_jar.store_from_response(
        "https://bank.example/account",
        &["session=before-agent-secret; Path=/"],
    );
    sync_engine.load_html(
        "https://bank.example/account",
        "<html><head><title>Account Home</title></head><body><h1>Account Home</h1></body></html>",
    );

    let mut sync_orch = SharedStateOrchestrator::new(sync_engine, ControlMode::Collaborative);
    let tab1 = sync_orch.active_tab_id();

    // Agent navigates to a different page; mutate cookie jar afterwards to simulate post-nav state.
    sync_orch
        .handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://bank.example/transfer" }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab1),
            actor: Some(ActorIdentity::Human),
            correlation_id: None,
        })
        .expect("agent nav");
    sync_jar.store_from_response(
        "https://bank.example/transfer",
        &["session=mutated-after-agent; Path=/"],
    );

    // Roll back 1 step -> DOM & CookieJar must revert to pre-navigation snapshot!
    let receipt = sync_orch
        .rollback_agent_steps(tab1, 1, "Undo accidental transfer navigation")
        .expect("sync rollback");
    assert_eq!(receipt.target_url, "https://bank.example/account");
    assert_eq!(
        sync_orch.engine().current_url(),
        "https://bank.example/account"
    );
    assert_eq!(
        sync_orch.engine().extract_semantic_graph().title,
        "Account Home"
    );
    assert_eq!(
        sync_jar
            .cookie_header_for_request("https://bank.example/account", HttpMethod::Get, false)
            .as_deref(),
        Some("session=before-agent-secret")
    );

    // 2. Async rollback on PureRustWebEngine with CookieJar
    let async_jar = Arc::new(CookieJar::new());
    let async_orch = AsyncSharedStateOrchestrator::new(PureRustWithJarFactory {
        jar: Arc::clone(&async_jar),
    });
    let atab = TabId(1);
    async_orch
        .register_tab(atab, StoragePartitionId("async-p1".to_owned()))
        .expect("open tab");
    block_on(async {
        async_jar.store_from_response("https://async.example/v1", &["tok=async-v1-secret; Path=/"]);
        async_orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://async.example/v1" }),
                trust: TrustLevel::UserDirect,
                tab_id: Some(atab),
                actor: Some(ActorIdentity::Human),
                correlation_id: None,
            })
            .await
            .expect("nav v1");
        async_orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://async.example/v2" }),
                trust: TrustLevel::UserDirect,
                tab_id: Some(atab),
                actor: Some(ActorIdentity::Human),
                correlation_id: None,
            })
            .await
            .expect("nav v2");
        async_jar.store_from_response(
            "https://async.example/v2",
            &["tok=async-v2-mutated; Path=/"],
        );

        let async_receipt = async_orch
            .rollback_agent_steps_async(atab, 1, "Revert async step")
            .await
            .expect("async rollback");
        assert_eq!(async_receipt.target_url, "https://async.example/v1");
        assert_eq!(
            async_jar
                .cookie_header_for_request("https://async.example/v1", HttpMethod::Get, false)
                .as_deref(),
            Some("tok=async-v1-secret")
        );
    });

    // 3. Fallback `engine.navigate` when backend leaves capture/restore at default no-ops
    let nav_log = Arc::new(Mutex::new(Vec::new()));
    let fallback_orch = AsyncSharedStateOrchestrator::new(FallbackFactory {
        navigations: Arc::clone(&nav_log),
    });
    let ftab = TabId(1);
    fallback_orch
        .register_tab(ftab, StoragePartitionId("fb-p1".to_owned()))
        .expect("ftab");
    block_on(async {
        fallback_orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://fallback.example/one" }),
                trust: TrustLevel::UserDirect,
                tab_id: Some(ftab),
                actor: Some(ActorIdentity::Human),
                correlation_id: None,
            })
            .await
            .expect("nav one");
        fallback_orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://fallback.example/two" }),
                trust: TrustLevel::UserDirect,
                tab_id: Some(ftab),
                actor: Some(ActorIdentity::Human),
                correlation_id: None,
            })
            .await
            .expect("nav two");
        let rec = fallback_orch
            .rollback_agent_steps_async(ftab, 1, "Fallback navigate")
            .await
            .expect("fallback rollback");
        assert_eq!(rec.target_url, "https://fallback.example/one");
    });
    let navs = nav_log.lock().expect("nav_log").clone();
    assert_eq!(
        navs.last().map(String::as_str),
        Some("https://fallback.example/one"),
        "fallback backend must invoke engine.navigate on rollback"
    );
}

#[test]
fn action_snapshot_redacts_debug_and_journal_enforces_retained_snapshot_byte_cap() {
    let jar = CookieJar::new();
    jar.store_from_response(
        "https://secret.example/",
        &["auth=super-secret-cookie-value; Path=/"],
    );
    let engine_snap = EngineStateSnapshot::bounded(
        "https://user:rawpass@secret.example/page?api_key=rawkey123".to_owned(),
        SemanticGraph::default(),
        Some("<html><body>ok</body></html>".to_owned()),
        (0.0, 0.0, 1.0),
        Some(jar.snapshot()),
    );

    let action_snap = ActionSnapshot::minimal(
        "https://user:rawpass@secret.example/page?api_key=rawkey123",
        "https://secret.example",
        0,
        0,
    )
    .with_engine_state(Some(engine_snap));

    let debug_str = format!("{action_snap:?}");
    assert!(!debug_str.contains("rawpass"));
    assert!(!debug_str.contains("rawkey123"));
    assert!(!debug_str.contains("super-secret-cookie-value"));

    // Verify per-tab retained engine-snapshot byte cap evicts oldest payloads cleanly.
    let mut journal = ActionRollbackJournal::new();
    let tab = TabId(7);
    // Each payload is ~250 KiB -> 20 checkpoints = ~5 MiB > 4 MiB cap.
    let big_html = "x".repeat(250 * 1024);
    for i in 0..20 {
        let url = format!("https://cap.example/{i}");
        let snap = EngineStateSnapshot::bounded(
            url.clone(),
            SemanticGraph::default(),
            Some(big_html.clone()),
            (0.0, 0.0, 1.0),
            None,
        );
        let action =
            ActionSnapshot::minimal(url.clone(), "https://cap.example", i as u64, i as u64)
                .with_engine_state(Some(snap));
        journal.record_checkpoint(
            tab,
            ActionActor::AiAgent,
            format!("step {i}"),
            url,
            i as u64,
            action,
        );
    }

    let retained_bytes: usize = journal
        .peek_history(tab)
        .iter()
        .filter_map(|cp| cp.pre_action_snapshot.engine_state.as_deref())
        .map(EngineStateSnapshot::estimated_bytes)
        .sum();
    assert!(
        retained_bytes <= MAX_RETAINED_ENGINE_SNAPSHOT_BYTES,
        "retained engine snapshot bytes ({retained_bytes}) must not exceed {MAX_RETAINED_ENGINE_SNAPSHOT_BYTES}"
    );
    assert!(
        journal
            .latest_checkpoint(tab)
            .and_then(|cp| cp.pre_action_snapshot.engine_state.as_ref())
            .is_some(),
        "newest checkpoint should keep its engine state snapshot"
    );
}
