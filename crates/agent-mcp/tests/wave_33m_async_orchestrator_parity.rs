use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use agent_mcp::async_orchestrator::RuntimeSettingsSync;
use agent_mcp::{AgentError, AsyncMcpServerInterface, AsyncSharedStateOrchestrator, McpToolCall};
use browser_core::{
    ActionActorSegment, ActionLogFilter, ActionOutcome, ActorIdentity, AuditEventKind,
    AuditOutcome, ControlMode, CoreError, DeviceFormFactor, HandoffReason, HandoffResolution,
    HandoffState, HookDecision, InMemoryAuditSink, LifecycleEvent, LifecycleHook,
    SandboxExecutionPolicy, SkillRegistry, StoragePartitionId, TabId, TerminalApprovalToken,
    TerminalBackend, TerminalCommandRequest, TerminalCommandResult, TrustLevel,
};
use web_engine::{
    AsyncMockWebEngineFactory, AsyncPureRustWebEngineFactory, DomDocument, EngineError,
    FetchedPageMetadata, FetchedSubresourceBundle, HttpResponseMetadata, PreferredColorScheme,
    PreferredContrast, PreferredReducedMotion, PreparedDocument, WebEngineBackend,
};

fn block_on_ready<F: std::future::Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("expected future to resolve immediately"),
    }
}

fn sample_prepared_document(final_url: &str, html: &str) -> PreparedDocument {
    PreparedDocument {
        dom: DomDocument::parse_html_uncomputed(html),
        page_metadata: FetchedPageMetadata {
            response: HttpResponseMetadata {
                final_url: final_url.to_owned(),
                status_code: 200,
                content_type: Some("text/html; charset=utf-8".to_owned()),
                content_language: None,
                x_robots_tag: None,
                tdm_reservation: None,
                tdm_policy: None,
                headers: BTreeMap::new(),
                raw_headers: Vec::new(),
            },
            robots_txt: None,
        },
        subresources: FetchedSubresourceBundle::default(),
    }
}

struct BlockingHook;

impl LifecycleHook for BlockingHook {
    fn name(&self) -> &'static str {
        "wave33m-blocking-hook"
    }

    fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
        if matches!(event, LifecycleEvent::OnNavigate { .. }) {
            HookDecision::Block {
                reason: "blocked by hook_bus_mut test".to_owned(),
            }
        } else {
            HookDecision::Continue
        }
    }
}

struct LabeledTerminalBackend {
    label: &'static str,
}

impl TerminalBackend for LabeledTerminalBackend {
    fn execute_command(
        &self,
        _tab_id: TabId,
        _request: &TerminalCommandRequest,
        _approval: TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        Ok(TerminalCommandResult {
            exit_code: 0,
            stdout: self.label.to_owned(),
            stderr: String::new(),
            truncated: false,
        })
    }
}

#[test]
fn session_id_arc_shares_rotations_across_attached_handles() {
    let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_session_id("sess-initial");
    let shared_cell = orch.session_id_arc();
    assert_eq!(
        shared_cell
            .read()
            .expect("session_id lock should not be poisoned")
            .as_deref(),
        Some("sess-initial")
    );

    orch.set_session_id(Some("sess-rotated".to_owned()));
    assert_eq!(
        shared_cell
            .read()
            .expect("session_id lock should not be poisoned")
            .as_deref(),
        Some("sess-rotated")
    );

    orch.set_session_id(None);
    assert!(
        shared_cell
            .read()
            .expect("session_id lock should not be poisoned")
            .is_none()
    );
}

#[test]
fn runtime_settings_sync_hook_registers_notifies_and_clears() {
    let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    let observed = Arc::new(Mutex::new(Vec::<RuntimeSettingsSync>::new()));
    let observed_clone = Arc::clone(&observed);

    orch.set_runtime_settings_sync_hook(Some(Arc::new(move |settings: &RuntimeSettingsSync| {
        observed_clone
            .lock()
            .expect("observed lock should not be poisoned")
            .push(*settings);
    })));

    let snapshot = RuntimeSettingsSync {
        strict_taint_firewall: true,
        device_form_factor: DeviceFormFactor::Desktop,
        sandbox_policy: SandboxExecutionPolicy::default(),
        adblock_enabled: true,
        viewport_width: 1440,
        viewport_height: 900,
        scale_factor: 2.0,
        font_scale: 1.25,
        color_scheme: PreferredColorScheme::Dark,
        contrast: PreferredContrast::More,
        reduced_motion: PreferredReducedMotion::Reduce,
    };
    orch.notify_runtime_settings_sync(&snapshot);
    assert_eq!(
        observed
            .lock()
            .expect("observed lock should not be poisoned")
            .as_slice(),
        &[snapshot]
    );

    orch.set_runtime_settings_sync_hook(None);
    orch.notify_runtime_settings_sync(&snapshot);
    assert_eq!(
        observed
            .lock()
            .expect("observed lock should not be poisoned")
            .len(),
        1
    );
}

#[test]
fn terminal_backend_arc_reflects_builder_and_runtime_updates() {
    let first: Arc<dyn TerminalBackend> = Arc::new(LabeledTerminalBackend { label: "first" });
    let second: Arc<dyn TerminalBackend> = Arc::new(LabeledTerminalBackend { label: "second" });

    let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_terminal_backend_arc(Arc::clone(&first));
    assert!(Arc::ptr_eq(&orch.terminal_backend_arc(), &first));

    orch.set_terminal_backend_arc(Arc::clone(&second));
    assert!(Arc::ptr_eq(&orch.terminal_backend_arc(), &second));
}

#[test]
fn hook_bus_mut_and_skill_registry_mut_apply_live_governance_mutations() {
    let mut orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_skills_enabled(true);
    let tab_id = TabId(1);
    orch.register_tab(tab_id, StoragePartitionId("session:tab-1".to_owned()))
        .expect("tab 1 should register");

    orch.hook_bus_mut().register(BlockingHook);
    let nav_err = block_on_ready(orch.handle_tool_call(
        McpToolCall::navigate("https://example.org", TrustLevel::UserDirect).with_tab_id(tab_id),
    ))
    .expect_err("hook registered via hook_bus_mut should block navigation");
    assert!(
        matches!(nav_err, AgentError::HookBlocked(ref reason) if reason.contains("hook_bus_mut"))
    );

    let skill_md = "---\nname: parity-skill\ndescription: Wave 33M parity skill\n---\n# Parity\n";
    let err = orch
        .skill_registry_mut()
        .register_markdown(skill_md, TrustLevel::UntrustedWebContent)
        .expect_err("untrusted skill registration must fail closed");
    assert!(matches!(err, CoreError::TaintBlocked(_)));

    let manifest = orch
        .skill_registry_mut()
        .register_markdown(skill_md, TrustLevel::UserDirect)
        .expect("UserDirect skill registration via skill_registry_mut should succeed");
    assert_eq!(manifest.name, "parity-skill");
    assert!(orch.skill_registry().get("parity-skill").is_some());
}

#[test]
fn record_human_navigation_failure_logs_human_action_and_audit() {
    let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_audit_sink(InMemoryAuditSink::new());
    let tab_id = TabId(1);
    orch.register_tab(tab_id, StoragePartitionId("session:tab-1".to_owned()))
        .expect("tab 1 should register");

    let err = EngineError::NavigationFailed {
        url: "https://offline.example/page".to_owned(),
        reason: "DNS lookup timed out".to_owned(),
    };
    orch.record_human_navigation_failure(Some(tab_id), "https://offline.example/page", &err);

    let actions = orch.action_log_store().query(&ActionLogFilter::default());
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].segment, ActionActorSegment::Human);
    assert_eq!(actions[0].action_kind, "navigate_human");
    assert_eq!(actions[0].tab_id, Some(tab_id.0));
    assert_eq!(
        actions[0].target.as_deref(),
        Some("https://offline.example/page")
    );
    assert_eq!(actions[0].outcome, ActionOutcome::Failed);

    let records = orch.audit_records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].actor, ActorIdentity::Human);
    assert_eq!(records[0].trust, TrustLevel::UserDirect);
    assert_eq!(records[0].event, AuditEventKind::Navigation);
    assert_eq!(records[0].tab_id, Some(tab_id));
    assert!(matches!(records[0].outcome, AuditOutcome::Error { .. }));
}

#[test]
fn commit_human_fetched_page_updates_engine_governance_action_log_and_audit() {
    let orch = AsyncSharedStateOrchestrator::new(AsyncPureRustWebEngineFactory::new())
        .with_initial_mode(ControlMode::HumanGui)
        .with_audit_sink(InMemoryAuditSink::new());
    let tab_id = TabId(1);
    orch.register_tab(tab_id, StoragePartitionId("session:tab-1".to_owned()))
        .expect("tab 1 should register");

    let prepared = sample_prepared_document(
        "https://example.org/final",
        "<html><head><title>Final</title></head><body><h1>Async Committed Heading</h1></body></html>",
    );

    let final_url = orch
        .commit_human_fetched_page(Some(tab_id), "https://example.org/start", prepared)
        .expect("commit_human_fetched_page should succeed");
    assert_eq!(final_url, "https://example.org/final");

    let session = orch.tab_session(tab_id).expect("tab 1 should exist");
    assert_eq!(
        session.last_origin().as_deref(),
        Some("https://example.org")
    );
    let graph = session
        .last_graph()
        .expect("semantic graph should be cached");
    assert!(!graph.nodes.is_empty());
    session
        .engine()
        .with_inner(|inner| assert_eq!(inner.current_url(), "https://example.org/final"));

    let actions = orch.action_log_store().query(&ActionLogFilter::default());
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].segment, ActionActorSegment::Human);
    assert_eq!(actions[0].action_kind, "navigate_human");
    assert_eq!(actions[0].tab_id, Some(tab_id.0));
    assert_eq!(
        actions[0].target.as_deref(),
        Some("https://example.org/final")
    );
    assert_eq!(actions[0].outcome, ActionOutcome::Succeeded);

    let records = orch.audit_records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].actor, ActorIdentity::Human);
    assert_eq!(records[0].trust, TrustLevel::UserDirect);
    assert_eq!(records[0].event, AuditEventKind::Navigation);
    assert_eq!(records[0].outcome, AuditOutcome::Allowed);
}

#[test]
fn commit_human_fetched_page_blocks_ssrf_and_missing_tabs_fail_closed() {
    let orch = AsyncSharedStateOrchestrator::new(AsyncPureRustWebEngineFactory::new())
        .with_initial_mode(ControlMode::HumanGui)
        .with_audit_sink(InMemoryAuditSink::new());
    let tab_id = TabId(1);
    orch.register_tab(tab_id, StoragePartitionId("session:tab-1".to_owned()))
        .expect("tab 1 should register");

    let blocked = orch.commit_human_fetched_page(
        Some(tab_id),
        "http://127.0.0.1:8080/admin",
        sample_prepared_document(
            "http://127.0.0.1:8080/admin",
            "<html><body>nope</body></html>",
        ),
    );
    assert!(matches!(blocked, Err(AgentError::NavigationBlocked(_))));

    let missing = orch.commit_human_fetched_page(
        Some(TabId(99)),
        "https://example.org/missing",
        sample_prepared_document(
            "https://example.org/missing",
            "<html><body>ok</body></html>",
        ),
    );
    assert!(matches!(
        missing,
        Err(AgentError::Core(CoreError::TabNotFound(TabId(99))))
    ));

    let actions = orch.action_log_store().query(&ActionLogFilter::default());
    assert_eq!(actions.len(), 2);
    assert_eq!(actions[0].outcome, ActionOutcome::DeniedByPolicy);
    assert_eq!(actions[1].outcome, ActionOutcome::Failed);
}

#[test]
fn refactored_handoff_resolution_and_rollback_preserve_trust_invariants() {
    let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_audit_sink(InMemoryAuditSink::new());
    let tab_id = TabId(1);
    orch.register_tab(tab_id, StoragePartitionId("session:tab-1".to_owned()))
        .expect("tab 1 should register");

    // Navigate twice so rollback journal has history.
    block_on_ready(
        orch.handle_tool_call(
            McpToolCall::navigate("https://example.org/step-1", TrustLevel::UserDirect)
                .with_tab_id(tab_id),
        ),
    )
    .expect("step 1 nav should succeed");
    block_on_ready(
        orch.handle_tool_call(
            McpToolCall::navigate("https://example.org/step-2", TrustLevel::UserDirect)
                .with_tab_id(tab_id),
        ),
    )
    .expect("step 2 nav should succeed");

    // Non-UserDirect rollback must fail closed.
    let denied = orch.rollback_agent_steps_with_trust(
        tab_id,
        1,
        "attempted agent self-rollback",
        TrustLevel::ExternalToolOutput,
        ActorIdentity::AutonomousAgent {
            agent_id: "agent-1".to_owned(),
        },
    );
    assert!(matches!(denied, Err(AgentError::TaintDenied(_))));

    // Human UserDirect rollback succeeds via extracted rollback.rs.
    let receipt = orch
        .rollback_agent_steps(tab_id, 1, "human reverted wrong navigation")
        .expect("UserDirect rollback should succeed");
    assert_eq!(receipt.rolled_back_steps, 1);
    assert_eq!(receipt.target_url, "https://example.org/step-1");
    assert!(
        orch.pending_rollback_notice(tab_id)
            .expect("tab exists")
            .is_some()
    );

    // Handoff trigger + resolution via extracted handoff_resolution.rs.
    orch.trigger_human_handoff(tab_id, HandoffReason::UserRequested, "please confirm")
        .expect("handoff trigger should succeed");
    assert!(matches!(
        orch.tab_handoff_state(tab_id).expect("tab exists"),
        HandoffState::WaitingForHuman { .. }
    ));

    let next_mode = orch
        .resolve_handoff(tab_id, HandoffResolution::Approved, None)
        .expect("resolve_handoff should succeed");
    assert_eq!(next_mode, ControlMode::AutonomousAgent);
    assert_eq!(
        orch.tab_handoff_state(tab_id).expect("tab exists"),
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent
        }
    );
}
