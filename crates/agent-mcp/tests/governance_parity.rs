//! Integration tests asserting governance, lifecycle-hook, skill-discovery, disclosure,
//! grounding attribution, runtime policy setter, and MCP `2026-07-28` handoff/subscription
//! parity between [`SharedStateOrchestrator`] and [`AsyncSharedStateOrchestrator`].

#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, AsyncMcpServerInterface, AsyncSharedStateOrchestrator, AttributedGroundingRequest,
    ClientCapabilities, GroundingRequest, McpServerInterface, McpToolCall, McpToolOutcome,
    SharedStateOrchestrator, SubscriptionEvent, SubscriptionFilter,
};
use browser_core::{
    ActionSensitivity, ActorIdentity, AgentConfig, AuditEventKind, ByokProviderRef, ControlMode,
    CoreError, DEFAULT_RIGHTS_USER_AGENT, DefaultTaintFirewall, HandoffReason, HandoffResolution,
    HookDecision, InMemoryHookBus, InMemorySkillRegistry, LifecycleEvent, LifecycleHook,
    LlmProviderId, OfflineRightsFetcher, OriginRightsBundle, RightsDecision, RightsPolicyEvaluator,
    SkillRegistry, StoragePartitionId, TabId, TaintDecision, TaintFirewall, TrustLevel,
    VaultConfig, VaultKeyHandle,
};
use serde_json::json;
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn block_on_ready<F: Future + Unpin>(mut fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Pin::new(&mut fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected synchronous mock future to resolve immediately"),
    }
}

struct RecordingHook {
    events: Arc<Mutex<Vec<String>>>,
    block_url_contains: Option<String>,
    escalate_download: bool,
}

impl RecordingHook {
    fn new(events: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            events,
            block_url_contains: None,
            escalate_download: false,
        }
    }
}

impl LifecycleHook for RecordingHook {
    fn name(&self) -> &'static str {
        "parity-recording-hook"
    }

    fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
        let label = match event {
            LifecycleEvent::OnNavigate { url, .. } => {
                if let Some(ref blocked) = self.block_url_contains
                    && url.contains(blocked.as_str())
                {
                    self.events
                        .lock()
                        .unwrap()
                        .push(format!("OnNavigate:BLOCK:{url}"));
                    return HookDecision::Block {
                        reason: format!("hook blocked {url}"),
                    };
                }
                format!("OnNavigate:{url}")
            }
            LifecycleEvent::OnDomReady { url, .. } => format!("OnDomReady:{url}"),
            LifecycleEvent::OnDownload { url, .. } => {
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("OnDownload:{url}"));
                if self.escalate_download {
                    return HookDecision::RequireHumanApproval {
                        reason: format!("confirm download {url}"),
                    };
                }
                return HookDecision::Continue;
            }
            LifecycleEvent::OnCircuitBreakerTrip { .. } => "OnCircuitBreakerTrip".to_owned(),
            LifecycleEvent::OnHandoff { reason, .. } => format!("OnHandoff:{reason:?}"),
            LifecycleEvent::On4ChannelNormalized { .. }
            | LifecycleEvent::OnSensitiveAction { .. } => return HookDecision::Continue,
        };
        self.events.lock().unwrap().push(label);
        HookDecision::Continue
    }
}

const SAMPLE_SKILL_MD: &str = r#"---
name: rust-doc-search
version: 1.0.0
description: Search Rust documentation cleanly
---

# Rust Doc Search

Use `navigate` to open `https://doc.rust-lang.org`.
"#;

struct AlwaysDenyTaintFirewall;

impl TaintFirewall for AlwaysDenyTaintFirewall {
    fn evaluate(&self, _trust: TrustLevel, _sensitivity: ActionSensitivity) -> TaintDecision {
        TaintDecision::Deny {
            reason: "runtime firewall override denied action".to_owned(),
        }
    }
}

#[test]
fn parity_hooks_enabled_dispatch_order_block_and_escalation() {
    let cfg = AgentConfig {
        hooks_enabled: true,
        ..AgentConfig::default()
    };

    let sync_events = Arc::new(Mutex::new(Vec::new()));
    let mut sync_orch = SharedStateOrchestrator::with_config(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
        cfg.clone(),
    );
    sync_orch.register_hook(RecordingHook {
        events: Arc::clone(&sync_events),
        block_url_contains: Some("blocked.example".to_owned()),
        escalate_download: true,
    });

    let async_events = Arc::new(Mutex::new(Vec::new()));
    let async_orch =
        AsyncSharedStateOrchestrator::with_config(AsyncMockWebEngineFactory::new(), cfg);
    async_orch
        .register_tab(TabId(1), StoragePartitionId("p:1".to_owned()))
        .unwrap();
    async_orch.register_hook(RecordingHook {
        events: Arc::clone(&async_events),
        block_url_contains: Some("blocked.example".to_owned()),
        escalate_download: true,
    });

    // 1. Normal navigate dispatches OnNavigate then OnDomReady on both orchestrators.
    let nav_ok = McpToolCall::navigate("https://www.rust-lang.org", TrustLevel::UserDirect)
        .with_tab_id(TabId(1));
    assert!(sync_orch.handle_tool_call(nav_ok.clone()).is_ok());
    assert!(block_on_ready(async_orch.handle_tool_call(nav_ok)).is_ok());
    assert_eq!(*sync_events.lock().unwrap(), *async_events.lock().unwrap());
    assert_eq!(
        sync_events.lock().unwrap().as_slice(),
        &[
            "OnNavigate:https://www.rust-lang.org",
            "OnDomReady:https://www.rust-lang.org"
        ]
    );

    // 2. HookDecision::Block denies navigation identically on both.
    let nav_blocked =
        McpToolCall::navigate("https://blocked.example/secret", TrustLevel::UserDirect)
            .with_tab_id(TabId(1));
    let sync_err = sync_orch
        .handle_tool_call(nav_blocked.clone())
        .expect_err("sync hook must block");
    let async_err = block_on_ready(async_orch.handle_tool_call(nav_blocked))
        .expect_err("async hook must block");
    assert_eq!(sync_err, async_err);
    assert!(matches!(sync_err, AgentError::HookBlocked(_)));

    // 3. HookDecision::RequireHumanApproval on `download` triggers WaitingForHuman + OnHandoff.
    let dl = McpToolCall {
        tool_name: "download".to_owned(),
        arguments: json!({ "url": "https://www.rust-lang.org/file.tar.gz" }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: Some("corr-dl".to_owned()),
    };
    let sync_dl_err = sync_orch
        .handle_tool_call(dl.clone())
        .expect_err("sync download must escalate");
    let async_dl_err =
        block_on_ready(async_orch.handle_tool_call(dl)).expect_err("async download must escalate");
    assert_eq!(sync_dl_err, async_dl_err);
    assert!(matches!(sync_dl_err, AgentError::HumanApprovalRequired(_)));
    assert_eq!(*sync_events.lock().unwrap(), *async_events.lock().unwrap());

    // 4. Verify `hooks_enabled = false` in AgentConfig disables hooks by default on both.
    let disabled_cfg = AgentConfig {
        hooks_enabled: false,
        ..AgentConfig::default()
    };
    let disabled_events = Arc::new(Mutex::new(Vec::new()));
    let async_disabled =
        AsyncSharedStateOrchestrator::with_config(AsyncMockWebEngineFactory::new(), disabled_cfg);
    async_disabled
        .register_tab(TabId(1), StoragePartitionId("p:disabled".to_owned()))
        .unwrap();
    async_disabled.register_hook(RecordingHook::new(Arc::clone(&disabled_events)));
    let _ = block_on_ready(async_disabled.handle_tool_call(
        McpToolCall::navigate("https://example.org", TrustLevel::UserDirect).with_tab_id(TabId(1)),
    ))
    .unwrap();
    assert!(disabled_events.lock().unwrap().is_empty());

    // 5. Verify `with_hook_bus` builder replaces the hook bus cleanly.
    let custom_events = Arc::new(Mutex::new(Vec::new()));
    let mut bus = InMemoryHookBus::with_enabled(true);
    bus.register(RecordingHook::new(Arc::clone(&custom_events)));
    let async_with_bus =
        AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new()).with_hook_bus(bus);
    async_with_bus
        .register_tab(TabId(1), StoragePartitionId("p:bus".to_owned()))
        .unwrap();
    let _ = block_on_ready(async_with_bus.handle_tool_call(
        McpToolCall::navigate("https://example.org", TrustLevel::UserDirect).with_tab_id(TabId(1)),
    ))
    .unwrap();
    assert_eq!(custom_events.lock().unwrap().len(), 2);
}

#[test]
fn parity_skills_enabled_registration_list_and_get() {
    let cfg = AgentConfig {
        skills_enabled: true,
        ..AgentConfig::default()
    };

    let mut sync_orch = SharedStateOrchestrator::with_config(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
        cfg.clone(),
    );
    let async_orch =
        AsyncSharedStateOrchestrator::with_config(AsyncMockWebEngineFactory::new(), cfg);
    async_orch
        .register_tab(TabId(1), StoragePartitionId("p:skills".to_owned()))
        .unwrap();

    // Untrusted web content cannot register skills on either orchestrator.
    let sync_untrusted =
        sync_orch.register_skill_markdown(SAMPLE_SKILL_MD, TrustLevel::UntrustedWebContent);
    let async_untrusted =
        async_orch.register_skill_markdown(SAMPLE_SKILL_MD, TrustLevel::UntrustedWebContent);
    assert!(matches!(
        sync_untrusted,
        Err(AgentError::Core(CoreError::TaintBlocked(_)))
    ));
    assert!(matches!(
        async_untrusted,
        Err(AgentError::Core(CoreError::TaintBlocked(_)))
    ));

    // Trusted registration succeeds identically.
    let sync_manifest = sync_orch
        .register_skill_markdown(SAMPLE_SKILL_MD, TrustLevel::UserDirect)
        .unwrap();
    let async_manifest = async_orch
        .register_skill_markdown(SAMPLE_SKILL_MD, TrustLevel::UserDirect)
        .unwrap();
    assert_eq!(sync_manifest.name, async_manifest.name);

    // `list_skills` returns identical payload.
    let list_call = McpToolCall {
        tool_name: "list_skills".to_owned(),
        arguments: json!({}),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    };
    let sync_list = sync_orch.handle_tool_call(list_call.clone()).unwrap();
    let async_list = block_on_ready(async_orch.handle_tool_call(list_call)).unwrap();
    assert_eq!(sync_list.payload, async_list.payload);

    // `get_skill` returns identical payload.
    let get_call = McpToolCall {
        tool_name: "get_skill".to_owned(),
        arguments: json!({ "name": "rust-doc-search" }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    };
    let sync_get = sync_orch.handle_tool_call(get_call.clone()).unwrap();
    let async_get = block_on_ready(async_orch.handle_tool_call(get_call)).unwrap();
    assert_eq!(sync_get.payload, async_get.payload);

    // `with_skill_registry` + `with_skills_enabled(false)` denies skill discovery fail-closed.
    let mut reg = InMemorySkillRegistry::new();
    let _ = reg
        .register_markdown(SAMPLE_SKILL_MD, TrustLevel::UserDirect)
        .unwrap();
    let async_disabled = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_skill_registry(reg)
        .with_skills_enabled(false);
    async_disabled
        .register_tab(TabId(1), StoragePartitionId("p:no-skills".to_owned()))
        .unwrap();
    let disabled_err = block_on_ready(async_disabled.handle_tool_call(McpToolCall {
        tool_name: "list_skills".to_owned(),
        arguments: json!({}),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    }))
    .expect_err("list_skills must fail when skills_enabled is false");
    assert!(matches!(disabled_err, AgentError::Protocol(_)));
}

#[test]
fn parity_active_agent_disclosure_across_modes_and_waiting() {
    for mode in [
        ControlMode::AutonomousAgent,
        ControlMode::HeadlessGrounding,
        ControlMode::HumanGui,
    ] {
        let mut sync_orch = SharedStateOrchestrator::new(MockWebEngine::new(), mode);
        let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
            .with_initial_mode(mode);
        async_orch
            .register_tab(TabId(1), StoragePartitionId("p:disc".to_owned()))
            .unwrap();

        assert_eq!(
            sync_orch.active_agent_disclosure(),
            async_orch.active_agent_disclosure(),
            "disclosure mismatch in mode {mode:?}"
        );

        sync_orch.trigger_human_handoff(TabId(1), HandoffReason::UserRequested, "pause");
        async_orch
            .trigger_human_handoff(TabId(1), HandoffReason::UserRequested, "pause")
            .unwrap();
        assert_eq!(sync_orch.active_agent_disclosure(), None);
        assert_eq!(async_orch.active_agent_disclosure(), None);
    }
}

#[test]
fn parity_mcp_v2_handoff_tickets_capabilities_and_subscriptions() {
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    async_orch
        .register_tab(TabId(1), StoragePartitionId("p:v2".to_owned()))
        .unwrap();

    // Default capabilities are identical (supports_input_required == false).
    assert_eq!(
        sync_orch.client_capabilities(),
        async_orch.client_capabilities()
    );

    let full_caps = ClientCapabilities {
        supports_input_required: true,
        supports_subscriptions_listen: true,
    };
    sync_orch.set_client_capabilities(full_caps);
    async_orch.set_client_capabilities(full_caps);
    assert_eq!(sync_orch.client_capabilities(), full_caps);
    assert_eq!(async_orch.client_capabilities(), full_caps);

    // Filter validation parity.
    let valid_filter = SubscriptionFilter {
        tab_id: Some(TabId(1)),
        resource_uri_prefix: Some("browser://tab/".to_owned()),
        ..SubscriptionFilter::default()
    };
    assert!(
        sync_orch
            .accepted_subscription_filter(&valid_filter)
            .is_ok()
    );
    assert!(
        async_orch
            .accepted_subscription_filter(&valid_filter)
            .is_ok()
    );

    let bad_tab_filter = SubscriptionFilter {
        tab_id: Some(TabId(99)),
        ..SubscriptionFilter::default()
    };
    assert!(matches!(
        sync_orch.accepted_subscription_filter(&bad_tab_filter),
        Err(AgentError::Core(CoreError::TabNotFound(TabId(99))))
    ));
    assert!(matches!(
        async_orch.accepted_subscription_filter(&bad_tab_filter),
        Err(AgentError::Core(CoreError::TabNotFound(TabId(99))))
    ));

    // Trigger handoff and verify active_handoff_ticket + InputRequired outcome.
    sync_orch.trigger_human_handoff(TabId(1), HandoffReason::TwoFactorAuth, "complete 2FA");
    async_orch
        .trigger_human_handoff(TabId(1), HandoffReason::TwoFactorAuth, "complete 2FA")
        .unwrap();

    let sync_ticket = sync_orch
        .active_handoff_ticket(TabId(1))
        .cloned()
        .expect("sync ticket must exist");
    let async_ticket = async_orch
        .active_handoff_ticket(TabId(1))
        .expect("async ticket must exist");
    assert_eq!(sync_ticket.reason, async_ticket.reason);
    assert_eq!(sync_ticket.local_ui_notice, async_ticket.local_ui_notice);
    assert_eq!(sync_ticket.wait_cap_secs, async_ticket.wait_cap_secs);

    // During Zero-Token Sleep, drain_subscription_events returns empty on both.
    let all_filter = SubscriptionFilter::default();
    assert!(sync_orch.drain_subscription_events(&all_filter).is_empty());
    assert!(async_orch.drain_subscription_events(&all_filter).is_empty());

    // call_tool_v2 returns InputRequired while WaitingForHuman.
    let nav_call =
        McpToolCall::navigate("https://example.org", TrustLevel::UserDirect).with_tab_id(TabId(1));
    let sync_outcome = sync_orch.call_tool_v2(nav_call.clone()).unwrap();
    let async_outcome = block_on_ready(async_orch.call_tool_v2(nav_call)).unwrap();
    assert!(matches!(sync_outcome, McpToolOutcome::InputRequired { .. }));
    assert!(matches!(
        async_outcome,
        McpToolOutcome::InputRequired { .. }
    ));

    // `handoff_status` caps wait_secs <= 25 on both.
    let status_call = McpToolCall {
        tool_name: "handoff_status".to_owned(),
        arguments: json!({ "wait_secs": 120 }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    };
    let sync_status = sync_orch.call_tool_v2(status_call.clone()).unwrap();
    let async_status = block_on_ready(async_orch.call_tool_v2(status_call)).unwrap();
    match (sync_status, async_status) {
        (McpToolOutcome::Complete(s), McpToolOutcome::Complete(a)) => {
            assert_eq!(s.payload["effective_wait_secs"], json!(25));
            assert_eq!(a.payload["effective_wait_secs"], json!(25));
            assert_eq!(s.payload["status"], json!("waiting_for_human"));
            assert_eq!(a.payload["status"], json!("waiting_for_human"));
        }
        other => panic!("expected Complete handoff_status, got {other:?}"),
    }

    // Resolve handoff -> emits single HandoffResumed wakeup event and enables resume_handoff.
    sync_orch
        .resolve_handoff(HandoffResolution::Approved, None)
        .unwrap();
    async_orch
        .resolve_handoff(
            TabId(1),
            HandoffResolution::Approved,
            Some("2FA done".to_owned()),
        )
        .unwrap();

    let sync_drained = sync_orch.drain_subscription_events(&all_filter);
    let async_drained = async_orch.drain_subscription_events(&all_filter);
    assert_eq!(sync_drained.len(), 1);
    assert_eq!(async_drained.len(), 1);
    assert!(matches!(
        sync_drained[0],
        SubscriptionEvent::HandoffResumed { .. }
    ));
    assert!(matches!(
        async_drained[0],
        SubscriptionEvent::HandoffResumed { .. }
    ));

    // `resume_handoff` correlates handoff_id + request_state on both.
    let sync_resume = sync_orch
        .call_tool_v2(McpToolCall {
            tool_name: "resume_handoff".to_owned(),
            arguments: json!({
                "handoff_id": sync_ticket.handoff_id,
                "request_state": sync_ticket.request_state,
            }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
            actor: None,
            correlation_id: None,
        })
        .unwrap();
    let async_resume = block_on_ready(async_orch.call_tool_v2(McpToolCall {
        tool_name: "resume_handoff".to_owned(),
        arguments: json!({
            "handoff_id": async_ticket.handoff_id,
            "request_state": async_ticket.request_state,
        }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    }))
    .unwrap();
    match (sync_resume, async_resume) {
        (McpToolOutcome::Complete(s), McpToolOutcome::Complete(a)) => {
            assert_eq!(s.payload["status"], json!("resumed"));
            assert_eq!(a.payload["status"], json!("resumed"));
            assert_eq!(s.payload["content_tag"], json!("UntrustedData"));
            assert_eq!(a.payload["content_tag"], json!("UntrustedData"));
            assert_eq!(s.payload["trust"], a.payload["trust"]);
        }
        other => panic!("expected Complete resume_handoff, got {other:?}"),
    }
}

#[test]
fn parity_diagnostics_and_attributed_grounding() {
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding);
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_initial_mode(ControlMode::HeadlessGrounding);
    async_orch
        .register_tab(TabId(1), StoragePartitionId("p:ground".to_owned()))
        .unwrap();

    let actor = ActorIdentity::HeadlessGrounding {
        client_id: "parity-grounder".to_owned(),
    };
    let req = GroundingRequest {
        url: "https://www.rust-lang.org".to_owned(),
        include_set_of_mark: false,
        viewport_width: 1280,
        viewport_height: 720,
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
    };

    let sync_resp = sync_orch
        .ground_with_attribution(
            req.clone(),
            Some(actor.clone()),
            Some("corr-ground-1".to_owned()),
        )
        .unwrap();
    let async_resp = block_on_ready(async_orch.ground_with_attribution(
        req.clone(),
        Some(actor.clone()),
        Some("corr-ground-1".to_owned()),
    ))
    .unwrap();
    assert_eq!(sync_resp.url, async_resp.url);

    // ground_attributed parity.
    let attributed = AttributedGroundingRequest {
        request: GroundingRequest {
            url: "https://example.org".to_owned(),
            ..req
        },
        actor: Some(actor.clone()),
        correlation_id: Some("corr-ground-2".to_owned()),
    };
    let sync_attr = sync_orch.ground_attributed(attributed.clone()).unwrap();
    let async_attr = block_on_ready(async_orch.ground_attributed(attributed)).unwrap();
    assert_eq!(sync_attr.url, async_attr.url);

    // Verify audit records preserved actor + correlation_id on both.
    let sync_has_corr = sync_orch.audit_records().iter().any(|r| {
        r.event == AuditEventKind::GroundingRequest
            && r.actor == actor
            && r.correlation_id.as_deref() == Some("corr-ground-2")
    });
    let async_has_corr = async_orch.audit_records().iter().any(|r| {
        r.event == AuditEventKind::GroundingRequest
            && r.actor == actor
            && r.correlation_id.as_deref() == Some("corr-ground-2")
    });
    assert!(sync_has_corr);
    assert!(async_has_corr);

    // Diagnostics parity.
    assert_eq!(
        sync_orch.diagnostics(),
        block_on_ready(async_orch.diagnostics())
    );
}

#[test]
fn parity_runtime_policy_setters_and_multi_tab_isolation() {
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    async_orch
        .register_tab(TabId(1), StoragePartitionId("p:1".to_owned()))
        .unwrap();
    async_orch
        .register_tab(TabId(2), StoragePartitionId("p:2".to_owned()))
        .unwrap();

    // 1. Runtime `set_rights_evaluator` + `evaluate_rights_for_url`.
    let make_evaluator = || {
        let fetcher = OfflineRightsFetcher::new().with_origin(
            "https://private.example",
            OriginRightsBundle {
                robots_txt: Some("User-agent: *\nDisallow: /secret\n".to_owned()),
                tdmrep_json: None,
            },
        );
        RightsPolicyEvaluator::new(DEFAULT_RIGHTS_USER_AGENT, Arc::new(fetcher))
    };
    sync_orch.set_rights_evaluator(make_evaluator());
    async_orch.set_rights_evaluator(make_evaluator());

    assert!(matches!(
        sync_orch.evaluate_rights_for_url("https://private.example/secret", None),
        RightsDecision::BlockAutomatedIngestion { .. }
    ));
    assert!(matches!(
        async_orch.evaluate_rights_for_url("https://private.example/secret", None),
        RightsDecision::BlockAutomatedIngestion { .. }
    ));

    // 2. Runtime `set_vault_config` + `evaluate_vault_access`.
    let mut vault = VaultConfig::default();
    let provider_id = LlmProviderId::new("openai").unwrap();
    vault.providers.push(ByokProviderRef {
        provider: provider_id.clone(),
        key_handle: VaultKeyHandle::new("keychain://openai-parity").unwrap(),
        endpoint_url: Some("https://api.openai.com/v1".to_owned()),
    });
    sync_orch.set_vault_config(vault.clone());
    async_orch.set_vault_config(vault);

    let sync_byok = sync_orch
        .evaluate_vault_access(TrustLevel::UserDirect, &provider_id, ActorIdentity::Human)
        .unwrap();
    let async_byok = async_orch
        .evaluate_vault_access(TrustLevel::UserDirect, &provider_id, ActorIdentity::Human)
        .unwrap();
    assert_eq!(sync_byok.key_handle, async_byok.key_handle);

    // 3. Runtime `set_taint_firewall` denies actions identically, then restoring default allows.
    sync_orch.set_taint_firewall(AlwaysDenyTaintFirewall);
    async_orch.set_taint_firewall(AlwaysDenyTaintFirewall);
    let nav =
        McpToolCall::navigate("https://example.org", TrustLevel::UserDirect).with_tab_id(TabId(1));
    assert!(matches!(
        sync_orch.handle_tool_call(nav.clone()),
        Err(AgentError::TaintDenied(_))
    ));
    assert!(matches!(
        block_on_ready(async_orch.handle_tool_call(nav.clone())),
        Err(AgentError::TaintDenied(_))
    ));

    sync_orch.set_taint_firewall(DefaultTaintFirewall::new(true));
    async_orch.set_taint_firewall(DefaultTaintFirewall::new(true));

    // 4. Multi-tab isolation on async orchestrator: pausing Tab 1 does not suppress Tab 2
    //    subscription events or navigation.
    async_orch
        .trigger_human_handoff(TabId(1), HandoffReason::UserRequested, "pause tab 1")
        .unwrap();
    let tab2_nav = McpToolCall::navigate("https://www.rust-lang.org", TrustLevel::UserDirect)
        .with_tab_id(TabId(2));
    assert!(block_on_ready(async_orch.handle_tool_call(tab2_nav)).is_ok());

    let drained = async_orch.drain_subscription_events(&SubscriptionFilter::default());
    assert!(
        drained.iter().all(|e| e.tab_id() == TabId(2)),
        "Tab 1 Zero-Token Sleep must not leak events while Tab 2 emits normally"
    );
    assert!(
        drained.iter().any(|e| matches!(
            e,
            SubscriptionEvent::SemanticDiffAvailable {
                tab_id: TabId(2),
                ..
            }
        )),
        "Tab 2 navigation should emit SemanticDiffAvailable"
    );
}
