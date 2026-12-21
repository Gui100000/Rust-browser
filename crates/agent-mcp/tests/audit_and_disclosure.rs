//! Integration tests for non-pausable compliance audit sink logging, fail-closed actor
//! attribution, handoff resolution auditing, and outbound AI agent disclosure.

use std::sync::{Arc, Mutex};

use agent_mcp::{
    AgentError, AttributedGroundingRequest, CdpBridge, CdpCommand, GroundingEndpoint,
    GroundingRequest, McpServerInterface, McpToolCall, McpToolOutcome, SharedStateOrchestrator,
};
use browser_core::{
    ActorIdentity, AgentConfig, AuditEventKind, AuditOutcome, AuditRecord, AuditSink, ControlMode,
    HandoffReason, HandoffResolution, HandoffState, HookDecision, InMemoryAuditSink,
    LifecycleEvent, LifecycleHook, TabId, TrustLevel,
};
use serde_json::json;
use web_engine::MockWebEngine;

#[derive(Clone, Default)]
struct SharedSpySink {
    records: Arc<Mutex<Vec<AuditRecord>>>,
}

impl AuditSink for SharedSpySink {
    fn record(&self, record: AuditRecord) {
        self.records.lock().expect("lock").push(record);
    }

    fn snapshot(&self) -> Vec<AuditRecord> {
        self.records.lock().expect("lock").clone()
    }
}

struct BlockingNavHook;

impl LifecycleHook for BlockingNavHook {
    fn name(&self) -> &'static str {
        "blocking-nav-hook"
    }

    fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
        match event {
            LifecycleEvent::OnNavigate { url, .. } if url.contains("blocked-by-hook") => {
                HookDecision::Block {
                    reason: "policy hook blocked navigation".to_owned(),
                }
            }
            _ => HookDecision::Continue,
        }
    }
}

#[test]
fn audit_sink_records_mcp_cdp_grounding_and_taint_with_explicit_attribution() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    let mcp_actor = ActorIdentity::AutonomousAgent {
        agent_id: "planner-alpha".to_owned(),
    };
    let mcp_resp = orch
        .handle_tool_call(
            McpToolCall::navigate("https://example.org/mcp", TrustLevel::UserDirect)
                .with_actor(mcp_actor.clone())
                .with_correlation_id("corr-mcp-1"),
        )
        .expect("trusted MCP navigation succeeds");
    assert!(mcp_resp.success);

    let cdp_actor = ActorIdentity::AutonomousAgent {
        agent_id: "cdp-bridge-1".to_owned(),
    };
    let cdp_resp = orch
        .dispatch_cdp(CdpCommand {
            id: 42,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://example.org/cdp" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: Some(cdp_actor.clone()),
            correlation_id: Some("corr-cdp-42".to_owned()),
        })
        .expect("trusted CDP navigation succeeds");
    assert_eq!(cdp_resp.id, 42);

    let ground_actor = ActorIdentity::HeadlessGrounding {
        client_id: "llm-grounder-1".to_owned(),
    };
    let ground_req = GroundingRequest {
        url: "https://example.org/ground".to_owned(),
        include_set_of_mark: false,
        viewport_width: 1280,
        viewport_height: 720,
        trust: TrustLevel::UserDirect,
        tab_id: None,
        channel_selection: None,
        include_full_bundle: false,
    }
    .with_attribution(Some(ground_actor.clone()), Some("corr-ground-1".to_owned()));
    let ground_resp = orch
        .ground_attributed(ground_req)
        .expect("trusted grounding succeeds");
    assert_eq!(ground_resp.url, "https://example.org/ground");

    let records = orch.audit_records();
    assert!(!records.is_empty());

    // Monotonic sequence numbers and non-zero UTC timestamps
    for window in records.windows(2) {
        assert!(window[1].sequence > window[0].sequence);
    }

    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::McpToolCall
            && r.outcome == AuditOutcome::Allowed
            && r.actor == mcp_actor
            && r.correlation_id.as_deref() == Some("corr-mcp-1")
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::CdpCommand
            && r.outcome == AuditOutcome::Allowed
            && r.actor == cdp_actor
            && r.correlation_id.as_deref() == Some("corr-cdp-42")
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::GroundingRequest
            && r.outcome == AuditOutcome::Allowed
            && r.actor == ground_actor
            && r.correlation_id.as_deref() == Some("corr-ground-1")
    }));
    assert!(
        records
            .iter()
            .filter(|r| r.event == AuditEventKind::TaintDecision)
            .count()
            >= 3
    );
    assert!(
        records
            .iter()
            .filter(|r| r.event == AuditEventKind::Navigation)
            .count()
            >= 3
    );
}

#[test]
fn audit_sink_continues_recording_when_hook_bus_is_paused_or_disabled_during_zero_token_sleep() {
    let spy = SharedSpySink::default();
    let cfg = AgentConfig {
        hooks_enabled: false,
        ..AgentConfig::default()
    };

    let mut orch = SharedStateOrchestrator::with_config(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
        cfg,
    )
    .with_audit_sink(spy.clone());

    // Trigger human handoff -> enters WaitingForHuman and pauses InMemoryHookBus
    orch.trigger_human_handoff(
        TabId(1),
        HandoffReason::CaptchaDetected,
        "Solve CAPTCHA in local UI",
    );
    assert!(orch.hook_bus().is_paused());
    assert!(!orch.hook_bus().is_enabled());
    assert!(!orch.handoff().can_emit_agent_updates());

    // Attempts during Zero-Token Sleep must STILL emit audit records
    let mcp_err = orch
        .handle_tool_call(McpToolCall::navigate(
            "https://example.org/blocked-sleep",
            TrustLevel::UserDirect,
        ))
        .expect_err("MCP must reject during Zero-Token Sleep");
    assert_eq!(mcp_err, AgentError::ZeroTokenSleepActive);

    let cdp_err = orch
        .dispatch_cdp(CdpCommand {
            id: 1,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://example.org/cdp-sleep" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: Some("corr-sleep-cdp".to_owned()),
        })
        .expect_err("CDP must reject during Zero-Token Sleep");
    assert_eq!(cdp_err, AgentError::ZeroTokenSleepActive);

    let ground_err = orch
        .ground(GroundingRequest {
            url: "https://example.org/ground-sleep".to_owned(),
            include_set_of_mark: false,
            viewport_width: 800,
            viewport_height: 600,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("grounding must reject during Zero-Token Sleep");
    assert_eq!(ground_err, AgentError::ZeroTokenSleepActive);

    // call_tool_v2 during WaitingForHuman returns non-blocking fallback and still audits
    let v2_outcome = orch
        .call_tool_v2(
            McpToolCall::navigate("https://example.org/v2-sleep", TrustLevel::UserDirect)
                .with_correlation_id("corr-v2-sleep"),
        )
        .expect("call_tool_v2 returns non-blocking handoff outcome");
    assert!(matches!(
        v2_outcome,
        McpToolOutcome::WaitingForHumanFallback { .. }
    ));

    // Emergency stop while already paused still emits EmergencyStop audit record
    orch.emergency_stop();
    assert!(orch.hook_bus().is_paused());

    // Human resolves handoff -> emits HandoffResolved audit record
    let resumed_mode = orch
        .resume_from_human(Some(ControlMode::AutonomousAgent))
        .expect("resume_from_human succeeds");
    assert_eq!(resumed_mode, ControlMode::AutonomousAgent);

    let records = spy.snapshot();
    assert_eq!(records, orch.audit_sink().snapshot());

    assert!(
        records
            .iter()
            .any(|r| r.event == AuditEventKind::HandoffTriggered)
    );
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::McpToolCall
            && matches!(r.outcome, AuditOutcome::Denied { .. })
            && r.summary.contains("blocked-sleep")
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::CdpCommand
            && matches!(r.outcome, AuditOutcome::Denied { .. })
            && r.correlation_id.as_deref() == Some("corr-sleep-cdp")
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::GroundingRequest
            && matches!(r.outcome, AuditOutcome::Denied { .. })
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::McpToolCall
            && r.outcome == AuditOutcome::HumanApprovalRequired
            && r.correlation_id.as_deref() == Some("corr-v2-sleep")
    }));
    assert!(
        records
            .iter()
            .any(|r| r.event == AuditEventKind::EmergencyStop && r.actor == ActorIdentity::Human)
    );
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::HandoffResolved
            && r.outcome == AuditOutcome::Approved
            && r.actor == ActorIdentity::Human
    }));
}

#[test]
fn resolve_handoff_records_denied_and_cancelled_outcomes_fail_closed_to_human_gui() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    // Untrusted navigation triggers taint HITL escalation
    let err = orch
        .handle_tool_call(
            McpToolCall::navigate(
                "https://untrusted.example/pay",
                TrustLevel::UntrustedWebContent,
            )
            .with_correlation_id("corr-pay-1"),
        )
        .expect_err("untrusted navigation requires human approval");
    assert!(matches!(err, AgentError::HumanApprovalRequired(_)));
    assert_eq!(
        orch.pending_elicitation()
            .and_then(|req| req.correlation_id.as_deref()),
        Some("corr-pay-1")
    );

    // Human denies -> defaults fail-closed to HumanGui
    let next = orch
        .resolve_handoff(
            HandoffResolution::Denied {
                reason: Some("operator rejected checkout".to_owned()),
            },
            None,
        )
        .expect("resolve_handoff Denied should succeed");
    assert_eq!(next, ControlMode::HumanGui);
    assert!(!orch.handoff().can_emit_agent_updates());
    assert_eq!(
        orch.handoff().last_resolution(),
        Some(&HandoffResolution::Denied {
            reason: Some("operator rejected checkout".to_owned()),
        })
    );

    // Second handoff cancelled -> also defaults fail-closed to HumanGui
    orch.trigger_human_handoff(TabId(1), HandoffReason::TwoFactorAuth, "Complete 2FA");
    let next_cancel = orch
        .resolve_handoff(HandoffResolution::Cancelled, None)
        .expect("resolve_handoff Cancelled should succeed");
    assert_eq!(next_cancel, ControlMode::HumanGui);

    // Resolving while Active returns InvalidTransition and records an Error outcome
    let err = orch
        .resolve_handoff(HandoffResolution::Approved, None)
        .expect_err("resolve_handoff while Active must fail");
    assert!(matches!(err, AgentError::Core(_)));

    let records = orch.audit_records();
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::HandoffResolved
            && r.correlation_id.as_deref() == Some("corr-pay-1")
            && matches!(
                &r.outcome,
                AuditOutcome::Denied { reason } if reason.contains("operator rejected checkout")
            )
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::HandoffResolved
            && matches!(
                &r.outcome,
                AuditOutcome::Denied { reason } if reason.contains("cancelled")
            )
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::HandoffResolved
            && matches!(r.outcome, AuditOutcome::Error { .. })
    }));
}

#[test]
fn audit_sink_records_taint_deny_hook_block_circuit_breaker_and_redacts_secrets() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
        .with_audit_sink(InMemoryAuditSink::with_capacity(256));
    orch.register_hook(BlockingNavHook);

    // 1. Taint deny (untrusted payment)
    let deny_err = orch
        .handle_tool_call(McpToolCall {
            tool_name: "submit_payment".to_owned(),
            arguments: json!({ "amount": 99 }),
            trust: TrustLevel::UntrustedWebContent,
            tab_id: None,
            actor: None,
            correlation_id: Some("corr-deny".to_owned()),
        })
        .expect_err("untrusted payment must be denied by taint firewall");
    assert!(matches!(deny_err, AgentError::TaintDenied(_)));

    // 2. Hook block
    let hook_err = orch
        .handle_tool_call(
            McpToolCall::navigate(
                "https://example.org/blocked-by-hook?token=super_secret_token_999",
                TrustLevel::UserDirect,
            )
            .with_correlation_id("corr-hook"),
        )
        .expect_err("hook must block matching URL");
    assert!(matches!(hook_err, AgentError::HookBlocked(_)));

    // 3a. Blocked URL with userinfo credentials must still redact password in the recorded audit entry
    let userinfo_err = orch
        .handle_tool_call(McpToolCall::navigate(
            "https://alice:hunter2@example.org/profile",
            TrustLevel::UserDirect,
        ))
        .expect_err("userinfo URL is blocked by NavigationPolicy");
    assert!(matches!(userinfo_err, AgentError::NavigationBlocked(_)));

    // 3b. Allowed navigation with query secrets must be redacted in audit records
    orch.handle_tool_call(McpToolCall::navigate(
        "https://example.org/profile?api_key=sk_live_secret_123&page=1",
        TrustLevel::UserDirect,
    ))
    .expect("navigation with query params succeeds");

    // 4. Circuit breaker trip after 3 identical noop_probe calls
    for _ in 0..2 {
        orch.handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect))
            .expect("first two probes stay closed");
    }
    let breaker_err = orch
        .handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect))
        .expect_err("3rd probe must trip circuit breaker");
    assert_eq!(breaker_err, AgentError::CircuitBreakerTripped);

    let records = orch.audit_records();
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::TaintDecision
            && matches!(r.outcome, AuditOutcome::Denied { .. })
            && r.correlation_id.as_deref() == Some("corr-deny")
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::HookBlock
            && matches!(r.outcome, AuditOutcome::Denied { .. })
            && r.correlation_id.as_deref() == Some("corr-hook")
    }));
    assert!(
        records
            .iter()
            .any(|r| r.event == AuditEventKind::CircuitBreakerTrip)
    );

    // Verify zero raw secrets leaked into any audit record summary or JSONL serialization
    for rec in &records {
        let json_line = rec.to_json_line();
        assert!(
            !rec.summary.contains("hunter2") && !json_line.contains("hunter2"),
            "password must be redacted in audit record: {json_line}"
        );
        assert!(
            !rec.summary.contains("sk_live_secret_123")
                && !json_line.contains("sk_live_secret_123"),
            "api_key must be redacted in audit record: {json_line}"
        );
        assert!(
            !rec.summary.contains("super_secret_token_999")
                && !json_line.contains("super_secret_token_999"),
            "token must be redacted in audit record: {json_line}"
        );
    }
}

#[test]
fn missing_actor_and_correlation_id_in_json_fail_closed_through_orchestrator() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    let mcp_call: McpToolCall =
        serde_json::from_str(r#"{"tool_name":"noop_probe","arguments":{},"trust":"user_direct"}"#)
            .expect("legacy McpToolCall JSON deserializes");
    assert_eq!(mcp_call.actor, None);
    assert_eq!(mcp_call.correlation_id, None);
    orch.handle_tool_call(mcp_call)
        .expect("trusted noop_probe succeeds");

    let ground_req: AttributedGroundingRequest = serde_json::from_str(
        r#"{"url":"https://example.org/legacy","include_set_of_mark":false,"viewport_width":800,"viewport_height":600}"#,
    )
    .expect("legacy AttributedGroundingRequest JSON deserializes");
    assert_eq!(ground_req.request.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(
        ground_req.effective_actor(),
        ActorIdentity::AnonymousUntrusted
    );

    // Untrusted legacy grounding request fails closed to HITL
    let err = orch
        .ground_attributed(ground_req)
        .expect_err("omitted trust must fail closed to HITL");
    assert!(matches!(err, AgentError::HumanApprovalRequired(_)));

    let records = orch.audit_records();
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::McpToolCall
            && r.actor == ActorIdentity::AnonymousUntrusted
            && r.correlation_id.is_none()
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::GroundingRequest
            && r.actor == ActorIdentity::AnonymousUntrusted
            && r.trust == TrustLevel::UntrustedWebContent
            && r.outcome == AuditOutcome::HumanApprovalRequired
    }));
}

#[test]
fn active_agent_disclosure_present_in_autonomous_modes_and_none_in_human_gui_and_sleep() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    let auto_disc = orch
        .active_agent_disclosure()
        .expect("AutonomousAgent must expose AgentDisclosure");
    assert!(
        auto_disc
            .disclosure_header_value()
            .contains("mode=autonomous_agent")
    );

    orch.switch_control_mode(ControlMode::HeadlessGrounding);
    let headless_disc = orch
        .active_agent_disclosure()
        .expect("HeadlessGrounding must expose AgentDisclosure");
    assert!(
        headless_disc
            .disclosure_header_value()
            .contains("mode=headless_grounding")
    );

    orch.switch_control_mode(ControlMode::Collaborative);
    let collab_disc = orch
        .active_agent_disclosure()
        .expect("Collaborative must expose AgentDisclosure");
    assert!(
        collab_disc
            .disclosure_header_value()
            .contains("mode=autonomous_agent")
    );

    orch.switch_control_mode(ControlMode::HumanGui);
    assert_eq!(
        orch.active_agent_disclosure(),
        None,
        "HumanGui must omit AI AgentDisclosure"
    );

    // Switch back to AutonomousAgent and verify WaitingForHuman also returns None
    orch.switch_control_mode(ControlMode::AutonomousAgent);
    assert!(orch.active_agent_disclosure().is_some());
    orch.trigger_human_handoff(TabId(1), HandoffReason::UserRequested, "Human takeover");
    assert!(matches!(
        orch.handoff().state(),
        HandoffState::WaitingForHuman { .. }
    ));
    assert_eq!(
        orch.active_agent_disclosure(),
        None,
        "WaitingForHuman must omit AI AgentDisclosure while human is in control"
    );

    orch.resume_from_human(None).expect("resume succeeds");
    assert!(orch.active_agent_disclosure().is_some());
}
