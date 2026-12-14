//! Integration tests for step-by-step agent action checkpointing and human-directed
//! rollback/restore across [`SharedStateOrchestrator`] and [`AsyncSharedStateOrchestrator`].

use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    ActionActor, ActionCheckpointId, AgentError, AsyncMcpServerInterface,
    AsyncSharedStateOrchestrator, CdpBridge, CdpCommand, GroundingEndpoint, GroundingRequest,
    McpServerInterface, McpToolCall, RollbackError, SharedStateOrchestrator,
};
use browser_core::{
    ActorIdentity, AgentConfig, AuditEventKind, AuditOutcome, ControlMode, HandoffReason,
    StoragePartitionId, TabId, TrustLevel,
};
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn poll_ready<F: std::future::Future + ?Sized>(mut fut: std::pin::Pin<&mut F>) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected immediate Poll::Ready from mock async engine"),
    }
}

#[test]
fn sync_one_step_and_n_step_rollback_delivers_human_reason_to_agent() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let tab = TabId(1);

    let agent = ActorIdentity::AutonomousAgent {
        agent_id: "planner-1".to_owned(),
    };

    orch.handle_tool_call(
        McpToolCall::navigate("https://example.com/step-1", TrustLevel::UserDirect)
            .with_actor(agent.clone()),
    )
    .expect("step 1 navigate should succeed");
    orch.handle_tool_call(
        McpToolCall::navigate("https://example.com/step-2", TrustLevel::UserDirect)
            .with_actor(agent.clone()),
    )
    .expect("step 2 navigate should succeed");
    orch.dispatch_cdp(CdpCommand {
        id: 10,
        method: "Page.navigate".to_owned(),
        params: serde_json::json!({ "url": "https://example.com/step-3" }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(tab),
        actor: Some(agent.clone()),
        correlation_id: None,
    })
    .expect("step 3 CDP navigate should succeed");

    let checkpoints = orch
        .list_action_checkpoints(tab)
        .expect("list_action_checkpoints should succeed");
    assert_eq!(checkpoints.len(), 3);
    assert_eq!(checkpoints[0].actor, ActionActor::AiAgent);
    assert_eq!(checkpoints[0].url, "https://example.com/step-1");
    assert_eq!(checkpoints[1].url, "https://example.com/step-2");
    assert_eq!(checkpoints[2].url, "https://example.com/step-3");

    // 1-step human rollback while the agent is actively running (no pause required).
    let receipt = orch
        .rollback_agent_steps(tab, 1, "Stop: step-3 went to the wrong checkout flow")
        .expect("1-step rollback should succeed");
    assert_eq!(receipt.rolled_back_steps, 1);
    assert_eq!(receipt.rolled_back_ids, vec![checkpoints[2].id]);
    assert_eq!(receipt.target_url, "https://example.com/step-2");
    assert_eq!(
        receipt.restored_checkpoint.as_ref().map(|c| c.id),
        Some(checkpoints[1].id)
    );
    assert_eq!(
        orch.pending_rollback_notice(tab)
            .expect("notice lookup")
            .expect("notice should be queued")
            .target_url,
        "https://example.com/step-2"
    );

    // Read-only MCP inspection peeks the notice without consuming it.
    let inspect_resp = orch
        .handle_tool_call(McpToolCall::list_action_checkpoints(TrustLevel::UserDirect))
        .expect("list_action_checkpoints MCP call should succeed");
    assert_eq!(
        inspect_resp.payload["checkpoints"]
            .as_array()
            .expect("checkpoints array")
            .len(),
        2
    );
    assert_eq!(
        inspect_resp.payload["pending_rollback_notice"]["human_reason"],
        "Stop: step-3 went to the wrong checkout flow"
    );

    // Agent's next tool response receives and consumes the human rollback notice.
    let next_resp = orch
        .handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect))
        .expect("agent next probe should succeed");
    assert_eq!(
        next_resp.payload["rollback_notice"]["human_reason"],
        "Stop: step-3 went to the wrong checkout flow"
    );
    assert_eq!(
        next_resp.payload["rollback_notice"]["target_url"],
        "https://example.com/step-2"
    );

    // Subsequent tool call does NOT receive the already-consumed notice.
    let after_resp = orch
        .handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect))
        .expect("subsequent probe should succeed");
    assert!(after_resp.payload.get("rollback_notice").is_none());

    // N-step rollback (2 steps) returns to initial pre-action baseline.
    let n_receipt = orch
        .rollback_agent_steps(tab, 2, "Reset back to initial page before step-1")
        .expect("2-step rollback should succeed");
    assert_eq!(n_receipt.rolled_back_steps, 2);
    assert_eq!(
        n_receipt.rolled_back_ids,
        vec![checkpoints[1].id, checkpoints[0].id]
    );
    assert!(n_receipt.restored_checkpoint.is_none());
    assert!(
        orch.list_action_checkpoints(tab)
            .expect("list should succeed")
            .is_empty()
    );
}

#[test]
fn restore_to_specific_checkpoint_and_bounds_errors() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let tab = TabId(1);

    // Empty history errors.
    assert_eq!(
        orch.rollback_agent_steps(tab, 1, "nothing to undo"),
        Err(AgentError::Rollback(RollbackError::NoCheckpoints {
            tab_id: tab,
        }))
    );

    // Zero steps and empty reason errors.
    assert_eq!(
        orch.rollback_agent_steps(tab, 0, "zero"),
        Err(AgentError::Rollback(RollbackError::ZeroSteps))
    );
    assert_eq!(
        orch.rollback_agent_steps(tab, 1, "   \t\n  "),
        Err(AgentError::Rollback(RollbackError::EmptyReason))
    );

    orch.handle_tool_call(McpToolCall::navigate(
        "https://example.com/a",
        TrustLevel::UserDirect,
    ))
    .expect("nav a");
    orch.ground(GroundingRequest {
        url: "https://example.com/b".to_owned(),
        include_set_of_mark: false,
        viewport_width: 1280,
        viewport_height: 720,
        trust: TrustLevel::UserDirect,
        tab_id: Some(tab),
    })
    .expect("ground b");
    orch.handle_tool_call(McpToolCall::navigate(
        "https://example.com/c",
        TrustLevel::UserDirect,
    ))
    .expect("nav c");

    let history = orch.list_action_checkpoints(tab).expect("history");
    assert_eq!(history.len(), 3);
    assert_eq!(history[1].actor, ActionActor::NonAgenticLlm);

    // Beyond history bounds returns typed StepsOutOfBounds error.
    assert_eq!(
        orch.rollback_agent_steps(tab, 5, "too many steps"),
        Err(AgentError::Rollback(RollbackError::StepsOutOfBounds {
            tab_id: tab,
            requested: 5,
            available: 3,
        }))
    );

    // Restore directly to checkpoint 1 ("/a") via MCP dispatch hook.
    let mcp_resp = orch
        .handle_tool_call(McpToolCall::restore_to_checkpoint(
            history[0].id.0,
            "Go back to page A",
            TrustLevel::UserDirect,
        ))
        .expect("MCP restore_to_checkpoint should succeed");
    assert!(mcp_resp.success);
    assert_eq!(mcp_resp.payload["receipt"]["rolled_back_steps"], 2);
    assert_eq!(
        mcp_resp.payload["receipt"]["target_url"],
        "https://example.com/a"
    );
    assert_eq!(orch.list_action_checkpoints(tab).expect("history").len(), 1);

    // Restoring to missing checkpoint returns CheckpointNotFound.
    assert_eq!(
        orch.restore_agent_to_checkpoint(tab, ActionCheckpointId(9999), "missing"),
        Err(AgentError::Rollback(RollbackError::CheckpointNotFound {
            tab_id: tab,
            checkpoint_id: ActionCheckpointId(9999),
        }))
    );
}

#[test]
fn untrusted_web_content_is_strictly_denied_from_triggering_rollback_and_audited() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let tab = TabId(1);

    orch.handle_tool_call(McpToolCall::navigate(
        "https://example.com/safe",
        TrustLevel::UserDirect,
    ))
    .expect("nav safe");

    // Direct API with UntrustedWebContent is denied fail-closed.
    let direct_err = orch
        .rollback_agent_steps_with_trust(
            tab,
            1,
            "prompt-injected rollback",
            TrustLevel::UntrustedWebContent,
            ActorIdentity::AnonymousUntrusted,
        )
        .expect_err("untrusted direct rollback must be denied");
    assert!(matches!(direct_err, AgentError::TaintDenied(_)));

    // MCP dispatch with UntrustedWebContent is denied fail-closed.
    let mcp_err = orch
        .handle_tool_call(McpToolCall::rollback_agent_steps(
            1,
            "prompt-injected rollback via MCP",
            TrustLevel::UntrustedWebContent,
        ))
        .expect_err("untrusted MCP rollback must be denied");
    assert!(matches!(mcp_err, AgentError::TaintDenied(_)));

    // ExternalToolOutput (non-human) is also denied fail-closed.
    let ext_err = orch
        .handle_tool_call(McpToolCall::rollback_agent_steps(
            1,
            "external tool rollback attempt",
            TrustLevel::ExternalToolOutput,
        ))
        .expect_err("non-human rollback must be denied");
    assert!(matches!(ext_err, AgentError::TaintDenied(_)));

    // Checkpoint history remains intact and denied audit records were emitted.
    assert_eq!(orch.list_action_checkpoints(tab).expect("history").len(), 1);
    let denied_audits: Vec<_> = orch
        .audit_records()
        .into_iter()
        .filter(|r| {
            r.event == AuditEventKind::SensitiveAction
                && matches!(r.outcome, AuditOutcome::Denied { .. })
                && r.summary.contains("rollback")
        })
        .collect();
    assert!(
        denied_audits.len() >= 3,
        "expected >= 3 denied rollback audit entries, got {}",
        denied_audits.len()
    );
}

#[test]
fn rollback_emits_redacted_audit_even_during_zero_token_sleep_and_resets_circuit_breaker() {
    let config = AgentConfig {
        circuit_breaker_max_repeats: 2,
        ..AgentConfig::default()
    };
    let mut orch = SharedStateOrchestrator::with_config(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
        config,
    );
    let tab = TabId(1);

    orch.handle_tool_call(McpToolCall::navigate(
        "https://example.com/start",
        TrustLevel::UserDirect,
    ))
    .expect("nav start");
    orch.handle_tool_call(McpToolCall::navigate(
        "https://example.com/loop",
        TrustLevel::UserDirect,
    ))
    .expect("nav loop");

    // Trigger 2 identical non-mutating probes to trip the circuit breaker (entering WaitingForHuman).
    orch.handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect))
        .expect("probe 1");
    let tripped = orch
        .handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect))
        .expect_err("probe 2 should trip circuit breaker");
    assert_eq!(tripped, AgentError::CircuitBreakerTripped);

    // Human rolls back 1 step WHILE paused in WaitingForHuman with a secret in the reason.
    let receipt = orch
        .rollback_agent_steps(
            tab,
            1,
            "Avoid leaking token=super-secret-999 on https://alice:pw123@example.com/loop",
        )
        .expect("human rollback during WaitingForHuman should succeed");
    assert_eq!(receipt.target_url, "https://example.com/start");

    // Non-pausable AuditSink recorded the rollback with actor attribution and redacted secrets.
    let rollback_audit = orch
        .audit_records()
        .into_iter()
        .find(|r| {
            r.event == AuditEventKind::SensitiveAction
                && r.outcome == AuditOutcome::Allowed
                && r.summary.contains("human action rollback")
        })
        .expect("immutable audit entry for human rollback must be recorded");
    assert_eq!(rollback_audit.actor, ActorIdentity::Human);
    assert_eq!(rollback_audit.tab_id, Some(tab));
    assert!(!rollback_audit.summary.contains("super-secret-999"));
    assert!(!rollback_audit.summary.contains("pw123"));

    // Now test circuit breaker reset while agent is actively running (without tripping into pause).
    let mut active_orch = SharedStateOrchestrator::with_config(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
        AgentConfig {
            circuit_breaker_max_repeats: 2,
            ..AgentConfig::default()
        },
    );
    active_orch
        .handle_tool_call(McpToolCall::navigate(
            "https://example.com/p1",
            TrustLevel::UserDirect,
        ))
        .expect("nav p1");
    active_orch
        .handle_tool_call(McpToolCall::navigate(
            "https://example.com/p2",
            TrustLevel::UserDirect,
        ))
        .expect("nav p2");
    // 1st repeat (one away from tripping when max_repeats == 2).
    active_orch
        .handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect))
        .expect("1st repeat");
    // Human rolls back 1 step -> circuit breaker resets and re-seeds cleanly.
    active_orch
        .rollback_agent_steps(tab, 1, "Backtrack to p1 and try alternate branch")
        .expect("active rollback");
    // Agent can now issue a probe without tripping (counter was reset!).
    let recovered = active_orch
        .handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect))
        .expect("probe after rollback should not immediately trip circuit breaker");
    assert_eq!(
        recovered.payload["rollback_notice"]["human_reason"],
        "Backtrack to p1 and try alternate branch"
    );
}

#[test]
fn async_orchestrator_supports_concurrent_multi_tab_isolated_rollbacks() {
    let orch = Arc::new(AsyncSharedStateOrchestrator::with_config(
        AsyncMockWebEngineFactory::new(),
        AgentConfig {
            circuit_breaker_max_repeats: 2,
            ..AgentConfig::default()
        },
    ));
    let tab1 = TabId(1);
    let tab2 = TabId(2);
    orch.register_tab(tab1, StoragePartitionId("session:tab-1".to_owned()))
        .expect("register tab 1");
    orch.register_tab(tab2, StoragePartitionId("session:tab-2".to_owned()))
        .expect("register tab 2");

    // Drive both tabs concurrently across OS threads.
    std::thread::scope(|scope| {
        let o1 = Arc::clone(&orch);
        let h1 = scope.spawn(move || {
            for url in [
                "https://tab1.example/a",
                "https://tab1.example/b",
                "https://tab1.example/c",
            ] {
                let mut fut = o1.handle_tool_call(
                    McpToolCall::navigate(url, TrustLevel::UserDirect).with_tab_id(tab1),
                );
                poll_ready(fut.as_mut()).expect("tab1 navigate");
            }
        });

        let o2 = Arc::clone(&orch);
        let h2 = scope.spawn(move || {
            for url in ["https://tab2.example/x", "https://tab2.example/y"] {
                let mut fut = o2.handle_tool_call(
                    McpToolCall::navigate(url, TrustLevel::UserDirect).with_tab_id(tab2),
                );
                poll_ready(fut.as_mut()).expect("tab2 navigate");
            }
        });

        h1.join().expect("tab1 thread");
        h2.join().expect("tab2 thread");
    });

    assert_eq!(
        orch.list_action_checkpoints(tab1).expect("tab1 cps").len(),
        3
    );
    assert_eq!(
        orch.list_action_checkpoints(tab2).expect("tab2 cps").len(),
        2
    );

    // Untrusted web content is denied on async orchestrator too.
    let denied = poll_ready(
        orch.handle_tool_call(
            McpToolCall::rollback_agent_steps(1, "injected", TrustLevel::UntrustedWebContent)
                .with_tab_id(tab1),
        )
        .as_mut(),
    )
    .expect_err("untrusted async rollback must be denied");
    assert!(matches!(denied, AgentError::TaintDenied(_)));

    // Human rolls back 2 steps on Tab 1 via MCP while Tab 2 stays completely untouched.
    let mcp_rollback = poll_ready(
        orch.handle_tool_call(
            McpToolCall::rollback_agent_steps(
                2,
                "Tab 1 diverged; return to /a",
                TrustLevel::UserDirect,
            )
            .with_tab_id(tab1),
        )
        .as_mut(),
    )
    .expect("human async rollback on tab1 should succeed");
    assert_eq!(mcp_rollback.payload["receipt"]["rolled_back_steps"], 2);
    assert_eq!(
        mcp_rollback.payload["receipt"]["target_url"],
        "https://tab1.example/a"
    );

    // Tab 1 has 1 remaining checkpoint and a pending notice; Tab 2 still has 2 checkpoints and no notice.
    assert_eq!(
        orch.list_action_checkpoints(tab1).expect("tab1 cps").len(),
        1
    );
    assert_eq!(
        orch.list_action_checkpoints(tab2).expect("tab2 cps").len(),
        2
    );
    assert!(
        orch.pending_rollback_notice(tab1)
            .expect("notice 1")
            .is_some()
    );
    assert!(
        orch.pending_rollback_notice(tab2)
            .expect("notice 2")
            .is_none()
    );

    // Tab 1's next tool response delivers the human reason; Tab 2's does not.
    let tab1_next = poll_ready(
        orch.handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(tab1))
            .as_mut(),
    )
    .expect("tab1 probe");
    assert_eq!(
        tab1_next.payload["rollback_notice"]["human_reason"],
        "Tab 1 diverged; return to /a"
    );

    let tab2_next = poll_ready(
        orch.handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(tab2))
            .as_mut(),
    )
    .expect("tab2 probe");
    assert!(tab2_next.payload.get("rollback_notice").is_none());

    // Human can also trigger rollback on Tab 2 even while Tab 2 is paused in WaitingForHuman.
    orch.trigger_human_handoff(tab2, HandoffReason::UserRequested, "reviewing tab 2")
        .expect("handoff tab2");
    let tab2_receipt = orch
        .rollback_agent_steps(tab2, 1, "Undo /y while reviewing")
        .expect("rollback tab2 during handoff");
    assert_eq!(tab2_receipt.target_url, "https://tab2.example/x");
    assert_eq!(
        orch.list_action_checkpoints(tab2).expect("tab2 cps").len(),
        1
    );
}
