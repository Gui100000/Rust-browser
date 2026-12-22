//! Regression tests for Red-Team P1 fix: fail-closed server-bound actor matching,
//! server-verified audit attribution, and hard participant/channel caps on
//! `bridge_register_participant` and `MultiAgentBridge`.

#![forbid(unsafe_code)]

use agent_mcp::{
    AgentError, BridgeChannelId, BridgeError, BridgeMessageRequest, MCP_ERR_TAINT_DENIED,
    MCP_PROTOCOL_VERSION, McpJsonRpcDispatcher, McpServerInterface, McpToolCall, MultiAgentBridge,
    ParticipantDescriptor, ParticipantRole, SharedStateOrchestrator,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, InMemoryAuditSink, TrustLevel,
};
use serde_json::json;
use web_engine::MockWebEngine;

fn init_rpc(dispatcher: &McpJsonRpcDispatcher, orch: &mut SharedStateOrchestrator<MockWebEngine>) {
    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {} }
    })
    .to_string();
    let resp = dispatcher
        .handle_raw_json_sync(orch, &init)
        .expect("initialize response");
    assert!(resp.error.is_none(), "init error: {resp:?}");
}

fn agent_desc(id: &str, trust: TrustLevel) -> ParticipantDescriptor {
    ParticipantDescriptor::new(
        id,
        ParticipantRole::AiAgent,
        format!("Agent {id}"),
        trust,
        vec![],
    )
}

fn llm_desc(id: &str, trust: TrustLevel) -> ParticipantDescriptor {
    ParticipantDescriptor::new(
        id,
        ParticipantRole::NonAgenticLlm,
        format!("LLM {id}"),
        trust,
        vec!["text_analysis".to_owned()],
    )
}

#[test]
fn default_untrusted_dispatcher_cannot_squat_planner_agent_or_flood_200_ids() {
    let dispatcher = McpJsonRpcDispatcher::new();
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
        .with_audit_sink(InMemoryAuditSink::default());
    init_rpc(&dispatcher, &mut orch);

    // Attempt to squat `planner-agent` from default untrusted dispatcher.
    let squat = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "bridge_register_participant",
            "arguments": {
                "participant_id": "planner-agent",
                "role": "ai_agent",
                "display_name": "Squatted Planner",
                "max_trust_level": "untrusted_web_content",
                "allowed_capabilities": []
            }
        }
    })
    .to_string();
    let squat_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &squat)
        .expect("squat response");
    let squat_err = squat_resp
        .error
        .expect("default untrusted caller must be rejected fail-closed");
    assert_eq!(squat_err.code, MCP_ERR_TAINT_DENIED);
    assert!(
        squat_err.message.contains("Untrusted web content"),
        "expected plain-language denial, got: {}",
        squat_err.message
    );

    // Attempt to flood 200 distinct participant IDs from default untrusted dispatcher.
    for idx in 0..200_u64 {
        let flood = json!({
            "jsonrpc": "2.0",
            "id": 10 + idx,
            "method": "tools/call",
            "params": {
                "name": "bridge_register_participant",
                "arguments": {
                    "participant_id": format!("flood-agent-{idx}"),
                    "role": "ai_agent",
                    "display_name": format!("Flood {idx}"),
                    "max_trust_level": "untrusted_web_content",
                    "allowed_capabilities": []
                }
            }
        })
        .to_string();
        let resp = dispatcher
            .handle_raw_json_sync(&mut orch, &flood)
            .expect("flood response");
        let err = resp
            .error
            .expect("flood registration must be rejected fail-closed");
        assert_eq!(err.code, MCP_ERR_TAINT_DENIED);
    }

    assert!(
        orch.multi_agent_bridge().participants().is_empty(),
        "bridge state must remain completely unmodified after untrusted squat/flood"
    );
}

#[test]
fn authenticated_caller_must_match_server_bound_actor_identity_unless_privileged() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
        .with_audit_sink(InMemoryAuditSink::default());

    // 1. ExternalToolOutput without bound actor (`AnonymousUntrusted`) is denied fail-closed.
    let unbound_dispatcher =
        McpJsonRpcDispatcher::new().with_max_trust_level(TrustLevel::ExternalToolOutput);
    init_rpc(&unbound_dispatcher, &mut orch);
    let unbound_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "bridge_register_participant",
            "trust_level": "external_tool_output",
            "arguments": {
                "participant_id": "worker-1",
                "role": "ai_agent",
                "display_name": "Worker 1",
                "max_trust_level": "external_tool_output",
                "allowed_capabilities": []
            }
        }
    })
    .to_string();
    let unbound_resp = unbound_dispatcher
        .handle_raw_json_sync(&mut orch, &unbound_req)
        .expect("unbound response");
    assert_eq!(
        unbound_resp.error.expect("unbound caller denied").code,
        MCP_ERR_TAINT_DENIED
    );

    // 2. Authenticated agent bound to `worker-1` cannot register `planner-agent` or wrong role.
    let bound_dispatcher = McpJsonRpcDispatcher::new()
        .with_max_trust_level(TrustLevel::ExternalToolOutput)
        .with_bound_actor(Some(ActorIdentity::AutonomousAgent {
            agent_id: "worker-1".to_owned(),
        }));

    let spoof_id = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "bridge_register_participant",
            "trust_level": "external_tool_output",
            "arguments": {
                "participant_id": "planner-agent",
                "role": "ai_agent",
                "display_name": "Planner",
                "max_trust_level": "external_tool_output",
                "allowed_capabilities": []
            }
        }
    })
    .to_string();
    let spoof_resp = bound_dispatcher
        .handle_raw_json_sync(&mut orch, &spoof_id)
        .expect("spoof response");
    assert_eq!(
        spoof_resp.error.expect("mismatched ID denied").code,
        MCP_ERR_TAINT_DENIED
    );

    let wrong_role = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "bridge_register_participant",
            "trust_level": "external_tool_output",
            "arguments": {
                "participant_id": "worker-1",
                "role": "non_agentic_llm",
                "display_name": "Wrong Role",
                "max_trust_level": "external_tool_output",
                "allowed_capabilities": ["text_analysis"]
            }
        }
    })
    .to_string();
    let role_resp = bound_dispatcher
        .handle_raw_json_sync(&mut orch, &wrong_role)
        .expect("wrong role response");
    assert_eq!(
        role_resp.error.expect("mismatched role denied").code,
        MCP_ERR_TAINT_DENIED
    );

    // 3. Matching bound actor succeeds.
    let ok_self = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "bridge_register_participant",
            "trust_level": "external_tool_output",
            "arguments": {
                "participant_id": "worker-1",
                "role": "ai_agent",
                "display_name": "Worker 1",
                "max_trust_level": "external_tool_output",
                "allowed_capabilities": []
            }
        }
    })
    .to_string();
    let ok_resp = bound_dispatcher
        .handle_raw_json_sync(&mut orch, &ok_self)
        .expect("matching self-registration response");
    assert!(ok_resp.error.is_none(), "expected success: {ok_resp:?}");

    // 4. TrustedSystem and UserDirect in-process orchestrator flows still succeed for arbitrary IDs.
    orch.handle_tool_call(
        McpToolCall::bridge_register_participant(
            &agent_desc("planner-agent", TrustLevel::ExternalToolOutput),
            TrustLevel::TrustedSystem,
        )
        .with_actor(ActorIdentity::Human),
    )
    .expect("TrustedSystem orchestrator flow must remain allowed");

    orch.handle_tool_call(
        McpToolCall::bridge_register_participant(
            &llm_desc("analyst-llm", TrustLevel::ExternalToolOutput),
            TrustLevel::UserDirect,
        )
        .with_actor(ActorIdentity::Human),
    )
    .expect("UserDirect orchestrator flow must remain allowed");
}

#[test]
fn bridge_audit_records_attribute_server_verified_actor_not_self_declared_participant_id() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
        .with_audit_sink(InMemoryAuditSink::default());

    // Local Human operator registers `planner-agent` on behalf of the system.
    orch.handle_tool_call(
        McpToolCall::bridge_register_participant(
            &agent_desc("planner-agent", TrustLevel::ExternalToolOutput),
            TrustLevel::UserDirect,
        )
        .with_actor(ActorIdentity::Human),
    )
    .expect("UserDirect Human registers planner-agent");

    let audits = orch.audit_records();
    let reg_record = audits
        .iter()
        .find(|rec| {
            rec.event == AuditEventKind::McpToolCall
                && rec.outcome == AuditOutcome::Allowed
                && rec
                    .summary
                    .contains("bridge registered participant `planner-agent`")
        })
        .expect("bridge registration audit record must exist");
    assert_eq!(
        reg_record.actor,
        ActorIdentity::Human,
        "audit record must attribute the server-verified Human actor rather than self-declared planner-agent"
    );

    // Direct bridge call with explicit server-verified actor also attributes that actor on denial.
    let bridge = MultiAgentBridge::default();
    let err = bridge
        .register_participant_with_actor(
            ParticipantDescriptor::new(
                "spoofed-llm",
                ParticipantRole::NonAgenticLlm,
                "Spoofed LLM",
                TrustLevel::ExternalToolOutput,
                vec!["run_terminal_command".to_owned()],
            ),
            TrustLevel::ExternalToolOutput,
            ActorIdentity::HeadlessGrounding {
                client_id: "verified-client".to_owned(),
            },
        )
        .expect_err("privileged capability on NonAgenticLlm must be denied");
    assert!(matches!(err, BridgeError::NonAgenticPrivilegeDenied { .. }));

    let bridge_audits = bridge.audit_records();
    let denied = bridge_audits
        .iter()
        .find(|rec| matches!(rec.outcome, AuditOutcome::Denied { .. }))
        .expect("denial audit record must exist");
    assert_eq!(
        denied.actor,
        ActorIdentity::HeadlessGrounding {
            client_id: "verified-client".to_owned(),
        }
    );
}

#[test]
fn participant_and_channel_caps_are_enforced_fail_closed() {
    // 1. MAX_BRIDGE_PARTICIPANTS cap on MultiAgentBridge
    let bridge = MultiAgentBridge::default();
    for idx in 0..MultiAgentBridge::MAX_BRIDGE_PARTICIPANTS {
        bridge
            .register_participant(agent_desc(
                &format!("agent-{idx}"),
                TrustLevel::ExternalToolOutput,
            ))
            .expect("registration within MAX_BRIDGE_PARTICIPANTS should succeed");
    }
    assert_eq!(
        bridge.participants().len(),
        MultiAgentBridge::MAX_BRIDGE_PARTICIPANTS
    );

    let overflow = bridge
        .register_participant(agent_desc("agent-overflow", TrustLevel::ExternalToolOutput))
        .expect_err("exceeding MAX_BRIDGE_PARTICIPANTS must fail closed");
    assert!(matches!(overflow, BridgeError::InvalidParticipant(_)));
    assert!(
        overflow.to_string().contains("participant limit"),
        "expected plain-language cap error, got: {overflow}"
    );
    assert_eq!(
        bridge.participants().len(),
        MultiAgentBridge::MAX_BRIDGE_PARTICIPANTS
    );

    // 2. MAX_BRIDGE_CHANNELS cap enforced via MCP bridge_send_message
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
        .with_audit_sink(InMemoryAuditSink::default());
    let human = ParticipantDescriptor::new(
        "human-op",
        ParticipantRole::Human,
        "Human Operator",
        TrustLevel::UserDirect,
        vec![],
    );
    orch.handle_tool_call(
        McpToolCall::bridge_register_participant(&human, TrustLevel::UserDirect)
            .with_actor(ActorIdentity::Human),
    )
    .expect("register human-op");

    for idx in 0..MultiAgentBridge::MAX_BRIDGE_CHANNELS {
        let ch = BridgeChannelId::new(format!("ch-{idx}"));
        orch.handle_tool_call(
            McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
                ch,
                "human-op",
                None,
                "init",
                "opening channel",
                TrustLevel::UserDirect,
            ))
            .with_actor(ActorIdentity::Human),
        )
        .expect("channel within MAX_BRIDGE_CHANNELS should succeed");
    }
    assert_eq!(
        orch.multi_agent_bridge().channel_count(),
        MultiAgentBridge::MAX_BRIDGE_CHANNELS
    );

    // Opening one more distinct channel fails closed.
    let ch_overflow = orch
        .handle_tool_call(
            McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
                BridgeChannelId::new("ch-overflow"),
                "human-op",
                None,
                "overflow",
                "should be blocked",
                TrustLevel::UserDirect,
            ))
            .with_actor(ActorIdentity::Human),
        )
        .expect_err("exceeding MAX_BRIDGE_CHANNELS must fail closed");
    assert!(matches!(
        ch_overflow,
        AgentError::Bridge(BridgeError::InvalidChannelId(_))
    ));
    assert!(
        ch_overflow.to_string().contains("channel limit"),
        "expected plain-language channel cap error, got: {ch_overflow}"
    );

    // Sending to an ALREADY existing channel still works at capacity!
    orch.handle_tool_call(
        McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
            BridgeChannelId::new("ch-0"),
            "human-op",
            None,
            "existing",
            "existing channel still works at cap",
            TrustLevel::UserDirect,
        ))
        .with_actor(ActorIdentity::Human),
    )
    .expect("sending to an existing channel at capacity must still succeed");
}
