//! Adversarial security regression tests for `MultiAgentBridge` trust enforcement,
//! `UserDirect`-only Human registration/messaging, anti-overwrite protection, and
//! `ActorIdentity` sender binding across `SharedStateOrchestrator`,
//! `AsyncSharedStateOrchestrator`, `McpJsonRpcDispatcher`, and direct `MultiAgentBridge`.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, AsyncMcpServerInterface, AsyncSharedStateOrchestrator, BridgeChannelId,
    BridgeError, BridgeMessageRequest, LiveInspectionSnapshot, MCP_PROTOCOL_VERSION,
    McpJsonRpcDispatcher, McpServerInterface, McpToolCall, MultiAgentBridge, ParticipantDescriptor,
    ParticipantRole, SharedStateOrchestrator,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, InMemoryAuditSink,
    StoragePartitionId, TabId, TrustLevel,
};
use serde_json::json;
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Box::pin(fut);
    match Pin::as_mut(&mut pinned).poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected synchronous mock future to complete immediately"),
    }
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

fn human_desc(id: &str) -> ParticipantDescriptor {
    ParticipantDescriptor::new(
        id,
        ParticipantRole::Human,
        format!("Human {id}"),
        TrustLevel::UserDirect,
        vec![],
    )
}

#[test]
fn untrusted_mcp_caller_cannot_register_human_or_elevate_trust_or_clear_watermark() {
    // 1. Sync SharedStateOrchestrator
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_audit_sink(InMemoryAuditSink::default());

    // Untrusted caller cannot register Human with UserDirect (or even UntrustedWebContent).
    let err = sync_orch
        .handle_tool_call(McpToolCall::bridge_register_participant(
            &human_desc("canary-human"),
            TrustLevel::UntrustedWebContent,
        ))
        .expect_err("untrusted caller must not register Human participant");
    assert!(matches!(err, AgentError::TaintDenied(_)));

    let err_low_human = sync_orch
        .handle_tool_call(McpToolCall::bridge_register_participant(
            &ParticipantDescriptor::new(
                "canary-human-low",
                ParticipantRole::Human,
                "Low Human",
                TrustLevel::UntrustedWebContent,
                vec![],
            ),
            TrustLevel::UntrustedWebContent,
        ))
        .expect_err("untrusted caller must not register Human even at UntrustedWebContent");
    assert!(matches!(err_low_human, AgentError::TaintDenied(_)));

    // Untrusted caller cannot register AiAgent with elevated ExternalToolOutput max_trust_level.
    let err_elev = sync_orch
        .handle_tool_call(McpToolCall::bridge_register_participant(
            &agent_desc("elevated-agent", TrustLevel::ExternalToolOutput),
            TrustLevel::UntrustedWebContent,
        ))
        .expect_err("untrusted caller must not register ExternalToolOutput agent");
    assert!(matches!(err_elev, AgentError::TaintDenied(_)));

    // Legitimate UserDirect operator registers Human and ExternalToolOutput agent.
    sync_orch
        .handle_tool_call(McpToolCall::bridge_register_participant(
            &human_desc("real-human"),
            TrustLevel::UserDirect,
        ))
        .expect("UserDirect may register Human");
    sync_orch
        .handle_tool_call(
            McpToolCall::bridge_register_participant(
                &agent_desc("worker-1", TrustLevel::ExternalToolOutput),
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "worker-1".to_owned(),
            }),
        )
        .expect("ExternalToolOutput may register AiAgent within ceiling");

    // Seed UntrustedWebContent taint watermark on channel `main`.
    let ch = BridgeChannelId::new("main");
    sync_orch
        .handle_tool_call(
            McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
                ch.clone(),
                "worker-1",
                None,
                "taint-seed",
                "untrusted page snippet",
                TrustLevel::UntrustedWebContent,
            ))
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "worker-1".to_owned(),
            }),
        )
        .expect("agent may send UntrustedWebContent message");

    // Untrusted caller attempting to send as registered Human (even claiming actor=Human) is denied.
    let mut spoof_human = McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
        ch.clone(),
        "real-human",
        None,
        "clear-taint",
        "attempt to clear watermark",
        TrustLevel::UserDirect,
    ));
    spoof_human.trust = TrustLevel::UntrustedWebContent;
    spoof_human.actor = Some(ActorIdentity::Human);
    let err_human_send = sync_orch
        .handle_tool_call(spoof_human)
        .expect_err("untrusted caller must not send as Human");
    assert!(matches!(err_human_send, AgentError::TaintDenied(_)));

    // ExternalToolOutput caller attempting to send as Human is also denied.
    let mut ext_human = McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
        ch.clone(),
        "real-human",
        None,
        "clear-taint-ext",
        "attempt to clear watermark from ExternalToolOutput",
        TrustLevel::ExternalToolOutput,
    ));
    ext_human.trust = TrustLevel::ExternalToolOutput;
    ext_human.actor = Some(ActorIdentity::Human);
    let err_ext_human = sync_orch
        .handle_tool_call(ext_human)
        .expect_err("ExternalToolOutput caller must not send as Human");
    assert!(matches!(err_ext_human, AgentError::TaintDenied(_)));

    // Verify channel `main` STILL carries UntrustedWebContent taint watermark:
    // worker-1 sending an ExternalToolOutput message is blocked by taint monotonicity.
    let still_tainted = sync_orch.multi_agent_bridge().send_message_at_with_trust(
        BridgeMessageRequest::new(
            ch.clone(),
            "worker-1",
            None,
            "after-spoof",
            "attempt external trust on tainted channel",
            TrustLevel::ExternalToolOutput,
        ),
        TrustLevel::ExternalToolOutput,
        u64::MAX - 10,
    );
    assert!(matches!(
        still_tainted,
        Err(BridgeError::TaintEscalationDenied {
            effective_max: TrustLevel::UntrustedWebContent,
            ..
        })
    ));

    // Redacted non-pausable AuditSink recorded the denials.
    assert!(sync_orch.audit_records().iter().any(|rec| {
        rec.event == AuditEventKind::TaintDecision
            && matches!(rec.outcome, AuditOutcome::Denied { .. })
    }));

    // 2. AsyncSharedStateOrchestrator parity
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    async_orch
        .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
        .unwrap();

    let async_err = poll_ready(
        async_orch.handle_tool_call(
            McpToolCall::bridge_register_participant(
                &human_desc("async-canary-human"),
                TrustLevel::UntrustedWebContent,
            )
            .with_tab_id(TabId(1)),
        ),
    )
    .expect_err("async orchestrator must deny untrusted Human registration");
    assert!(matches!(async_err, AgentError::TaintDenied(_)));
}

#[test]
fn anti_overwrite_blocks_replacing_human_higher_trust_active_banned_and_terminated_participants() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    orch.handle_tool_call(McpToolCall::bridge_register_participant(
        &human_desc("human-op"),
        TrustLevel::UserDirect,
    ))
    .expect("register human-op");
    orch.handle_tool_call(McpToolCall::bridge_register_participant(
        &agent_desc("legit-agent", TrustLevel::ExternalToolOutput),
        TrustLevel::UserDirect,
    ))
    .expect("register legit-agent");

    // Untrusted caller cannot overwrite existing Human participant.
    let overwrite_human = orch
        .handle_tool_call(McpToolCall::bridge_register_participant(
            &agent_desc("human-op", TrustLevel::UntrustedWebContent),
            TrustLevel::UntrustedWebContent,
        ))
        .expect_err("must not overwrite Human participant");
    assert!(matches!(overwrite_human, AgentError::TaintDenied(_)));

    // Untrusted caller cannot overwrite higher-trust AiAgent participant.
    let overwrite_higher = orch
        .handle_tool_call(McpToolCall::bridge_register_participant(
            &agent_desc("legit-agent", TrustLevel::UntrustedWebContent),
            TrustLevel::UntrustedWebContent,
        ))
        .expect_err("must not overwrite higher-trust participant");
    assert!(matches!(overwrite_higher, AgentError::TaintDenied(_)));

    // Even same-trust caller cannot silently overwrite an active participant.
    let overwrite_same = orch
        .handle_tool_call(
            McpToolCall::bridge_register_participant(
                &agent_desc("legit-agent", TrustLevel::ExternalToolOutput),
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "legit-agent".to_owned(),
            }),
        )
        .expect_err("must not overwrite active participant");
    assert!(matches!(
        overwrite_same,
        AgentError::Bridge(BridgeError::InvalidParticipant(_))
    ));

    // Direct bridge anti-overwrite + trust-checked send verification.
    let bridge = MultiAgentBridge::default();
    bridge
        .register_participant_with_trust(human_desc("h1"), TrustLevel::UserDirect)
        .expect("UserDirect registers human");
    assert!(matches!(
        bridge.register_participant_with_trust(human_desc("h2"), TrustLevel::ExternalToolOutput),
        Err(BridgeError::HumanAuthorizationRequired(_))
    ));
    assert!(matches!(
        bridge.send_message_with_trust(
            BridgeMessageRequest::new(
                "main",
                "h1",
                None,
                "spoof",
                "untrusted human send",
                TrustLevel::UserDirect,
            ),
            TrustLevel::UntrustedWebContent,
        ),
        Err(BridgeError::HumanAuthorizationRequired(_))
    ));
}

#[test]
fn sender_identity_binding_prevents_spoofing_and_cross_actor_spam_bans_over_jsonrpc() {
    let dispatcher = McpJsonRpcDispatcher::new().with_max_trust_level(TrustLevel::UserDirect);
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
        .with_audit_sink(InMemoryAuditSink::default());

    // Initialize MCP session.
    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {} }
    })
    .to_string();
    let init_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &init)
        .expect("init response");
    assert!(init_resp.error.is_none());

    // Register legit-agent as UserDirect over JSON-RPC.
    let reg = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "bridge_register_participant",
            "trust_level": "user_direct",
            "arguments": {
                "participant_id": "legit-agent",
                "role": "ai_agent",
                "display_name": "Legit Agent",
                "max_trust_level": "external_tool_output",
                "allowed_capabilities": []
            }
        }
    })
    .to_string();
    let reg_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &reg)
        .expect("reg response");
    assert!(reg_resp.error.is_none(), "reg_resp error: {reg_resp:?}");
    assert_eq!(
        reg_resp.result.as_ref().and_then(|r| r.get("isError")),
        Some(&json!(false))
    );

    // Proof Call 3 & 4 over JSON-RPC: untrusted caller attempts to spoof sender_id="legit-agent"
    // with trust_level="external_tool_output" twice rapidly (also test untrusted trust_level).
    for (id, claimed_trust) in [
        (3, "external_tool_output"),
        (4, "external_tool_output"),
        (5, "untrusted_web_content"),
        (6, "untrusted_web_content"),
    ] {
        let spoof = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "bridge_send_message",
                "trust_level": "untrusted_web_content",
                "arguments": {
                    "channel_id": "main",
                    "sender_id": "legit-agent",
                    "payload_summary": format!("inert-marker-{id}"),
                    "payload_body": format!("inert-marker-body-{id}"),
                    "trust_level": claimed_trust
                }
            }
        })
        .to_string();
        let resp = dispatcher
            .handle_raw_json_sync(&mut orch, &spoof)
            .expect("spoof response");
        let is_rejected = resp.error.is_some()
            || resp.result.as_ref().and_then(|r| r.get("isError")) == Some(&json!(true));
        assert!(is_rejected, "spoof call {id} must be rejected: {resp:?}");
    }

    // Mismatched AutonomousAgent actor (`untrusted-caller`) spoofing `legit-agent` twice rapidly.
    for i in 1..=2 {
        let mut spoof_call = McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
            "main",
            "legit-agent",
            None,
            format!("spoof-rapid-{i}"),
            format!("spoof-body-{i}"),
            TrustLevel::ExternalToolOutput,
        ));
        spoof_call.trust = TrustLevel::UntrustedWebContent;
        spoof_call.actor = Some(ActorIdentity::AutonomousAgent {
            agent_id: "untrusted-caller".to_owned(),
        });
        let err = orch
            .handle_tool_call(spoof_call)
            .expect_err("mismatched actor spoof must be denied");
        assert!(matches!(err, AgentError::TaintDenied(_)));
    }

    // AnonymousUntrusted (omitted actor) attempting to send as legit-agent is also rejected.
    let anon = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "bridge_send_message",
            "trust_level": "external_tool_output",
            "arguments": {
                "channel_id": "main",
                "sender_id": "legit-agent",
                "payload_summary": "anon-spoof",
                "payload_body": "anon-spoof-body",
                "trust_level": "external_tool_output"
            }
        }
    })
    .to_string();
    let anon_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &anon)
        .expect("anon response");
    assert!(
        anon_resp.error.is_some()
            || anon_resp.result.as_ref().and_then(|r| r.get("isError")) == Some(&json!(true))
    );

    // Verify legit-agent is NOT banned and remains active in bridge_inspect_stream.
    assert!(
        !orch
            .multi_agent_bridge()
            .is_participant_banned("legit-agent")
    );
    assert_eq!(
        orch.multi_agent_bridge().participant_role("legit-agent"),
        Some(ParticipantRole::AiAgent)
    );

    let inspect = orch
        .handle_tool_call(McpToolCall::bridge_inspect_stream(
            0,
            20,
            TrustLevel::UserDirect,
        ))
        .expect("inspect stream");
    let snap: LiveInspectionSnapshot =
        serde_json::from_value(inspect.payload["snapshot"].clone()).unwrap();
    assert!(snap.banned_participants.is_empty());
    assert!(snap.messages.is_empty());

    // Legitimate legit-agent with matching actor and trust <= call.trust still succeeds!
    let legit_resp = orch
        .handle_tool_call(
            McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
                "main",
                "legit-agent",
                None,
                "legit-msg",
                "legit-body",
                TrustLevel::ExternalToolOutput,
            ))
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "legit-agent".to_owned(),
            }),
        )
        .expect("matching legit-agent send must succeed");
    assert!(legit_resp.success);
}

#[test]
fn legitimate_human_agent_and_llm_succeed_while_cross_role_spoofing_fails() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    orch.handle_tool_call(McpToolCall::bridge_register_participant(
        &human_desc("op-1"),
        TrustLevel::UserDirect,
    ))
    .expect("register human");
    orch.handle_tool_call(
        McpToolCall::bridge_register_participant(
            &agent_desc("agent-1", TrustLevel::ExternalToolOutput),
            TrustLevel::ExternalToolOutput,
        )
        .with_actor(ActorIdentity::AutonomousAgent {
            agent_id: "agent-1".to_owned(),
        }),
    )
    .expect("register agent");
    orch.handle_tool_call(
        McpToolCall::bridge_register_participant(
            &llm_desc("llm-1", TrustLevel::ExternalToolOutput),
            TrustLevel::ExternalToolOutput,
        )
        .with_actor(ActorIdentity::HeadlessGrounding {
            client_id: "llm-1".to_owned(),
        }),
    )
    .expect("register llm");

    let ch = BridgeChannelId::new("collab");

    // Cross-role spoofing fails closed:
    // - AutonomousAgent cannot send as NonAgenticLlm even with matching string ID
    let cross_1 = orch
        .handle_tool_call(
            McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
                ch.clone(),
                "llm-1",
                None,
                "spoof",
                "agent pretending to be llm",
                TrustLevel::ExternalToolOutput,
            ))
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "llm-1".to_owned(),
            }),
        )
        .expect_err("AutonomousAgent must not send as NonAgenticLlm");
    assert!(matches!(cross_1, AgentError::TaintDenied(_)));

    // - HeadlessGrounding cannot send as AiAgent even with matching string ID
    let cross_2 = orch
        .handle_tool_call(
            McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
                ch.clone(),
                "agent-1",
                None,
                "spoof",
                "llm pretending to be agent",
                TrustLevel::ExternalToolOutput,
            ))
            .with_actor(ActorIdentity::HeadlessGrounding {
                client_id: "agent-1".to_owned(),
            }),
        )
        .expect_err("HeadlessGrounding must not send as AiAgent");
    assert!(matches!(cross_2, AgentError::TaintDenied(_)));

    // - Human actor cannot spoof AiAgent
    let mut human_as_agent = McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
        ch.clone(),
        "agent-1",
        None,
        "spoof",
        "human pretending to be agent",
        TrustLevel::ExternalToolOutput,
    ));
    human_as_agent.trust = TrustLevel::UserDirect;
    human_as_agent.actor = Some(ActorIdentity::Human);
    let cross_3 = orch
        .handle_tool_call(human_as_agent)
        .expect_err("Human actor must not send as AiAgent");
    assert!(matches!(cross_3, AgentError::TaintDenied(_)));

    // Legitimate calls succeed:
    let ok_human = orch
        .handle_tool_call(
            McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
                ch.clone(),
                "op-1",
                None,
                "directive",
                "proceed safely",
                TrustLevel::UserDirect,
            ))
            .with_actor(ActorIdentity::Human),
        )
        .expect("UserDirect Human sending as Human succeeds");
    assert!(ok_human.success);

    let ok_agent = orch
        .handle_tool_call(
            McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
                ch.clone(),
                "agent-1",
                Some("llm-1".to_owned()),
                "query",
                "summarize findings",
                TrustLevel::ExternalToolOutput,
            ))
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "agent-1".to_owned(),
            }),
        )
        .expect("matching AutonomousAgent succeeds");
    assert!(ok_agent.success);

    let ok_llm = orch
        .handle_tool_call(
            McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
                ch,
                "llm-1",
                Some("agent-1".to_owned()),
                "summary",
                "concise grounded summary",
                TrustLevel::ExternalToolOutput,
            ))
            .with_actor(ActorIdentity::HeadlessGrounding {
                client_id: "llm-1".to_owned(),
            }),
        )
        .expect("matching HeadlessGrounding succeeds");
    assert!(ok_llm.success);
}
