//! Integration and adversarial tests for Multi-Agent Text Chat Controls:
//! - Text-only inter-agent messages
//! - Maximum 10,000-character message limit (counting Unicode chars)
//! - Strict 1 message/second per-agent rate limit
//! - Automatic permanent eviction and chat ban on spam
//! - Non-pausable redacted `AuditSink` logging through `SharedStateOrchestrator` and
//!   `AsyncSharedStateOrchestrator`

use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, AsyncMcpServerInterface, AsyncSharedStateOrchestrator, BridgeChannelId,
    BridgeError, BridgeMessageRequest, MAX_BRIDGE_CHAT_MESSAGE_CHARS, McpServerInterface,
    McpToolCall, MultiAgentBridge, ParticipantDescriptor, ParticipantRole, SharedStateOrchestrator,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, InMemoryAuditSink,
    StoragePartitionId, TabId, TrustLevel,
};
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn poll_ready<F: std::future::Future + ?Sized>(mut fut: std::pin::Pin<Box<F>>) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected synchronous mock future to resolve immediately"),
    }
}

fn agent(id: &str) -> ParticipantDescriptor {
    ParticipantDescriptor::new(
        id,
        ParticipantRole::AiAgent,
        format!("AI Agent {id}"),
        TrustLevel::ExternalToolOutput,
        vec!["navigate".to_owned(), "read_dom".to_owned()],
    )
}

fn llm(id: &str) -> ParticipantDescriptor {
    ParticipantDescriptor::new(
        id,
        ParticipantRole::NonAgenticLlm,
        format!("Analyst LLM {id}"),
        TrustLevel::ExternalToolOutput,
        vec!["text_analysis".to_owned(), "summarize".to_owned()],
    )
}

fn human(id: &str) -> ParticipantDescriptor {
    ParticipantDescriptor::new(
        id,
        ParticipantRole::Human,
        "Human Operator",
        TrustLevel::UserDirect,
        vec!["all".to_owned()],
    )
}

#[test]
fn adversarial_backwards_clock_and_spam_ban_evict_llm_while_human_is_unrestricted() {
    let bridge = MultiAgentBridge::default();
    bridge.register_participant(llm("llm-spammer")).unwrap();
    bridge.register_participant(agent("agent-ok")).unwrap();
    bridge.register_participant(human("human-op")).unwrap();

    let ch = BridgeChannelId::new("chat-room");

    // Human can send rapid messages without being rate-limit banned.
    for i in 0..5 {
        bridge
            .send_message_at(
                BridgeMessageRequest::new(
                    ch.clone(),
                    "human-op",
                    None,
                    format!("directive {i}"),
                    "rapid human guidance",
                    TrustLevel::UserDirect,
                ),
                100,
            )
            .expect("human operator must not be rate-limit banned");
    }
    assert!(!bridge.is_participant_banned("human-op"));

    // NonAgenticLlm sends at t=5000ms, then attempts backwards clock skew at t=4500ms -> banned!
    bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "llm-spammer",
                None,
                "first",
                "hello",
                TrustLevel::ExternalToolOutput,
            ),
            5_000,
        )
        .expect("first llm message succeeds");

    let skew_err = bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "llm-spammer",
                None,
                "skew",
                "backwards timestamp",
                TrustLevel::ExternalToolOutput,
            ),
            4_500,
        )
        .expect_err("backwards timestamp must fail closed and ban spammer");
    assert!(matches!(
        skew_err,
        BridgeError::ParticipantPermanentlyBanned {
            ref participant_id,
            ..
        } if participant_id == "llm-spammer"
    ));
    assert!(bridge.is_participant_banned("llm-spammer"));

    // Direct message TO the banned participant is also rejected.
    let to_banned = bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch,
                "agent-ok",
                Some("llm-spammer".to_owned()),
                "to banned",
                "ping",
                TrustLevel::ExternalToolOutput,
            ),
            6_000,
        )
        .expect_err("sending to a permanently banned participant must fail");
    assert!(matches!(
        to_banned,
        BridgeError::ParticipantPermanentlyBanned {
            ref participant_id,
            ..
        } if participant_id == "llm-spammer"
    ));
}

#[test]
fn orchestrators_record_spam_ban_in_shared_non_pausable_audit_sink_and_enforce_mcp_text_controls() {
    // 1. Synchronous SharedStateOrchestrator
    let sync_sink = InMemoryAuditSink::default();
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_audit_sink(sync_sink);

    sync_orch
        .handle_tool_call(
            McpToolCall::bridge_register_participant(
                &agent("sync-spammer"),
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "sync-spammer".to_owned(),
            }),
        )
        .expect("register sync-spammer");
    sync_orch
        .handle_tool_call(
            McpToolCall::bridge_register_participant(
                &agent("sync-peer"),
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "sync-peer".to_owned(),
            }),
        )
        .expect("register sync-peer");

    let ch = BridgeChannelId::new("sync-chat");

    // Non-text binary data URI rejected via MCP bridge_send_message.
    let bad_media = sync_orch
        .handle_tool_call(
            McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
                ch.clone(),
                "sync-peer",
                None,
                "img",
                "data:image/png;base64,iVBORw0KGgo=",
                TrustLevel::ExternalToolOutput,
            ))
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "sync-peer".to_owned(),
            }),
        )
        .expect_err("media data URI must be rejected via MCP");
    assert!(matches!(
        bad_media,
        AgentError::Bridge(BridgeError::NonTextPayload(_))
    ));

    // > 10,000 char message rejected via MCP bridge_send_message.
    let too_long = sync_orch
        .handle_tool_call(
            McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
                ch.clone(),
                "sync-peer",
                None,
                "long",
                "x".repeat(MAX_BRIDGE_CHAT_MESSAGE_CHARS + 1),
                TrustLevel::ExternalToolOutput,
            ))
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "sync-peer".to_owned(),
            }),
        )
        .expect_err("10,001-char message must be rejected via MCP");
    assert!(matches!(
        too_long,
        AgentError::Bridge(BridgeError::MessageTooLong {
            chars: 10_001,
            max: 10_000,
        })
    ));

    // Trigger deterministic spam violation through the orchestrator's bridge -> AuditSink records it!
    sync_orch
        .multi_agent_bridge()
        .send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "sync-spammer",
                None,
                "msg 1",
                "first message",
                TrustLevel::ExternalToolOutput,
            ),
            10_000,
        )
        .expect("first message succeeds");

    let spam_err = sync_orch
        .multi_agent_bridge()
        .send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "sync-spammer",
                None,
                "msg 2 Bearer sk-should-not-leak-999",
                "spamming at +500ms",
                TrustLevel::ExternalToolOutput,
            ),
            10_500,
        )
        .expect_err("spam at +500ms must permanently ban sync-spammer");
    assert!(matches!(
        spam_err,
        BridgeError::ParticipantPermanentlyBanned { .. }
    ));
    assert!(
        sync_orch
            .multi_agent_bridge()
            .is_participant_banned("sync-spammer")
    );

    // Subsequent MCP send and MCP re-register fail closed with ParticipantPermanentlyBanned.
    let mcp_after_ban = sync_orch
        .handle_tool_call(
            McpToolCall::bridge_send_message(&BridgeMessageRequest::new(
                ch.clone(),
                "sync-spammer",
                None,
                "retry",
                "let me back in",
                TrustLevel::ExternalToolOutput,
            ))
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "sync-spammer".to_owned(),
            }),
        )
        .expect_err("banned agent must fail MCP send");
    assert!(matches!(
        mcp_after_ban,
        AgentError::Bridge(BridgeError::ParticipantPermanentlyBanned { .. })
    ));

    let mcp_reregister = sync_orch
        .handle_tool_call(
            McpToolCall::bridge_register_participant(
                &agent("sync-spammer"),
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "sync-spammer".to_owned(),
            }),
        )
        .expect_err("banned agent must fail MCP re-registration");
    assert!(matches!(
        mcp_reregister,
        AgentError::Bridge(BridgeError::ParticipantPermanentlyBanned { .. })
    ));

    // Verify the shared non-pausable AuditSink recorded the spam ban and never leaked secrets.
    let sync_audits = sync_orch.audit_records();
    assert!(sync_audits.iter().any(|rec| {
        rec.event == AuditEventKind::EmergencyStop
            && matches!(rec.outcome, AuditOutcome::Denied { .. })
            && rec.summary.contains("sync-spammer")
            && rec.summary.contains("permanently banned")
    }));
    assert!(
        sync_audits
            .iter()
            .all(|rec| !rec.summary.contains("sk-should-not-leak-999"))
    );

    // 2. Asynchronous AsyncSharedStateOrchestrator
    let async_sink = InMemoryAuditSink::default();
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_audit_sink(async_sink);
    async_orch
        .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
        .unwrap();

    poll_ready(
        async_orch.handle_tool_call(
            McpToolCall::bridge_register_participant(
                &agent("async-spammer"),
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "async-spammer".to_owned(),
            })
            .with_tab_id(TabId(1)),
        ),
    )
    .expect("register async-spammer");

    let async_ch = BridgeChannelId::new("async-chat");
    async_orch
        .multi_agent_bridge()
        .send_message_at(
            BridgeMessageRequest::new(
                async_ch.clone(),
                "async-spammer",
                None,
                "m1",
                "first async message",
                TrustLevel::ExternalToolOutput,
            ),
            0,
        )
        .expect("first async message succeeds");

    let async_spam_err = async_orch
        .multi_agent_bridge()
        .send_message_at(
            BridgeMessageRequest::new(
                async_ch,
                "async-spammer",
                None,
                "m2",
                "spamming at 999ms",
                TrustLevel::ExternalToolOutput,
            ),
            999,
        )
        .expect_err("async spam at 999ms must permanently ban");
    assert!(matches!(
        async_spam_err,
        BridgeError::ParticipantPermanentlyBanned { .. }
    ));
    assert!(
        async_orch
            .multi_agent_bridge()
            .is_participant_banned("async-spammer")
    );

    let async_audits = async_orch.audit_records();
    assert!(async_audits.iter().any(|rec| {
        rec.event == AuditEventKind::EmergencyStop
            && matches!(rec.outcome, AuditOutcome::Denied { .. })
            && rec.summary.contains("async-spammer")
            && rec.summary.contains("permanently banned")
    }));
}
