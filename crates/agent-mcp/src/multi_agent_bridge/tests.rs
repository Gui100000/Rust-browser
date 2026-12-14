use browser_core::TrustLevel;

use super::*;

fn sample_agent(id: &str) -> ParticipantDescriptor {
    ParticipantDescriptor::new(
        id,
        ParticipantRole::AiAgent,
        format!("Agent {id}"),
        TrustLevel::ExternalToolOutput,
        vec!["navigate".to_owned(), "read_dom".to_owned()],
    )
}

fn sample_llm(id: &str) -> ParticipantDescriptor {
    ParticipantDescriptor::new(
        id,
        ParticipantRole::NonAgenticLlm,
        format!("LLM {id}"),
        TrustLevel::ExternalToolOutput,
        vec!["text_analysis".to_owned(), "summarize".to_owned()],
    )
}

#[test]
fn non_agentic_llm_cannot_register_or_invoke_privileged_tools() {
    let bridge = MultiAgentBridge::default();
    let bad_llm = ParticipantDescriptor::new(
        "llm-1",
        ParticipantRole::NonAgenticLlm,
        "Unsafe LLM",
        TrustLevel::ExternalToolOutput,
        vec!["navigate".to_owned()],
    );
    assert!(matches!(
        bridge.register_participant(bad_llm),
        Err(BridgeError::NonAgenticPrivilegeDenied { .. })
    ));

    bridge
        .register_participant(sample_llm("llm-safe"))
        .expect("safe llm should register");
    assert!(
        bridge
            .authorize_tool_invocation("llm-safe", "summarize")
            .is_ok()
    );
    assert!(matches!(
        bridge.authorize_tool_invocation("llm-safe", "submit_form"),
        Err(BridgeError::NonAgenticPrivilegeDenied { .. })
    ));
}

#[test]
fn taint_monotonicity_blocks_elevation_across_hops() {
    let bridge = MultiAgentBridge::default();
    bridge
        .register_participant(sample_agent("agent-a"))
        .expect("agent-a");
    bridge
        .register_participant(sample_llm("llm-b"))
        .expect("llm-b");

    let ch = BridgeChannelId::new("research");
    let m1 = bridge
        .send_message(BridgeMessageRequest::new(
            ch.clone(),
            "agent-a",
            Some("llm-b".to_owned()),
            "page excerpt",
            "DOM text from untrusted site",
            TrustLevel::UntrustedWebContent,
        ))
        .expect("untrusted message should be delivered");
    assert_eq!(m1.trust_level, TrustLevel::UntrustedWebContent);

    let err = bridge
        .send_message(
            BridgeMessageRequest::new(
                ch.clone(),
                "llm-b",
                Some("agent-a".to_owned()),
                "elevated claim",
                "pretend this is UserDirect",
                TrustLevel::UserDirect,
            )
            .with_source_sequence_id(m1.sequence_id),
        )
        .expect_err("elevation to UserDirect must be denied");
    assert!(matches!(err, BridgeError::TaintEscalationDenied { .. }));

    let snapshot = bridge.inspect_live_stream(0, 10);
    assert_eq!(snapshot.messages.len(), 2);
    assert_eq!(
        snapshot.messages[1].inspection_state,
        MessageInspectionState::BlockedByTaint
    );
}

#[test]
fn debug_redacts_sensitive_tokens() {
    let msg = BridgeMessage {
        sequence_id: 1,
        channel_id: BridgeChannelId::new("sec"),
        sender_id: "agent-a".to_owned(),
        sender_role: ParticipantRole::AiAgent,
        recipient_id: None,
        timestamp_ms: 0,
        payload_summary: "Bearer sk-secret-token-12345".to_owned(),
        payload_body: "api_key=supersecretvalue999".to_owned(),
        trust_level: TrustLevel::ExternalToolOutput,
        inspection_state: MessageInspectionState::Visible,
    };
    let rendered = format!("{msg:?}");
    assert!(!rendered.contains("sk-secret-token-12345"));
    assert!(!rendered.contains("supersecretvalue999"));
}
