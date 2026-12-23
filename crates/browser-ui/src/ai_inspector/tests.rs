use browser_core::TrustLevel;

use super::*;

#[test]
fn inspector_tracks_bridge_stream_pause_redact_directive_and_rollback() {
    let mut inspector = AiInspectorModel::with_capacity(3);
    inspector.record_activity(AgentActivityEntry {
        entry_id: 1,
        timestamp_ms: 1_000,
        agent_id: "planner-1".to_owned(),
        bridge_channel: None,
        kind: AgentActivityKind::Navigation,
        summary: "Navigated to https://shop.example".to_owned(),
        step_index: 1,
        redacted: false,
    });
    inspector.record_activity(AgentActivityEntry {
        entry_id: 2,
        timestamp_ms: 2_000,
        agent_id: "worker-2".to_owned(),
        bridge_channel: Some("a2a-bridge".to_owned()),
        kind: AgentActivityKind::MultiAgentBridgeMessage,
        summary: "Handed cart state token=secret123".to_owned(),
        step_index: 2,
        redacted: false,
    });
    inspector.record_checkpoint(AgentCheckpointSummary {
        checkpoint_id: 42,
        step_index: 1,
        label: "Before cart edit".to_owned(),
        created_at_ms: 1_500,
        url: "https://shop.example/cart".to_owned(),
    });

    assert_eq!(inspector.multi_agent_bridge_entries().len(), 1);
    assert_eq!(
        inspector.pause_agent("Inspecting checkout"),
        AiInspectorCommand::PauseAgent {
            reason: "Inspecting checkout".to_owned()
        }
    );
    assert!(inspector.is_paused);

    assert_eq!(
        inspector.redact_entry(2),
        Some(AiInspectorCommand::RedactEntry { entry_id: 2 })
    );
    assert_eq!(inspector.activity_stream[1].summary, "[REDACTED]");
    assert!(inspector.activity_stream[1].redacted);

    inspector.set_directive_draft("  Verify coupon before submit  ");
    assert_eq!(
        inspector.submit_directive(),
        Some(AiInspectorCommand::InjectDirective {
            directive: "Verify coupon before submit".to_owned()
        })
    );
    assert!(inspector.directive_draft.is_empty());

    assert_eq!(
        inspector.rollback_one_step("Undo last click"),
        Some(AiInspectorCommand::RollbackAgentSteps {
            steps: 1,
            reason: "Undo last click".to_owned()
        })
    );
    assert_eq!(
        inspector.rollback_steps(2, "Undo 2 steps"),
        Some(AiInspectorCommand::RollbackAgentSteps {
            steps: 2,
            reason: "Undo 2 steps".to_owned()
        })
    );
    assert_eq!(
        inspector.restore_checkpoint(42, "Return to clean cart"),
        Some(AiInspectorCommand::RestoreCheckpoint {
            checkpoint_id: 42,
            reason: "Return to clean cart".to_owned()
        })
    );
    assert_eq!(inspector.restore_checkpoint(999, "missing"), None);
    assert_eq!(inspector.resume_agent(), AiInspectorCommand::ResumeAgent);
    assert!(!inspector.is_paused);
}

#[test]
fn multi_agent_chat_controls_surface_policy_banned_list_and_user_direct_moderation() {
    let mut inspector = AiInspectorModel::default();
    assert!(inspector.chat_policy.text_only_enforced);
    assert_eq!(
        inspector.chat_policy.max_message_chars,
        MULTI_AGENT_CHAT_MAX_MESSAGE_CHARS
    );
    assert_eq!(
        inspector.chat_policy.min_message_interval_ms,
        MULTI_AGENT_CHAT_MIN_INTERVAL_MS
    );
    assert!(inspector.chat_policy.permanent_spam_ban_enforced);
    assert!(
        inspector
            .chat_policy_summary_label()
            .contains("10000-char cap")
    );
    assert!(
        inspector
            .chat_policy_summary_label()
            .contains("1 msg/sec rate limit")
    );
    assert!(
        inspector
            .chat_policy_summary_label()
            .contains("Permanent spam ban")
    );

    inspector.sync_banned_participant_ids(vec![
        "spam-bot-2".to_owned(),
        "spam-bot-1".to_owned(),
        "spam-bot-1".to_owned(),
    ]);
    assert_eq!(inspector.banned_participants.len(), 2);
    assert!(inspector.is_participant_banned("spam-bot-1"));
    assert!(inspector.is_participant_banned("spam-bot-2"));

    let inspect_cmd = inspector
        .inspect_chat_participant("worker-1")
        .expect("inspect");
    assert_eq!(inspect_cmd.action, ChatModerationAction::InspectParticipant);
    assert_eq!(inspect_cmd.intended_trust, TrustLevel::UserDirect);

    let ban_cmd = inspector
        .ban_chat_participant("rogue-agent", "Flooding channel")
        .expect("ban");
    assert_eq!(ban_cmd.action, ChatModerationAction::BanParticipant);
    assert_eq!(ban_cmd.intended_trust, TrustLevel::UserDirect);
    assert!(inspector.is_participant_banned("rogue-agent"));

    let silence_cmd = inspector
        .silence_chat_participant("chatty-llm", "Too verbose")
        .expect("silence");
    assert_eq!(silence_cmd.action, ChatModerationAction::SilenceParticipant);
    assert_eq!(silence_cmd.intended_trust, TrustLevel::UserDirect);
    assert!(inspector.is_participant_silenced("chatty-llm"));

    let unban_cmd = inspector
        .unban_chat_participant("spam-bot-1", "Verified fixed")
        .expect("unban");
    assert_eq!(unban_cmd.action, ChatModerationAction::UnbanParticipant);
    assert_eq!(unban_cmd.intended_trust, TrustLevel::UserDirect);
    assert!(!inspector.is_participant_banned("spam-bot-1"));

    // Invalid participant IDs fail closed.
    assert!(inspector.ban_chat_participant("   ", "empty").is_err());
    assert!(
        inspector
            .ban_chat_participant("\u{202E}agent", "bidi")
            .is_err()
    );
    assert!(inspector.last_moderation_error.is_some());

    let summary = inspector.chat_controls_accessibility_summary();
    assert_eq!(
        summary.banned_participant_ids,
        vec!["rogue-agent".to_owned(), "spam-bot-2".to_owned()]
    );
    assert_eq!(
        summary.silenced_participant_ids,
        vec!["chatty-llm".to_owned()]
    );

    let unsilence_cmd = inspector
        .unsilence_chat_participant("chatty-llm", "Ready to resume")
        .expect("unsilence");
    assert_eq!(
        unsilence_cmd.action,
        ChatModerationAction::UnsilenceParticipant
    );
    assert_eq!(unsilence_cmd.intended_trust, TrustLevel::UserDirect);
    assert!(!inspector.is_participant_silenced("chatty-llm"));
    assert!(inspector.unsilence_chat_participant("  ", "empty").is_err());

    inspector.circuit_breaker = CircuitBreakerTelemetry {
        tripped: true,
        max_repeats: 3,
        tab_id: Some(7),
    };
    inspector.last_inspected_participant = Some(InspectedParticipantSummary {
        participant_id: "worker-1".to_owned(),
        role: Some("AI Agent".to_owned()),
        is_banned: false,
        is_terminated: false,
        is_silenced: false,
        recent_message_count: 4,
    });
    assert!(inspector.circuit_breaker.tripped);
    assert_eq!(inspector.circuit_breaker.max_repeats, 3);
    assert_eq!(
        inspector
            .last_inspected_participant
            .as_ref()
            .map(|p| p.recent_message_count),
        Some(4)
    );
}
