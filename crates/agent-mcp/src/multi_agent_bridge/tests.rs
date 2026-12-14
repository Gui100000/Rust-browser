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

#[test]
fn text_only_validation_allows_legitimate_utf8_and_rejects_binary_media_and_control_payloads() {
    let bridge = MultiAgentBridge::default();
    bridge
        .register_participant(sample_agent("agent-a"))
        .expect("agent-a");
    let ch = BridgeChannelId::new("text-only");

    // Legitimate UTF-8 text with newlines, CR/LF, tabs, accents, CJK, and emoji passes.
    let valid_body = "Line 1\n\tIndented line 2\r\nCafé naïve 日本語 🦀 — plain UTF-8 text!";
    let ok = bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "agent-a",
                None,
                "valid UTF-8\tsummary",
                valid_body,
                TrustLevel::ExternalToolOutput,
            ),
            1_000,
        )
        .expect("valid UTF-8 plain text with newlines and tabs should succeed");
    assert_eq!(ok.payload_body, valid_body);

    // Unsafe NUL, control characters, replacement chars, binary headers, and media data URIs rejected.
    let invalid_payloads = [
        "hello\0world",
        "ansi \x1b[31mred\x1b[0m",
        "bell\x07char",
        "delete\x7fchar",
        "c1\u{0085}control",
        "lossy\u{FFFD}binary",
        "%PDF-1.7\n%binary",
        "GIF89a\x01\x00",
        "data:image/png;base64,iVBORw0KGgo=",
        "DATA:AUDIO/MPEG;base64,SUQz",
        "embedded data:video/mp4;base64,AAAA",
        "payload data:application/octet-stream;base64,AAAA",
        "payload data:;base64,SGVsbG8=",
    ];

    for (idx, bad) in invalid_payloads.iter().enumerate() {
        let ts = (idx as u64 + 2) * 1_000;
        let err_body = bridge
            .send_message_at(
                BridgeMessageRequest::new(
                    ch.clone(),
                    "agent-a",
                    None,
                    "ok summary",
                    *bad,
                    TrustLevel::ExternalToolOutput,
                ),
                ts,
            )
            .expect_err("non-text payload_body must be rejected");
        assert!(
            matches!(err_body, BridgeError::NonTextPayload(_)),
            "expected NonTextPayload for body `{bad:?}`, got {err_body:?}"
        );

        let err_summary = bridge
            .send_message_at(
                BridgeMessageRequest::new(
                    ch.clone(),
                    "agent-a",
                    None,
                    *bad,
                    "ok body",
                    TrustLevel::ExternalToolOutput,
                ),
                ts,
            )
            .expect_err("non-text payload_summary must be rejected");
        assert!(
            matches!(err_summary, BridgeError::NonTextPayload(_)),
            "expected NonTextPayload for summary `{bad:?}`, got {err_summary:?}"
        );
    }
}

#[test]
fn message_char_limit_enforces_exact_10000_char_boundary_including_multibyte_unicode() {
    let bridge = MultiAgentBridge::default();
    bridge
        .register_participant(sample_agent("agent-a"))
        .expect("agent-a");
    let ch = BridgeChannelId::new("char-limit");

    // Exactly 10,000 ASCII chars passes.
    let exact_ascii = "a".repeat(MAX_BRIDGE_CHAT_MESSAGE_CHARS);
    assert_eq!(exact_ascii.chars().count(), 10_000);
    bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "agent-a",
                None,
                "exact ascii",
                exact_ascii,
                TrustLevel::ExternalToolOutput,
            ),
            1_000,
        )
        .expect("10,000 ASCII chars must succeed");

    // 10,001 ASCII chars rejected with MessageTooLong.
    let too_long_ascii = "a".repeat(MAX_BRIDGE_CHAT_MESSAGE_CHARS + 1);
    let err_ascii = bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "agent-a",
                None,
                "too long ascii",
                too_long_ascii,
                TrustLevel::ExternalToolOutput,
            ),
            2_000,
        )
        .expect_err("10,001 ASCII chars must be rejected");
    assert_eq!(
        err_ascii,
        BridgeError::MessageTooLong {
            chars: 10_001,
            max: MAX_BRIDGE_CHAT_MESSAGE_CHARS,
        }
    );

    // Exactly 10,000 4-byte Unicode chars (40,000 UTF-8 bytes) passes under default policy.
    let exact_unicode = "🦀".repeat(MAX_BRIDGE_CHAT_MESSAGE_CHARS);
    assert_eq!(exact_unicode.chars().count(), 10_000);
    assert_eq!(exact_unicode.len(), 40_000);
    bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "agent-a",
                None,
                "exact unicode",
                exact_unicode,
                TrustLevel::ExternalToolOutput,
            ),
            3_000,
        )
        .expect("10,000 4-byte Unicode chars must succeed");

    // 10,001 multi-byte Unicode chars rejected by char count.
    let too_long_unicode = "🦀".repeat(MAX_BRIDGE_CHAT_MESSAGE_CHARS + 1);
    let err_unicode = bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch,
                "agent-a",
                None,
                "too long unicode",
                too_long_unicode,
                TrustLevel::ExternalToolOutput,
            ),
            4_000,
        )
        .expect_err("10,001 Unicode chars must be rejected");
    assert_eq!(
        err_unicode,
        BridgeError::MessageTooLong {
            chars: 10_001,
            max: MAX_BRIDGE_CHAT_MESSAGE_CHARS,
        }
    );
}

#[test]
fn strict_one_msg_per_sec_rate_limit_and_automatic_permanent_ban_eviction() {
    let bridge = MultiAgentBridge::default();
    bridge
        .register_participant(sample_agent("spammer"))
        .expect("spammer");
    bridge
        .register_participant(sample_agent("honest"))
        .expect("honest");
    let ch = BridgeChannelId::new("rate-limit");

    // t=0ms succeeds, t=1000ms succeeds (exact 1 second boundary).
    let m0 = bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "spammer",
                None,
                "msg 0",
                "first message at t=0",
                TrustLevel::ExternalToolOutput,
            ),
            0,
        )
        .expect("message at t=0ms should succeed");
    assert_eq!(m0.timestamp_ms, 0);

    let m1 = bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "spammer",
                None,
                "msg 1",
                "second message at t=1000ms",
                TrustLevel::ExternalToolOutput,
            ),
            1_000,
        )
        .expect("message at t=1000ms should succeed");
    assert_eq!(m1.timestamp_ms, 1_000);

    // t=1999ms (999ms after t=1000ms) violates 1 msg/sec -> automatic permanent ban & eviction!
    let spam_err = bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "spammer",
                None,
                "spam!",
                "too fast at 999ms",
                TrustLevel::ExternalToolOutput,
            ),
            1_999,
        )
        .expect_err("message 999ms after previous must trigger permanent ban");
    assert!(matches!(
        spam_err,
        BridgeError::ParticipantPermanentlyBanned {
            ref participant_id,
            ..
        } if participant_id == "spammer"
    ));

    // Spammer is immediately evicted from active participants and recorded as permanently banned.
    assert!(bridge.is_participant_banned("spammer"));
    assert_eq!(bridge.banned_participants(), vec!["spammer".to_owned()]);
    assert!(
        !bridge
            .participants()
            .iter()
            .any(|p| p.participant_id == "spammer")
    );
    let snap = bridge.inspect_live_stream(0, 10);
    assert_eq!(snap.banned_participants, vec!["spammer".to_owned()]);

    // Subsequent send (even far in the future) fails closed permanently.
    assert!(matches!(
        bridge.send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "spammer",
                None,
                "later",
                "trying again much later",
                TrustLevel::ExternalToolOutput,
            ),
            60_000,
        ),
        Err(BridgeError::ParticipantPermanentlyBanned { .. })
    ));

    // Re-registration fails closed permanently.
    assert!(matches!(
        bridge.register_participant(sample_agent("spammer")),
        Err(BridgeError::ParticipantPermanentlyBanned { .. })
    ));

    // Tool authorization for banned agent also fails closed.
    assert!(matches!(
        bridge.authorize_tool_invocation("spammer", "read_dom"),
        Err(BridgeError::ParticipantPermanentlyBanned { .. })
    ));

    // Honest agent continues operating completely unaffected.
    bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "honest",
                None,
                "honest 1",
                "still allowed",
                TrustLevel::ExternalToolOutput,
            ),
            1_999,
        )
        .expect("non-spamming agent must remain unaffected");
    bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch,
                "honest",
                None,
                "honest 2",
                "still allowed at +1000ms",
                TrustLevel::ExternalToolOutput,
            ),
            2_999,
        )
        .expect("non-spamming agent succeeds at +1000ms");
}

#[test]
fn chat_broadcasts_and_human_directives_redact_all_secret_patterns() {
    let bridge = MultiAgentBridge::default();
    bridge
        .register_participant(sample_agent("agent-a"))
        .expect("agent-a");
    let ch = BridgeChannelId::new("secret-scrub");

    let secrets = [
        "sk-live-secret-token-99887766",
        "gho_oauth_client_secret_112233",
        "sid_cookie_secret_445566",
        "url_pass_778899",
    ];
    let summary = format!("api_key={} client_secret={}", secrets[0], secrets[1]);
    let body = format!(
        "Bearer {} Cookie: _sess={} https://alice:{}@example.com raw={}",
        secrets[0], secrets[2], secrets[3], secrets[0]
    );

    let msg = bridge
        .send_message_at(
            BridgeMessageRequest::new(
                ch.clone(),
                "agent-a",
                None,
                summary,
                body,
                TrustLevel::ExternalToolOutput,
            ),
            10_000,
        )
        .expect("message should be accepted with secrets redacted");

    let directive = bridge
        .human_intervene(
            &ch,
            HumanInterventionAction::InjectHumanDirective {
                message: format!(
                    "Rotate Bearer {} and client_secret={}",
                    secrets[0], secrets[1]
                ),
            },
            browser_core::ActorIdentity::Human,
            TrustLevel::UserDirect,
        )
        .expect("human directive should be accepted with secrets redacted");

    let msg_json = serde_json::to_string(&msg).expect("msg json");
    let snap_json = serde_json::to_string(&bridge.inspect_live_stream(0, 50)).expect("snap json");
    let dir_json = serde_json::to_string(&directive).expect("directive json");

    for secret in &secrets {
        assert!(!msg_json.contains(secret), "leaked `{secret}` in msg");
        assert!(!snap_json.contains(secret), "leaked `{secret}` in snapshot");
        assert!(!dir_json.contains(secret), "leaked `{secret}` in directive");
    }
    assert!(msg.payload_summary.contains("[REDACTED]"));
    assert!(msg.payload_body.contains("[REDACTED]"));
}

#[test]
fn bidi_and_zero_width_obfuscation_chars_are_rejected_and_audited() {
    let bridge = MultiAgentBridge::default();
    bridge
        .register_participant(sample_agent("agent-bidi"))
        .expect("agent-bidi");
    let ch = BridgeChannelId::new("bidi-check");

    let forbidden_chars: &[char] = &[
        '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
        '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{200B}', '\u{200C}',
        '\u{200D}', '\u{2060}', '\u{FEFF}',
    ];

    for (idx, &ch_bad) in forbidden_chars.iter().enumerate() {
        let ts = (idx as u64 + 1) * 2_000;
        let payload = format!("approve {ch_bad}api_key=sk-secret-canary-12345");

        let err_body = bridge
            .send_message_at(
                BridgeMessageRequest::new(
                    ch.clone(),
                    "agent-bidi",
                    None,
                    "clean summary",
                    payload.clone(),
                    TrustLevel::ExternalToolOutput,
                ),
                ts,
            )
            .expect_err("bidi/zero-width char in body must be rejected");
        assert!(
            matches!(err_body, BridgeError::NonTextPayload(_)),
            "expected NonTextPayload for U+{:04X} in body, got {err_body:?}",
            u32::from(ch_bad)
        );

        let err_summary = bridge
            .send_message_at(
                BridgeMessageRequest::new(
                    ch.clone(),
                    "agent-bidi",
                    None,
                    payload,
                    "clean body",
                    TrustLevel::ExternalToolOutput,
                ),
                ts + 1_000,
            )
            .expect_err("bidi/zero-width char in summary must be rejected");
        assert!(
            matches!(err_summary, BridgeError::NonTextPayload(_)),
            "expected NonTextPayload for U+{:04X} in summary, got {err_summary:?}",
            u32::from(ch_bad)
        );
    }

    let records = bridge.audit_records();
    let denied_count = records
        .iter()
        .filter(|r| matches!(r.outcome, browser_core::AuditOutcome::Denied { .. }))
        .count();
    assert!(
        denied_count >= forbidden_chars.len() * 2,
        "expected redacted denied audit events for each rejected payload, got {denied_count}"
    );
    for rec in &records {
        let line = rec.to_json_line();
        assert!(
            !line.contains("sk-secret-canary-12345"),
            "audit record leaked secret: {line}"
        );
    }
}
