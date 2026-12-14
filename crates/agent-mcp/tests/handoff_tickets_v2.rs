use agent_mcp::{
    AgentError, ClientCapabilities, InputRequestMode, MAX_HANDOFF_WAIT_CAP_SECS,
    MAX_SUBSCRIPTION_EVENTS, McpToolCall, McpToolOutcome, SharedStateOrchestrator,
    SubscriptionEvent, SubscriptionEventKind, SubscriptionFilter,
};
use browser_core::{ControlMode, CoreError, HandoffReason, TabId, TrustLevel};
use serde_json::json;
use web_engine::{MockWebEngine, PureRustWebEngine};

#[test]
fn capability_negotiation_returns_input_required_or_minimal_fallback() {
    // 1. Default minimal client receives WaitingForHumanFallback (never CapabilityNotSupported).
    let mut minimal_orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    assert_eq!(
        minimal_orch.client_capabilities(),
        ClientCapabilities::minimal()
    );

    let fallback = minimal_orch
        .call_tool_v2(McpToolCall::navigate(
            "https://example.org/untrusted",
            TrustLevel::UntrustedWebContent,
        ))
        .expect("untrusted navigation should return non-blocking fallback ticket");
    match fallback {
        McpToolOutcome::WaitingForHumanFallback { ticket } => {
            assert_eq!(ticket.tab_id, TabId(1));
            assert_eq!(ticket.reason, HandoffReason::UserRequested);
            assert!(ticket.wait_cap_secs <= MAX_HANDOFF_WAIT_CAP_SECS);
            assert!(!ticket.handoff_id.is_empty());
            assert!(!ticket.request_state.is_empty());
        }
        other => panic!("expected WaitingForHumanFallback for minimal client, got {other:?}"),
    }

    // 2. Modern MCP 2026-07-28 client receives InputRequired with local-UI descriptor.
    let mut modern_orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    modern_orch.set_client_capabilities(ClientCapabilities::mcp_2026_07_28());
    assert!(modern_orch.client_capabilities().supports_input_required);
    assert!(
        modern_orch
            .client_capabilities()
            .supports_subscriptions_listen
    );

    // Trip the 3-action anti-loop circuit breaker (seeded with initial hash -> 3rd repeat trips).
    for _ in 0..2 {
        let ok = modern_orch
            .call_tool_v2(McpToolCall::noop_probe(TrustLevel::UserDirect))
            .expect("first two probes stay within circuit breaker limit");
        assert!(matches!(ok, McpToolOutcome::Complete(_)));
    }
    let input_required = modern_orch
        .call_tool_v2(McpToolCall::noop_probe(TrustLevel::UserDirect))
        .expect("circuit breaker trip should return non-blocking InputRequired");
    match input_required {
        McpToolOutcome::InputRequired {
            ticket,
            input_requests,
        } => {
            assert_eq!(ticket.tab_id, TabId(1));
            assert_eq!(ticket.reason, HandoffReason::CircuitBreakerTripped);
            assert!(ticket.wait_cap_secs <= MAX_HANDOFF_WAIT_CAP_SECS);
            assert_eq!(input_requests.len(), 1);
            assert_eq!(input_requests[0].mode, InputRequestMode::LocalUiHandoff);
        }
        other => panic!("expected InputRequired for MCP 2026-07-28 client, got {other:?}"),
    }

    // Subsequent tool calls while WaitingForHuman is active also return non-blocking InputRequired.
    let still_waiting = modern_orch
        .call_tool_v2(McpToolCall::navigate(
            "https://www.rust-lang.org",
            TrustLevel::UserDirect,
        ))
        .expect("active handoff should return InputRequired without blocking");
    assert!(matches!(
        still_waiting,
        McpToolOutcome::InputRequired { .. }
    ));
}

#[test]
fn zero_token_sleep_emits_zero_subscription_events_and_single_wakeup_on_resume() {
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    orch.set_client_capabilities(ClientCapabilities::mcp_2026_07_28());

    let all_filter = SubscriptionFilter {
        resource_uri_prefix: Some("browser://session/".to_owned()),
        tab_id: Some(TabId(1)),
        event_kinds: Vec::new(),
    };
    orch.accepted_subscription_filter(&all_filter)
        .expect("valid browser:// filter should be accepted");

    // Navigate while active -> queues a SemanticDiffAvailable event.
    let nav = orch
        .call_tool_v2(McpToolCall::navigate(
            "https://www.rust-lang.org",
            TrustLevel::UserDirect,
        ))
        .expect("trusted navigation should succeed");
    assert!(matches!(nav, McpToolOutcome::Complete(_)));

    // Enter WaitingForHuman (e.g., CAPTCHA detected) BEFORE draining the prior event.
    orch.trigger_human_handoff(
        TabId(1),
        HandoffReason::CaptchaDetected,
        "Solve CAPTCHA in local browser window.",
    );
    let active_ticket = orch
        .active_handoff_ticket(TabId(1))
        .expect("active handoff ticket must be recorded")
        .clone();
    assert!(!orch.handoff().can_emit_agent_updates());

    // Zero-Token Sleep: drain_subscription_events MUST emit zero events while waiting.
    assert!(
        orch.drain_subscription_events(&all_filter).is_empty(),
        "zero screenshots, semantic graphs, or diffs may emit during WaitingForHuman"
    );

    // Human solves CAPTCHA and navigates in the local browser UI.
    orch.navigate_human("https://docs.rs", Some(TabId(1)))
        .expect("human interactive navigation should succeed");
    assert!(
        orch.drain_subscription_events(&all_filter).is_empty(),
        "still WaitingForHuman: zero subscription events before human hands control back"
    );

    // Human clicks "Hand Back to Agent" -> single HandoffResumed wakeup event with post-handoff diff.
    let resumed_mode = orch
        .resume_from_human(None)
        .expect("resume_from_human should restore AutonomousAgent");
    assert_eq!(resumed_mode, ControlMode::AutonomousAgent);
    assert!(orch.handoff().can_emit_agent_updates());

    let events = orch.drain_subscription_events(&all_filter);
    assert_eq!(
        events.len(),
        1,
        "exactly one HandoffResumed wakeup event should be emitted after resume_from_human"
    );
    match &events[0] {
        SubscriptionEvent::HandoffResumed {
            handoff_id,
            tab_id,
            semantic_diff,
        } => {
            assert_eq!(handoff_id, &active_ticket.handoff_id);
            assert_eq!(*tab_id, TabId(1));
            let diff = semantic_diff
                .as_ref()
                .expect("post-handoff semantic diff should be included");
            assert_ne!(
                diff.previous_root_hash, diff.current_root_hash,
                "post-handoff diff should capture human navigation change"
            );
        }
        other => panic!("expected HandoffResumed wakeup event, got {other:?}"),
    }

    // Draining again yields empty (one-shot wakeup).
    assert!(orch.drain_subscription_events(&all_filter).is_empty());
}

#[test]
fn handoff_status_caps_wait_secs_and_resume_handoff_correlates_request_state_as_untrusted() {
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    // Minimal client without elicitation or subscriptions/listen.
    assert_eq!(orch.client_capabilities(), ClientCapabilities::minimal());

    orch.trigger_human_handoff(
        TabId(1),
        HandoffReason::TwoFactorAuth,
        "Complete 2FA directly in the local browser window.",
    );
    let ticket = orch
        .active_handoff_ticket(TabId(1))
        .expect("ticket should exist")
        .clone();
    assert!(ticket.wait_cap_secs <= MAX_HANDOFF_WAIT_CAP_SECS);

    // Requesting wait_secs > 25 is strictly capped to 25 (well below 60s client timeout).
    let status = orch
        .call_tool_v2(McpToolCall::handoff_status(Some(120)))
        .expect("handoff_status must succeed during WaitingForHuman");
    match status {
        McpToolOutcome::Complete(resp) => {
            assert!(resp.success);
            assert_eq!(resp.payload["status"], "waiting_for_human");
            assert_eq!(resp.payload["wait_cap_secs"], MAX_HANDOFF_WAIT_CAP_SECS);
            assert_eq!(
                resp.payload["effective_wait_secs"],
                MAX_HANDOFF_WAIT_CAP_SECS
            );
            assert_eq!(resp.payload["ticket"]["handoff_id"], ticket.handoff_id);
            assert!(
                resp.payload.get("semantic_diff").is_none(),
                "handoff_status must not leak semantic_diff during WaitingForHuman"
            );
        }
        other => panic!("expected Complete for handoff_status, got {other:?}"),
    }

    // Calling resume_handoff BEFORE human finishes must not bypass Zero-Token Sleep.
    let premature = orch
        .call_tool_v2(McpToolCall::resume_handoff(
            &ticket.handoff_id,
            &ticket.request_state,
        ))
        .expect("matching resume_handoff during WaitingForHuman returns non-blocking fallback");
    assert!(matches!(
        premature,
        McpToolOutcome::WaitingForHumanFallback { .. }
    ));

    // Wrong request_state while waiting is rejected.
    let bad_state = orch
        .call_tool_v2(McpToolCall::resume_handoff(
            &ticket.handoff_id,
            "wrong-request-state",
        ))
        .expect_err("mismatched request_state must be rejected");
    assert!(matches!(bad_state, AgentError::Protocol(_)));

    // Human finishes 2FA and navigates in local UI, then hands control back.
    orch.navigate_human("https://example.org/dashboard", Some(TabId(1)))
        .expect("human navigation should succeed");
    orch.resume_from_human(None)
        .expect("resume_from_human should succeed");

    // Status now reports resumed.
    let status_after = orch
        .call_tool_v2(McpToolCall::handoff_status(Some(10)))
        .expect("handoff_status should succeed after resume");
    match status_after {
        McpToolOutcome::Complete(resp) => {
            assert_eq!(resp.payload["status"], "resumed");
            assert_eq!(resp.payload["effective_wait_secs"], 10);
            assert_eq!(resp.payload["handoff_id"], ticket.handoff_id);
        }
        other => panic!("expected Complete for handoff_status, got {other:?}"),
    }

    // Wrong request_state after resume is rejected without consuming the ticket.
    let bad_resume = orch
        .call_tool_v2(McpToolCall::resume_handoff(
            &ticket.handoff_id,
            "tampered-state",
        ))
        .expect_err("mismatched request_state after resume must fail");
    assert!(matches!(bad_resume, AgentError::Protocol(_)));

    // Correct handoff_id + request_state succeeds and tags post-handoff content as untrusted.
    let resumed = orch
        .call_tool_v2(McpToolCall::resume_handoff(
            &ticket.handoff_id,
            &ticket.request_state,
        ))
        .expect("valid resume_handoff correlation must succeed");
    match resumed {
        McpToolOutcome::Complete(resp) => {
            assert!(resp.success);
            assert_eq!(resp.payload["status"], "resumed");
            assert_eq!(resp.payload["handoff_id"], ticket.handoff_id);
            assert_eq!(resp.payload["url"], "https://example.org/dashboard");
            assert_eq!(
                resp.payload["trust"],
                json!(TrustLevel::UntrustedWebContent)
            );
            assert_eq!(resp.payload["content_tag"], "UntrustedData");
            assert!(resp.payload["semantic_diff"].is_object());
        }
        other => panic!("expected Complete for resume_handoff, got {other:?}"),
    }

    // Replaying the same one-time request_state token is rejected.
    let replay = orch
        .call_tool_v2(McpToolCall::resume_handoff(
            &ticket.handoff_id,
            &ticket.request_state,
        ))
        .expect_err("replayed handoff token must be rejected");
    assert!(matches!(replay, AgentError::Protocol(_)));
}

#[test]
fn sensitive_handoffs_never_emit_credential_form_mode_schemas() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    orch.set_client_capabilities(ClientCapabilities::mcp_2026_07_28());

    for (reason, prompt) in [
        (
            HandoffReason::TwoFactorAuth,
            "Enter 2FA code in local browser UI.",
        ),
        (
            HandoffReason::PaymentConfirmation,
            "Confirm checkout payment in local browser UI.",
        ),
        (
            HandoffReason::CaptchaDetected,
            "Solve CAPTCHA in local browser UI.",
        ),
    ] {
        orch.trigger_human_handoff(TabId(1), reason, prompt);
        let outcome = orch
            .call_tool_v2(McpToolCall::noop_probe(TrustLevel::UserDirect))
            .expect("active handoff should return InputRequired");
        match &outcome {
            McpToolOutcome::InputRequired {
                ticket,
                input_requests,
            } => {
                assert_eq!(ticket.reason, reason);
                assert!(!input_requests.is_empty());
                for req in input_requests {
                    assert!(matches!(
                        req.mode,
                        InputRequestMode::LocalUiHandoff | InputRequestMode::UrlNavigationNotice
                    ));
                }
            }
            other => panic!("expected InputRequired, got {other:?}"),
        }

        let serialized = serde_json::to_string(&outcome).expect("outcome should serialize");
        for forbidden_key in [
            "\"requestedSchema\"",
            "\"requested_schema\"",
            "\"password\"",
            "\"credit_card\"",
            "\"cvv\"",
            "\"mode\":\"form\"",
        ] {
            assert!(
                !serialized.contains(forbidden_key),
                "handoff outcome must never emit credential form schema token `{forbidden_key}`: {serialized}"
            );
        }

        orch.resume_from_human(None)
            .expect("resume should clear WaitingForHuman");
    }
}

#[test]
fn subscription_filter_validation_and_bounded_event_queue() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    // Invalid URI prefixes are rejected.
    for bad_prefix in [
        "",
        "https://example.org/",
        "file:///etc/passwd",
        "browser://bad prefix with spaces",
        &format!("browser://{}", "a".repeat(300)),
    ] {
        let filter = SubscriptionFilter {
            resource_uri_prefix: Some(bad_prefix.to_owned()),
            tab_id: None,
            event_kinds: Vec::new(),
        };
        assert!(
            matches!(
                orch.accepted_subscription_filter(&filter),
                Err(AgentError::Protocol(_))
            ),
            "expected Protocol error for invalid prefix `{bad_prefix}`"
        );
    }

    // Unknown tab_id is rejected with TabNotFound.
    let bad_tab_filter = SubscriptionFilter {
        resource_uri_prefix: Some("browser://".to_owned()),
        tab_id: Some(TabId(999)),
        event_kinds: vec![SubscriptionEventKind::HandoffResumed],
    };
    assert_eq!(
        orch.accepted_subscription_filter(&bad_tab_filter),
        Err(AgentError::Core(CoreError::TabNotFound(TabId(999))))
    );

    // Valid prefix + registered tab is accepted.
    let valid_filter = SubscriptionFilter {
        resource_uri_prefix: Some("browser://session/semantic-diff".to_owned()),
        tab_id: Some(TabId(1)),
        event_kinds: vec![SubscriptionEventKind::SemanticDiffAvailable],
    };
    orch.accepted_subscription_filter(&valid_filter)
        .expect("valid filter should pass");

    // Enqueuing more than MAX_SUBSCRIPTION_EVENTS bounds the queue without unbounded growth.
    for i in 0..(MAX_SUBSCRIPTION_EVENTS + 20) {
        let url = format!("https://example.org/page-{i}");
        let res = orch
            .call_tool_v2(McpToolCall::navigate(url, TrustLevel::UserDirect))
            .expect("distinct public URLs should navigate without tripping circuit breaker");
        assert!(matches!(res, McpToolOutcome::Complete(_)));
    }
    let drained = orch.drain_subscription_events(&valid_filter);
    assert_eq!(drained.len(), MAX_SUBSCRIPTION_EVENTS);
}
