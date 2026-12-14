use browser_core::{ActorIdentity, HandoffReason, TabId, TrustLevel};

use super::*;

#[test]
fn protocol_messages_default_fail_closed_to_untrusted_web_content() {
    let mcp: McpToolCall = serde_json::from_str(
        r#"{"tool_name":"navigate","arguments":{"url":"https://example.org"}}"#,
    )
    .expect("McpToolCall without trust should deserialize");
    assert_eq!(mcp.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(mcp.tab_id, None);

    let cdp: CdpCommand = serde_json::from_str(
        r#"{"id":1,"method":"Page.navigate","params":{"url":"https://example.org"}}"#,
    )
    .expect("CdpCommand without trust should deserialize");
    assert_eq!(cdp.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(cdp.tab_id, None);

    let ground: GroundingRequest = serde_json::from_str(
        r#"{"url":"https://example.org","include_set_of_mark":false,"viewport_width":800,"viewport_height":600}"#,
    )
    .expect("GroundingRequest without trust should deserialize");
    assert_eq!(ground.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(ground.tab_id, None);

    let targeted: GroundingRequest = serde_json::from_str(
        r#"{"url":"https://example.org","include_set_of_mark":false,"viewport_width":800,"viewport_height":600,"tab_id":2}"#,
    )
    .expect("GroundingRequest with tab_id should deserialize");
    assert_eq!(targeted.tab_id, Some(TabId(2)));

    assert_eq!(mcp.actor, None);
    assert_eq!(mcp.correlation_id, None);
    assert_eq!(mcp.effective_actor(), ActorIdentity::AnonymousUntrusted);

    assert_eq!(cdp.actor, None);
    assert_eq!(cdp.correlation_id, None);
    assert_eq!(cdp.effective_actor(), ActorIdentity::AnonymousUntrusted);

    let attributed_ground: AttributedGroundingRequest = serde_json::from_str(
        r#"{"url":"https://example.org","include_set_of_mark":false,"viewport_width":800,"viewport_height":600}"#,
    )
    .expect("AttributedGroundingRequest without actor/correlation_id should deserialize");
    assert_eq!(
        attributed_ground.request.trust,
        TrustLevel::UntrustedWebContent
    );
    assert_eq!(attributed_ground.actor, None);
    assert_eq!(attributed_ground.correlation_id, None);
    assert_eq!(
        attributed_ground.effective_actor(),
        ActorIdentity::AnonymousUntrusted
    );

    let elicitation: McpElicitationRequest = serde_json::from_str(
        r#"{"tab_id":1,"reason":"captcha_detected","prompt":"Solve CAPTCHA"}"#,
    )
    .expect("McpElicitationRequest without actor/correlation_id should deserialize");
    assert_eq!(elicitation.actor, None);
    assert_eq!(elicitation.correlation_id, None);
    assert_eq!(
        elicitation.effective_actor(),
        ActorIdentity::AnonymousUntrusted
    );
}

#[test]
fn protocol_messages_preserve_explicit_actor_and_correlation_id_in_json() {
    let mcp: McpToolCall = serde_json::from_str(
        r#"{"tool_name":"navigate","arguments":{"url":"https://example.org"},"trust":"user_direct","actor":{"kind":"autonomous_agent","agent_id":"planner-1"},"correlation_id":"corr-mcp-1"}"#,
    )
    .expect("McpToolCall with actor and correlation_id should deserialize");
    assert_eq!(
        mcp.effective_actor(),
        ActorIdentity::AutonomousAgent {
            agent_id: "planner-1".to_owned(),
        }
    );
    assert_eq!(mcp.correlation_id.as_deref(), Some("corr-mcp-1"));

    let cdp: CdpCommand = serde_json::from_str(
        r#"{"id":7,"method":"Page.navigate","params":{"url":"https://example.org"},"actor":{"kind":"autonomous_agent","agent_id":"cdp-agent"},"correlation_id":"corr-cdp-7"}"#,
    )
    .expect("CdpCommand with actor and correlation_id should deserialize");
    assert_eq!(
        cdp.effective_actor(),
        ActorIdentity::AutonomousAgent {
            agent_id: "cdp-agent".to_owned(),
        }
    );
    assert_eq!(cdp.correlation_id.as_deref(), Some("corr-cdp-7"));

    let ground: AttributedGroundingRequest = serde_json::from_str(
        r#"{"url":"https://example.org","include_set_of_mark":true,"viewport_width":1024,"viewport_height":768,"actor":{"kind":"headless_grounding","client_id":"llm-1"},"correlation_id":"corr-g-1"}"#,
    )
    .expect("AttributedGroundingRequest with actor and correlation_id should deserialize");
    assert_eq!(
        ground.effective_actor(),
        ActorIdentity::HeadlessGrounding {
            client_id: "llm-1".to_owned(),
        }
    );
    assert_eq!(ground.correlation_id.as_deref(), Some("corr-g-1"));

    let bad_actor = serde_json::from_str::<McpToolCall>(
        r#"{"tool_name":"navigate","arguments":{},"actor":{"kind":"superuser"}}"#,
    );
    assert!(
        bad_actor.is_err(),
        "unrecognized actor kind must be rejected fail-closed"
    );
}

#[test]
fn protocol_messages_reject_unrecognized_trust_labels() {
    let mcp_err = serde_json::from_str::<McpToolCall>(
        r#"{"tool_name":"navigate","arguments":{},"trust":"superuser"}"#,
    );
    assert!(mcp_err.is_err());

    let cdp_err = serde_json::from_str::<CdpCommand>(
        r#"{"id":1,"method":"Page.navigate","params":{},"trust":"admin"}"#,
    );
    assert!(cdp_err.is_err());

    let ground_err = serde_json::from_str::<GroundingRequest>(
        r#"{"url":"https://example.org","include_set_of_mark":false,"viewport_width":800,"viewport_height":600,"trust":"root"}"#,
    );
    assert!(ground_err.is_err());
}

#[test]
fn grounding_response_defaults_compatibility_diagnostics_when_omitted() {
    let legacy_json = r#"{
        "url": "https://example.org",
        "semantic_diff": {
            "previous_root_hash": 0,
            "current_root_hash": 42,
            "added": [],
            "modified": [],
            "removed": []
        },
        "set_of_mark": null,
        "normalized_bundle": null
    }"#;
    let parsed: GroundingResponse = serde_json::from_str(legacy_json)
        .expect("legacy GroundingResponse JSON without compatibility_diagnostics must deserialize");
    assert_eq!(parsed.url, "https://example.org");
    assert!(parsed.compatibility_diagnostics.is_empty());
}

#[test]
fn client_capabilities_default_to_minimal_false_flags() {
    let defaults = ClientCapabilities::default();
    assert!(!defaults.supports_input_required);
    assert!(!defaults.supports_subscriptions_listen);
    assert_eq!(defaults, ClientCapabilities::minimal());

    let parsed: ClientCapabilities =
        serde_json::from_str("{}").expect("empty capabilities JSON should default to false");
    assert_eq!(parsed, ClientCapabilities::minimal());

    let modern = ClientCapabilities::mcp_2026_07_28();
    assert!(modern.supports_input_required);
    assert!(modern.supports_subscriptions_listen);
}

#[test]
fn input_request_mode_rejects_credential_form_modes() {
    for forbidden in ["form", "credential_form", "password_form", "payment_form"] {
        let payload = format!(r#"{{"request_id":"r1","prompt":"Login","mode":"{forbidden}"}}"#);
        assert!(
            serde_json::from_str::<InputRequestDescriptor>(&payload).is_err(),
            "InputRequestMode must reject forbidden mode `{forbidden}`"
        );
    }

    let local_ui: InputRequestDescriptor = serde_json::from_str(
        r#"{"request_id":"r1","prompt":"Complete 2FA in local browser window","mode":"local_ui_handoff"}"#,
    )
    .expect("local_ui_handoff mode must deserialize");
    assert_eq!(local_ui.mode, InputRequestMode::LocalUiHandoff);

    let url_notice: InputRequestDescriptor = serde_json::from_str(
        r#"{"request_id":"r2","prompt":"Open local handoff notice","mode":"url_navigation_notice"}"#,
    )
    .expect("url_navigation_notice mode must deserialize");
    assert_eq!(url_notice.mode, InputRequestMode::UrlNavigationNotice);
}

#[test]
fn mcp_tool_outcome_and_subscription_event_json_round_trip() {
    let ticket = HandoffTicket {
        handoff_id: "handoff-1".to_owned(),
        request_state: "rs-1-tab-1-captcha".to_owned(),
        tab_id: TabId(1),
        reason: HandoffReason::CaptchaDetected,
        local_ui_notice: "Solve CAPTCHA in local browser UI.".to_owned(),
        wait_cap_secs: MAX_HANDOFF_WAIT_CAP_SECS,
        agent_message: Some("Encountered CAPTCHA on login page; please solve.".to_owned()),
    };

    let outcomes = [
        McpToolOutcome::Complete(McpToolResponse {
            success: true,
            payload: serde_json::json!({ "ok": true }),
        }),
        McpToolOutcome::InputRequired {
            ticket: ticket.clone(),
            input_requests: vec![InputRequestDescriptor {
                request_id: "input-1".to_owned(),
                prompt: "Solve CAPTCHA in local browser UI.".to_owned(),
                mode: InputRequestMode::LocalUiHandoff,
            }],
        },
        McpToolOutcome::WaitingForHumanFallback { ticket },
    ];

    for outcome in outcomes {
        let encoded = serde_json::to_string(&outcome).expect("McpToolOutcome should serialize");
        let decoded: McpToolOutcome =
            serde_json::from_str(&encoded).expect("McpToolOutcome should deserialize");
        assert_eq!(decoded, outcome);
    }

    let event = SubscriptionEvent::HandoffResumed {
        handoff_id: "handoff-1".to_owned(),
        tab_id: TabId(1),
        semantic_diff: None,
    };
    let filter = SubscriptionFilter {
        resource_uri_prefix: Some("browser://session/handoff".to_owned()),
        tab_id: Some(TabId(1)),
        event_kinds: vec![SubscriptionEventKind::HandoffResumed],
    };
    assert!(filter.matches(&event));
    let encoded_ev = serde_json::to_string(&event).expect("SubscriptionEvent should serialize");
    let decoded_ev: SubscriptionEvent =
        serde_json::from_str(&encoded_ev).expect("SubscriptionEvent should deserialize");
    assert_eq!(decoded_ev, event);
}
