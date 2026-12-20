use browser_core::{
    ActionSensitivity, AgentConfig, ControlMode, CoreError, HandoffReason, HandoffState,
    HookDecision, LifecycleEvent, LifecycleHook, RightsDecision, RightsMetadata,
    RightsPolicyEvaluator, TabId, TrustLevel,
};
use file_normalizer::{DocumentNormalizer, NormalizationInput, PlainTextNormalizer};
use serde_json::json;
use web_engine::{SemanticGraph, WebEngineBackend};

use crate::governance_core::{classify_mcp_tool, extract_origin};
use crate::protocol::{
    AgentError, CdpBridge, CdpCommand, GroundingEndpoint, GroundingRequest, McpServerInterface,
    McpToolCall,
};

use super::*;
use web_engine::MockWebEngine;

#[test]
fn zero_token_sleep_blocks_mcp_and_grounding_until_resumed() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let sub = orch
        .subscribe_resource("browser://session/semantic-diff")
        .expect("subscription should succeed");
    assert!(!sub.paused_for_human);

    orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
    assert!(orch.pending_elicitation().is_some());

    let err = orch
        .handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("MCP must reject tool calls during Zero-Token Sleep");
    assert_eq!(err, AgentError::ZeroTokenSleepActive);

    orch.resume_from_human(None).expect("resume should succeed");
    let resp = orch
        .handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("MCP should work after resume");
    assert!(resp.success);
}

#[test]
fn circuit_breaker_trips_and_requests_human_handoff() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let probe = McpToolCall {
        tool_name: "noop_probe".to_owned(),
        arguments: json!({}),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    };

    // Initial graph hash is seeded as baseline; 2 repeats stay closed, 3rd repeat trips breaker
    assert!(orch.handle_tool_call(probe.clone()).is_ok());
    assert!(orch.handle_tool_call(probe.clone()).is_ok());
    let tripped = orch
        .handle_tool_call(probe)
        .expect_err("3rd consecutive identical hash must trip breaker");
    assert_eq!(tripped, AgentError::CircuitBreakerTripped);
    assert!(orch.pending_elicitation().is_some());
}

#[test]
fn cdp_navigate_trips_circuit_breaker_and_requests_human_handoff() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    for id in 1..=3 {
        let cmd = CdpCommand {
            id,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://example.org" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        assert!(orch.dispatch_cdp(cmd).is_ok());
    }

    let tripped = orch
        .dispatch_cdp(CdpCommand {
            id: 4,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://example.org" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("4th consecutive identical Page.navigate call must trip breaker");
    assert_eq!(tripped, AgentError::CircuitBreakerTripped);
    assert_eq!(
        orch.pending_elicitation().map(|req| req.reason),
        Some(HandoffReason::CircuitBreakerTripped)
    );
    assert!(!orch.handoff().can_emit_agent_updates());
}

#[test]
fn grounding_trips_circuit_breaker_and_requests_human_handoff() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    for _ in 1..=3 {
        let req = GroundingRequest {
            url: "https://example.org".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        };
        assert!(orch.ground(req).is_ok());
    }

    let tripped = orch
        .ground(GroundingRequest {
            url: "https://example.org".to_owned(),
            include_set_of_mark: true,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("4th consecutive identical ground call must trip breaker");
    assert_eq!(tripped, AgentError::CircuitBreakerTripped);
    assert_eq!(
        orch.pending_elicitation().map(|req| req.reason),
        Some(HandoffReason::CircuitBreakerTripped)
    );
    assert!(!orch.handoff().can_emit_agent_updates());
}

#[test]
fn navigate_circuit_breaker_trip_preserves_last_graph_and_triggers_handoff() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    let nav = McpToolCall {
        tool_name: "navigate".to_owned(),
        arguments: json!({ "url": "https://example.org" }),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    };
    for _ in 0..3 {
        assert!(orch.handle_tool_call(nav.clone()).is_ok());
    }

    // Tag `last_graph` with a sentinel title so we can verify a tripped breaker
    // does not overwrite the tab's `last_graph`.
    Arc::make_mut(
        orch.tabs
            .get_mut(&TabId(1))
            .unwrap()
            .gov
            .last_graph
            .as_mut()
            .unwrap(),
    )
    .title = "sentinel-before-trip".to_owned();
    let snapshot_before_trip = orch.tabs[&TabId(1)].gov.last_graph.clone();

    let err = orch
        .handle_tool_call(nav)
        .expect_err("4th consecutive identical hash on navigate must trip breaker");
    assert_eq!(err, AgentError::CircuitBreakerTripped);
    assert_eq!(orch.tabs[&TabId(1)].gov.last_graph, snapshot_before_trip);
    assert_eq!(
        orch.pending_elicitation().map(|req| req.reason),
        Some(HandoffReason::CircuitBreakerTripped)
    );
    assert!(!orch.handoff().can_emit_agent_updates());
}

#[test]
fn ground_circuit_breaker_trip_preserves_last_graph_and_triggers_handoff() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    let first = orch
        .ground(GroundingRequest {
            url: "https://example.org".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect("initial ground should succeed");
    assert_eq!(
        first.semantic_diff.current_root_hash,
        orch.tabs[&TabId(1)]
            .gov
            .last_graph
            .as_ref()
            .unwrap()
            .merkle_root_hash()
    );

    for _ in 0..2 {
        assert!(
            orch.ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
                channel_selection: None,
                include_full_bundle: false,
            })
            .is_ok()
        );
    }

    Arc::make_mut(
        orch.tabs
            .get_mut(&TabId(1))
            .unwrap()
            .gov
            .last_graph
            .as_mut()
            .unwrap(),
    )
    .title = "sentinel-before-trip".to_owned();
    let snapshot_before_trip = orch.tabs[&TabId(1)].gov.last_graph.clone();

    let err = orch
        .ground(GroundingRequest {
            url: "https://example.org".to_owned(),
            include_set_of_mark: true,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("4th consecutive identical ground call must trip breaker");
    assert_eq!(err, AgentError::CircuitBreakerTripped);
    assert_eq!(orch.tabs[&TabId(1)].gov.last_graph, snapshot_before_trip);
    assert_eq!(
        orch.pending_elicitation().map(|req| req.reason),
        Some(HandoffReason::CircuitBreakerTripped)
    );
    assert!(!orch.handoff().can_emit_agent_updates());
}

#[test]
fn subscribe_resource_rejected_during_waiting_for_human_and_human_gui() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let active_sub = orch
        .subscribe_resource("browser://session/semantic-diff")
        .expect("valid browser:// subscription should succeed in active mode");
    assert!(!active_sub.paused_for_human);

    orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
    assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

    assert_eq!(
        orch.subscribe_resource("browser://session/dom-events"),
        Err(AgentError::ZeroTokenSleepActive)
    );
    assert_eq!(
        orch.subscribe_resource("file:///tmp/marker"),
        Err(AgentError::ZeroTokenSleepActive)
    );
    assert_eq!(
        orch.subscribe_resource(""),
        Err(AgentError::ZeroTokenSleepActive)
    );

    let mut human_orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HumanGui);
    assert_eq!(
        human_orch.subscribe_resource("browser://session/semantic-diff"),
        Err(AgentError::ZeroTokenSleepActive)
    );
    assert_eq!(
        human_orch.subscribe_resource("file:///tmp/marker"),
        Err(AgentError::ZeroTokenSleepActive)
    );

    orch.resume_from_human(None).expect("resume should succeed");
    assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));
    assert!(
        orch.subscribe_resource("browser://session/dom-events")
            .is_ok()
    );
}

#[test]
fn subscribe_resource_validates_scheme_length_and_characters() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    let overlong = format!(
        "browser://{}",
        "a".repeat(MAX_RESOURCE_URI_LEN - "browser://".len() + 1)
    );
    let invalid_uris = [
        "",
        "browser://",
        "browser:///",
        "file:///tmp/marker",
        "https://example.org/resource",
        "BROWSER://session/semantic-diff",
        "browser://session/has space",
        "browser://session/has\nnewline",
        "browser://session/has\0null",
        overlong.as_str(),
    ];

    for uri in invalid_uris {
        let err = orch
            .subscribe_resource(uri)
            .expect_err(&format!("expected invalid URI `{uri}` to fail"));
        assert!(
            matches!(err, AgentError::Protocol(_)),
            "expected Protocol error for `{uri}`, got {err:?}"
        );
    }
    assert!(orch.subscriptions.is_empty());

    let exact_max = format!(
        "browser://{}",
        "a".repeat(MAX_RESOURCE_URI_LEN - "browser://".len())
    );
    assert_eq!(exact_max.len(), MAX_RESOURCE_URI_LEN);
    assert!(orch.subscribe_resource(&exact_max).is_ok());
}

#[test]
fn subscribe_resource_caps_active_subscriptions_and_unsubscribe_uses_monotonic_ids() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    let mut ids = Vec::with_capacity(MAX_SUBSCRIPTIONS);
    for i in 0..MAX_SUBSCRIPTIONS {
        let sub = orch
            .subscribe_resource(&format!("browser://session/topic-{i}"))
            .expect("subscription within cap should succeed");
        assert_eq!(sub.subscription_id, format!("sub-{}", i + 1));
        ids.push(sub.subscription_id);
    }

    let err = orch
        .subscribe_resource("browser://session/overflow")
        .expect_err("subscribing past MAX_SUBSCRIPTIONS must fail");
    assert!(matches!(err, AgentError::Protocol(_)));

    assert_eq!(orch.unsubscribe_resource("sub-unknown"), Ok(false));
    assert_eq!(orch.unsubscribe_resource(&ids[0]), Ok(true));
    assert_eq!(orch.unsubscribe_resource(&ids[0]), Ok(false));

    let next_sub = orch
        .subscribe_resource("browser://session/replacement")
        .expect("unsubscribing should free a slot");
    assert_eq!(
        next_sub.subscription_id,
        format!("sub-{}", MAX_SUBSCRIPTIONS + 1)
    );
    assert!(!ids.contains(&next_sub.subscription_id));
}

#[test]
fn taint_firewall_denies_untrusted_credentials_payments_and_unknown_actions() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let initial_url = orch.engine.current_url().to_owned();

    for tool in ["get_credentials", "submit_payment", "unknown_exfil_tool"] {
        let err = orch
            .handle_tool_call(McpToolCall {
                tool_name: tool.to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("untrusted sensitive/unknown MCP tool must be denied");
        assert!(
            matches!(err, AgentError::TaintDenied(_)),
            "expected TaintDenied for MCP `{tool}`, got {err:?}"
        );
    }

    for method in ["Network.getCookies", "Runtime.evaluate", "Unknown.danger"] {
        let err = orch
            .dispatch_cdp(CdpCommand {
                id: 99,
                method: method.to_owned(),
                params: json!({}),
                trust: TrustLevel::UntrustedWebContent,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("untrusted sensitive/unknown CDP method must be denied");
        assert!(
            matches!(err, AgentError::TaintDenied(_)),
            "expected TaintDenied for CDP `{method}`, got {err:?}"
        );
    }

    assert_eq!(orch.engine.current_url(), initial_url);
    assert!(orch.pending_elicitation().is_none());
    assert!(orch.handoff().can_emit_agent_updates());
}

#[test]
fn taint_firewall_triggers_hitl_and_zero_token_sleep_across_mcp_cdp_and_grounding() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let initial_url = orch.engine.current_url().to_owned();
    let _sub = orch
        .subscribe_resource("browser://session/semantic-diff")
        .expect("subscription should succeed");

    // 1. MCP FormSubmission under UntrustedWebContent -> RequireHumanApproval + Zero-Token Sleep
    let mcp_form_err = orch
        .handle_tool_call(McpToolCall {
            tool_name: "submit_form".to_owned(),
            arguments: json!({ "selector": "#checkout" }),
            trust: TrustLevel::UntrustedWebContent,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("untrusted form submission must require human approval");
    assert!(matches!(mcp_form_err, AgentError::HumanApprovalRequired(_)));
    assert!(orch.pending_elicitation().is_some());
    assert!(!orch.handoff().can_emit_agent_updates());
    assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));
    assert_eq!(orch.engine.current_url(), initial_url);

    // Subsequent calls while WaitingForHuman fail with ZeroTokenSleepActive
    let sleep_err = orch
        .handle_tool_call(McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("Zero-Token Sleep must block subsequent calls");
    assert_eq!(sleep_err, AgentError::ZeroTokenSleepActive);

    // Resume and test MCP navigate with UntrustedWebContent
    orch.resume_from_human(None).expect("resume should succeed");
    assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));

    let mcp_nav_err = orch
        .handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://untrusted.invalid/marker-mcp" }),
            trust: TrustLevel::UntrustedWebContent,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("untrusted MCP navigate must require human approval");
    assert!(matches!(mcp_nav_err, AgentError::HumanApprovalRequired(_)));
    assert!(orch.pending_elicitation().is_some());
    assert_eq!(orch.engine.current_url(), initial_url);

    // Resume and test CDP Page.navigate with UntrustedWebContent
    orch.resume_from_human(None).expect("resume should succeed");
    let cdp_err = orch
        .dispatch_cdp(CdpCommand {
            id: 1,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://untrusted.invalid/marker-cdp" }),
            trust: TrustLevel::UntrustedWebContent,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("untrusted CDP navigate must require human approval");
    assert!(matches!(cdp_err, AgentError::HumanApprovalRequired(_)));
    assert!(orch.pending_elicitation().is_some());
    assert_eq!(orch.engine.current_url(), initial_url);

    // Resume and test GroundingRequest with UntrustedWebContent
    orch.resume_from_human(None).expect("resume should succeed");
    let ground_err = orch
        .ground(GroundingRequest {
            url: "https://untrusted.invalid/marker-grounding".to_owned(),
            include_set_of_mark: false,
            viewport_width: 800,
            viewport_height: 600,
            trust: TrustLevel::UntrustedWebContent,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("untrusted grounding must require human approval");
    assert!(matches!(ground_err, AgentError::HumanApprovalRequired(_)));
    assert!(orch.pending_elicitation().is_some());
    assert_eq!(orch.engine.current_url(), initial_url);
}

#[test]
fn taint_firewall_allows_trusted_and_readonly_actions() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    // Untrusted ReadOnly probe is allowed
    assert!(
        orch.handle_tool_call(McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UntrustedWebContent,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .is_ok()
    );

    // TrustedSystem navigation succeeds
    assert!(
        orch.handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://trusted.example" }),
            trust: TrustLevel::TrustedSystem,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .is_ok()
    );
    assert_eq!(orch.engine.current_url(), "https://trusted.example");
}

#[test]
fn switch_control_mode_syncs_subscriptions_and_preserves_waiting_for_human() {
    let mut orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding);
    let _sub = orch
        .subscribe_resource("browser://session/semantic-diff")
        .expect("subscription should succeed in HeadlessGrounding");
    assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));

    // Switch to HumanGui -> disables emissions, pauses subscriptions, rejects MCP/CDP/grounding
    orch.switch_control_mode(ControlMode::HumanGui);
    assert!(!orch.handoff().can_emit_agent_updates());
    assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

    assert_eq!(
        orch.handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }),
        Err(AgentError::ZeroTokenSleepActive)
    );
    assert_eq!(
        orch.dispatch_cdp(CdpCommand {
            id: 1,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://example.org" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }),
        Err(AgentError::ZeroTokenSleepActive)
    );
    assert_eq!(
        orch.ground(GroundingRequest {
            url: "https://example.org".to_owned(),
            include_set_of_mark: false,
            viewport_width: 800,
            viewport_height: 600,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        }),
        Err(AgentError::ZeroTokenSleepActive)
    );

    // Switch back to HeadlessGrounding -> re-enables emissions and unpauses subscriptions
    orch.switch_control_mode(ControlMode::HeadlessGrounding);
    assert!(orch.handoff().can_emit_agent_updates());
    assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));

    // Trigger WaitingForHuman HITL gate; switch_control_mode must NOT bypass it
    orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
    assert!(!orch.handoff().can_emit_agent_updates());
    assert!(orch.pending_elicitation().is_some());
    assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

    orch.switch_control_mode(ControlMode::HeadlessGrounding);
    assert!(!orch.handoff().can_emit_agent_updates());
    assert!(orch.pending_elicitation().is_some());
    assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

    orch.switch_control_mode(ControlMode::HumanGui);
    assert!(!orch.handoff().can_emit_agent_updates());
    assert!(orch.pending_elicitation().is_some());
    assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

    // Explicit human resume exits WaitingForHuman
    orch.resume_from_human(None).expect("resume should succeed");
    assert!(orch.handoff().can_emit_agent_updates());
    assert!(orch.pending_elicitation().is_none());
    assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));
}

#[test]
fn navigation_policy_blocks_ssrf_and_dangerous_schemes_across_mcp_cdp_and_grounding() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let initial_url = orch.engine.current_url().to_owned();

    let forbidden_urls = [
        "file:///tmp/ssrf-marker",
        "data:text/html,test",
        "javascript:void(0)",
        "http://127.0.0.1:1/ssrf-marker",
        "http://[::1]/ssrf-marker",
        "http://[::ffff:127.0.0.1]/ssrf-marker",
        "http://169.254.169.254/ssrf-marker",
        "http://10.0.0.1/ssrf-marker",
        "http://192.168.1.1/ssrf-marker",
        "http://localhost/admin",
        "http://service.local/",
        "http://metadata.google.internal/",
    ];

    for trust in [TrustLevel::UserDirect, TrustLevel::UntrustedWebContent] {
        for bad_url in forbidden_urls {
            let mcp_err = orch
                .handle_tool_call(McpToolCall {
                    tool_name: "navigate".to_owned(),
                    arguments: json!({ "url": bad_url }),
                    trust,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                })
                .expect_err(&format!("MCP navigate must block '{bad_url}'"));
            assert!(
                matches!(mcp_err, AgentError::NavigationBlocked(_)),
                "expected NavigationBlocked for MCP '{bad_url}', got {mcp_err:?}"
            );

            let cdp_err = orch
                .dispatch_cdp(CdpCommand {
                    id: 1,
                    method: "Page.navigate".to_owned(),
                    params: json!({ "url": bad_url }),
                    trust,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                })
                .expect_err(&format!("CDP Page.navigate must block '{bad_url}'"));
            assert!(
                matches!(cdp_err, AgentError::NavigationBlocked(_)),
                "expected NavigationBlocked for CDP '{bad_url}', got {cdp_err:?}"
            );

            let ground_err = orch
                .ground(GroundingRequest {
                    url: bad_url.to_owned(),
                    include_set_of_mark: false,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust,
                    tab_id: None,
                    channel_selection: None,
                    include_full_bundle: false,
                })
                .expect_err(&format!("ground must block '{bad_url}'"));
            assert!(
                matches!(ground_err, AgentError::NavigationBlocked(_)),
                "expected NavigationBlocked for ground '{bad_url}', got {ground_err:?}"
            );
        }
    }

    // Engine URL and handoff state must remain untouched
    assert_eq!(orch.engine.current_url(), initial_url);
    assert!(orch.pending_elicitation().is_none());
    assert!(orch.handoff().can_emit_agent_updates());
}

#[test]
fn lifecycle_hooks_fire_for_navigate_dom_ready_download_handoff_and_circuit_breaker() {
    use std::sync::{Arc, Mutex};

    struct EventRecorder {
        events: Arc<Mutex<Vec<LifecycleEvent>>>,
    }

    impl LifecycleHook for EventRecorder {
        fn name(&self) -> &str {
            "event-recorder"
        }

        fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
            self.events
                .lock()
                .expect("mutex should not be poisoned")
                .push(event.clone());
            HookDecision::Continue
        }
    }

    let events = Arc::new(Mutex::new(Vec::new()));
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    orch.register_hook(EventRecorder {
        events: Arc::clone(&events),
    });

    // 1. MCP navigate -> OnNavigate + OnDomReady
    orch.handle_tool_call(McpToolCall {
        tool_name: "navigate".to_owned(),
        arguments: json!({ "url": "https://example.org/page1" }),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    })
    .expect("MCP navigate should succeed");

    // 2. CDP Page.navigate -> OnNavigate + OnDomReady
    orch.dispatch_cdp(CdpCommand {
        id: 1,
        method: "Page.navigate".to_owned(),
        params: json!({ "url": "https://example.org/page2" }),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    })
    .expect("CDP Page.navigate should succeed");

    // 3. Grounding -> OnNavigate + OnDomReady
    orch.ground(GroundingRequest {
        url: "https://example.org/page3".to_owned(),
        include_set_of_mark: false,
        viewport_width: 1280,
        viewport_height: 720,
        trust: TrustLevel::UserDirect,
        tab_id: None,
        channel_selection: None,
        include_full_bundle: false,
    })
    .expect("grounding should succeed");

    // 4. MCP download -> OnDownload
    let dl_resp = orch
        .handle_tool_call(McpToolCall {
            tool_name: "download".to_owned(),
            arguments: json!({
                "url": "https://example.org/report.pdf",
                "filename": "report.pdf"
            }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("MCP download should succeed");
    assert!(dl_resp.success);
    assert_eq!(dl_resp.payload["filename"], "report.pdf");

    // 5. Circuit breaker trip -> OnCircuitBreakerTrip + OnHandoff (once)
    let probe = McpToolCall {
        tool_name: "noop_probe".to_owned(),
        arguments: json!({}),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    };
    assert!(orch.handle_tool_call(probe.clone()).is_ok());
    assert!(orch.handle_tool_call(probe.clone()).is_ok());
    let tripped = orch
        .handle_tool_call(probe)
        .expect_err("3rd repeat after page3 must trip circuit breaker");
    assert_eq!(tripped, AgentError::CircuitBreakerTripped);

    // Zero-Token Sleep now active: repeated trigger_human_handoff and direct bus dispatch emit zero hooks
    let count_at_handoff = events.lock().expect("mutex").len();
    orch.trigger_human_handoff(TabId(1), HandoffReason::UserRequested, "duplicate handoff");
    assert_eq!(
        orch.hook_bus().dispatch(&LifecycleEvent::OnNavigate {
            tab_id: TabId(1),
            url: "https://example.org/ignored".to_owned(),
            trust: TrustLevel::UserDirect,
        }),
        HookDecision::Continue
    );
    assert_eq!(
        events.lock().expect("mutex").len(),
        count_at_handoff,
        "zero hooks may fire while WaitingForHuman / Zero-Token Sleep is active"
    );

    let recorded = events.lock().expect("mutex").clone();
    let kinds: Vec<&str> = recorded.iter().map(LifecycleEvent::kind_name).collect();
    assert_eq!(
        kinds,
        vec![
            "on_navigate",
            "on_dom_ready",
            "on_navigate",
            "on_dom_ready",
            "on_navigate",
            "on_dom_ready",
            "on_download",
            "on_circuit_breaker_trip",
            "on_handoff",
        ]
    );
    assert!(matches!(
        &recorded[6],
        LifecycleEvent::OnDownload {
            url,
            filename: Some(name),
            ..
        } if url == "https://example.org/report.pdf" && name == "report.pdf"
    ));
    assert!(matches!(
        &recorded[7],
        LifecycleEvent::OnCircuitBreakerTrip {
            consecutive_repeats: 3,
            ..
        }
    ));
    assert!(matches!(
        &recorded[8],
        LifecycleEvent::OnHandoff {
            reason: HandoffReason::CircuitBreakerTripped,
            ..
        }
    ));

    // After resume_from_human, hook bus resumes dispatching
    orch.resume_from_human(None).expect("resume should succeed");
    assert!(!orch.hook_bus().is_paused());
    orch.handle_tool_call(McpToolCall {
        tool_name: "navigate".to_owned(),
        arguments: json!({ "url": "https://example.org/resumed" }),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    })
    .expect("navigate after resume should succeed");
    assert_eq!(events.lock().expect("mutex").len(), count_at_handoff + 2);
}

#[test]
fn blocking_and_hitl_hooks_gate_navigation_and_download() {
    struct BlockDomainHook;
    impl LifecycleHook for BlockDomainHook {
        fn name(&self) -> &str {
            "block-domain"
        }

        fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
            match event {
                LifecycleEvent::OnNavigate { url, .. } if url.contains("blocked.example") => {
                    HookDecision::Block {
                        reason: "domain blocked by hook".to_owned(),
                    }
                }
                LifecycleEvent::OnDownload { url, .. } if url.ends_with(".exe") => {
                    HookDecision::RequireHumanApproval {
                        reason: "executable download requires approval".to_owned(),
                    }
                }
                _ => HookDecision::Continue,
            }
        }
    }

    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    orch.register_hook(BlockDomainHook);

    let nav_err = orch
        .handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://blocked.example/secret" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("blocking hook must prevent navigation");
    assert_eq!(
        nav_err,
        AgentError::HookBlocked("domain blocked by hook".to_owned())
    );
    assert_eq!(orch.engine.current_url(), "about:blank");

    let dl_err = orch
        .handle_tool_call(McpToolCall {
            tool_name: "download".to_owned(),
            arguments: json!({ "url": "https://example.org/setup.exe" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("HITL hook must pause and require human approval");
    assert_eq!(
        dl_err,
        AgentError::HumanApprovalRequired("executable download requires approval".to_owned())
    );
    assert!(orch.pending_elicitation().is_some());
    assert!(!orch.handoff().can_emit_agent_updates());
}

#[test]
fn mcp_list_skills_and_get_skill_work_and_respect_zero_token_sleep() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    orch.register_skill_markdown(
        "---\nname: extract-invoice\ndescription: Extract invoice totals\ntriggers: [on_dom_ready]\ntags: [finance, ocr]\n---\n\n# Invoice Steps\n1. Read totals.",
        TrustLevel::TrustedSystem,
    )
    .expect("valid skill should register");

    let list_resp = orch
        .handle_tool_call(McpToolCall {
            tool_name: "list_skills".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UntrustedWebContent,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("list_skills is ReadOnly and should succeed");
    assert!(list_resp.success);
    let skills = list_resp.payload["skills"]
        .as_array()
        .expect("skills array expected");
    // 3 built-in Modern Web Guidance profiles + 1 custom skill.
    assert_eq!(skills.len(), 4);
    let names: Vec<&str> = skills.iter().filter_map(|s| s["name"].as_str()).collect();
    assert!(names.contains(&"modern-web-guidance-human"));
    assert!(names.contains(&"modern-web-guidance-agent"));
    assert!(names.contains(&"modern-web-guidance-llm"));
    let invoice_skill = skills
        .iter()
        .find(|s| s["name"] == "extract-invoice")
        .expect("custom extract-invoice skill should be listed");
    assert_eq!(invoice_skill["description"], "Extract invoice totals");

    let get_resp = orch
        .handle_tool_call(McpToolCall {
            tool_name: "get_skill".to_owned(),
            arguments: json!({ "name": "extract-invoice" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("get_skill should return registered skill");
    assert!(get_resp.success);
    assert_eq!(get_resp.payload["name"], "extract-invoice");
    assert_eq!(get_resp.payload["body"], "# Invoice Steps\n1. Read totals.");

    let missing = orch
        .handle_tool_call(McpToolCall {
            tool_name: "get_skill".to_owned(),
            arguments: json!({ "name": "does-not-exist" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("unknown skill must return Protocol error");
    assert!(matches!(missing, AgentError::Protocol(_)));

    // Zero-Token Sleep blocks list_skills and get_skill while WaitingForHuman
    orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
    assert_eq!(
        orch.handle_tool_call(McpToolCall {
            tool_name: "list_skills".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }),
        Err(AgentError::ZeroTokenSleepActive)
    );
    assert_eq!(
        orch.handle_tool_call(McpToolCall {
            tool_name: "get_skill".to_owned(),
            arguments: json!({ "name": "extract-invoice" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }),
        Err(AgentError::ZeroTokenSleepActive)
    );
}

#[test]
fn navigate_emits_bounded_semantic_diff_and_honors_include_diff_flag() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    let resp = orch
        .handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org/docs" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("navigate with default AgentConfig should emit semantic_diff");
    assert!(resp.success);
    assert_eq!(resp.payload["url"], "https://example.org/docs");
    assert_eq!(resp.payload["changed"], true);
    assert_eq!(resp.payload["truncated"], false);
    assert!(resp.payload["semantic_diff"].is_object());
    assert_eq!(
        resp.payload["semantic_diff"]["current_root_hash"],
        resp.payload["root_hash"]
    );
    let total = resp.payload["total_changed_nodes"]
        .as_u64()
        .expect("total_changed_nodes should be u64");
    assert!(total > 0);
    let emitted = resp.payload["semantic_diff"]["added"]
        .as_array()
        .expect("added array")
        .len()
        + resp.payload["semantic_diff"]["modified"]
            .as_array()
            .expect("modified array")
            .len()
        + resp.payload["semantic_diff"]["removed"]
            .as_array()
            .expect("removed array")
            .len();
    assert_eq!(emitted as u64, total);

    // Explicit include_diff: false omits semantic_diff and clears cached diff
    let minimal = orch
        .handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({
                "url": "https://example.org/next",
                "include_diff": false
            }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("navigate with include_diff: false should succeed");
    assert!(minimal.success);
    assert_eq!(minimal.payload["url"], "https://example.org/next");
    assert_eq!(minimal.payload["changed"], true);
    assert!(minimal.payload.get("semantic_diff").is_none());
    assert!(minimal.payload.get("truncated").is_none());
    assert!(minimal.payload.get("total_changed_nodes").is_none());

    // AgentConfig { incremental_semantic_diff: false } defaults navigate to minimal payload
    let cfg = AgentConfig {
        incremental_semantic_diff: false,
        ..AgentConfig::default()
    };
    let mut cfg_orch = SharedStateOrchestrator::with_config(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
        cfg,
    );
    assert!(!cfg_orch.config().incremental_semantic_diff);
    let cfg_resp = cfg_orch
        .handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org/minimal" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("navigate with incremental_semantic_diff=false should succeed");
    assert!(cfg_resp.payload.get("semantic_diff").is_none());
    assert_eq!(cfg_resp.payload["changed"], true);
}

#[test]
fn navigate_and_get_semantic_diff_truncate_deterministically_and_enforce_sleep() {
    use std::collections::BTreeMap;
    use web_engine::{AriaRole, NodeId, SemanticNode};

    let mut engine = MockWebEngine::new();
    let mut graph = SemanticGraph::new("https://example.org/big", "Big Page");
    for id in 1..=10_u64 {
        graph.upsert_node(SemanticNode {
            id: NodeId(id),
            role: AriaRole::Paragraph,
            text: format!("Paragraph {id}"),
            attributes: BTreeMap::new(),
            children: Vec::new(),
            bounds: None,
        });
    }
    engine.set_graph(graph);

    let mut orch = SharedStateOrchestrator::new(engine, ControlMode::AutonomousAgent);

    // Navigate to a fresh page: 10 nodes removed + MockWebEngine's new nodes added -> > 3 total changes
    let nav = orch
        .handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({
                "url": "https://example.org/small",
                "include_diff": true,
                "max_diff_nodes": 3
            }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("bounded navigate should succeed");
    assert_eq!(nav.payload["truncated"], true);
    let total = nav.payload["total_changed_nodes"]
        .as_u64()
        .expect("total_changed_nodes should be u64");
    assert!(total > 3);
    let emitted = nav.payload["semantic_diff"]["added"]
        .as_array()
        .expect("added")
        .len()
        + nav.payload["semantic_diff"]["modified"]
            .as_array()
            .expect("modified")
            .len()
        + nav.payload["semantic_diff"]["removed"]
            .as_array()
            .expect("removed")
            .len();
    assert_eq!(emitted, 3);

    // get_semantic_diff returns cached diff with caller-specified max_diff_nodes
    let cached = orch
        .handle_tool_call(McpToolCall {
            tool_name: "get_semantic_diff".to_owned(),
            arguments: json!({ "max_diff_nodes": 5000 }),
            trust: TrustLevel::UntrustedWebContent,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("get_semantic_diff is ReadOnly and should return cached diff");
    assert_eq!(cached.payload["truncated"], false);
    assert_eq!(cached.payload["total_changed_nodes"], total);

    // get_semantic_diff with refresh: true computes fresh diff against last_graph (now empty)
    let refreshed = orch
        .handle_tool_call(McpToolCall {
            tool_name: "get_semantic_diff".to_owned(),
            arguments: json!({ "refresh": true }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("get_semantic_diff refresh should succeed");
    assert_eq!(refreshed.payload["changed"], false);
    assert_eq!(refreshed.payload["total_changed_nodes"], 0);
    assert_eq!(refreshed.payload["truncated"], false);

    // Zero-Token Sleep blocks get_semantic_diff
    orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
    assert_eq!(
        orch.handle_tool_call(McpToolCall {
            tool_name: "get_semantic_diff".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }),
        Err(AgentError::ZeroTokenSleepActive)
    );
}

#[test]
fn circuit_breaker_detects_two_state_oscillation_and_reseeds_after_resume() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    // Oscillating navigation A -> B -> A -> B trips breaker on the 4th call
    let nav_a = McpToolCall {
        tool_name: "navigate".to_owned(),
        arguments: json!({ "url": "https://example.org/a", "include_diff": false }),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    };
    let nav_b = McpToolCall {
        tool_name: "navigate".to_owned(),
        arguments: json!({ "url": "https://example.org/b", "include_diff": false }),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    };

    assert!(orch.handle_tool_call(nav_a.clone()).is_ok());
    assert!(orch.handle_tool_call(nav_b.clone()).is_ok());
    assert!(orch.handle_tool_call(nav_a).is_ok());
    let tripped = orch
        .handle_tool_call(nav_b)
        .expect_err("repeating A -> B -> A -> B oscillation must trip breaker");
    assert_eq!(tripped, AgentError::CircuitBreakerTripped);
    assert_eq!(
        orch.pending_elicitation().map(|req| req.reason),
        Some(HandoffReason::CircuitBreakerTripped)
    );

    // After resume_from_human, breaker is re-seeded with current graph so 3 noop_probes trip it
    orch.resume_from_human(None).expect("resume should succeed");
    let probe = McpToolCall {
        tool_name: "noop_probe".to_owned(),
        arguments: json!({}),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    };
    assert!(orch.handle_tool_call(probe.clone()).is_ok());
    assert!(orch.handle_tool_call(probe.clone()).is_ok());
    assert_eq!(
        orch.handle_tool_call(probe),
        Err(AgentError::CircuitBreakerTripped)
    );
}

#[test]
fn subscribe_resource_deduplicates_by_uri_even_at_capacity() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    let first = orch
        .subscribe_resource("browser://session/semantic-diff")
        .expect("first subscription should succeed");
    let dup = orch
        .subscribe_resource("browser://session/semantic-diff")
        .expect("duplicate subscription should return existing entry");
    assert_eq!(dup, first);
    assert_eq!(orch.subscriptions.len(), 1);

    // Fill up to MAX_SUBSCRIPTIONS
    for i in 1..MAX_SUBSCRIPTIONS {
        orch.subscribe_resource(&format!("browser://session/topic-{i}"))
            .expect("subscription within cap should succeed");
    }
    assert_eq!(orch.subscriptions.len(), MAX_SUBSCRIPTIONS);

    // Re-subscribing to an existing URI at capacity still succeeds via deduplication
    let dup_at_cap = orch
        .subscribe_resource("browser://session/semantic-diff")
        .expect("duplicate URI at cap should return existing subscription");
    assert_eq!(dup_at_cap, first);
    assert_eq!(orch.subscriptions.len(), MAX_SUBSCRIPTIONS);

    // A genuinely new URI beyond cap is rejected
    assert!(matches!(
        orch.subscribe_resource("browser://session/new-overflow"),
        Err(AgentError::Protocol(_))
    ));
}

#[test]
fn emergency_stop_halts_agent_pauses_subscriptions_and_blocks_calls() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let sub = orch
        .subscribe_resource("browser://session/semantic-diff")
        .expect("subscription should succeed");
    assert!(!sub.paused_for_human);

    orch.emergency_stop();
    assert!(!orch.handoff().can_emit_agent_updates());
    assert_eq!(
        orch.handoff().state(),
        HandoffState::WaitingForHuman {
            reason: HandoffReason::ManualEmergencyStop,
            previous_mode: ControlMode::AutonomousAgent,
            token_emissions_suspended: true,
        }
    );
    assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));
    assert_eq!(
        orch.pending_elicitation().map(|req| req.reason),
        Some(HandoffReason::ManualEmergencyStop)
    );
    assert_eq!(
        orch.subscribe_resource("browser://session/after-stop"),
        Err(AgentError::ZeroTokenSleepActive)
    );
    assert_eq!(
        orch.handle_tool_call(McpToolCall {
            tool_name: "get_semantic_diff".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }),
        Err(AgentError::ZeroTokenSleepActive)
    );

    // Resuming restores AutonomousAgent and unpauses subscriptions
    let resumed = orch.resume_from_human(None).expect("resume should succeed");
    assert_eq!(resumed, ControlMode::AutonomousAgent);
    assert!(orch.handoff().can_emit_agent_updates());
    assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));
    assert!(orch.pending_elicitation().is_none());
}

#[test]
fn per_tab_isolation_prevents_cross_tab_merkle_root_and_diff_leakage() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    orch.register_tab(TabId(2));

    let bank_resp = orch
        .handle_tool_call(
            McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://bank.example" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            }
            .with_tab_id(TabId(1)),
        )
        .expect("tab 1 navigate should succeed");
    let bank_root_hash = bank_resp.payload["root_hash"].as_u64().unwrap();
    assert_ne!(bank_root_hash, 0);

    let grounding_resp = orch
        .ground(
            GroundingRequest {
                url: "https://untrusted.example".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
                channel_selection: None,
                include_full_bundle: false,
            }
            .with_tab_id(TabId(2)),
        )
        .expect("tab 2 grounding should succeed");

    assert_ne!(
        grounding_resp.semantic_diff.previous_root_hash,
        bank_root_hash
    );
    assert_eq!(
        grounding_resp.semantic_diff.previous_root_hash,
        SemanticGraph::default().merkle_root_hash()
    );
    assert!(!grounding_resp.semantic_diff.added.is_empty());
    assert!(grounding_resp.normalized_bundle.is_none());
    let bundle = grounding_resp
        .projected_bundle
        .expect("grounding should populate projected_bundle by default");
    assert_eq!(bundle.provenance, "https://untrusted.example");
    assert!(
        bundle
            .markdown
            .as_deref()
            .is_some_and(|md| md.contains("untrusted.example"))
    );
}

#[test]
fn cross_origin_navigation_within_same_tab_resets_diff_baseline() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    let bank = orch
        .handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://bank.example/account" }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
            actor: None,
            correlation_id: None,
        })
        .expect("initial bank navigation");
    let bank_hash = bank.payload["root_hash"].as_u64().unwrap();

    // Same origin (different path) diffs against previous bank graph
    let same_origin = orch
        .ground(GroundingRequest {
            url: "https://bank.example/settings".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect("same-origin grounding");
    assert_eq!(same_origin.semantic_diff.previous_root_hash, bank_hash);
    let settings_hash = same_origin.semantic_diff.current_root_hash;

    // Cross-origin by port change resets baseline to empty graph
    let diff_port = orch
        .ground(GroundingRequest {
            url: "https://bank.example:8443/settings".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect("cross-port grounding");
    assert_ne!(diff_port.semantic_diff.previous_root_hash, settings_hash);
    assert_eq!(
        diff_port.semantic_diff.previous_root_hash,
        SemanticGraph::default().merkle_root_hash()
    );
    assert!(!diff_port.semantic_diff.added.is_empty());

    // Cross-origin by scheme change resets baseline to empty graph
    let port_hash = diff_port.semantic_diff.current_root_hash;
    let diff_scheme = orch
        .ground(GroundingRequest {
            url: "http://bank.example:8443/settings".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect("cross-scheme grounding");
    assert_ne!(diff_scheme.semantic_diff.previous_root_hash, port_hash);
    assert_eq!(
        diff_scheme.semantic_diff.previous_root_hash,
        SemanticGraph::default().merkle_root_hash()
    );
}

#[test]
fn closed_or_unknown_tab_id_is_rejected_with_tab_not_found() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    orch.register_tab(TabId(2));

    // Unknown tab rejected across MCP, CDP, and grounding
    assert_eq!(
        orch.handle_tool_call(McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(99)),
            actor: None,
            correlation_id: None,
        }),
        Err(AgentError::Core(CoreError::TabNotFound(TabId(99))))
    );
    assert_eq!(
        orch.dispatch_cdp(CdpCommand {
            id: 1,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://example.org" }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(99)),
            actor: None,
            correlation_id: None,
        }),
        Err(AgentError::Core(CoreError::TabNotFound(TabId(99))))
    );
    assert_eq!(
        orch.ground(GroundingRequest {
            url: "https://example.org".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(99)),
            channel_selection: None,
            include_full_bundle: false,
        }),
        Err(AgentError::Core(CoreError::TabNotFound(TabId(99))))
    );

    // Close Tab 2 and verify subsequent calls are rejected
    orch.close_tab(TabId(2)).expect("tab 2 should close");
    assert_eq!(
        orch.close_tab(TabId(2)),
        Err(AgentError::Core(CoreError::TabNotFound(TabId(2))))
    );
    assert_eq!(
        orch.handle_tool_call(McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(2)),
            actor: None,
            correlation_id: None,
        }),
        Err(AgentError::Core(CoreError::TabNotFound(TabId(2))))
    );
}

#[test]
fn circuit_breaker_on_tab_two_emits_elicitation_with_tab_two_id() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    orch.register_tab(TabId(2));

    let probe_tab2 = McpToolCall {
        tool_name: "noop_probe".to_owned(),
        arguments: json!({}),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(2)),
        actor: None,
        correlation_id: None,
    };
    assert!(orch.handle_tool_call(probe_tab2.clone()).is_ok());
    assert!(orch.handle_tool_call(probe_tab2.clone()).is_ok());
    let tripped = orch
        .handle_tool_call(probe_tab2)
        .expect_err("3rd consecutive probe on Tab 2 must trip breaker");
    assert_eq!(tripped, AgentError::CircuitBreakerTripped);

    let elicitation = orch
        .pending_elicitation()
        .expect("elicitation should be recorded");
    assert_eq!(elicitation.tab_id, TabId(2));
    assert_eq!(elicitation.reason, HandoffReason::CircuitBreakerTripped);
}

#[test]
fn extract_origin_normalizes_scheme_host_and_default_ports() {
    assert_eq!(
        extract_origin("https://Bank.Example:443/a"),
        "https://bank.example"
    );
    assert_eq!(
        extract_origin("https://bank.example:8443/a"),
        "https://bank.example:8443"
    );
    assert_eq!(
        extract_origin("http://example.org:80/x"),
        "http://example.org"
    );
    assert_eq!(
        extract_origin("http://example.org:8080/x"),
        "http://example.org:8080"
    );
    assert_eq!(
        extract_origin("https://[2001:db8::1]:443/path"),
        "https://[2001:db8::1]"
    );
    assert_eq!(
        extract_origin("https://[2001:db8::1]:8443/path"),
        "https://[2001:db8::1]:8443"
    );
    assert_eq!(extract_origin("about:blank"), "about:blank");
}

#[test]
fn orchestrator_exposes_drm_diagnostics_in_accessor_mcp_navigate_and_grounding() {
    use web_engine::{
        CompatibilityDiagnostic, CompatibilitySeverity, PureRustWebEngine, WebFeatureCategory,
    };

    // 1. PureRustWebEngine populated with Widevine EME markup exposes DRM diagnostics via diagnostics().
    let mut pure_engine = PureRustWebEngine::new();
    pure_engine.load_html(
        "https://stream.example/watch",
        r#"<html><head><script>navigator.requestMediaKeySystemAccess("com.widevine.alpha", []);</script></head><body><main>Video</main></body></html>"#,
    );
    let pure_orch = SharedStateOrchestrator::new(pure_engine, ControlMode::AutonomousAgent);
    let pure_diags = pure_orch.diagnostics();
    assert!(pure_diags.iter().any(|d| {
        d.category == WebFeatureCategory::ProprietaryDrm
            && d.severity == CompatibilitySeverity::Unsupported
            && d.feature == "com.widevine.alpha"
    }));

    // 2. MockWebEngine with a DRM diagnostic surfaces it in diagnostics(), MCP navigate (both diff modes), and ground().
    let mut mock = MockWebEngine::new();
    mock.push_diagnostic(CompatibilityDiagnostic {
        category: WebFeatureCategory::ProprietaryDrm,
        severity: CompatibilitySeverity::Unsupported,
        feature: "com.widevine.alpha".to_owned(),
        message: "Proprietary Widevine DRM key system is unsupported.".to_owned(),
    });
    let mut orch = SharedStateOrchestrator::new(mock, ControlMode::AutonomousAgent);
    assert_eq!(orch.diagnostics().len(), 1);

    // MCP navigate with include_diff = true
    let nav_with_diff = orch
        .handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://stream.example/video-1", "include_diff": true }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("navigate with diff should succeed");
    let diags_with_diff: Vec<CompatibilityDiagnostic> =
        serde_json::from_value(nav_with_diff.payload["compatibility_diagnostics"].clone())
            .expect("compatibility_diagnostics should deserialize");
    assert_eq!(diags_with_diff.len(), 1);
    assert_eq!(
        diags_with_diff[0].category,
        WebFeatureCategory::ProprietaryDrm
    );
    assert_eq!(diags_with_diff[0].feature, "com.widevine.alpha");

    // MCP navigate with include_diff = false
    let nav_no_diff = orch
        .handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://stream.example/video-2", "include_diff": false }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("navigate without diff should succeed");
    let diags_no_diff: Vec<CompatibilityDiagnostic> =
        serde_json::from_value(nav_no_diff.payload["compatibility_diagnostics"].clone())
            .expect("compatibility_diagnostics should deserialize when include_diff is false");
    assert_eq!(diags_no_diff.len(), 1);
    assert_eq!(diags_no_diff[0].feature, "com.widevine.alpha");

    // GroundingEndpoint::ground populates GroundingResponse::compatibility_diagnostics
    let grounded = orch
        .ground(GroundingRequest {
            url: "https://stream.example/video-3".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect("grounding should succeed");
    assert_eq!(grounded.compatibility_diagnostics.len(), 1);
    assert_eq!(
        grounded.compatibility_diagnostics[0].category,
        WebFeatureCategory::ProprietaryDrm
    );

    // 3. Clean page without DRM emits empty compatibility_diagnostics.
    let mut clean_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    assert!(clean_orch.diagnostics().is_empty());
    let clean_nav = clean_orch
        .handle_tool_call(McpToolCall::navigate(
            "https://docs.example/plain",
            TrustLevel::UserDirect,
        ))
        .expect("clean navigate should succeed");
    assert_eq!(clean_nav.payload["compatibility_diagnostics"], json!([]));
    let clean_ground = clean_orch
        .ground(GroundingRequest {
            url: "https://docs.example/plain-2".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect("clean grounding should succeed");
    assert!(clean_ground.compatibility_diagnostics.is_empty());
}

#[test]
fn circuit_breaker_trips_despite_ticking_volatile_nodes_and_resets_on_semantic_mutation() {
    use web_engine::{AriaRole, DomMutation, NodeId, SemanticNode};

    let mut mock = MockWebEngine::new();
    mock.navigate("https://clock.example.org/app")
        .expect("nav should succeed");

    // Add a ticking timer node, a polite live region, and a volatile attribute on the button.
    let mut graph = mock.extract_semantic_graph();
    let mut root = graph.nodes[&NodeId(1)].clone();
    root.children.push(NodeId(3));
    root.children.push(NodeId(4));
    graph.upsert_node(root);

    let mut timer = SemanticNode::new(NodeId(3), AriaRole::Generic, "12:00:00");
    timer
        .attributes
        .insert("role".to_owned(), "timer".to_owned());
    graph.upsert_node(timer);

    let mut polite = SemanticNode::new(NodeId(4), AriaRole::Generic, "Active users: 10");
    polite
        .attributes
        .insert("aria-live".to_owned(), "polite".to_owned());
    graph.upsert_node(polite);
    graph.rebuild_hash_cache();
    mock.set_graph(graph);

    let mut orch = SharedStateOrchestrator::new(mock, ControlMode::AutonomousAgent);
    let probe = McpToolCall {
        tool_name: "noop_probe".to_owned(),
        arguments: json!({}),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    };

    // Tick 1: volatile timer + style + nonce + polite live region update (no semantic mutation).
    let _ = orch.engine.apply_mutations(vec![
        DomMutation::SetText {
            node_id: NodeId(3),
            text: "12:00:01".to_owned(),
        },
        DomMutation::SetText {
            node_id: NodeId(4),
            text: "Active users: 11".to_owned(),
        },
        DomMutation::SetAttribute {
            node_id: NodeId(2),
            name: "style".to_owned(),
            value: Some("opacity: 0.9".to_owned()),
        },
        DomMutation::SetAttribute {
            node_id: NodeId(2),
            name: "nonce".to_owned(),
            value: Some("nonce-1".to_owned()),
        },
    ]);
    assert!(orch.handle_tool_call(probe.clone()).is_ok());

    // Tick 2: volatile nodes tick again -> still same stability_root_hash (2 repeats).
    let _ = orch.engine.apply_mutations(vec![
        DomMutation::SetText {
            node_id: NodeId(3),
            text: "12:00:02".to_owned(),
        },
        DomMutation::SetAttribute {
            node_id: NodeId(2),
            name: "data-timestamp".to_owned(),
            value: Some("1700000002".to_owned()),
        },
    ]);
    assert!(orch.handle_tool_call(probe.clone()).is_ok());

    // Tick 3: volatile nodes tick again -> 3rd identical stability_root_hash trips breaker!
    let _ = orch.engine.apply_mutations(vec![
        DomMutation::SetText {
            node_id: NodeId(3),
            text: "12:00:03".to_owned(),
        },
        DomMutation::SetAttribute {
            node_id: NodeId(2),
            name: "data-request-id".to_owned(),
            value: Some("req-3".to_owned()),
        },
    ]);
    let tripped = orch
        .handle_tool_call(probe.clone())
        .expect_err("3rd action with only volatile updates must trip circuit breaker");
    assert_eq!(tripped, AgentError::CircuitBreakerTripped);
    assert_eq!(
        orch.pending_elicitation().map(|e| e.reason),
        Some(HandoffReason::CircuitBreakerTripped)
    );
    assert!(!orch.handoff().can_emit_agent_updates());

    // Resume from human and verify a real DomMutation resets the repeat counter.
    orch.resume_from_human(None).expect("resume should succeed");
    assert!(orch.handle_tool_call(probe.clone()).is_ok()); // 1 repeat
    assert!(orch.handle_tool_call(probe.clone()).is_ok()); // 2 repeats

    // Real semantic mutation resets the circuit breaker streak!
    let _ = orch.engine.apply_mutations(vec![DomMutation::SetText {
        node_id: NodeId(2),
        text: "Submitted!".to_owned(),
    }]);
    assert!(
        orch.handle_tool_call(probe.clone()).is_ok(),
        "real semantic DomMutation must reset the 3-action circuit breaker"
    );
    assert!(orch.pending_elicitation().is_none());
}

#[test]
fn rights_policy_gate_blocks_robots_and_tdmrep_across_mcp_cdp_and_grounding() {
    use std::sync::Arc;

    use browser_core::{DEFAULT_RIGHTS_USER_AGENT, OfflineRightsFetcher, OriginRightsBundle};

    let fetcher = OfflineRightsFetcher::new()
        .with_origin(
            "https://blocked.example",
            OriginRightsBundle {
                robots_txt: Some("User-agent: *\nDisallow: /private/\nAllow: /public/\n".to_owned()),
                tdmrep_json: Some(
                    r#"[{"location":"/tdm-reserved/","tdm-reservation":1,"tdm-policy":"https://blocked.example/policy"}]"#
                        .to_owned(),
                ),
            },
        );

    for mode in [
        ControlMode::AutonomousAgent,
        ControlMode::HeadlessGrounding,
        ControlMode::Collaborative,
    ] {
        let evaluator =
            RightsPolicyEvaluator::new(DEFAULT_RIGHTS_USER_AGENT, Arc::new(fetcher.clone()));
        let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), mode)
            .with_rights_evaluator(evaluator);
        let initial_url = orch.engine.current_url().to_owned();

        // 1. Disallowed robots.txt path blocked across MCP, CDP, and Grounding.
        let mcp_robots_err = orch
            .handle_tool_call(McpToolCall::navigate(
                "https://blocked.example/private/secret",
                TrustLevel::UserDirect,
            ))
            .expect_err("MCP navigate must block robots.txt-disallowed path");
        assert!(
            matches!(mcp_robots_err, AgentError::RightsOptOutBlocked { .. }),
            "expected RightsOptOutBlocked for MCP robots.txt in {mode:?}, got {mcp_robots_err:?}"
        );

        let cdp_robots_err = orch
            .dispatch_cdp(CdpCommand {
                id: 10,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://blocked.example/private/secret" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("CDP Page.navigate must block robots.txt-disallowed path");
        assert!(
            matches!(cdp_robots_err, AgentError::RightsOptOutBlocked { .. }),
            "expected RightsOptOutBlocked for CDP robots.txt in {mode:?}, got {cdp_robots_err:?}"
        );

        let ground_robots_err = orch
            .ground(GroundingRequest {
                url: "https://blocked.example/private/secret".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
                channel_selection: None,
                include_full_bundle: false,
            })
            .expect_err("GroundingEndpoint::ground must block robots.txt-disallowed path");
        assert!(
            matches!(ground_robots_err, AgentError::RightsOptOutBlocked { .. }),
            "expected RightsOptOutBlocked for ground robots.txt in {mode:?}, got {ground_robots_err:?}"
        );

        // 2. TDM-reserved path blocked across MCP, CDP, and Grounding.
        let mcp_tdm_err = orch
            .handle_tool_call(McpToolCall::navigate(
                "https://blocked.example/tdm-reserved/article",
                TrustLevel::UserDirect,
            ))
            .expect_err("MCP navigate must block tdmrep.json-reserved path");
        assert!(matches!(
            mcp_tdm_err,
            AgentError::RightsOptOutBlocked { .. }
        ));

        let cdp_tdm_err = orch
            .dispatch_cdp(CdpCommand {
                id: 11,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://blocked.example/tdm-reserved/article" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("CDP Page.navigate must block tdmrep.json-reserved path");
        assert!(matches!(
            cdp_tdm_err,
            AgentError::RightsOptOutBlocked { .. }
        ));

        let ground_tdm_err = orch
            .ground(GroundingRequest {
                url: "https://blocked.example/tdm-reserved/article".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
                channel_selection: None,
                include_full_bundle: false,
            })
            .expect_err("GroundingEndpoint::ground must block tdmrep.json-reserved path");
        assert!(matches!(
            ground_tdm_err,
            AgentError::RightsOptOutBlocked { .. }
        ));

        // Engine never navigated to any blocked URL.
        assert_eq!(orch.engine.current_url(), initial_url);

        // 3. Permitted path succeeds across MCP, CDP, and Grounding.
        let mcp_ok = orch
            .handle_tool_call(McpToolCall::navigate(
                "https://blocked.example/public/docs",
                TrustLevel::UserDirect,
            ))
            .expect("permitted path must succeed via MCP");
        assert!(mcp_ok.success);

        let cdp_ok = orch
            .dispatch_cdp(CdpCommand {
                id: 12,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://blocked.example/public/api" }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("permitted path must succeed via CDP");
        assert_eq!(cdp_ok.result["url"], "https://blocked.example/public/api");

        let ground_ok = orch
            .ground(GroundingRequest {
                url: "https://blocked.example/public/guide".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
                tab_id: None,
                channel_selection: None,
                include_full_bundle: false,
            })
            .expect("permitted path must succeed via GroundingEndpoint");
        assert_eq!(ground_ok.url, "https://blocked.example/public/guide");
    }
}

#[test]
fn grounding_blocks_when_normalized_bundle_carries_noai_or_tdm_reservation() {
    use file_normalizer::{MediaManifestEntry, NormalizedBundle, NormalizerError};

    struct RightsInjectingNormalizer {
        rights: RightsMetadata,
    }

    impl DocumentNormalizer for RightsInjectingNormalizer {
        fn supports_mime(&self, mime_type: &str) -> bool {
            PlainTextNormalizer.supports_mime(mime_type)
        }

        fn normalize(
            &self,
            input: &NormalizationInput,
        ) -> Result<NormalizedBundle, NormalizerError> {
            let mut bundle = PlainTextNormalizer.normalize(input)?;
            bundle.images.push(MediaManifestEntry {
                uri: "https://example.org/hero.png".to_owned(),
                alt_text: Some("Hero".to_owned()),
                mime_type: "image/png".to_owned(),
            });
            bundle.rights_metadata = Some(self.rights.clone());
            Ok(bundle)
        }
    }

    // 1. `noai` blocks GroundingResponse fail-closed.
    let mut noai_meta = RightsMetadata::default();
    noai_meta.apply_meta_tag("robots", "noai", browser_core::DEFAULT_RIGHTS_USER_AGENT);
    let mut orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding)
            .with_normalizer(RightsInjectingNormalizer { rights: noai_meta });
    let err = orch
        .ground(GroundingRequest {
            url: "https://publisher.example/noai-article".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("bundle with noai rights_metadata must fail closed");
    assert!(
        matches!(err, AgentError::RightsOptOutBlocked { ref reason } if reason.contains("noai")),
        "expected RightsOptOutBlocked mentioning noai, got {err:?}"
    );

    // 2. `tdm-reservation=1` blocks GroundingResponse fail-closed.
    let mut tdm_meta = RightsMetadata::default();
    tdm_meta.apply_meta_tag(
        "tdm-reservation",
        "1",
        browser_core::DEFAULT_RIGHTS_USER_AGENT,
    );
    let mut orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding)
            .with_normalizer(RightsInjectingNormalizer { rights: tdm_meta });
    let err = orch
        .ground(GroundingRequest {
            url: "https://publisher.example/tdm-article".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("bundle with tdm-reservation=1 rights_metadata must fail closed");
    assert!(
        matches!(err, AgentError::RightsOptOutBlocked { ref reason } if reason.contains("tdm-reservation=1")),
        "expected RightsOptOutBlocked mentioning tdm-reservation=1, got {err:?}"
    );

    // 3. `noimageai` permits text grounding but redacts bundle images.
    let mut noimageai_meta = RightsMetadata::default();
    noimageai_meta.apply_meta_tag(
        "robots",
        "noimageai",
        browser_core::DEFAULT_RIGHTS_USER_AGENT,
    );
    let mut orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding)
            .with_normalizer(RightsInjectingNormalizer {
                rights: noimageai_meta,
            });
    let resp = orch
        .ground(GroundingRequest {
            url: "https://publisher.example/gallery".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: Some(file_normalizer::ChannelSelection::all()),
            include_full_bundle: false,
        })
        .expect("noimageai should allow textual grounding");
    assert!(resp.normalized_bundle.is_none());
    let projected = resp
        .projected_bundle
        .expect("projected_bundle should be present");
    assert!(
        projected.images.as_ref().is_some_and(Vec::is_empty),
        "noimageai must redact projected_bundle images"
    );

    let full_resp = orch
        .ground(GroundingRequest {
            url: "https://publisher.example/gallery?full=1".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: true,
        })
        .expect("noimageai should allow full textual grounding");
    assert!(full_resp.projected_bundle.is_none());
    let bundle = full_resp
        .normalized_bundle
        .expect("normalized_bundle should be present when include_full_bundle is true");
    assert!(
        bundle.images.is_empty(),
        "noimageai must redact normalized_bundle images"
    );
}

#[test]
fn human_gui_mode_is_never_blocked_by_robots_or_tdm_opt_outs() {
    use std::sync::Arc;

    use browser_core::{DEFAULT_RIGHTS_USER_AGENT, OfflineRightsFetcher, OriginRightsBundle};

    let fetcher = OfflineRightsFetcher::new().with_origin(
        "https://publisher.example",
        OriginRightsBundle {
            robots_txt: Some("User-agent: *\nDisallow: /\n".to_owned()),
            tdmrep_json: Some(r#"[{"location":"/","tdm-reservation":1}]"#.to_owned()),
        },
    );
    let evaluator = RightsPolicyEvaluator::new(DEFAULT_RIGHTS_USER_AGENT, Arc::new(fetcher));
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HumanGui);
    orch.set_rights_evaluator(evaluator);

    let mut noai_meta = RightsMetadata::default();
    noai_meta.apply_meta_tag("robots", "noai", DEFAULT_RIGHTS_USER_AGENT);
    assert_eq!(
        orch.evaluate_rights_for_url("https://publisher.example/article", Some(&noai_meta)),
        RightsDecision::Allow
    );

    let landed = orch
        .navigate_human("https://publisher.example/article", None)
        .expect("interactive HumanGui navigation must not be blocked by robots.txt/tdmrep.json");
    assert_eq!(landed, "https://publisher.example/article");
    assert_eq!(
        orch.engine.current_url(),
        "https://publisher.example/article"
    );

    // Switching to AutonomousAgent and attempting automated grounding of the same URL blocks.
    orch.switch_control_mode(ControlMode::AutonomousAgent);
    let err = orch
        .ground(GroundingRequest {
            url: "https://publisher.example/article".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("automated grounding must still block opted-out URL after HumanGui browse");
    assert!(matches!(err, AgentError::RightsOptOutBlocked { .. }));
}

#[test]
fn byok_tool_classifications_and_default_vault_config() {
    assert_eq!(
        classify_mcp_tool("list_byok_providers"),
        ActionSensitivity::ReadOnly
    );
    assert_eq!(
        classify_mcp_tool("request_byok_credential"),
        ActionSensitivity::CredentialAccess
    );
    assert_eq!(
        classify_mcp_tool("use_byok_key"),
        ActionSensitivity::CredentialAccess
    );

    let orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    assert!(orch.vault_config().is_empty());
}
