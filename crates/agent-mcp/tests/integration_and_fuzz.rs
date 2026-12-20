use agent_mcp::{
    AgentError, CdpBridge, CdpCommand, GroundingEndpoint, GroundingRequest, McpServerInterface,
    McpToolCall, SharedStateOrchestrator,
};
use browser_core::{
    ControlMode, DefaultTaintFirewall, HandoffReason, NavigationPolicy, TabId, TrustLevel,
};
use serde_json::json;
use web_engine::PureRustWebEngine;

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

#[test]
fn integration_orchestrator_with_pure_rust_web_engine_full_lifecycle() {
    let engine = PureRustWebEngine::new();
    let firewall = DefaultTaintFirewall::new(true);
    let nav_policy = NavigationPolicy::default();
    let mut orch = SharedStateOrchestrator::with_policies(
        engine,
        ControlMode::AutonomousAgent,
        firewall,
        nav_policy,
    );

    // 1. Valid MCP subscription succeeds in active agent mode.
    let sub = orch
        .subscribe_resource("browser://session/semantic-diff")
        .expect("browser:// subscription should succeed");
    assert!(!sub.paused_for_human);

    // 2. Trusted MCP navigation updates PureRustWebEngine and emits changed semantic root hash.
    let nav_resp = orch
        .handle_tool_call(McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://www.rust-lang.org" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("trusted public navigation should succeed");
    assert!(nav_resp.success);
    assert_eq!(nav_resp.payload["url"], "https://www.rust-lang.org");

    // 3. Trusted CDP navigation transitions PureRustWebEngine to a new URL.
    let cdp_resp = orch
        .dispatch_cdp(CdpCommand {
            id: 1,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://docs.rs" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("trusted CDP Page.navigate should succeed");
    assert_eq!(cdp_resp.id, 1);
    assert_eq!(cdp_resp.result["url"], "https://docs.rs");

    // 4. Headless Grounding endpoint with Set-of-Mark works with PureRustWebEngine.
    let ground_resp = orch
        .ground(GroundingRequest {
            url: "https://crates.io".to_owned(),
            include_set_of_mark: true,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect("trusted grounding should succeed");
    assert_eq!(ground_resp.url, "https://crates.io");
    assert!(ground_resp.set_of_mark.is_some());

    // 5. SSRF URLs are blocked before reaching PureRustWebEngine.
    for ssrf in [
        "http://127.0.0.1:8080/admin",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ] {
        let err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": ssrf }),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect_err("SSRF URL must be blocked");
        assert!(matches!(err, AgentError::NavigationBlocked(_)));
    }

    // 6. Untrusted credential/payment/unknown actions are denied by TaintFirewall.
    let denied = orch
        .handle_tool_call(McpToolCall {
            tool_name: "get_credentials".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UntrustedWebContent,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("untrusted credential access must be denied");
    assert!(matches!(denied, AgentError::TaintDenied(_)));

    // 7. Untrusted navigation triggers HITL gate + Zero-Token Sleep.
    let hitl = orch
        .ground(GroundingRequest {
            url: "https://example.org/untrusted".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UntrustedWebContent,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("untrusted navigation must require human approval");
    assert!(matches!(hitl, AgentError::HumanApprovalRequired(_)));
    assert!(!orch.handoff().can_emit_agent_updates());
    assert!(orch.pending_elicitation().is_some());

    // Attempting switch_control_mode while WaitingForHuman cannot bypass Zero-Token Sleep.
    orch.switch_control_mode(ControlMode::AutonomousAgent);
    assert!(!orch.handoff().can_emit_agent_updates());
    assert_eq!(
        orch.handle_tool_call(McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }),
        Err(AgentError::ZeroTokenSleepActive)
    );

    // 8. Resuming from human restores agent emissions and allows unsubscribing.
    let resumed = orch
        .resume_from_human(Some(ControlMode::AutonomousAgent))
        .expect("resume_from_human should succeed");
    assert_eq!(resumed, ControlMode::AutonomousAgent);
    assert!(orch.handoff().can_emit_agent_updates());
    assert_eq!(orch.unsubscribe_resource(&sub.subscription_id), Ok(true));
}

#[test]
fn integration_circuit_breaker_trips_with_pure_rust_web_engine_and_resets_on_resume() {
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let probe = McpToolCall {
        tool_name: "noop_probe".to_owned(),
        arguments: json!({}),
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: None,
        correlation_id: None,
    };

    // SharedStateOrchestrator seeds the circuit breaker with the initial semantic root hash,
    // so 2 identical no-op probes stay closed and the 3rd trips the breaker.
    for _ in 0..2 {
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
    }
    let err = orch
        .handle_tool_call(probe.clone())
        .expect_err("3rd identical probe must trip seeded circuit breaker");
    assert_eq!(err, AgentError::CircuitBreakerTripped);
    assert_eq!(
        orch.pending_elicitation().map(|e| e.reason),
        Some(HandoffReason::CircuitBreakerTripped)
    );
    assert!(!orch.handoff().can_emit_agent_updates());

    orch.resume_from_human(None)
        .expect("resume should reset breaker");
    assert!(orch.handle_tool_call(probe).is_ok());
}

#[test]
fn fuzz_orchestrator_with_pure_rust_web_engine_invariants() {
    let mut rng = SplitMix64::new(0xA6E7_07C4_5EED_0001);
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let urls = [
        "https://example.org",
        "https://rust-lang.org",
        "about:blank",
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "javascript:void(0)",
    ];
    let tools = [
        "navigate",
        "noop_probe",
        "get_credentials",
        "submit_payment",
        "unknown_tool",
    ];
    let trusts = [
        TrustLevel::UntrustedWebContent,
        TrustLevel::ExternalToolOutput,
        TrustLevel::UserDirect,
        TrustLevel::TrustedSystem,
    ];
    let uris = [
        "browser://session/semantic-diff",
        "browser://session/events",
        "file:///tmp/bad",
        "https://example.org/not-browser",
        "",
    ];

    for step in 0..200 {
        let action = rng.gen_range(6);
        let trust = trusts[rng.gen_range(trusts.len())];
        let url = urls[rng.gen_range(urls.len())];

        match action {
            0 => {
                let tool = tools[rng.gen_range(tools.len())];
                let res = orch.handle_tool_call(McpToolCall {
                    tool_name: tool.to_owned(),
                    arguments: json!({ "url": url }),
                    trust,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                });
                if trust == TrustLevel::UntrustedWebContent
                    && matches!(tool, "get_credentials" | "submit_payment" | "unknown_tool")
                {
                    assert!(
                        res.is_err(),
                        "untrusted sensitive MCP tool must never succeed"
                    );
                }
            }
            1 => {
                let _ = orch.dispatch_cdp(CdpCommand {
                    id: step as u64,
                    method: "Page.navigate".to_owned(),
                    params: json!({ "url": url }),
                    trust,
                    tab_id: None,
                    actor: None,
                    correlation_id: None,
                });
            }
            2 => {
                let _ = orch.ground(GroundingRequest {
                    url: url.to_owned(),
                    include_set_of_mark: (step & 1) == 0,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust,
                    tab_id: None,
                    channel_selection: None,
                    include_full_bundle: false,
                });
            }
            3 => {
                let uri = uris[rng.gen_range(uris.len())];
                let res = orch.subscribe_resource(uri);
                if !uri.starts_with("browser://") {
                    assert!(res.is_err(), "non-browser:// URI must never subscribe");
                }
            }
            4 => {
                orch.trigger_human_handoff(TabId(1), HandoffReason::UserRequested, "fuzz pause");
                assert!(!orch.handoff().can_emit_agent_updates());
            }
            _ => {
                let _ = orch.resume_from_human(Some(ControlMode::AutonomousAgent));
            }
        }
    }
}
