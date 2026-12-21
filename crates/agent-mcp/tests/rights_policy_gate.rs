use std::sync::Arc;

use agent_mcp::{
    AgentError, CdpBridge, CdpCommand, GroundingEndpoint, GroundingRequest, McpServerInterface,
    McpToolCall, SharedStateOrchestrator,
};
use browser_core::{
    ControlMode, CoreError, DEFAULT_RIGHTS_USER_AGENT, OfflineRightsFetcher, OriginRightsBundle,
    RightsDecision, RightsOriginFetcher, RightsPolicyEvaluator, TrustLevel,
};
use file_normalizer::{
    DocumentNormalizer, HtmlNormalizer, NormalizationInput, NormalizedBundle, NormalizerError,
};
use serde_json::json;
use web_engine::PureRustWebEngine;

struct HtmlFixtureNormalizer {
    html_by_url: Vec<(&'static str, &'static str)>,
}

impl DocumentNormalizer for HtmlFixtureNormalizer {
    fn supports_mime(&self, _mime_type: &str) -> bool {
        true
    }

    fn normalize(&self, input: &NormalizationInput) -> Result<NormalizedBundle, NormalizerError> {
        let html = self
            .html_by_url
            .iter()
            .find(|(url, _)| *url == input.source_uri)
            .map(|(_, html)| (*html).to_owned())
            .unwrap_or_else(|| {
                format!(
                    "<html><head><title>Default</title></head><body><p>{}</p></body></html>",
                    input.content
                )
            });

        HtmlNormalizer.normalize(&NormalizationInput {
            source_uri: input.source_uri.clone(),
            mime_type: "text/html".to_owned(),
            content: html,
        })
    }
}

struct FailingOriginFetcher;

impl RightsOriginFetcher for FailingOriginFetcher {
    fn fetch_origin_rights(&self, origin: &str) -> Result<OriginRightsBundle, CoreError> {
        Err(CoreError::ConfigError(format!(
            "simulated network failure fetching rights for {origin}"
        )))
    }
}

#[test]
fn integration_rights_policy_gate_enforces_robots_tdmrep_and_html_meta_opt_outs() {
    let fetcher = OfflineRightsFetcher::new().with_origin(
        "https://news.example",
        OriginRightsBundle {
            robots_txt: Some("User-agent: *\nDisallow: /subscriber-only/\nAllow: /open/\n".to_owned()),
            tdmrep_json: Some(
                r#"[{"location":"/archive/*","tdm-reservation":1,"tdm-policy":"https://news.example/tdm-license"}]"#
                    .to_owned(),
            ),
        },
    );

    let evaluator = RightsPolicyEvaluator::new(DEFAULT_RIGHTS_USER_AGENT, Arc::new(fetcher));
    let html_normalizer = HtmlFixtureNormalizer {
        html_by_url: vec![
            (
                "https://news.example/open/noai-story",
                r#"<!doctype html><html><head><meta name="robots" content="noai"><title>No AI Story</title></head><body><h1>No AI Story</h1><p>Protected prose.</p></body></html>"#,
            ),
            (
                "https://news.example/open/tdm-meta-story",
                r#"<!doctype html><html><head><meta name="tdm-reservation" content="1"><title>TDM Meta Story</title></head><body><h1>TDM Meta Story</h1><p>Reserved text.</p></body></html>"#,
            ),
            (
                "https://news.example/open/allowed-story",
                r#"<!doctype html><html><head><meta name="tdm-reservation" content="0"><title>Allowed Story</title></head><body><h1>Allowed Story</h1><p>Open prose.</p></body></html>"#,
            ),
        ],
    };

    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent)
            .with_rights_evaluator(evaluator)
            .with_normalizer(html_normalizer);

    // 1. Pre-navigation robots.txt disallow blocks MCP, CDP, and Grounding.
    let mcp_err = orch
        .handle_tool_call(McpToolCall::navigate(
            "https://news.example/subscriber-only/report",
            TrustLevel::UserDirect,
        ))
        .expect_err("robots.txt disallow must block MCP navigate");
    assert!(matches!(mcp_err, AgentError::RightsOptOutBlocked { .. }));

    let cdp_err = orch
        .dispatch_cdp(CdpCommand {
            id: 1,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://news.example/subscriber-only/report" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("robots.txt disallow must block CDP Page.navigate");
    assert!(matches!(cdp_err, AgentError::RightsOptOutBlocked { .. }));

    let ground_err = orch
        .ground(GroundingRequest {
            url: "https://news.example/subscriber-only/report".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("robots.txt disallow must block GroundingEndpoint::ground");
    assert!(matches!(ground_err, AgentError::RightsOptOutBlocked { .. }));

    // 2. Pre-navigation tdmrep.json reservation blocks MCP, CDP, and Grounding.
    let mcp_tdm = orch
        .handle_tool_call(McpToolCall::navigate(
            "https://news.example/archive/2026-issue",
            TrustLevel::UserDirect,
        ))
        .expect_err("tdmrep.json reservation must block MCP navigate");
    assert!(matches!(mcp_tdm, AgentError::RightsOptOutBlocked { .. }));

    let cdp_tdm = orch
        .dispatch_cdp(CdpCommand {
            id: 2,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://news.example/archive/2026-issue" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("tdmrep.json reservation must block CDP Page.navigate");
    assert!(matches!(cdp_tdm, AgentError::RightsOptOutBlocked { .. }));

    let ground_tdm = orch
        .ground(GroundingRequest {
            url: "https://news.example/archive/2026-issue".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("tdmrep.json reservation must block GroundingEndpoint::ground");
    assert!(matches!(ground_tdm, AgentError::RightsOptOutBlocked { .. }));

    // 3. Post-normalization HTML <meta name="robots" content="noai"> blocks GroundingEndpoint::ground.
    let noai_err = orch
        .ground(GroundingRequest {
            url: "https://news.example/open/noai-story".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("HTML <meta name=\"robots\" content=\"noai\"> must block grounding");
    assert!(
        matches!(noai_err, AgentError::RightsOptOutBlocked { ref reason } if reason.contains("noai")),
        "expected noai block reason, got {noai_err:?}"
    );

    // 4. Post-normalization HTML <meta name="tdm-reservation" content="1"> blocks GroundingEndpoint::ground.
    let tdm_meta_err = orch
        .ground(GroundingRequest {
            url: "https://news.example/open/tdm-meta-story".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("HTML <meta name=\"tdm-reservation\" content=\"1\"> must block grounding");
    assert!(
        matches!(tdm_meta_err, AgentError::RightsOptOutBlocked { ref reason } if reason.contains("tdm-reservation=1")),
        "expected tdm-reservation=1 block reason, got {tdm_meta_err:?}"
    );

    // 5. Permitted URLs succeed across MCP, CDP, and GroundingEndpoint.
    let mcp_ok = orch
        .handle_tool_call(McpToolCall::navigate(
            "https://news.example/open/allowed-story",
            TrustLevel::UserDirect,
        ))
        .expect("permitted URL should succeed via MCP");
    assert!(mcp_ok.success);

    let cdp_ok = orch
        .dispatch_cdp(CdpCommand {
            id: 3,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://news.example/open/allowed-story" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect("permitted URL should succeed via CDP");
    assert_eq!(
        cdp_ok.result["url"],
        "https://news.example/open/allowed-story"
    );

    let ground_ok = orch
        .ground(GroundingRequest {
            url: "https://news.example/open/allowed-story".to_owned(),
            include_set_of_mark: true,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect("permitted URL should succeed via GroundingEndpoint");
    assert_eq!(ground_ok.url, "https://news.example/open/allowed-story");
    assert!(ground_ok.normalized_bundle.is_none());
    let bundle = ground_ok
        .projected_bundle
        .expect("projected bundle should be present");
    assert_eq!(
        bundle
            .rights_metadata
            .as_ref()
            .and_then(|m| m.tdm_reservation),
        Some(false)
    );
}

#[test]
fn integration_human_gui_browsing_is_not_blocked_while_automated_modes_fail_closed() {
    let evaluator =
        RightsPolicyEvaluator::new(DEFAULT_RIGHTS_USER_AGENT, Arc::new(FailingOriginFetcher));
    let mut orch = SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::HumanGui)
        .with_rights_evaluator(evaluator);

    // Failing origin rights fetcher never blocks interactive HumanGui browsing.
    assert_eq!(
        orch.evaluate_rights_for_url("https://strict.example/article", None),
        RightsDecision::Allow
    );
    let url = orch
        .navigate_human("https://strict.example/article", None)
        .expect("HumanGui interactive navigation must succeed even when rights fetcher fails");
    assert_eq!(url, "https://strict.example/article");

    // Switching to HeadlessGrounding fails closed on the same URL.
    orch.switch_control_mode(ControlMode::HeadlessGrounding);
    let err = orch
        .ground(GroundingRequest {
            url: "https://strict.example/article".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("automated grounding must fail closed when origin rights fetch fails");
    assert!(matches!(err, AgentError::RightsOptOutBlocked { .. }));
}
