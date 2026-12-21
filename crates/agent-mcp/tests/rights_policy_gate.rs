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

type RecordedDisclosures = Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>;

#[derive(Clone)]
struct RecordingFixtureHttpFetcher {
    recorded_disclosures: RecordedDisclosures,
}

impl RecordingFixtureHttpFetcher {
    fn new() -> Self {
        Self {
            recorded_disclosures: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    fn disclosures(&self) -> Vec<(String, Option<String>)> {
        self.recorded_disclosures
            .lock()
            .expect("lock disclosures")
            .clone()
    }
}

impl web_engine::HttpFetcher for RecordingFixtureHttpFetcher {
    fn fetch(
        &self,
        request: &web_engine::HttpRequest,
    ) -> Result<web_engine::HttpResponse, web_engine::HttpFetchError> {
        let disclosure = request
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("agent-disclosure"))
            .map(|(_, v)| v.clone());
        self.recorded_disclosures
            .lock()
            .expect("lock disclosures")
            .push((request.url.clone(), disclosure));

        let (headers, html) = match request.url.as_str() {
            "https://publisher.example/noai-header" => (
                vec![
                    (
                        "content-type".to_owned(),
                        "text/html; charset=utf-8".to_owned(),
                    ),
                    ("x-robots-tag".to_owned(), "noai".to_owned()),
                ],
                "<!doctype html><html><head><title>Blocked Header Story</title></head><body><h1>SECRET_NOAI_HEADER_CONTENT</h1><script>globalThis.__blockedSecret = 'SECRET_NOAI_HEADER_CONTENT';</script></body></html>",
            ),
            "https://publisher.example/tdm-header" => (
                vec![
                    (
                        "content-type".to_owned(),
                        "text/html; charset=utf-8".to_owned(),
                    ),
                    ("tdm-reservation".to_owned(), "1".to_owned()),
                ],
                "<!doctype html><html><head><title>Blocked TDM Header</title></head><body><h1>SECRET_TDM_HEADER_CONTENT</h1><script>globalThis.__blockedSecret = 'SECRET_TDM_HEADER_CONTENT';</script></body></html>",
            ),
            "https://publisher.example/tdm-meta" => (
                vec![(
                    "content-type".to_owned(),
                    "text/html; charset=utf-8".to_owned(),
                )],
                "<!doctype html><html><head><meta name=\"tdm-reservation\" content=\"1\"><title>Blocked TDM Meta</title></head><body><h1>SECRET_TDM_META_CONTENT</h1><script>globalThis.__blockedSecret = 'SECRET_TDM_META_CONTENT';</script></body></html>",
            ),
            _ => (
                vec![(
                    "content-type".to_owned(),
                    "text/html; charset=utf-8".to_owned(),
                )],
                "<!doctype html><html><head><title>Allowed Page</title></head><body><h1>PUBLIC_OPEN_CONTENT</h1></body></html>",
            ),
        };

        Ok(web_engine::HttpResponse {
            metadata: web_engine::HttpResponseMetadata::from_raw_headers(
                request.url.clone(),
                200,
                headers,
            ),
            body: html.as_bytes().to_vec(),
        })
    }
}

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    use std::task::{Context, Poll, Wake, Waker};

    struct ThreadWaker(std::thread::Thread);
    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => std::thread::park(),
        }
    }
}

fn permissive_publisher_evaluator() -> RightsPolicyEvaluator {
    let fetcher = OfflineRightsFetcher::new().with_origin(
        "https://publisher.example",
        OriginRightsBundle {
            robots_txt: Some("User-agent: *\nAllow: /\n".to_owned()),
            tdmrep_json: None,
        },
    );
    RightsPolicyEvaluator::new(DEFAULT_RIGHTS_USER_AGENT, Arc::new(fetcher))
}

fn assert_sync_post_rejection_reads_are_blank(
    orch: &mut SharedStateOrchestrator<PureRustWebEngine>,
    tab_id: browser_core::TabId,
    secret_marker: &str,
) {
    use web_engine::WebEngineBackend;

    assert_eq!(orch.engine().current_url(), "about:blank");
    assert!(
        orch.engine().last_loaded_document().is_none(),
        "last_loaded_document must be cleared after RightsOptOutBlocked"
    );

    let cap = orch
        .handle_tool_call(McpToolCall {
            tool_name: "capture_page".to_owned(),
            arguments: json!({ "mode": "viewport" }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab_id),
            actor: None,
            correlation_id: None,
        })
        .expect("capture_page after eviction should return blank page");
    assert_eq!(cap.payload["url"], "about:blank");
    assert!(!cap.payload.to_string().contains(secret_marker));

    let trans = orch
        .handle_tool_call(
            McpToolCall::translate_page(None, Some("fr".to_owned()), TrustLevel::UserDirect)
                .with_tab_id(tab_id),
        )
        .expect("translate_page after eviction should see blank page");
    assert!(!trans.payload.to_string().contains(secret_marker));

    let shot = orch
        .dispatch_cdp(CdpCommand {
            id: 901,
            method: "Page.captureScreenshot".to_owned(),
            params: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab_id),
            actor: None,
            correlation_id: None,
        })
        .expect("Page.captureScreenshot after eviction should succeed on about:blank");
    assert!(!shot.result.to_string().contains(secret_marker));

    match orch.dispatch_cdp(CdpCommand {
        id: 902,
        method: "Runtime.evaluate".to_owned(),
        params: json!({ "expression": "document.title" }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(tab_id),
        actor: None,
        correlation_id: None,
    }) {
        Ok(eval) => {
            let eval_str = eval.result.to_string();
            assert!(
                !eval_str.contains(secret_marker) && !eval_str.contains("Blocked"),
                "Runtime.evaluate leaked blocked page state: {eval_str}"
            );
        }
        Err(AgentError::Engine(err)) => {
            assert!(
                !err.to_string().contains(secret_marker),
                "Runtime.evaluate error leaked blocked page state: {err}"
            );
        }
        Err(other) => panic!("unexpected Runtime.evaluate error after eviction: {other:?}"),
    }

    let dom = orch
        .dispatch_cdp(CdpCommand {
            id: 903,
            method: "DOM.getDocument".to_owned(),
            params: json!({ "depth": -1 }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab_id),
            actor: None,
            correlation_id: None,
        })
        .expect("DOM.getDocument after eviction should return blank document");
    let dom_str = dom.result.to_string();
    assert!(
        !dom_str.contains(secret_marker) && !dom_str.contains("Blocked"),
        "DOM.getDocument leaked blocked page state: {dom_str}"
    );
}

#[test]
fn sync_post_rejection_eviction_clears_engine_across_mcp_grounding_and_cdp() {
    let fetcher = RecordingFixtureHttpFetcher::new();
    let engine = PureRustWebEngine::new().with_http_fetcher(Box::new(fetcher));
    let mut orch = SharedStateOrchestrator::new(engine, ControlMode::AutonomousAgent)
        .with_rights_evaluator(permissive_publisher_evaluator());

    // 1. Sync MCP navigate rejected by X-Robots-Tag: noai
    let err = orch
        .handle_tool_call(McpToolCall::navigate(
            "https://publisher.example/noai-header",
            TrustLevel::UserDirect,
        ))
        .expect_err("sync MCP navigate must block X-Robots-Tag: noai");
    assert!(matches!(err, AgentError::RightsOptOutBlocked { .. }));
    assert_sync_post_rejection_reads_are_blank(
        &mut orch,
        browser_core::TabId(1),
        "SECRET_NOAI_HEADER_CONTENT",
    );

    // 2. Sync grounding rejected by TDM-Reservation: 1
    let err = orch
        .ground(GroundingRequest {
            url: "https://publisher.example/tdm-header".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("sync grounding must block TDM-Reservation: 1");
    assert!(matches!(err, AgentError::RightsOptOutBlocked { .. }));
    assert_sync_post_rejection_reads_are_blank(
        &mut orch,
        browser_core::TabId(1),
        "SECRET_TDM_HEADER_CONTENT",
    );

    // 3. Sync CDP Page.navigate rejected by <meta name="tdm-reservation" content="1">
    let err = orch
        .dispatch_cdp(CdpCommand {
            id: 10,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://publisher.example/tdm-meta" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("sync CDP Page.navigate must block tdm-reservation meta");
    assert!(matches!(err, AgentError::RightsOptOutBlocked { .. }));
    assert_sync_post_rejection_reads_are_blank(
        &mut orch,
        browser_core::TabId(1),
        "SECRET_TDM_META_CONTENT",
    );

    // 4. Sync CDP Target.createTarget rejected by X-Robots-Tag: noai
    let err = orch
        .dispatch_cdp(CdpCommand {
            id: 11,
            method: "Target.createTarget".to_owned(),
            params: json!({ "url": "https://publisher.example/noai-header" }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        })
        .expect_err("sync CDP Target.createTarget must block X-Robots-Tag: noai");
    assert!(matches!(err, AgentError::RightsOptOutBlocked { .. }));
    assert_sync_post_rejection_reads_are_blank(
        &mut orch,
        browser_core::TabId(2),
        "SECRET_NOAI_HEADER_CONTENT",
    );
}

#[test]
fn async_mcp_navigate_enforces_disclosure_opt_out_and_post_rejection_eviction_across_all_paths() {
    use agent_mcp::{
        AsyncCdpBridge, AsyncGroundingEndpoint, AsyncMcpServerInterface,
        AsyncSharedStateOrchestrator,
    };
    use browser_core::{StoragePartitionId, TabId};
    use web_engine::{AsyncPureRustWebEngineFactory, AsyncWebEngineBackend};

    let fetcher = RecordingFixtureHttpFetcher::new();
    let factory = AsyncPureRustWebEngineFactory::new().with_http_fetcher(Arc::new(fetcher.clone()));
    let orch = AsyncSharedStateOrchestrator::new(factory)
        .with_rights_evaluator(permissive_publisher_evaluator());
    orch.register_tab(TabId(1), StoragePartitionId("test:tab-1".to_owned()))
        .expect("register tab 1");

    // 1. Async MCP navigate sends Agent-Disclosure, clears it afterward, and allows open page.
    let ok_resp = block_on(
        orch.handle_tool_call(
            McpToolCall::navigate("https://publisher.example/open", TrustLevel::UserDirect)
                .with_tab_id(TabId(1)),
        ),
    )
    .expect("async MCP navigate to open page should succeed");
    assert!(ok_resp.success);
    let disclosures = fetcher.disclosures();
    assert_eq!(disclosures.len(), 1);
    assert!(
        disclosures[0]
            .1
            .as_deref()
            .is_some_and(|v| v.contains("RustBrowserAgent")),
        "async MCP navigate must attach Agent-Disclosure header, got {:?}",
        disclosures[0]
    );
    // Verify header was cleared to None afterward by running a direct engine navigate.
    let session1 = orch.tab_session(TabId(1)).expect("tab 1 session");
    block_on(
        session1
            .engine()
            .navigate("https://publisher.example/open-check"),
    )
    .expect("direct navigate should succeed");
    let disclosures_after = fetcher.disclosures();
    assert_eq!(
        disclosures_after.last().and_then(|(_, h)| h.as_deref()),
        None,
        "Agent-Disclosure header must be cleared to None immediately after async MCP navigate"
    );

    let assert_async_reads_blank = |tab_id: TabId, secret_marker: &str| {
        let session = orch.tab_session(tab_id).expect("tab session");
        assert_eq!(
            block_on(session.engine().current_url()).as_deref(),
            Some("about:blank")
        );
        assert!(
            block_on(session.engine().last_loaded_document()).is_none(),
            "async engine last_loaded_document must be None after eviction"
        );

        let cap = block_on(orch.handle_tool_call(McpToolCall {
            tool_name: "capture_page".to_owned(),
            arguments: json!({ "mode": "viewport" }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab_id),
            actor: None,
            correlation_id: None,
        }))
        .expect("async capture_page after eviction should succeed on about:blank");
        assert_eq!(cap.payload["url"], "about:blank");
        assert!(!cap.payload.to_string().contains(secret_marker));

        let trans = block_on(
            orch.handle_tool_call(
                McpToolCall::translate_page(None, Some("fr".to_owned()), TrustLevel::UserDirect)
                    .with_tab_id(tab_id),
            ),
        )
        .expect("async translate_page after eviction should succeed on about:blank");
        assert!(!trans.payload.to_string().contains(secret_marker));

        let shot = block_on(orch.send_command(CdpCommand {
            id: 951,
            method: "Page.captureScreenshot".to_owned(),
            params: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab_id),
            actor: None,
            correlation_id: None,
        }))
        .expect("async Page.captureScreenshot after eviction should succeed");
        assert!(!shot.result.to_string().contains(secret_marker));

        match block_on(orch.send_command(CdpCommand {
            id: 952,
            method: "Runtime.evaluate".to_owned(),
            params: json!({ "expression": "document.title" }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab_id),
            actor: None,
            correlation_id: None,
        })) {
            Ok(eval) => {
                let eval_str = eval.result.to_string();
                assert!(
                    !eval_str.contains(secret_marker) && !eval_str.contains("Blocked"),
                    "async Runtime.evaluate leaked blocked state: {eval_str}"
                );
            }
            Err(AgentError::Engine(err)) => {
                assert!(
                    !err.to_string().contains(secret_marker),
                    "async Runtime.evaluate error leaked blocked state: {err}"
                );
            }
            Err(other) => {
                panic!("unexpected async Runtime.evaluate error after eviction: {other:?}")
            }
        }

        let dom = block_on(orch.send_command(CdpCommand {
            id: 953,
            method: "DOM.getDocument".to_owned(),
            params: json!({ "depth": -1 }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab_id),
            actor: None,
            correlation_id: None,
        }))
        .expect("async DOM.getDocument after eviction should succeed");
        let dom_str = dom.result.to_string();
        assert!(
            !dom_str.contains(secret_marker) && !dom_str.contains("Blocked"),
            "async DOM.getDocument leaked blocked state: {dom_str}"
        );
    };

    // 2. Async MCP navigate blocks X-Robots-Tag: noai, TDM-Reservation: 1, and <meta tdm-reservation=1>
    for (url, marker) in [
        (
            "https://publisher.example/noai-header",
            "SECRET_NOAI_HEADER_CONTENT",
        ),
        (
            "https://publisher.example/tdm-header",
            "SECRET_TDM_HEADER_CONTENT",
        ),
        (
            "https://publisher.example/tdm-meta",
            "SECRET_TDM_META_CONTENT",
        ),
    ] {
        let err = block_on(orch.handle_tool_call(
            McpToolCall::navigate(url, TrustLevel::UserDirect).with_tab_id(TabId(1)),
        ))
        .expect_err("async MCP navigate must block publisher opt-out");
        assert!(
            matches!(err, AgentError::RightsOptOutBlocked { .. }),
            "expected RightsOptOutBlocked for {url}, got {err:?}"
        );
        assert_async_reads_blank(TabId(1), marker);
    }

    // 3. Async grounding blocks and evicts
    let err = block_on(orch.ground(GroundingRequest {
        url: "https://publisher.example/tdm-header".to_owned(),
        include_set_of_mark: false,
        viewport_width: 1280,
        viewport_height: 720,
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        channel_selection: None,
        include_full_bundle: false,
    }))
    .expect_err("async grounding must block TDM-Reservation: 1");
    assert!(matches!(err, AgentError::RightsOptOutBlocked { .. }));
    assert_async_reads_blank(TabId(1), "SECRET_TDM_HEADER_CONTENT");

    // 4. Async CDP Page.navigate blocks and evicts
    let err = block_on(orch.send_command(CdpCommand {
        id: 20,
        method: "Page.navigate".to_owned(),
        params: json!({ "url": "https://publisher.example/noai-header" }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    }))
    .expect_err("async CDP Page.navigate must block X-Robots-Tag: noai");
    assert!(matches!(err, AgentError::RightsOptOutBlocked { .. }));
    assert_async_reads_blank(TabId(1), "SECRET_NOAI_HEADER_CONTENT");

    // 5. Async CDP Target.createTarget blocks and evicts
    let err = block_on(orch.send_command(CdpCommand {
        id: 21,
        method: "Target.createTarget".to_owned(),
        params: json!({ "url": "https://publisher.example/tdm-meta" }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: None,
        correlation_id: None,
    }))
    .expect_err("async CDP Target.createTarget must block tdm-reservation meta");
    assert!(matches!(err, AgentError::RightsOptOutBlocked { .. }));
    assert_async_reads_blank(TabId(2), "SECRET_TDM_META_CONTENT");
}
