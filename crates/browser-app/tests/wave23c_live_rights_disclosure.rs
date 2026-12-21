use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AsyncCdpBridge, AsyncSharedStateOrchestrator, CdpBridge, CdpCommand, GroundingRequest,
    McpServerInterface, McpToolCall,
};
use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{
    ActorIdentity, AuditOutcome, AuditRecord, AuditSink, BrowserConfig, ControlMode,
    InMemoryAuditSink, OfflineRightsFetcher, RightsPolicyEvaluator, StoragePartitionId, TabId,
    TrustLevel, ViewportSize,
};
use web_engine::backend::{AsyncPureRustWebEngineFactory, LoadedDocumentSnapshot};
use web_engine::net::FetchCancellation;
use web_engine::{
    HttpFetchError, HttpFetcher, HttpRequest, HttpResponse, HttpResponseMetadata,
    PureRustWebEngine, WebEngineBackend,
};

#[derive(Debug, Clone)]
struct RecordedRequest {
    url: String,
    headers: BTreeMap<String, String>,
}

#[derive(Default)]
struct RecordingHttpFetcher {
    responses: Mutex<BTreeMap<String, Result<HttpResponse, HttpFetchError>>>,
    requests: Mutex<Vec<RecordedRequest>>,
}

impl RecordingHttpFetcher {
    fn new() -> Self {
        Self::default()
    }

    fn insert_ok(
        &self,
        url: &str,
        status_code: u16,
        content_type: &str,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), content_type.to_owned());
        for (k, v) in extra_headers {
            headers.insert(k.to_ascii_lowercase(), (*v).to_owned());
        }
        let metadata = HttpResponseMetadata::from_headers(url.to_owned(), status_code, headers);
        let response = HttpResponse {
            metadata,
            body: body.as_bytes().to_vec(),
        };
        self.responses
            .lock()
            .expect("lock responses")
            .insert(url.to_owned(), Ok(response));
    }

    fn insert_err(&self, url: &str, err: HttpFetchError) {
        self.responses
            .lock()
            .expect("lock responses")
            .insert(url.to_owned(), Err(err));
    }

    fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().expect("lock requests").clone()
    }

    fn clear_requests(&self) {
        self.requests.lock().expect("lock requests").clear();
    }

    fn header_value(req: &RecordedRequest, name: &str) -> Option<String> {
        req.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }
}

impl HttpFetcher for RecordingHttpFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.fetch_cancellable(request, &FetchCancellation::new())
    }

    fn fetch_cancellable(
        &self,
        request: &HttpRequest,
        _cancellation: &FetchCancellation,
    ) -> Result<HttpResponse, HttpFetchError> {
        self.requests
            .lock()
            .expect("lock requests")
            .push(RecordedRequest {
                url: request.url.clone(),
                headers: request.headers.clone(),
            });
        let map = self.responses.lock().expect("lock responses");
        match map.get(&request.url) {
            Some(Ok(resp)) => Ok(resp.clone()),
            Some(Err(err)) => Err(err.clone()),
            None => Ok(HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    request.url.clone(),
                    404,
                    BTreeMap::new(),
                ),
                body: Vec::new(),
            }),
        }
    }
}

#[derive(Clone, Default)]
struct SharedAuditSink {
    inner: Arc<InMemoryAuditSink>,
}

impl SharedAuditSink {
    fn new() -> Self {
        Self::default()
    }

    fn denied_records(&self) -> Vec<AuditRecord> {
        self.inner
            .snapshot()
            .into_iter()
            .filter(|r| matches!(r.outcome, AuditOutcome::Denied { .. }))
            .collect()
    }

    fn len(&self) -> usize {
        self.inner.snapshot().len()
    }
}

impl AuditSink for SharedAuditSink {
    fn record(&self, record: AuditRecord) {
        self.inner.record(record);
    }

    fn snapshot(&self) -> Vec<AuditRecord> {
        self.inner.snapshot()
    }
}

fn agent_actor() -> ActorIdentity {
    ActorIdentity::AutonomousAgent {
        agent_id: "wave23c-agent".to_owned(),
    }
}

fn new_app_with_fetcher(
    mode: ControlMode,
    fetcher: Arc<RecordingHttpFetcher>,
) -> (BrowserApp, SharedAuditSink) {
    let audit = SharedAuditSink::new();
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 720, 1.0),
    )
    .with_audit_sink(Box::new(audit.clone()));
    app.orchestrator_mut().switch_control_mode(mode);
    app.with_http_fetcher(fetcher);
    (app, audit)
}

fn cdp_navigate_cmd(id: u64, url: &str) -> CdpCommand {
    let params = McpToolCall::navigate(url, TrustLevel::UserDirect).arguments;
    CdpCommand {
        id,
        method: "Page.navigate".to_owned(),
        params,
        trust: TrustLevel::UserDirect,
        tab_id: None,
        actor: Some(agent_actor()),
        correlation_id: None,
    }
}

fn mcp_navigate_call(url: &str) -> McpToolCall {
    McpToolCall::navigate(url, TrustLevel::UserDirect).with_actor(agent_actor())
}

fn full_ground_request(url: &str) -> GroundingRequest {
    GroundingRequest {
        url: url.to_owned(),
        include_set_of_mark: false,
        viewport_width: 1280,
        viewport_height: 720,
        trust: TrustLevel::UserDirect,
        tab_id: None,
        channel_selection: None,
        include_full_bundle: true,
    }
}

fn block_on_ready<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = std::pin::pin!(future);
    loop {
        if let Poll::Ready(out) = Pin::as_mut(&mut fut).poll(&mut cx) {
            return out;
        }
        std::thread::yield_now();
    }
}

#[test]
fn automated_navigate_cdp_and_ground_blocked_before_page_get_by_robots_txt() {
    let fetcher = Arc::new(RecordingHttpFetcher::new());
    fetcher.insert_ok(
        "https://robots.example/robots.txt",
        200,
        "text/plain",
        &[],
        "User-agent: *\nDisallow: /private\n",
    );
    fetcher.insert_ok(
        "https://robots.example/private/secret.html",
        200,
        "text/html",
        &[],
        "<html><body><h1>Secret</h1></body></html>",
    );

    let (mut app, audit) = new_app_with_fetcher(ControlMode::AutonomousAgent, Arc::clone(&fetcher));
    let target = "https://robots.example/private/secret.html";

    // 1. MCP navigate blocked before GET
    let nav_err = app
        .orchestrator_mut()
        .handle_tool_call(mcp_navigate_call(target))
        .expect_err("robots.txt Disallow must block automated MCP navigate");
    assert!(
        nav_err.to_string().to_ascii_lowercase().contains("rights")
            || nav_err.to_string().to_ascii_lowercase().contains("robots"),
        "unexpected error: {nav_err}"
    );

    // 2. CDP Page.navigate blocked before GET
    let cdp_err = app
        .orchestrator_mut()
        .dispatch_cdp(cdp_navigate_cmd(1, target))
        .expect_err("robots.txt Disallow must block automated CDP Page.navigate");
    assert!(
        cdp_err.to_string().to_ascii_lowercase().contains("rights")
            || cdp_err.to_string().to_ascii_lowercase().contains("robots"),
        "unexpected cdp error: {cdp_err}"
    );

    // 3. Headless ground blocked before GET
    let ground_err = app
        .orchestrator_mut()
        .ground_with_attribution(full_ground_request(target), Some(agent_actor()), None)
        .expect_err("robots.txt Disallow must block automated ground");
    assert!(
        ground_err
            .to_string()
            .to_ascii_lowercase()
            .contains("rights")
            || ground_err
                .to_string()
                .to_ascii_lowercase()
                .contains("robots"),
        "unexpected ground error: {ground_err}"
    );

    let requested_urls: Vec<String> = fetcher
        .recorded_requests()
        .into_iter()
        .map(|r| r.url)
        .collect();
    assert!(
        !requested_urls.iter().any(|u| u == target),
        "target page GET must not be issued when robots.txt disallows it: {requested_urls:?}"
    );
    assert!(
        requested_urls
            .iter()
            .any(|u| u == "https://robots.example/robots.txt"),
        "robots.txt must be fetched live: {requested_urls:?}"
    );
    assert!(
        audit.denied_records().len() >= 3,
        "expected denied audit records for navigate, CDP, and ground; got {}",
        audit.denied_records().len()
    );
}

#[test]
fn automated_navigate_cdp_and_ground_blocked_before_page_get_by_tdmrep_json() {
    let fetcher = Arc::new(RecordingHttpFetcher::new());
    fetcher.insert_ok(
        "https://tdm.example/.well-known/tdmrep.json",
        200,
        "application/json",
        &[],
        r#"[{"location":"/articles/*","tdm-reservation":1}]"#,
    );
    fetcher.insert_ok(
        "https://tdm.example/articles/story",
        200,
        "text/html",
        &[],
        "<html><body><h1>Paid Story</h1></body></html>",
    );

    let (mut app, audit) = new_app_with_fetcher(ControlMode::AutonomousAgent, Arc::clone(&fetcher));
    let target = "https://tdm.example/articles/story";

    assert!(
        app.orchestrator_mut()
            .handle_tool_call(mcp_navigate_call(target))
            .is_err()
    );
    assert!(
        app.orchestrator_mut()
            .dispatch_cdp(cdp_navigate_cmd(2, target))
            .is_err()
    );
    assert!(
        app.orchestrator_mut()
            .ground_with_attribution(full_ground_request(target), Some(agent_actor()), None)
            .is_err()
    );

    let requested_urls: Vec<String> = fetcher
        .recorded_requests()
        .into_iter()
        .map(|r| r.url)
        .collect();
    assert!(
        !requested_urls.iter().any(|u| u == target),
        "target page GET must not be issued when tdmrep.json reserves TDM: {requested_urls:?}"
    );
    assert!(
        requested_urls
            .iter()
            .any(|u| u == "https://tdm.example/.well-known/tdmrep.json"),
        "tdmrep.json must be fetched live: {requested_urls:?}"
    );
    assert!(audit.denied_records().len() >= 3);
}

#[test]
fn rights_origin_fetcher_fails_closed_on_5xx_and_transport_error_and_allows_404_410() {
    let fetcher = Arc::new(RecordingHttpFetcher::new());
    fetcher.insert_ok(
        "https://err500.example/robots.txt",
        500,
        "text/plain",
        &[],
        "Internal Server Error",
    );
    fetcher.insert_ok(
        "https://err500.example/page",
        200,
        "text/html",
        &[],
        "<html><body>ok</body></html>",
    );
    fetcher.insert_err(
        "https://neterr.example/.well-known/tdmrep.json",
        HttpFetchError::InvalidUrl {
            redacted_url: "https://neterr.example/.well-known/tdmrep.json".to_owned(),
            reason: "simulated transport error".to_owned(),
        },
    );
    fetcher.insert_ok(
        "https://neterr.example/page",
        200,
        "text/html",
        &[],
        "<html><body>ok</body></html>",
    );
    fetcher.insert_ok(
        "https://open.example/robots.txt",
        404,
        "text/plain",
        &[],
        "",
    );
    fetcher.insert_ok(
        "https://open.example/.well-known/tdmrep.json",
        410,
        "text/plain",
        &[],
        "",
    );
    fetcher.insert_ok(
        "https://open.example/page",
        200,
        "text/html",
        &[],
        "<html><body><h1>Open</h1></body></html>",
    );

    let (mut app, _) = new_app_with_fetcher(ControlMode::AutonomousAgent, Arc::clone(&fetcher));

    assert!(
        app.orchestrator_mut()
            .handle_tool_call(mcp_navigate_call("https://err500.example/page"))
            .is_err()
    );
    assert!(
        app.orchestrator_mut()
            .handle_tool_call(mcp_navigate_call("https://neterr.example/page"))
            .is_err()
    );
    assert!(
        !fetcher
            .recorded_requests()
            .iter()
            .any(|r| r.url == "https://err500.example/page"
                || r.url == "https://neterr.example/page"),
        "fail-closed errors must block before fetching target page"
    );

    app.orchestrator_mut()
        .handle_tool_call(mcp_navigate_call("https://open.example/page"))
        .expect("404 robots.txt + 410 tdmrep.json must allow navigation");
    assert!(
        fetcher
            .recorded_requests()
            .iter()
            .any(|r| r.url == "https://open.example/page")
    );
}

#[test]
fn clear_http_fetcher_restores_offline_rights_fetcher() {
    let fetcher = Arc::new(RecordingHttpFetcher::new());
    fetcher.insert_ok(
        "https://restore.example/robots.txt",
        200,
        "text/plain",
        &[],
        "User-agent: *\nDisallow: /\n",
    );

    let (mut app, _) = new_app_with_fetcher(ControlMode::AutonomousAgent, Arc::clone(&fetcher));
    assert!(
        app.orchestrator_mut()
            .handle_tool_call(mcp_navigate_call("https://restore.example/doc"))
            .is_err()
    );

    app.clear_http_fetcher();
    fetcher.clear_requests();

    app.orchestrator_mut()
        .handle_tool_call(mcp_navigate_call("https://restore.example/doc"))
        .expect("after clear_http_fetcher, OfflineRightsFetcher must be restored");
    assert!(
        fetcher.recorded_requests().is_empty(),
        "cleared HttpFetcher must not be called"
    );
}

#[test]
fn page_level_headers_and_meta_block_navigate_cdp_and_ground_with_audit() {
    let cases = [
        (
            "https://page-rights.example/noai",
            vec![("X-Robots-Tag", "noai")],
            "<html><body><h1>No AI Header</h1></body></html>",
        ),
        (
            "https://page-rights.example/tdm-hdr",
            vec![("TDM-Reservation", "1")],
            "<html><body><h1>TDM Header</h1></body></html>",
        ),
        (
            "https://page-rights.example/tdm-meta",
            vec![],
            "<html><head><meta name=\"tdm-reservation\" content=\"1\"></head><body><h1>TDM Meta</h1></body></html>",
        ),
    ];

    for (url, headers, body) in cases {
        let fetcher = Arc::new(RecordingHttpFetcher::new());
        fetcher.insert_ok(url, 200, "text/html", &headers, body);
        let (mut app, audit) =
            new_app_with_fetcher(ControlMode::AutonomousAgent, Arc::clone(&fetcher));

        let before = audit.denied_records().len();
        assert!(
            app.orchestrator_mut()
                .handle_tool_call(mcp_navigate_call(url))
                .is_err(),
            "MCP navigate must be blocked for {url}"
        );
        assert!(
            app.orchestrator_mut()
                .dispatch_cdp(cdp_navigate_cmd(10, url))
                .is_err(),
            "CDP Page.navigate must be blocked for {url}"
        );
        assert!(
            app.orchestrator_mut()
                .ground_with_attribution(full_ground_request(url), Some(agent_actor()), None)
                .is_err(),
            "ground must be blocked for {url}"
        );
        let after = audit.denied_records().len();
        assert!(
            after >= before + 3,
            "expected >= 3 denied audit records for {url}, got {}",
            after - before
        );
    }
}

#[test]
fn x_robots_tag_noimageai_allows_text_grounding_and_clears_images() {
    let fetcher = Arc::new(RecordingHttpFetcher::new());
    fetcher.insert_ok(
        "https://images.example/gallery",
        200,
        "text/html",
        &[("X-Robots-Tag", "noimageai")],
        "<html><head><title>Gallery</title></head><body>\
         <h1>Photo Gallery</h1>\
         <p>Visible article text preserved for grounding.</p>\
         <img src=\"https://images.example/pic.png\" alt=\"Protected photo\">\
         </body></html>",
    );

    let (mut app, _audit) =
        new_app_with_fetcher(ControlMode::AutonomousAgent, Arc::clone(&fetcher));
    let response = app
        .orchestrator_mut()
        .ground_with_attribution(
            full_ground_request("https://images.example/gallery"),
            Some(agent_actor()),
            None,
        )
        .expect("noimageai must still allow text grounding");

    let bundle = response
        .normalized_bundle
        .expect("include_full_bundle should populate normalized_bundle");
    assert!(
        bundle
            .markdown
            .contains("Visible article text preserved for grounding."),
        "text content must be preserved: {}",
        bundle.markdown
    );
    assert!(
        bundle.images.is_empty(),
        "noimageai must clear bundle.images, found {:?}",
        bundle.images
    );
}

#[test]
fn agent_disclosure_header_sent_in_automated_modes_and_omitted_in_human_gui() {
    let fetcher = Arc::new(RecordingHttpFetcher::new());
    let target = "https://disclosure.example/page";
    fetcher.insert_ok(
        target,
        200,
        "text/html",
        &[],
        "<html><body><h1>Hello</h1></body></html>",
    );

    let (mut app, _) = new_app_with_fetcher(ControlMode::AutonomousAgent, Arc::clone(&fetcher));
    let expected_disclosure = app
        .orchestrator_mut()
        .active_agent_disclosure()
        .expect("AutonomousAgent must expose active AgentDisclosure")
        .disclosure_header_value();

    // AutonomousAgent sends Agent-Disclosure and omits redundant post-fetch /robots.txt.
    app.orchestrator_mut()
        .handle_tool_call(mcp_navigate_call(target))
        .expect("AutonomousAgent navigation should succeed");
    let auto_reqs = fetcher.recorded_requests();
    let page_req = auto_reqs
        .iter()
        .find(|r| r.url == target)
        .expect("target page request recorded");
    assert_eq!(
        RecordingHttpFetcher::header_value(page_req, "Agent-Disclosure").as_deref(),
        Some(expected_disclosure.as_str()),
        "AutonomousAgent must send sanitized Agent-Disclosure header"
    );
    let robots_count = auto_reqs
        .iter()
        .filter(|r| r.url == "https://disclosure.example/robots.txt")
        .count();
    assert_eq!(
        robots_count, 1,
        "live navigate must not issue redundant post-fetch /robots.txt (expected 1 pre-fetch, got {robots_count})"
    );

    // Collaborative mode also sends Agent-Disclosure.
    fetcher.clear_requests();
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::Collaborative);
    let expected_collab_disclosure = app
        .orchestrator_mut()
        .active_agent_disclosure()
        .expect("Collaborative must expose active AgentDisclosure")
        .disclosure_header_value();
    app.orchestrator_mut()
        .handle_tool_call(mcp_navigate_call(target))
        .expect("Collaborative navigation should succeed");
    let collab_req = fetcher
        .recorded_requests()
        .into_iter()
        .find(|r| r.url == target)
        .expect("Collaborative page request recorded");
    assert_eq!(
        RecordingHttpFetcher::header_value(&collab_req, "Agent-Disclosure").as_deref(),
        Some(expected_collab_disclosure.as_str()),
        "Collaborative must send sanitized Agent-Disclosure header"
    );

    // HumanGui omits Agent-Disclosure AND is never blocked by robots.txt, tdmrep.json, X-Robots-Tag, or TDM-Reservation.
    let restricted = "https://human-allowed.example/private";
    fetcher.insert_ok(
        "https://human-allowed.example/robots.txt",
        200,
        "text/plain",
        &[],
        "User-agent: *\nDisallow: /\n",
    );
    fetcher.insert_ok(
        "https://human-allowed.example/.well-known/tdmrep.json",
        200,
        "application/json",
        &[],
        r#"[{"location":"/*","tdm-reservation":1}]"#,
    );
    fetcher.insert_ok(
        restricted,
        200,
        "text/html",
        &[("X-Robots-Tag", "noai"), ("TDM-Reservation", "1")],
        "<html><head><meta name=\"tdm-reservation\" content=\"1\"></head><body><h1>Human OK</h1></body></html>",
    );

    fetcher.clear_requests();
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::HumanGui);
    app.orchestrator_mut()
        .navigate_human(restricted, None)
        .expect("HumanGui navigation must never be blocked by automated rights policies");
    let human_req = fetcher
        .recorded_requests()
        .into_iter()
        .find(|r| r.url == restricted)
        .expect("HumanGui page request recorded");
    assert_eq!(
        RecordingHttpFetcher::header_value(&human_req, "Agent-Disclosure"),
        None,
        "HumanGui must omit Agent-Disclosure header"
    );
}

#[test]
fn loaded_document_snapshot_is_bounded_and_replaces_previous_document() {
    let fetcher = Arc::new(RecordingHttpFetcher::new());
    fetcher.insert_ok(
        "https://snap.example/a",
        200,
        "text/html",
        &[("X-Robots-Tag", "index")],
        "<html><body>Page A</body></html>",
    );
    fetcher.insert_ok(
        "https://snap.example/b",
        200,
        "text/html",
        &[("X-Robots-Tag", "follow")],
        "<html><body>Page B</body></html>",
    );

    let mut engine = PureRustWebEngine::new()
        .with_http_fetcher(Box::new(ArcFetcherAdapter(Arc::clone(&fetcher))));
    engine
        .navigate("https://snap.example/a")
        .expect("navigate A");
    let snap_a = engine
        .last_loaded_document()
        .expect("snapshot A should exist");
    assert_eq!(snap_a.final_url, "https://snap.example/a");
    assert!(snap_a.raw_html.contains("Page A"));

    engine
        .navigate("https://snap.example/b")
        .expect("navigate B");
    let snap_b = engine
        .last_loaded_document()
        .expect("snapshot B should replace A");
    assert_eq!(snap_b.final_url, "https://snap.example/b");
    assert!(snap_b.raw_html.contains("Page B"));
    assert!(!snap_b.raw_html.contains("Page A"));

    let multi_byte = "é".repeat(40);
    let bounded = LoadedDocumentSnapshot::bounded(
        "https://snap.example/c".to_owned(),
        Some("text/html".to_owned()),
        BTreeMap::new(),
        &multi_byte,
        15,
    );
    assert!(bounded.raw_html.len() <= 15);
    assert_eq!(bounded.raw_html.len(), 14);
}

#[test]
fn async_orchestrator_enforces_page_rights_and_agent_disclosure() {
    let fetcher = Arc::new(RecordingHttpFetcher::new());
    fetcher.insert_ok(
        "https://async.example/ok",
        200,
        "text/html",
        &[],
        "<html><body><h1>Async OK</h1></body></html>",
    );
    fetcher.insert_ok(
        "https://async.example/noai",
        200,
        "text/html",
        &[("X-Robots-Tag", "noai")],
        "<html><body><h1>Async Blocked</h1></body></html>",
    );
    fetcher.insert_ok(
        "https://async.example/noimageai",
        200,
        "text/html",
        &[("X-Robots-Tag", "noimageai")],
        "<html><body><h1>Async Text</h1><img src=\"https://async.example/a.png\" alt=\"img\"></body></html>",
    );

    let audit = SharedAuditSink::new();
    let fetcher_dyn: Arc<dyn HttpFetcher> = fetcher.clone();
    let factory = AsyncPureRustWebEngineFactory::new().with_http_fetcher(fetcher_dyn);
    let orch = AsyncSharedStateOrchestrator::new(factory)
        .with_audit_sink(audit.clone())
        .with_rights_evaluator(RightsPolicyEvaluator::new(
            "RustBrowserAgent/1.0",
            Arc::new(OfflineRightsFetcher::default()),
        ));
    orch.register_tab(TabId(1), StoragePartitionId("default".to_owned()))
        .expect("register tab 1");
    orch.switch_control_mode(TabId(1), ControlMode::AutonomousAgent)
        .expect("switch to AutonomousAgent");

    let expected_disclosure = orch
        .active_agent_disclosure()
        .expect("async AutonomousAgent must expose AgentDisclosure")
        .disclosure_header_value();

    // Async CDP Page.navigate attaches Agent-Disclosure.
    block_on_ready(orch.send_command(cdp_navigate_cmd(1, "https://async.example/ok")))
        .expect("async CDP navigate to allowed page should succeed");
    let ok_req = fetcher
        .recorded_requests()
        .into_iter()
        .find(|r| r.url == "https://async.example/ok")
        .expect("async ok request recorded");
    assert_eq!(
        RecordingHttpFetcher::header_value(&ok_req, "Agent-Disclosure").as_deref(),
        Some(expected_disclosure.as_str())
    );

    // Async CDP Page.navigate blocked by X-Robots-Tag: noai + audit recorded.
    let denied_before = audit.denied_records().len();
    assert!(
        block_on_ready(orch.send_command(cdp_navigate_cmd(2, "https://async.example/noai")))
            .is_err()
    );
    assert!(
        audit.denied_records().len() > denied_before,
        "async CDP rights block must record denied AuditRecord"
    );

    // Async ground clears images on X-Robots-Tag: noimageai.
    let grounded = block_on_ready(orch.ground_with_attribution(
        full_ground_request("https://async.example/noimageai"),
        Some(agent_actor()),
        None,
    ))
    .expect("async ground on noimageai should succeed for text");
    let bundle = grounded
        .normalized_bundle
        .expect("include_full_bundle should populate normalized_bundle");
    assert!(bundle.markdown.contains("Async Text"));
    assert!(bundle.images.is_empty());
    assert!(audit.len() > 0);
}

struct ArcFetcherAdapter(Arc<RecordingHttpFetcher>);

impl HttpFetcher for ArcFetcherAdapter {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.0.fetch(request)
    }

    fn fetch_cancellable(
        &self,
        request: &HttpRequest,
        cancellation: &FetchCancellation,
    ) -> Result<HttpResponse, HttpFetchError> {
        self.0.fetch_cancellable(request, cancellation)
    }
}
