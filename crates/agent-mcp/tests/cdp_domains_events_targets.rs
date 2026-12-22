//! Integration tests for Wave 20X: CDP HTTP target endpoints (`PUT /json/new`,
//! `GET /json/activate/{id}`, `GET /json/close/{id}`), core `Page`/`DOM`/`Runtime`/`Input`/`Target`
//! commands on sync and async orchestrators, server-pushed CDP domain events via
//! `SubscriptionEventLog`, `WsMessageReader` interleaved frame resilience, Zero-Token Sleep
//! suppression, `#463` pre-authorization gates, and secret redaction.

#![forbid(unsafe_code)]

use std::future::Future;
#[cfg(feature = "cdp-tungstenite")]
use std::io::ErrorKind;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

#[cfg(feature = "cdp-tungstenite")]
use agent_mcp::cdp_server::{WsOpcode, compute_websocket_accept};
use agent_mcp::{
    AgentError, AsyncCdpBridge, AsyncSharedStateOrchestrator, CdpBridge, CdpCommand, CdpServer,
    CdpServerConfig, LaunchSecret, SharedStateOrchestrator,
};
use browser_core::{ControlMode, StoragePartitionId, TabId, TrustLevel};
use serde_json::{Value, json};
use web_engine::{
    AriaRole, AsyncMockWebEngineFactory, MockWebEngine, NodeId, SemanticGraph, SemanticNode,
};

#[cfg(feature = "cdp-tungstenite")]
const VALID_WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = Box::pin(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("MockWebEngine future unexpectedly returned Pending"),
    }
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, Vec<(String, String)>, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to CDP HTTP server");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set timeout");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 0\r\n",
        addr.port()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write HTTP req");
    stream.flush().expect("flush HTTP req");

    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("HTTP response");
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16 status");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    (status, headers, body.to_owned())
}

fn header_val<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let lower = name.to_ascii_lowercase();
    headers
        .iter()
        .find(|(k, _)| k == &lower)
        .map(|(_, v)| v.as_str())
}

#[cfg(feature = "cdp-tungstenite")]
fn ws_connect(addr: SocketAddr, path: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).expect("connect to CDP WS server");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set WS timeout");
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {VALID_WS_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        addr.port()
    );
    stream.write_all(req.as_bytes()).expect("write WS upgrade");
    stream.flush().expect("flush WS upgrade");

    let mut header_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !header_buf.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).expect("read WS handshake");
        header_buf.push(byte[0]);
    }
    let handshake = String::from_utf8_lossy(&header_buf);
    assert!(handshake.starts_with("HTTP/1.1 101"));
    let expected_accept = compute_websocket_accept(VALID_WS_KEY);
    assert!(handshake.contains(&format!("Sec-WebSocket-Accept: {expected_accept}")));
    stream
}

#[cfg(feature = "cdp-tungstenite")]
fn ws_send_masked_frame(stream: &mut TcpStream, fin: bool, opcode: WsOpcode, payload: &[u8]) {
    let mask = [0x12, 0x34, 0x56, 0x78];
    let mut frame = Vec::new();
    frame.push((if fin { 0x80 } else { 0x00 }) | opcode.as_byte());
    if payload.len() <= 125 {
        frame.push(0x80 | (payload.len() as u8));
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }
    stream.write_all(&frame).expect("write WS client frame");
    stream.flush().expect("flush WS client frame");
}

#[cfg(feature = "cdp-tungstenite")]
fn ws_try_read_server_frame(stream: &mut TcpStream, timeout: Duration) -> Option<(u8, Vec<u8>)> {
    stream
        .set_read_timeout(Some(timeout))
        .expect("set read timeout");
    let mut hdr = [0u8; 2];
    match stream.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            return None;
        }
        Err(err) => panic!("unexpected WS read error: {err:?}"),
    }
    let opcode = hdr[0] & 0x0F;
    let len_code = hdr[1] & 0x7F;
    let payload_len = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).expect("read 16-bit len");
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).expect("read 64-bit len");
            usize::try_from(u64::from_be_bytes(ext)).expect("len fits usize")
        }
        _ => unreachable!(),
    };
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream
            .read_exact(&mut payload)
            .expect("read server WS payload");
    }
    Some((opcode, payload))
}

#[cfg(feature = "cdp-tungstenite")]
fn ws_read_json(stream: &mut TcpStream) -> Value {
    let (opcode, payload) =
        ws_try_read_server_frame(stream, Duration::from_secs(3)).expect("expected WS frame");
    assert_eq!(opcode, WsOpcode::Text.as_byte());
    serde_json::from_slice(&payload).expect("valid JSON frame")
}

fn cdp_cmd(id: u64, method: &str, params: Value, trust: TrustLevel) -> CdpCommand {
    CdpCommand {
        id,
        method: method.to_owned(),
        params,
        trust,
        tab_id: None,
        actor: None,
        correlation_id: None,
    }
}

#[test]
fn cdp_http_target_endpoints_method_checks_auth_origin_and_lifecycle() {
    let bearer_cfg = LaunchSecret::generate().expect("generate launch secret");
    let auth_header = format!("Bearer {}", bearer_cfg.as_str());

    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = CdpServer::bind(
        Arc::clone(&orch),
        CdpServerConfig::default()
            .with_max_trust_level(TrustLevel::UserDirect)
            .with_launch_secret(bearer_cfg),
    )
    .expect("bind loopback CDP");
    let addr = handle.local_addr();

    // 1. Missing LaunchSecret on PUT /json/new fails closed with 401.
    let (status, _, _) = http_request(addr, "PUT", "/json/new", &[]);
    assert_eq!(status, 401);

    // 2. Spoofed Origin fails closed with 403.
    let (status, _, _) = http_request(
        addr,
        "PUT",
        "/json/new",
        &[
            ("Authorization", auth_header.as_str()),
            ("Origin", "http://evil.example"),
        ],
    );
    assert_eq!(status, 403);

    // 3. Wrong HTTP methods return 405 with accurate Allow header.
    let (status, headers, _) = http_request(
        addr,
        "GET",
        "/json/new",
        &[("Authorization", auth_header.as_str())],
    );
    assert_eq!(status, 405);
    assert_eq!(header_val(&headers, "allow"), Some("PUT"));

    let (status, headers, _) = http_request(
        addr,
        "PUT",
        "/json/version",
        &[("Authorization", auth_header.as_str())],
    );
    assert_eq!(status, 405);
    assert_eq!(header_val(&headers, "allow"), Some("GET"));

    // 4. PUT /json/new with SSRF/disallowed URL is rejected by GovernanceCore URL validation.
    let (status, _, _) = http_request(
        addr,
        "PUT",
        "/json/new?url=javascript:alert(1)",
        &[("Authorization", auth_header.as_str())],
    );
    assert_eq!(status, 403);

    // 5. PUT /json/new?url=... creates tab 2 with webSocketDebuggerUrl and redacts secrets.
    let (status, _, body) = http_request(
        addr,
        "PUT",
        "/json/new?url=https://example.org/workspace?api_key=sk-1234567890abcdef1234567890abcdef",
        &[("Authorization", auth_header.as_str())],
    );
    assert_eq!(status, 200);
    let created: Value = serde_json::from_str(&body).expect("created target JSON");
    assert_eq!(created["id"], "2");
    assert_eq!(
        created["webSocketDebuggerUrl"],
        handle.page_ws_url(TabId(2))
    );
    assert!(
        !body.contains("sk-1234567890abcdef1234567890abcdef"),
        "target response must redact sensitive query values"
    );

    // 6. GET /json/activate/2 succeeds; unknown tab returns 404.
    let (status, _, body) = http_request(
        addr,
        "GET",
        "/json/activate/2",
        &[("Authorization", auth_header.as_str())],
    );
    assert_eq!(status, 200);
    assert!(body.contains("Target activated"));
    assert_eq!(orch.lock().expect("lock").active_tab_id(), TabId(2));

    let (status, _, _) = http_request(
        addr,
        "GET",
        "/json/activate/999",
        &[("Authorization", auth_header.as_str())],
    );
    assert_eq!(status, 404);

    // 7. GET /json/close/2 closes tab 2; closing again returns 404.
    let (status, _, body) = http_request(
        addr,
        "GET",
        "/json/close/2",
        &[("Authorization", auth_header.as_str())],
    );
    assert_eq!(status, 200);
    assert!(body.contains("Target is closing"));

    let (status, _, _) = http_request(
        addr,
        "GET",
        "/json/close/2",
        &[("Authorization", auth_header.as_str())],
    );
    assert_eq!(status, 404);
}

#[test]
fn sync_and_async_orchestrators_support_all_new_cdp_domains_and_pre_auth_gates() {
    let mut graph = SemanticGraph::new("https://example.org/app", "App");
    let mut btn = SemanticNode::new(NodeId(10), AriaRole::Button, "Submit Order");
    btn.attributes
        .insert("id".to_owned(), "submit-btn".to_owned());
    btn.attributes
        .insert("class".to_owned(), "primary action".to_owned());
    let mut link = SemanticNode::new(NodeId(11), AriaRole::Link, "Docs");
    link.attributes
        .insert("class".to_owned(), "action".to_owned());
    graph.upsert_node(btn);
    graph.upsert_node(link);

    let mut engine = MockWebEngine::new();
    engine.set_graph(graph.clone());
    let mut sync_orch = SharedStateOrchestrator::new(engine, ControlMode::AutonomousAgent);

    // TaintFirewall + pre-auth gate must reject mutating commands from ExternalToolOutput / UntrustedWebContent.
    for (method, params) in [
        (
            "Input.dispatchMouseEvent",
            json!({ "type": "mousePressed", "x": 10.0, "y": 20.0 }),
        ),
        (
            "Input.dispatchKeyEvent",
            json!({ "type": "keyDown", "key": "Enter" }),
        ),
        ("Input.insertText", json!({ "text": "hello" })),
        (
            "Runtime.callFunctionOn",
            json!({ "functionDeclaration": "function() { return 1; }" }),
        ),
        ("Target.closeTarget", json!({ "targetId": "tab-1" })),
    ] {
        let mut engine_guard = MockWebEngine::new();
        engine_guard.set_graph(graph.clone());
        let mut guard_orch =
            SharedStateOrchestrator::new(engine_guard, ControlMode::AutonomousAgent);
        let err = guard_orch
            .dispatch_cdp(cdp_cmd(1, method, params, TrustLevel::ExternalToolOutput))
            .expect_err("mutating CDP command must be gated under ExternalToolOutput");
        assert!(
            matches!(
                err,
                AgentError::TaintDenied(_) | AgentError::HumanApprovalRequired(_)
            ),
            "expected taint or pre-auth rejection for {method}, got {err:?}"
        );
    }

    // Exercise DOM enable/disable/querySelector/querySelectorAll on the populated SemanticGraph.
    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(7, "DOM.enable", json!({}), TrustLevel::UserDirect))
            .is_ok()
    );
    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(8, "DOM.disable", json!({}), TrustLevel::UserDirect))
            .is_ok()
    );

    let qs = sync_orch
        .dispatch_cdp(cdp_cmd(
            9,
            "DOM.querySelector",
            json!({ "nodeId": 1, "selector": "button#submit-btn" }),
            TrustLevel::UserDirect,
        ))
        .expect("DOM.querySelector");
    assert_eq!(qs.result["nodeId"], 10);

    let qsa = sync_orch
        .dispatch_cdp(cdp_cmd(
            10,
            "DOM.querySelectorAll",
            json!({ "nodeId": 1, "selector": ".action" }),
            TrustLevel::UserDirect,
        ))
        .expect("DOM.querySelectorAll");
    assert_eq!(qsa.result["nodeIds"], json!([10, 11]));

    let props = sync_orch
        .dispatch_cdp(cdp_cmd(
            14,
            "Runtime.getProperties",
            json!({ "objectId": "node-10" }),
            TrustLevel::UserDirect,
        ))
        .expect("Runtime.getProperties");
    assert!(
        !props.result["result"]
            .as_array()
            .expect("props array")
            .is_empty()
    );

    // Exercise Page domain commands including Page.navigateToHistoryEntry.
    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(2, "Page.enable", json!({}), TrustLevel::UserDirect))
            .is_ok()
    );
    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(
                3,
                "Page.disable",
                json!({}),
                TrustLevel::UserDirect
            ))
            .is_ok()
    );
    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(
                4,
                "Page.navigate",
                json!({ "url": "https://example.org/step1" }),
                TrustLevel::UserDirect
            ))
            .is_ok()
    );
    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(
                5,
                "Page.navigate",
                json!({ "url": "https://example.org/step2" }),
                TrustLevel::UserDirect
            ))
            .is_ok()
    );
    let hist_resp = sync_orch
        .dispatch_cdp(cdp_cmd(
            6,
            "Page.navigateToHistoryEntry",
            json!({ "entryId": 1 }),
            TrustLevel::UserDirect,
        ))
        .expect("Page.navigateToHistoryEntry should succeed");
    assert_eq!(hist_resp.result["url"], "https://example.org/step1");

    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(
                11,
                "Runtime.enable",
                json!({}),
                TrustLevel::UserDirect
            ))
            .is_ok()
    );
    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(
                12,
                "Runtime.disable",
                json!({}),
                TrustLevel::UserDirect
            ))
            .is_ok()
    );
    let call_fn = sync_orch
        .dispatch_cdp(cdp_cmd(
            13,
            "Runtime.callFunctionOn",
            json!({
                "functionDeclaration": "function(x) { return x; }",
                "arguments": [{ "value": 42 }]
            }),
            TrustLevel::UserDirect,
        ))
        .expect("Runtime.callFunctionOn");
    assert!(call_fn.result["result"]["value"].is_string());

    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(
                15,
                "Input.dispatchMouseEvent",
                json!({ "type": "mousePressed", "x": 12.5, "y": 34.0 }),
                TrustLevel::UserDirect
            ))
            .is_ok()
    );
    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(
                16,
                "Input.dispatchKeyEvent",
                json!({ "type": "keyDown", "key": "a" }),
                TrustLevel::UserDirect
            ))
            .is_ok()
    );
    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(
                17,
                "Input.insertText",
                json!({ "text": "hello world" }),
                TrustLevel::UserDirect
            ))
            .is_ok()
    );

    let created = sync_orch
        .dispatch_cdp(cdp_cmd(
            18,
            "Target.createTarget",
            json!({ "url": "https://example.org/tab2" }),
            TrustLevel::UserDirect,
        ))
        .expect("Target.createTarget");
    assert_eq!(created.result["tabId"], 2);
    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(
                19,
                "Target.activateTarget",
                json!({ "targetId": "tab-2" }),
                TrustLevel::UserDirect
            ))
            .is_ok()
    );
    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(
                20,
                "Target.setDiscoverTargets",
                json!({ "discover": true }),
                TrustLevel::UserDirect
            ))
            .is_ok()
    );
    assert!(
        sync_orch
            .dispatch_cdp(cdp_cmd(
                21,
                "Target.closeTarget",
                json!({ "targetId": "tab-2" }),
                TrustLevel::UserDirect
            ))
            .is_ok()
    );

    // Parity check on AsyncSharedStateOrchestrator.
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    async_orch
        .register_tab(TabId(1), StoragePartitionId("async:tab-1".to_owned()))
        .expect("register tab 1");
    block_on_ready(async_orch.send_command(cdp_cmd(
        100,
        "Page.navigate",
        json!({ "url": "https://example.org/async-a" }),
        TrustLevel::UserDirect,
    )))
    .expect("async navigate a");
    block_on_ready(async_orch.send_command(cdp_cmd(
        101,
        "Page.navigate",
        json!({ "url": "https://example.org/async-b" }),
        TrustLevel::UserDirect,
    )))
    .expect("async navigate b");
    let async_hist = block_on_ready(async_orch.send_command(cdp_cmd(
        102,
        "Page.navigateToHistoryEntry",
        json!({ "entryId": 0 }),
        TrustLevel::UserDirect,
    )))
    .expect("async navigateToHistoryEntry");
    assert_eq!(async_hist.result["url"], "https://example.org/async-a");

    let async_created = block_on_ready(async_orch.send_command(cdp_cmd(
        103,
        "Target.createTarget",
        json!({ "url": "https://example.org/async-tab2" }),
        TrustLevel::UserDirect,
    )))
    .expect("async createTarget");
    assert_eq!(async_created.result["tabId"], 2);
    block_on_ready(async_orch.send_command(cdp_cmd(
        104,
        "Target.activateTarget",
        json!({ "targetId": "tab-2" }),
        TrustLevel::UserDirect,
    )))
    .expect("async activateTarget");
    block_on_ready(async_orch.send_command(cdp_cmd(
        105,
        "Target.closeTarget",
        json!({ "targetId": "tab-2" }),
        TrustLevel::UserDirect,
    )))
    .expect("async closeTarget");
}

#[cfg(feature = "cdp-tungstenite")]
#[test]
fn cdp_server_pushes_domain_events_interleaves_with_ws_reader_and_pauses_on_zero_token_sleep() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = CdpServer::bind(
        Arc::clone(&orch),
        CdpServerConfig::default().with_max_trust_level(TrustLevel::UserDirect),
    )
    .expect("bind loopback CDP");
    let addr = handle.local_addr();

    let mut ws = ws_connect(addr, "/devtools/browser");

    // 1. Enable Page, DOM, Runtime, and Target discovery.
    for (id, method, params) in [
        (1, "Page.enable", json!({})),
        (2, "DOM.enable", json!({})),
        (3, "Runtime.enable", json!({})),
        (4, "Target.setDiscoverTargets", json!({ "discover": true })),
    ] {
        let payload = json!({
            "id": id,
            "method": method,
            "params": params,
            "trust": "user_direct",
        })
        .to_string();
        ws_send_masked_frame(&mut ws, true, WsOpcode::Text, payload.as_bytes());
        let reply = ws_read_json(&mut ws);
        assert_eq!(reply["id"], id);
        if method == "Runtime.enable" {
            let ctx_event = ws_read_json(&mut ws);
            assert_eq!(ctx_event["method"], "Runtime.executionContextCreated");
        }
    }

    // 2. Navigate with a sensitive query parameter using a FRAGMENTED WebSocket message
    //    interleaved with a Ping control frame to verify WsMessageReader stays non-blocking.
    let nav_cmd = json!({
        "id": 5,
        "method": "Page.navigate",
        "params": { "url": "https://example.org/cb?access_token=ghp_1234567890abcdef1234567890abcdef1234" },
        "trust": "user_direct"
    })
    .to_string();
    let split = nav_cmd.len() / 2;
    ws_send_masked_frame(&mut ws, false, WsOpcode::Text, &nav_cmd.as_bytes()[..split]);
    ws_send_masked_frame(&mut ws, true, WsOpcode::Ping, b"mid-frag-ping");
    let (pong_op, pong_body) =
        ws_try_read_server_frame(&mut ws, Duration::from_secs(2)).expect("expected Pong");
    assert_eq!(pong_op, WsOpcode::Pong.as_byte());
    assert_eq!(pong_body, b"mid-frag-ping");
    ws_send_masked_frame(
        &mut ws,
        true,
        WsOpcode::Continuation,
        &nav_cmd.as_bytes()[split..],
    );

    let nav_reply = ws_read_json(&mut ws);
    assert_eq!(nav_reply["id"], 5);

    // Collect the 4 server-pushed domain events: Page.frameNavigated, Page.loadEventFired,
    // DOM.documentUpdated, Runtime.executionContextCreated.
    let mut methods = Vec::new();
    for _ in 0..4 {
        let ev = ws_read_json(&mut ws);
        let serialized = ev.to_string();
        assert!(
            !serialized.contains("ghp_1234567890abcdef1234567890abcdef1234"),
            "pushed CDP event must redact sensitive URL parameters"
        );
        methods.push(
            ev["method"]
                .as_str()
                .expect("event method string")
                .to_owned(),
        );
    }
    assert!(methods.contains(&"Page.frameNavigated".to_owned()));
    assert!(methods.contains(&"Page.loadEventFired".to_owned()));
    assert!(methods.contains(&"DOM.documentUpdated".to_owned()));
    assert!(methods.contains(&"Runtime.executionContextCreated".to_owned()));

    // 3. Create & close a tab via HTTP endpoints and verify Target.targetCreated / targetDestroyed.
    let (status, _, _) = http_request(addr, "PUT", "/json/new?url=https://example.org/evt", &[]);
    assert_eq!(status, 200);
    let created_ev = ws_read_json(&mut ws);
    assert_eq!(created_ev["method"], "Target.targetCreated");
    assert_eq!(created_ev["params"]["targetInfo"]["targetId"], "tab-2");

    let (status, _, _) = http_request(addr, "GET", "/json/close/2", &[]);
    assert_eq!(status, 200);
    let destroyed_ev = ws_read_json(&mut ws);
    assert_eq!(destroyed_ev["method"], "Target.targetDestroyed");
    assert_eq!(destroyed_ev["params"]["targetId"], "tab-2");

    // 4. Activate Zero-Token Sleep: mutations on orchestrator must leak ZERO frames over WS.
    {
        let mut guard = orch.lock().expect("lock orchestrator");
        guard.emergency_stop();
        guard.register_tab(TabId(3));
    }
    let leaked = ws_try_read_server_frame(&mut ws, Duration::from_millis(150));
    assert!(
        leaked.is_none(),
        "Zero-Token Sleep must suppress all server-pushed CDP events"
    );
}
