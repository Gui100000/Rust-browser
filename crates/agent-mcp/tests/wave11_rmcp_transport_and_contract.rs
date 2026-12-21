//! Wave 11 integration tests:
//! - Advertised MCP contract parity (`capture_page`, `browser://session/handoff/{handoff_id}`,
//!   `resources/unsubscribe` by `uri`).
//! - Sequence-numbered subscription event log & concurrent multi-session SSE delivery without
//!   event stealing.
//! - Streamable-HTTP hardening (`Transfer-Encoding: chunked`, TE+CL smuggling `400`, wrong-port
//!   `Host` `403`, mandatory `Mcp-Session-Id` `400`/`404`, `LaunchSecret` bearer auth `401`).
//! - Feature-gated `rmcp-transport` stdio (`serve_rmcp_stdio_io`) and Streamable-HTTP
//!   (`RmcpStreamableHttpServer`) with zero-polling `HandoffWaitGate` wakeup.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_mcp::{
    AsyncMcpServerInterface, AsyncSharedStateOrchestrator, LaunchSecret, MCP_PROTOCOL_VERSION,
    McpJsonRpcDispatcher, McpServerInterface, McpToolCall, SharedStateOrchestrator,
    StreamableHttpConfig, StreamableHttpServer,
};
use browser_core::{
    ControlMode, HandoffReason, HandoffResolution, StoragePartitionId, TabId, TrustLevel,
};
use serde_json::{Value, json};
use web_engine::{AsyncMockWebEngine, MockWebEngine, WebEngineFactory};

#[derive(Clone, Default)]
struct MockFactory;

impl WebEngineFactory for MockFactory {
    type Engine = AsyncMockWebEngine;

    fn create_engine(&self, _tab_key: u64) -> Self::Engine {
        AsyncMockWebEngine::new()
    }
}

fn block_on_ready<F: std::future::Future>(fut: F) -> F::Output {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected immediately ready future in sync test"),
    }
}

fn send_raw_http(addr: SocketAddr, raw: &str) -> (u16, Vec<(String, String)>, String) {
    let mut stream = TcpStream::connect(addr).expect("connect loopback");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set timeout");
    stream.write_all(raw.as_bytes()).expect("write request");
    stream.flush().expect("flush");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    (status, headers, body.to_owned())
}

fn post_json(
    addr: SocketAddr,
    extra_headers: &[(&str, &str)],
    payload: &Value,
) -> (u16, Vec<(String, String)>, String) {
    let body = serde_json::to_string(payload).expect("serialize");
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        addr.port(),
        body.len()
    );
    let has_connection = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_connection {
        req.push_str("Connection: close\r\n");
    }
    req.push_str("\r\n");
    req.push_str(&body);
    send_raw_http(addr, &req)
}

fn header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

#[test]
fn mcp_contract_capture_page_handoff_ticket_uri_and_unsubscribe_by_uri_sync_and_async() {
    // 1. Sync orchestrator + dispatcher
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    sync_orch
        .handle_tool_call(McpToolCall::navigate(
            "https://example.org/wave11",
            TrustLevel::UserDirect,
        ))
        .expect("navigate");

    let dispatcher = McpJsonRpcDispatcher::new().with_max_trust_level(TrustLevel::UserDirect);

    // capture_page (set_of_mark)
    let cap_raw = dispatcher
        .handle_raw_json_sync(
            &mut sync_orch,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "capture_page",
                    "arguments": { "mode": "set_of_mark" }
                }
            })
            .to_string(),
        )
        .expect("capture_page response");
    assert!(cap_raw.error.is_none(), "unexpected error: {cap_raw:?}");
    let sc = &cap_raw.result.as_ref().expect("result")["structuredContent"];
    assert_eq!(sc["mode"], "set_of_mark");
    assert_eq!(sc["mime_type"], "image/png");
    assert!(!sc["png_base64"].as_str().unwrap_or("").is_empty());
    assert!(sc["set_of_mark"].is_object());
    assert_eq!(sc["trust"], "untrusted_web_content");
    assert_eq!(sc["content_tag"], "UntrustedData");

    // resources/subscribe + resources/unsubscribe by URI
    let sub_uri = "browser://tab/1/semantic-graph";
    let sub = sync_orch.subscribe_resource(sub_uri).expect("subscribe");
    assert_eq!(sub.resource_uri, sub_uri);
    let unsub_resp = dispatcher
        .handle_raw_json_sync(
            &mut sync_orch,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/unsubscribe",
                "params": { "uri": sub_uri }
            })
            .to_string(),
        )
        .expect("unsubscribe response");
    assert_eq!(
        unsub_resp.result.as_ref().expect("result")["unsubscribed"],
        true
    );

    // browser://session/handoff/{handoff_id} readable during WaitingForHuman and after resume
    sync_orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Complete CAPTCHA");
    let handoff_id = sync_orch
        .active_handoff_ticket(TabId(1))
        .expect("active handoff ticket")
        .handoff_id
        .clone();
    let ticket_uri = format!("browser://session/handoff/{handoff_id}");
    let read_waiting = dispatcher
        .handle_raw_json_sync(
            &mut sync_orch,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/read",
                "params": { "uri": ticket_uri }
            })
            .to_string(),
        )
        .expect("read handoff ticket during sleep");
    assert!(
        read_waiting.error.is_none(),
        "handoff ticket URI must be readable during Zero-Token Sleep: {read_waiting:?}"
    );
    let text = read_waiting.result.as_ref().expect("result")["contents"][0]["text"]
        .as_str()
        .expect("ticket JSON text");
    let parsed: Value = serde_json::from_str(text).expect("valid ticket JSON");
    assert_eq!(parsed["status"], "waiting_for_human");
    assert_eq!(parsed["handoff_id"], handoff_id);

    sync_orch
        .resolve_handoff(
            HandoffResolution::Approved,
            Some(ControlMode::AutonomousAgent),
        )
        .expect("resolve handoff");
    let read_resumed = sync_orch
        .read_mcp_resource(&ticket_uri)
        .expect("read completed handoff ticket");
    let resumed_text = read_resumed["contents"][0]["text"]
        .as_str()
        .expect("resumed ticket text");
    let resumed_val: Value = serde_json::from_str(resumed_text).expect("valid JSON");
    assert_eq!(resumed_val["status"], "resumed");
    assert_eq!(resumed_val["handoff_id"], handoff_id);

    // 2. Async orchestrator parity
    let async_orch = AsyncSharedStateOrchestrator::new(MockFactory);
    let async_tab = TabId(1);
    async_orch
        .register_tab(async_tab, StoragePartitionId("tab-1".to_owned()))
        .expect("register async tab");
    let cap_async = block_on_ready(async_orch.handle_tool_call(McpToolCall {
        tool_name: "capture_page".to_owned(),
        arguments: json!({ "mode": "viewport" }),
        trust: TrustLevel::UntrustedWebContent,
        tab_id: Some(async_tab),
        actor: None,
        correlation_id: None,
    }))
    .expect("async capture_page");
    assert!(cap_async.success);
    assert_eq!(cap_async.payload["mode"], "viewport");
    assert_eq!(cap_async.payload["content_tag"], "UntrustedData");

    let sub_async = block_on_ready(async_orch.subscribe_resource(sub_uri)).expect("async sub");
    assert_eq!(sub_async.resource_uri, sub_uri);
    assert!(block_on_ready(async_orch.unsubscribe_resource(sub_uri)).expect("unsub by uri"));

    let _ = async_orch.trigger_human_handoff(
        async_tab,
        HandoffReason::CaptchaDetected,
        "Sign in locally",
    );
    let async_handoff_id = async_orch
        .active_handoff_ticket(async_tab)
        .expect("async handoff ticket")
        .handoff_id;
    let async_uri = format!("browser://session/handoff/{async_handoff_id}");
    let async_read =
        block_on_ready(async_orch.read_mcp_resource(&async_uri)).expect("async handoff URI read");
    let async_parsed: Value =
        serde_json::from_str(async_read["contents"][0]["text"].as_str().expect("text"))
            .expect("valid JSON");
    assert_eq!(async_parsed["status"], "waiting_for_human");
    assert_eq!(async_parsed["handoff_id"], async_handoff_id);
}

#[test]
fn streamable_http_hardening_chunked_host_port_pinning_session_and_launch_secret() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let secret = LaunchSecret::generate().expect("generate LaunchSecret");
    let debug_str = format!("{secret:?}");
    assert!(
        debug_str.contains("REDACTED"),
        "LaunchSecret Debug must redact token"
    );
    let auth_header = format!("Bearer {}", secret.as_str());

    let cfg = StreamableHttpConfig::default()
        .with_launch_secret(secret)
        .with_max_trust_level(TrustLevel::UserDirect);
    let handle = StreamableHttpServer::bind(Arc::clone(&orch), cfg).expect("bind server");
    let addr = handle.local_addr();

    // 1. Missing or wrong Bearer token -> 401 Unauthorized.
    let (status, _, _) = post_json(
        addr,
        &[],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
    );
    assert_eq!(status, 401);

    let (status, _, _) = post_json(
        addr,
        &[("Authorization", "Bearer wrong-token")],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
    );
    assert_eq!(status, 401);

    // 2. Wrong-port Host header -> 403 Forbidden.
    let wrong_port = if addr.port() == 9000 { 9001 } else { 9000 };
    let wrong_host_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{wrong_port}\r\nAuthorization: {auth_header}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
    );
    let (status, _, _) = send_raw_http(addr, &wrong_host_req);
    assert_eq!(status, 403);

    // 3. Transfer-Encoding + Content-Length smuggling -> 400 Bad Request.
    let smuggle_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: {auth_header}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
        addr.port()
    );
    let (status, _, _) = send_raw_http(addr, &smuggle_req);
    assert_eq!(status, 400);

    // 4. Valid Transfer-Encoding: chunked initialize -> 200 OK + Mcp-Session-Id.
    let init_json = r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#;
    let (part1, part2) = init_json.split_at(init_json.len() / 2);
    let chunked_init = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: {auth_header}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{part1}\r\n{:x}\r\n{part2}\r\n0\r\n\r\n",
        addr.port(),
        part1.len(),
        part2.len()
    );
    let (status, headers, body) = send_raw_http(addr, &chunked_init);
    assert_eq!(status, 200, "chunked initialize must succeed: {body}");
    assert_eq!(
        header_ci(&headers, "mcp-protocol-version"),
        Some(MCP_PROTOCOL_VERSION)
    );
    let sid = header_ci(&headers, "mcp-session-id")
        .expect("Mcp-Session-Id assigned")
        .to_owned();

    // 5. Missing Mcp-Session-Id on non-initialize -> 400; unknown -> 404.
    let (status, _, _) = post_json(
        addr,
        &[("Authorization", &auth_header)],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    );
    assert_eq!(status, 400);

    let (status, _, _) = post_json(
        addr,
        &[
            ("Authorization", &auth_header),
            ("Mcp-Session-Id", "mcp-unknown-session-id"),
        ],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    );
    assert_eq!(status, 404);

    // 6. Valid session + LaunchSecret -> 200 OK.
    let (status, _, _) = post_json(
        addr,
        &[
            ("Authorization", &auth_header),
            ("Mcp-Session-Id", sid.as_str()),
        ],
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }),
    );
    assert_eq!(status, 200);
}

#[test]
fn concurrent_sse_clients_receive_same_events_via_per_session_cursors() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(
        Arc::clone(&orch),
        StreamableHttpConfig {
            sse_keepalive_interval: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .expect("bind server");
    let addr = handle.local_addr();

    let mut sessions = Vec::new();
    for id in [1, 2] {
        let (status, headers, _) = post_json(
            addr,
            &[],
            &json!({ "jsonrpc": "2.0", "id": id, "method": "initialize" }),
        );
        assert_eq!(status, 200);
        sessions.push(
            header_ci(&headers, "mcp-session-id")
                .expect("session id")
                .to_owned(),
        );
    }

    // Open two concurrent SSE streams before emitting events.
    let mut readers = Vec::new();
    for sid in &sessions {
        let mut s = TcpStream::connect(addr).expect("connect SSE");
        s.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let req = format!(
            "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid}\r\n\r\n",
            addr.port()
        );
        s.write_all(req.as_bytes()).expect("write SSE GET");
        s.flush().expect("flush");
        let mut reader = BufReader::new(s);
        let mut line = String::new();
        reader.read_line(&mut line).expect("status line");
        assert!(line.starts_with("HTTP/1.1 200"), "got {line:?}");
        loop {
            line.clear();
            reader.read_line(&mut line).expect("header");
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
        }
        readers.push(reader);
    }

    // Emit two navigation events via orchestrator.
    {
        let mut guard = orch.lock().expect("lock");
        guard
            .handle_tool_call(McpToolCall::navigate(
                "https://example.org/cursor-event-1",
                TrustLevel::UserDirect,
            ))
            .expect("nav 1");
        guard
            .handle_tool_call(McpToolCall::navigate(
                "https://example.org/cursor-event-2",
                TrustLevel::UserDirect,
            ))
            .expect("nav 2");
    }

    // Both SSE clients must receive BOTH events independently (no event stealing).
    for (idx, reader) in readers.iter_mut().enumerate() {
        let mut collected = String::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline
            && (!collected.contains("cursor-event-1") || !collected.contains("cursor-event-2"))
        {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            collected.push_str(&line);
        }
        assert!(
            collected.contains("cursor-event-1") && collected.contains("cursor-event-2"),
            "SSE client #{idx} missed events due to cursor stealing: {collected}"
        );
    }
}

#[cfg(feature = "rmcp-transport")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rmcp_stdio_and_streamable_http_zero_polling_wakeup_and_concurrent_sse() {
    use agent_mcp::{
        RmcpStreamableHttpServer, StdioTransportConfig, rmcp_streamable_http_server_config,
        serve_rmcp_stdio_io,
    };
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader, duplex};

    // 1. Verify rmcp StreamableHttpServerConfig bridge.
    let rmcp_cfg = rmcp_streamable_http_server_config(&StreamableHttpConfig::default());
    assert!(rmcp_cfg.sse_keep_alive.is_some());

    // 2. End-to-end rmcp stdio over duplex pipes with AsyncSharedStateOrchestrator.
    let orch = Arc::new(AsyncSharedStateOrchestrator::new(MockFactory));
    let tab_id = TabId(1);
    orch.register_tab(tab_id, StoragePartitionId("tab-1".to_owned()))
        .expect("register tab");
    let (mut client_io, server_io) = duplex(16 * 1024);
    let server_orch = Arc::clone(&orch);
    let stdio_task = tokio::spawn(async move {
        let (r, w) = tokio::io::split(server_io);
        serve_rmcp_stdio_io(
            server_orch.as_ref(),
            TokioBufReader::new(r),
            w,
            StdioTransportConfig::default(),
        )
        .await
    });

    let init_line = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2026-07-28\",\"capabilities\":{\"inputRequired\":true}}}\n";
    let cap_line = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"capture_page\",\"arguments\":{\"mode\":\"viewport\"}}}\n";
    client_io
        .write_all(init_line.as_bytes())
        .await
        .expect("write init");
    client_io
        .write_all(cap_line.as_bytes())
        .await
        .expect("write capture_page");
    client_io.shutdown().await.expect("shutdown write");

    let mut client_reader = TokioBufReader::new(client_io);
    let mut r1 = String::new();
    let mut r2 = String::new();
    client_reader.read_line(&mut r1).await.expect("read r1");
    client_reader.read_line(&mut r2).await.expect("read r2");
    let v1: Value = serde_json::from_str(&r1).expect("init json");
    let v2: Value = serde_json::from_str(&r2).expect("capture json");
    assert_eq!(v1["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert_eq!(v2["result"]["outcome"], "complete");
    assert_eq!(v2["result"]["structuredContent"]["mode"], "viewport");
    let stats = stdio_task
        .await
        .expect("join stdio task")
        .expect("stdio ok");
    assert_eq!(stats.requests_handled, 2);

    // 3. End-to-end RmcpStreamableHttpServer with LaunchSecret + zero-polling handoff_status wakeup.
    let secret = LaunchSecret::generate().expect("secret");
    let auth_header = format!("Bearer {}", secret.as_str());
    let http_cfg = StreamableHttpConfig::default()
        .with_launch_secret(secret)
        .with_max_trust_level(TrustLevel::UserDirect);
    let handle = RmcpStreamableHttpServer::bind(Arc::clone(&orch), http_cfg)
        .await
        .expect("bind rmcp HTTP");
    let addr = handle.local_addr();

    // Initialize session via async HTTP.
    let auth_for_init = auth_header.clone();
    let (status, headers, _) = tokio::task::spawn_blocking(move || {
        post_json(
            addr,
            &[("Authorization", auth_for_init.as_str())],
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
        )
    })
    .await
    .expect("join init");
    assert_eq!(status, 200);
    let sid = header_ci(&headers, "mcp-session-id")
        .expect("session id")
        .to_owned();

    // Put tab into WaitingForHuman, call handoff_status(wait_secs=5), and resolve after 60ms.
    let _ = orch.trigger_human_handoff(tab_id, HandoffReason::CaptchaDetected, "Solve");
    let orch_resolver = Arc::clone(&orch);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _ = orch_resolver
            .resolve_handoff_async(tab_id, HandoffResolution::Approved, None)
            .await;
    });

    let start = Instant::now();
    let sid_clone = sid.clone();
    let auth_clone = auth_header.clone();
    let (status, _, body) = tokio::task::spawn_blocking(move || {
        post_json(
            addr,
            &[
                ("Authorization", auth_clone.as_str()),
                ("Mcp-Session-Id", sid_clone.as_str()),
            ],
            &json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "handoff_status",
                    "arguments": { "wait_secs": 5 }
                }
            }),
        )
    })
    .await
    .expect("join handoff_status");
    let elapsed = start.elapsed();
    assert_eq!(status, 200);
    let val: Value = serde_json::from_str(&body).expect("valid handoff_status JSON");
    assert_eq!(val["result"]["structuredContent"]["status"], "resumed");
    assert!(
        elapsed < Duration::from_secs(2),
        "handoff_status must wake via HandoffWaitGate immediately on resume, took {elapsed:?}"
    );

    handle.shutdown();
}

fn decode_base64_for_test(input: &str) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        if byte == b'=' || byte.is_ascii_whitespace() {
            continue;
        }
        let val = TABLE
            .iter()
            .position(|&c| c == byte)
            .expect("valid base64 character") as u32;
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    out
}

fn png_ihdr_dimensions(png_bytes: &[u8]) -> (u32, u32) {
    assert!(
        png_bytes.len() >= 24 && png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "expected valid PNG header"
    );
    let width = u32::from_be_bytes([png_bytes[16], png_bytes[17], png_bytes[18], png_bytes[19]]);
    let height = u32::from_be_bytes([png_bytes[20], png_bytes[21], png_bytes[22], png_bytes[23]]);
    (width, height)
}

fn build_tall_mock_graph(url: &str, bottom_y: f32) -> web_engine::SemanticGraph {
    use std::collections::BTreeMap;
    use web_engine::{AriaRole, BoundingBox, NodeId, SemanticGraph, SemanticNode};

    let mut graph = SemanticGraph::new(url, "Tall Page");
    graph.upsert_node(SemanticNode {
        id: NodeId(1),
        role: AriaRole::Document,
        text: "Tall Document".to_owned(),
        attributes: BTreeMap::new(),
        children: vec![NodeId(2), NodeId(3)],
        bounds: Some(BoundingBox {
            x: 0.0,
            y: 0.0,
            width: 800.0,
            height: bottom_y,
        }),
    });
    graph.upsert_node(SemanticNode {
        id: NodeId(2),
        role: AriaRole::Button,
        text: "Top Button".to_owned(),
        attributes: BTreeMap::new(),
        children: Vec::new(),
        bounds: Some(BoundingBox {
            x: 20.0,
            y: 20.0,
            width: 120.0,
            height: 40.0,
        }),
    });
    graph.upsert_node(SemanticNode {
        id: NodeId(3),
        role: AriaRole::Button,
        text: "Bottom Button".to_owned(),
        attributes: BTreeMap::new(),
        children: Vec::new(),
        bounds: Some(BoundingBox {
            x: 20.0,
            y: (bottom_y - 60.0).max(80.0),
            width: 140.0,
            height: 60.0,
        }),
    });
    graph.root_id = Some(NodeId(1));
    graph.rebuild_hash_cache();
    graph
}

#[derive(Clone)]
struct TallGraphFactory {
    bottom_y: f32,
}

impl WebEngineFactory for TallGraphFactory {
    type Engine = AsyncMockWebEngine;

    fn create_engine(&self, _tab_key: u64) -> Self::Engine {
        let mut mock = MockWebEngine::new();
        mock.set_graph(build_tall_mock_graph(
            "https://example.org/tall",
            self.bottom_y,
        ));
        AsyncMockWebEngine::from_engine(mock)
    }
}

#[test]
fn capture_page_viewport_region_full_page_and_som_sync_async_parity() {
    use agent_mcp::{
        AgentError, AsyncGroundingEndpoint, GroundingEndpoint, GroundingRequest, mcp_tool_catalog,
    };

    // 0. Tool catalog advertises `region` schema on `capture_page`.
    let catalog = mcp_tool_catalog();
    let capture_tool = catalog
        .iter()
        .find(|t| t.name == "capture_page")
        .expect("capture_page in catalog");
    let region_schema = &capture_tool.input_schema["properties"]["region"];
    assert_eq!(region_schema["type"], "object");
    assert_eq!(region_schema["properties"]["x"]["type"], "integer");
    assert_eq!(region_schema["properties"]["y"]["type"], "integer");
    assert_eq!(region_schema["properties"]["width"]["type"], "integer");
    assert_eq!(region_schema["properties"]["height"]["type"], "integer");

    // 1. Sync & async orchestrators with a 2000px-tall page.
    let mut sync_mock = MockWebEngine::new();
    sync_mock.set_graph(build_tall_mock_graph("https://example.org/tall", 2000.0));
    let mut sync_orch = SharedStateOrchestrator::new(sync_mock, ControlMode::AutonomousAgent);
    let async_orch = AsyncSharedStateOrchestrator::new(TallGraphFactory { bottom_y: 2000.0 });
    async_orch
        .register_tab(TabId(1), StoragePartitionId("tab-1".to_owned()))
        .expect("register async tab");

    let call_both = |sync_o: &mut SharedStateOrchestrator<MockWebEngine>,
                     async_o: &AsyncSharedStateOrchestrator<TallGraphFactory>,
                     args: Value| {
        let make_call = || McpToolCall {
            tool_name: "capture_page".to_owned(),
            arguments: args.clone(),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        };
        let sync_res = sync_o.handle_tool_call(make_call());
        let async_res = block_on_ready(async_o.handle_tool_call(make_call()));
        (sync_res, async_res)
    };

    // 2. Custom viewport sizing (`640x360`).
    let (s_vp, a_vp) = call_both(
        &mut sync_orch,
        &async_orch,
        json!({ "mode": "viewport", "viewport_width": 640, "viewport_height": 360 }),
    );
    for resp in [s_vp.expect("sync viewport"), a_vp.expect("async viewport")] {
        assert_eq!(resp.payload["mode"], "viewport");
        assert_eq!(resp.payload["width"], 640);
        assert_eq!(resp.payload["height"], 360);
        let png = decode_base64_for_test(resp.payload["png_base64"].as_str().expect("b64"));
        assert_eq!(png_ihdr_dimensions(&png), (640, 360));
    }

    // 3. Set-of-Mark sized capture (`640x360`).
    let (s_som, a_som) = call_both(
        &mut sync_orch,
        &async_orch,
        json!({ "mode": "set_of_mark", "viewport_width": 640, "viewport_height": 360 }),
    );
    for resp in [s_som.expect("sync som"), a_som.expect("async som")] {
        assert_eq!(resp.payload["mode"], "set_of_mark");
        assert_eq!(resp.payload["width"], 640);
        assert_eq!(resp.payload["height"], 360);
        assert_eq!(resp.payload["set_of_mark"]["viewport_width"], 640);
        assert_eq!(resp.payload["set_of_mark"]["viewport_height"], 360);
        let png = decode_base64_for_test(resp.payload["png_base64"].as_str().expect("b64"));
        assert_eq!(png_ihdr_dimensions(&png), (640, 360));
    }

    // 4. Valid region crop (`200x120` inside `640x360`).
    let (s_reg, a_reg) = call_both(
        &mut sync_orch,
        &async_orch,
        json!({
            "mode": "region",
            "viewport_width": 640,
            "viewport_height": 360,
            "region": { "x": 20, "y": 30, "width": 200, "height": 120 }
        }),
    );
    for resp in [s_reg.expect("sync region"), a_reg.expect("async region")] {
        assert_eq!(resp.payload["mode"], "region");
        assert_eq!(resp.payload["width"], 200);
        assert_eq!(resp.payload["height"], 120);
        let png = decode_base64_for_test(resp.payload["png_base64"].as_str().expect("b64"));
        assert_eq!(png_ihdr_dimensions(&png), (200, 120));
    }

    // 5. Invalid / out-of-bounds region cases rejected with `AgentError::Protocol`.
    let invalid_cases = [
        json!({ "mode": "region", "viewport_width": 640, "viewport_height": 360 }),
        json!({
            "mode": "viewport",
            "viewport_width": 640,
            "viewport_height": 360,
            "region": { "x": 0, "y": 0, "width": 100, "height": 100 }
        }),
        json!({
            "mode": "region",
            "viewport_width": 640,
            "viewport_height": 360,
            "region": { "x": 10, "y": 10, "width": 0, "height": 50 }
        }),
        json!({
            "mode": "region",
            "viewport_width": 640,
            "viewport_height": 360,
            "region": { "x": 500, "y": 10, "width": 200, "height": 50 }
        }),
        json!({
            "mode": "region",
            "viewport_width": 640,
            "viewport_height": 360,
            "region": { "x": 10, "y": 300, "width": 100, "height": 100 }
        }),
    ];
    for args in invalid_cases {
        let (s_err, a_err) = call_both(&mut sync_orch, &async_orch, args.clone());
        assert!(
            matches!(s_err, Err(AgentError::Protocol(_))),
            "sync must reject invalid region {args} with Protocol error, got {s_err:?}"
        );
        assert!(
            matches!(a_err, Err(AgentError::Protocol(_))),
            "async must reject invalid region {args} with Protocol error, got {a_err:?}"
        );
    }

    // 6. Full-page expansion (`2000px` tall content with `600px` viewport height).
    let (s_fp, a_fp) = call_both(
        &mut sync_orch,
        &async_orch,
        json!({ "mode": "full_page", "viewport_width": 800, "viewport_height": 600 }),
    );
    for resp in [
        s_fp.expect("sync full_page"),
        a_fp.expect("async full_page"),
    ] {
        assert_eq!(resp.payload["mode"], "full_page");
        assert_eq!(resp.payload["width"], 800);
        assert_eq!(resp.payload["height"], 2000);
        let png = decode_base64_for_test(resp.payload["png_base64"].as_str().expect("b64"));
        assert_eq!(png_ihdr_dimensions(&png), (800, 2000));
    }

    // 7. Full-page clamping at `4096px` for extremely tall pages (`6500px`).
    let mut clamped_sync_mock = MockWebEngine::new();
    clamped_sync_mock.set_graph(build_tall_mock_graph("https://example.org/huge", 6500.0));
    let mut clamped_sync =
        SharedStateOrchestrator::new(clamped_sync_mock, ControlMode::AutonomousAgent);
    let clamped_async = AsyncSharedStateOrchestrator::new(TallGraphFactory { bottom_y: 6500.0 });
    clamped_async
        .register_tab(TabId(1), StoragePartitionId("tab-1".to_owned()))
        .expect("register clamped async tab");
    let (s_clamp, a_clamp) = call_both(
        &mut clamped_sync,
        &clamped_async,
        json!({ "mode": "full_page", "viewport_width": 640, "viewport_height": 480 }),
    );
    for resp in [
        s_clamp.expect("sync clamped full_page"),
        a_clamp.expect("async clamped full_page"),
    ] {
        assert_eq!(resp.payload["width"], 640);
        assert_eq!(resp.payload["height"], 4096);
        let png = decode_base64_for_test(resp.payload["png_base64"].as_str().expect("b64"));
        assert_eq!(png_ihdr_dimensions(&png), (640, 4096));
    }

    // 8. Async `ground_inner` Set-of-Mark viewport alignment matches sync `ground`.
    let req = GroundingRequest {
        url: "https://example.org/grounded".to_owned(),
        trust: TrustLevel::UserDirect,
        include_set_of_mark: true,
        viewport_width: 800,
        viewport_height: 450,
        tab_id: None,
        channel_selection: None,
        include_full_bundle: false,
    };
    let sync_ground = sync_orch.ground(req.clone()).expect("sync ground");
    let async_ground = block_on_ready(async_orch.ground(req)).expect("async ground");
    let sync_som = sync_ground.set_of_mark.expect("sync som");
    let async_som = async_ground.set_of_mark.expect("async som");
    assert_eq!(sync_som.viewport_width, 800);
    assert_eq!(sync_som.viewport_height, 450);
    assert_eq!(async_som.viewport_width, 800);
    assert_eq!(async_som.viewport_height, 450);
}
