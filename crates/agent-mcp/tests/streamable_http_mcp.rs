use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use agent_mcp::{
    AsyncOrchestratorHost, AsyncSharedStateOrchestrator, HttpTransportError, MCP_PROTOCOL_VERSION,
    OrchestratorHost, SharedStateOrchestrator, StreamableHttpConfig, StreamableHttpServer,
};
use browser_core::{ControlMode, HandoffReason, StoragePartitionId, TabId, TrustLevel};
use serde_json::{Value, json};
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn send_raw_http(addr: SocketAddr, raw_request: &str) -> (u16, Vec<(String, String)>, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to loopback HTTP server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    stream
        .write_all(raw_request.as_bytes())
        .expect("write request");
    stream.flush().expect("flush request");

    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    let text = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("HTTP response should contain header/body separator");
    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code token")
        .parse()
        .expect("numeric status code");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    (status_code, headers, body.to_owned())
}

fn post_mcp(
    addr: SocketAddr,
    extra_headers: &[(&str, &str)],
    payload: &Value,
) -> (u16, Vec<(String, String)>, String) {
    let body = payload.to_string();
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

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let lower = name.to_ascii_lowercase();
    headers
        .iter()
        .find(|(k, _)| k == &lower)
        .map(|(_, v)| v.as_str())
}

#[test]
fn non_loopback_bind_is_rejected_fail_closed() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let non_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let err = match StreamableHttpServer::bind(
        orch,
        StreamableHttpConfig::default().with_bind_addr(non_loopback),
    ) {
        Ok(_) => panic!("non-loopback bind must be rejected fail-closed"),
        Err(err) => err,
    };
    assert!(matches!(err, HttpTransportError::NonLoopbackBindDenied(_)));
}

#[test]
fn disallowed_origin_and_oversized_frame_are_rejected() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(
        orch,
        StreamableHttpConfig::default().with_max_frame_bytes(256),
    )
    .expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    // Disallowed Origin triggers 403 Forbidden (DNS-rebinding defense).
    for evil_origin in [
        "http://evil.example",
        "http://localhost.evil.com",
        "http://127.0.0.1@evil.example",
        "null",
    ] {
        let (status, _, _) = post_mcp(
            addr,
            &[("Origin", evil_origin)],
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
        );
        assert_eq!(status, 403, "origin {evil_origin} must be rejected");
    }

    // Missing Mcp-Session-Id on non-initialize POST is rejected with 400 Bad Request.
    let valid_origin = format!("http://127.0.0.1:{}", addr.port());
    let (status_no_sid, _, _) = post_mcp(
        addr,
        &[("Origin", valid_origin.as_str())],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
    );
    assert_eq!(status_no_sid, 400);

    // Valid exact-port loopback Origin succeeds on initialize and authenticated ping.
    let (init_status, init_headers, _) = post_mcp(
        addr,
        &[("Origin", valid_origin.as_str())],
        &json!({ "jsonrpc": "2.0", "id": 0, "method": "initialize" }),
    );
    assert_eq!(init_status, 200);
    let sid = header_value(&init_headers, "mcp-session-id")
        .expect("initialize must assign Mcp-Session-Id")
        .to_owned();
    let (status, headers, body) = post_mcp(
        addr,
        &[("Origin", valid_origin.as_str()), ("Mcp-Session-Id", &sid)],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
    );
    assert_eq!(status, 200);
    assert_eq!(
        header_value(&headers, "mcp-protocol-version"),
        Some(MCP_PROTOCOL_VERSION)
    );
    let parsed: Value = serde_json::from_str(&body).expect("valid JSON");
    assert_eq!(parsed["id"], 1);
    assert!(parsed["result"].is_object());

    // Oversized body triggers 413 Payload Too Large before JSON parsing.
    let big_payload = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "ping",
        "params": { "pad": "x".repeat(512) }
    });
    let (status, _, _) = post_mcp(addr, &[], &big_payload);
    assert_eq!(status, 413);
}

#[test]
fn streamable_http_full_lifecycle_resources_trust_clamping_and_delete() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(
        Arc::clone(&orch),
        StreamableHttpConfig::default().with_max_trust_level(TrustLevel::UserDirect),
    )
    .expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    // 1. Initialize and obtain Mcp-Session-Id.
    let (status, headers, body) = post_mcp(
        addr,
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {
                    "elicitation": { "inputRequired": true },
                    "subscriptions": { "listen": true }
                }
            }
        }),
    );
    assert_eq!(status, 200);
    assert_eq!(
        header_value(&headers, "mcp-protocol-version"),
        Some(MCP_PROTOCOL_VERSION)
    );
    let session_id = header_value(&headers, "mcp-session-id")
        .expect("initialize should assign Mcp-Session-Id")
        .to_owned();
    let init_val: Value = serde_json::from_str(&body).expect("init JSON");
    assert_eq!(init_val["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

    // 2. Notification returns 202 Accepted.
    let (status, _, _) = post_mcp(
        addr,
        &[("Mcp-Session-Id", &session_id)],
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );
    assert_eq!(status, 202);

    // 3. Navigate with UserDirect trust succeeds.
    let (status, _, body) = post_mcp(
        addr,
        &[("Mcp-Session-Id", &session_id)],
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "navigate",
                "arguments": { "url": "https://example.org/docs" },
                "trust_level": "user_direct",
                "actor": "Human"
            }
        }),
    );
    assert_eq!(status, 200);
    let nav_val: Value = serde_json::from_str(&body).expect("nav JSON");
    assert_eq!(nav_val["result"]["outcome"], "complete");

    // 4. resources/templates/list, resources/list, and resources/read.
    let (status, _, body) = post_mcp(
        addr,
        &[("Mcp-Session-Id", &session_id)],
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/templates/list" }),
    );
    assert_eq!(status, 200);
    let templates: Value = serde_json::from_str(&body).expect("templates JSON");
    assert!(
        templates["result"]["resourceTemplates"]
            .as_array()
            .is_some_and(|arr| arr.len() >= 3)
    );

    let (status, _, body) = post_mcp(
        addr,
        &[("Mcp-Session-Id", &session_id)],
        &json!({ "jsonrpc": "2.0", "id": 4, "method": "resources/list" }),
    );
    assert_eq!(status, 200);
    let resources: Value = serde_json::from_str(&body).expect("resources JSON");
    let res_list = resources["result"]["resources"]
        .as_array()
        .expect("resources array");
    assert!(res_list.iter().any(|r| r["uri"] == "browser://tabs"));

    let (status, _, body) = post_mcp(
        addr,
        &[("Mcp-Session-Id", &session_id)],
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": { "uri": "browser://tab/1/semantic-graph" }
        }),
    );
    assert_eq!(status, 200);
    let read_val: Value = serde_json::from_str(&body).expect("read JSON");
    assert_eq!(
        read_val["result"]["contents"][0]["uri"],
        "browser://tab/1/semantic-graph"
    );

    // 5. Omitted trust defaults fail-closed to UntrustedWebContent (triggers HITL / InputRequired).
    let (status, _, body) = post_mcp(
        addr,
        &[("Mcp-Session-Id", &session_id)],
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "navigate",
                "arguments": { "url": "https://example.org/untrusted" }
            }
        }),
    );
    assert_eq!(status, 200);
    let untrusted_val: Value = serde_json::from_str(&body).expect("untrusted JSON");
    assert_eq!(untrusted_val["result"]["outcome"], "input_required");
    assert_eq!(untrusted_val["result"]["waitingForHuman"], true);

    // 6. DELETE /mcp terminates the session cleanly.
    let delete_req = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nMcp-Session-Id: {session_id}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    let (status, _, _) = send_raw_http(addr, &delete_req);
    assert_eq!(status, 204);

    // Subsequent call with deleted session returns 404 Not Found.
    let (status, _, _) = post_mcp(
        addr,
        &[("Mcp-Session-Id", &session_id)],
        &json!({ "jsonrpc": "2.0", "id": 7, "method": "ping" }),
    );
    assert_eq!(status, 404);
}

#[test]
fn sse_stream_pauses_during_zero_token_sleep_and_emits_after_resume() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(
        Arc::clone(&orch),
        StreamableHttpConfig::default().with_max_trust_level(TrustLevel::UserDirect),
    )
    .expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    // Initialize with subscriptions.listen capability.
    let (status, headers, _) = post_mcp(
        addr,
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {
                    "elicitation": { "inputRequired": true },
                    "subscriptions": { "listen": true }
                }
            }
        }),
    );
    assert_eq!(status, 200);
    let session_id = header_value(&headers, "mcp-session-id")
        .expect("session id")
        .to_owned();

    // Trigger Zero-Token Sleep via an untrusted navigation before opening SSE.
    let (status, _, _) = post_mcp(
        addr,
        &[("Mcp-Session-Id", &session_id)],
        &json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "navigate",
                "arguments": { "url": "https://example.org/manual-login" }
            }
        }),
    );
    assert_eq!(status, 200);

    // Open GET /mcp SSE stream.
    let mut sse_stream = TcpStream::connect(addr).expect("connect SSE");
    sse_stream
        .set_read_timeout(Some(Duration::from_millis(250)))
        .expect("set SSE timeout");
    let get_req = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {session_id}\r\n\r\n",
        addr.port()
    );
    sse_stream
        .write_all(get_req.as_bytes())
        .expect("write GET /mcp");
    sse_stream.flush().expect("flush GET /mcp");

    let mut initial_buf = vec![0u8; 4096];
    let n = sse_stream.read(&mut initial_buf).expect("read SSE headers");
    let initial_text = String::from_utf8_lossy(&initial_buf[..n]).into_owned();
    assert!(initial_text.contains("200 OK"));
    assert!(initial_text.contains("text/event-stream"));
    // Zero-Token Sleep: must NOT emit any `event: message` while paused!
    assert!(!initial_text.contains("event: message"));

    // Resume from human and emit a navigation event; SSE stream should deliver it.
    {
        let mut guard = orch.lock().expect("lock orchestrator");
        guard
            .resume_from_human(Some(ControlMode::AutonomousAgent))
            .expect("resume");
    }
    let (status, _, _) = post_mcp(
        addr,
        &[("Mcp-Session-Id", &session_id)],
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "navigate",
                "arguments": { "url": "https://example.org/after-resume" },
                "trust_level": "user_direct"
            }
        }),
    );
    assert_eq!(status, 200);

    let mut received = String::new();
    let mut chunk = [0u8; 2048];
    for _ in 0..8 {
        match sse_stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read_n) => {
                received.push_str(&String::from_utf8_lossy(&chunk[..read_n]));
                if received.contains("event: message") {
                    break;
                }
            }
            Err(_) => {}
        }
    }
    assert!(
        received.contains("event: message") && received.contains("notifications/resources/updated"),
        "expected SSE subscription event after resume, got: {received}"
    );
}

fn initialize_session(addr: SocketAddr) -> String {
    let (status, headers, _) = post_mcp(
        addr,
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {
                    "elicitation": { "inputRequired": true }
                }
            }
        }),
    );
    assert_eq!(status, 200);
    header_value(&headers, "mcp-session-id")
        .expect("initialize should assign Mcp-Session-Id")
        .to_owned()
}

fn handoff_status_request(id: u64, wait_secs: u64, tab_id: Option<TabId>) -> Value {
    let mut params = json!({
        "name": "handoff_status",
        "arguments": { "wait_secs": wait_secs }
    });
    if let Some(tid) = tab_id {
        params["tab_id"] = json!(tid.0);
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": params
    })
}

fn verify_handoff_status_timeout_concurrent_and_resume<F>(
    addr: SocketAddr,
    session_id: &str,
    tab_id: Option<TabId>,
    resume_handoff: F,
) where
    F: FnOnce(),
{
    // 1. Bounded timeout expiry: wait_secs = 1 waits at least 900 ms and returns waiting_for_human.
    let timeout_start = Instant::now();
    let (status, _, body) = post_mcp(
        addr,
        &[("Mcp-Session-Id", session_id)],
        &handoff_status_request(10, 1, tab_id),
    );
    let timeout_elapsed = timeout_start.elapsed();
    assert_eq!(status, 200);
    assert!(
        timeout_elapsed >= Duration::from_millis(900),
        "handoff_status(wait_secs=1) must park for at least 900ms, took {timeout_elapsed:?}"
    );
    let timeout_val: Value = serde_json::from_str(&body).expect("valid timeout JSON");
    assert_eq!(
        timeout_val["result"]["structuredContent"]["status"],
        "waiting_for_human"
    );
    assert_eq!(
        timeout_val["result"]["structuredContent"]["effective_wait_secs"],
        1
    );

    // 2. Concurrent non-blocking requests + immediate wakeup on human resolution.
    let sid_owned = session_id.to_owned();
    let waiter = thread::spawn(move || {
        let resp = post_mcp(
            addr,
            &[("Mcp-Session-Id", &sid_owned)],
            &handoff_status_request(11, 5, tab_id),
        );
        (resp, Instant::now())
    });

    // Allow the waiter thread to enter HandoffWaitGate::wait_until_resumed_sync_timeout.
    thread::sleep(Duration::from_millis(80));

    // Concurrent ping and resources/list must remain responsive with zero lock contention.
    let ping_start = Instant::now();
    let (ping_status, _, ping_body) = post_mcp(
        addr,
        &[("Mcp-Session-Id", session_id)],
        &json!({ "jsonrpc": "2.0", "id": 12, "method": "ping" }),
    );
    let ping_elapsed = ping_start.elapsed();
    assert_eq!(ping_status, 200);
    assert!(
        ping_elapsed < Duration::from_millis(1500),
        "concurrent ping must not block behind 5s parked handoff_status waiter, took {ping_elapsed:?}"
    );
    let ping_val: Value = serde_json::from_str(&ping_body).expect("valid ping JSON");
    assert_eq!(ping_val["id"], 12);

    let res_start = Instant::now();
    let (res_status, _, _) = post_mcp(
        addr,
        &[("Mcp-Session-Id", session_id)],
        &json!({ "jsonrpc": "2.0", "id": 13, "method": "resources/list" }),
    );
    let res_elapsed = res_start.elapsed();
    assert_eq!(res_status, 200);
    assert!(
        res_elapsed < Duration::from_millis(1500),
        "concurrent resources/list must not block behind 5s parked waiter, took {res_elapsed:?}"
    );

    // Resolve the handoff and confirm prompt wakeup (well before 5s wait) returning status: "resumed".
    let resumed_at = Instant::now();
    resume_handoff();

    let ((wait_status, _, wait_body), completed_at) = waiter.join().expect("join waiter thread");
    let wakeup_latency = completed_at.saturating_duration_since(resumed_at);
    assert_eq!(wait_status, 200);
    let wait_val: Value = serde_json::from_str(&wait_body).expect("valid resumed JSON");
    assert_eq!(wait_val["result"]["structuredContent"]["status"], "resumed");
    assert!(
        wakeup_latency < Duration::from_millis(1000),
        "handoff_status(wait_secs=5) must wake promptly on resume, took {wakeup_latency:?}"
    );
}

#[test]
fn handoff_status_wait_parks_and_wakes_on_sync_orchestrator() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(
        Arc::clone(&orch),
        StreamableHttpConfig::default().with_max_trust_level(TrustLevel::UserDirect),
    )
    .expect("bind loopback HTTP server");
    let addr = handle.local_addr();
    let session_id = initialize_session(addr);

    // Put active tab into WaitingForHuman via untrusted navigation.
    let (status, _, body) = post_mcp(
        addr,
        &[("Mcp-Session-Id", &session_id)],
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "navigate",
                "arguments": { "url": "https://example.org/sync-handoff" }
            }
        }),
    );
    assert_eq!(status, 200);
    let esc_val: Value = serde_json::from_str(&body).expect("escalation JSON");
    assert_eq!(esc_val["result"]["waitingForHuman"], true);

    verify_handoff_status_timeout_concurrent_and_resume(addr, &session_id, None, || {
        let mut guard = orch.lock().expect("lock sync orchestrator");
        guard
            .resume_from_human(Some(ControlMode::AutonomousAgent))
            .expect("resume sync orchestrator");
    });
}

#[test]
fn handoff_status_wait_parks_and_wakes_on_async_orchestrator() {
    let orch = Arc::new(AsyncSharedStateOrchestrator::new(
        AsyncMockWebEngineFactory::new(),
    ));
    let tab_1 = TabId(1);
    let tab_2 = TabId(2);
    orch.register_tab(tab_1, StoragePartitionId("session:tab-1".to_owned()))
        .expect("register tab 1");
    orch.register_tab(tab_2, StoragePartitionId("session:tab-2".to_owned()))
        .expect("register tab 2");
    orch.set_active_tab(tab_1).expect("set active tab 1");

    let host: Arc<dyn OrchestratorHost> = Arc::new(AsyncOrchestratorHost::new(Arc::clone(&orch)));
    let handle = StreamableHttpServer::bind_host(
        host,
        StreamableHttpConfig::default().with_max_trust_level(TrustLevel::UserDirect),
    )
    .expect("bind async loopback HTTP server");
    let addr = handle.local_addr();
    let session_id = initialize_session(addr);

    // Trigger human handoff explicitly on tab 2 while tab 1 stays active to also verify `tab_id`.
    orch.trigger_human_handoff(tab_2, HandoffReason::CaptchaDetected, "Solve CAPTCHA")
        .expect("trigger handoff on tab 2");

    verify_handoff_status_timeout_concurrent_and_resume(addr, &session_id, Some(tab_2), || {
        orch.resume_from_human(tab_2, Some(ControlMode::AutonomousAgent))
            .expect("resume async orchestrator tab 2");
    });
}

#[test]
fn handoff_status_wait_aborts_promptly_on_peer_disconnect_and_shutdown() {
    // Part A: Peer disconnect during wait_secs=25 releases the sole worker slot promptly.
    {
        let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
            MockWebEngine::new(),
            ControlMode::AutonomousAgent,
        )));
        let cfg = StreamableHttpConfig {
            max_concurrent_connections: 1,
            ..StreamableHttpConfig::default()
        };
        let handle = StreamableHttpServer::bind(Arc::clone(&orch), cfg)
            .expect("bind single-slot HTTP server");
        let addr = handle.local_addr();
        let session_id = initialize_session(addr);

        // Trigger WaitingForHuman (retry briefly if the prior single-slot ConnectionGuard
        // is still releasing after sending TCP FIN).
        let mut escalated = false;
        for _ in 0..20 {
            let (status, _, _) = post_mcp(
                addr,
                &[("Mcp-Session-Id", &session_id)],
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "navigate",
                        "arguments": { "url": "https://example.org/disconnect-test" }
                    }
                }),
            );
            if status == 200 {
                escalated = true;
                break;
            }
            assert_eq!(status, 503, "unexpected status during single-slot setup");
            thread::sleep(Duration::from_millis(15));
        }
        assert!(
            escalated,
            "failed to trigger WaitingForHuman on single-slot server"
        );

        // Open raw TCP connection sending handoff_status(wait_secs=25) and confirm it occupies
        // the sole worker slot (retrying if the prior ConnectionGuard was still releasing).
        let payload = handoff_status_request(3, 25, None).to_string();
        let raw_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nMcp-Session-Id: {session_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            addr.port(),
            payload.len()
        );
        let mut parked_stream = None;
        for _ in 0..10 {
            let mut candidate = TcpStream::connect(addr).expect("connect waiter socket");
            candidate
                .write_all(raw_req.as_bytes())
                .expect("write waiter request");
            candidate.flush().expect("flush waiter request");

            let probe_deadline = Instant::now() + Duration::from_millis(300);
            let mut occupied = false;
            while Instant::now() < probe_deadline {
                let (probe_status, _, _) = post_mcp(
                    addr,
                    &[("Mcp-Session-Id", &session_id)],
                    &json!({ "jsonrpc": "2.0", "id": 4, "method": "ping" }),
                );
                if probe_status == 503 {
                    occupied = true;
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
            if occupied {
                parked_stream = Some(candidate);
                break;
            }
            drop(candidate);
            thread::sleep(Duration::from_millis(20));
        }
        let parked_stream =
            parked_stream.expect("single worker slot should be occupied while waiter is parked");

        // Drop the peer socket and assert the worker thread exits well before wait_secs=25.
        drop(parked_stream);
        let closed_at = Instant::now();
        let mut recovered = false;
        while closed_at.elapsed() < Duration::from_millis(2000) {
            let (probe_status, _, _) = post_mcp(
                addr,
                &[("Mcp-Session-Id", &session_id)],
                &json!({ "jsonrpc": "2.0", "id": 5, "method": "ping" }),
            );
            if probe_status == 200 {
                recovered = true;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            recovered,
            "worker thread did not release within 2000ms after peer disconnect"
        );
    }

    // Part B: Server shutdown during wait_secs=25 releases the worker thread promptly.
    {
        let orch = Arc::new(AsyncSharedStateOrchestrator::new(
            AsyncMockWebEngineFactory::new(),
        ));
        let tab_1 = TabId(1);
        orch.register_tab(tab_1, StoragePartitionId("session:shutdown-1".to_owned()))
            .expect("register tab 1");
        orch.set_active_tab(tab_1).expect("set active tab 1");
        orch.trigger_human_handoff(tab_1, HandoffReason::CaptchaDetected, "Shutdown test")
            .expect("trigger handoff");

        let host: Arc<dyn OrchestratorHost> =
            Arc::new(AsyncOrchestratorHost::new(Arc::clone(&orch)));
        let handle = StreamableHttpServer::bind_host(host, StreamableHttpConfig::default())
            .expect("bind shutdown HTTP server");
        let addr = handle.local_addr();
        let session_id = initialize_session(addr);

        let sid_owned = session_id.clone();
        let (sent_tx, sent_rx) = std::sync::mpsc::channel();
        let waiter = thread::spawn(move || {
            let payload = handoff_status_request(6, 25, None).to_string();
            let raw_req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nMcp-Session-Id: {sid_owned}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                addr.port(),
                payload.len()
            );
            let mut stream = TcpStream::connect(addr).expect("connect shutdown waiter");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set read timeout");
            stream
                .write_all(raw_req.as_bytes())
                .expect("write shutdown waiter request");
            stream.flush().expect("flush shutdown waiter request");
            let _ = sent_tx.send(());
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf);
            (buf, Instant::now())
        });

        sent_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("waiter should send request");
        thread::sleep(Duration::from_millis(150));
        let shutdown_at = Instant::now();
        handle.shutdown();

        let (buf, finished_at) = waiter.join().expect("join shutdown waiter");
        let release_elapsed = finished_at.saturating_duration_since(shutdown_at);
        assert!(
            buf.is_empty(),
            "shutdown must abort without dispatching a response, got: {}",
            String::from_utf8_lossy(&buf)
        );
        assert!(
            release_elapsed < Duration::from_millis(2000),
            "worker thread must exit within 2000ms of server shutdown, took {release_elapsed:?}"
        );
    }
}
