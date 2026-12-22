use std::future::Future;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

#[cfg(feature = "cdp-tungstenite")]
use agent_mcp::cdp_server::{WsOpcode, compute_websocket_accept};
use agent_mcp::{
    AsyncCdpBridge, AsyncSharedStateOrchestrator, CdpBridge, CdpCommand, CdpServer,
    CdpServerConfig, CdpServerError, SharedStateOrchestrator,
};
#[cfg(feature = "cdp-tungstenite")]
use agent_mcp::{CDP_PROTOCOL_VERSION, MCP_ERR_HUMAN_APPROVAL_REQUIRED, MCP_ERR_ZERO_TOKEN_SLEEP};
use browser_core::{ControlMode, StoragePartitionId, TabId, TrustLevel};
#[cfg(feature = "cdp-tungstenite")]
use serde_json::Value;
use serde_json::json;
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = Box::pin(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("MockWebEngine future unexpectedly returned Pending"),
    }
}

fn http_get(addr: SocketAddr, path: &str, extra_headers: &[(&str, &str)]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to CDP HTTP server");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set timeout");
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n", addr.port());
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write GET");
    stream.flush().expect("flush GET");

    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("HTTP response");
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16 status");
    (status, body.to_owned())
}

#[cfg(feature = "cdp-tungstenite")]
fn ws_connect(addr: SocketAddr, path: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).expect("connect to CDP WS server");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set WS timeout");
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n",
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
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got: {handshake}"
    );
    let expected_accept = compute_websocket_accept(key);
    assert!(
        handshake.contains(&format!("Sec-WebSocket-Accept: {expected_accept}")),
        "handshake missing RFC 6455 Sec-WebSocket-Accept: {handshake}"
    );
    stream
}

#[cfg(feature = "cdp-tungstenite")]
fn ws_send_masked(stream: &mut TcpStream, opcode: WsOpcode, payload: &[u8]) {
    let mask = [0x12, 0x34, 0x56, 0x78];
    let mut frame = Vec::new();
    frame.push(0x80 | opcode.as_byte());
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
fn ws_read_server_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).expect("read server WS header");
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
    (opcode, payload)
}

#[cfg(feature = "cdp-tungstenite")]
fn ws_cdp_call(stream: &mut TcpStream, cmd: &Value) -> Value {
    let text = cmd.to_string();
    ws_send_masked(stream, WsOpcode::Text, text.as_bytes());
    let (opcode, payload) = ws_read_server_frame(stream);
    assert_eq!(opcode, WsOpcode::Text.as_byte());
    serde_json::from_slice(&payload).expect("valid CDP JSON reply")
}

#[test]
fn cdp_server_rejects_non_loopback_bind_and_disallowed_origin() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let non_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let err = match CdpServer::bind(
        Arc::clone(&orch),
        CdpServerConfig::default().with_bind_addr(non_loopback),
    ) {
        Ok(_) => panic!("non-loopback CDP bind must fail closed"),
        Err(err) => err,
    };
    assert!(matches!(err, CdpServerError::NonLoopbackBindDenied(_)));

    let handle = CdpServer::bind(orch, CdpServerConfig::default()).expect("bind loopback CDP");
    let addr = handle.local_addr();

    let (status, _) = http_get(addr, "/json/version", &[("Origin", "http://evil.example")]);
    assert_eq!(status, 403);
    let (status, _) = http_get(addr, "/json/list", &[("Origin", "http://evil.example")]);
    assert_eq!(status, 403);
}

#[cfg(feature = "cdp-tungstenite")]
#[test]
fn cdp_http_discovery_and_websocket_all_seven_commands_and_safety_gates() {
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

    // 1. /json/version
    let (status, body) = http_get(addr, "/json/version", &[]);
    assert_eq!(status, 200);
    let version: Value = serde_json::from_str(&body).expect("version JSON");
    assert_eq!(version["Protocol-Version"], CDP_PROTOCOL_VERSION);
    assert_eq!(
        version["webSocketDebuggerUrl"],
        format!("ws://{addr}/devtools/browser")
    );

    // 2. /json/list
    let (status, body) = http_get(addr, "/json/list", &[]);
    assert_eq!(status, 200);
    let list: Value = serde_json::from_str(&body).expect("list JSON");
    let targets = list.as_array().expect("targets array");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0]["id"], "1");
    assert_eq!(
        targets[0]["webSocketDebuggerUrl"],
        handle.page_ws_url(TabId(1))
    );

    // 3. Connect WebSocket to /devtools/page/1 and test all 7 CDP commands + Ping/Pong.
    let mut ws = ws_connect(addr, "/devtools/page/1");

    // Ping -> Pong
    ws_send_masked(&mut ws, WsOpcode::Ping, b"ping-check");
    let (opcode, pong) = ws_read_server_frame(&mut ws);
    assert_eq!(opcode, WsOpcode::Pong.as_byte());
    assert_eq!(pong, b"ping-check");

    // Browser.getVersion
    let resp = ws_cdp_call(
        &mut ws,
        &json!({ "id": 1, "method": "Browser.getVersion", "trust": "user_direct" }),
    );
    assert_eq!(resp["id"], 1);
    assert_eq!(resp["result"]["protocolVersion"], CDP_PROTOCOL_VERSION);

    // Target.getTargets
    let resp = ws_cdp_call(
        &mut ws,
        &json!({ "id": 2, "method": "Target.getTargets", "trust": "user_direct" }),
    );
    assert_eq!(resp["id"], 2);
    assert_eq!(resp["result"]["targetInfos"][0]["targetId"], "tab-1");

    // Page.navigate
    let resp = ws_cdp_call(
        &mut ws,
        &json!({
            "id": 3,
            "method": "Page.navigate",
            "params": { "url": "https://example.org/cdp-ws" },
            "trust": "user_direct"
        }),
    );
    assert_eq!(resp["id"], 3);
    assert_eq!(resp["result"]["url"], "https://example.org/cdp-ws");

    // Page.reload
    let resp = ws_cdp_call(
        &mut ws,
        &json!({
            "id": 4,
            "method": "Page.reload",
            "params": { "ignoreCache": true },
            "trust": "user_direct"
        }),
    );
    assert_eq!(resp["id"], 4);
    assert_eq!(resp["result"]["url"], "https://example.org/cdp-ws");

    // Page.captureScreenshot
    let resp = ws_cdp_call(
        &mut ws,
        &json!({
            "id": 5,
            "method": "Page.captureScreenshot",
            "params": { "format": "png" },
            "trust": "user_direct"
        }),
    );
    assert_eq!(resp["id"], 5);
    assert!(
        resp["result"]["data"]
            .as_str()
            .is_some_and(|b64| !b64.is_empty())
    );

    // DOM.getDocument
    let resp = ws_cdp_call(
        &mut ws,
        &json!({ "id": 6, "method": "DOM.getDocument", "trust": "user_direct" }),
    );
    assert_eq!(resp["id"], 6);
    assert_eq!(resp["result"]["root"]["nodeName"], "#document");

    // Runtime.evaluate
    let resp = ws_cdp_call(
        &mut ws,
        &json!({
            "id": 7,
            "method": "Runtime.evaluate",
            "params": { "expression": "1 + 1" },
            "trust": "user_direct"
        }),
    );
    assert_eq!(resp["id"], 7);
    assert!(resp["result"]["result"].is_object());

    // Untrusted Page.navigate (omitted trust defaults fail-closed to UntrustedWebContent)
    // triggers HumanApprovalRequired and activates Zero-Token Sleep.
    let resp = ws_cdp_call(
        &mut ws,
        &json!({
            "id": 8,
            "method": "Page.navigate",
            "params": { "url": "https://example.org/untrusted" }
        }),
    );
    assert_eq!(resp["id"], 8);
    assert_eq!(resp["error"]["code"], MCP_ERR_HUMAN_APPROVAL_REQUIRED);

    // While Zero-Token Sleep is active, subsequent CDP commands fail with MCP_ERR_ZERO_TOKEN_SLEEP.
    let resp = ws_cdp_call(
        &mut ws,
        &json!({ "id": 9, "method": "DOM.getDocument", "trust": "user_direct" }),
    );
    assert_eq!(resp["id"], 9);
    assert_eq!(resp["error"]["code"], MCP_ERR_ZERO_TOKEN_SLEEP);

    // Clean WebSocket Close handshake.
    ws_send_masked(&mut ws, WsOpcode::Close, &1000u16.to_be_bytes());
    let (opcode, _) = ws_read_server_frame(&mut ws);
    assert_eq!(opcode, WsOpcode::Close.as_byte());
}

#[test]
fn sync_and_async_orchestrators_have_full_cdp_seven_command_parity() {
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_initial_mode(ControlMode::AutonomousAgent);
    async_orch
        .register_tab(TabId(1), StoragePartitionId("tab-1".to_owned()))
        .expect("register initial async tab");

    let commands = vec![
        CdpCommand {
            id: 1,
            method: "Browser.getVersion".to_owned(),
            params: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        },
        CdpCommand {
            id: 2,
            method: "Target.getTargets".to_owned(),
            params: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        },
        CdpCommand {
            id: 3,
            method: "Page.navigate".to_owned(),
            params: json!({ "url": "https://example.org/parity" }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
            actor: None,
            correlation_id: None,
        },
        CdpCommand {
            id: 4,
            method: "Page.reload".to_owned(),
            params: json!({ "ignoreCache": false }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
            actor: None,
            correlation_id: None,
        },
        CdpCommand {
            id: 5,
            method: "Page.captureScreenshot".to_owned(),
            params: json!({ "format": "png" }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
            actor: None,
            correlation_id: None,
        },
        CdpCommand {
            id: 6,
            method: "DOM.getDocument".to_owned(),
            params: json!({}),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
            actor: None,
            correlation_id: None,
        },
        CdpCommand {
            id: 7,
            method: "Runtime.evaluate".to_owned(),
            params: json!({ "expression": "document.title" }),
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
            actor: None,
            correlation_id: None,
        },
    ];

    for cmd in commands {
        let sync_res = sync_orch
            .dispatch_cdp(cmd.clone())
            .expect("sync CDP command should succeed");
        let async_res = block_on_ready(async_orch.send_command(cmd.clone()))
            .expect("async CDP command should succeed");
        assert_eq!(sync_res.id, async_res.id);
        assert_eq!(
            sync_res
                .result
                .as_object()
                .map(|m| m.keys().collect::<Vec<_>>()),
            async_res
                .result
                .as_object()
                .map(|m| m.keys().collect::<Vec<_>>()),
            "CDP response keys must match between sync and async for {}",
            cmd.method
        );
    }
}
