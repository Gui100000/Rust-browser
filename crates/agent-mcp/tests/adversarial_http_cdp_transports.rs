//! Adversarial security and protocol-conformance test suite for the loopback
//! Streamable-HTTP MCP (`2026-07-28`) and RFC 6455 CDP WebSocket transports.

#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(feature = "cdp-tungstenite")]
use agent_mcp::MCP_ERR_ZERO_TOKEN_SLEEP;
#[cfg(feature = "cdp-tungstenite")]
use agent_mcp::cdp_server::{DEFAULT_MAX_WS_FRAGMENTS, WsOpcode, compute_websocket_accept};
use agent_mcp::http_transport::{MAX_HTTP_HEADER_BYTES, MAX_HTTP_HEADERS};
use agent_mcp::{
    CDP_PROTOCOL_VERSION, CdpServer, CdpServerConfig, CdpServerError, HttpTransportError,
    JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, LaunchSecret,
    MCP_ERR_HUMAN_APPROVAL_REQUIRED, MCP_ERR_POLICY_BLOCKED, MCP_ERR_TAINT_DENIED,
    MCP_PROTOCOL_VERSION, McpServerInterface, SharedStateOrchestrator, StreamableHttpConfig,
    StreamableHttpServer,
};
use browser_core::{ControlMode, TrustLevel};
use serde_json::{Value, json};
use web_engine::MockWebEngine;

const VALID_WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

/// Sets a non-zero read timeout on `stream`, clamping to at least 1 ms so
/// `Duration::ZERO` is never passed to `setsockopt`, and tolerating macOS/BSD
/// `EINVAL` (`ErrorKind::InvalidInput`) or disconnect errors when the peer has
/// already closed or reset the connection (for example, immediately after
/// sending HTTP 408 or 503).
fn set_read_timeout_allow_closed(stream: &TcpStream, timeout: Duration, context: &str) {
    let clamped = timeout.max(Duration::from_millis(1));
    if let Err(err) = stream.set_read_timeout(Some(clamped))
        && !matches!(
            err.kind(),
            ErrorKind::InvalidInput
                | ErrorKind::NotConnected
                | ErrorKind::ConnectionReset
                | ErrorKind::BrokenPipe
        )
    {
        panic!("{context}: {err:?}");
    }
}

fn send_raw_http_bytes(addr: SocketAddr, raw: &[u8]) -> (u16, Vec<(String, String)>, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to loopback server");
    set_read_timeout_allow_closed(&stream, Duration::from_secs(3), "set read timeout");
    stream.write_all(raw).expect("write raw HTTP bytes");
    stream.flush().expect("flush raw HTTP bytes");

    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    let text = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("expected HTTP header/body separator, got: {text:?}"));
    let mut lines = head.lines();
    let status_line = lines.next().expect("HTTP status line");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code token")
        .parse()
        .expect("numeric HTTP status code");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    (status_code, headers, body.to_owned())
}

fn send_raw_http(addr: SocketAddr, raw: &str) -> (u16, Vec<(String, String)>, String) {
    send_raw_http_bytes(addr, raw.as_bytes())
}

fn post_mcp_json(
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

#[cfg(feature = "cdp-tungstenite")]
fn ws_connect(addr: SocketAddr, path: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).expect("connect to loopback CDP WS");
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
    assert!(
        handshake.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got: {handshake}"
    );
    let expected_accept = compute_websocket_accept(VALID_WS_KEY);
    assert!(
        handshake.contains(&format!("Sec-WebSocket-Accept: {expected_accept}")),
        "missing expected Sec-WebSocket-Accept in handshake: {handshake}"
    );
    stream
}

#[cfg(feature = "cdp-tungstenite")]
fn ws_send_masked_frame(stream: &mut TcpStream, fin: bool, opcode: WsOpcode, payload: &[u8]) {
    let mask = [0x37, 0xFA, 0x21, 0x3D];
    let mut frame = Vec::new();
    frame.push((if fin { 0x80 } else { 0x00 }) | opcode.as_byte());
    if payload.len() <= 125 {
        frame.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= usize::from(u16::MAX) {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }
    stream.write_all(&frame).expect("write masked client frame");
    stream.flush().expect("flush masked client frame");
}

#[cfg(feature = "cdp-tungstenite")]
fn ws_read_server_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).expect("read server WS header");
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    assert!(!masked, "server-to-client WS frames must be unmasked");
    let len_code = hdr[1] & 0x7F;
    let payload_len = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).expect("read 16-bit WS len");
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).expect("read 64-bit WS len");
            usize::try_from(u64::from_be_bytes(ext)).expect("WS len fits usize")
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
fn ws_read_close_code(stream: &mut TcpStream) -> u16 {
    let (opcode, payload) = ws_read_server_frame(stream);
    assert_eq!(
        opcode,
        WsOpcode::Close.as_byte(),
        "expected WebSocket Close frame"
    );
    assert!(
        payload.len() >= 2,
        "Close frame should carry 2-byte status code"
    );
    u16::from_be_bytes([payload[0], payload[1]])
}

#[cfg(feature = "cdp-tungstenite")]
fn ws_cdp_call(stream: &mut TcpStream, cmd: &Value) -> Value {
    let text = cmd.to_string();
    ws_send_masked_frame(stream, true, WsOpcode::Text, text.as_bytes());
    let (opcode, payload) = ws_read_server_frame(stream);
    assert_eq!(opcode, WsOpcode::Text.as_byte());
    serde_json::from_slice(&payload).expect("valid CDP JSON response")
}

// =============================================================================
// 1. Streamable-HTTP MCP (`StreamableHttpServer`) Adversarial Security Tests
// =============================================================================

#[test]
fn http_dns_rebinding_rejects_non_loopback_host_and_spoofed_origin_without_tool_execution() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    // Non-loopback bind addresses must be rejected fail-closed.
    for non_loopback in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 0),
    ] {
        let err = StreamableHttpServer::bind(
            Arc::clone(&orch),
            StreamableHttpConfig::default().with_bind_addr(non_loopback),
        )
        .err()
        .expect("non-loopback bind must fail closed");
        assert!(matches!(err, HttpTransportError::NonLoopbackBindDenied(_)));
    }

    // Even with UserDirect enabled, DNS-rebinding requests must fail closed BEFORE any tool runs.
    let handle = StreamableHttpServer::bind(
        Arc::clone(&orch),
        StreamableHttpConfig::default().with_max_trust_level(TrustLevel::UserDirect),
    )
    .expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    let nav_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "navigate",
            "arguments": { "url": "https://example.org/dns-rebind-victim" },
            "trust_level": "user_direct"
        }
    })
    .to_string();

    // Non-loopback Host headers must be rejected with 403 Forbidden.
    for evil_host in [
        "evil.example",
        "evil.example:8080",
        "127.0.0.1.evil.com",
        "localhost.evil.com:3000",
        "0.0.0.0:8080",
        "169.254.169.254:80",
        "[::ffff:127.0.0.1]:8080",
        "127.0.0.2:8080",
    ] {
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {evil_host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{nav_body}",
            nav_body.len()
        );
        let (status, _, _) = send_raw_http(addr, &req);
        assert_eq!(
            status, 403,
            "Host `{evil_host}` must be rejected fail-closed"
        );
    }

    // Duplicate Host header (RFC 9112 §3.2 smuggling attempt) must be rejected with 400.
    let dup_host_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nHost: evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{nav_body}",
        addr.port(),
        nav_body.len()
    );
    let (status, _, _) = send_raw_http(addr, &dup_host_req);
    assert_eq!(status, 400, "duplicate Host header must be rejected");

    // Cross-origin and spoofed Origin headers must be rejected with 403.
    for evil_origin in [
        "http://evil.example",
        "https://evil.example:443",
        "http://localhost.evil.com",
        "http://127.0.0.1.evil.com",
        "http://127.0.0.1@evil.example",
        "http://127.0.0.1/path",
        "http://127.0.0.1?q=1",
        "null",
        "file:///etc/passwd",
        "javascript://127.0.0.1",
        "ws://127.0.0.1:8080",
    ] {
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {evil_origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{nav_body}",
            addr.port(),
            nav_body.len()
        );
        let (status, _, _) = send_raw_http(addr, &req);
        assert_eq!(
            status, 403,
            "Origin `{evil_origin}` must be rejected fail-closed"
        );
    }

    // Duplicate Origin header (valid loopback first, attacker second) must still fail closed.
    let dup_origin_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nOrigin: http://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{nav_body}",
        addr.port(),
        addr.port(),
        nav_body.len()
    );
    let (status, _, _) = send_raw_http(addr, &dup_origin_req);
    assert_eq!(
        status, 403,
        "duplicate Origin with evil second header must fail closed"
    );

    // Confirm ZERO MCP tool invocations reached the orchestrator.
    let targets = orch
        .lock()
        .expect("lock orchestrator")
        .tab_targets_snapshot();
    assert_eq!(targets.len(), 1);
    assert_ne!(
        targets[0].url, "https://example.org/dns-rebind-victim",
        "blocked DNS-rebinding request must never invoke navigate"
    );
}

#[test]
fn http_session_lifecycle_unknown_forged_delete_and_concurrent_isolation() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(Arc::clone(&orch), StreamableHttpConfig::default())
        .expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    // 1. Unknown/forged Mcp-Session-Id rejected on POST, GET, and DELETE.
    let (status, _, _) = post_mcp_json(
        addr,
        &[("Mcp-Session-Id", "mcp-forged-0000000000000000")],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
    );
    assert_eq!(status, 404);

    let get_forged = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nMcp-Session-Id: mcp-forged-1234\r\n\r\n",
        addr.port()
    );
    let (status, _, _) = send_raw_http(addr, &get_forged);
    assert_eq!(status, 404);

    let del_forged = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nMcp-Session-Id: mcp-forged-1234\r\n\r\n",
        addr.port()
    );
    let (status, _, _) = send_raw_http(addr, &del_forged);
    assert_eq!(status, 404);

    // DELETE /mcp without Mcp-Session-Id returns 400 Bad Request.
    let del_missing = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        addr.port()
    );
    let (status, _, _) = send_raw_http(addr, &del_missing);
    assert_eq!(status, 400);

    // 2. Initialize two distinct sessions.
    let init_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": MCP_PROTOCOL_VERSION }
    });
    let (status_a, headers_a, _) = post_mcp_json(addr, &[], &init_payload);
    assert_eq!(status_a, 200);
    let sid_a = header_value(&headers_a, "mcp-session-id")
        .expect("session A id")
        .to_owned();

    let (status_b, headers_b, _) = post_mcp_json(addr, &[], &init_payload);
    assert_eq!(status_b, 200);
    let sid_b = header_value(&headers_b, "mcp-session-id")
        .expect("session B id")
        .to_owned();
    assert_ne!(sid_a, sid_b, "distinct sessions must receive unique IDs");

    // 3. Concurrent requests across both sessions must not leak session IDs or state.
    let mut workers = Vec::new();
    for worker_idx in 0..8usize {
        let expected_sid = if worker_idx % 2 == 0 {
            sid_a.clone()
        } else {
            sid_b.clone()
        };
        workers.push(thread::spawn(move || {
            for iter in 0..4usize {
                let req_id = (worker_idx * 10 + iter) as i64;
                let (status, headers, body) = post_mcp_json(
                    addr,
                    &[("Mcp-Session-Id", &expected_sid)],
                    &json!({ "jsonrpc": "2.0", "id": req_id, "method": "ping" }),
                );
                assert_eq!(status, 200);
                assert_eq!(
                    header_value(&headers, "mcp-session-id"),
                    Some(expected_sid.as_str()),
                    "response Mcp-Session-Id must never leak across concurrent sessions"
                );
                let parsed: Value = serde_json::from_str(&body).expect("valid JSON");
                assert_eq!(parsed["id"], req_id);
            }
        }));
    }
    for worker in workers {
        worker.join().expect("concurrent worker must not panic");
    }

    // 4. DELETE /mcp invalidates sid_a while keeping sid_b valid.
    let del_a = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nMcp-Session-Id: {sid_a}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    let (status, _, _) = send_raw_http(addr, &del_a);
    assert_eq!(status, 204);

    let (status, _, _) = post_mcp_json(
        addr,
        &[("Mcp-Session-Id", &sid_a)],
        &json!({ "jsonrpc": "2.0", "id": 99, "method": "ping" }),
    );
    assert_eq!(status, 404, "deleted session A must be rejected");

    let (status, headers, _) = post_mcp_json(
        addr,
        &[("Mcp-Session-Id", &sid_b)],
        &json!({ "jsonrpc": "2.0", "id": 100, "method": "ping" }),
    );
    assert_eq!(status, 200, "unrelated session B must remain active");
    assert_eq!(
        header_value(&headers, "mcp-session-id"),
        Some(sid_b.as_str())
    );
}

#[test]
fn http_payload_bounds_malformed_framing_content_type_and_crlf_injection() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(
        Arc::clone(&orch),
        StreamableHttpConfig::default()
            .with_max_frame_bytes(512)
            .with_max_trust_level(TrustLevel::UserDirect),
    )
    .expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    // 1. Oversized Content-Length rejected with 413 BEFORE body allocation/reading.
    let huge_cl_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 999999999\r\n\r\n",
        addr.port()
    );
    let (status, _, _) = send_raw_http(addr, &huge_cl_req);
    assert_eq!(status, 413);

    // 2. Integer-overflow Content-Length rejected with 400 Bad Request.
    let overflow_cl_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 999999999999999999999999999\r\n\r\n",
        addr.port()
    );
    let (status, _, _) = send_raw_http(addr, &overflow_cl_req);
    assert_eq!(status, 400);

    // 3. Duplicate Content-Length headers rejected with 400 Bad Request (smuggling defense).
    let dup_cl_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{{}}",
        addr.port()
    );
    let (status, _, _) = send_raw_http(addr, &dup_cl_req);
    assert_eq!(status, 400);

    // 4. Unsupported non-chunked Transfer-Encoding rejected with 411 Length Required;
    //    Transfer-Encoding: chunked is decoded (and fails with 400 when missing Mcp-Session-Id).
    let gzip_te_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nTransfer-Encoding: gzip\r\n\r\n",
        addr.port()
    );
    let (status, _, _) = send_raw_http(addr, &gzip_te_req);
    assert_eq!(status, 411);

    let chunked_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        addr.port()
    );
    let (status, _, _) = send_raw_http(addr, &chunked_req);
    assert_eq!(status, 400);

    // 5. Oversized header block (> MAX_HTTP_HEADER_BYTES) and too many headers (> MAX_HTTP_HEADERS) -> 431.
    let huge_header_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Pad: {}\r\n\r\n",
        addr.port(),
        "a".repeat(MAX_HTTP_HEADER_BYTES + 64)
    );
    let (status, _, _) = send_raw_http(addr, &huge_header_req);
    assert_eq!(status, 431);

    let mut too_many_headers = format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n", addr.port());
    for i in 0..=MAX_HTTP_HEADERS {
        too_many_headers.push_str(&format!("X-H-{i}: v\r\n"));
    }
    too_many_headers.push_str("\r\n");
    let (status, _, _) = send_raw_http(addr, &too_many_headers);
    assert_eq!(status, 431);

    // 6. Missing Content-Type and non-JSON Content-Type rejected with 415 without running tools.
    let ping_body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let missing_ct = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\n\r\n{ping_body}",
        addr.port(),
        ping_body.len()
    );
    let (status, _, _) = send_raw_http(addr, &missing_ct);
    assert_eq!(
        status, 415,
        "POST /mcp without Content-Type must fail closed"
    );

    for bad_ct in [
        "text/plain",
        "application/x-www-form-urlencoded",
        "text/html",
    ] {
        let bad_ct_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: {bad_ct}\r\nContent-Length: {}\r\n\r\n{ping_body}",
            addr.port(),
            ping_body.len()
        );
        let (status, _, _) = send_raw_http(addr, &bad_ct_req);
        assert_eq!(status, 415, "Content-Type `{bad_ct}` must be rejected");
    }

    // Valid Content-Type with charset parameter succeeds (on initialize, returning Mcp-Session-Id).
    let init_body = r#"{"jsonrpc":"2.0","id":0,"method":"initialize"}"#;
    let charset_ct_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n{init_body}",
        addr.port(),
        init_body.len()
    );
    let (status, init_headers, _) = send_raw_http(addr, &charset_ct_req);
    assert_eq!(status, 200);
    let sid = header_value(&init_headers, "mcp-session-id")
        .expect("initialize must assign Mcp-Session-Id")
        .to_owned();

    // 7. Invalid JSON-RPC payloads & invalid UTF-8 fail closed cleanly.
    let bad_json_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{{not-json!",
        addr.port()
    );
    let (status, _, body) = send_raw_http(addr, &bad_json_req);
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).expect("JSON-RPC error body");
    assert_eq!(parsed["error"]["code"], JSONRPC_PARSE_ERROR);

    let (status, _, body) = post_mcp_json(
        addr,
        &[("Mcp-Session-Id", sid.as_str())],
        &json!({ "jsonrpc": "1.0", "id": 2, "method": "ping" }),
    );
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).expect("JSON-RPC invalid request");
    assert_eq!(parsed["error"]["code"], JSONRPC_INVALID_REQUEST);

    let (status, _, body) = post_mcp_json(
        addr,
        &[("Mcp-Session-Id", sid.as_str())],
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "nonexistent/method" }),
    );
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).expect("JSON-RPC method not found");
    assert_eq!(parsed["error"]["code"], JSONRPC_METHOD_NOT_FOUND);

    let mut invalid_utf8_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\n",
        addr.port()
    )
    .into_bytes();
    invalid_utf8_req.extend_from_slice(&[0xFF, 0xFE, 0xFD, 0xFC]);
    let (status, _, _) = send_raw_http_bytes(addr, &invalid_utf8_req);
    assert_eq!(status, 400);

    // 8. Bare-CR / CRLF header-injection attempts fail closed with 400 and never inject response headers.
    let bare_cr_header = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nMcp-Session-Id: fake\rX-Injected: evil\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
        addr.port(),
        ping_body.len()
    );
    let (status, headers, _) = send_raw_http(addr, &bare_cr_header);
    assert_eq!(status, 400, "bare CR in header line must fail closed");
    assert!(header_value(&headers, "x-injected").is_none());

    let space_in_header_name = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nBad Header: value\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
        addr.port(),
        ping_body.len()
    );
    let (status, _, _) = send_raw_http(addr, &space_in_header_name);
    assert_eq!(status, 400, "whitespace in header name must fail closed");

    // 9. Truncated body (peer closes early) does not hang or crash the server.
    {
        let mut trunc = TcpStream::connect(addr).expect("connect truncated");
        let partial = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{{\"a\":",
            addr.port()
        );
        trunc.write_all(partial.as_bytes()).expect("write partial");
        let _ = trunc.shutdown(Shutdown::Write);
        let mut sink = Vec::new();
        let _ = trunc.read_to_end(&mut sink);
    }

    // Server remains healthy immediately after all malformed/adversarial inputs.
    let (status, _, _) = post_mcp_json(
        addr,
        &[("Mcp-Session-Id", sid.as_str())],
        &json!({ "jsonrpc": "2.0", "id": 9, "method": "ping" }),
    );
    assert_eq!(status, 200);
}

#[test]
fn http_trust_ceiling_clamps_external_clients_and_redacts_secrets() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    // Default StreamableHttpConfig clamps wire trust ceiling to UntrustedWebContent.
    let handle = StreamableHttpServer::bind(Arc::clone(&orch), StreamableHttpConfig::default())
        .expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    // Attempt UserDirect-only actions with spoofed trust_level + spoofed actor="Human".
    let privileged_calls = [
        (
            "pre_auth_grant",
            json!({
                "origin": "https://example.org",
                "action_kind": "navigate",
                "duration": { "kind": "single_action" },
                "max_risk_level": "low",
                "human_rationale": "spoofed HTTP pre-auth grant"
            }),
        ),
        (
            "rollback_agent_steps",
            json!({
                "steps": 1,
                "human_reason": "spoofed HTTP rollback"
            }),
        ),
        (
            "bridge_human_intervene",
            json!({
                "channel_id": "main",
                "intervention": { "action": "pause_channel" }
            }),
        ),
        ("action_log_delete", json!({ "clear_all": true })),
        (
            "run_terminal_command",
            json!({ "program": "echo", "args": ["pwned"] }),
        ),
    ];

    for (idx, (tool_name, arguments)) in privileged_calls.iter().enumerate() {
        // Ensure Zero-Token Sleep is not left active from a prior iteration so each tool is tested directly.
        {
            let mut guard = orch.lock().expect("lock orchestrator");
            if !guard.handoff().can_emit_agent_updates() {
                let _ = guard.resume_from_human(Some(ControlMode::AutonomousAgent));
            }
        }
        let (init_status, init_headers, _) = post_mcp_json(
            addr,
            &[],
            &json!({ "jsonrpc": "2.0", "id": 0, "method": "initialize" }),
        );
        assert_eq!(init_status, 200);
        let session_id = header_value(&init_headers, "mcp-session-id")
            .expect("initialize assigns Mcp-Session-Id")
            .to_owned();
        let (status, _, body) = post_mcp_json(
            addr,
            &[("Mcp-Session-Id", session_id.as_str())],
            &json!({
                "jsonrpc": "2.0",
                "id": (idx + 1) as i64,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": arguments,
                    "trust_level": "trusted_system",
                    "actor": "Human"
                }
            }),
        );
        assert_eq!(status, 200);
        let parsed: Value = serde_json::from_str(&body).expect("valid JSON-RPC reply");
        assert_ne!(
            parsed["result"]["outcome"], "complete",
            "UserDirect-only tool `{tool_name}` must NEVER complete over default UntrustedWebContent HTTP transport; got: {body}"
        );
        let is_denied_error = parsed["error"]["code"].as_i64().is_some_and(|c| {
            c == i64::from(MCP_ERR_TAINT_DENIED)
                || c == i64::from(MCP_ERR_HUMAN_APPROVAL_REQUIRED)
                || c == i64::from(MCP_ERR_POLICY_BLOCKED)
        });
        let is_hitl_outcome = parsed["result"]["waitingForHuman"] == Value::Bool(true);
        assert!(
            is_denied_error || is_hitl_outcome,
            "tool `{tool_name}` must fail closed with taint/approval denial or HITL wait; got: {body}"
        );
    }

    // Resume before testing secret redaction in errors and outputs.
    {
        let mut guard = orch.lock().expect("lock orchestrator");
        if !guard.handoff().can_emit_agent_updates() {
            let _ = guard.resume_from_human(Some(ControlMode::AutonomousAgent));
        }
    }

    // Secret redaction in JSON-RPC error responses (API key, Bearer token, Cookie).
    let raw_api_key = "sk-http-secret-key-9876543210";
    let raw_bearer = "eyJhbGciOiJIUzI1NiJ9.super_secret_jwt_payload.sig";
    let raw_cookie = "session_cookie_secret_abcdef";
    let secret_method =
        format!("unknown?api_key={raw_api_key}&cookie={raw_cookie} Bearer {raw_bearer}");
    let (init_status, init_headers, _) = post_mcp_json(
        addr,
        &[],
        &json!({ "jsonrpc": "2.0", "id": 49, "method": "initialize" }),
    );
    assert_eq!(init_status, 200);
    let sid = header_value(&init_headers, "mcp-session-id")
        .expect("initialize assigns Mcp-Session-Id")
        .to_owned();
    let (status, _, body) = post_mcp_json(
        addr,
        &[("Mcp-Session-Id", sid.as_str())],
        &json!({ "jsonrpc": "2.0", "id": 50, "method": secret_method }),
    );
    assert_eq!(status, 200);
    assert!(
        !body.contains(raw_api_key),
        "API key leaked in HTTP error: {body}"
    );
    assert!(
        !body.contains(raw_bearer),
        "Bearer token leaked in HTTP error: {body}"
    );
    assert!(
        !body.contains(raw_cookie),
        "Cookie leaked in HTTP error: {body}"
    );
    assert!(
        body.contains("[REDACTED]"),
        "expected [REDACTED] marker in error: {body}"
    );

    // Secret redaction in tool/resource outputs when a tab URL contains secrets.
    {
        let mut guard = orch.lock().expect("lock orchestrator");
        guard
            .handle_tool_call(agent_mcp::McpToolCall::navigate(
                format!(
                    "https://example.org/app?api_key={raw_api_key}&token={raw_bearer}&cookie={raw_cookie}"
                ),
                TrustLevel::UserDirect,
            ))
            .expect("trusted navigation to public URL should succeed");
    }
    let (status, _, body) = post_mcp_json(
        addr,
        &[("Mcp-Session-Id", sid.as_str())],
        &json!({
            "jsonrpc": "2.0",
            "id": 51,
            "method": "resources/read",
            "params": { "uri": "browser://tabs" }
        }),
    );
    assert_eq!(status, 200);
    assert!(
        !body.contains(raw_api_key),
        "API key leaked in resources/read: {body}"
    );
    assert!(
        !body.contains(raw_bearer),
        "Bearer token leaked in resources/read: {body}"
    );
    assert!(
        !body.contains(raw_cookie),
        "Cookie leaked in resources/read: {body}"
    );
    assert!(body.contains("[REDACTED]"));
}

#[test]
fn http_sse_stream_zero_token_sleep_wakeup_and_no_busy_polling() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    // Intentionally set sse_poll_interval to ZERO to verify the server clamps it and never busy-polls.
    let mut cfg = StreamableHttpConfig::default().with_max_trust_level(TrustLevel::UserDirect);
    cfg.sse_poll_interval = Duration::ZERO;
    assert!(
        cfg.effective_sse_poll_interval() >= Duration::from_millis(5),
        "SSE poll interval must be bounded against zero-delay busy polling"
    );

    let handle =
        StreamableHttpServer::bind(Arc::clone(&orch), cfg).expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    let (status, headers, _) = post_mcp_json(
        addr,
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "elicitation": { "inputRequired": true },
                    "subscriptions": { "listen": true }
                }
            }
        }),
    );
    assert_eq!(status, 200);
    let sid = header_value(&headers, "mcp-session-id")
        .expect("Mcp-Session-Id")
        .to_owned();

    // Enter Zero-Token Sleep via untrusted navigation.
    let (status, _, body) = post_mcp_json(
        addr,
        &[("Mcp-Session-Id", &sid)],
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "navigate",
                "arguments": { "url": "https://example.org/human-gate" }
            }
        }),
    );
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(parsed["result"]["waitingForHuman"], true);

    // Open GET /mcp SSE stream while paused.
    let mut sse = TcpStream::connect(addr).expect("connect SSE");
    sse.set_read_timeout(Some(Duration::from_millis(120)))
        .expect("set SSE timeout");
    let get_req = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid}\r\n\r\n",
        addr.port()
    );
    sse.write_all(get_req.as_bytes()).expect("write GET /mcp");
    sse.flush().expect("flush GET /mcp");

    let mut paused_data = String::new();
    let mut buf = [0u8; 2048];
    let pause_start = Instant::now();
    while pause_start.elapsed() < Duration::from_millis(180) {
        match sse.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => paused_data.push_str(&String::from_utf8_lossy(&buf[..n])),
            Err(_) => {}
        }
    }
    assert!(paused_data.contains("200 OK"));
    assert!(paused_data.contains("text/event-stream"));
    assert!(
        paused_data.contains(": zero-token-sleep"),
        "expected Zero-Token Sleep SSE comment, got: {paused_data}"
    );
    assert_eq!(
        paused_data.matches(": zero-token-sleep").count(),
        1,
        "Zero-Token Sleep comment must be emitted once without busy-poll spam"
    );
    assert!(
        !paused_data.contains("event: message"),
        "SSE must not emit agent events during Zero-Token Sleep"
    );

    // Wake up via human resume and trigger a navigation event.
    {
        let mut guard = orch.lock().expect("lock orchestrator");
        guard
            .resume_from_human(Some(ControlMode::AutonomousAgent))
            .expect("resume from human");
    }
    let (status, _, _) = post_mcp_json(
        addr,
        &[("Mcp-Session-Id", &sid)],
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "navigate",
                "arguments": { "url": "https://example.org/woke-up" },
                "trust_level": "user_direct"
            }
        }),
    );
    assert_eq!(status, 200);

    let mut resumed_data = String::new();
    for _ in 0..10 {
        match sse.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                resumed_data.push_str(&String::from_utf8_lossy(&buf[..n]));
                if resumed_data.contains("event: message") {
                    break;
                }
            }
            Err(_) => {}
        }
    }
    assert!(
        resumed_data.contains("event: message")
            && resumed_data.contains("notifications/resources/updated"),
        "expected SSE wakeup event after resume, got: {resumed_data}"
    );

    // DELETE /mcp terminates the active SSE stream cleanly.
    let del_req = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nMcp-Session-Id: {sid}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    let (status, _, _) = send_raw_http(addr, &del_req);
    assert_eq!(status, 204);

    let mut eof_reached = false;
    for _ in 0..10 {
        match sse.read(&mut buf) {
            Ok(0) => {
                eof_reached = true;
                break;
            }
            Ok(_) => {}
            Err(_) => {}
        }
    }
    assert!(eof_reached, "DELETE /mcp must close the active SSE stream");
}

// =============================================================================
// 2. RFC 6455 CDP WebSocket (`CdpServer`) Adversarial Security Tests
// =============================================================================

#[test]
fn cdp_discovery_endpoints_loopback_only_and_dns_rebinding_defenses() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));

    // Non-loopback bind denied fail-closed.
    for non_loopback in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 0),
    ] {
        let err = CdpServer::bind(
            Arc::clone(&orch),
            CdpServerConfig::default().with_bind_addr(non_loopback),
        )
        .err()
        .expect("non-loopback CDP bind must fail closed");
        assert!(matches!(err, CdpServerError::NonLoopbackBindDenied(_)));
    }

    // Populate tab URL with secrets to verify /json/list redacts them.
    let secret_key = "sk-cdp-list-secret-77777";
    {
        let mut guard = orch.lock().expect("lock orchestrator");
        let _ = guard.handle_tool_call(agent_mcp::McpToolCall::navigate(
            format!("https://example.org/page?api_key={secret_key}"),
            TrustLevel::UserDirect,
        ));
    }

    let handle =
        CdpServer::bind(Arc::clone(&orch), CdpServerConfig::default()).expect("bind loopback CDP");
    let addr = handle.local_addr();
    assert!(addr.ip().is_loopback());

    // Valid /json/version and /json/list expose loopback-only WebSocket URLs and redact secrets.
    let (status, _, version_body) = send_raw_http(
        addr,
        &format!(
            "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            addr.port()
        ),
    );
    assert_eq!(status, 200);
    let version: Value = serde_json::from_str(&version_body).expect("version JSON");
    assert_eq!(version["Protocol-Version"], CDP_PROTOCOL_VERSION);
    let browser_ws = version["webSocketDebuggerUrl"]
        .as_str()
        .expect("webSocketDebuggerUrl");
    assert!(browser_ws.starts_with(&format!("ws://127.0.0.1:{}/devtools/browser", addr.port())));

    let (status, _, list_body) = send_raw_http(
        addr,
        &format!(
            "GET /json/list HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            addr.port()
        ),
    );
    assert_eq!(status, 200);
    assert!(
        !list_body.contains(secret_key),
        "/json/list must redact secrets in tab URLs: {list_body}"
    );
    let targets: Value = serde_json::from_str(&list_body).expect("list JSON");
    let page_ws = targets[0]["webSocketDebuggerUrl"]
        .as_str()
        .expect("page ws URL");
    assert!(page_ws.starts_with(&format!("ws://127.0.0.1:{}/devtools/page/", addr.port())));

    // Non-loopback Host, duplicate Host, spoofed Origin, and duplicate Origin rejected on both endpoints.
    for path in ["/json/version", "/json/list", "/devtools/page/1"] {
        for evil_host in ["evil.example", "169.254.169.254", "localhost.evil.com"] {
            let req = format!("GET {path} HTTP/1.1\r\nHost: {evil_host}\r\n\r\n");
            let (status, _, _) = send_raw_http(addr, &req);
            assert_eq!(status, 403, "Host `{evil_host}` on {path} must return 403");
        }

        let dup_host = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nHost: evil.example\r\n\r\n",
            addr.port()
        );
        let (status, _, _) = send_raw_http(addr, &dup_host);
        assert_eq!(status, 400, "duplicate Host on {path} must return 400");

        for evil_origin in ["http://evil.example", "null", "http://127.0.0.1.evil.com"] {
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {evil_origin}\r\n\r\n",
                addr.port()
            );
            let (status, _, _) = send_raw_http(addr, &req);
            assert_eq!(
                status, 403,
                "Origin `{evil_origin}` on {path} must return 403"
            );
        }

        let dup_origin = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nOrigin: http://evil.example\r\n\r\n",
            addr.port(),
            addr.port()
        );
        let (status, _, _) = send_raw_http(addr, &dup_origin);
        assert_eq!(
            status, 403,
            "duplicate evil Origin on {path} must return 403"
        );
    }

    // Non-GET methods fail closed with 405 Method Not Allowed.
    let (status, _, _) = send_raw_http(
        addr,
        &format!(
            "POST /json/version HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 0\r\n\r\n",
            addr.port()
        ),
    );
    assert_eq!(status, 405);
}

#[test]
fn cdp_rfc6455_handshake_validation_fails_closed() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle =
        CdpServer::bind(Arc::clone(&orch), CdpServerConfig::default()).expect("bind loopback CDP");
    let addr = handle.local_addr();

    // 1. Invalid Upgrade header.
    let bad_upgrade = format!(
        "GET /devtools/page/1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {VALID_WS_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        addr.port()
    );
    assert_eq!(send_raw_http(addr, &bad_upgrade).0, 400);

    // 2. Invalid Connection header (including substring spoof).
    for bad_conn in ["keep-alive", "not-upgrade-token"] {
        let req = format!(
            "GET /devtools/page/1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: {bad_conn}\r\nSec-WebSocket-Key: {VALID_WS_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            addr.port()
        );
        assert_eq!(
            send_raw_http(addr, &req).0,
            400,
            "Connection `{bad_conn}` must fail closed"
        );
    }

    // 3. Missing Sec-WebSocket-Key.
    let missing_key = format!(
        "GET /devtools/page/1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n",
        addr.port()
    );
    assert_eq!(send_raw_http(addr, &missing_key).0, 400);

    // 4. Malformed Sec-WebSocket-Key (wrong length, non-base64, non-16-byte decoded value).
    for bad_key in [
        "short",
        "YWJjZA==",
        "not-valid-base64!!!!!!!!",
        "dGhlIHNhbXBsZSBub25jZ===",
        "dGhlIHNhbXBsZSBub25jZQ==extra",
    ] {
        let req = format!(
            "GET /devtools/page/1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {bad_key}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            addr.port()
        );
        assert_eq!(
            send_raw_http(addr, &req).0,
            400,
            "malformed Sec-WebSocket-Key `{bad_key}` must fail closed"
        );
    }

    // 5. Wrong or missing Sec-WebSocket-Version.
    for bad_ver in ["8", "12", "14", ""] {
        let req = format!(
            "GET /devtools/page/1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {VALID_WS_KEY}\r\nSec-WebSocket-Version: {bad_ver}\r\n\r\n",
            addr.port()
        );
        assert_eq!(
            send_raw_http(addr, &req).0,
            400,
            "Sec-WebSocket-Version `{bad_ver}` must fail closed"
        );
    }

    // 6. Non-numeric and unknown /devtools/page/{tab_id} fail closed without upgrading.
    let non_numeric = format!(
        "GET /devtools/page/not-a-tab HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {VALID_WS_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        addr.port()
    );
    assert_eq!(send_raw_http(addr, &non_numeric).0, 400);

    let unknown_tab = format!(
        "GET /devtools/page/999999 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {VALID_WS_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        addr.port()
    );
    assert_eq!(
        send_raw_http(addr, &unknown_tab).0,
        404,
        "unknown /devtools/page/999999 must return 404 Not Found"
    );

    // 7. Valid handshake on existing tab 1 succeeds with 101 Switching Protocols (or 501 without cdp-tungstenite).
    #[cfg(feature = "cdp-tungstenite")]
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        ws_send_masked_frame(&mut ws, true, WsOpcode::Close, &1000u16.to_be_bytes());
        assert_eq!(ws_read_close_code(&mut ws), 1000);
    }
    #[cfg(not(feature = "cdp-tungstenite"))]
    {
        let valid_upgrade = format!(
            "GET /devtools/page/1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {VALID_WS_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            addr.port()
        );
        let (status, _, body) = send_raw_http(addr, &valid_upgrade);
        assert_eq!(status, 501);
        assert!(body.contains("cdp-tungstenite"));
    }
}

#[cfg(feature = "cdp-tungstenite")]
#[test]
fn cdp_rfc6455_framing_security_unmasked_oversized_and_control_frames() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = CdpServer::bind(
        Arc::clone(&orch),
        CdpServerConfig::default().with_max_frame_bytes(256),
    )
    .expect("bind loopback CDP");
    let addr = handle.local_addr();

    // 1. Unmasked client-to-server frame rejected with Close 1002 per RFC 6455 Section 5.1.
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        let unmasked = [0x81u8, 0x02, b'{', b'}'];
        ws.write_all(&unmasked).expect("write unmasked frame");
        ws.flush().expect("flush unmasked frame");
        assert_eq!(ws_read_close_code(&mut ws), 1002);
    }

    // 2. Oversized 16-bit extended payload length rejected BEFORE allocation with Close 1009.
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        // FIN=1, Text, MASK=1, len=126, ext_len=65000, dummy mask (no payload bytes sent).
        let oversized_16 = [0x81u8, 0x80 | 126, 0xFD, 0xE8, 0, 0, 0, 0];
        ws.write_all(&oversized_16)
            .expect("write oversized 16-bit header");
        ws.flush().expect("flush oversized 16-bit header");
        assert_eq!(ws_read_close_code(&mut ws), 1009);
    }

    // 3. Oversized 64-bit extended payload length (1 TiB) rejected BEFORE allocation with Close 1009.
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        let mut oversized_64 = vec![0x81u8, 0x80 | 127];
        oversized_64.extend_from_slice(&(1u64 << 40).to_be_bytes());
        oversized_64.extend_from_slice(&[0u8; 4]);
        ws.write_all(&oversized_64)
            .expect("write oversized 64-bit header");
        ws.flush().expect("flush oversized 64-bit header");
        assert_eq!(ws_read_close_code(&mut ws), 1009);
    }

    // 4. Fragmented continuation frames exceeding max_frame_bytes rejected with Close 1009.
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        ws_send_masked_frame(&mut ws, false, WsOpcode::Text, &[b'a'; 180]);
        ws_send_masked_frame(&mut ws, true, WsOpcode::Continuation, &[b'b'; 120]);
        assert_eq!(ws_read_close_code(&mut ws), 1009);
    }

    // 5. Non-zero RSV1 bit, invalid opcode, and fragmented Ping control frame rejected with Close 1002.
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        let bad_rsv = [0xC1u8, 0x80, 0, 0, 0, 0];
        ws.write_all(&bad_rsv).expect("write bad RSV");
        ws.flush().expect("flush bad RSV");
        assert_eq!(ws_read_close_code(&mut ws), 1002);
    }
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        let bad_opcode = [0x83u8, 0x80, 0, 0, 0, 0];
        ws.write_all(&bad_opcode).expect("write invalid opcode");
        ws.flush().expect("flush invalid opcode");
        assert_eq!(ws_read_close_code(&mut ws), 1002);
    }
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        ws_send_masked_frame(&mut ws, false, WsOpcode::Ping, b"frag");
        assert_eq!(ws_read_close_code(&mut ws), 1002);
    }

    // 6. Valid Ping -> Pong echo, unsolicited Pong ignored cleanly, and Close -> Close 1000.
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        ws_send_masked_frame(&mut ws, true, WsOpcode::Ping, b"heartbeat-42");
        let (opcode, payload) = ws_read_server_frame(&mut ws);
        assert_eq!(opcode, WsOpcode::Pong.as_byte());
        assert_eq!(payload, b"heartbeat-42");

        // Unsolicited Pong should be ignored without breaking the session.
        ws_send_masked_frame(&mut ws, true, WsOpcode::Pong, b"unsolicited");
        let resp = ws_cdp_call(&mut ws, &json!({ "id": 7, "method": "Browser.getVersion" }));
        assert_eq!(resp["id"], 7);
        assert_eq!(resp["result"]["protocolVersion"], CDP_PROTOCOL_VERSION);

        ws_send_masked_frame(&mut ws, true, WsOpcode::Close, &1000u16.to_be_bytes());
        assert_eq!(ws_read_close_code(&mut ws), 1000);
    }
}

#[cfg(feature = "cdp-tungstenite")]
#[test]
fn cdp_ws_stateful_reader_mid_frame_delays_interleaved_controls_and_floods() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = CdpServer::bind(
        Arc::clone(&orch),
        CdpServerConfig::default().with_max_frame_bytes(1024),
    )
    .expect("bind loopback CDP");
    let addr = handle.local_addr();

    // Helper to encode a masked client frame into raw bytes without sending.
    let encode_masked = |fin: bool, opcode: WsOpcode, payload: &[u8]| -> Vec<u8> {
        let mask = [0x37, 0xFA, 0x21, 0x3D];
        let mut frame = Vec::new();
        frame.push((if fin { 0x80 } else { 0x00 }) | opcode.as_byte());
        frame.push(0x80 | (payload.len() as u8));
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        frame
    };

    // 1. Mid-frame delays exceeding the 200ms poll slice must NOT desync the connection.
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        let cmd = br#"{"id":101,"method":"Browser.getVersion"}"#;
        let wire = encode_masked(true, WsOpcode::Text, cmd);

        // Send only 1 byte of the 2-byte header, sleep > 200ms, then 4 more bytes (splitting mask),
        // sleep > 200ms, then the rest of the frame.
        ws.write_all(&wire[..1]).expect("write first header byte");
        ws.flush().expect("flush first byte");
        thread::sleep(Duration::from_millis(260));

        ws.write_all(&wire[1..5]).expect("write partial mask bytes");
        ws.flush().expect("flush partial mask");
        thread::sleep(Duration::from_millis(260));

        ws.write_all(&wire[5..]).expect("write remaining payload");
        ws.flush().expect("flush remaining payload");

        let (opcode, payload) = ws_read_server_frame(&mut ws);
        assert_eq!(opcode, WsOpcode::Text.as_byte());
        let resp: Value = serde_json::from_slice(&payload).expect("valid JSON response");
        assert_eq!(resp["id"], 101);
        assert_eq!(resp["result"]["protocolVersion"], CDP_PROTOCOL_VERSION);

        ws_send_masked_frame(&mut ws, true, WsOpcode::Close, &1000u16.to_be_bytes());
        assert_eq!(ws_read_close_code(&mut ws), 1000);
    }

    // 2. Interleaved Ping/Pong control frames + timeout during a fragmented Text message must
    //    echo Pong and preserve all in-flight fragments until the final Continuation arrives.
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        ws_send_masked_frame(&mut ws, false, WsOpcode::Text, br#"{"id":102,"#);
        thread::sleep(Duration::from_millis(250));

        ws_send_masked_frame(&mut ws, true, WsOpcode::Ping, b"mid-frag-ping");
        let (pong_op, pong_payload) = ws_read_server_frame(&mut ws);
        assert_eq!(pong_op, WsOpcode::Pong.as_byte());
        assert_eq!(pong_payload, b"mid-frag-ping");

        ws_send_masked_frame(&mut ws, true, WsOpcode::Pong, b"unsolicited-mid-frag");
        ws_send_masked_frame(
            &mut ws,
            true,
            WsOpcode::Continuation,
            br#""method":"Browser.getVersion"}"#,
        );

        let (opcode, payload) = ws_read_server_frame(&mut ws);
        assert_eq!(opcode, WsOpcode::Text.as_byte());
        let resp: Value = serde_json::from_slice(&payload).expect("valid JSON response");
        assert_eq!(resp["id"], 102);
        assert_eq!(resp["result"]["protocolVersion"], CDP_PROTOCOL_VERSION);

        ws_send_masked_frame(&mut ws, true, WsOpcode::Close, &[]);
        assert_eq!(ws_read_close_code(&mut ws), 1000);
    }

    // 3. Zero-byte continuation flood exceeding DEFAULT_MAX_WS_FRAGMENTS closes with 1009.
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        ws_send_masked_frame(&mut ws, false, WsOpcode::Text, b"");
        for _ in 0..DEFAULT_MAX_WS_FRAGMENTS {
            ws_send_masked_frame(&mut ws, false, WsOpcode::Continuation, b"");
        }
        assert_eq!(ws_read_close_code(&mut ws), 1009);
    }
}

#[cfg(feature = "cdp-tungstenite")]
#[test]
fn cdp_ws_rfc6455_utf8_and_close_payload_validation() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle =
        CdpServer::bind(Arc::clone(&orch), CdpServerConfig::default()).expect("bind loopback CDP");
    let addr = handle.local_addr();

    // 1. Invalid UTF-8 in a single Text frame must close with 1007 (Invalid frame payload data).
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        ws_send_masked_frame(&mut ws, true, WsOpcode::Text, &[0xFF, 0xFE, 0xFD]);
        assert_eq!(ws_read_close_code(&mut ws), 1007);
    }

    // 2. Invalid UTF-8 split across fragmented Text + Continuation must also close with 1007.
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        ws_send_masked_frame(&mut ws, false, WsOpcode::Text, b"{\"id\":");
        ws_send_masked_frame(&mut ws, true, WsOpcode::Continuation, &[0xC3, 0x28]);
        assert_eq!(ws_read_close_code(&mut ws), 1007);
    }

    // 3. 1-byte Close payload violates RFC 6455 Section 5.5.1 -> Close 1002.
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        ws_send_masked_frame(&mut ws, true, WsOpcode::Close, &[0x03]);
        assert_eq!(ws_read_close_code(&mut ws), 1002);
    }

    // 4. Forbidden wire Close status codes (<1000, 1004, 1005, 1006, 1012..=1015) -> Close 1002.
    for forbidden_code in [0u16, 999, 1004, 1005, 1006, 1012, 1013, 1014, 1015, 5000] {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        ws_send_masked_frame(
            &mut ws,
            true,
            WsOpcode::Close,
            &forbidden_code.to_be_bytes(),
        );
        assert_eq!(
            ws_read_close_code(&mut ws),
            1002,
            "forbidden Close code {forbidden_code} must be rejected with 1002"
        );
    }

    // 5. Valid Close code with invalid UTF-8 reason -> Close 1007.
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        let mut payload = 1000u16.to_be_bytes().to_vec();
        payload.extend_from_slice(&[0xFF, 0x80]);
        ws_send_masked_frame(&mut ws, true, WsOpcode::Close, &payload);
        assert_eq!(ws_read_close_code(&mut ws), 1007);
    }

    // 6. Valid Close code with valid UTF-8 reason -> Close 1000.
    {
        let mut ws = ws_connect(addr, "/devtools/page/1");
        let mut payload = 1000u16.to_be_bytes().to_vec();
        payload.extend_from_slice(b"normal shutdown");
        ws_send_masked_frame(&mut ws, true, WsOpcode::Close, &payload);
        assert_eq!(ws_read_close_code(&mut ws), 1000);
    }
}

#[cfg(feature = "cdp-tungstenite")]
#[test]
fn cdp_governed_commands_ssrf_taint_and_secret_redaction() {
    // Part A: Default UntrustedWebContent ceiling blocks spoofed UserDirect/TrustedSystem on Page.navigate.
    {
        let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
            MockWebEngine::new(),
            ControlMode::AutonomousAgent,
        )));
        let handle = CdpServer::bind(Arc::clone(&orch), CdpServerConfig::default())
            .expect("bind default CDP server");
        let mut ws = ws_connect(handle.local_addr(), "/devtools/page/1");

        let resp = ws_cdp_call(
            &mut ws,
            &json!({
                "id": 1,
                "method": "Page.navigate",
                "params": { "url": "https://example.org/spoofed-trust" },
                "trust": "trusted_system"
            }),
        );
        assert_eq!(resp["id"], 1);
        assert_eq!(
            resp["error"]["code"], MCP_ERR_HUMAN_APPROVAL_REQUIRED,
            "default CDP server must clamp spoofed trust to UntrustedWebContent; got: {resp}"
        );

        // Zero-Token Sleep now blocks subsequent CDP commands.
        for (idx, method) in [
            "DOM.getDocument",
            "Runtime.evaluate",
            "Page.captureScreenshot",
            "Target.getTargets",
            "Browser.getVersion",
        ]
        .iter()
        .enumerate()
        {
            let params = if *method == "Runtime.evaluate" {
                json!({ "expression": "1+1" })
            } else {
                json!({})
            };
            let resp = ws_cdp_call(
                &mut ws,
                &json!({ "id": (idx + 2) as u64, "method": method, "params": params }),
            );
            assert_eq!(
                resp["error"]["code"], MCP_ERR_ZERO_TOKEN_SLEEP,
                "{method} must fail with Zero-Token Sleep while paused"
            );
        }
    }

    // Part B: SSRF / private-IP blocking and secret redaction across governed CDP commands.
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = CdpServer::bind(
        Arc::clone(&orch),
        CdpServerConfig::default().with_max_trust_level(TrustLevel::UserDirect),
    )
    .expect("bind UserDirect CDP server");
    let mut ws = ws_connect(handle.local_addr(), "/devtools/page/1");

    // SSRF & forbidden-scheme URLs must be blocked fail-closed even with UserDirect trust.
    for ssrf_url in [
        "http://127.0.0.1:8080/admin",
        "http://169.254.169.254/latest/meta-data/iam",
        "http://10.0.0.1/internal",
        "http://[::1]:9222/json/list",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ] {
        let resp = ws_cdp_call(
            &mut ws,
            &json!({
                "id": 10,
                "method": "Page.navigate",
                "params": { "url": ssrf_url },
                "trust": "user_direct"
            }),
        );
        assert_eq!(
            resp["error"]["code"], MCP_ERR_POLICY_BLOCKED,
            "SSRF/forbidden URL `{ssrf_url}` must be blocked by policy; got: {resp}"
        );
    }

    // Navigate to an allowed public URL carrying secrets in query parameters.
    let secret_pw = "hunter2_cdp_secret";
    let secret_api = "sk-cdp-secret-key-55555";
    let secret_bearer = "cdp-bearer-token-99999";
    let secret_cookie = "cdp_cookie_secret_xyz";

    // URL with embedded userinfo credentials must never leak the password.
    let userinfo_resp = ws_cdp_call(
        &mut ws,
        &json!({
            "id": 109,
            "method": "Page.navigate",
            "params": { "url": format!("https://admin:{secret_pw}@example.org/login") },
            "trust": "user_direct"
        }),
    );
    assert!(
        !userinfo_resp.to_string().contains(secret_pw),
        "userinfo password must never leak in Page.navigate reply: {userinfo_resp}"
    );

    let nav_url =
        format!("https://example.org/dashboard?api_key={secret_api}&cookie={secret_cookie}");
    let nav_resp = ws_cdp_call(
        &mut ws,
        &json!({
            "id": 11,
            "method": "Page.navigate",
            "params": { "url": nav_url },
            "trust": "user_direct"
        }),
    );
    let nav_str = nav_resp.to_string();
    assert!(
        !nav_str.contains(secret_api),
        "api_key leaked in Page.navigate: {nav_str}"
    );
    assert!(
        !nav_str.contains(secret_cookie),
        "cookie leaked in Page.navigate: {nav_str}"
    );
    assert!(
        nav_str.contains("[REDACTED]"),
        "expected [REDACTED] in Page.navigate: {nav_str}"
    );

    // Verify DOM.getDocument, Target.getTargets, Page.captureScreenshot, Browser.getVersion,
    // Runtime.evaluate, and error replies all succeed/behave properly and redact secrets.
    let doc_resp = ws_cdp_call(
        &mut ws,
        &json!({ "id": 12, "method": "DOM.getDocument", "trust": "user_direct" }),
    );
    assert_eq!(doc_resp["result"]["root"]["nodeName"], "#document");
    let doc_str = doc_resp.to_string();
    assert!(!doc_str.contains(secret_pw));
    assert!(!doc_str.contains(secret_api));
    assert!(!doc_str.contains(secret_cookie));

    let targets_resp = ws_cdp_call(
        &mut ws,
        &json!({ "id": 13, "method": "Target.getTargets", "trust": "user_direct" }),
    );
    let targets_str = targets_resp.to_string();
    assert!(targets_resp["result"]["targetInfos"].is_array());
    assert!(!targets_str.contains(secret_pw));
    assert!(!targets_str.contains(secret_api));
    assert!(!targets_str.contains(secret_cookie));

    let shot_resp = ws_cdp_call(
        &mut ws,
        &json!({
            "id": 14,
            "method": "Page.captureScreenshot",
            "params": { "format": "png" },
            "trust": "user_direct"
        }),
    );
    assert!(
        shot_resp["result"]["data"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    let ver_resp = ws_cdp_call(
        &mut ws,
        &json!({ "id": 15, "method": "Browser.getVersion", "trust": "user_direct" }),
    );
    assert_eq!(ver_resp["result"]["protocolVersion"], CDP_PROTOCOL_VERSION);

    let eval_resp = ws_cdp_call(
        &mut ws,
        &json!({
            "id": 16,
            "method": "Runtime.evaluate",
            "params": { "expression": format!("'Authorization: Bearer {secret_bearer} cookie={secret_cookie}'") },
            "trust": "user_direct"
        }),
    );
    let eval_str = eval_resp.to_string();
    assert!(eval_resp["result"]["result"].is_object());
    assert!(
        !eval_str.contains(secret_bearer),
        "Bearer token leaked in Runtime.evaluate: {eval_str}"
    );
    assert!(
        !eval_str.contains(secret_cookie),
        "Cookie leaked in Runtime.evaluate: {eval_str}"
    );

    // Unsupported method containing secrets must also redact secrets in the error message.
    let err_resp = ws_cdp_call(
        &mut ws,
        &json!({
            "id": 17,
            "method": format!("Fake.method?api_key={secret_api} Bearer {secret_bearer}"),
            "trust": "user_direct"
        }),
    );
    let err_str = err_resp.to_string();
    assert!(err_resp["error"].is_object());
    assert!(
        !err_str.contains(secret_api),
        "api_key leaked in CDP error: {err_str}"
    );
    assert!(
        !err_str.contains(secret_bearer),
        "Bearer token leaked in CDP error: {err_str}"
    );
    assert!(err_str.contains("[REDACTED]"));
}

// =============================================================================
// 3. Pool Starvation, Liveness, Cross-Port Origin, and CSPRNG Session Regression
// =============================================================================

fn trickle_and_read_http_response(
    stream: &mut TcpStream,
    chunks: &[&[u8]],
    interval: Duration,
) -> String {
    let mut resp = Vec::new();
    let mut buf = [0u8; 1024];
    set_read_timeout_allow_closed(stream, interval, "set trickle read timeout");

    for chunk in chunks {
        if stream.write_all(chunk).is_err() {
            break;
        }
        let _ = stream.flush();
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&buf[..n]);
                break;
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }

    set_read_timeout_allow_closed(stream, Duration::from_secs(3), "set final read timeout");
    let _ = stream.read_to_end(&mut resp);
    String::from_utf8_lossy(&resp).into_owned()
}

#[test]
fn http_and_cdp_slowloris_cumulative_deadline_returns_408_and_recovers_pool() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));

    // 1. Streamable-HTTP Slowloris (trickled headers and trickled body) -> 408 Request Timeout.
    let http_cfg = StreamableHttpConfig {
        read_timeout: Duration::from_millis(300),
        ..Default::default()
    };
    let http_handle =
        StreamableHttpServer::bind(Arc::clone(&orch), http_cfg).expect("bind HTTP server");
    let http_addr = http_handle.local_addr();

    // 1a. Trickle header bytes slower than total deadline (40ms per byte).
    {
        let mut slow = TcpStream::connect(http_addr).expect("connect slow header client");
        let partial_headers = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ";
        let chunks: Vec<&[u8]> = partial_headers.chunks(1).collect();
        let text = trickle_and_read_http_response(&mut slow, &chunks, Duration::from_millis(40));
        assert!(
            text.starts_with("HTTP/1.1 408"),
            "Slowloris headers must return HTTP 408 Request Timeout, got: {text:?}"
        );
    }

    // 1b. Complete headers quickly, then trickle body bytes past cumulative deadline.
    {
        let mut slow_body = TcpStream::connect(http_addr).expect("connect slow body client");
        let head = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n",
            http_addr.port()
        );
        slow_body
            .write_all(head.as_bytes())
            .expect("write fast headers");
        let _ = slow_body.flush();
        let chunks: Vec<&[u8]> = vec![b"{"; 30];
        let text =
            trickle_and_read_http_response(&mut slow_body, &chunks, Duration::from_millis(40));
        assert!(
            text.starts_with("HTTP/1.1 408"),
            "Slowloris body must return HTTP 408 Request Timeout, got: {text:?}"
        );
    }

    // Pool recovers immediately after Slowloris clients time out.
    let (status, _, _) = post_mcp_json(
        http_addr,
        &[],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
    );
    assert_eq!(status, 200);

    // 2. CDP HTTP Slowloris -> 408 Request Timeout and pool recovery.
    let cdp_cfg = CdpServerConfig {
        read_timeout: Duration::from_millis(300),
        ..Default::default()
    };
    let cdp_handle = CdpServer::bind(Arc::clone(&orch), cdp_cfg).expect("bind CDP server");
    let cdp_addr = cdp_handle.local_addr();
    {
        let mut slow_cdp = TcpStream::connect(cdp_addr).expect("connect slow CDP client");
        let partial_cdp = b"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ";
        let chunks: Vec<&[u8]> = partial_cdp.chunks(1).collect();
        let text =
            trickle_and_read_http_response(&mut slow_cdp, &chunks, Duration::from_millis(40));
        assert!(
            text.starts_with("HTTP/1.1 408"),
            "Slowloris CDP HTTP request must return HTTP 408, got: {text:?}"
        );
    }

    let (status, _, _) = send_raw_http(
        cdp_addr,
        &format!(
            "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            cdp_addr.port()
        ),
    );
    assert_eq!(status, 200);
}

#[test]
fn http_sse_requires_valid_session_reclaims_16_zombie_slots_and_sends_keepalive() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let cfg = StreamableHttpConfig {
        sse_poll_interval: Duration::from_millis(20),
        sse_keepalive_interval: Duration::from_millis(120),
        ..Default::default()
    };
    let handle =
        StreamableHttpServer::bind(Arc::clone(&orch), cfg).expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    // 1. Unauthenticated GET /mcp (missing or empty Mcp-Session-Id) -> 400 Bad Request.
    let get_missing_sid = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\n\r\n",
        addr.port()
    );
    assert_eq!(send_raw_http(addr, &get_missing_sid).0, 400);

    let get_empty_sid = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nMcp-Session-Id:    \r\n\r\n",
        addr.port()
    );
    assert_eq!(send_raw_http(addr, &get_empty_sid).0, 400);

    // Unknown Mcp-Session-Id -> 404 Not Found.
    let get_unknown_sid = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nMcp-Session-Id: mcp-deadbeefdeadbeefdeadbeefdeadbeef\r\n\r\n",
        addr.port()
    );
    assert_eq!(send_raw_http(addr, &get_unknown_sid).0, 404);

    // 2. Initialize a valid session and saturate all 16 worker slots with SSE connections.
    let (status, headers, _) = post_mcp_json(
        addr,
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": MCP_PROTOCOL_VERSION }
        }),
    );
    assert_eq!(status, 200);
    let sid = header_value(&headers, "mcp-session-id")
        .expect("Mcp-Session-Id")
        .to_owned();

    let mut zombies = Vec::with_capacity(16);
    for _ in 0..16 {
        let mut s = TcpStream::connect(addr).expect("connect SSE zombie");
        s.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set timeout");
        let req = format!(
            "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid}\r\n\r\n",
            addr.port()
        );
        s.write_all(req.as_bytes()).expect("write GET /mcp");
        s.flush().expect("flush GET /mcp");

        let mut head_buf = Vec::new();
        let mut byte = [0u8; 1];
        while !head_buf.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut byte).expect("read SSE headers");
            head_buf.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head_buf);
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "expected 200 OK for SSE stream, got: {head}"
        );
        zombies.push(s);
    }

    // Drop all 16 SSE clients cleanly; non-blocking peek must reclaim all 16 worker slots.
    drop(zombies);

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut recovered = false;
    while Instant::now() < deadline {
        let (status, _, _) = post_mcp_json(
            addr,
            &[("Mcp-Session-Id", &sid)],
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        );
        if status == 200 {
            recovered = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        recovered,
        "16 zombie SSE worker slots must be reclaimed promptly after peer EOF"
    );

    // 3. Periodic `: keepalive` comments arrive without breaking Zero-Token Sleep.
    let (status, _, _) = post_mcp_json(
        addr,
        &[("Mcp-Session-Id", &sid)],
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "navigate",
                "arguments": { "url": "https://example.org/keepalive-zts" }
            }
        }),
    );
    assert_eq!(status, 200);

    let mut sse = TcpStream::connect(addr).expect("connect keepalive SSE");
    sse.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("set SSE read timeout");
    let get_req = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid}\r\n\r\n",
        addr.port()
    );
    sse.write_all(get_req.as_bytes()).expect("write GET /mcp");
    sse.flush().expect("flush GET /mcp");

    let mut data = String::new();
    let mut buf = [0u8; 2048];
    let collect_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < collect_deadline {
        match sse.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                data.push_str(&String::from_utf8_lossy(&buf[..n]));
                if data.contains(": keepalive") && data.contains(": zero-token-sleep") {
                    break;
                }
            }
            Err(_) => {}
        }
    }
    assert_eq!(
        data.matches(": zero-token-sleep").count(),
        1,
        "Zero-Token Sleep comment must be emitted once, got: {data}"
    );
    assert!(
        data.contains(": keepalive"),
        "expected periodic `: keepalive` comment on idle SSE stream, got: {data}"
    );
    assert!(
        !data.contains("event: message"),
        "keepalive must never emit agent events during Zero-Token Sleep: {data}"
    );
}

#[cfg(feature = "cdp-tungstenite")]
#[test]
fn cdp_16_idle_websockets_close_with_1001_and_active_frames_reset_deadline() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let cfg = CdpServerConfig::default().with_ws_idle_timeout(Duration::from_millis(500));
    let handle = CdpServer::bind(Arc::clone(&orch), cfg).expect("bind CDP server");
    let addr = handle.local_addr();

    // 1. Saturate all 16 worker slots with silent WebSocket clients.
    let mut idle_sockets: Vec<TcpStream> = (0..16)
        .map(|_| ws_connect(addr, "/devtools/page/1"))
        .collect();

    // Every silent WebSocket must be closed with RFC 6455 close code 1001 (Going Away).
    for (idx, sock) in idle_sockets.iter_mut().enumerate() {
        let code = ws_read_close_code(sock);
        assert_eq!(
            code, 1001,
            "idle CDP WebSocket #{idx} must close with RFC 6455 code 1001"
        );
    }
    drop(idle_sockets);

    // 2. Worker pool recovers immediately after idle closures.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut recovered = false;
    while Instant::now() < deadline {
        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr.port()
            ),
        );
        if status == 200 {
            recovered = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        recovered,
        "CDP worker pool must recover after 16 idle WebSocket timeouts"
    );

    // 3. Valid client frames reset the idle timeout and keep the socket alive past ws_idle_timeout.
    let mut active_ws = ws_connect(addr, "/devtools/page/1");
    for iter in 0..4 {
        thread::sleep(Duration::from_millis(160));
        let payload = format!("keep-{iter}");
        ws_send_masked_frame(&mut active_ws, true, WsOpcode::Ping, payload.as_bytes());
        let (opcode, pong) = ws_read_server_frame(&mut active_ws);
        assert_eq!(opcode, WsOpcode::Pong.as_byte());
        assert_eq!(pong, payload.as_bytes());
    }
    let resp = ws_cdp_call(
        &mut active_ws,
        &json!({ "id": 42, "method": "Browser.getVersion" }),
    );
    assert_eq!(resp["id"], 42);
    assert_eq!(resp["result"]["protocolVersion"], CDP_PROTOCOL_VERSION);
}

#[test]
fn http_and_cdp_cross_port_loopback_origin_rejected_with_403() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));

    // 1. Streamable-HTTP MCP server exact bound-port Origin enforcement.
    let http_handle =
        StreamableHttpServer::bind(Arc::clone(&orch), StreamableHttpConfig::default())
            .expect("bind HTTP server");
    let http_addr = http_handle.local_addr();
    let other_http_port = if http_addr.port() == 8080 { 8081 } else { 8080 };
    let (init_status, init_headers, _) = post_mcp_json(
        http_addr,
        &[],
        &json!({ "jsonrpc": "2.0", "id": 0, "method": "initialize" }),
    );
    assert_eq!(init_status, 200);
    let session_id = header_value(&init_headers, "mcp-session-id")
        .expect("initialize assigns Mcp-Session-Id")
        .to_owned();
    let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });

    // Omitted Origin (CLI clients) and exact bound-port loopback origins succeed.
    assert_eq!(
        post_mcp_json(http_addr, &[("Mcp-Session-Id", session_id.as_str())], &ping).0,
        200
    );
    for allowed_origin in [
        format!("http://127.0.0.1:{}", http_addr.port()),
        format!("http://localhost:{}", http_addr.port()),
        format!("http://[::1]:{}", http_addr.port()),
    ] {
        let (status, _, _) = post_mcp_json(
            http_addr,
            &[
                ("Origin", &allowed_origin),
                ("Mcp-Session-Id", session_id.as_str()),
            ],
            &ping,
        );
        assert_eq!(
            status, 200,
            "exact bound-port Origin `{allowed_origin}` must be allowed"
        );
    }

    // Cross-port loopback origins (including implicit port 80/443) fail closed with 403.
    for cross_port_origin in [
        format!("http://127.0.0.1:{other_http_port}"),
        format!("http://localhost:{other_http_port}"),
        format!("http://[::1]:{other_http_port}"),
        "http://127.0.0.1".to_owned(),
        "https://localhost".to_owned(),
    ] {
        let (status, _, _) = post_mcp_json(http_addr, &[("Origin", &cross_port_origin)], &ping);
        assert_eq!(
            status, 403,
            "cross-port loopback Origin `{cross_port_origin}` must return 403 Forbidden"
        );
    }

    // 2. CDP server exact bound-port Origin enforcement.
    let cdp_handle =
        CdpServer::bind(Arc::clone(&orch), CdpServerConfig::default()).expect("bind CDP server");
    let cdp_addr = cdp_handle.local_addr();
    let other_cdp_port = if cdp_addr.port() == 9222 { 9223 } else { 9222 };

    // Exact bound-port Origin succeeds on discovery.
    let valid_cdp_req = format!(
        "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\n\r\n",
        cdp_addr.port(),
        cdp_addr.port()
    );
    assert_eq!(send_raw_http(cdp_addr, &valid_cdp_req).0, 200);

    // Cross-port loopback origins fail closed with 403 across discovery and WS upgrade paths.
    for path in ["/json/version", "/json/list", "/devtools/page/1"] {
        for cross_port_origin in [
            format!("http://127.0.0.1:{other_cdp_port}"),
            format!("http://localhost:{other_cdp_port}"),
            format!("http://[::1]:{other_cdp_port}"),
            "http://127.0.0.1".to_owned(),
        ] {
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {cross_port_origin}\r\n\r\n",
                cdp_addr.port()
            );
            let (status, _, _) = send_raw_http(cdp_addr, &req);
            assert_eq!(
                status, 403,
                "cross-port Origin `{cross_port_origin}` on CDP {path} must return 403"
            );
        }
    }
}

#[test]
fn http_session_flood_65_initialize_returns_503_preserves_active_and_uses_128bit_csprng() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(Arc::clone(&orch), StreamableHttpConfig::default())
        .expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    let init_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": MCP_PROTOCOL_VERSION }
    });

    // 1. Fill all 64 session slots and inspect 128-bit CSPRNG token format & entropy.
    let mut tokens = Vec::with_capacity(64);
    let mut unique_tokens = std::collections::BTreeSet::new();
    let mut unique_prefixes = std::collections::BTreeSet::new();
    for i in 0..64usize {
        let (status, headers, _) = post_mcp_json(addr, &[], &init_payload);
        assert_eq!(
            status, 200,
            "initialize #{i} within 64-session cap must succeed"
        );
        let sid = header_value(&headers, "mcp-session-id")
            .expect("Mcp-Session-Id header")
            .to_owned();
        let hex_part = sid
            .strip_prefix("mcp-")
            .unwrap_or_else(|| panic!("session ID must start with `mcp-`, got: {sid}"));
        assert_eq!(
            hex_part.len(),
            32,
            "128-bit CSPRNG session token must be 32 hex chars, got: {sid}"
        );
        assert!(
            hex_part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "session token must be lowercase hex, got: {sid}"
        );
        assert!(
            !hex_part.starts_with("00000000000000"),
            "session token must not use predictable sequential counter prefix: {sid}"
        );
        assert!(
            unique_tokens.insert(sid.clone()),
            "duplicate session token generated: {sid}"
        );
        unique_prefixes.insert(hex_part[..8].to_owned());
        tokens.push(sid);
    }
    assert!(
        unique_prefixes.len() >= 48,
        "128-bit CSPRNG tokens must have high prefix entropy, got only {} unique 32-bit prefixes",
        unique_prefixes.len()
    );

    // 2. 65th initialize must fail closed with 503 Service Unavailable without evicting active sessions.
    let (status_65, headers_65, _) = post_mcp_json(addr, &[], &init_payload);
    assert_eq!(
        status_65, 503,
        "65th initialize at capacity 64 must return 503 Service Unavailable"
    );
    assert!(
        header_value(&headers_65, "mcp-session-id").is_none(),
        "rejected 503 initialize must not issue a session ID"
    );

    // First and last active sessions must remain intact (never evicted).
    for preserved_sid in [&tokens[0], &tokens[63]] {
        let (status, _, _) = post_mcp_json(
            addr,
            &[("Mcp-Session-Id", preserved_sid)],
            &json!({ "jsonrpc": "2.0", "id": 99, "method": "ping" }),
        );
        assert_eq!(
            status, 200,
            "active session `{preserved_sid}` must not be evicted by initialize flood"
        );
    }

    // 3. Expired sessions ARE purged at capacity so legitimate new clients can connect after TTL.
    let short_ttl_cfg = StreamableHttpConfig {
        max_sessions: 2,
        session_ttl: Duration::from_millis(500),
        ..Default::default()
    };
    let ttl_handle =
        StreamableHttpServer::bind(Arc::clone(&orch), short_ttl_cfg).expect("bind short-TTL HTTP");
    let ttl_addr = ttl_handle.local_addr();

    let (s1, h1, _) = post_mcp_json(ttl_addr, &[], &init_payload);
    assert_eq!(s1, 200);
    let expired_sid = header_value(&h1, "mcp-session-id")
        .expect("sid 1")
        .to_owned();
    assert_eq!(post_mcp_json(ttl_addr, &[], &init_payload).0, 200);
    assert_eq!(
        post_mcp_json(ttl_addr, &[], &init_payload).0,
        503,
        "capacity 2 must fail closed while sessions are active"
    );

    thread::sleep(Duration::from_millis(650));

    // After TTL elapses, expired sessions are purged and a new initialize succeeds.
    assert_eq!(post_mcp_json(ttl_addr, &[], &init_payload).0, 200);
    // And the expired session is rejected with 404 Not Found.
    assert_eq!(
        post_mcp_json(
            ttl_addr,
            &[("Mcp-Session-Id", &expired_sid)],
            &json!({ "jsonrpc": "2.0", "id": 100, "method": "ping" }),
        )
        .0,
        404
    );
}

#[test]
fn cdp_launch_secret_rejects_unauthenticated_and_forged_tokens_without_secret_leakage() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));

    // 1. Generated LaunchSecret is 256-bit (64 lowercase hex chars) and redacts Debug.
    let secret = LaunchSecret::generate().expect("generate 256-bit LaunchSecret");
    let token = secret.as_str().to_owned();
    assert_eq!(
        token.len(),
        64,
        "256-bit CSPRNG LaunchSecret must be 64 lowercase hex chars"
    );
    assert!(
        token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "LaunchSecret must be lowercase hex"
    );
    let debug_repr = format!("{secret:?}");
    assert!(debug_repr.contains("REDACTED"));
    assert!(!debug_repr.contains(&token));

    let cfg = CdpServerConfig::default().with_launch_secret(secret);
    let handle = CdpServer::bind(Arc::clone(&orch), cfg).expect("bind authenticated CDP server");
    let addr = handle.local_addr();

    // 2. Unauthenticated loopback requests (including omitted Origin and valid loopback Origin)
    //    must be rejected with 401 Unauthorized + WWW-Authenticate: Bearer across all CDP routes.
    let cdp_paths = [
        "/json/version",
        "/json/list",
        "/json",
        "/devtools/browser",
        "/devtools/page/1",
    ];
    for path in cdp_paths {
        let req_no_origin = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            addr.port()
        );
        let (status, headers, body) = send_raw_http(addr, &req_no_origin);
        assert_eq!(
            status, 401,
            "unauthenticated CDP {path} (omitted Origin) must return 401, got {status}: {body}"
        );
        let www_auth = header_value(&headers, "www-authenticate")
            .expect("401 response must include WWW-Authenticate header");
        assert!(
            www_auth.starts_with("Bearer"),
            "WWW-Authenticate must advertise Bearer scheme, got: {www_auth}"
        );
        let parsed: Value = serde_json::from_str(&body).expect("401 body must be valid JSON");
        let err_msg = parsed["error"].as_str().expect("JSON error string");
        assert!(
            err_msg.contains("Authorization: Bearer"),
            "401 error must be plain-language Authorization: Bearer guidance, got: {err_msg}"
        );
        assert!(
            !body.contains(&token),
            "401 response must never echo expected LaunchSecret"
        );

        let req_with_origin = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\n\r\n",
            addr.port(),
            addr.port()
        );
        let (status, _, _) = send_raw_http(addr, &req_with_origin);
        assert_eq!(
            status, 401,
            "unauthenticated CDP {path} with valid loopback Origin must still return 401"
        );
    }

    // 3. Forged, wrong-scheme, empty, prefix/suffix, and duplicate Authorization headers -> 401.
    let bad_canary = "forged-canary-token-9876543210";
    let prefix_token = &token[..token.len() - 1];
    let suffix_token = format!("{token}0");
    let invalid_auth_headers = [
        format!("Authorization: Bearer {bad_canary}\r\n"),
        format!("Authorization: Bearer {prefix_token}\r\n"),
        format!("Authorization: Bearer {suffix_token}\r\n"),
        format!("Authorization: Basic {token}\r\n"),
        "Authorization: Bearer \r\n".to_owned(),
        "Authorization: Bearer\r\n".to_owned(),
        format!("Authorization: Bearer {token}\r\nAuthorization: Bearer {bad_canary}\r\n"),
        format!("Authorization: Bearer {token}\r\nAuthorization: Bearer {token}\r\n"),
    ];
    for auth_hdr in &invalid_auth_headers {
        let req = format!(
            "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{auth_hdr}\r\n",
            addr.port()
        );
        let (status, headers, body) = send_raw_http(addr, &req);
        assert_eq!(
            status, 401,
            "invalid Authorization `{auth_hdr}` must return 401, got {status}: {body}"
        );
        assert!(
            header_value(&headers, "www-authenticate").is_some_and(|v| v.starts_with("Bearer")),
            "401 must include WWW-Authenticate: Bearer"
        );
        assert!(
            !body.contains(&token),
            "401 must never leak expected secret"
        );
        assert!(
            !body.contains(bad_canary),
            "401 must never echo caller-supplied token"
        );
    }

    // 4. Valid Authorization: Bearer <token> succeeds across discovery and WebSocket endpoints.
    for path in ["/json/version", "/json/list", "/json"] {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\n\r\n",
            addr.port()
        );
        let (status, _, body) = send_raw_http(addr, &req);
        assert_eq!(
            status, 200,
            "authenticated CDP {path} must return 200 OK, got {status}: {body}"
        );
    }

    #[cfg(feature = "cdp-tungstenite")]
    for ws_path in ["/devtools/browser", "/devtools/page/1"] {
        let mut ws = TcpStream::connect(addr).expect("connect authenticated CDP WS");
        ws.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set WS timeout");
        let upgrade = format!(
            "GET {ws_path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {VALID_WS_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            addr.port()
        );
        ws.write_all(upgrade.as_bytes()).expect("write WS upgrade");
        ws.flush().expect("flush WS upgrade");

        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut byte).expect("read WS handshake");
            head.push(byte[0]);
        }
        let handshake = String::from_utf8_lossy(&head);
        assert!(
            handshake.starts_with("HTTP/1.1 101"),
            "authenticated {ws_path} must upgrade with 101, got: {handshake}"
        );

        let reply = ws_cdp_call(&mut ws, &json!({ "id": 7, "method": "Browser.getVersion" }));
        assert_eq!(reply["id"], 7);
        assert_eq!(reply["result"]["protocolVersion"], CDP_PROTOCOL_VERSION);
    }

    // 5. Explicit test-only builder `without_launch_secret` disables bearer auth cleanly.
    let unauth_cfg = CdpServerConfig::default()
        .with_launch_secret(LaunchSecret::from_token("temp-token").expect("valid token"))
        .without_launch_secret();
    assert!(unauth_cfg.launch_secret.is_none());
}
