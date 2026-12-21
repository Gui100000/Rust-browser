use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_mcp::http_transport::{
    DEFAULT_HTTP_KEEP_ALIVE_IDLE_TIMEOUT, DEFAULT_MAX_HTTP_REQUESTS_PER_CONNECTION,
    HARD_MAX_HTTP_KEEP_ALIVE_IDLE_TIMEOUT, HARD_MAX_HTTP_REQUESTS_PER_CONNECTION, HttpRequest,
    request_wants_keep_alive, write_http_response, write_http_response_with_keep_alive,
};
use agent_mcp::{
    LaunchSecret, MCP_PROTOCOL_VERSION, SharedStateOrchestrator, StreamableHttpConfig,
    StreamableHttpServer,
};
use browser_core::ControlMode;
use serde_json::{Value, json};
use web_engine::MockWebEngine;

struct KeepAliveClient {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl KeepAliveClient {
    fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).expect("connect to loopback HTTP server");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .expect("set write timeout");
        Self {
            stream,
            buf: Vec::new(),
        }
    }

    fn send_and_read(&mut self, raw_request: &[u8]) -> (u16, Vec<(String, String)>, String) {
        self.stream.write_all(raw_request).expect("write request");
        self.stream.flush().expect("flush request");
        self.read_response()
    }

    fn read_response(&mut self) -> (u16, Vec<(String, String)>, String) {
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            if let Some(pos) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = self.stream.read(&mut tmp).expect("read response headers");
            assert!(n > 0, "unexpected EOF while waiting for response headers");
            self.buf.extend_from_slice(&tmp[..n]);
        };

        let head_bytes = self.buf[..header_end].to_vec();
        self.buf.drain(..header_end + 4);

        let head_text = String::from_utf8_lossy(&head_bytes);
        let mut lines = head_text.lines();
        let status_line = lines.next().expect("HTTP status line");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("HTTP status code")
            .parse()
            .expect("numeric status code");

        let mut headers = Vec::new();
        let mut content_length = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let lower = k.trim().to_ascii_lowercase();
                let val = v.trim().to_owned();
                if lower == "content-length" {
                    content_length = val.parse::<usize>().expect("numeric content-length");
                }
                headers.push((lower, val));
            }
        }

        while self.buf.len() < content_length {
            let n = self.stream.read(&mut tmp).expect("read response body");
            assert!(n > 0, "unexpected EOF while reading response body");
            self.buf.extend_from_slice(&tmp[..n]);
        }

        let body_bytes: Vec<u8> = self.buf.drain(..content_length).collect();
        let body = String::from_utf8_lossy(&body_bytes).into_owned();
        (status_code, headers, body)
    }

    fn assert_closed(&mut self, timeout: Duration) {
        assert!(
            self.buf.is_empty(),
            "expected no trailing bytes before close, found {} bytes",
            self.buf.len()
        );
        self.stream
            .set_read_timeout(Some(timeout))
            .expect("set close-check timeout");
        let mut probe = [0u8; 64];
        match self.stream.read(&mut probe) {
            Ok(0) => {}
            Ok(n) => panic!(
                "expected clean EOF after close, but received {n} bytes: {:?}",
                String::from_utf8_lossy(&probe[..n])
            ),
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                ) => {}
            Err(err) => panic!("expected server to close connection, got error: {err:?}"),
        }
    }
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let lower = name.to_ascii_lowercase();
    headers
        .iter()
        .find(|(k, _)| k == &lower)
        .map(|(_, v)| v.as_str())
}

fn build_post_mcp(addr: SocketAddr, extra_headers: &[(&str, &str)], payload: &Value) -> Vec<u8> {
    let body = payload.to_string();
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        addr.port(),
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body);
    req.into_bytes()
}

fn make_request(version: &str, connection_headers: &[&str]) -> HttpRequest {
    HttpRequest {
        method: "POST".to_owned(),
        path: "/mcp".to_owned(),
        query: None,
        version: version.to_owned(),
        headers: connection_headers
            .iter()
            .map(|v| ("Connection".to_owned(), (*v).to_owned()))
            .collect(),
        body: Vec::new(),
    }
}

#[test]
fn http_codec_keep_alive_header_and_response_helpers() {
    assert!(request_wants_keep_alive(&make_request("HTTP/1.1", &[])));
    assert!(request_wants_keep_alive(&make_request(
        "HTTP/1.1",
        &["keep-alive"]
    )));
    assert!(!request_wants_keep_alive(&make_request(
        "HTTP/1.1",
        &["close"]
    )));
    assert!(!request_wants_keep_alive(&make_request(
        "HTTP/1.1",
        &["keep-alive, CLOSE"]
    )));
    assert!(!request_wants_keep_alive(&make_request("HTTP/1.0", &[])));
    assert!(request_wants_keep_alive(&make_request(
        "HTTP/1.0",
        &["Keep-Alive"]
    )));
    assert!(!request_wants_keep_alive(&make_request(
        "HTTP/1.0",
        &["keep-alive", "close"]
    )));

    let mut out_keep = Vec::new();
    write_http_response_with_keep_alive(
        &mut out_keep,
        200,
        "OK",
        &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
        "application/json",
        b"{}",
        true,
    )
    .expect("write keep-alive response");
    let keep_text = String::from_utf8(out_keep).expect("utf-8");
    assert!(keep_text.contains("Connection: keep-alive\r\n"));

    let mut out_close = Vec::new();
    write_http_response(
        &mut out_close,
        200,
        "OK",
        &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
        "application/json",
        b"{}",
    )
    .expect("write default close response");
    let close_text = String::from_utf8(out_close).expect("utf-8");
    assert!(close_text.contains("Connection: close\r\n"));

    let cfg = StreamableHttpConfig::default();
    assert_eq!(
        cfg.effective_max_requests_per_connection(),
        DEFAULT_MAX_HTTP_REQUESTS_PER_CONNECTION
    );
    assert_eq!(
        cfg.effective_keep_alive_idle_timeout(),
        DEFAULT_HTTP_KEEP_ALIVE_IDLE_TIMEOUT
    );
    assert_eq!(
        cfg.clone()
            .with_max_requests_per_connection(0)
            .effective_max_requests_per_connection(),
        1
    );
    assert_eq!(
        cfg.clone()
            .with_max_requests_per_connection(usize::MAX)
            .effective_max_requests_per_connection(),
        HARD_MAX_HTTP_REQUESTS_PER_CONNECTION
    );
    assert_eq!(
        cfg.clone()
            .with_keep_alive_idle_timeout(Duration::from_millis(0))
            .effective_keep_alive_idle_timeout(),
        Duration::from_millis(10)
    );
    assert_eq!(
        cfg.with_keep_alive_idle_timeout(Duration::from_secs(999))
            .effective_keep_alive_idle_timeout(),
        HARD_MAX_HTTP_KEEP_ALIVE_IDLE_TIMEOUT
    );
}

#[test]
fn keep_alive_reuses_single_tcp_connection_across_sequential_post_and_delete() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(orch, StreamableHttpConfig::default())
        .expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    let mut client = KeepAliveClient::connect(addr);

    // 1. initialize
    let (status, headers, _) = client.send_and_read(&build_post_mcp(
        addr,
        &[],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
    ));
    assert_eq!(status, 200);
    assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));
    let sid = header_value(&headers, "mcp-session-id")
        .expect("initialize assigns Mcp-Session-Id")
        .to_owned();

    // 2. ping on the SAME TCP socket
    let (status, headers, body) = client.send_and_read(&build_post_mcp(
        addr,
        &[("Mcp-Session-Id", &sid)],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    ));
    assert_eq!(status, 200);
    assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));
    let parsed: Value = serde_json::from_str(&body).expect("valid JSON");
    assert_eq!(parsed["id"], 2);

    // 3. tools/list on the SAME TCP socket
    let (status, headers, body) = client.send_and_read(&build_post_mcp(
        addr,
        &[("Mcp-Session-Id", &sid)],
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    ));
    assert_eq!(status, 200);
    assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));
    let parsed: Value = serde_json::from_str(&body).expect("valid JSON");
    assert_eq!(parsed["id"], 3);
    assert!(parsed["result"]["tools"].is_array());

    // 4. DELETE /mcp on the SAME TCP socket
    let delete_req = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nMcp-Session-Id: {sid}\r\n\r\n",
        addr.port()
    );
    let (status, headers, _) = client.send_and_read(delete_req.as_bytes());
    assert_eq!(status, 204);
    assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));
}

#[test]
fn keep_alive_reuses_connection_across_chunked_and_content_length_requests() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(orch, StreamableHttpConfig::default())
        .expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    let mut client = KeepAliveClient::connect(addr);

    // 1. Chunked initialize
    let init_body = json!({ "jsonrpc": "2.0", "id": 10, "method": "initialize" }).to_string();
    let chunked_init = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        addr.port(),
        init_body.len(),
        init_body
    );
    let (status, headers, _) = client.send_and_read(chunked_init.as_bytes());
    assert_eq!(status, 200);
    assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));
    let sid = header_value(&headers, "mcp-session-id")
        .expect("session id")
        .to_owned();

    // 2. Content-Length ping on same socket
    let (status, headers, body) = client.send_and_read(&build_post_mcp(
        addr,
        &[("Mcp-Session-Id", &sid)],
        &json!({ "jsonrpc": "2.0", "id": 11, "method": "ping" }),
    ));
    assert_eq!(status, 200);
    assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));
    let parsed: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(parsed["id"], 11);

    // 3. Another chunked ping on same socket
    let ping_body = json!({ "jsonrpc": "2.0", "id": 12, "method": "ping" }).to_string();
    let chunked_ping = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nMcp-Session-Id: {sid}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        addr.port(),
        ping_body.len(),
        ping_body
    );
    let (status, headers, body) = client.send_and_read(chunked_ping.as_bytes());
    assert_eq!(status, 200);
    assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));
    let parsed: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(parsed["id"], 12);
}

#[test]
fn keep_alive_revalidates_origin_host_auth_and_session_on_every_request() {
    let launch_cred = LaunchSecret::generate().expect("generate launch credential");
    let valid_auth = format!("Bearer {}", launch_cred.as_str());
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(
        orch,
        StreamableHttpConfig::default().with_launch_secret(launch_cred),
    )
    .expect("bind loopback HTTP server");
    let addr = handle.local_addr();
    let valid_origin = format!("http://127.0.0.1:{}", addr.port());

    let init_and_connect = || -> (KeepAliveClient, String) {
        let mut client = KeepAliveClient::connect(addr);
        let (status, headers, _) = client.send_and_read(&build_post_mcp(
            addr,
            &[
                ("Origin", valid_origin.as_str()),
                ("Authorization", valid_auth.as_str()),
            ],
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
        ));
        assert_eq!(status, 200);
        assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));
        let sid = header_value(&headers, "mcp-session-id")
            .expect("session id")
            .to_owned();
        (client, sid)
    };

    // A. Bad Origin on 2nd request -> 403 + Connection: close + socket closed
    let (mut client, sid) = init_and_connect();
    let (status, headers, _) = client.send_and_read(&build_post_mcp(
        addr,
        &[
            ("Origin", "https://evil.example"),
            ("Authorization", valid_auth.as_str()),
            ("Mcp-Session-Id", &sid),
        ],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    ));
    assert_eq!(status, 403);
    assert_eq!(header_value(&headers, "connection"), Some("close"));
    client.assert_closed(Duration::from_secs(1));

    // B. Cross-port Host on 2nd request -> 403 + Connection: close + socket closed
    let (mut client, sid) = init_and_connect();
    let ping_body = json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }).to_string();
    let bad_host_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:1\r\nAuthorization: {valid_auth}\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
        ping_body.len()
    );
    let (status, headers, _) = client.send_and_read(bad_host_req.as_bytes());
    assert_eq!(status, 403);
    assert_eq!(header_value(&headers, "connection"), Some("close"));
    client.assert_closed(Duration::from_secs(1));

    // C. Missing Authorization header on 2nd request -> 401 + Connection: close + socket closed
    let (mut client, sid) = init_and_connect();
    let (status, headers, _) = client.send_and_read(&build_post_mcp(
        addr,
        &[("Origin", valid_origin.as_str()), ("Mcp-Session-Id", &sid)],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    ));
    assert_eq!(status, 401);
    assert_eq!(header_value(&headers, "connection"), Some("close"));
    client.assert_closed(Duration::from_secs(1));

    // D. Wrong Authorization header on 2nd request -> 401 + Connection: close + socket closed
    let (mut client, sid) = init_and_connect();
    let (status, headers, _) = client.send_and_read(&build_post_mcp(
        addr,
        &[
            ("Origin", valid_origin.as_str()),
            ("Authorization", "Bearer wrong-credential-value"),
            ("Mcp-Session-Id", &sid),
        ],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    ));
    assert_eq!(status, 401);
    assert_eq!(header_value(&headers, "connection"), Some("close"));
    client.assert_closed(Duration::from_secs(1));

    // E. Missing Mcp-Session-Id on 2nd request -> 400 + Connection: close + socket closed
    let (mut client, _sid) = init_and_connect();
    let (status, headers, _) = client.send_and_read(&build_post_mcp(
        addr,
        &[
            ("Origin", valid_origin.as_str()),
            ("Authorization", valid_auth.as_str()),
        ],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    ));
    assert_eq!(status, 400);
    assert_eq!(header_value(&headers, "connection"), Some("close"));
    client.assert_closed(Duration::from_secs(1));

    // F. Deleted Mcp-Session-Id reused on 3rd request on SAME socket -> 404 + Connection: close
    let (mut client, sid) = init_and_connect();
    let del_req = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {valid_origin}\r\nAuthorization: {valid_auth}\r\nMcp-Session-Id: {sid}\r\n\r\n",
        addr.port()
    );
    let (status, headers, _) = client.send_and_read(del_req.as_bytes());
    assert_eq!(status, 204);
    assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));

    let (status, headers, _) = client.send_and_read(&build_post_mcp(
        addr,
        &[
            ("Origin", valid_origin.as_str()),
            ("Authorization", valid_auth.as_str()),
            ("Mcp-Session-Id", &sid),
        ],
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }),
    ));
    assert_eq!(status, 404);
    assert_eq!(header_value(&headers, "connection"), Some("close"));
    client.assert_closed(Duration::from_secs(1));
}

#[test]
fn keep_alive_enforces_bounded_request_cap_with_explicit_connection_close() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(
        orch,
        StreamableHttpConfig::default().with_max_requests_per_connection(3),
    )
    .expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    let mut client = KeepAliveClient::connect(addr);

    // Request 1 of 3 -> keep-alive
    let (status, headers, _) = client.send_and_read(&build_post_mcp(
        addr,
        &[],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
    ));
    assert_eq!(status, 200);
    assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));
    let sid = header_value(&headers, "mcp-session-id")
        .expect("session id")
        .to_owned();

    // Request 2 of 3 -> keep-alive
    let (status, headers, _) = client.send_and_read(&build_post_mcp(
        addr,
        &[("Mcp-Session-Id", &sid)],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    ));
    assert_eq!(status, 200);
    assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));

    // Request 3 of 3 (cap reached) -> explicit Connection: close + server closes socket
    let (status, headers, _) = client.send_and_read(&build_post_mcp(
        addr,
        &[("Mcp-Session-Id", &sid)],
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }),
    ));
    assert_eq!(status, 200);
    assert_eq!(header_value(&headers, "connection"), Some("close"));
    client.assert_closed(Duration::from_secs(1));
}

#[test]
fn keep_alive_closes_cleanly_on_idle_timeout_without_spurious_408() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(
        orch,
        StreamableHttpConfig::default().with_keep_alive_idle_timeout(Duration::from_millis(120)),
    )
    .expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    let mut client = KeepAliveClient::connect(addr);
    let (status, headers, _) = client.send_and_read(&build_post_mcp(
        addr,
        &[],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
    ));
    assert_eq!(status, 200);
    assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));

    // Sitting idle past 120ms closes the socket cleanly with EOF (no spurious 408 response).
    let start = Instant::now();
    client.assert_closed(Duration::from_secs(2));
    assert!(
        start.elapsed() >= Duration::from_millis(80),
        "idle timeout should wait before closing"
    );
}

#[test]
fn keep_alive_honors_client_connection_close_opt_out_and_parse_errors() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = StreamableHttpServer::bind(orch, StreamableHttpConfig::default())
        .expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    // 1. Explicit client Connection: close opt-out
    let mut client = KeepAliveClient::connect(addr);
    let (status, headers, _) = client.send_and_read(&build_post_mcp(
        addr,
        &[("Connection", "close")],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
    ));
    assert_eq!(status, 200);
    assert_eq!(header_value(&headers, "connection"), Some("close"));
    client.assert_closed(Duration::from_secs(1));

    // 2. Malformed HTTP request on 2nd request over keep-alive socket -> 400 + Connection: close
    let mut client = KeepAliveClient::connect(addr);
    let (status, headers, _) = client.send_and_read(&build_post_mcp(
        addr,
        &[],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize" }),
    ));
    assert_eq!(status, 200);
    assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));

    let (status, headers, _) = client.send_and_read(b"BROKEN_REQUEST_LINE\r\n\r\n");
    assert_eq!(status, 400);
    assert_eq!(header_value(&headers, "connection"), Some("close"));
    client.assert_closed(Duration::from_secs(1));
}

#[test]
fn keep_alive_transitions_cleanly_to_get_mcp_sse_streaming_mode() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let cfg = StreamableHttpConfig {
        sse_keepalive_interval: Duration::from_millis(60),
        ..StreamableHttpConfig::default()
    };
    let handle = StreamableHttpServer::bind(orch, cfg).expect("bind loopback HTTP server");
    let addr = handle.local_addr();

    // 1. POST /mcp initialize on TCP connection -> Connection: keep-alive
    let mut client = KeepAliveClient::connect(addr);
    let (status, headers, _) = client.send_and_read(&build_post_mcp(
        addr,
        &[],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
    ));
    assert_eq!(status, 200);
    assert_eq!(header_value(&headers, "connection"), Some("keep-alive"));
    let sid = header_value(&headers, "mcp-session-id")
        .expect("session id")
        .to_owned();

    // 2. Upgrade the SAME TCP connection to GET /mcp SSE streaming mode
    let sse_req = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nMcp-Session-Id: {sid}\r\nAccept: text/event-stream\r\n\r\n",
        addr.port()
    );
    client
        .stream
        .write_all(sse_req.as_bytes())
        .expect("write GET /mcp SSE request");
    client.stream.flush().expect("flush SSE request");

    let mut received = String::new();
    let mut tmp = [0u8; 512];
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if received.contains("Content-Type: text/event-stream")
            && received.contains(": keepalive\n\n")
        {
            break;
        }
        match client.stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => received.push_str(&String::from_utf8_lossy(&tmp[..n])),
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                continue;
            }
            Err(err) => panic!("unexpected SSE read error: {err:?}"),
        }
    }

    assert!(
        received.contains("HTTP/1.1 200 OK"),
        "expected HTTP 200 SSE status, got: {received:?}"
    );
    assert!(
        received.contains("Content-Type: text/event-stream"),
        "expected text/event-stream header, got: {received:?}"
    );
    assert!(
        received.contains(": keepalive\n\n"),
        "expected SSE keepalive heartbeat, got: {received:?}"
    );
}
