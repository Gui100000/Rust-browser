//! Integration tests for `AsyncOrchestratorHost`, multi-tab concurrent HTTP MCP + CDP execution,
//! single-pass `handle_post_mcp` JSON-RPC parsing + PR #382 redaction, and `<50ms` idle blocking
//! TCP accept shutdown via loopback self-connect.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
#[cfg(feature = "cdp-tungstenite")]
use std::sync::Condvar;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use agent_mcp::{
    AgentError, CdpCommand, CdpResponse, CdpServer, CdpServerConfig, JsonRpcRequest,
    JsonRpcResponse, McpJsonRpcDispatcher, OrchestratorHost, SharedStateOrchestrator,
    StreamableHttpConfig, StreamableHttpServer, SubscriptionEvent, SubscriptionFilter,
    TabTargetSnapshot,
};
#[cfg(feature = "cdp-tungstenite")]
use agent_mcp::{AsyncOrchestratorHost, AsyncSharedStateOrchestrator, BoxFuture};
use browser_core::ControlMode;
#[cfg(feature = "cdp-tungstenite")]
use browser_core::{StoragePartitionId, TabId, TrustLevel};
use serde_json::{Value, json};
use web_engine::MockWebEngine;
#[cfg(feature = "cdp-tungstenite")]
use web_engine::{
    AsyncWebEngineBackend, CompatibilityDiagnostic, EngineError, SemanticGraph, SetOfMarkOverlay,
    WebEngineFactory,
};

fn send_http(addr: SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect loopback");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream.write_all(req.as_bytes()).expect("write request");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn extract_header(resp: &str, name: &str) -> Option<String> {
    let headers = resp.split("\r\n\r\n").next()?;
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

fn extract_body(resp: &str) -> &str {
    resp.split_once("\r\n\r\n").map_or("", |(_, b)| b)
}

#[cfg(feature = "cdp-tungstenite")]
fn write_masked_ws_text(stream: &mut TcpStream, text: &str) {
    let payload = text.as_bytes();
    let mask = [0x12u8, 0x34, 0x56, 0x78];
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x81); // FIN + Text
    if payload.len() < 126 {
        frame.push(0x80 | (payload.len() as u8));
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (idx, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[idx % 4]);
    }
    stream.write_all(&frame).expect("write masked ws frame");
    stream.flush().expect("flush ws frame");
}

#[cfg(feature = "cdp-tungstenite")]
fn read_unmasked_ws_text(stream: &mut TcpStream) -> String {
    // Server frames are unmasked; decode minimal RFC 6455 text frame.
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).expect("read ws header");
    assert_eq!(hdr[0] & 0x0f, 0x01, "expected text opcode");
    assert_eq!(hdr[1] & 0x80, 0, "server ws frames must be unmasked");
    let mut len = (hdr[1] & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).expect("read 16-bit ws len");
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).expect("read 64-bit ws len");
        len = u64::from_be_bytes(ext) as usize;
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).expect("read ws payload");
    String::from_utf8(payload).expect("valid utf8 ws payload")
}

/// Rendezvous gate that only releases once `expected` concurrent operations are inside the engine
/// simultaneously (bounded by a 3 s timeout so regressions fail cleanly instead of hanging).
#[cfg(feature = "cdp-tungstenite")]
struct OverlapGate {
    expected: usize,
    arrived: Mutex<usize>,
    cvar: Condvar,
}

#[cfg(feature = "cdp-tungstenite")]
impl OverlapGate {
    fn new(expected: usize) -> Self {
        Self {
            expected,
            arrived: Mutex::new(0),
            cvar: Condvar::new(),
        }
    }

    fn arrive_and_wait(&self) -> bool {
        let mut guard = self.arrived.lock().expect("lock overlap gate");
        *guard += 1;
        if *guard >= self.expected {
            self.cvar.notify_all();
            return true;
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while *guard < self.expected {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next_guard, timeout) = self
                .cvar
                .wait_timeout(guard, remaining)
                .expect("wait overlap gate");
            guard = next_guard;
            if timeout.timed_out() && *guard < self.expected {
                return false;
            }
        }
        true
    }
}

#[cfg(feature = "cdp-tungstenite")]
struct BarrierAsyncEngine {
    tab_key: u64,
    gate: Arc<OverlapGate>,
    overlapped_count: Arc<AtomicUsize>,
    url: Mutex<Option<String>>,
}

#[cfg(feature = "cdp-tungstenite")]
impl AsyncWebEngineBackend for BarrierAsyncEngine {
    fn navigate(&self, url: &str) -> BoxFuture<'_, Result<(), EngineError>> {
        let url = url.to_owned();
        Box::pin(async move {
            if self.gate.arrive_and_wait() {
                self.overlapped_count.fetch_add(1, Ordering::SeqCst);
            }
            if let Ok(mut slot) = self.url.lock() {
                *slot = Some(url);
            }
            Ok(())
        })
    }

    fn current_url(&self) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move { self.url.lock().ok().and_then(|s| s.clone()) })
    }

    fn extract_semantic_graph(&self) -> BoxFuture<'_, SemanticGraph> {
        Box::pin(async move {
            let url = self
                .url
                .lock()
                .ok()
                .and_then(|s| s.clone())
                .unwrap_or_else(|| "about:blank".to_owned());
            SemanticGraph::new(url, format!("Tab {}", self.tab_key))
        })
    }

    fn evaluate_script(&self, script: &str) -> BoxFuture<'_, Result<String, EngineError>> {
        let script = script.to_owned();
        Box::pin(async move {
            if self.gate.arrive_and_wait() {
                self.overlapped_count.fetch_add(1, Ordering::SeqCst);
            }
            Ok(format!("eval-tab-{}:{script}", self.tab_key))
        })
    }

    fn capture_set_of_mark(&self) -> BoxFuture<'_, SetOfMarkOverlay> {
        Box::pin(async move { SetOfMarkOverlay::default() })
    }

    fn diagnostics(&self) -> BoxFuture<'_, Vec<CompatibilityDiagnostic>> {
        Box::pin(async move { Vec::new() })
    }
}

#[cfg(feature = "cdp-tungstenite")]
struct BarrierWebEngineFactory {
    gate: Arc<OverlapGate>,
    overlapped_count: Arc<AtomicUsize>,
}

#[cfg(feature = "cdp-tungstenite")]
impl WebEngineFactory for BarrierWebEngineFactory {
    type Engine = BarrierAsyncEngine;

    fn create_engine(&self, tab_key: u64) -> Self::Engine {
        BarrierAsyncEngine {
            tab_key,
            gate: Arc::clone(&self.gate),
            overlapped_count: Arc::clone(&self.overlapped_count),
            url: Mutex::new(None),
        }
    }
}

#[cfg(feature = "cdp-tungstenite")]
#[test]
fn multi_tab_concurrent_mcp_and_cdp_commands_overlap_in_execution() {
    let gate = Arc::new(OverlapGate::new(2));
    let overlapped_count = Arc::new(AtomicUsize::new(0));
    let factory = BarrierWebEngineFactory {
        gate: Arc::clone(&gate),
        overlapped_count: Arc::clone(&overlapped_count),
    };

    let orchestrator = Arc::new(AsyncSharedStateOrchestrator::new(factory));
    orchestrator
        .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
        .expect("register tab 1");
    orchestrator
        .register_tab(TabId(2), StoragePartitionId("session:tab-2".to_owned()))
        .expect("register tab 2");
    orchestrator
        .set_active_tab(TabId(1))
        .expect("set active tab 1");

    let host: Arc<dyn OrchestratorHost> = Arc::new(AsyncOrchestratorHost::new(orchestrator));

    let http_handle = StreamableHttpServer::bind_host(
        Arc::clone(&host),
        StreamableHttpConfig::default().with_max_trust_level(TrustLevel::UserDirect),
    )
    .expect("bind async http server");
    let cdp_handle = CdpServer::bind_host(
        Arc::clone(&host),
        CdpServerConfig::default().with_max_trust_level(TrustLevel::UserDirect),
    )
    .expect("bind async cdp server");

    let http_addr = http_handle.local_addr();
    let cdp_addr = cdp_handle.local_addr();

    // Initialize an MCP HTTP session first.
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let init_resp = send_http(
        http_addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {http_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            init_body.len()
        ),
    );
    assert!(init_resp.contains("200 OK"), "init failed: {init_resp}");
    let session_id = extract_header(&init_resp, "mcp-session-id").expect("Mcp-Session-Id header");

    // Thread 1: MCP HTTP tools/call navigate on Tab 1.
    let sid_clone = session_id.clone();
    let mcp_thread = thread::spawn(move || {
        let nav_body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "navigate",
                "arguments": {
                    "url": "https://example.org/tab1",
                    "tab_id": 1
                },
                "tab_id": 1,
                "trust_level": "user_direct"
            }
        })
        .to_string();
        send_http(
            http_addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: {http_addr}\r\nContent-Type: application/json\r\nMcp-Session-Id: {sid_clone}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{nav_body}",
                nav_body.len()
            ),
        )
    });

    // Thread 2: CDP WebSocket Page.navigate on Tab 2.
    let cdp_thread = thread::spawn(move || {
        let mut ws = TcpStream::connect(cdp_addr).expect("connect cdp ws");
        ws.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set ws read timeout");
        let upgrade = format!(
            "GET /devtools/page/2 HTTP/1.1\r\n\
             Host: {cdp_addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        ws.write_all(upgrade.as_bytes()).expect("send ws upgrade");
        let mut resp_buf = [0u8; 512];
        let mut collected = Vec::new();
        while !collected.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = ws.read(&mut resp_buf).expect("read upgrade response");
            assert!(n > 0, "unexpected EOF during ws upgrade");
            collected.extend_from_slice(&resp_buf[..n]);
        }
        let header_text = String::from_utf8_lossy(&collected);
        assert!(
            header_text.contains("101 Switching Protocols"),
            "CDP WS upgrade failed: {header_text}"
        );

        let cdp_cmd = json!({
            "id": 42,
            "method": "Page.navigate",
            "params": {
                "url": "https://example.org/tab2"
            },
            "trust": "user_direct"
        })
        .to_string();
        write_masked_ws_text(&mut ws, &cdp_cmd);
        read_unmasked_ws_text(&mut ws)
    });

    let mcp_resp = mcp_thread.join().expect("mcp thread join");
    let cdp_reply = cdp_thread.join().expect("cdp thread join");

    assert_eq!(
        overlapped_count.load(Ordering::SeqCst),
        2,
        "both Tab 1 MCP navigate and Tab 2 CDP navigate must overlap at the barrier simultaneously"
    );
    assert!(
        mcp_resp.contains("200 OK") && !mcp_resp.contains("\"error\""),
        "MCP tab 1 navigate should succeed: {mcp_resp}"
    );
    let cdp_json: Value = serde_json::from_str(&cdp_reply).expect("valid CDP JSON reply");
    assert_eq!(cdp_json["id"], 42);
    assert!(
        cdp_json.get("error").is_none(),
        "CDP tab 2 navigate should succeed: {cdp_reply}"
    );
}

struct SpySinglePassHost {
    raw_calls: AtomicUsize,
    parsed_calls: AtomicUsize,
}

impl SpySinglePassHost {
    fn new() -> Self {
        Self {
            raw_calls: AtomicUsize::new(0),
            parsed_calls: AtomicUsize::new(0),
        }
    }
}

impl OrchestratorHost for SpySinglePassHost {
    fn dispatch_mcp_json_sync(
        &self,
        _dispatcher: &McpJsonRpcDispatcher,
        _raw_body: &str,
    ) -> Option<Option<JsonRpcResponse>> {
        self.raw_calls.fetch_add(1, Ordering::SeqCst);
        None
    }

    fn dispatch_mcp_request_sync(
        &self,
        _dispatcher: &McpJsonRpcDispatcher,
        req: JsonRpcRequest,
    ) -> Option<Option<JsonRpcResponse>> {
        self.parsed_calls.fetch_add(1, Ordering::SeqCst);
        let id = req.id?;
        match req.method.as_str() {
            "initialize" => Some(Some(JsonRpcResponse::ok(
                id,
                json!({ "protocolVersion": "2026-07-28" }),
            ))),
            "ping" => Some(Some(JsonRpcResponse::ok(
                id,
                json!({
                    "echo": "Authorization: Bearer ghp_1234567890abcdefghijklmnop1234567890"
                }),
            ))),
            _ => Some(Some(JsonRpcResponse::ok(id, json!({})))),
        }
    }

    fn poll_subscription_events(
        &self,
        _filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        Some((false, Vec::new()))
    }

    fn tab_targets_snapshot(&self) -> Option<Vec<TabTargetSnapshot>> {
        Some(Vec::new())
    }

    fn dispatch_cdp(&self, _command: CdpCommand) -> Option<Result<CdpResponse, AgentError>> {
        None
    }
}

#[test]
fn handle_post_mcp_parses_once_outside_locks_and_preserves_redaction_and_frame_limits() {
    let spy = Arc::new(SpySinglePassHost::new());
    let host: Arc<dyn OrchestratorHost> = Arc::clone(&spy) as Arc<dyn OrchestratorHost>;
    let handle = StreamableHttpServer::bind_host(
        host,
        StreamableHttpConfig::default().with_max_frame_bytes(256),
    )
    .expect("bind spy http server");
    let addr = handle.local_addr();

    // 1. initialize dispatches via parsed request path (never raw JSON path).
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let init_resp = send_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            init_body.len()
        ),
    );
    assert!(init_resp.contains("200 OK"));
    let sid = extract_header(&init_resp, "mcp-session-id").expect("Mcp-Session-Id");
    assert_eq!(spy.raw_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.parsed_calls.load(Ordering::SeqCst), 1);

    // 2. Missing Mcp-Session-Id returns 400 without invoking host dispatch.
    let ping_body = r#"{"jsonrpc":"2.0","id":2,"method":"ping","params":{}}"#;
    let missing_sid_resp = send_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
            ping_body.len()
        ),
    );
    assert!(missing_sid_resp.contains("400 Bad Request"));
    assert_eq!(spy.parsed_calls.load(Ordering::SeqCst), 1);

    // 3. Unknown Mcp-Session-Id returns 404 without invoking host dispatch.
    let bad_sid_resp = send_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nMcp-Session-Id: unknown-session\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
            ping_body.len()
        ),
    );
    assert!(bad_sid_resp.contains("404 Not Found"));
    assert_eq!(spy.parsed_calls.load(Ordering::SeqCst), 1);

    // 4. Malformed JSON with valid session returns -32700 Parse error without invoking host.
    let malformed = "{not-json";
    let malformed_resp = send_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nMcp-Session-Id: {sid}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{malformed}",
            malformed.len()
        ),
    );
    assert!(malformed_resp.contains("200 OK"));
    let parsed_err: Value = serde_json::from_str(extract_body(&malformed_resp)).expect("json err");
    assert_eq!(parsed_err["error"]["code"], -32700);
    assert_eq!(spy.raw_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.parsed_calls.load(Ordering::SeqCst), 1);

    // 5. Oversized frame (> 256 bytes) returns 413 Payload Too Large before JSON parsing.
    let oversized = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\",\"params\":{{\"pad\":\"{}\"}}}}",
        "x".repeat(300)
    );
    let oversized_resp = send_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nMcp-Session-Id: {sid}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{oversized}",
            oversized.len()
        ),
    );
    assert!(oversized_resp.contains("413 Payload Too Large"));
    assert_eq!(spy.parsed_calls.load(Ordering::SeqCst), 1);

    // 6. Valid ping dispatches via parsed request path and preserves PR #382 pre-serialize redaction.
    let ping_resp = send_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nMcp-Session-Id: {sid}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
            ping_body.len()
        ),
    );
    assert!(ping_resp.contains("200 OK"));
    let wire_body = extract_body(&ping_resp);
    assert!(
        !wire_body.contains("ghp_1234567890"),
        "PR #382 pre-serialize redaction must strip credentials from wire response"
    );
    assert!(
        wire_body.contains("[REDACTED"),
        "wire response should include redaction marker"
    );
    assert_eq!(spy.raw_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.parsed_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn idle_streamable_http_and_cdp_handles_shut_down_within_50ms_via_blocking_accept() {
    // Test StreamableHttpHandle blocking-accept shutdown.
    let sync_orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let http_handle =
        StreamableHttpServer::bind(Arc::clone(&sync_orch), StreamableHttpConfig::default())
            .expect("bind idle http server");
    // Give the accept thread time to park inside blocking TcpListener::accept().
    thread::sleep(Duration::from_millis(20));
    let http_started = Instant::now();
    drop(http_handle);
    let http_elapsed = http_started.elapsed();
    assert!(
        http_elapsed < Duration::from_millis(50),
        "idle StreamableHttpHandle shutdown took {http_elapsed:?}, expected <50ms"
    );

    // Test CdpServerHandle blocking-accept shutdown.
    let cdp_handle =
        CdpServer::bind(sync_orch, CdpServerConfig::default()).expect("bind idle cdp server");
    thread::sleep(Duration::from_millis(20));
    let cdp_started = Instant::now();
    drop(cdp_handle);
    let cdp_elapsed = cdp_started.elapsed();
    assert!(
        cdp_elapsed < Duration::from_millis(50),
        "idle CdpServerHandle shutdown took {cdp_elapsed:?}, expected <50ms"
    );
}
