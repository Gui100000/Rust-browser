//! Regression tests for loopback transport fail-closed header validation and error-path parity
//! across `cdp_server`, `http_transport`, and `rmcp_transport`:
//! - CDP `Host` bound-port pinning, duplicate `Host` rejection, IPv6 `[::1]:port` acceptance,
//!   and case-insensitive header name matching.
//! - Duplicate `Authorization` header rejection on both `http_transport` and `rmcp_transport`.
//! - Success-gated SSE subscription filter updates on `rmcp_transport` (`subscriptions/listen`).

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_mcp::{
    CdpServer, CdpServerConfig, LaunchSecret, SharedStateOrchestrator, StreamableHttpConfig,
    StreamableHttpServer,
};
use browser_core::{ControlMode, TrustLevel};
use serde_json::{Value, json};
use web_engine::MockWebEngine;

fn send_raw_http(addr: SocketAddr, raw: &str) -> (u16, Vec<(String, String)>, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to loopback server");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set read timeout");
    stream
        .write_all(raw.as_bytes())
        .expect("write raw HTTP request");
    stream.flush().expect("flush raw HTTP request");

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
    let headers = lines
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    (status_code, headers, body.to_owned())
}

fn post_mcp_raw_headers(
    addr: SocketAddr,
    extra_headers: &[(&str, &str)],
    payload: &Value,
) -> (u16, Vec<(String, String)>, String) {
    let body = payload.to_string();
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        addr.port(),
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body);
    send_raw_http(addr, &req)
}

#[test]
fn cdp_host_header_pins_bound_port_rejects_duplicates_and_accepts_ipv6_loopback() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let handle = CdpServer::bind(orch, CdpServerConfig::default()).expect("bind CDP server");
    let addr = handle.local_addr();
    let port = addr.port();
    let wrong_port = if port == u16::MAX { port - 1 } else { port + 1 };

    // 1. Exact bound port passes.
    let (status, _, _) = send_raw_http(
        addr,
        &format!(
            "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(status, 200, "exact bound IPv4 loopback Host must pass");

    // 2. IPv6 loopback `[::1]:port` and mixed-case header name pass.
    let (status, _, _) = send_raw_http(
        addr,
        &format!("GET /json/version HTTP/1.1\r\nhOsT: [::1]:{port}\r\nConnection: close\r\n\r\n"),
    );
    assert_eq!(
        status, 200,
        "IPv6 loopback [::1]:port with mixed-case Host header name must pass"
    );

    // 3. Wrong-port loopback Host headers are rejected fail-closed with 403.
    for bad_host in [
        format!("127.0.0.1:{wrong_port}"),
        format!("localhost:{wrong_port}"),
        format!("[::1]:{wrong_port}"),
        "127.0.0.1".to_owned(),
        "[::1]".to_owned(),
    ] {
        let (status, _, _) = send_raw_http(
            addr,
            &format!("GET /json/version HTTP/1.1\r\nHost: {bad_host}\r\nConnection: close\r\n\r\n"),
        );
        assert_eq!(
            status, 403,
            "CDP must reject cross-port or unpinned Host `{bad_host}` with 403 Forbidden"
        );
    }

    // 4. Duplicate Host headers (including mixed-case) are rejected fail-closed.
    let (status, _, _) = send_raw_http(
        addr,
        &format!(
            "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nhOsT: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        status == 400 || status == 403,
        "CDP must reject duplicate Host headers fail-closed, got {status}"
    );
}

#[test]
fn http_transport_rejects_duplicate_authorization_headers_fail_closed() {
    let orch = Arc::new(Mutex::new(SharedStateOrchestrator::new(
        MockWebEngine::new(),
        ControlMode::AutonomousAgent,
    )));
    let secret = LaunchSecret::generate().expect("generate launch secret");
    let valid_auth = format!("Bearer {}", secret.as_str());
    let cfg = StreamableHttpConfig::default()
        .with_launch_secret(secret)
        .with_max_trust_level(TrustLevel::UserDirect);
    let handle = StreamableHttpServer::bind(orch, cfg).expect("bind sync HTTP server");
    let addr = handle.local_addr();
    let init_payload = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" });

    // Single valid Authorization header (case-insensitive header name) succeeds.
    let (status, _, _) = post_mcp_raw_headers(
        addr,
        &[("aUtHoRiZaTiOn", valid_auth.as_str())],
        &init_payload,
    );
    assert_eq!(
        status, 200,
        "single valid Authorization header must succeed"
    );

    // Duplicate identical valid Authorization headers must be rejected with 401.
    let (status, _, _) = post_mcp_raw_headers(
        addr,
        &[
            ("Authorization", valid_auth.as_str()),
            ("authorization", valid_auth.as_str()),
        ],
        &init_payload,
    );
    assert_eq!(
        status, 401,
        "duplicate valid Authorization headers must fail closed with 401"
    );

    // Valid Authorization followed by bogus Authorization must be rejected with 401.
    let (status, _, _) = post_mcp_raw_headers(
        addr,
        &[
            ("Authorization", valid_auth.as_str()),
            ("AUTHORIZATION", "Bearer forged-token"),
        ],
        &init_payload,
    );
    assert_eq!(
        status, 401,
        "valid + forged duplicate Authorization headers must fail closed with 401"
    );
}

#[cfg(feature = "rmcp-transport")]
mod rmcp_parity_tests {
    use std::io::{BufRead, BufReader};
    use std::time::Instant;

    use agent_mcp::{
        AsyncMcpServerInterface, AsyncSharedStateOrchestrator, McpToolCall,
        RmcpStreamableHttpServer,
    };
    use browser_core::{StoragePartitionId, TabId};
    use web_engine::{AsyncMockWebEngine, WebEngineFactory};

    use super::*;

    #[derive(Clone, Default)]
    struct MockFactory;

    impl WebEngineFactory for MockFactory {
        type Engine = AsyncMockWebEngine;

        fn create_engine(&self, _tab_key: u64) -> Self::Engine {
            AsyncMockWebEngine::new()
        }
    }

    fn header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rmcp_transport_rejects_duplicate_authorization_headers_fail_closed() {
        let orch = Arc::new(AsyncSharedStateOrchestrator::new(MockFactory));
        orch.register_tab(TabId(1), StoragePartitionId("tab-1".to_owned()))
            .expect("register tab");

        let secret = LaunchSecret::generate().expect("generate launch secret");
        let valid_auth = format!("Bearer {}", secret.as_str());
        let cfg = StreamableHttpConfig::default()
            .with_launch_secret(secret)
            .with_max_trust_level(TrustLevel::UserDirect);
        let handle = RmcpStreamableHttpServer::bind(Arc::clone(&orch), cfg)
            .await
            .expect("bind rmcp HTTP server");
        let addr = handle.local_addr();
        let init_payload = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" });

        // Single valid Authorization header (mixed-case header name) succeeds.
        let auth_ok = valid_auth.clone();
        let payload_ok = init_payload.clone();
        let (status, _, _) = tokio::task::spawn_blocking(move || {
            post_mcp_raw_headers(addr, &[("aUtHoRiZaTiOn", auth_ok.as_str())], &payload_ok)
        })
        .await
        .expect("join single auth");
        assert_eq!(
            status, 200,
            "single valid Authorization header must succeed"
        );

        // Duplicate identical valid Authorization headers fail closed with 401.
        let auth_dup = valid_auth.clone();
        let payload_dup = init_payload.clone();
        let (status, _, _) = tokio::task::spawn_blocking(move || {
            post_mcp_raw_headers(
                addr,
                &[
                    ("Authorization", auth_dup.as_str()),
                    ("authorization", auth_dup.as_str()),
                ],
                &payload_dup,
            )
        })
        .await
        .expect("join duplicate valid auth");
        assert_eq!(
            status, 401,
            "rmcp_transport must reject duplicate valid Authorization headers with 401"
        );

        // Valid + forged Authorization headers fail closed with 401.
        let auth_mix = valid_auth.clone();
        let (status, _, _) = tokio::task::spawn_blocking(move || {
            post_mcp_raw_headers(
                addr,
                &[
                    ("Authorization", auth_mix.as_str()),
                    ("AUTHORIZATION", "Bearer forged-token"),
                ],
                &init_payload,
            )
        })
        .await
        .expect("join mixed duplicate auth");
        assert_eq!(
            status, 401,
            "rmcp_transport must reject valid + forged duplicate Authorization headers with 401"
        );

        handle.join().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rmcp_failed_subscriptions_listen_preserves_existing_sse_filter() {
        let orch = Arc::new(AsyncSharedStateOrchestrator::new(MockFactory));
        orch.register_tab(TabId(1), StoragePartitionId("tab-1".to_owned()))
            .expect("register tab 1");

        let cfg = StreamableHttpConfig::default().with_max_trust_level(TrustLevel::UserDirect);
        let handle = RmcpStreamableHttpServer::bind(Arc::clone(&orch), cfg)
            .await
            .expect("bind rmcp HTTP server");
        let addr = handle.local_addr();

        // 1. Initialize MCP session.
        let (status, headers, _) = tokio::task::spawn_blocking(move || {
            post_mcp_raw_headers(
                addr,
                &[],
                &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }),
            )
        })
        .await
        .expect("join initialize");
        assert_eq!(status, 200);
        let sid = header_ci(&headers, "mcp-session-id")
            .expect("Mcp-Session-Id header")
            .to_owned();

        // 2. Establish a valid SSE filter targeting TabId(1).
        let sid_valid = sid.clone();
        let (status, _, body) = tokio::task::spawn_blocking(move || {
            post_mcp_raw_headers(
                addr,
                &[("Mcp-Session-Id", sid_valid.as_str())],
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "subscriptions/listen",
                    "params": { "tab_id": 1 }
                }),
            )
        })
        .await
        .expect("join valid listen");
        assert_eq!(status, 200);
        let valid_resp: Value = serde_json::from_str(&body).expect("valid listen JSON");
        assert!(
            valid_resp.get("error").is_none(),
            "valid subscriptions/listen must succeed, got: {valid_resp}"
        );

        // 3. Send a failing subscriptions/listen referencing a non-existent TabId(99999).
        // `parse_subscription_filter` succeeds, but dispatch returns a JSON-RPC error.
        // The active SSE filter MUST remain pinned to TabId(1).
        let sid_fail = sid.clone();
        let (status, _, body) = tokio::task::spawn_blocking(move || {
            post_mcp_raw_headers(
                addr,
                &[("Mcp-Session-Id", sid_fail.as_str())],
                &json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "subscriptions/listen",
                    "params": { "tab_id": 99999 }
                }),
            )
        })
        .await
        .expect("join failing listen");
        assert_eq!(status, 200);
        let fail_resp: Value = serde_json::from_str(&body).expect("failing listen JSON");
        assert!(
            fail_resp.get("error").is_some(),
            "unknown tab_id subscriptions/listen must return JSON-RPC error, got: {fail_resp}"
        );

        // 4. Open GET /mcp SSE stream and trigger a TabId(1) navigation event.
        // If the failed call had overwritten the filter with TabId(99999), this event would
        // be suppressed.
        let sid_sse = sid.clone();
        let sse_task = tokio::task::spawn_blocking(move || {
            let mut stream = TcpStream::connect(addr).expect("connect SSE");
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("set SSE timeout");
            let req = format!(
                "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid_sse}\r\n\r\n",
                addr.port()
            );
            stream.write_all(req.as_bytes()).expect("write SSE request");
            stream.flush().expect("flush SSE request");

            let mut reader = BufReader::new(stream);
            let mut collected = String::new();
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline && !collected.contains("filter-preserved-event") {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => collected.push_str(&line),
                    Err(_) => break,
                }
            }
            collected
        });

        // Wait briefly for SSE stream to attach, then emit a TabId(1) navigation event.
        tokio::time::sleep(Duration::from_millis(80)).await;
        orch.handle_tool_call(McpToolCall::navigate(
            "https://example.org/filter-preserved-event",
            TrustLevel::UserDirect,
        ))
        .await
        .expect("navigate tab 1");

        let sse_output = sse_task.await.expect("join SSE reader");
        assert!(
            sse_output.contains("filter-preserved-event"),
            "active SSE filter for TabId(1) must remain intact after failed subscriptions/listen; got: {sse_output:?}"
        );

        handle.join().await;
    }
}
