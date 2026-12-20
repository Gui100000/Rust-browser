//! Wave 20 Slot H integration tests:
//! - `SubscriptionEventWaitFuture` repeated poll+drop leaves `active_waiter_count() == 0`.
//! - Multi-tab async `subscriptions/listen` and `RmcpDispatchTarget::poll_subscription_events_since`
//!   enforce per-tab Zero-Token Sleep (`paused = true` for paused tab while another tab is active).
//! - Unfiltered `GET /mcp` SSE stream wakes promptly when a non-active tab resumes, and releases
//!   its `Semaphore` connection permit immediately on `DELETE /mcp` or client TCP close without
//!   waiting for `sse_keepalive_interval`.
//! - Async stdio `Content-Length` framing (`serve_rmcp_stdio_io`) rejects >32 headers and huge
//!   `Content-Length` values fail-closed without hanging on open streams.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AsyncSharedStateOrchestrator, McpJsonRpcDispatcher, SubscriptionEventNotifier,
    SubscriptionFilter,
};
use browser_core::{ControlMode, HandoffReason, StoragePartitionId, TabId, TrustLevel};
use serde_json::json;
use web_engine::{AsyncMockWebEngine, WebEngineFactory};

#[derive(Clone, Default)]
struct MockFactory;

impl WebEngineFactory for MockFactory {
    type Engine = AsyncMockWebEngine;

    fn create_engine(&self, _tab_key: u64) -> Self::Engine {
        AsyncMockWebEngine::new()
    }
}

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = std::pin::pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected immediately ready future"),
    }
}

#[test]
fn subscription_event_wait_future_poll_and_drop_leaves_zero_waiters() {
    let notifier = SubscriptionEventNotifier::new();
    let gen0 = notifier.current_generation();
    let mut cx = Context::from_waker(Waker::noop());

    for _ in 0..32 {
        let mut f1 = notifier.wait_async(gen0);
        let mut f2 = notifier.wait_async(gen0);
        assert_eq!(Pin::new(&mut f1).poll(&mut cx), Poll::Pending);
        assert_eq!(Pin::new(&mut f2).poll(&mut cx), Poll::Pending);
        assert_eq!(notifier.active_waiter_count(), 2);
        drop(f1);
        assert_eq!(notifier.active_waiter_count(), 1);
        drop(f2);
        assert_eq!(notifier.active_waiter_count(), 0);
    }
}

#[test]
fn async_multi_tab_subscriptions_listen_enforces_per_tab_zero_token_sleep() {
    let orch = AsyncSharedStateOrchestrator::new(MockFactory)
        .with_initial_mode(ControlMode::AutonomousAgent);
    let tab1 = TabId(1);
    let tab2 = TabId(2);
    orch.register_tab(tab1, StoragePartitionId("p1".to_owned()))
        .expect("register tab1");
    orch.register_tab(tab2, StoragePartitionId("p2".to_owned()))
        .expect("register tab2");

    // Pause only tab2 while tab1 remains active.
    orch.trigger_human_handoff(tab2, HandoffReason::CaptchaDetected, "Solve CAPTCHA")
        .expect("trigger tab2 handoff");

    assert!(orch.can_emit_agent_updates_for_tab(tab1));
    assert!(!orch.can_emit_agent_updates_for_tab(tab2));
    assert!(orch.is_paused_for_filter(&SubscriptionFilter {
        tab_id: Some(tab2),
        ..SubscriptionFilter::default()
    }));
    assert!(!orch.is_paused_for_filter(&SubscriptionFilter {
        tab_id: Some(tab1),
        ..SubscriptionFilter::default()
    }));
    assert!(!orch.is_paused_for_filter(&SubscriptionFilter::default()));

    let dispatcher = McpJsonRpcDispatcher::new().with_max_trust_level(TrustLevel::UserDirect);

    // Filtered to paused tab2 must return paused = true even while tab1 is active.
    let resp_tab2 = block_on_ready(
        dispatcher.handle_raw_json_async(
            &orch,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "subscriptions/listen",
                "params": { "tab_id": tab2.0 }
            })
            .to_string(),
        ),
    )
    .expect("tab2 listen response");
    assert!(resp_tab2.error.is_none());
    assert_eq!(
        resp_tab2.result.as_ref().expect("result")["paused_for_human"],
        true
    );

    // Filtered to active tab1 must return paused_for_human = false.
    let resp_tab1 = block_on_ready(
        dispatcher.handle_raw_json_async(
            &orch,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "subscriptions/listen",
                "params": { "tab_id": tab1.0 }
            })
            .to_string(),
        ),
    )
    .expect("tab1 listen response");
    assert!(resp_tab1.error.is_none());
    assert_eq!(
        resp_tab1.result.as_ref().expect("result")["paused_for_human"],
        false
    );

    // Unfiltered listen while tab1 is active must return paused_for_human = false.
    let resp_all = block_on_ready(
        dispatcher.handle_raw_json_async(
            &orch,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "subscriptions/listen",
                "params": {}
            })
            .to_string(),
        ),
    )
    .expect("unfiltered listen response");
    assert!(resp_all.error.is_none());
    assert_eq!(
        resp_all.result.as_ref().expect("result")["paused_for_human"],
        false
    );

    // Sanity check nonexistent tab returns false from can_emit_agent_updates_for_tab.
    assert!(!orch.can_emit_agent_updates_for_tab(TabId(9999)));
}

#[cfg(feature = "rmcp-transport")]
mod rmcp_transport_tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use agent_mcp::{
        AsyncSharedStateOrchestrator, JsonRpcFraming, RmcpDispatchTarget, RmcpStreamableHttpServer,
        StdioTransportConfig, StreamableHttpConfig, SubscriptionFilter, serve_rmcp_stdio_io,
    };
    use browser_core::{
        ControlMode, HandoffReason, HandoffResolution, StoragePartitionId, TabId, TrustLevel,
    };
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    use super::MockFactory;

    async fn send_http_request(
        addr: SocketAddr,
        raw: &str,
    ) -> (u16, Vec<(String, String)>, String) {
        let mut stream = TcpStream::connect(addr).await.expect("connect loopback");
        stream
            .write_all(raw.as_bytes())
            .await
            .expect("write request");
        stream.flush().await.expect("flush");
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut buf)).await;
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let mut lines = head.lines();
        let status = lines
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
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

    async fn post_json_async(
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
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(&body);
        send_http_request(addr, &req).await
    }

    fn header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn poll_subscription_events_since_respects_per_tab_zero_token_sleep() {
        let orch = AsyncSharedStateOrchestrator::new(MockFactory)
            .with_initial_mode(ControlMode::AutonomousAgent);
        let tab1 = TabId(1);
        let tab2 = TabId(2);
        orch.register_tab(tab1, StoragePartitionId("p1".to_owned()))
            .expect("tab1");
        orch.register_tab(tab2, StoragePartitionId("p2".to_owned()))
            .expect("tab2");

        orch.trigger_human_handoff(tab2, HandoffReason::CaptchaDetected, "Solve CAPTCHA")
            .expect("pause tab2");

        let mut cursor_tab2 = 0u64;
        let (paused_tab2, events_tab2) = orch
            .poll_subscription_events_since(
                &mut cursor_tab2,
                &SubscriptionFilter {
                    tab_id: Some(tab2),
                    ..SubscriptionFilter::default()
                },
            )
            .expect("poll tab2");
        assert!(paused_tab2);
        assert!(events_tab2.is_empty());

        let mut cursor_tab1 = 0u64;
        let (paused_tab1, _) = orch
            .poll_subscription_events_since(
                &mut cursor_tab1,
                &SubscriptionFilter {
                    tab_id: Some(tab1),
                    ..SubscriptionFilter::default()
                },
            )
            .expect("poll tab1");
        assert!(!paused_tab1);
    }

    #[tokio::test]
    async fn unfiltered_sse_wakes_on_non_active_tab_resume_and_releases_permits_on_delete_and_close()
     {
        let orch = Arc::new(
            AsyncSharedStateOrchestrator::new(MockFactory)
                .with_initial_mode(ControlMode::AutonomousAgent),
        );
        let tab1 = TabId(1);
        let tab2 = TabId(2);
        orch.register_tab(tab1, StoragePartitionId("p1".to_owned()))
            .expect("tab1");
        orch.register_tab(tab2, StoragePartitionId("p2".to_owned()))
            .expect("tab2");
        assert_eq!(orch.active_tab_id(), Some(tab1));

        // Pause BOTH tabs so unfiltered SSE enters Zero-Token Sleep while active tab is tab1.
        orch.trigger_human_handoff(tab1, HandoffReason::UserRequested, "Pause tab 1")
            .expect("pause tab1");
        orch.trigger_human_handoff(tab2, HandoffReason::CaptchaDetected, "Pause tab 2")
            .expect("pause tab2");

        let cfg = StreamableHttpConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_concurrent_connections: 2,
            sse_keepalive_interval: Duration::from_secs(10),
            max_trust_level: TrustLevel::UserDirect,
            ..StreamableHttpConfig::default()
        };
        let handle = RmcpStreamableHttpServer::bind(Arc::clone(&orch), cfg)
            .await
            .expect("bind rmcp http server");
        let addr = handle.local_addr();

        // 1. Initialize session.
        let (status, headers, _) = post_json_async(
            addr,
            &[],
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            }),
        )
        .await;
        assert_eq!(status, 200);
        let sid = header_ci(&headers, "mcp-session-id")
            .expect("session id")
            .to_owned();

        // 2. Open unfiltered GET /mcp SSE stream (occupies 1 of 2 permits).
        let sse_stream = TcpStream::connect(addr).await.expect("connect sse");
        let (sse_read, mut sse_write) = sse_stream.into_split();
        let sse_req = format!(
            "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid}\r\n\r\n",
            addr.port()
        );
        sse_write
            .write_all(sse_req.as_bytes())
            .await
            .expect("write sse request");
        sse_write.flush().await.expect("flush sse");

        let mut reader = BufReader::new(sse_read);
        // Read until ": zero-token-sleep" comment confirming SSE is parked in Zero-Token Sleep.
        let mut saw_sleep_comment = false;
        let mut line = String::new();
        for _ in 0..16 {
            line.clear();
            let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
                .await
                .expect("read sse header/comment timeout")
                .expect("read sse line");
            assert!(n > 0, "unexpected EOF before zero-token-sleep comment");
            if line.contains(": zero-token-sleep") {
                saw_sleep_comment = true;
                break;
            }
        }
        assert!(saw_sleep_comment, "expected : zero-token-sleep comment");

        // 3. Resume ONLY non-active tab2; unfiltered SSE must wake promptly (< 1s, not 10s).
        let wake_start = Instant::now();
        orch.resolve_handoff(tab2, HandoffResolution::Approved, None)
            .expect("resume tab2");

        let mut saw_event = false;
        for _ in 0..16 {
            line.clear();
            let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
                .await
                .expect("read resumed event timeout")
                .expect("read resumed line");
            assert!(n > 0, "unexpected EOF waiting for tab2 resume event");
            if line.starts_with("data: ") && line.contains("\"notifications/resources/updated\"") {
                saw_event = true;
                break;
            }
        }
        assert!(
            saw_event,
            "expected SSE event notification on non-active tab2 resume"
        );
        assert!(
            wake_start.elapsed() < Duration::from_secs(2),
            "unfiltered SSE must wake promptly on non-active tab resume, took {:?}",
            wake_start.elapsed()
        );

        // 4. Send DELETE /mcp; parked SSE must terminate promptly (< 1s) without waiting 10s.
        let delete_start = Instant::now();
        let delete_req = format!(
            "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nMcp-Session-Id: {sid}\r\n\r\n",
            addr.port()
        );
        let (del_status, _, _) = send_http_request(addr, &delete_req).await;
        assert_eq!(del_status, 204);

        let mut tail = Vec::new();
        let eof_res =
            tokio::time::timeout(Duration::from_secs(2), reader.read_to_end(&mut tail)).await;
        assert!(
            eof_res.is_ok(),
            "SSE stream must close promptly on DELETE /mcp without waiting for keepalive"
        );
        assert!(
            delete_start.elapsed() < Duration::from_secs(2),
            "DELETE /mcp SSE shutdown took {:?}",
            delete_start.elapsed()
        );

        handle.join().await;
    }

    #[tokio::test]
    async fn sse_releases_semaphore_permit_promptly_on_tcp_peer_close() {
        let orch = Arc::new(
            AsyncSharedStateOrchestrator::new(MockFactory)
                .with_initial_mode(ControlMode::AutonomousAgent),
        );
        orch.register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
            .expect("tab1");
        // Only 1 concurrent connection permit and a long 10s keepalive interval.
        let cfg = StreamableHttpConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_concurrent_connections: 1,
            sse_keepalive_interval: Duration::from_secs(10),
            max_trust_level: TrustLevel::UserDirect,
            ..StreamableHttpConfig::default()
        };
        let handle = RmcpStreamableHttpServer::bind(Arc::clone(&orch), cfg)
            .await
            .expect("bind rmcp http server");
        let addr = handle.local_addr();

        // Initialize session (consumes and releases the single permit).
        let (status, headers, _) = post_json_async(
            addr,
            &[],
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            }),
        )
        .await;
        assert_eq!(status, 200);
        let sid = header_ci(&headers, "mcp-session-id")
            .expect("session id")
            .to_owned();

        // Open SSE stream occupying the sole Semaphore permit.
        let mut sse_stream = TcpStream::connect(addr).await.expect("connect sse");
        let sse_req = format!(
            "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid}\r\n\r\n",
            addr.port()
        );
        sse_stream
            .write_all(sse_req.as_bytes())
            .await
            .expect("write sse req");
        sse_stream.flush().await.expect("flush sse req");

        let mut head_buf = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(2), sse_stream.read(&mut head_buf))
            .await
            .expect("read sse response headers timeout")
            .expect("read sse response headers");
        assert!(
            String::from_utf8_lossy(&head_buf[..n]).contains("200 OK"),
            "expected 200 OK SSE headers"
        );

        // Close client TCP connection without sending DELETE /mcp.
        let close_start = Instant::now();
        drop(sse_stream);

        // The sole Semaphore permit must be released promptly (well under 10s keepalive).
        let mut acquired_ok = false;
        while close_start.elapsed() < Duration::from_secs(2) {
            let (st, _, _) = post_json_async(
                addr,
                &[("Mcp-Session-Id", &sid)],
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "resources/list",
                    "params": {}
                }),
            )
            .await;
            if st == 200 {
                acquired_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            acquired_ok,
            "expected sole Semaphore permit to be released promptly on TCP close (elapsed {:?})",
            close_start.elapsed()
        );

        // Notifier must have zero leaked waiters after SSE disconnects.
        assert_eq!(orch.subscription_event_notifier().active_waiter_count(), 0);

        handle.join().await;
    }

    #[tokio::test]
    async fn async_stdio_framing_rejects_excess_headers_and_huge_content_length_without_hanging() {
        let orch = AsyncSharedStateOrchestrator::new(MockFactory)
            .with_initial_mode(ControlMode::AutonomousAgent);
        orch.register_tab(TabId(1), StoragePartitionId("p1".to_owned()))
            .expect("tab1");

        // Case 1: >32 headers without blank line on an open duplex stream (no EOF) must fail closed.
        {
            let (mut client_w, server_r) = tokio::io::duplex(64 * 1024);
            let (mut client_r, server_w) = tokio::io::duplex(64 * 1024);

            let cfg = StdioTransportConfig {
                framing: JsonRpcFraming::ContentLength,
                max_frame_bytes: 1024,
                ..StdioTransportConfig::default()
            };

            let mut payload = String::from("Content-Length: 16\r\n");
            for i in 0..300 {
                payload.push_str(&format!("X-Flood-{i}: value\r\n"));
            }
            // Deliberately omit blank line AND keep `client_w` open (no EOF)!
            client_w
                .write_all(payload.as_bytes())
                .await
                .expect("write header flood");
            client_w.flush().await.expect("flush header flood");

            let stats = tokio::time::timeout(
                Duration::from_secs(2),
                serve_rmcp_stdio_io(&orch, BufReader::new(server_r), server_w, cfg),
            )
            .await
            .expect("header flood must fail closed without hanging until EOF")
            .expect("serve_rmcp_stdio_io ok");

            assert_eq!(stats.oversized_frames_rejected, 1);
            assert_eq!(stats.errors_returned, 1);

            let mut out = Vec::new();
            let _ =
                tokio::time::timeout(Duration::from_secs(1), client_r.read_to_end(&mut out)).await;
            let text = String::from_utf8_lossy(&out);
            assert!(
                text.contains("-32600"),
                "expected JSON-RPC invalid request error in response: {text}"
            );
            drop(client_w);
        }

        // Case 2: Huge Content-Length on an open duplex stream (no body, no EOF) must fail closed.
        {
            let (mut client_w, server_r) = tokio::io::duplex(8 * 1024);
            let (mut client_r, server_w) = tokio::io::duplex(8 * 1024);

            let cfg = StdioTransportConfig {
                framing: JsonRpcFraming::ContentLength,
                max_frame_bytes: 1024,
                ..StdioTransportConfig::default()
            };

            // Huge Content-Length (100 MiB) with zero body bytes and `client_w` held open (no EOF).
            client_w
                .write_all(b"Content-Length: 104857600\r\n\r\n")
                .await
                .expect("write huge content-length");
            client_w.flush().await.expect("flush huge content-length");

            let stats = tokio::time::timeout(
                Duration::from_secs(2),
                serve_rmcp_stdio_io(&orch, BufReader::new(server_r), server_w, cfg),
            )
            .await
            .expect("huge Content-Length must fail closed without hanging until EOF")
            .expect("serve_rmcp_stdio_io ok");

            assert_eq!(stats.oversized_frames_rejected, 1);
            assert_eq!(stats.errors_returned, 1);

            let mut out = Vec::new();
            let _ =
                tokio::time::timeout(Duration::from_secs(1), client_r.read_to_end(&mut out)).await;
            let text = String::from_utf8_lossy(&out);
            assert!(
                text.contains("-32600"),
                "expected JSON-RPC invalid request error in response: {text}"
            );
            drop(client_w);
        }
    }
}
