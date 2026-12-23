//! Event-driven `GET /mcp` SSE streaming with Zero-Token Sleep and handoff parking.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::net::TcpStream;
use tokio::sync::Notify;

use crate::governance_core::SubscriptionEventNotifier;
use crate::handoff_gate::HandoffWaitGate;
use crate::http_transport::{HttpRequest, McpSessionStore, StreamableHttpConfig};
use crate::protocol::{JsonRpcNotification, MCP_PROTOCOL_VERSION};

use super::super::RmcpDispatchTarget;
use super::super::codec::{
    write_http_response_async, write_sse_comment_async, write_sse_event_async,
    write_sse_headers_async,
};

pub(super) async fn handle_get_mcp_sse_async<T: RmcpDispatchTarget + ?Sized>(
    stream: &mut TcpStream,
    req: &HttpRequest,
    target: &T,
    sessions: &Arc<Mutex<McpSessionStore>>,
    shutdown: &Arc<Notify>,
    shutdown_flag: &Arc<std::sync::atomic::AtomicBool>,
    config: &StreamableHttpConfig,
) {
    let Some(sid) = req
        .header("mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    else {
        let _ = write_http_response_async(
            stream,
            400,
            "Bad Request",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"missing Mcp-Session-Id header"}"#,
        )
        .await;
        return;
    };

    let valid = sessions
        .lock()
        .map(|mut store| store.touch(&sid))
        .unwrap_or(false);
    if !valid {
        let _ = write_http_response_async(
            stream,
            404,
            "Not Found",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"unknown or terminated Mcp-Session-Id"}"#,
        )
        .await;
        return;
    }

    let extra_headers = [
        ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
        ("Mcp-Session-Id", sid.as_str()),
    ];
    if write_sse_headers_async(stream, &extra_headers)
        .await
        .is_err()
    {
        return;
    }

    let keepalive_interval = config.effective_sse_keepalive_interval();
    let event_notifier = target.subscription_event_notifier();
    let mut last_write = Instant::now();
    let mut was_paused = false;

    while !shutdown_flag.load(std::sync::atomic::Ordering::SeqCst) {
        // Capture generation before checking session existence and subscription state so
        // concurrent DELETE /mcp or tab handoff resume notifications cannot be missed.
        let gen_before = event_notifier
            .as_ref()
            .map(|n| n.current_generation())
            .unwrap_or(0);

        let (filter, mut cursor) = match sessions.lock() {
            Ok(mut store) => match store.get_filter_cursor_and_touch(&sid) {
                Some(pair) => pair,
                None => break,
            },
            Err(_) => break,
        };

        let Some((paused, events)) = target.poll_subscription_events_since(&mut cursor, &filter)
        else {
            break;
        };

        if let Ok(mut store) = sessions.lock() {
            store.update_event_cursor(&sid, cursor);
        }

        if paused {
            if !was_paused {
                was_paused = true;
                if write_sse_comment_async(stream, "zero-token-sleep")
                    .await
                    .is_err()
                {
                    break;
                }
                last_write = Instant::now();
            }
            let remaining = keepalive_interval
                .saturating_sub(last_write.elapsed())
                .max(Duration::from_millis(50));
            let gate = target.handoff_gate(filter.tab_id);
            match park_sse_stream(
                stream,
                shutdown,
                gate.as_deref(),
                event_notifier.as_deref(),
                gen_before,
                remaining,
            )
            .await
            {
                SseParkOutcome::Disconnect => break,
                SseParkOutcome::Wake => {}
                SseParkOutcome::Keepalive => {
                    if write_sse_comment_async(stream, "keepalive").await.is_err() {
                        break;
                    }
                    last_write = Instant::now();
                }
            }
        } else {
            was_paused = false;
            let delivered_any = !events.is_empty();
            for event in events {
                let payload = serde_json::to_value(&event).unwrap_or_else(|_| json!({}));
                let notification = JsonRpcNotification::new(
                    "notifications/resources/updated",
                    Some(json!({
                        "uri": event.resource_uri(),
                        "tab_id": event.tab_id(),
                        "kind": event.kind(),
                        "event": payload,
                    })),
                );
                if let Ok(encoded) = serde_json::to_string(&notification) {
                    if write_sse_event_async(stream, "message", &encoded)
                        .await
                        .is_err()
                    {
                        return;
                    }
                    last_write = Instant::now();
                }
            }

            if !delivered_any {
                let remaining = keepalive_interval
                    .saturating_sub(last_write.elapsed())
                    .max(Duration::from_millis(50));
                match park_sse_stream(
                    stream,
                    shutdown,
                    None,
                    event_notifier.as_deref(),
                    gen_before,
                    remaining,
                )
                .await
                {
                    SseParkOutcome::Disconnect => break,
                    SseParkOutcome::Wake => {}
                    SseParkOutcome::Keepalive => {
                        if write_sse_comment_async(stream, "keepalive").await.is_err() {
                            break;
                        }
                        last_write = Instant::now();
                    }
                }
            }
        }
    }
}

enum SseParkOutcome {
    Wake,
    Keepalive,
    Disconnect,
}

async fn wait_for_peer_close(stream: &TcpStream) {
    let mut probe = [0u8; 64];
    loop {
        if stream.readable().await.is_err() {
            return;
        }
        match stream.try_read(&mut probe) {
            Ok(0) => return,
            Ok(_) => {}
            Err(ref err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return,
        }
    }
}

async fn park_sse_stream(
    stream: &TcpStream,
    shutdown: &Notify,
    gate: Option<&HandoffWaitGate>,
    event_notifier: Option<&SubscriptionEventNotifier>,
    gen_before: u64,
    remaining: Duration,
) -> SseParkOutcome {
    let gate_fut = async {
        match gate {
            Some(g) => {
                let _ = g.wait_until_resumed().await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    let notifier_fut = async {
        match event_notifier {
            Some(n) => {
                let _ = n.wait_async(gen_before).await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        biased;
        () = shutdown.notified() => SseParkOutcome::Disconnect,
        () = wait_for_peer_close(stream) => SseParkOutcome::Disconnect,
        () = gate_fut => SseParkOutcome::Wake,
        () = notifier_fut => SseParkOutcome::Wake,
        () = tokio::time::sleep(remaining) => SseParkOutcome::Keepalive,
    }
}
