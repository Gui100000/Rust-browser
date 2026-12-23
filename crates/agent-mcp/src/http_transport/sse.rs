//! `GET /mcp` Server-Sent Events (`text/event-stream`) streaming handler.
//!
//! Streams `notifications/resources/updated` subscription events while strictly honoring
//! Zero-Token Sleep by parking lock-free on [`crate::handoff_gate::HandoffWaitGate`] or
//! [`crate::handoff_gate::SubscriptionEventNotifier`] whenever human control is active.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::protocol::{JsonRpcNotification, MCP_PROTOCOL_VERSION};

use super::config::StreamableHttpConfig;
use super::connection::{is_tcp_peer_closed, reject_and_close};
use super::host::OrchestratorHost;
use super::http_codec::{HttpRequest, write_sse_comment, write_sse_event, write_sse_headers};
use super::session::McpSessionStore;

pub(super) fn handle_get_mcp_sse(
    stream: &mut TcpStream,
    req: &HttpRequest,
    host: &dyn OrchestratorHost,
    sessions: &Arc<Mutex<McpSessionStore>>,
    shutdown: &Arc<AtomicBool>,
    config: &StreamableHttpConfig,
) {
    let Some(sid) = req
        .header("mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    else {
        reject_and_close(stream, 400, "Bad Request", "missing Mcp-Session-Id header");
        return;
    };

    if !sessions
        .lock()
        .map(|mut store| store.touch(&sid))
        .unwrap_or(false)
    {
        reject_and_close(
            stream,
            404,
            "Not Found",
            "unknown or terminated Mcp-Session-Id",
        );
        return;
    }

    let extra_headers: [(&str, &str); 2] = [
        ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
        ("Mcp-Session-Id", sid.as_str()),
    ];
    if write_sse_headers(stream, &extra_headers).is_err() {
        return;
    }

    let keepalive_interval = config.effective_sse_keepalive_interval();
    let fallback_poll_interval = config.effective_sse_poll_interval();
    let event_notifier = host.subscription_event_notifier();
    let mut last_write = Instant::now();
    let mut was_paused = false;

    while !shutdown.load(Ordering::SeqCst) {
        if is_tcp_peer_closed(stream) {
            break;
        }

        let (filter, mut cursor) = match sessions.lock() {
            Ok(mut store) => match store.get_filter_cursor_and_touch(&sid) {
                Some(pair) => pair,
                None => break, // Session terminated via DELETE /mcp or expired.
            },
            Err(_) => break,
        };

        let gen_before = event_notifier
            .as_ref()
            .map(|n| n.current_generation())
            .unwrap_or(0);

        let Some((paused, events)) = host.poll_subscription_events_since(&mut cursor, &filter)
        else {
            break;
        };

        if let Ok(mut store) = sessions.lock() {
            store.update_event_cursor(&sid, cursor);
        }

        let wait_slice = keepalive_interval
            .saturating_sub(last_write.elapsed())
            .clamp(Duration::from_millis(5), Duration::from_millis(250));
        if paused {
            if !was_paused {
                was_paused = true;
                if write_sse_comment(stream, "zero-token-sleep").is_err() {
                    break;
                }
                last_write = Instant::now();
            }
            // Park event-driven on HandoffWaitGate with zero orchestrator lock polling.
            if let Some(gate) = host.handoff_gate(filter.tab_id) {
                let _ = gate.wait_until_resumed_sync_timeout(wait_slice);
            } else if let Some(ref notifier) = event_notifier {
                let _ = notifier.wait_sync_timeout(gen_before, wait_slice);
            } else {
                thread::sleep(fallback_poll_interval);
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
                    if write_sse_event(stream, "message", &encoded).is_err() {
                        return;
                    }
                    last_write = Instant::now();
                }
            }

            if !delivered_any {
                if let Some(ref notifier) = event_notifier {
                    let _ = notifier.wait_sync_timeout(gen_before, wait_slice);
                } else {
                    thread::sleep(fallback_poll_interval);
                }
            }
        }

        if last_write.elapsed() >= keepalive_interval {
            if write_sse_comment(stream, "keepalive").is_err() {
                break;
            }
            last_write = Instant::now();
        }
    }
}
