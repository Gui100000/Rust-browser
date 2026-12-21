//! `POST /mcp` JSON-RPC 2.0 handler and lock-free `handoff_status` wait parking.
//!
//! Parses and validates inbound JSON-RPC 2.0 frames outside session and orchestrator locks,
//! parks `tools/call` `handoff_status` requests with positive `wait_secs` on the target tab's
//! [`crate::handoff_gate::HandoffWaitGate`] in bounded 250 ms slices (Zero-Token Sleep), and
//! dispatches requests against [`OrchestratorHost`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use browser_core::TabId;
use serde_json::Value;

use crate::governance_core::parse_capped_wait_secs;
use crate::protocol::jsonrpc_resources::parse_subscription_filter;
use crate::protocol::{JsonRpcRequest, MCP_PROTOCOL_VERSION, McpJsonRpcDispatcher};

use super::http_codec::{HttpRequest, write_http_response_with_keep_alive};
use super::session::{McpSessionStore, SessionCreateError};
use super::{
    OrchestratorHost, StreamableHttpConfig, is_tcp_peer_closed, reject_err, write_mcp_json,
};

const HANDOFF_WAIT_SLICE: Duration = Duration::from_millis(250);

fn is_json_content_type(header_val: Option<&str>) -> bool {
    header_val
        .and_then(|raw| raw.split(';').next())
        .is_some_and(|mt| mt.trim().eq_ignore_ascii_case("application/json"))
}

fn extract_handoff_status_wait(rpc_req: &JsonRpcRequest) -> Option<(Option<TabId>, u64)> {
    if rpc_req.method != "tools/call" {
        return None;
    }
    let obj = rpc_req.params.as_ref()?.as_object()?;
    if obj.get("name").and_then(Value::as_str) != Some("handoff_status") {
        return None;
    }

    let tab_id = match obj.get("tab_id") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => Some(TabId(n.as_u64()?)),
        Some(_) => return None,
    };

    let empty_args = Value::Object(serde_json::Map::new());
    let arguments = match obj.get("arguments") {
        None | Some(Value::Null) => &empty_args,
        Some(v @ Value::Object(_)) => v,
        Some(_) => return None,
    };

    let wait_secs = parse_capped_wait_secs(arguments).ok()?;
    (wait_secs > 0).then_some((tab_id, wait_secs))
}

/// Parks the current HTTP worker thread on the target tab's [`crate::handoff_gate::HandoffWaitGate`]
/// in bounded 250 ms slices without holding any session or orchestrator mutex.
///
/// Returns `true` when the caller should proceed to dispatch the `handoff_status` request, or
/// `false` if the peer disconnected or the server is shutting down (abort without dispatching).
fn park_for_handoff_status(
    stream: &TcpStream,
    host: &dyn OrchestratorHost,
    shutdown: &AtomicBool,
    tab_id: Option<TabId>,
    wait_secs: u64,
) -> bool {
    if shutdown.load(Ordering::SeqCst) || is_tcp_peer_closed(stream) {
        return false;
    }

    let Some(gate) = host.handoff_gate(tab_id) else {
        return true;
    };
    if !gate.is_suspended() {
        return true;
    }

    let Some(deadline) = Instant::now().checked_add(Duration::from_secs(wait_secs)) else {
        return true;
    };

    loop {
        if shutdown.load(Ordering::SeqCst) || is_tcp_peer_closed(stream) {
            return false;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return true;
        };
        if remaining.is_zero() {
            return true;
        }
        let slice = remaining.min(HANDOFF_WAIT_SLICE);
        if gate.wait_until_resumed_sync_timeout(slice).is_some() {
            return true;
        }
    }
}

pub(super) fn handle_post_mcp(
    stream: &mut TcpStream,
    req: &HttpRequest,
    host: &dyn OrchestratorHost,
    sessions: &Arc<Mutex<McpSessionStore>>,
    shutdown: &Arc<AtomicBool>,
    config: &StreamableHttpConfig,
    allow_keep_alive: bool,
) -> bool {
    if !is_json_content_type(req.header("content-type")) {
        return reject_err(
            stream,
            415,
            "Unsupported Media Type",
            "POST /mcp requires Content-Type: application/json",
        );
    }

    let Ok(raw_body) = std::str::from_utf8(&req.body) else {
        let _ = write_mcp_json(
            stream,
            400,
            "Bad Request",
            br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error: request body must be valid UTF-8"}}"#,
            false,
        );
        return false;
    };

    let dispatcher = McpJsonRpcDispatcher::new()
        .with_server_info(config.server_info.clone())
        .with_max_frame_bytes(config.effective_max_frame_bytes())
        .with_max_trust_level(config.effective_max_trust_level());

    // Parse and validate the JSON-RPC 2.0 frame exactly once outside all session and host locks.
    let parsed_frame = dispatcher.parse_and_validate_frame(raw_body);
    let is_initialize = parsed_frame
        .as_ref()
        .is_ok_and(|rpc| rpc.method == "initialize");

    let client_session_id = req
        .header("mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if !is_initialize {
        let Some(ref sid) = client_session_id else {
            return reject_err(
                stream,
                400,
                "Bad Request",
                "missing Mcp-Session-Id header; call initialize first",
            );
        };
        if !sessions
            .lock()
            .map(|mut store| store.touch(sid))
            .unwrap_or(false)
        {
            return reject_err(
                stream,
                404,
                "Not Found",
                "unknown or terminated Mcp-Session-Id",
            );
        }
    }

    let (listen_filter, response) = match parsed_frame {
        Ok(rpc_req) => {
            if let Some((tab_id, wait_secs)) = extract_handoff_status_wait(&rpc_req)
                && !park_for_handoff_status(stream, host, shutdown, tab_id, wait_secs)
            {
                return false;
            }
            let filter = (rpc_req.method == "subscriptions/listen")
                .then(|| parse_subscription_filter(rpc_req.params.as_ref()).ok())
                .flatten();
            let Some(response) = host.dispatch_mcp_request_sync(&dispatcher, rpc_req) else {
                return reject_err(
                    stream,
                    500,
                    "Internal Server Error",
                    "orchestrator state unavailable",
                );
            };
            (filter, response)
        }
        Err(err_resp) => (None, Some(*err_resp)),
    };

    let mut assigned_session_id = (!is_initialize).then_some(client_session_id).flatten();
    if is_initialize && response.as_ref().is_some_and(|r| r.error.is_none()) {
        let Ok(created) = sessions.lock().map(|mut store| store.create_session()) else {
            return reject_err(
                stream,
                500,
                "Internal Server Error",
                "session registry unavailable",
            );
        };
        match created {
            Ok(sid) => assigned_session_id = Some(sid),
            Err(SessionCreateError::CapacityExceeded { .. }) => {
                return reject_err(
                    stream,
                    503,
                    "Service Unavailable",
                    "maximum active MCP sessions reached",
                );
            }
            Err(SessionCreateError::EntropyUnavailable(_)) => {
                return reject_err(
                    stream,
                    500,
                    "Internal Server Error",
                    "failed to generate cryptographic session token",
                );
            }
        }
    }

    if let Some(filter) = listen_filter
        && let Some(ref sid) = assigned_session_id
        && let Ok(mut store) = sessions.lock()
    {
        store.set_filter(sid, filter);
    }

    let mut extra_headers: Vec<(&str, &str)> = vec![("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)];
    if let Some(ref sid) = assigned_session_id {
        extra_headers.push(("Mcp-Session-Id", sid.as_str()));
    }

    let (status, reason, body) = match response {
        None => (202, "Accepted", String::new()),
        Some(rpc_resp) => (
            200,
            "OK",
            rpc_resp.to_json_string().unwrap_or_else(|_| {
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}"
                    .to_owned()
            }),
        ),
    };
    write_http_response_with_keep_alive(
        stream,
        status,
        reason,
        &extra_headers,
        "application/json",
        body.as_bytes(),
        allow_keep_alive,
    )
    .is_ok()
        && allow_keep_alive
}
