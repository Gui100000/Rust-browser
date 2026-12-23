//! `POST /mcp` JSON-RPC dispatch and `DELETE /mcp` session termination handlers.

use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::net::TcpStream;

use crate::http_transport::{
    HttpRequest, McpSessionStore, SessionCreateError, StreamableHttpConfig,
};
use crate::protocol::jsonrpc_resources::parse_subscription_filter;
use crate::protocol::{MCP_PROTOCOL_VERSION, McpJsonRpcDispatcher};

use super::super::RmcpDispatchTarget;
use super::super::codec::write_http_response_async;

fn is_json_content_type(header_val: Option<&str>) -> bool {
    let Some(raw) = header_val else {
        return false;
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

pub(super) async fn handle_post_mcp_async<T: RmcpDispatchTarget + ?Sized>(
    stream: &mut TcpStream,
    req: &HttpRequest,
    target: &T,
    sessions: &Arc<Mutex<McpSessionStore>>,
    config: &StreamableHttpConfig,
) {
    if !is_json_content_type(req.header("content-type")) {
        let _ = write_http_response_async(
            stream,
            415,
            "Unsupported Media Type",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"POST /mcp requires Content-Type: application/json"}"#,
        )
        .await;
        return;
    }

    let Ok(raw_body) = std::str::from_utf8(&req.body) else {
        let _ = write_http_response_async(
            stream,
            400,
            "Bad Request",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error: request body must be valid UTF-8"}}"#,
        )
        .await;
        return;
    };

    let parsed_method: Option<(String, Option<Value>)> =
        serde_json::from_str::<Value>(raw_body).ok().and_then(|v| {
            let obj = v.as_object()?;
            let method = obj.get("method")?.as_str()?.to_owned();
            let params = obj.get("params").cloned();
            Some((method, params))
        });

    let is_initialize = parsed_method
        .as_ref()
        .is_some_and(|(m, _)| m == "initialize");

    let client_session_id = req
        .header("mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if !is_initialize {
        let Some(ref sid) = client_session_id else {
            let _ = write_http_response_async(
                stream,
                400,
                "Bad Request",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"missing Mcp-Session-Id header; call initialize first"}"#,
            )
            .await;
            return;
        };
        let valid = sessions
            .lock()
            .map(|mut store| store.touch(sid))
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
    }

    let dispatcher = McpJsonRpcDispatcher::new()
        .with_server_info(config.server_info.clone())
        .with_max_frame_bytes(config.effective_max_frame_bytes())
        .with_max_trust_level(config.effective_max_trust_level());

    let response = target.dispatch_mcp_json(&dispatcher, raw_body).await;

    let mut assigned_session_id = if is_initialize {
        None
    } else {
        client_session_id
    };

    if is_initialize && response.as_ref().is_some_and(|r| r.error.is_none()) {
        let created = { sessions.lock().ok().map(|mut store| store.create_session()) };
        let Some(created) = created else {
            let _ = write_http_response_async(
                stream,
                500,
                "Internal Server Error",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"session registry unavailable"}"#,
            )
            .await;
            return;
        };
        match created {
            Ok(sid) => assigned_session_id = Some(sid),
            Err(SessionCreateError::CapacityExceeded { .. }) => {
                let _ = write_http_response_async(
                    stream,
                    503,
                    "Service Unavailable",
                    &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                    "application/json",
                    br#"{"error":"maximum active MCP sessions reached"}"#,
                )
                .await;
                return;
            }
            Err(SessionCreateError::EntropyUnavailable(_)) => {
                let _ = write_http_response_async(
                    stream,
                    500,
                    "Internal Server Error",
                    &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                    "application/json",
                    br#"{"error":"failed to generate cryptographic session token"}"#,
                )
                .await;
                return;
            }
        }
    }

    if response.as_ref().is_some_and(|r| r.error.is_none())
        && let Some((ref method, ref params)) = parsed_method
        && method == "subscriptions/listen"
        && let Some(ref sid) = assigned_session_id
        && let Ok(filter) = parse_subscription_filter(params.as_ref())
        && let Ok(mut store) = sessions.lock()
    {
        store.set_filter(sid, filter);
    }

    let mut extra_headers: Vec<(&str, &str)> = vec![("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)];
    if let Some(ref sid) = assigned_session_id {
        extra_headers.push(("Mcp-Session-Id", sid.as_str()));
    }

    match response {
        None => {
            let _ = write_http_response_async(
                stream,
                202,
                "Accepted",
                &extra_headers,
                "application/json",
                b"",
            )
            .await;
        }
        Some(rpc_resp) => {
            let body = rpc_resp.to_json_string().unwrap_or_else(|_| {
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}"
                    .to_owned()
            });
            let _ = write_http_response_async(
                stream,
                200,
                "OK",
                &extra_headers,
                "application/json",
                body.as_bytes(),
            )
            .await;
        }
    }
}

pub(super) async fn handle_delete_mcp_async<T: RmcpDispatchTarget + ?Sized>(
    stream: &mut TcpStream,
    req: &HttpRequest,
    target: &T,
    sessions: &Arc<Mutex<McpSessionStore>>,
) {
    let Some(sid) = req
        .header("mcp-session-id")
        .filter(|s| !s.trim().is_empty())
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

    let removed = sessions
        .lock()
        .map(|mut store| store.remove(sid))
        .unwrap_or(false);

    if removed {
        if let Some(notifier) = target.subscription_event_notifier() {
            notifier.notify_all();
        }
        let _ = write_http_response_async(
            stream,
            204,
            "No Content",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            b"",
        )
        .await;
    } else {
        let _ = write_http_response_async(
            stream,
            404,
            "Not Found",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"unknown Mcp-Session-Id"}"#,
        )
        .await;
    }
}
