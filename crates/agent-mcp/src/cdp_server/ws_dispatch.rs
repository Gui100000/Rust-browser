//! RFC 6455 WebSocket upgrade handshake, event loop, and JSON-RPC CDP frame dispatch.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use browser_core::{TabId, TrustLevel, redact_sensitive_text};
use serde_json::{Value, json};

use super::config::CdpServerConfig;
use super::events;
use super::http::close_http_gracefully;
use super::ws_session::{CdpWsSession, WsClientEvent, compute_websocket_accept};
use crate::http_transport::{HttpRequest, OrchestratorHost, write_http_response};
use crate::protocol::{
    CdpCommand, JSONRPC_INVALID_PARAMS, JSONRPC_PARSE_ERROR, JsonRpcError, redact_json_value,
};
use crate::wasi_runtime::decode_base64_bounded;

fn is_valid_rfc6455_websocket_key(key: &str) -> bool {
    key.len() == 24
        && key.bytes().all(|b| b > 0x20 && b < 0x7f)
        && decode_base64_bounded(key, 16).is_ok_and(|decoded| decoded.len() == 16)
}

pub(super) fn handle_ws_upgrade(
    mut stream: TcpStream,
    req: &HttpRequest,
    target_tab: Option<TabId>,
    host: &dyn OrchestratorHost,
    shutdown: &Arc<AtomicBool>,
    config: &CdpServerConfig,
) {
    let upgrade_ok = req
        .header("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let connection_ok = req.header("connection").is_some_and(|v| {
        v.split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    });
    let version_ok = req
        .header("sec-websocket-version")
        .is_some_and(|v| v.trim() == "13");
    let Some(ws_key) = req
        .header("sec-websocket-key")
        .map(str::trim)
        .filter(|k| is_valid_rfc6455_websocket_key(k))
    else {
        let _ = write_http_response(
            &mut stream,
            400,
            "Bad Request",
            &[],
            "application/json",
            br#"{"error":"missing or malformed Sec-WebSocket-Key header"}"#,
        );
        close_http_gracefully(&mut stream);
        return;
    };

    if !upgrade_ok || !connection_ok || !version_ok {
        let _ = write_http_response(
            &mut stream,
            400,
            "Bad Request",
            &[],
            "application/json",
            br#"{"error":"invalid RFC 6455 WebSocket upgrade headers"}"#,
        );
        close_http_gracefully(&mut stream);
        return;
    }

    let accept = compute_websocket_accept(ws_key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(handshake.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    let max_frame_bytes = config.effective_max_frame_bytes();
    let max_trust = config.effective_max_trust_level();
    let idle_timeout = config.effective_ws_idle_timeout();
    let mut last_activity = Instant::now();
    let mut ws = CdpWsSession::new(stream, max_frame_bytes);
    let mut event_pusher = events::CdpEventPusher::new(target_tab, host);

    while !shutdown.load(Ordering::SeqCst) {
        let remaining = idle_timeout.saturating_sub(last_activity.elapsed());
        if remaining.is_zero() {
            ws.close_gracefully(1001);
            break;
        }
        let max_slice = if event_pusher.any_enabled() {
            Duration::from_millis(25)
        } else {
            Duration::from_millis(200)
        };
        let poll_slice = remaining.min(max_slice).max(Duration::from_millis(1));
        let _ = ws.stream_mut().set_read_timeout(Some(poll_slice));

        match ws.read_event(shutdown) {
            WsClientEvent::Ping(payload) => {
                last_activity = Instant::now();
                if ws.send_pong(payload).is_err() {
                    break;
                }
            }
            WsClientEvent::Pong => {
                last_activity = Instant::now();
            }
            WsClientEvent::Close(response_code) => {
                ws.close_gracefully(response_code);
                break;
            }
            WsClientEvent::Binary => {
                ws.close_gracefully(1003);
                break;
            }
            WsClientEvent::Text(text) => {
                last_activity = Instant::now();
                let reply =
                    dispatch_cdp_text_frame(&text, target_tab, max_trust, host, &mut event_pusher);
                if ws.send_text(&reply).is_err() {
                    break;
                }
                if event_pusher.flush_events(&mut ws, host, true).is_err() {
                    break;
                }
            }
            WsClientEvent::IdleTick => {
                if last_activity.elapsed() >= idle_timeout {
                    ws.close_gracefully(1001);
                    break;
                }
                if event_pusher.flush_events(&mut ws, host, false).is_err() {
                    break;
                }
            }
            WsClientEvent::ProtocolViolation(code) => {
                ws.close_gracefully(code);
                break;
            }
            WsClientEvent::Disconnected => break,
        }
    }
}

fn dispatch_cdp_text_frame(
    text: &str,
    target_tab: Option<TabId>,
    max_trust: TrustLevel,
    host: &dyn OrchestratorHost,
    event_pusher: &mut events::CdpEventPusher,
) -> String {
    let parsed: Value = match serde_json::from_str(text) {
        Ok(val) => val,
        Err(_) => {
            return encode_cdp_error(0, JSONRPC_PARSE_ERROR, "CDP frame is not valid JSON", None);
        }
    };
    let Some(obj) = parsed.as_object() else {
        return encode_cdp_error(
            0,
            JSONRPC_INVALID_PARAMS,
            "CDP command must be a JSON object",
            None,
        );
    };

    let cmd_id = obj.get("id").and_then(Value::as_u64).unwrap_or(0);
    let Some(method) = obj
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| !m.trim().is_empty())
    else {
        return encode_cdp_error(
            cmd_id,
            JSONRPC_INVALID_PARAMS,
            "CDP command requires non-empty string `method`",
            None,
        );
    };

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
    let requested_trust = match obj.get("trust").or_else(|| obj.get("trust_level")) {
        None | Some(Value::Null) => TrustLevel::UntrustedWebContent,
        Some(val) => match serde_json::from_value::<TrustLevel>(val.clone()) {
            Ok(level) => level,
            Err(_) => {
                return encode_cdp_error(
                    cmd_id,
                    JSONRPC_INVALID_PARAMS,
                    "CDP command `trust` must be a valid TrustLevel",
                    None,
                );
            }
        },
    };
    let effective_trust = requested_trust.min(max_trust);

    let command = CdpCommand {
        id: cmd_id,
        method: method.to_owned(),
        params: params.clone(),
        trust: effective_trust,
        tab_id: target_tab,
        actor: None,
        correlation_id: None,
    };

    let Some(result) = host.dispatch_cdp(command) else {
        return encode_cdp_error(cmd_id, -32603, "orchestrator state unavailable", None);
    };

    match result {
        Ok(resp) => {
            event_pusher.on_command_succeeded(method, &params, host);
            let mut res_val = resp.result;
            redact_json_value(&mut res_val);
            json!({
                "id": resp.id,
                "result": res_val,
            })
            .to_string()
        }
        Err(err) => {
            let rpc_err = JsonRpcError::from_agent_error(&err);
            encode_cdp_error(cmd_id, rpc_err.code, &rpc_err.message, rpc_err.data)
        }
    }
}

fn encode_cdp_error(id: u64, code: i32, message: &str, data: Option<Value>) -> String {
    let mut err_obj = json!({
        "code": code,
        "message": redact_sensitive_text(message),
    });
    if let Some(mut extra) = data {
        redact_json_value(&mut extra);
        if let Some(map) = err_obj.as_object_mut() {
            map.insert("data".to_owned(), extra);
        }
    }
    json!({
        "id": id,
        "error": err_obj,
    })
    .to_string()
}
