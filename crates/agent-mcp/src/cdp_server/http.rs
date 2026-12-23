//! HTTP request validation, DNS-rebinding/bearer guards, discovery endpoints, and CDP routing.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::Read;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use browser_core::{TabId, redact_sensitive_text};
use serde_json::{Value, json};

use super::config::CdpServerConfig;
use super::targets;
use super::ws_dispatch::handle_ws_upgrade;
use crate::governance_core::CDP_PROTOCOL_VERSION;
use crate::http_transport::{
    HttpReadError, OrchestratorHost, read_http_request_with_timeout,
    validate_loopback_host_header_for_port, validate_loopback_origin_for_port, write_http_response,
};

pub(super) fn handle_cdp_connection(
    mut stream: TcpStream,
    local_addr: SocketAddr,
    host: Arc<dyn OrchestratorHost>,
    shutdown: Arc<AtomicBool>,
    config: CdpServerConfig,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(config.read_timeout));
    let _ = stream.set_write_timeout(Some(config.write_timeout));

    let req = match read_http_request_with_timeout(&mut stream, 64 * 1024, config.read_timeout) {
        Ok(req) => req,
        Err(HttpReadError::Eof | HttpReadError::Io(_)) => return,
        Err(HttpReadError::Timeout) => {
            let _ = write_http_response(
                &mut stream,
                408,
                "Request Timeout",
                &[],
                "application/json",
                br#"{"error":"HTTP request exceeded cumulative read deadline"}"#,
            );
            crate::http_transport::http_codec::close_http_with_linger(
                &mut stream,
                Duration::from_millis(100),
            );
            return;
        }
        Err(HttpReadError::HeadersTooLarge) => {
            let _ = write_http_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &[],
                "application/json",
                br#"{"error":"HTTP headers too large"}"#,
            );
            crate::http_transport::http_codec::close_http_with_linger(
                &mut stream,
                Duration::from_millis(100),
            );
            return;
        }
        Err(_) => {
            let _ = write_http_response(
                &mut stream,
                400,
                "Bad Request",
                &[],
                "application/json",
                br#"{"error":"malformed HTTP request"}"#,
            );
            close_http_gracefully(&mut stream);
            return;
        }
    };

    // Fail-closed DNS-rebinding & cross-port defense: validate every Origin and single Host
    // header against the exact bound loopback port.
    let origins_valid = req
        .header_values("origin")
        .all(|origin| validate_loopback_origin_for_port(Some(origin), local_addr.port()));
    let mut host_headers = req.header_values("host");
    let host_valid = match (host_headers.next(), host_headers.next()) {
        (None, _) => true,
        (Some(host), None) => validate_loopback_host_header_for_port(Some(host), local_addr.port()),
        (Some(_), Some(_)) => false,
    };
    if !origins_valid || !host_valid {
        let _ = write_http_response(
            &mut stream,
            403,
            "Forbidden",
            &[],
            "application/json",
            br#"{"error":"origin or host header rejected by loopback DNS-rebinding policy"}"#,
        );
        close_http_gracefully(&mut stream);
        return;
    }

    // Fail-closed LaunchSecret bearer authentication when configured.
    // Rejects missing, malformed, duplicate, or mismatched Authorization headers across all
    // CDP discovery and WebSocket upgrade endpoints before touching SharedStateOrchestrator.
    if let Some(ref secret) = config.launch_secret {
        let mut auth_headers = req.header_values("authorization");
        let auth_ok = match (auth_headers.next(), auth_headers.next()) {
            (Some(val), None) => secret.verify_authorization_header(Some(val)),
            _ => false,
        };
        if !auth_ok {
            let _ = write_http_response(
                &mut stream,
                401,
                "Unauthorized",
                &[("WWW-Authenticate", "Bearer realm=\"rust-browser-cdp\"")],
                "application/json",
                br#"{"error":"Missing or invalid Authorization: Bearer token"}"#,
            );
            close_http_gracefully(&mut stream);
            return;
        }
    }

    if req.path == "/json/new" {
        if req.method != "PUT" {
            let _ = write_http_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[("Allow", "PUT")],
                "application/json",
                br#"{"error":"only PUT is supported on /json/new"}"#,
            );
            close_http_gracefully(&mut stream);
            return;
        }
        targets::handle_json_new(
            &mut stream,
            &req,
            local_addr,
            host.as_ref(),
            config.effective_max_trust_level(),
        );
        close_http_gracefully(&mut stream);
        return;
    }

    if req.method != "GET" {
        let _ = write_http_response(
            &mut stream,
            405,
            "Method Not Allowed",
            &[("Allow", "GET")],
            "application/json",
            br#"{"error":"only GET is supported on CDP discovery and WebSocket endpoints"}"#,
        );
        close_http_gracefully(&mut stream);
        return;
    }

    match req.path.as_str() {
        "/json/version" => {
            handle_json_version(&mut stream, local_addr);
            close_http_gracefully(&mut stream);
        }
        "/json/list" | "/json" => {
            handle_json_list(&mut stream, local_addr, host.as_ref());
            close_http_gracefully(&mut stream);
        }
        "/devtools/browser" => {
            handle_ws_upgrade(stream, &req, None, host.as_ref(), &shutdown, &config);
        }
        other => {
            if let Some(raw_tab_id) = other.strip_prefix("/json/activate/") {
                targets::handle_json_activate(
                    &mut stream,
                    raw_tab_id,
                    host.as_ref(),
                    config.effective_max_trust_level(),
                );
                close_http_gracefully(&mut stream);
            } else if let Some(raw_tab_id) = other.strip_prefix("/json/close/") {
                targets::handle_json_close(
                    &mut stream,
                    raw_tab_id,
                    host.as_ref(),
                    config.effective_max_trust_level(),
                );
                close_http_gracefully(&mut stream);
            } else if let Some(raw_tab_id) = other.strip_prefix("/devtools/page/") {
                match raw_tab_id.parse::<u64>() {
                    Ok(id) => {
                        let tab_id = TabId(id);
                        let tab_exists = host
                            .tab_targets_snapshot()
                            .is_some_and(|tabs| tabs.iter().any(|t| t.tab_id == tab_id));
                        if !tab_exists {
                            let _ = write_http_response(
                                &mut stream,
                                404,
                                "Not Found",
                                &[],
                                "application/json",
                                br#"{"error":"unknown tab_id in /devtools/page/{tab_id}"}"#,
                            );
                            close_http_gracefully(&mut stream);
                            return;
                        }
                        handle_ws_upgrade(
                            stream,
                            &req,
                            Some(tab_id),
                            host.as_ref(),
                            &shutdown,
                            &config,
                        );
                    }
                    Err(_) => {
                        let _ = write_http_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            &[],
                            "application/json",
                            br#"{"error":"invalid tab_id in /devtools/page/{tab_id}"}"#,
                        );
                        close_http_gracefully(&mut stream);
                    }
                }
            } else {
                let _ = write_http_response(
                    &mut stream,
                    404,
                    "Not Found",
                    &[],
                    "application/json",
                    br#"{"error":"unknown CDP endpoint"}"#,
                );
                close_http_gracefully(&mut stream);
            }
        }
    }
}

pub(super) fn close_http_gracefully(stream: &mut TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    // Drain a small bounded amount of already-buffered client bytes so closing
    // the socket does not emit a TCP RST (notably on Windows Winsock) that can
    // discard an unread HTTP response in the client's receive buffer.
    let _ = stream.set_nonblocking(true);
    let mut drain_buf = [0u8; 1024];
    for _ in 0..4 {
        match stream.read(&mut drain_buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

fn handle_json_version(stream: &mut TcpStream, local_addr: SocketAddr) {
    let version = env!("CARGO_PKG_VERSION");
    let payload = json!({
        "Browser": format!("Rust-browser/{version}"),
        "Protocol-Version": CDP_PROTOCOL_VERSION,
        "User-Agent": format!("Rust-browser/{version}"),
        "V8-Version": "boa-pure-rust",
        "webSocketDebuggerUrl": format!("ws://{local_addr}/devtools/browser"),
    });
    let body = payload.to_string();
    let _ = write_http_response(
        stream,
        200,
        "OK",
        &[],
        "application/json; charset=UTF-8",
        body.as_bytes(),
    );
}

fn handle_json_list(stream: &mut TcpStream, local_addr: SocketAddr, host: &dyn OrchestratorHost) {
    let Some(targets) = host.tab_targets_snapshot() else {
        let _ = write_http_response(
            stream,
            500,
            "Internal Server Error",
            &[],
            "application/json",
            br#"{"error":"orchestrator state unavailable"}"#,
        );
        return;
    };

    let list: Vec<Value> = targets
        .into_iter()
        .map(|tab| {
            let ws_url = format!("ws://{local_addr}/devtools/page/{}", tab.tab_id.0);
            json!({
                "id": tab.tab_id.0.to_string(),
                "type": "page",
                "title": redact_sensitive_text(&tab.title),
                "url": redact_sensitive_text(&tab.url),
                "active": tab.active,
                "webSocketDebuggerUrl": ws_url,
            })
        })
        .collect();
    let body = Value::Array(list).to_string();
    let _ = write_http_response(
        stream,
        200,
        "OK",
        &[],
        "application/json; charset=UTF-8",
        body.as_bytes(),
    );
}
