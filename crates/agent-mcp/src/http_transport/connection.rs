//! Per-connection HTTP/1.1 request loop, security validation, routing, and socket helpers.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::{self, ErrorKind, Read};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use browser_core::redact_sensitive_text;
use serde_json::json;

use crate::protocol::MCP_PROTOCOL_VERSION;

use super::config::StreamableHttpConfig;
use super::control;
use super::host::OrchestratorHost;
use super::http_codec::{
    self, HttpReadError, HttpRequest, request_wants_keep_alive,
    validate_loopback_host_header_for_port, validate_loopback_origin_for_port, write_http_response,
    write_http_response_with_keep_alive,
};
use super::post_mcp;
use super::session::McpSessionStore;
use super::sse;

pub(super) fn write_mcp_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
    keep_alive: bool,
) -> io::Result<()> {
    write_http_response_with_keep_alive(
        stream,
        status,
        reason,
        &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
        "application/json",
        body,
        keep_alive,
    )
}

pub(super) fn reject_err(stream: &mut TcpStream, status: u16, reason: &str, msg: &str) -> bool {
    let body = json!({ "error": msg }).to_string();
    let _ = write_mcp_json(stream, status, reason, body.as_bytes(), false);
    false
}

pub(super) fn reject_and_close(stream: &mut TcpStream, status: u16, reason: &str, msg: &str) {
    reject_err(stream, status, reason, msg);
    close_http_gracefully(stream);
}

fn handle_read_error(stream: &mut TcpStream, err: HttpReadError) {
    let (status, reason, msg, linger) = match err {
        HttpReadError::Eof | HttpReadError::Io(_) => return,
        HttpReadError::Timeout => (
            408,
            "Request Timeout",
            "HTTP request exceeded cumulative read deadline".into(),
            true,
        ),
        HttpReadError::BodyTooLarge { max_bytes } => (
            413,
            "Payload Too Large",
            format!("request body exceeds maximum size of {max_bytes} bytes"),
            true,
        ),
        HttpReadError::HeadersTooLarge => (
            431,
            "Request Header Fields Too Large",
            "HTTP headers exceed maximum allowed size".into(),
            true,
        ),
        HttpReadError::UnsupportedTransferEncoding => (
            411,
            "Length Required",
            "unsupported Transfer-Encoding; send Content-Length or chunked".into(),
            false,
        ),
        HttpReadError::MalformedRequest(m) => {
            (400, "Bad Request", redact_sensitive_text(&m), false)
        }
    };
    reject_err(stream, status, reason, &msg);
    if linger {
        http_codec::close_http_with_linger(stream, Duration::from_millis(100));
    } else {
        close_http_gracefully(stream);
    }
}

pub(super) fn handle_connection(
    mut stream: TcpStream,
    local_addr: SocketAddr,
    host: Arc<dyn OrchestratorHost>,
    sessions: Arc<Mutex<McpSessionStore>>,
    shutdown: Arc<AtomicBool>,
    config: StreamableHttpConfig,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(config.read_timeout));
    let _ = stream.set_write_timeout(Some(config.write_timeout));

    let max_body_bytes = config.effective_max_frame_bytes();
    let max_requests = config.effective_max_requests_per_connection();
    let idle_timeout = config.effective_keep_alive_idle_timeout();
    let mut read_carry = Vec::new();
    let mut requests_served = 0usize;

    while requests_served < max_requests && !shutdown.load(Ordering::SeqCst) {
        if requests_served > 0
            && read_carry.is_empty()
            && !http_codec::wait_for_next_keep_alive_bytes(
                &mut stream,
                &mut read_carry,
                idle_timeout,
                &shutdown,
            )
        {
            return;
        }

        let req = match http_codec::read_http_request_with_timeout_buffered(
            &mut stream,
            &mut read_carry,
            max_body_bytes,
            config.read_timeout,
        ) {
            Ok(req) => req,
            Err(err) => {
                handle_read_error(&mut stream, err);
                return;
            }
        };

        requests_served += 1;
        let allow_keep_alive = requests_served < max_requests
            && !shutdown.load(Ordering::SeqCst)
            && request_wants_keep_alive(&req);

        // Fail-closed DNS-rebinding & cross-port defense: re-validate every Origin and Host
        // header on every request (never cached across keep-alive requests).
        let origins_valid = req
            .header_values("origin")
            .all(|origin| validate_loopback_origin_for_port(Some(origin), local_addr.port()));
        if !origins_valid
            || !validate_loopback_host_header_for_port(req.header("host"), local_addr.port())
        {
            reject_and_close(
                &mut stream,
                403,
                "Forbidden",
                "origin or host header rejected by loopback DNS-rebinding policy",
            );
            return;
        }

        if control::try_handle_control_request(
            &mut stream,
            local_addr,
            &req,
            host.as_ref(),
            &shutdown,
            config.operator_control_secret.as_ref(),
            config.launch_secret.as_ref(),
        ) {
            close_http_gracefully(&mut stream);
            return;
        }

        // Fail-closed LaunchSecret bearer authentication re-validated on every request.
        // Rejects missing, malformed, duplicate, or mismatched Authorization headers.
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
                    &[
                        ("WWW-Authenticate", "Bearer realm=\"rust-browser-mcp\""),
                        ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
                    ],
                    "application/json",
                    br#"{"error":"missing or invalid Authorization bearer token"}"#,
                );
                close_http_gracefully(&mut stream);
                return;
            }
        }

        if req.path != "/mcp" {
            reject_and_close(&mut stream, 404, "Not Found", "not found; use /mcp");
            return;
        }

        let keep_open = match req.method.as_str() {
            "POST" => post_mcp::handle_post_mcp(
                &mut stream,
                &req,
                host.as_ref(),
                &sessions,
                &shutdown,
                &config,
                allow_keep_alive,
            ),
            "GET" => {
                sse::handle_get_mcp_sse(
                    &mut stream,
                    &req,
                    host.as_ref(),
                    &sessions,
                    &shutdown,
                    &config,
                );
                return;
            }
            "DELETE" => handle_delete_mcp(&mut stream, &req, &sessions, allow_keep_alive),
            _ => {
                let _ = write_http_response(
                    &mut stream,
                    405,
                    "Method Not Allowed",
                    &[
                        ("Allow", "GET, POST, DELETE"),
                        ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
                    ],
                    "application/json",
                    br#"{"error":"method not allowed"}"#,
                );
                false
            }
        };

        if !keep_open {
            close_http_gracefully(&mut stream);
            return;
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

pub(super) fn is_tcp_peer_closed(stream: &TcpStream) -> bool {
    let mut peek_buf = [0u8; 1];
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let closed = match stream.peek(&mut peek_buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => false,
        Err(_) => true,
    };
    let _ = stream.set_nonblocking(false);
    closed
}

fn handle_delete_mcp(
    stream: &mut TcpStream,
    req: &HttpRequest,
    sessions: &Arc<Mutex<McpSessionStore>>,
    allow_keep_alive: bool,
) -> bool {
    let Some(sid) = req
        .header("mcp-session-id")
        .filter(|s| !s.trim().is_empty())
    else {
        return reject_err(stream, 400, "Bad Request", "missing Mcp-Session-Id header");
    };

    if sessions
        .lock()
        .map(|mut store| store.remove(sid))
        .unwrap_or(false)
    {
        write_mcp_json(stream, 204, "No Content", b"", allow_keep_alive).is_ok() && allow_keep_alive
    } else {
        reject_err(stream, 404, "Not Found", "unknown Mcp-Session-Id")
    }
}
