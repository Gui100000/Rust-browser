//! Per-connection HTTP request reading, security policy enforcement, and method routing.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use browser_core::redact_sensitive_text;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::Notify;

use crate::http_transport::{
    HttpReadError, McpSessionStore, StreamableHttpConfig, validate_loopback_host_header_for_port,
    validate_loopback_origin_for_port,
};
use crate::protocol::MCP_PROTOCOL_VERSION;

use super::super::RmcpDispatchTarget;
use super::super::codec::{read_http_request_async, write_http_response_async};
use super::handlers::{handle_delete_mcp_async, handle_post_mcp_async};
use super::sse::handle_get_mcp_sse_async;

pub(super) async fn handle_async_connection<T: RmcpDispatchTarget + 'static>(
    mut stream: TcpStream,
    local_addr: SocketAddr,
    target: Arc<T>,
    sessions: Arc<Mutex<McpSessionStore>>,
    shutdown: Arc<Notify>,
    shutdown_flag: Arc<std::sync::atomic::AtomicBool>,
    config: StreamableHttpConfig,
) {
    let max_body_bytes = config.effective_max_frame_bytes();
    let req = match tokio::time::timeout(
        config.read_timeout,
        read_http_request_async(&mut stream, max_body_bytes),
    )
    .await
    {
        Ok(Ok(req)) => req,
        Ok(Err(HttpReadError::Eof)) => return,
        Err(_) | Ok(Err(HttpReadError::Timeout)) => {
            let _ = write_http_response_async(
                &mut stream,
                408,
                "Request Timeout",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"HTTP request exceeded cumulative read deadline"}"#,
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        Ok(Err(HttpReadError::BodyTooLarge { max_bytes })) => {
            let body = json!({
                "error": format!("request body exceeds maximum size of {max_bytes} bytes")
            })
            .to_string();
            let _ = write_http_response_async(
                &mut stream,
                413,
                "Payload Too Large",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                body.as_bytes(),
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        Ok(Err(HttpReadError::HeadersTooLarge)) => {
            let _ = write_http_response_async(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"HTTP headers exceed maximum allowed size"}"#,
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        Ok(Err(HttpReadError::UnsupportedTransferEncoding)) => {
            let _ = write_http_response_async(
                &mut stream,
                411,
                "Length Required",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"unsupported Transfer-Encoding; send Content-Length or chunked"}"#,
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        Ok(Err(HttpReadError::MalformedRequest(msg))) => {
            let body = json!({ "error": redact_sensitive_text(&msg) }).to_string();
            let _ = write_http_response_async(
                &mut stream,
                400,
                "Bad Request",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                body.as_bytes(),
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        Ok(Err(HttpReadError::Io(_))) => return,
    };

    // Bound-port Origin and Host pinning against DNS rebinding and cross-port attacks.
    let origins_valid = req
        .header_values("origin")
        .all(|origin| validate_loopback_origin_for_port(Some(origin), local_addr.port()));
    if !origins_valid
        || !validate_loopback_host_header_for_port(req.header("host"), local_addr.port())
    {
        let _ = write_http_response_async(
            &mut stream,
            403,
            "Forbidden",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"origin or host header rejected by loopback DNS-rebinding policy"}"#,
        )
        .await;
        let _ = stream.shutdown().await;
        return;
    }

    // Fail-closed LaunchSecret bearer auth when configured.
    // Rejects missing, malformed, duplicate, or mismatched Authorization headers.
    if let Some(ref secret) = config.launch_secret {
        let mut auth_headers = req.header_values("authorization");
        let auth_ok = match (auth_headers.next(), auth_headers.next()) {
            (Some(val), None) => secret.verify_authorization_header(Some(val)),
            _ => false,
        };
        if !auth_ok {
            let _ = write_http_response_async(
                &mut stream,
                401,
                "Unauthorized",
                &[
                    ("WWW-Authenticate", "Bearer realm=\"rust-browser-mcp\""),
                    ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
                ],
                "application/json",
                br#"{"error":"missing or invalid Authorization bearer token"}"#,
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
    }

    if req.path != "/mcp" {
        let _ = write_http_response_async(
            &mut stream,
            404,
            "Not Found",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"not found; use /mcp"}"#,
        )
        .await;
        let _ = stream.shutdown().await;
        return;
    }

    match req.method.as_str() {
        "POST" => {
            handle_post_mcp_async(&mut stream, &req, target.as_ref(), &sessions, &config).await;
            let _ = stream.shutdown().await;
        }
        "GET" => {
            handle_get_mcp_sse_async(
                &mut stream,
                &req,
                target.as_ref(),
                &sessions,
                &shutdown,
                &shutdown_flag,
                &config,
            )
            .await;
            let _ = stream.shutdown().await;
        }
        "DELETE" => {
            handle_delete_mcp_async(&mut stream, &req, target.as_ref(), &sessions).await;
            let _ = stream.shutdown().await;
        }
        _ => {
            let _ = write_http_response_async(
                &mut stream,
                405,
                "Method Not Allowed",
                &[
                    ("Allow", "GET, POST, DELETE"),
                    ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
                ],
                "application/json",
                br#"{"error":"method not allowed"}"#,
            )
            .await;
            let _ = stream.shutdown().await;
        }
    }
}
