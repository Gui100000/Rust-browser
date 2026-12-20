//! Loopback-only operator control endpoints for [`super::StreamableHttpServer`].
//!
//! Exposed strictly behind the server's loopback bind and DNS-rebinding `Origin`/`Host` checks:
//! - `POST /control/attach`: requests desktop GUI surface re-attachment (`UiHostCommand::AttachSurface`)
//!   after detaching to background Headless mode.
//! - `POST /control/approve`: resolves a pending `WaitingForHuman` handoff / pre-authorization prompt
//!   in headless-only runs with local operator approval.
//! - `POST /control/deny`: denies a pending `WaitingForHuman` handoff / pre-authorization prompt
//!   in headless-only runs.
//! - `POST /control/shutdown`: requests clean transport shutdown without hanging.

use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};

use browser_core::redact_sensitive_text;
use serde_json::{Value, json};

use super::http_codec::{HttpRequest, write_http_response};
use super::session::LaunchSecret;
use super::{MCP_PROTOCOL_VERSION, OrchestratorHost, wake_blocking_accept};

/// Dispatches loopback `/control/*` requests, returning `true` if the path was handled.
///
/// Enforces fail-closed operator authentication using a dedicated `operator_control_secret`
/// distinct from the agent `launch_secret`:
/// - Returns HTTP `403 Forbidden` when `operator_control_secret` is `None`.
/// - Returns HTTP `403 Forbidden` when `operator_control_secret` aliases `launch_secret`.
/// - Returns HTTP `403 Forbidden` when the request presents the agent `launch_secret`.
/// - Returns HTTP `401 Unauthorized` with `WWW-Authenticate: Bearer realm="rust-browser-control"`
///   when the `Authorization` header is missing or invalid.
pub(super) fn try_handle_control_request(
    stream: &mut TcpStream,
    local_addr: SocketAddr,
    req: &HttpRequest,
    host: &dyn OrchestratorHost,
    shutdown: &AtomicBool,
    operator_control_secret: Option<&LaunchSecret>,
    launch_secret: Option<&LaunchSecret>,
) -> bool {
    if !req.path.starts_with("/control/") {
        return false;
    }

    if !authorize_operator_control_request(stream, req, operator_control_secret, launch_secret) {
        return true;
    }

    if req.method != "POST" {
        let _ = write_http_response(
            stream,
            405,
            "Method Not Allowed",
            &[
                ("Allow", "POST"),
                ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
            ],
            "application/json",
            br#"{"error":"control endpoints require POST"}"#,
        );
        return true;
    }

    match req.path.as_str() {
        "/control/attach" => handle_control_attach(stream, host),
        "/control/approve" => handle_control_operator_decision(stream, req, host, true),
        "/control/deny" => handle_control_operator_decision(stream, req, host, false),
        "/control/shutdown" => {
            shutdown.store(true, Ordering::SeqCst);
            wake_blocking_accept(local_addr);
            let _ = write_http_response(
                stream,
                200,
                "OK",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"shutdown":true}"#,
            );
        }
        _ => {
            let _ = write_http_response(
                stream,
                404,
                "Not Found",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"unknown control endpoint; supported: /control/attach, /control/approve, /control/deny, /control/shutdown"}"#,
            );
        }
    }
    true
}

fn authorize_operator_control_request(
    stream: &mut TcpStream,
    req: &HttpRequest,
    operator_control_secret: Option<&LaunchSecret>,
    launch_secret: Option<&LaunchSecret>,
) -> bool {
    let Some(op_secret) = operator_control_secret else {
        let _ = write_http_response(
            stream,
            403,
            "Forbidden",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"operator control endpoints are disabled because no operator control secret is configured"}"#,
        );
        return false;
    };

    if let Some(agent_secret) = launch_secret {
        if op_secret.constant_time_eq(agent_secret) {
            let _ = write_http_response(
                stream,
                403,
                "Forbidden",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"operator control endpoints are disabled because the operator control secret must be distinct from the agent launch secret"}"#,
            );
            return false;
        }
        if agent_secret.verify_authorization_header(req.header("authorization")) {
            let _ = write_http_response(
                stream,
                403,
                "Forbidden",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"agent launch secret is not authorized to access operator control endpoints"}"#,
            );
            return false;
        }
    }

    if !op_secret.verify_authorization_header(req.header("authorization")) {
        let _ = write_http_response(
            stream,
            401,
            "Unauthorized",
            &[
                ("WWW-Authenticate", "Bearer realm=\"rust-browser-control\""),
                ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
            ],
            "application/json",
            br#"{"error":"missing or invalid operator control Authorization bearer token"}"#,
        );
        return false;
    }

    true
}

fn handle_control_attach(stream: &mut TcpStream, host: &dyn OrchestratorHost) {
    match host.request_surface_attach() {
        Ok(attached) => {
            let body = json!({ "attached": attached }).to_string();
            let _ = write_http_response(
                stream,
                200,
                "OK",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                body.as_bytes(),
            );
        }
        Err(err) => {
            let body = json!({ "error": redact_sensitive_text(&err) }).to_string();
            let _ = write_http_response(
                stream,
                503,
                "Service Unavailable",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                body.as_bytes(),
            );
        }
    }
}

fn parse_optional_rationale(body: &[u8]) -> Result<Option<String>, String> {
    if body.is_empty() {
        return Ok(None);
    }
    let text = std::str::from_utf8(body)
        .map_err(|_| "control request body must be valid UTF-8".to_owned())?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    let parsed: Value = serde_json::from_str(text)
        .map_err(|_| "control request body must be a valid JSON object".to_owned())?;
    let Some(obj) = parsed.as_object() else {
        return Err("control request body must be a JSON object".to_owned());
    };
    let rationale = obj
        .get("rationale")
        .or_else(|| obj.get("message"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Ok(rationale)
}

fn handle_control_operator_decision(
    stream: &mut TcpStream,
    req: &HttpRequest,
    host: &dyn OrchestratorHost,
    approve: bool,
) {
    let rationale = match parse_optional_rationale(&req.body) {
        Ok(val) => val,
        Err(err) => {
            let body = json!({ "error": redact_sensitive_text(&err) }).to_string();
            let _ = write_http_response(
                stream,
                400,
                "Bad Request",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                body.as_bytes(),
            );
            return;
        }
    };

    match host.resolve_operator_handoff(approve, rationale.as_deref()) {
        Ok(payload) => {
            let body = payload.to_string();
            let _ = write_http_response(
                stream,
                200,
                "OK",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                body.as_bytes(),
            );
        }
        Err(err) => {
            let body = json!({ "error": redact_sensitive_text(&err) }).to_string();
            let _ = write_http_response(
                stream,
                409,
                "Conflict",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                body.as_bytes(),
            );
        }
    }
}
