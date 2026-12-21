//! CDP HTTP target lifecycle endpoints (`PUT /json/new`, `GET /json/activate/{id}`,
//! `GET /json/close/{id}`) routed through [`OrchestratorHost`] and `GovernanceCore`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::net::{SocketAddr, TcpStream};

use browser_core::{CoreError, TabId, TrustLevel, redact_sensitive_text};
use serde_json::{Value, json};

use crate::http_transport::{HttpRequest, OrchestratorHost, write_http_response};
use crate::protocol::{AgentError, redact_json_value};

fn percent_decode_query_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[idx + 1]), hex_val(bytes[idx + 2]))
        {
            out.push((hi << 4) | lo);
            idx += 3;
            continue;
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Extracts the optional target URL from a `/json/new` query string.
///
/// Supports both `?url=https://example.org` (key-value query parameter) and Chromium's
/// shorthand `?https://example.org` form.
pub(crate) fn extract_json_new_url(req: &HttpRequest) -> Option<String> {
    let query = req.query.as_deref()?.trim();
    if query.is_empty() {
        return None;
    }
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.eq_ignore_ascii_case("url")
        {
            let decoded = percent_decode_query_value(v);
            let trimmed = decoded.trim();
            return (!trimmed.is_empty()).then(|| trimmed.to_owned());
        }
    }
    if !query.contains('=') {
        let decoded = percent_decode_query_value(query);
        let trimmed = decoded.trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_owned());
    }
    None
}

fn parse_path_tab_id(raw: &str) -> Option<TabId> {
    let trimmed = raw.trim();
    let numeric = trimmed.strip_prefix("tab-").unwrap_or(trimmed);
    numeric.parse::<u64>().ok().map(TabId)
}

fn write_redacted_json(stream: &mut TcpStream, status: u16, reason: &str, mut value: Value) {
    redact_json_value(&mut value);
    let body = value.to_string();
    let _ = write_http_response(
        stream,
        status,
        reason,
        &[],
        "application/json; charset=UTF-8",
        body.as_bytes(),
    );
}

fn write_agent_error_response(stream: &mut TcpStream, err: &AgentError) {
    let (status, reason) = match err {
        AgentError::Core(CoreError::TabNotFound(_)) => (404, "Not Found"),
        AgentError::ZeroTokenSleepActive => (423, "Locked"),
        AgentError::TaintDenied(_)
        | AgentError::HumanApprovalRequired(_)
        | AgentError::RightsOptOutBlocked { .. }
        | AgentError::HookBlocked(_)
        | AgentError::NavigationBlocked(_)
        | AgentError::Core(CoreError::NavigationBlocked(_)) => (403, "Forbidden"),
        AgentError::Protocol(_) => (400, "Bad Request"),
        _ => (500, "Internal Server Error"),
    };
    write_redacted_json(
        stream,
        status,
        reason,
        json!({ "error": redact_sensitive_text(&err.to_string()) }),
    );
}

/// Handles `PUT /json/new` (with optional `?url=...` or `?<url>`), enforcing `GovernanceCore`
/// URL validation, taint firewall, pre-authorization, rights policy, and secret redaction.
pub(crate) fn handle_json_new(
    stream: &mut TcpStream,
    req: &HttpRequest,
    local_addr: SocketAddr,
    host: &dyn OrchestratorHost,
    effective_trust: TrustLevel,
) {
    let url = extract_json_new_url(req);
    let Some(result) = host.create_cdp_target(url.as_deref(), effective_trust) else {
        write_redacted_json(
            stream,
            500,
            "Internal Server Error",
            json!({ "error": "orchestrator state unavailable" }),
        );
        return;
    };

    match result {
        Ok(tab) => {
            let ws_url = format!("ws://{local_addr}/devtools/page/{}", tab.tab_id.0);
            write_redacted_json(
                stream,
                200,
                "OK",
                json!({
                    "id": tab.tab_id.0.to_string(),
                    "targetId": format!("tab-{}", tab.tab_id.0),
                    "type": "page",
                    "title": redact_sensitive_text(&tab.title),
                    "url": redact_sensitive_text(&tab.url),
                    "active": tab.active,
                    "webSocketDebuggerUrl": ws_url,
                }),
            );
        }
        Err(err) => write_agent_error_response(stream, &err),
    }
}

/// Handles `GET /json/activate/{id}`, routing activation through `GovernanceCore` and returning
/// HTTP `404` for unknown tab IDs.
pub(crate) fn handle_json_activate(
    stream: &mut TcpStream,
    raw_id: &str,
    host: &dyn OrchestratorHost,
    effective_trust: TrustLevel,
) {
    let Some(tab_id) = parse_path_tab_id(raw_id) else {
        write_redacted_json(
            stream,
            400,
            "Bad Request",
            json!({ "error": "invalid tab_id in /json/activate/{id}" }),
        );
        return;
    };
    let Some(result) = host.activate_cdp_target(tab_id, effective_trust) else {
        write_redacted_json(
            stream,
            500,
            "Internal Server Error",
            json!({ "error": "orchestrator state unavailable" }),
        );
        return;
    };

    match result {
        Ok(()) => write_redacted_json(
            stream,
            200,
            "OK",
            json!({
                "status": "Target activated",
                "id": tab_id.0.to_string(),
                "tabId": tab_id.0,
            }),
        ),
        Err(err) => write_agent_error_response(stream, &err),
    }
}

/// Handles `GET /json/close/{id}`, routing tab closure through `GovernanceCore` and returning
/// HTTP `404` for unknown tab IDs.
pub(crate) fn handle_json_close(
    stream: &mut TcpStream,
    raw_id: &str,
    host: &dyn OrchestratorHost,
    effective_trust: TrustLevel,
) {
    let Some(tab_id) = parse_path_tab_id(raw_id) else {
        write_redacted_json(
            stream,
            400,
            "Bad Request",
            json!({ "error": "invalid tab_id in /json/close/{id}" }),
        );
        return;
    };
    let Some(result) = host.close_cdp_target(tab_id, effective_trust) else {
        write_redacted_json(
            stream,
            500,
            "Internal Server Error",
            json!({ "error": "orchestrator state unavailable" }),
        );
        return;
    };

    match result {
        Ok(()) => write_redacted_json(
            stream,
            200,
            "OK",
            json!({
                "status": "Target is closing",
                "id": tab_id.0.to_string(),
                "tabId": tab_id.0,
            }),
        ),
        Err(err) => write_agent_error_response(stream, &err),
    }
}
