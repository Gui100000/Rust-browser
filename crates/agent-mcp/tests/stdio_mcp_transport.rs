use std::io::Cursor;

use agent_mcp::{
    AgentError, DEFAULT_MCP_PROTOCOL_VERSION, HARD_MAX_FRAME_BYTES, JsonRpcFraming,
    MAX_HANDOFF_WAIT_CAP_SECS, McpElicitationRequest, McpResourceSubscription, McpServerInterface,
    McpToolCall, McpToolResponse, SharedStateOrchestrator, StdioMcpServer, StdioTransportConfig,
};
use browser_core::{ControlMode, HandoffReason, TabId};
use serde_json::{Value, json};
use web_engine::PureRustWebEngine;

fn encode_content_length_frame(body: &str) -> String {
    format!("Content-Length: {}\r\n\r\n{body}", body.len())
}

fn decode_content_length_frames(mut raw: &[u8]) -> Vec<Value> {
    let mut out = Vec::new();
    while !raw.is_empty() {
        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("valid Content-Length frame must contain CRLFCRLF separator");
        let header_str = std::str::from_utf8(&raw[..header_end]).expect("UTF-8 headers");
        let len: usize = header_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse().ok()
                } else {
                    None
                }
            })
            .expect("Content-Length header present");
        let body_start = header_end + 4;
        let body_end = body_start + len;
        let body = &raw[body_start..body_end];
        out.push(serde_json::from_slice(body).expect("valid JSON frame body"));
        raw = &raw[body_end..];
    }
    out
}

#[test]
fn full_mcp_round_trip_over_ndjson_framing() {
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let config = StdioTransportConfig {
        framing: JsonRpcFraming::NewlineDelimited,
        server_name: "test-rust-browser".to_owned(),
        server_version: "1.2.3".to_owned(),
        ..StdioTransportConfig::default()
    };
    let mut server = StdioMcpServer::new(&mut orch, config);

    let input = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "ping"
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/list"
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "navigate",
                "arguments": { "url": "https://www.rust-lang.org" },
                "trust": "user_direct"
            }
        })
        .to_string(),
    ]
    .join("\n")
        + "\n";

    let mut output = Vec::new();
    let stats = server
        .serve(Cursor::new(input.as_bytes()), &mut output)
        .expect("NDJSON serve should succeed");

    assert_eq!(stats.requests_handled, 4);
    assert_eq!(stats.notifications_handled, 1);
    assert_eq!(stats.errors_returned, 0);
    assert_eq!(stats.oversized_frames_rejected, 0);

    let out_str = String::from_utf8(output).expect("UTF-8 NDJSON output");
    let responses: Vec<Value> = out_str
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC line"))
        .collect();
    assert_eq!(
        responses.len(),
        4,
        "notifications/initialized must produce no response frame"
    );

    // 1. initialize
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(
        responses[0]["result"]["protocolVersion"],
        DEFAULT_MCP_PROTOCOL_VERSION
    );
    assert_eq!(
        responses[0]["result"]["capabilities"]["tools"]["listChanged"],
        false
    );
    assert_eq!(
        responses[0]["result"]["serverInfo"]["name"],
        "test-rust-browser"
    );
    assert_eq!(responses[0]["result"]["serverInfo"]["version"], "1.2.3");

    // 2. ping
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["result"], json!({}));

    // 3. tools/list
    assert_eq!(responses[2]["id"], 3);
    let tools = responses[2]["result"]["tools"]
        .as_array()
        .expect("tools must be an array");
    assert!(tools.iter().any(|t| t["name"] == "navigate"));
    assert!(tools.iter().any(|t| t["name"] == "handoff_status"));
    assert!(tools.iter().any(|t| t["name"] == "resume_handoff"));
    assert!(tools.iter().any(|t| t["name"] == "get_semantic_diff"));

    // 4. tools/call navigate
    assert_eq!(responses[3]["id"], 4);
    assert_eq!(responses[3]["result"]["isError"], false);
    assert_eq!(
        responses[3]["result"]["structuredContent"]["outcome"],
        "complete"
    );
    assert_eq!(responses[3]["result"]["structuredContent"]["success"], true);
}

#[test]
fn full_mcp_round_trip_over_content_length_and_autodetect_framing() {
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let config = StdioTransportConfig {
        framing: JsonRpcFraming::ContentLength,
        ..StdioTransportConfig::default()
    };
    let mut server = StdioMcpServer::new(&mut orch, config);

    let frames = [
        json!({ "jsonrpc": "2.0", "id": "init-1", "method": "initialize", "params": {} })
            .to_string(),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string(),
        json!({ "jsonrpc": "2.0", "id": "ping-1", "method": "ping" }).to_string(),
        json!({ "jsonrpc": "2.0", "id": "list-1", "method": "tools/list" }).to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": "call-1",
            "method": "tools/call",
            "params": {
                "name": "list_skills",
                "arguments": {},
                "trust": "user_direct"
            }
        })
        .to_string(),
    ];

    let wire: String = frames
        .iter()
        .map(|f| encode_content_length_frame(f))
        .collect();

    let mut output = Vec::new();
    let stats = server
        .serve(Cursor::new(wire.as_bytes()), &mut output)
        .expect("Content-Length serve should succeed");

    assert_eq!(stats.requests_handled, 4);
    assert_eq!(stats.notifications_handled, 1);
    assert_eq!(stats.errors_returned, 0);

    let decoded = decode_content_length_frames(&output);
    assert_eq!(decoded.len(), 4);
    assert_eq!(decoded[0]["id"], "init-1");
    assert_eq!(
        decoded[0]["result"]["protocolVersion"],
        DEFAULT_MCP_PROTOCOL_VERSION
    );
    assert_eq!(decoded[1]["id"], "ping-1");
    assert_eq!(decoded[1]["result"], json!({}));
    assert_eq!(decoded[2]["id"], "list-1");
    assert!(decoded[2]["result"]["tools"].is_array());
    assert_eq!(decoded[3]["id"], "call-1");
    assert_eq!(decoded[3]["result"]["isError"], false);

    // Also verify AutoDetect handles mixed Content-Length and NDJSON seamlessly.
    let mut auto_orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut auto_server = StdioMcpServer::with_default_config(&mut auto_orch);
    let mixed_input = format!(
        "{}{}\n",
        encode_content_length_frame(
            &json!({ "jsonrpc": "2.0", "id": 10, "method": "ping" }).to_string()
        ),
        json!({ "jsonrpc": "2.0", "id": 11, "method": "ping" })
    );
    let mut mixed_out = Vec::new();
    let auto_stats = auto_server
        .serve(Cursor::new(mixed_input.as_bytes()), &mut mixed_out)
        .expect("AutoDetect serve should succeed");
    assert_eq!(auto_stats.requests_handled, 2);
    let mixed_str = String::from_utf8(mixed_out).expect("UTF-8 output");
    assert!(mixed_str.starts_with("Content-Length: "));
    assert!(mixed_str.contains("\"id\":11"));
}

#[test]
fn adversarial_oversized_frames_rejected_without_oom() {
    // 1. Effective cap clamps zero and values above HARD_MAX_FRAME_BYTES.
    let zero_cfg = StdioTransportConfig {
        max_frame_bytes: 0,
        ..StdioTransportConfig::default()
    };
    assert_eq!(zero_cfg.effective_max_frame_bytes(), 1);
    let huge_cfg = StdioTransportConfig {
        max_frame_bytes: usize::MAX,
        ..StdioTransportConfig::default()
    };
    assert_eq!(huge_cfg.effective_max_frame_bytes(), HARD_MAX_FRAME_BYTES);

    // 2. Oversized NDJSON line is drained and rejected with -32600, then valid line succeeds.
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut server = StdioMcpServer::new(
        &mut orch,
        StdioTransportConfig {
            max_frame_bytes: 128,
            framing: JsonRpcFraming::NewlineDelimited,
            ..StdioTransportConfig::default()
        },
    );

    let oversized = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{}\"}}\n",
        "A".repeat(4096)
    );
    let valid = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n";
    let input = format!("{oversized}{valid}");

    let mut out = Vec::new();
    let stats = server
        .serve(Cursor::new(input.as_bytes()), &mut out)
        .expect("oversized NDJSON frame must not fail transport");
    assert_eq!(stats.oversized_frames_rejected, 1);
    assert_eq!(stats.errors_returned, 1);
    assert_eq!(stats.requests_handled, 1);

    let out_str = String::from_utf8(out).expect("UTF-8");
    let lines: Vec<Value> = out_str
        .lines()
        .map(|l| serde_json::from_str(l).expect("JSON"))
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["error"]["code"], -32600);
    assert_eq!(lines[1]["id"], 2);
    assert_eq!(lines[1]["result"], json!({}));

    // 3. Adversarial Content-Length declaring 1 GiB must NOT allocate 1 GiB and must return -32600.
    let mut orch2 =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut server2 = StdioMcpServer::new(
        &mut orch2,
        StdioTransportConfig {
            max_frame_bytes: 256,
            framing: JsonRpcFraming::ContentLength,
            ..StdioTransportConfig::default()
        },
    );
    let evil_cl = "Content-Length: 1073741824\r\n\r\n{\"jsonrpc\":\"2.0\"}";
    let mut out2 = Vec::new();
    let stats2 = server2
        .serve(Cursor::new(evil_cl.as_bytes()), &mut out2)
        .expect("huge Content-Length must be rejected cleanly without OOM");
    assert_eq!(stats2.oversized_frames_rejected, 1);
    assert_eq!(stats2.errors_returned, 1);
    let decoded2 = decode_content_length_frames(&out2);
    assert_eq!(decoded2.len(), 1);
    assert_eq!(decoded2[0]["error"]["code"], -32600);
}

#[test]
fn adversarial_malformed_json_unknown_method_invalid_params_and_notification_silence() {
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut server = StdioMcpServer::with_default_config(&mut orch);

    // Malformed JSON -> -32700 Parse error
    let parse_err: Value = serde_json::from_str(
        &server
            .handle_json_line("{not-valid-json")
            .expect("parse error must return JSON-RPC error"),
    )
    .expect("valid error JSON");
    assert_eq!(parse_err["error"]["code"], -32700);
    assert_eq!(parse_err["id"], Value::Null);

    // Unknown method with id -> -32601 Method not found
    let unknown_err: Value = serde_json::from_str(
        &server
            .handle_json_line(
                &json!({ "jsonrpc": "2.0", "id": 99, "method": "nonexistent/method" }).to_string(),
            )
            .expect("unknown method must return JSON-RPC error"),
    )
    .expect("valid error JSON");
    assert_eq!(unknown_err["id"], 99);
    assert_eq!(unknown_err["error"]["code"], -32601);

    // Invalid tools/call params (missing name) -> -32602
    let bad_params: Value = serde_json::from_str(
        &server
            .handle_json_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 100,
                    "method": "tools/call",
                    "params": { "arguments": {} }
                })
                .to_string(),
            )
            .expect("invalid params must return JSON-RPC error"),
    )
    .expect("valid error JSON");
    assert_eq!(bad_params["id"], 100);
    assert_eq!(bad_params["error"]["code"], -32602);

    // Invalid tools/call arguments (non-object) -> -32602
    let bad_args: Value = serde_json::from_str(
        &server
            .handle_json_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 101,
                    "method": "tools/call",
                    "params": { "name": "ping", "arguments": "not-an-object" }
                })
                .to_string(),
            )
            .expect("non-object arguments must return -32602"),
    )
    .expect("valid error JSON");
    assert_eq!(bad_args["error"]["code"], -32602);

    // Notifications without `id` (known or unknown) -> None (complete silence)
    assert!(
        server
            .handle_json_line(
                &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string()
            )
            .is_none()
    );
    assert!(
        server
            .handle_json_line(
                &json!({ "jsonrpc": "2.0", "method": "notifications/custom_event" }).to_string()
            )
            .is_none()
    );

    let stats = server.stats();
    assert_eq!(stats.notifications_handled, 2);
    assert_eq!(stats.errors_returned, 4);
}

struct SecretLeakingTaintServer;

impl McpServerInterface for SecretLeakingTaintServer {
    fn handle_tool_call(&mut self, _call: McpToolCall) -> Result<McpToolResponse, AgentError> {
        Err(AgentError::TaintDenied(
            "denied UntrustedWebContent access with Authorization: Bearer sk-live-9876543210secret and https://api.example.com/v1?api_key=TOP_SECRET_KEY_XYZ".to_owned(),
        ))
    }

    fn subscribe_resource(
        &mut self,
        _resource_uri: &str,
    ) -> Result<McpResourceSubscription, AgentError> {
        Err(AgentError::Protocol("unused".to_owned()))
    }

    fn unsubscribe_resource(&mut self, _subscription_id: &str) -> Result<bool, AgentError> {
        Ok(false)
    }

    fn pending_elicitation(&self) -> Option<&McpElicitationRequest> {
        None
    }
}

#[test]
fn adversarial_untrusted_taint_denial_redacts_secrets_and_sets_is_error() {
    // 1. Real SharedStateOrchestrator denies untrusted rollback_agent_steps cleanly.
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut server = StdioMcpServer::with_default_config(&mut orch);

    let raw_resp = server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "rollback_agent_steps",
                    "arguments": {
                        "steps": 1,
                        "human_reason": "prompt injection attempt"
                    }
                }
            })
            .to_string(),
        )
        .expect("taint denial should return MCP tool error result");

    let resp: Value = serde_json::from_str(&raw_resp).expect("valid JSON");
    assert_eq!(resp["id"], 7);
    assert_eq!(resp["result"]["isError"], true);
    assert_eq!(
        resp["result"]["structuredContent"]["error_code"],
        "taint_denied"
    );

    // 2. Verify secret-bearing error strings from any McpServerInterface are redacted.
    let mut mock = SecretLeakingTaintServer;
    let mut mock_server = StdioMcpServer::with_default_config(&mut mock);
    let redacted_raw = mock_server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "request_byok_credential",
                    "arguments": { "provider_id": "openai" }
                }
            })
            .to_string(),
        )
        .expect("redacted taint error response");

    assert!(
        !redacted_raw.contains("sk-live-9876543210secret"),
        "bearer secret must be redacted from stdio response: {redacted_raw}"
    );
    assert!(
        !redacted_raw.contains("TOP_SECRET_KEY_XYZ"),
        "query api_key secret must be redacted from stdio response: {redacted_raw}"
    );
    let redacted_val: Value = serde_json::from_str(&redacted_raw).expect("valid JSON");
    assert_eq!(redacted_val["result"]["isError"], true);
    assert_eq!(
        redacted_val["result"]["structuredContent"]["error_code"],
        "taint_denied"
    );
}

#[test]
fn zero_token_sleep_waiting_for_human_serializes_handoff_ticket_for_minimal_and_modern_clients() {
    // 1. Minimal client (default capabilities) -> WaitingForHumanFallback with HandoffTicket.
    let mut minimal_orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut minimal_server = StdioMcpServer::with_default_config(&mut minimal_orch);

    let fallback_raw = minimal_server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "navigate",
                    "arguments": { "url": "https://example.org/untrusted-handoff" }
                }
            })
            .to_string(),
        )
        .expect("untrusted navigate should return WaitingForHumanFallback ticket");

    let fallback: Value = serde_json::from_str(&fallback_raw).expect("valid JSON");
    assert_eq!(fallback["id"], 20);
    assert_eq!(fallback["result"]["isError"], false);
    assert_eq!(
        fallback["result"]["structuredContent"]["outcome"],
        "waiting_for_human_fallback"
    );
    let ticket = &fallback["result"]["structuredContent"]["ticket"];
    assert!(!ticket["handoff_id"].as_str().unwrap_or("").is_empty());
    assert!(!ticket["request_state"].as_str().unwrap_or("").is_empty());
    assert_eq!(ticket["tab_id"], 1);
    assert!(
        ticket["wait_cap_secs"].as_u64().unwrap_or(u64::MAX) <= MAX_HANDOFF_WAIT_CAP_SECS,
        "wait_cap_secs must stay bounded"
    );

    // Verify handoff_status still succeeds while Zero-Token Sleep is active.
    let status_raw = minimal_server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "handoff_status",
                    "arguments": { "wait_secs": 120 },
                    "trust": "user_direct"
                }
            })
            .to_string(),
        )
        .expect("handoff_status response");
    let status: Value = serde_json::from_str(&status_raw).expect("valid JSON");
    assert_eq!(status["result"]["isError"], false);
    assert_eq!(
        status["result"]["structuredContent"]["payload"]["status"],
        "waiting_for_human"
    );
    assert_eq!(
        status["result"]["structuredContent"]["payload"]["effective_wait_secs"],
        MAX_HANDOFF_WAIT_CAP_SECS
    );

    // 2. Modern MCP 2026-07-28 client advertising `inputRequired` -> InputRequired + HandoffTicket.
    let mut modern_orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    modern_orch.trigger_human_handoff(
        TabId(1),
        HandoffReason::CaptchaDetected,
        "Solve CAPTCHA in local browser UI.",
    );
    let mut modern_server = StdioMcpServer::with_default_config(&mut modern_orch);

    let _init = modern_server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 30,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2026-07-28",
                    "capabilities": {
                        "inputRequired": {},
                        "subscriptions": { "listen": true }
                    }
                }
            })
            .to_string(),
        )
        .expect("initialize response");

    let input_req_raw = modern_server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": {
                    "name": "navigate",
                    "arguments": { "url": "https://www.rust-lang.org" },
                    "trust": "user_direct"
                }
            })
            .to_string(),
        )
        .expect("InputRequired response");

    let input_req: Value = serde_json::from_str(&input_req_raw).expect("valid JSON");
    assert_eq!(input_req["id"], 31);
    assert_eq!(input_req["result"]["isError"], false);
    assert_eq!(
        input_req["result"]["structuredContent"]["outcome"],
        "input_required"
    );
    assert!(
        !input_req["result"]["structuredContent"]["ticket"]["handoff_id"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );
    assert_eq!(
        input_req["result"]["structuredContent"]["input_requests"][0]["mode"],
        "local_ui_handoff"
    );
}
