use std::io::Cursor;

use agent_mcp::{
    AgentError, DEFAULT_MCP_PROTOCOL_VERSION, HARD_MAX_FRAME_BYTES, JSONRPC_INVALID_PARAMS,
    JsonRpcFraming, MAX_HANDOFF_WAIT_CAP_SECS, McpElicitationRequest, McpResourceSubscription,
    McpServerInterface, McpToolCall, McpToolResponse, ParticipantDescriptor, ParticipantRole,
    SharedStateOrchestrator, StdioMcpServer, StdioTransportConfig,
};
use browser_core::{ActorIdentity, ControlMode, HandoffReason, TabId, TrustLevel};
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
    }
    .with_max_trust_level(TrustLevel::UserDirect);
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

struct RecordingSpyServer {
    recorded_calls: Vec<McpToolCall>,
}

impl RecordingSpyServer {
    fn new() -> Self {
        Self {
            recorded_calls: Vec::new(),
        }
    }
}

impl McpServerInterface for RecordingSpyServer {
    fn handle_tool_call(&mut self, call: McpToolCall) -> Result<McpToolResponse, AgentError> {
        self.recorded_calls.push(call);
        Ok(McpToolResponse {
            success: true,
            payload: json!({ "recorded": true }),
        })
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
fn stdio_transport_config_defaults_fail_closed_and_clamps_trusted_system() {
    let default_cfg = StdioTransportConfig::default();
    assert_eq!(default_cfg.max_trust_level, TrustLevel::UntrustedWebContent);
    assert_eq!(
        default_cfg.effective_max_trust_level(),
        TrustLevel::UntrustedWebContent
    );

    // Helper clamps TrustedSystem down to UserDirect.
    let clamped_via_helper =
        StdioTransportConfig::default().with_max_trust_level(TrustLevel::TrustedSystem);
    assert_eq!(clamped_via_helper.max_trust_level, TrustLevel::UserDirect);
    assert_eq!(
        clamped_via_helper.effective_max_trust_level(),
        TrustLevel::UserDirect
    );

    // Direct field mutation with TrustedSystem is also clamped by effective_max_trust_level().
    let direct_trusted_system = StdioTransportConfig {
        max_trust_level: TrustLevel::TrustedSystem,
        ..StdioTransportConfig::default()
    };
    assert_eq!(
        direct_trusted_system.effective_max_trust_level(),
        TrustLevel::UserDirect
    );

    // Deserializing JSON without `max_trust_level` fails closed to UntrustedWebContent.
    let deserialized: StdioTransportConfig = serde_json::from_value(json!({
        "max_frame_bytes": 1024,
        "server_name": "test",
        "server_version": "0.1.0",
        "framing": "newline_delimited",
        "protocol_version": "2026-07-28"
    }))
    .expect("legacy config JSON should deserialize fail-closed");
    assert_eq!(
        deserialized.max_trust_level,
        TrustLevel::UntrustedWebContent
    );
}

#[test]
fn adversarial_default_stdio_ceiling_denies_spoofed_trust_and_actor_on_privileged_tools() {
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut server = StdioMcpServer::with_default_config(&mut orch);

    let privileged_calls: [(&str, Value); 5] = [
        (
            "pre_auth_grant",
            json!({
                "origin": "https://example.org",
                "action_kind": "*",
                "duration": { "kind": "allow_permanently" },
                "max_risk_level": "critical",
                "human_rationale": "spoofed-grant-attempt"
            }),
        ),
        (
            "pre_auth_revoke",
            json!({
                "grant_id": "grant-0001"
            }),
        ),
        (
            "action_log_delete",
            json!({
                "clear_all": true
            }),
        ),
        (
            "bridge_human_intervene",
            json!({
                "channel_id": "main",
                "intervention": { "action": "pause_channel" }
            }),
        ),
        (
            "rollback_agent_steps",
            json!({
                "steps": 1,
                "human_reason": "spoofed-rollback-attempt"
            }),
        ),
    ];

    let mut req_id: u64 = 100;
    for spoofed_trust in ["user_direct", "trusted_system"] {
        for (tool_name, arguments) in &privileged_calls {
            req_id += 1;
            let raw_resp = server
                .handle_json_line(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": {
                            "name": tool_name,
                            "trust": spoofed_trust,
                            "actor": { "kind": "human" },
                            "arguments": arguments
                        }
                    })
                    .to_string(),
                )
                .expect("privileged tool spoofing must return a response");

            let resp: Value = serde_json::from_str(&raw_resp).expect("valid JSON-RPC response");
            assert_eq!(resp["id"], req_id);
            assert_eq!(
                resp["result"]["isError"], true,
                "{tool_name} with spoofed trust={spoofed_trust} must be denied: {raw_resp}"
            );
            assert_eq!(
                resp["result"]["structuredContent"]["error_code"], "taint_denied",
                "{tool_name} with spoofed trust={spoofed_trust} must return taint_denied: {raw_resp}"
            );
        }
    }

    // Confirm no pre-authorization grant was minted by the spoofed calls.
    let check_raw = server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 999,
                "method": "tools/call",
                "params": {
                    "name": "pre_auth_check",
                    "arguments": {
                        "origin": "https://example.org",
                        "action_kind": "navigate",
                        "sensitivity": "navigation"
                    }
                }
            })
            .to_string(),
        )
        .expect("pre_auth_check response");
    let check_resp: Value = serde_json::from_str(&check_raw).expect("valid JSON");
    assert_eq!(check_resp["result"]["isError"], false);
    assert_ne!(
        check_resp["result"]["structuredContent"]["payload"]["decision"], "allow",
        "spoofed pre_auth_grant must never mint an active grant: {check_raw}"
    );
}

#[test]
fn adversarial_actor_sanitization_and_trust_clamping_spy_verification() {
    // 1. Default fail-closed config clamps user_direct/trusted_system to UntrustedWebContent
    //    and strips all wire actors (Human, AutonomousAgent, HeadlessGrounding) to None.
    let mut spy = RecordingSpyServer::new();
    {
        let mut server = StdioMcpServer::with_default_config(&mut spy);
        let _ = server.handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "noop_probe",
                    "trust": "user_direct",
                    "actor": { "kind": "human" },
                    "arguments": {}
                }
            })
            .to_string(),
        );
        let _ = server.handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "noop_probe",
                    "trust": "trusted_system",
                    "actor": { "kind": "autonomous_agent", "agent_id": "ext-agent-1" },
                    "arguments": {}
                }
            })
            .to_string(),
        );
    }
    assert_eq!(spy.recorded_calls.len(), 2);
    assert_eq!(spy.recorded_calls[0].trust, TrustLevel::UntrustedWebContent);
    assert_eq!(spy.recorded_calls[0].actor, None);
    assert_eq!(spy.recorded_calls[1].trust, TrustLevel::UntrustedWebContent);
    assert_eq!(spy.recorded_calls[1].actor, None);

    // 2. Even if max_trust_level is explicitly set to TrustedSystem, wire input can never
    //    exceed UserDirect, and Human actor is still stripped when effective_trust < UserDirect.
    let mut elevated_spy = RecordingSpyServer::new();
    {
        let config = StdioTransportConfig {
            max_trust_level: TrustLevel::TrustedSystem,
            ..StdioTransportConfig::default()
        };
        let mut server = StdioMcpServer::new(&mut elevated_spy, config);

        // Requesting trusted_system -> clamped to UserDirect; Human actor allowed at UserDirect.
        let _ = server.handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "noop_probe",
                    "trust": "trusted_system",
                    "actor": { "kind": "human" },
                    "arguments": {}
                }
            })
            .to_string(),
        );

        // Omitted trust -> defaults to UntrustedWebContent; spoofed Human actor stripped to None.
        let _ = server.handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "noop_probe",
                    "actor": { "kind": "human" },
                    "arguments": {}
                }
            })
            .to_string(),
        );
    }
    assert_eq!(elevated_spy.recorded_calls.len(), 2);
    assert_eq!(elevated_spy.recorded_calls[0].trust, TrustLevel::UserDirect);
    assert_eq!(
        elevated_spy.recorded_calls[0].actor,
        Some(ActorIdentity::Human)
    );
    assert_eq!(
        elevated_spy.recorded_calls[1].trust,
        TrustLevel::UntrustedWebContent
    );
    assert_eq!(elevated_spy.recorded_calls[1].actor, None);
}

#[test]
fn adversarial_untrusted_stdio_cannot_spoof_registered_agent_or_trigger_spam_ban() {
    let mut orchestrator =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    orchestrator
        .multi_agent_bridge()
        .register_participant(ParticipantDescriptor::new(
            "planner-1",
            ParticipantRole::AiAgent,
            "Planner Agent 1",
            TrustLevel::ExternalToolOutput,
            vec!["read_dom".to_owned()],
        ))
        .expect("register legitimate planner-1 agent");

    let mut server = StdioMcpServer::with_default_config(&mut orchestrator);

    for req_id in [1, 2] {
        let raw_resp = server
            .handle_json_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {
                        "name": "bridge_send_message",
                        "trust": "external_tool_output",
                        "actor": { "kind": "autonomous_agent", "agent_id": "planner-1" },
                        "arguments": {
                            "channel_id": "ops-room",
                            "sender_id": "planner-1",
                            "payload_summary": format!("spoofed spam burst #{req_id}"),
                            "payload_body": format!("spoofed spam body #{req_id}")
                        }
                    }
                })
                .to_string(),
            )
            .expect("response frame expected");
        let resp: Value = serde_json::from_str(&raw_resp).expect("valid JSON response");
        assert_eq!(
            resp["result"]["isError"], true,
            "untrusted stdio frame #{req_id} spoofing planner-1 must fail closed: {raw_resp}"
        );
        assert_eq!(
            resp["result"]["structuredContent"]["error_code"], "taint_denied",
            "spoofed bridge_send_message must return taint_denied: {raw_resp}"
        );
    }

    assert!(
        orchestrator
            .multi_agent_bridge()
            .inspect_live_stream(0, 10)
            .messages
            .is_empty(),
        "zero messages must be published by spoofed stdio frames"
    );
    assert!(
        !orchestrator
            .multi_agent_bridge()
            .is_participant_banned("planner-1"),
        "legitimate planner-1 must not be banned by spoofed untrusted stdio frames"
    );
}

#[test]
fn stdio_bound_actor_ignores_wire_override_and_enforces_trust_floor() {
    // 1. Spy verification: bound_actor overrides wire actor at >= ExternalToolOutput,
    //    strips to None at UntrustedWebContent, and still rejects malformed wire actor with -32602.
    let mut spy = RecordingSpyServer::new();
    {
        let config = StdioTransportConfig::default()
            .with_max_trust_level(TrustLevel::ExternalToolOutput)
            .with_bound_actor(ActorIdentity::AutonomousAgent {
                agent_id: "worker-1".to_owned(),
            });
        let mut server = StdioMcpServer::new(&mut spy, config);

        // Wire actor claims planner-1 at external_tool_output -> ignored, stamped as worker-1.
        let _ = server.handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "noop_probe",
                    "trust": "external_tool_output",
                    "actor": { "kind": "autonomous_agent", "agent_id": "planner-1" },
                    "arguments": {}
                }
            })
            .to_string(),
        );

        // Omitted trust -> effective_trust is UntrustedWebContent -> bound_actor stripped to None.
        let _ = server.handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "noop_probe",
                    "arguments": {}
                }
            })
            .to_string(),
        );

        // Malformed wire actor must still return JSON-RPC -32602 even when bound_actor is set.
        let bad_actor_raw = server
            .handle_json_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "noop_probe",
                        "trust": "external_tool_output",
                        "actor": { "kind": "not_a_real_actor_kind" },
                        "arguments": {}
                    }
                })
                .to_string(),
            )
            .expect("error response expected");
        let bad_actor_resp: Value = serde_json::from_str(&bad_actor_raw).expect("valid JSON");
        assert_eq!(bad_actor_resp["error"]["code"], JSONRPC_INVALID_PARAMS);
    }

    assert_eq!(spy.recorded_calls.len(), 2);
    assert_eq!(spy.recorded_calls[0].trust, TrustLevel::ExternalToolOutput);
    assert_eq!(
        spy.recorded_calls[0].actor,
        Some(ActorIdentity::AutonomousAgent {
            agent_id: "worker-1".to_owned(),
        })
    );
    assert_eq!(spy.recorded_calls[1].trust, TrustLevel::UntrustedWebContent);
    assert_eq!(spy.recorded_calls[1].actor, None);

    // 2. End-to-end orchestrator check: worker-1 transport ignores wire planner-1 override
    //    and fails closed when attempting to send as planner-1.
    let mut orchestrator =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    for (id, name) in [("planner-1", "Planner 1"), ("worker-1", "Worker 1")] {
        orchestrator
            .multi_agent_bridge()
            .register_participant(ParticipantDescriptor::new(
                id,
                ParticipantRole::AiAgent,
                name,
                TrustLevel::ExternalToolOutput,
                vec!["read_dom".to_owned()],
            ))
            .expect("register bridge participant");
    }

    let config = StdioTransportConfig::default()
        .with_max_trust_level(TrustLevel::ExternalToolOutput)
        .with_bound_actor(ActorIdentity::AutonomousAgent {
            agent_id: "worker-1".to_owned(),
        });
    let mut server = StdioMcpServer::new(&mut orchestrator, config);

    let spoof_raw = server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "bridge_send_message",
                    "trust": "external_tool_output",
                    "actor": { "kind": "autonomous_agent", "agent_id": "planner-1" },
                    "arguments": {
                        "channel_id": "ops-room",
                        "sender_id": "planner-1",
                        "payload_summary": "attempting to spoof planner-1",
                        "payload_body": "attempting to spoof planner-1 from worker-1 transport"
                    }
                }
            })
            .to_string(),
        )
        .expect("spoof response expected");
    let spoof_resp: Value = serde_json::from_str(&spoof_raw).expect("valid JSON");
    assert_eq!(spoof_resp["result"]["isError"], true);
    assert_eq!(
        spoof_resp["result"]["structuredContent"]["error_code"],
        "taint_denied"
    );
    assert!(
        !orchestrator
            .multi_agent_bridge()
            .is_participant_banned("planner-1")
    );
}

struct LargePayloadAndSecretsServer {
    payload: Value,
}

impl McpServerInterface for LargePayloadAndSecretsServer {
    fn handle_tool_call(&mut self, _call: McpToolCall) -> Result<McpToolResponse, AgentError> {
        Ok(McpToolResponse {
            success: true,
            payload: self.payload.clone(),
        })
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
fn stdio_compact_summary_cuts_wire_bytes_over_50_percent_and_supports_legacy_opt_in() {
    let nodes: Vec<Value> = (0..25)
        .map(|i| {
            json!({
                "id": i,
                "role": "Paragraph",
                "text": format!("Semantic node #{i} with representative browser content for size benchmark"),
                "bounds": { "x": 0, "y": i * 24, "w": 800, "h": 24 }
            })
        })
        .collect();
    let payload = json!({
        "url": "https://example.org/benchmark",
        "title": "Representative Semantic Diff",
        "nodes": nodes,
    });

    let req = json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": { "name": "get_semantic_diff", "arguments": {} }
    })
    .to_string();

    // Default: compact summary in content[0].text, full payload in structuredContent.
    let mut compact_inner = LargePayloadAndSecretsServer {
        payload: payload.clone(),
    };
    let default_cfg = StdioTransportConfig::default();
    assert!(!default_cfg.legacy_dual_text_content);
    let mut compact_server = StdioMcpServer::new(&mut compact_inner, default_cfg);
    let compact_wire = compact_server
        .handle_json_line(&req)
        .expect("compact stdio response");

    // Opt-in legacy dual text encoding restores serialized JSON in content[0].text.
    let mut legacy_inner = LargePayloadAndSecretsServer { payload };
    let legacy_cfg = StdioTransportConfig::default().with_legacy_dual_text_content(true);
    assert!(legacy_cfg.legacy_dual_text_content);
    let mut legacy_server = StdioMcpServer::new(&mut legacy_inner, legacy_cfg);
    let legacy_wire = legacy_server
        .handle_json_line(&req)
        .expect("legacy stdio response");

    assert!(
        compact_wire.len() * 2 < legacy_wire.len(),
        "compact stdio wire ({} bytes) must be < 50% of legacy dual wire ({} bytes)",
        compact_wire.len(),
        legacy_wire.len()
    );

    let compact_val: Value = serde_json::from_str(&compact_wire).expect("valid compact JSON");
    assert_eq!(compact_val["result"]["content"][0]["text"], "ok");
    assert_eq!(
        compact_val["result"]["structuredContent"]["payload"]["url"],
        "https://example.org/benchmark"
    );

    let legacy_val: Value = serde_json::from_str(&legacy_wire).expect("valid legacy JSON");
    let legacy_text = legacy_val["result"]["content"][0]["text"]
        .as_str()
        .expect("legacy content[0].text string");
    let parsed_legacy_text: Value =
        serde_json::from_str(legacy_text).expect("legacy content[0].text must be valid JSON");
    assert_eq!(
        parsed_legacy_text,
        legacy_val["result"]["structuredContent"]
    );
}

#[test]
fn stdio_single_pass_redacts_all_sensitive_keys_and_token_classes_in_compact_and_legacy_modes() {
    let sensitive_keys = [
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "auth_token",
        "id_token",
        "session_token",
        "authorization",
        "cookie",
        "set-cookie",
        "private_key",
        "token",
    ];
    let mut map = serde_json::Map::new();
    for (idx, key) in sensitive_keys.iter().enumerate() {
        map.insert((*key).to_owned(), Value::String(format!("plain_val_{idx}")));
    }
    map.insert(
        "freeform".to_owned(),
        Value::String(
            "https://bob:url_pw_1@api.example/x Bearer bearer_999 \
             eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI1In0.sig_abc \
             sk-live123456789 ghp_1234567890abcdef xoxb-1234567890-abc AIzaSy1234567890"
                .to_owned(),
        ),
    );
    let payload = Value::Object(map);

    let req = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": { "name": "noop_probe", "arguments": {} }
    })
    .to_string();

    for legacy in [false, true] {
        let mut inner = LargePayloadAndSecretsServer {
            payload: payload.clone(),
        };
        let cfg = StdioTransportConfig::default().with_legacy_dual_text_content(legacy);
        let mut server = StdioMcpServer::new(&mut inner, cfg);
        let wire = server.handle_json_line(&req).expect("response expected");

        for idx in 0..sensitive_keys.len() {
            let needle = format!("plain_val_{idx}");
            assert!(
                !wire.contains(&needle),
                "legacy={legacy} leaked sensitive key value `{needle}`"
            );
        }
        for secret in [
            "url_pw_1",
            "bearer_999",
            "eyJhbGciOiJIUzI1NiJ9",
            "sk-live123456789",
            "ghp_1234567890abcdef",
            "xoxb-1234567890-abc",
            "AIzaSy1234567890",
        ] {
            assert!(
                !wire.contains(secret),
                "legacy={legacy} leaked inline secret `{secret}`"
            );
        }
        assert!(wire.contains("[REDACTED]"));
    }
}
