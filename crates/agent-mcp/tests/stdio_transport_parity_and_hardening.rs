//! Regression and hardening tests for [`StdioMcpServer`] covering canonical 41-tool
//! catalog parity, response secret redaction, `resources/subscribe` & `resources/unsubscribe`,
//! exact `max_bytes` CRLF & split-chunk framing, header-overflow draining, strict JSON-RPC
//! `id` validation, and `extract_client_capabilities` boolean/object handling.

#![forbid(unsafe_code)]

use std::io::{self, BufRead, Cursor, Read};

use agent_mcp::{
    AgentError, ClientCapabilities, JsonRpcFraming, McpResourceSubscription, McpServerInterface,
    McpToolCall, McpToolResponse, SharedStateOrchestrator, StdioMcpServer, StdioTransportConfig,
    mcp_tool_catalog,
};
use browser_core::{ControlMode, TrustLevel};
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
fn stdio_tools_list_matches_canonical_41_tool_catalog_and_schemas() {
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut server = StdioMcpServer::new(&mut orch, StdioTransportConfig::default());

    let reply = server
        .handle_json_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .expect("tools/list must return a response");
    let parsed: Value = serde_json::from_str(&reply).expect("valid JSON");
    let tools = parsed["result"]["tools"]
        .as_array()
        .expect("tools must be an array");

    let canonical = mcp_tool_catalog();
    assert_eq!(
        canonical.len(),
        41,
        "canonical catalog should expose 41 tools"
    );
    assert_eq!(
        tools.len(),
        canonical.len(),
        "stdio tools/list must match canonical catalog length"
    );

    for (stdio_tool, canon_tool) in tools.iter().zip(canonical.iter()) {
        assert_eq!(stdio_tool["name"], canon_tool.name);
        assert_eq!(stdio_tool["description"], canon_tool.description);
        assert_eq!(stdio_tool["inputSchema"], canon_tool.input_schema);
    }

    // Spot-check key schema parameters that previously drifted.
    let byok_req = tools
        .iter()
        .find(|t| t["name"] == "request_byok_credential")
        .expect("request_byok_credential present");
    assert!(byok_req["inputSchema"]["properties"]["provider"].is_object());

    let run_wasi = tools
        .iter()
        .find(|t| t["name"] == "run_wasi_tool")
        .expect("run_wasi_tool present");
    assert!(run_wasi["inputSchema"]["properties"]["module_id"].is_object());
    assert!(run_wasi["inputSchema"]["properties"]["module_bytes"].is_object());

    let bridge_send = tools
        .iter()
        .find(|t| t["name"] == "bridge_send_message")
        .expect("bridge_send_message present");
    assert!(bridge_send["inputSchema"]["properties"]["payload"].is_object());

    assert!(
        tools.iter().any(|t| t["name"] == "handoff_workspace_save"),
        "handoff_workspace_save must be listed"
    );
}

struct SecretReturningServer;

impl McpServerInterface for SecretReturningServer {
    fn handle_tool_call(&mut self, _call: McpToolCall) -> Result<McpToolResponse, AgentError> {
        Ok(McpToolResponse {
            success: true,
            payload: json!({
                "api_key": "sk-live-secret1234567890abcdef",
                "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload123.signature456",
                "note": "password=supersecretpass&token=ghp_1234567890abcdefghijklmnopqrstuvwx",
                "nested": {
                    "secret_token": "Bearer nested-secret-token-value-999"
                }
            }),
        })
    }

    fn subscribe_resource(
        &mut self,
        _resource_uri: &str,
    ) -> Result<McpResourceSubscription, AgentError> {
        Err(AgentError::Protocol("not implemented".to_owned()))
    }

    fn unsubscribe_resource(&mut self, _subscription_id: &str) -> Result<bool, AgentError> {
        Ok(false)
    }

    fn pending_elicitation(&self) -> Option<&agent_mcp::McpElicitationRequest> {
        None
    }
}

#[test]
fn stdio_tools_call_redacts_secrets_in_successful_text_and_structured_content() {
    let mut inner = SecretReturningServer;
    let mut server = StdioMcpServer::new(&mut inner, StdioTransportConfig::default());

    let reply = server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "noop_probe",
                    "arguments": {}
                }
            })
            .to_string(),
        )
        .expect("tools/call must return a response");

    assert!(!reply.contains("sk-live-secret1234567890abcdef"));
    assert!(!reply.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(!reply.contains("supersecretpass"));
    assert!(!reply.contains("ghp_1234567890abcdefghijklmnopqrstuvwx"));
    assert!(!reply.contains("nested-secret-token-value-999"));

    let parsed: Value = serde_json::from_str(&reply).expect("valid JSON");
    assert_eq!(parsed["result"]["isError"], false);
    assert!(parsed["result"]["structuredContent"].is_object());
    let text = parsed["result"]["content"][0]["text"]
        .as_str()
        .expect("content[0].text string");
    assert!(!text.contains("sk-live-secret1234567890abcdef"));
    assert!(!text.contains("nested-secret-token-value-999"));
}

#[test]
fn stdio_initialize_advertises_subscribe_and_elicitation_and_routes_resource_subscriptions() {
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut server = StdioMcpServer::new(&mut orch, StdioTransportConfig::default());

    // 1. initialize advertises resources.subscribe and elicitation.
    let init_reply = server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2026-07-28",
                    "capabilities": {}
                }
            })
            .to_string(),
        )
        .expect("initialize response");
    let init_val: Value = serde_json::from_str(&init_reply).expect("valid JSON");
    assert_eq!(
        init_val["result"]["capabilities"]["resources"]["subscribe"],
        true
    );
    assert!(init_val["result"]["capabilities"]["elicitation"].is_object());

    // 2. resources/subscribe
    let sub_reply = server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/subscribe",
                "params": { "uri": "browser://tab/1/semantic-graph" }
            })
            .to_string(),
        )
        .expect("resources/subscribe response");
    let sub_val: Value = serde_json::from_str(&sub_reply).expect("valid JSON");
    let sub_id = sub_val["result"]["subscription_id"]
        .as_str()
        .expect("subscription_id string")
        .to_owned();
    assert_eq!(
        sub_val["result"]["resource_uri"],
        "browser://tab/1/semantic-graph"
    );

    // 3. resources/unsubscribe
    let unsub_reply = server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/unsubscribe",
                "params": { "subscription_id": sub_id }
            })
            .to_string(),
        )
        .expect("resources/unsubscribe response");
    let unsub_val: Value = serde_json::from_str(&unsub_reply).expect("valid JSON");
    assert_eq!(unsub_val["result"]["unsubscribed"], true);

    // 4. Invalid params on resources/subscribe
    let bad_sub = server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/subscribe",
                "params": { "uri": "" }
            })
            .to_string(),
        )
        .expect("invalid params error");
    let bad_val: Value = serde_json::from_str(&bad_sub).expect("valid JSON");
    assert_eq!(bad_val["error"]["code"], -32602);
}

struct ChunkedReader<'a> {
    data: &'a [u8],
    pos: usize,
    chunk_size: usize,
}

impl<'a> Read for ChunkedReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let avail = self.fill_buf()?;
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl<'a> BufRead for ChunkedReader<'a> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.data.len() {
            return Ok(&[]);
        }
        let end = (self.pos + self.chunk_size).min(self.data.len());
        Ok(&self.data[self.pos..end])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.data.len());
    }
}

#[test]
fn stdio_read_bounded_line_accepts_exact_max_bytes_with_crlf_and_split_chunks() {
    let payload = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let exact_len = payload.len();
    let frame = format!("{payload}\r\n");

    // 1. Contiguous buffer with exact max_frame_bytes + CRLF.
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let config = StdioTransportConfig {
        framing: JsonRpcFraming::NewlineDelimited,
        max_frame_bytes: exact_len,
        ..StdioTransportConfig::default()
    };
    let mut server = StdioMcpServer::new(&mut orch, config.clone());
    let mut out = Vec::new();
    let stats = server
        .serve(Cursor::new(frame.as_bytes()), &mut out)
        .expect("exact max_frame_bytes CRLF frame should succeed");
    assert_eq!(stats.requests_handled, 1);
    assert_eq!(stats.oversized_frames_rejected, 0);

    // 2. 1-byte chunked reader so `\r` and `\n` arrive in separate fill_buf calls.
    let mut orch2 =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut server2 = StdioMcpServer::new(&mut orch2, config);
    let mut out2 = Vec::new();
    let reader = ChunkedReader {
        data: frame.as_bytes(),
        pos: 0,
        chunk_size: 1,
    };
    let stats2 = server2
        .serve(reader, &mut out2)
        .expect("split CRLF exact max_frame_bytes frame should succeed");
    assert_eq!(stats2.requests_handled, 1);
    assert_eq!(stats2.oversized_frames_rejected, 0);

    // 3. One byte over max_frame_bytes is still rejected as oversized.
    let mut orch3 =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut server3 = StdioMcpServer::new(
        &mut orch3,
        StdioTransportConfig {
            framing: JsonRpcFraming::NewlineDelimited,
            max_frame_bytes: exact_len - 1,
            ..StdioTransportConfig::default()
        },
    );
    let mut out3 = Vec::new();
    let stats3 = server3
        .serve(Cursor::new(frame.as_bytes()), &mut out3)
        .expect("oversized frame should be handled gracefully");
    assert_eq!(stats3.oversized_frames_rejected, 1);
}

#[test]
fn stdio_header_overflow_drains_cleanly_and_recovers_for_next_frame() {
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut server = StdioMcpServer::new(
        &mut orch,
        StdioTransportConfig {
            framing: JsonRpcFraming::ContentLength,
            ..StdioTransportConfig::default()
        },
    );

    let overflow_body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let mut wire = String::new();
    wire.push_str(&format!("Content-Length: {}\r\n", overflow_body.len()));
    for i in 0..40 {
        wire.push_str(&format!("X-Extra-{i}: value\r\n"));
    }
    wire.push_str("\r\n");
    wire.push_str(overflow_body);

    let valid_body = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
    wire.push_str(&encode_content_length_frame(valid_body));

    let mut out = Vec::new();
    let stats = server
        .serve(Cursor::new(wire.as_bytes()), &mut out)
        .expect("serve should recover after header overflow");
    assert_eq!(stats.oversized_frames_rejected, 1);
    assert_eq!(stats.requests_handled, 1);

    let frames = decode_content_length_frames(&out);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0]["error"]["code"], -32600);
    assert_eq!(frames[1]["id"], 2);
    assert!(frames[1]["result"].is_object());
}

#[test]
fn stdio_rejects_non_standard_jsonrpc_ids_with_invalid_request() {
    let mut orch =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut server = StdioMcpServer::new(&mut orch, StdioTransportConfig::default());

    for bad_id in [json!(true), json!(1.5), json!([1]), json!({"nested": 1})] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": bad_id,
            "method": "ping"
        })
        .to_string();
        let reply = server
            .handle_json_line(&req)
            .expect("invalid id must return an error response");
        let parsed: Value = serde_json::from_str(&reply).expect("valid JSON");
        assert_eq!(parsed["error"]["code"], -32600);
        assert_eq!(parsed["id"], Value::Null);
    }

    // Valid IDs (string, integer, null) succeed.
    for good_id in [json!("req-1"), json!(42), json!(null)] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": good_id,
            "method": "ping"
        })
        .to_string();
        let reply = server
            .handle_json_line(&req)
            .expect("valid id must return result");
        let parsed: Value = serde_json::from_str(&reply).expect("valid JSON");
        assert!(parsed["result"].is_object());
        assert_eq!(parsed["id"], good_id);
    }
}

#[test]
fn stdio_initialize_client_capabilities_respects_boolean_false_and_empty_object() {
    // 1. {"inputRequired": false} must disable InputRequired (fallback outcome).
    let mut orch_false =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    orch_false.set_client_capabilities(ClientCapabilities {
        supports_input_required: true,
        supports_subscriptions_listen: false,
    });
    let mut server_false = StdioMcpServer::new(
        &mut orch_false,
        StdioTransportConfig::default().with_max_trust_level(TrustLevel::UserDirect),
    );
    let _ = server_false.handle_json_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": { "inputRequired": false }
            }
        })
        .to_string(),
    );
    let call_false = server_false
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "navigate",
                    "arguments": { "url": "https://example.org/pay" },
                    "trust": "untrusted_web_content"
                }
            })
            .to_string(),
        )
        .expect("tools/call response");
    let parsed_false: Value = serde_json::from_str(&call_false).expect("valid JSON");
    assert_eq!(
        parsed_false["result"]["structuredContent"]["outcome"],
        "waiting_for_human_fallback"
    );

    // 2. {"inputRequired": {}} must enable InputRequired.
    let mut orch_obj =
        SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::AutonomousAgent);
    let mut server_obj = StdioMcpServer::new(
        &mut orch_obj,
        StdioTransportConfig::default().with_max_trust_level(TrustLevel::UserDirect),
    );
    let _ = server_obj.handle_json_line(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": { "inputRequired": {} }
            }
        })
        .to_string(),
    );
    let call_obj = server_obj
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "navigate",
                    "arguments": { "url": "https://example.org/pay" },
                    "trust": "untrusted_web_content"
                }
            })
            .to_string(),
        )
        .expect("tools/call response");
    let parsed_obj: Value = serde_json::from_str(&call_obj).expect("valid JSON");
    assert_eq!(
        parsed_obj["result"]["structuredContent"]["outcome"],
        "input_required"
    );
}
