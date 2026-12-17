use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AsyncSharedStateOrchestrator, ClientCapabilities, DEFAULT_MAX_JSONRPC_FRAME_BYTES,
    JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR,
    JsonRpcError, JsonRpcId, JsonRpcNotification, JsonRpcResponse, MCP_ERR_POLICY_BLOCKED,
    MCP_ERR_ZERO_TOKEN_SLEEP, MCP_PROTOCOL_VERSION, McpJsonRpcDispatcher, McpServerCapabilities,
    McpServerInfo, SharedStateOrchestrator,
};
use browser_core::{ControlMode, HandoffReason, StoragePartitionId, TabId, TrustLevel};
use serde_json::{Value, json};
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Box::pin(fut);
    match Pin::as_mut(&mut pinned).poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("expected synchronous mock async future to complete immediately"),
    }
}

#[test]
fn sync_full_mcp_lifecycle_round_trip() {
    let dispatcher = McpJsonRpcDispatcher::new().with_max_trust_level(TrustLevel::UserDirect);
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    // 1. initialize (MCP 2026-07-28 client capabilities)
    let init_frame = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {
                "elicitation": { "inputRequired": true },
                "subscriptions": { "listen": true }
            }
        }
    })
    .to_string();
    let init_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &init_frame)
        .expect("initialize must return a response");
    assert_eq!(init_resp.jsonrpc, "2.0");
    assert_eq!(init_resp.id, JsonRpcId::Number(1));
    assert!(init_resp.error.is_none());
    let init_result = init_resp.result.expect("initialize result must be present");
    assert_eq!(init_result["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert_eq!(init_result["capabilities"]["resources"]["subscribe"], true);
    assert_eq!(
        init_result["capabilities"]["elicitation"]["inputRequired"],
        true
    );
    assert_eq!(
        init_result["capabilities"]["elicitation"]["credentialFormMode"],
        false
    );
    assert_eq!(
        orch.client_capabilities(),
        ClientCapabilities::mcp_2026_07_28()
    );

    // 2. notifications/initialized -> None (no response for JSON-RPC notification)
    let notif_frame = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    })
    .to_string();
    assert!(
        dispatcher
            .handle_raw_json_sync(&mut orch, &notif_frame)
            .is_none(),
        "notifications/initialized must return None"
    );

    // 3. ping -> {}
    let ping_frame = json!({
        "jsonrpc": "2.0",
        "id": "ping-1",
        "method": "ping"
    })
    .to_string();
    let ping_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &ping_frame)
        .expect("ping must return a response");
    assert_eq!(ping_resp.id, JsonRpcId::String("ping-1".to_owned()));
    assert_eq!(ping_resp.result, Some(json!({})));

    // 4. tools/list -> covers all required tool families with JSON schemas
    let list_frame = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list"
    })
    .to_string();
    let list_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &list_frame)
        .expect("tools/list must return a response");
    let tools = list_resp
        .result
        .expect("tools/list result")
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .expect("tools must be an array");
    let tool_names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    for required in [
        "navigate",
        "download",
        "noop_probe",
        "get_semantic_diff",
        "capture_page",
        "translate_page",
        "handoff_status",
        "resume_handoff",
        "list_byok_providers",
        "request_byok_credential",
        "run_wasi_tool",
        "run_terminal_command",
        "list_action_checkpoints",
        "rollback_agent_steps",
        "bridge_register_participant",
        "bridge_send_message",
        "bridge_inspect_stream",
        "bridge_human_intervene",
        "handoff_workspace_save",
        "handoff_workspace_load",
        "handoff_workspace_list",
        "handoff_workspace_delete",
        "action_log_query",
        "action_log_analyze",
        "action_log_export",
        "action_log_delete",
        "pre_auth_check",
        "pre_auth_grant",
        "pre_auth_revoke",
    ] {
        assert!(
            tool_names.contains(&required),
            "tools/list missing expected tool `{required}`"
        );
    }
    for tool in &tools {
        assert!(
            tool.get("inputSchema").and_then(Value::as_object).is_some(),
            "every tool must expose a JSON object inputSchema"
        );
    }

    // 5. tools/call (trusted navigate on operator-enabled dispatcher)
    let call_frame = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "navigate",
            "arguments": { "url": "https://www.rust-lang.org" },
            "tab_id": 1,
            "trust_level": "user_direct"
        }
    })
    .to_string();
    let call_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &call_frame)
        .expect("tools/call must return a response");
    assert!(call_resp.error.is_none());
    let call_result = call_resp.result.expect("tools/call result");
    assert_eq!(call_result["outcome"], "complete");
    assert_eq!(call_result["isError"], false);
    assert_eq!(
        call_result["structuredContent"]["url"],
        "https://www.rust-lang.org"
    );

    // 6. resources/subscribe and resources/unsubscribe
    let sub_frame = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "resources/subscribe",
        "params": { "uri": "browser://session/semantic-diff/tab-1" }
    })
    .to_string();
    let sub_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &sub_frame)
        .expect("resources/subscribe must return a response");
    assert!(sub_resp.error.is_none());
    let sub_id = sub_resp.result.expect("sub result")["subscription_id"]
        .as_str()
        .expect("subscription_id string")
        .to_owned();

    let unsub_frame = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "resources/unsubscribe",
        "params": { "subscription_id": sub_id }
    })
    .to_string();
    let unsub_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &unsub_frame)
        .expect("resources/unsubscribe must return a response");
    assert_eq!(
        unsub_resp.result.expect("unsub result")["unsubscribed"],
        true
    );
}

#[test]
fn async_full_mcp_lifecycle_round_trip() {
    let dispatcher = McpJsonRpcDispatcher::new()
        .with_server_info(McpServerInfo {
            name: "rust-browser-async-mcp".to_owned(),
            version: "0.1.0-test".to_owned(),
        })
        .with_capabilities(McpServerCapabilities::default())
        .with_max_trust_level(TrustLevel::UserDirect);

    let orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::default());
    orch.register_tab(TabId(1), StoragePartitionId("p:1".to_owned()))
        .expect("register initial async tab");

    // 1. initialize
    let init_frame = json!({
        "jsonrpc": "2.0",
        "id": "async-init",
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {
                "supports_input_required": true,
                "supports_subscriptions_listen": true
            }
        }
    })
    .to_string();
    let init_resp = block_on_ready(dispatcher.handle_raw_json_async(&orch, &init_frame))
        .expect("async initialize response");
    assert_eq!(init_resp.id, JsonRpcId::String("async-init".to_owned()));
    let init_result = init_resp.result.expect("async initialize result");
    assert_eq!(init_result["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert_eq!(init_result["serverInfo"]["name"], "rust-browser-async-mcp");
    assert_eq!(
        orch.client_capabilities(),
        ClientCapabilities::mcp_2026_07_28()
    );

    // 2. notifications/initialized -> None
    let notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    })
    .to_string();
    assert!(block_on_ready(dispatcher.handle_raw_json_async(&orch, &notif)).is_none());

    // 3. ping -> {}
    let ping = json!({ "jsonrpc": "2.0", "id": 10, "method": "ping" }).to_string();
    let ping_resp = block_on_ready(dispatcher.handle_raw_json_async(&orch, &ping))
        .expect("async ping response");
    assert_eq!(ping_resp.result, Some(json!({})));

    // 4. tools/list
    let list = json!({ "jsonrpc": "2.0", "id": 11, "method": "tools/list" }).to_string();
    let list_resp = block_on_ready(dispatcher.handle_raw_json_async(&orch, &list))
        .expect("async tools/list response");
    assert!(
        list_resp.result.expect("list result")["tools"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty())
    );

    // 5. tools/call (read-only list_skills with default untrusted level succeeds)
    let call = json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {
            "name": "list_skills",
            "arguments": {}
        }
    })
    .to_string();
    let call_resp = block_on_ready(dispatcher.handle_raw_json_async(&orch, &call))
        .expect("async tools/call response");
    assert!(call_resp.error.is_none());
    assert_eq!(
        call_resp.result.expect("call result")["outcome"],
        "complete"
    );

    // 6. resources/subscribe + unsubscribe
    let sub = json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "resources/subscribe",
        "params": { "uri": "browser://session/semantic-diff/tab-1" }
    })
    .to_string();
    let sub_resp = block_on_ready(dispatcher.handle_raw_json_async(&orch, &sub))
        .expect("async subscribe response");
    let sub_id = sub_resp.result.expect("sub result")["subscription_id"]
        .as_str()
        .expect("subscription_id")
        .to_owned();

    let unsub = json!({
        "jsonrpc": "2.0",
        "id": 14,
        "method": "resources/unsubscribe",
        "params": { "subscription_id": sub_id }
    })
    .to_string();
    let unsub_resp = block_on_ready(dispatcher.handle_raw_json_async(&orch, &unsub))
        .expect("async unsubscribe response");
    assert_eq!(
        unsub_resp.result.expect("unsub result")["unsubscribed"],
        true
    );
}

#[test]
fn adversarial_frame_validation_and_dos_cap() {
    assert_eq!(DEFAULT_MAX_JSONRPC_FRAME_BYTES, 2 * 1024 * 1024);

    let dispatcher = McpJsonRpcDispatcher::new().with_max_frame_bytes(128);
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    // 1. Oversized frame rejected BEFORE JSON parsing (even if malformed JSON)
    let oversized = "{".repeat(256);
    let resp = dispatcher
        .handle_raw_json_sync(&mut orch, &oversized)
        .expect("oversized frame must return error response");
    assert_eq!(resp.id, JsonRpcId::Null);
    let err = resp.error.expect("oversized frame error");
    assert_eq!(err.code, JSONRPC_INVALID_REQUEST);
    assert!(err.message.contains("exceeds maximum allowed 128 bytes"));

    // 2. Malformed JSON -> -32700 Parse error
    let parse_resp = dispatcher
        .handle_raw_json_sync(&mut orch, "{not valid json")
        .expect("malformed JSON must return parse error");
    assert_eq!(parse_resp.id, JsonRpcId::Null);
    assert_eq!(
        parse_resp.error.expect("parse error").code,
        JSONRPC_PARSE_ERROR
    );

    // 3. Non-object JSON -> -32600 Invalid Request
    let array_resp = dispatcher
        .handle_raw_json_sync(&mut orch, "[1, 2, 3]")
        .expect("non-object JSON must return invalid request");
    assert_eq!(
        array_resp.error.expect("invalid request").code,
        JSONRPC_INVALID_REQUEST
    );

    // 4. Wrong jsonrpc version -> -32600 Invalid Request
    let wrong_ver = json!({ "jsonrpc": "1.0", "id": 7, "method": "ping" }).to_string();
    let ver_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &wrong_ver)
        .expect("wrong version response");
    assert_eq!(ver_resp.id, JsonRpcId::Number(7));
    assert_eq!(
        ver_resp.error.expect("wrong version error").code,
        JSONRPC_INVALID_REQUEST
    );

    // 5. Unknown method -> -32601 Method not found
    let unknown = json!({ "jsonrpc": "2.0", "id": 8, "method": "nonexistent/method" }).to_string();
    let unknown_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &unknown)
        .expect("unknown method response");
    assert_eq!(unknown_resp.id, JsonRpcId::Number(8));
    assert_eq!(
        unknown_resp.error.expect("method not found").code,
        JSONRPC_METHOD_NOT_FOUND
    );

    // 6. Missing / invalid params on tools/call -> -32602 Invalid params
    let missing_name = json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": { "arguments": {} }
    })
    .to_string();
    let missing_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &missing_name)
        .expect("missing name response");
    assert_eq!(
        missing_resp.error.expect("invalid params").code,
        JSONRPC_INVALID_PARAMS
    );

    let bad_args = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": { "name": "navigate", "arguments": "not-an-object" }
    })
    .to_string();
    let bad_args_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &bad_args)
        .expect("bad args response");
    assert_eq!(
        bad_args_resp.error.expect("invalid params").code,
        JSONRPC_INVALID_PARAMS
    );

    let bad_trust = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": { "name": "navigate", "trust_level": "god_mode" }
    })
    .to_string();
    let bad_trust_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &bad_trust)
        .expect("bad trust response");
    assert_eq!(
        bad_trust_resp.error.expect("invalid params").code,
        JSONRPC_INVALID_PARAMS
    );
}

#[test]
fn fail_closed_untrusted_default_triggers_handoff_ticket_and_blocks_escalation() {
    // Default dispatcher caps wire callers strictly at UntrustedWebContent.
    let dispatcher = McpJsonRpcDispatcher::new();
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    // 1. Minimal client (no initialize) omitting trust_level -> WaitingForHumanFallback ticket
    let nav_default = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "navigate",
            "arguments": { "url": "https://example.org/untrusted" }
        }
    })
    .to_string();
    let fallback_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &nav_default)
        .expect("untrusted navigate must return non-blocking fallback");
    assert!(fallback_resp.error.is_none());
    let fallback_result = fallback_resp.result.expect("fallback result");
    assert_eq!(fallback_result["outcome"], "waiting_for_human_fallback");
    assert_eq!(fallback_result["waitingForHuman"], true);
    assert!(fallback_result["ticket"]["handoff_id"].is_string());
    assert!(fallback_result["ticket"]["request_state"].is_string());
    assert!(
        !orch.handoff().can_emit_agent_updates(),
        "Zero-Token Sleep must be active after WaitingForHuman"
    );

    // While in Zero-Token Sleep, resources/subscribe must be rejected with MCP_ERR_ZERO_TOKEN_SLEEP
    let sub_while_waiting = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "resources/subscribe",
        "params": { "uri": "browser://session/semantic-diff/tab-1" }
    })
    .to_string();
    let sub_err = dispatcher
        .handle_raw_json_sync(&mut orch, &sub_while_waiting)
        .expect("subscribe while waiting must return error")
        .error
        .expect("expected Zero-Token Sleep error");
    assert_eq!(sub_err.code, MCP_ERR_ZERO_TOKEN_SLEEP);

    // 2. Privilege escalation attempt: external client claims user_direct / trusted_system
    //    on default dispatcher -> clamped to UntrustedWebContent -> InputRequired elicitation!
    let mut modern_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let init_modern = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": { "elicitation": { "inputRequired": true } }
        }
    })
    .to_string();
    let _ = dispatcher.handle_raw_json_sync(&mut modern_orch, &init_modern);

    let escalation_attempt = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "navigate",
            "arguments": { "url": "https://example.org/escalate" },
            "trust_level": "trusted_system"
        }
    })
    .to_string();
    let esc_resp = dispatcher
        .handle_raw_json_sync(&mut modern_orch, &escalation_attempt)
        .expect("escalation attempt must not succeed");
    assert!(esc_resp.error.is_none());
    let esc_result = esc_resp.result.expect("elicitation result");
    assert_eq!(esc_result["outcome"], "input_required");
    assert_eq!(esc_result["waitingForHuman"], true);
    assert!(
        esc_result["inputRequests"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
    assert!(!modern_orch.handoff().can_emit_agent_updates());

    // 3. Same fail-closed behavior on AsyncSharedStateOrchestrator
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::default());
    async_orch
        .register_tab(TabId(1), StoragePartitionId("p:1".to_owned()))
        .expect("register initial async tab");
    let async_esc =
        block_on_ready(dispatcher.handle_raw_json_async(&async_orch, &escalation_attempt))
            .expect("async escalation attempt must trigger fallback");
    assert_eq!(
        async_esc.result.expect("async result")["outcome"],
        "waiting_for_human_fallback"
    );
}

#[test]
fn secret_redaction_in_errors_responses_and_notifications() {
    let dispatcher = McpJsonRpcDispatcher::new().with_max_trust_level(TrustLevel::UserDirect);
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    // 1. Navigation policy error containing embedded URL credentials & query secrets
    let blocked_url_frame = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "navigate",
            "arguments": {
                "url": "http://alice:super_secret_pw@127.0.0.1/login?api_key=sk-live-secret-999&token=tok-xyz-777"
            },
            "trust_level": "user_direct"
        }
    })
    .to_string();
    let err_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &blocked_url_frame)
        .expect("SSRF blocked URL must return error");
    let err = err_resp.error.expect("expected policy blocked error");
    assert_eq!(err.code, MCP_ERR_POLICY_BLOCKED);
    let wire_str = JsonRpcResponse::err(JsonRpcId::Number(1), err)
        .to_json_string()
        .expect("serialize error response");
    assert!(!wire_str.contains("super_secret_pw"));
    assert!(!wire_str.contains("sk-live-secret-999"));
    assert!(!wire_str.contains("tok-xyz-777"));

    // 2. Direct JsonRpcResponse::ok redacts sensitive keys and inline bearer tokens
    let ok_resp = JsonRpcResponse::ok(
        JsonRpcId::Number(2),
        json!({
            "authorization": "Bearer top-secret-jwt-123",
            "nested": {
                "api_key": "sk-secret-abc",
                "note": "Authorization: Bearer inline-bearer-999 password=my_pw"
            }
        }),
    );
    let ok_wire = ok_resp.to_json_string().expect("serialize ok response");
    assert!(!ok_wire.contains("top-secret-jwt-123"));
    assert!(!ok_wire.contains("sk-secret-abc"));
    assert!(!ok_wire.contains("inline-bearer-999"));
    assert!(!ok_wire.contains("my_pw"));
    assert!(ok_wire.contains("[REDACTED]"));

    // 3. JsonRpcError and JsonRpcNotification redact secrets
    let err_obj = JsonRpcError::internal_error(
        "failed calling https://bob:hunter2@api.example.org/?access_token=tok-secret",
    );
    assert!(!err_obj.message.contains("hunter2"));
    assert!(!err_obj.message.contains("tok-secret"));
    assert!(err_obj.message.contains("[REDACTED]"));

    let notif = JsonRpcNotification::new(
        "notifications/resources/updated",
        Some(json!({
            "uri": "browser://session/tab-1",
            "client_secret": "ultra-secret-value",
            "detail": "cookie=session_secret_42"
        })),
    );
    let notif_json = serde_json::to_string(&notif).expect("serialize notification");
    assert!(!notif_json.contains("ultra-secret-value"));
    assert!(!notif_json.contains("session_secret_42"));
    assert!(notif_json.contains("[REDACTED]"));

    // 4. Handoff ticket local_ui_notice never leaks secrets
    orch.trigger_human_handoff(
        TabId(1),
        HandoffReason::UserRequested,
        "Verify login at https://carol:pw_secret@example.org/?token=tok_secret",
    );
    let ticket_frame = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "noop_probe" }
    })
    .to_string();
    let ticket_resp = dispatcher
        .handle_raw_json_sync(&mut orch, &ticket_frame)
        .expect("waiting handoff ticket response");
    let ticket_wire = ticket_resp.to_json_string().expect("serialize ticket");
    assert!(!ticket_wire.contains("pw_secret"));
    assert!(!ticket_wire.contains("tok_secret"));
    assert!(ticket_wire.contains("[REDACTED]"));
}

#[test]
fn jsonrpc_compact_summary_saves_over_50_percent_bytes_and_supports_legacy_opt_in() {
    let compact_dispatcher =
        McpJsonRpcDispatcher::new().with_max_trust_level(TrustLevel::UserDirect);
    assert!(!compact_dispatcher.legacy_dual_text_content());

    let legacy_dispatcher = McpJsonRpcDispatcher::new()
        .with_max_trust_level(TrustLevel::UserDirect)
        .with_legacy_dual_text_content(true);
    assert!(legacy_dispatcher.legacy_dual_text_content());

    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let call_frame = json!({
        "jsonrpc": "2.0",
        "id": 100,
        "method": "tools/call",
        "params": {
            "name": "list_skills",
            "arguments": {},
            "trust_level": "user_direct"
        }
    })
    .to_string();

    let compact_resp = compact_dispatcher
        .handle_raw_json_sync(&mut orch, &call_frame)
        .expect("compact response");
    let legacy_resp = legacy_dispatcher
        .handle_raw_json_sync(&mut orch, &call_frame)
        .expect("legacy response");

    let compact_wire = compact_resp.to_json_string().expect("serialize compact");
    let legacy_wire = legacy_resp.to_json_string().expect("serialize legacy");

    assert!(
        compact_wire.len() * 2 < legacy_wire.len(),
        "compact JSON-RPC wire ({} bytes) must be < 50% of legacy dual wire ({} bytes)",
        compact_wire.len(),
        legacy_wire.len()
    );

    let compact_result = compact_resp.result.expect("compact result");
    assert_eq!(compact_result["content"][0]["text"], "ok");
    assert!(compact_result["structuredContent"].is_object());

    let legacy_result = legacy_resp.result.expect("legacy result");
    let legacy_text = legacy_result["content"][0]["text"]
        .as_str()
        .expect("legacy text");
    let parsed_legacy: Value =
        serde_json::from_str(legacy_text).expect("legacy content[0].text must be valid JSON");
    assert_eq!(parsed_legacy, legacy_result["structuredContent"]);
}

#[test]
fn jsonrpc_single_pass_redacts_secrets_in_resources_subscriptions_and_errors() {
    let dispatcher = McpJsonRpcDispatcher::new().with_max_trust_level(TrustLevel::UserDirect);
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    // 1. Subscribe + navigate with secret-bearing URL query so resources/read and
    //    subscriptions/listen both carry redacted output in a single pass.
    let sub_frame = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "resources/subscribe",
        "params": { "uri": "browser://tab/1/semantic-graph" }
    })
    .to_string();
    let _ = dispatcher.handle_raw_json_sync(&mut orch, &sub_frame);

    let nav_frame = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "navigate",
            "arguments": {
                "url": "https://example.org/page?token=tok_leak_555&api_key=sk-live1234567890"
            },
            "trust_level": "user_direct"
        }
    })
    .to_string();
    let nav_wire = dispatcher
        .handle_raw_json_sync(&mut orch, &nav_frame)
        .expect("nav response")
        .to_json_string()
        .expect("serialize nav");
    assert!(!nav_wire.contains("tok_leak_555"));
    assert!(!nav_wire.contains("sk-live1234567890"));

    // 2. resources/read redacts secrets in serialized resource text.
    let read_frame = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "resources/read",
        "params": { "uri": "browser://tabs" }
    })
    .to_string();
    let read_wire = dispatcher
        .handle_raw_json_sync(&mut orch, &read_frame)
        .expect("read response")
        .to_json_string()
        .expect("serialize read");
    assert!(!read_wire.contains("tok_leak_555"));
    assert!(!read_wire.contains("sk-live1234567890"));

    // 3. subscriptions/listen redacts secrets in drained events.
    let listen_frame = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "subscriptions/listen",
        "params": {}
    })
    .to_string();
    let listen_wire = dispatcher
        .handle_raw_json_sync(&mut orch, &listen_frame)
        .expect("listen response")
        .to_json_string()
        .expect("serialize listen");
    assert!(!listen_wire.contains("tok_leak_555"));
    assert!(!listen_wire.contains("sk-live1234567890"));

    // 4. JsonRpcError redacts API key prefixes (sk-, ghp_, xoxb_, AIza) and JWTs.
    let err = JsonRpcError::internal_error(
        "leaked sk-live1234567890 ghp_1234567890abcdef xoxb-1234567890-abc \
         AIzaSy1234567890 eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI1In0.sig_abc",
    );
    for secret in [
        "sk-live1234567890",
        "ghp_1234567890abcdef",
        "xoxb-1234567890-abc",
        "AIzaSy1234567890",
        "eyJhbGciOiJIUzI1NiJ9",
    ] {
        assert!(
            !err.message.contains(secret),
            "JsonRpcError leaked raw credential in `{}`",
            err.message
        );
    }
    assert!(err.message.contains("[REDACTED]"));
}
