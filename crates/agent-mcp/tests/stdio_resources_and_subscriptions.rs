use agent_mcp::{
    MCP_ERR_ZERO_TOKEN_SLEEP, SharedStateOrchestrator, StdioMcpServer, StdioTransportConfig,
};
use browser_core::{ControlMode, TrustLevel};
use serde_json::{Value, json};
use web_engine::MockWebEngine;

fn send_stdio(
    server: &mut StdioMcpServer<'_, SharedStateOrchestrator<MockWebEngine>>,
    req: Value,
) -> Value {
    let raw = server
        .handle_json_line(&req.to_string())
        .expect("request should return a response");
    serde_json::from_str(&raw).expect("response must be valid JSON")
}

#[test]
fn stdio_supports_resources_templates_read_and_subscriptions_listen_with_zero_token_sleep() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let config = StdioTransportConfig::default().with_max_trust_level(TrustLevel::UserDirect);
    let mut server = StdioMcpServer::new(&mut orch, config);

    // 1. Initialize advertises subscriptions.listen and registers client capabilities.
    let init = send_stdio(
        &mut server,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {
                    "inputRequired": true,
                    "subscriptions": { "listen": true }
                }
            }
        }),
    );
    assert_eq!(
        init["result"]["capabilities"]["subscriptions"]["listen"],
        true
    );

    // 2. Navigate via tools/call to populate semantic graph & subscription event.
    let nav = send_stdio(
        &mut server,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "navigate",
                "arguments": { "url": "https://example.org/stdio-resource" },
                "trust": "user_direct"
            }
        }),
    );
    assert_eq!(nav["result"]["isError"], false);

    // 3. resources/templates/list
    let templates = send_stdio(
        &mut server,
        json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/templates/list" }),
    );
    assert!(
        templates["result"]["resourceTemplates"]
            .as_array()
            .is_some_and(|arr| arr.len() >= 3)
    );

    // 4. resources/list
    let list = send_stdio(
        &mut server,
        json!({ "jsonrpc": "2.0", "id": 4, "method": "resources/list" }),
    );
    let resources = list["result"]["resources"].as_array().expect("resources");
    assert!(resources.iter().any(|r| r["uri"] == "browser://tabs"));
    assert!(
        resources
            .iter()
            .any(|r| r["uri"] == "browser://tab/1/semantic-graph")
    );

    // 5. resources/read for browser://tabs and browser://tab/1/semantic-graph
    let tabs_read = send_stdio(
        &mut server,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": { "uri": "browser://tabs" }
        }),
    );
    assert_eq!(tabs_read["result"]["contents"][0]["uri"], "browser://tabs");

    let graph_read = send_stdio(
        &mut server,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "resources/read",
            "params": { "uri": "browser://tab/1/semantic-graph" }
        }),
    );
    assert_eq!(
        graph_read["result"]["contents"][0]["uri"],
        "browser://tab/1/semantic-graph"
    );

    // 6. subscriptions/listen drains queued events when active.
    let listen = send_stdio(
        &mut server,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "subscriptions/listen",
            "params": { "tab_id": 1 }
        }),
    );
    assert_eq!(listen["result"]["paused_for_human"], false);
    assert!(listen["result"]["events"].is_array());

    // 7. Trigger Zero-Token Sleep via untrusted navigation and verify resources/read &
    //    subscriptions/listen enforce Zero-Token Sleep cleanly.
    let untrusted = send_stdio(
        &mut server,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "navigate",
                "arguments": { "url": "https://example.org/needs-approval" }
            }
        }),
    );
    assert_eq!(
        untrusted["result"]["structuredContent"]["outcome"],
        "input_required"
    );

    let blocked_read = send_stdio(
        &mut server,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "resources/read",
            "params": { "uri": "browser://tab/1/semantic-graph" }
        }),
    );
    assert_eq!(blocked_read["error"]["code"], MCP_ERR_ZERO_TOKEN_SLEEP);

    let paused_listen = send_stdio(
        &mut server,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "subscriptions/listen",
            "params": {}
        }),
    );
    assert_eq!(paused_listen["result"]["paused_for_human"], true);
    assert_eq!(
        paused_listen["result"]["events"].as_array().map(Vec::len),
        Some(0)
    );
}
