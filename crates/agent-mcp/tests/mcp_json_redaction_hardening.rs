use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, AsyncSharedStateOrchestrator, JsonRpcId, JsonRpcResponse, McpElicitationRequest,
    McpJsonRpcDispatcher, McpResourceSubscription, McpServerInterface, McpToolCall,
    McpToolResponse, SharedStateOrchestrator, StdioMcpServer, StdioTransportConfig,
};
use browser_core::{ControlMode, StoragePartitionId, TabId, TrustLevel};
use serde_json::{Value, json};
use web_engine::{
    AriaRole, AsyncMockWebEngine, MockWebEngine, NodeId, SemanticGraph, SemanticNode,
    WebEngineFactory,
};

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Box::pin(fut);
    match Pin::as_mut(&mut pinned).poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("expected synchronous mock async future to complete immediately"),
    }
}

fn adversarial_graph() -> SemanticGraph {
    let mut graph = SemanticGraph::new(
        "https://alice:url_pw_111@example.org/debug?access_token=url_tok_222&view=full",
        "Debug Cookie: sid=title_cookie_333",
    );
    graph.upsert_node(SemanticNode::new(
        NodeId(1),
        AriaRole::Document,
        "password=\"super_secret_pw_999\" api_key=\"opaque_key_777\"",
    ));
    graph.upsert_node(SemanticNode::new(
        NodeId(2),
        AriaRole::Paragraph,
        "Cookie: sid=xyz123; prefs=dark",
    ));
    graph.upsert_node(SemanticNode::new(
        NodeId(3),
        AriaRole::Paragraph,
        "Set-Cookie: session=abc; HttpOnly",
    ));
    graph.upsert_node(SemanticNode::new(
        NodeId(4),
        AriaRole::Paragraph,
        "Authorization: Bearer tok_123",
    ));
    graph.upsert_node(SemanticNode::new(
        NodeId(5),
        AriaRole::Paragraph,
        "trailing_sentinel_preserved",
    ));
    graph
}

fn assert_no_leaks_or_double_brackets(text: &str) {
    for forbidden in [
        "url_pw_111",
        "url_tok_222",
        "title_cookie_333",
        "super_secret_pw_999",
        "opaque_key_777",
        "xyz123",
        "session=abc",
        "tok_123",
        "[REDACTED]]",
    ] {
        assert!(
            !text.contains(forbidden),
            "output must not contain leaked marker or corrupted placeholder"
        );
    }
}

struct SeededAsyncEngineFactory {
    graph: SemanticGraph,
}

impl WebEngineFactory for SeededAsyncEngineFactory {
    type Engine = AsyncMockWebEngine;

    fn create_engine(&self, _tab_id: u64) -> Self::Engine {
        let mut engine = MockWebEngine::new();
        engine.set_graph(self.graph.clone());
        AsyncMockWebEngine::from_engine(engine)
    }
}

struct DualTextFixtureServer;

impl McpServerInterface for DualTextFixtureServer {
    fn handle_tool_call(&mut self, _call: McpToolCall) -> Result<McpToolResponse, AgentError> {
        Ok(McpToolResponse {
            success: true,
            payload: json!({
                "quoted": "password=\"super_secret_pw_999\" api_key=\"opaque_key_777\"",
                "cookie_hdr": "Cookie: sid=xyz123; prefs=dark",
                "set_cookie_hdr": "Set-Cookie: session=abc; HttpOnly",
                "auth_hdr": "Authorization: Bearer tok_123",
                "after_headers": "preserved_sentinel",
                "count": 42
            }),
        })
    }

    fn pending_elicitation(&self) -> Option<&McpElicitationRequest> {
        None
    }

    fn subscribe_resource(&mut self, uri: &str) -> Result<McpResourceSubscription, AgentError> {
        Err(AgentError::Protocol(format!("unused in fixture: {uri}")))
    }

    fn unsubscribe_resource(&mut self, id: &str) -> Result<bool, AgentError> {
        Err(AgentError::Protocol(format!("unused in fixture: {id}")))
    }
}

#[test]
fn resources_read_sync_dispatcher_and_direct_orchestrator_return_valid_redacted_json() {
    let mut engine = MockWebEngine::new();
    engine.set_graph(adversarial_graph());
    let mut orch = SharedStateOrchestrator::new(engine, ControlMode::AutonomousAgent);

    // 1. Direct Rust caller: SharedStateOrchestrator::read_mcp_resource
    let direct = orch
        .read_mcp_resource("browser://tab/1/semantic-graph")
        .expect("direct read_mcp_resource must succeed");
    let direct_text = direct["contents"][0]["text"]
        .as_str()
        .expect("contents[0].text must be a string");
    let direct_parsed: Value =
        serde_json::from_str(direct_text).expect("direct contents[0].text must be valid JSON");
    assert_no_leaks_or_double_brackets(direct_text);
    assert_eq!(direct_parsed["node_count"], 5);
    assert!(direct_text.contains("trailing_sentinel_preserved"));

    // 2. Wire dispatcher: McpJsonRpcDispatcher::handle_raw_json_sync
    let dispatcher = McpJsonRpcDispatcher::new();
    let frame = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "resources/read",
        "params": { "uri": "browser://tab/1/semantic-graph" }
    })
    .to_string();
    let resp = dispatcher
        .handle_raw_json_sync(&mut orch, &frame)
        .expect("resources/read must return a response");
    assert!(resp.error.is_none());
    let wire = resp.to_json_string().expect("serialize response");
    assert_no_leaks_or_double_brackets(&wire);

    let result = resp.result.expect("result present");
    let text = result["contents"][0]["text"]
        .as_str()
        .expect("contents[0].text must be a string");
    let parsed: Value =
        serde_json::from_str(text).expect("dispatcher contents[0].text must be valid JSON");
    assert_eq!(parsed["node_count"], 5);
    assert!(text.contains("trailing_sentinel_preserved"));
    assert!(text.contains("[REDACTED]"));
}

#[test]
fn resources_read_async_dispatcher_and_direct_orchestrator_return_valid_redacted_json() {
    let factory = SeededAsyncEngineFactory {
        graph: adversarial_graph(),
    };
    let orch = AsyncSharedStateOrchestrator::new(factory);
    orch.register_tab(TabId(1), StoragePartitionId("p:1".to_owned()))
        .expect("register initial async tab");

    // 1. Direct async caller: AsyncSharedStateOrchestrator::read_mcp_resource
    let direct = block_on_ready(orch.read_mcp_resource("browser://tab/1/semantic-graph"))
        .expect("async read_mcp_resource must succeed");
    let direct_text = direct["contents"][0]["text"]
        .as_str()
        .expect("contents[0].text must be a string");
    let direct_parsed: Value =
        serde_json::from_str(direct_text).expect("async direct text must be valid JSON");
    assert_no_leaks_or_double_brackets(direct_text);
    assert_eq!(direct_parsed["node_count"], 5);
    assert!(direct_text.contains("trailing_sentinel_preserved"));

    // 2. Async wire dispatcher: McpJsonRpcDispatcher::handle_raw_json_async
    let dispatcher = McpJsonRpcDispatcher::new();
    let frame = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "resources/read",
        "params": { "uri": "browser://tab/1/semantic-graph" }
    })
    .to_string();
    let resp = block_on_ready(dispatcher.handle_raw_json_async(&orch, &frame))
        .expect("async resources/read must return a response");
    assert!(resp.error.is_none());
    let wire = resp.to_json_string().expect("serialize async response");
    assert_no_leaks_or_double_brackets(&wire);

    let result = resp.result.expect("async result present");
    let text = result["contents"][0]["text"]
        .as_str()
        .expect("contents[0].text must be a string");
    let parsed: Value =
        serde_json::from_str(text).expect("async dispatcher text must be valid JSON");
    assert_eq!(parsed["node_count"], 5);
    assert!(text.contains("trailing_sentinel_preserved"));
    assert_eq!(parsed["tab_id"], TabId(1).0);
}

#[test]
fn stdio_resources_read_returns_valid_untruncated_redacted_json() {
    let mut engine = MockWebEngine::new();
    engine.set_graph(adversarial_graph());
    let mut orch = SharedStateOrchestrator::new(engine, ControlMode::AutonomousAgent);
    let mut server = StdioMcpServer::with_default_config(&mut orch);

    let req = json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "resources/read",
        "params": { "uri": "browser://tab/1/semantic-graph" }
    })
    .to_string();
    let raw_resp = server
        .handle_json_line(&req)
        .expect("stdio resources/read must return a response");
    assert_no_leaks_or_double_brackets(&raw_resp);

    let envelope: Value =
        serde_json::from_str(&raw_resp).expect("stdio response must be valid JSON");
    let text = envelope["result"]["contents"][0]["text"]
        .as_str()
        .expect("contents[0].text must be a string");
    let parsed: Value =
        serde_json::from_str(text).expect("stdio contents[0].text must be valid JSON");
    assert_eq!(parsed["node_count"], 5);
    assert!(text.contains("trailing_sentinel_preserved"));
}

#[test]
fn legacy_dual_text_tools_call_returns_valid_untruncated_redacted_json_on_dispatcher_and_stdio() {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {
            "name": "noop_probe",
            "arguments": {},
            "trust": "user_direct",
            "trust_level": "user_direct"
        }
    })
    .to_string();

    // 1. McpJsonRpcDispatcher with legacy_dual_text_content = true
    let dispatcher = McpJsonRpcDispatcher::new()
        .with_max_trust_level(TrustLevel::UserDirect)
        .with_legacy_dual_text_content(true);
    let mut fixture = DualTextFixtureServer;
    let disp_resp = dispatcher
        .handle_raw_json_server(&mut fixture, &req)
        .expect("dispatcher tools/call must return a response");
    let disp_wire = disp_resp.to_json_string().expect("serialize response");
    assert_no_leaks_or_double_brackets(&disp_wire);

    let disp_result = disp_resp.result.expect("dispatcher result present");
    let disp_text = disp_result["content"][0]["text"]
        .as_str()
        .expect("content[0].text must be a string");
    let disp_parsed: Value =
        serde_json::from_str(disp_text).expect("dispatcher dual-text must be valid JSON");
    assert_eq!(disp_parsed["after_headers"], "preserved_sentinel");
    assert_eq!(disp_parsed["count"], 42);
    assert_eq!(
        disp_result["structuredContent"]["after_headers"],
        "preserved_sentinel"
    );

    // 2. StdioMcpServer with legacy_dual_text_content = true
    let mut fixture = DualTextFixtureServer;
    let config = StdioTransportConfig::default()
        .with_max_trust_level(TrustLevel::UserDirect)
        .with_legacy_dual_text_content(true);
    let mut stdio = StdioMcpServer::new(&mut fixture, config);
    let stdio_wire = stdio
        .handle_json_line(&req)
        .expect("stdio tools/call must return a response");
    assert_no_leaks_or_double_brackets(&stdio_wire);

    let stdio_env: Value =
        serde_json::from_str(&stdio_wire).expect("stdio response must be valid JSON");
    let stdio_text = stdio_env["result"]["content"][0]["text"]
        .as_str()
        .expect("stdio content[0].text must be a string");
    let stdio_parsed: Value =
        serde_json::from_str(stdio_text).expect("stdio dual-text must be valid JSON");
    assert_eq!(
        stdio_parsed["payload"]["after_headers"],
        "preserved_sentinel"
    );
    assert_eq!(stdio_parsed["payload"]["count"], 42);
}

#[test]
fn jsonrpc_response_ok_structurally_redacts_application_json_resources_idempotently() {
    let raw_inner = json!({
        "quoted": "password=\"super_secret_pw_999\" api_key=\"opaque_key_777\"",
        "header": "Cookie: sid=xyz123; prefs=dark",
        "auth": "Authorization: Bearer tok_123",
        "after_headers": "preserved_sentinel"
    })
    .to_string();

    let unredacted_envelope = json!({
        "contents": [{
            "uri": "browser://tab/1/semantic-graph",
            "mimeType": "application/json",
            "text": raw_inner
        }]
    });

    let first = JsonRpcResponse::ok(JsonRpcId::Number(1), unredacted_envelope);
    let first_result = first.result.clone().expect("first result");
    let first_text = first_result["contents"][0]["text"]
        .as_str()
        .expect("first text");
    assert_no_leaks_or_double_brackets(first_text);
    let parsed_first: Value =
        serde_json::from_str(first_text).expect("first redacted resource text must be valid JSON");
    assert_eq!(parsed_first["after_headers"], "preserved_sentinel");

    // Passing the already-redacted envelope through JsonRpcResponse::ok a second time
    // must be completely idempotent and preserve valid JSON.
    let second = JsonRpcResponse::ok(JsonRpcId::Number(1), first_result.clone());
    assert_eq!(second.result, Some(first_result));
}
