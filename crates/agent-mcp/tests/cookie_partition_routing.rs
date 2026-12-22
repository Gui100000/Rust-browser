//! Regression tests verifying `SharedStateOrchestrator` routes agent MCP `navigate` and
//! `ground` calls through `AgentContextProfile::oauth_cookie_partition_id` in `DualIsolated`
//! mode and through the tab's human partition in `UnifiedShared` mode.

use std::sync::{Arc, Mutex};

use agent_mcp::{
    GroundingEndpoint, GroundingRequest, McpServerInterface, McpToolCall, SharedStateOrchestrator,
};
use browser_core::{
    ActorIdentity, ControlMode, NavigationPolicy, TabContextMode, TabId, TrustLevel,
};
use web_engine::net::CookiePartitionKey;
use web_engine::{EngineError, MockWebEngine, SemanticGraph, WebEngineBackend};

type RecordedPartitions = Arc<Mutex<Vec<(String, Option<String>)>>>;

struct RecordingEngine {
    inner: MockWebEngine,
    recorded_partitions: RecordedPartitions,
    active_partition: Option<CookiePartitionKey>,
}

impl RecordingEngine {
    fn new(recorded_partitions: RecordedPartitions) -> Self {
        Self {
            inner: MockWebEngine::new(),
            recorded_partitions,
            active_partition: None,
        }
    }
}

impl WebEngineBackend for RecordingEngine {
    fn navigate(&mut self, url: &str) -> Result<(), EngineError> {
        let pid = self
            .active_partition
            .as_ref()
            .map(|p| p.partition_id.clone());
        self.recorded_partitions
            .lock()
            .expect("lock partitions")
            .push((url.to_owned(), pid));
        self.inner.navigate(url)
    }

    fn current_url(&self) -> &str {
        self.inner.current_url()
    }

    fn extract_semantic_graph(&self) -> SemanticGraph {
        self.inner.extract_semantic_graph()
    }

    fn evaluate_script(&mut self, script: &str) -> Result<String, EngineError> {
        self.inner.evaluate_script(script)
    }

    fn capture_set_of_mark(
        &self,
        viewport_width: u32,
        viewport_height: u32,
    ) -> web_engine::SetOfMarkOverlay {
        self.inner
            .capture_set_of_mark(viewport_width, viewport_height)
    }

    fn diagnostics(&self) -> Vec<web_engine::CompatibilityDiagnostic> {
        self.inner.diagnostics()
    }

    fn set_cookie_partition(&mut self, partition: Option<CookiePartitionKey>) {
        self.active_partition = partition;
    }
}

#[test]
fn agent_navigate_and_ground_follow_dual_isolated_and_unified_shared_modes() {
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let engine = RecordingEngine::new(Arc::clone(&recorded));
    let mut orchestrator = SharedStateOrchestrator::with_policies(
        engine,
        ControlMode::Collaborative,
        browser_core::DefaultTaintFirewall::new(true),
        NavigationPolicy::default(),
    )
    .with_session_id("sess-alpha");

    let agent_actor = || ActorIdentity::AutonomousAgent {
        agent_id: "planner".to_owned(),
    };

    let tab_id = TabId(1);
    assert_eq!(
        orchestrator.tab_context_mode(tab_id).expect("mode"),
        TabContextMode::DualIsolated
    );

    // 1. DualIsolated MCP navigate uses agent-oauth-tab-1.
    orchestrator
        .handle_tool_call(
            McpToolCall::navigate("https://example.com/a", TrustLevel::UserDirect)
                .with_tab_id(tab_id)
                .with_actor(agent_actor()),
        )
        .expect("dual isolated navigate");

    // 2. DualIsolated ground uses agent-oauth-tab-1.
    orchestrator
        .ground(GroundingRequest {
            url: "https://example.com/b".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab_id),
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect("dual isolated ground");

    // 3. Opt into UnifiedShared -> uses human partition "sess-alpha:tab-1".
    orchestrator
        .opt_in_unified_shared_context(
            tab_id,
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            "I accept shared cookie access for tab 1",
        )
        .expect("opt in unified shared");

    orchestrator
        .handle_tool_call(
            McpToolCall::navigate("https://example.com/c", TrustLevel::UserDirect)
                .with_tab_id(tab_id)
                .with_actor(agent_actor()),
        )
        .expect("unified shared navigate");

    // 4. Restore DualIsolated -> immediately re-isolates back to agent-oauth-tab-1.
    orchestrator
        .restore_dual_isolated_context(tab_id, ActorIdentity::Human, TrustLevel::UserDirect)
        .expect("restore dual isolated");

    orchestrator
        .handle_tool_call(
            McpToolCall::navigate("https://example.com/d", TrustLevel::UserDirect)
                .with_tab_id(tab_id)
                .with_actor(agent_actor()),
        )
        .expect("restored dual isolated navigate");

    let entries = recorded.lock().expect("lock recorded");
    assert_eq!(
        *entries,
        vec![
            (
                "https://example.com/a".to_owned(),
                Some("agent-oauth-tab-1".to_owned())
            ),
            (
                "https://example.com/b".to_owned(),
                Some("agent-oauth-tab-1".to_owned())
            ),
            (
                "https://example.com/c".to_owned(),
                Some("sess-alpha:tab-1".to_owned())
            ),
            (
                "https://example.com/d".to_owned(),
                Some("agent-oauth-tab-1".to_owned())
            ),
        ]
    );
}
