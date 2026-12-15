//! Integration tests for per-tab dual/secondary context isolation (`TabContextRegistry` /
//! `TabContextMode`) and bidirectional 1,000-character authorization messages across both
//! [`SharedStateOrchestrator`] and [`AsyncSharedStateOrchestrator`], plus MCP JSON-RPC dispatch.

#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, AsyncSharedStateOrchestrator, ClientCapabilities, MCP_ERR_TAINT_DENIED,
    McpJsonRpcDispatcher, McpServerInterface, McpToolCall, McpToolOutcome, SharedStateOrchestrator,
    mcp_tool_catalog,
};
use browser_core::{
    ActionLogFilter, ActionRiskLevel, ActionSensitivity, ActorIdentity, AuditRecord, AuditSink,
    AuthorizationRequest, ControlMode, CoreError, HumanAuthorizationDecision,
    HumanAuthorizationResponse, MAX_AUTH_MESSAGE_CHARS, PreAuthorizationDecision,
    PreAuthorizationScope, SelectiveCopyItem, StoragePartitionId, TabContextMode, TabId,
    TerminalApprovalToken, TerminalBackend, TerminalCommandRequest, TerminalCommandResult,
    TrustLevel,
};
use serde_json::json;
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn block_on_ready<F: Future + Unpin>(mut fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Pin::new(&mut fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected synchronous mock future to resolve immediately"),
    }
}

#[derive(Clone, Default)]
struct SharedSpySink {
    records: Arc<Mutex<Vec<AuditRecord>>>,
}

impl AuditSink for SharedSpySink {
    fn record(&self, record: AuditRecord) {
        self.records.lock().expect("lock").push(record);
    }

    fn snapshot(&self) -> Vec<AuditRecord> {
        self.records.lock().expect("lock").clone()
    }
}

struct MockTerminal;

impl TerminalBackend for MockTerminal {
    fn execute_command(
        &self,
        _tab_id: TabId,
        request: &TerminalCommandRequest,
        _approval: TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        Ok(TerminalCommandResult {
            exit_code: 0,
            stdout: format!("ok: {}", request.program),
            stderr: String::new(),
            truncated: false,
        })
    }
}

fn sample_scope() -> PreAuthorizationScope {
    PreAuthorizationScope::new(
        "https://shop.example",
        "form.submit",
        Some("planner-1".to_owned()),
    )
    .expect("valid scope")
}

fn sample_cookie_item() -> SelectiveCopyItem {
    SelectiveCopyItem::CookiePartitionEntry {
        domain: "shop.example".to_owned(),
        name: "session_id".to_owned(),
        partition_id: "human-cookie-part-1".to_owned(),
    }
}

fn sample_oauth_item() -> SelectiveCopyItem {
    SelectiveCopyItem::OAuthHandleRef {
        provider_id: "github".to_owned(),
        handle_id: "vault-handle-gh-1".to_owned(),
        scopes: vec!["repo:read".to_owned()],
    }
}

fn sample_storage_item() -> SelectiveCopyItem {
    SelectiveCopyItem::StorageEntry {
        origin: "https://shop.example".to_owned(),
        key: "theme_pref".to_owned(),
        value: "dark".to_owned(),
    }
}

const RISK_ACK_NOTE: &str =
    "I understand sharing my logged-in session with this agent carries credential risk.";

#[test]
fn tab_context_defaults_to_dual_isolated_and_tracks_tab_lifecycle_sync_and_async() {
    // Sync orchestrator
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let initial_tab = sync_orch.active_tab_id();
    assert_eq!(
        sync_orch.tab_context_mode(initial_tab).expect("mode"),
        TabContextMode::DualIsolated
    );
    let inspection = sync_orch
        .inspect_tab_context(initial_tab)
        .expect("initial tab context should exist");
    assert_eq!(inspection.mode, TabContextMode::DualIsolated);
    assert!(inspection.is_dual_isolated);
    assert!(!inspection.secret_exposed);
    assert!(inspection.terminal_sandbox_required);
    assert!(inspection.hitl_terminal_promotion_required);
    assert!(inspection.unified_risk_ack.is_none());

    let second_tab = TabId(77);
    sync_orch.register_tab(second_tab);
    assert_eq!(
        sync_orch.tab_context_mode(second_tab).expect("mode"),
        TabContextMode::DualIsolated
    );
    sync_orch
        .close_tab(second_tab)
        .expect("closing second tab should succeed");
    assert!(matches!(
        sync_orch.tab_context_mode(second_tab),
        Err(AgentError::Core(CoreError::TabNotFound(TabId(77))))
    ));
    assert!(matches!(
        sync_orch.inspect_tab_context(second_tab),
        Err(AgentError::Core(CoreError::TabNotFound(TabId(77))))
    ));

    // Async orchestrator parity
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    let async_initial = TabId(1);
    async_orch
        .register_tab(async_initial, StoragePartitionId("tab-1".to_owned()))
        .expect("registering initial async tab should succeed");
    assert_eq!(
        async_orch.tab_context_mode(async_initial).expect("mode"),
        TabContextMode::DualIsolated
    );
    let async_inspection = async_orch
        .inspect_tab_context(async_initial)
        .expect("initial async tab context should exist");
    assert_eq!(async_inspection.mode, TabContextMode::DualIsolated);
    assert!(async_inspection.is_dual_isolated);
    assert!(!async_inspection.secret_exposed);
    assert!(async_inspection.terminal_sandbox_required);
    assert!(async_inspection.hitl_terminal_promotion_required);

    let async_second = TabId(88);
    async_orch
        .register_tab(async_second, StoragePartitionId("tab-88".to_owned()))
        .expect("registering second async tab should succeed");
    assert_eq!(
        async_orch.tab_context_mode(async_second).expect("mode"),
        TabContextMode::DualIsolated
    );
    async_orch
        .close_tab(async_second)
        .expect("closing second async tab should succeed");
    assert!(matches!(
        async_orch.tab_context_mode(async_second),
        Err(AgentError::Core(CoreError::TabNotFound(TabId(88))))
    ));
}

#[test]
fn tab_context_mode_and_selective_copy_enforce_user_direct_and_fail_closed_sync_and_async() {
    let audit = SharedSpySink::default();
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_audit_sink(audit.clone());
    let tab_id = sync_orch.active_tab_id();

    // Non-UserDirect callers are denied fail-closed via Rust API.
    for untrusted in [
        TrustLevel::UntrustedWebContent,
        TrustLevel::ExternalToolOutput,
        TrustLevel::TrustedSystem,
    ] {
        let err = sync_orch
            .opt_in_unified_shared_context(
                tab_id,
                ActorIdentity::AutonomousAgent {
                    agent_id: "attacker".to_owned(),
                },
                untrusted,
                RISK_ACK_NOTE,
            )
            .expect_err("non-UserDirect opt-in must be denied");
        assert!(matches!(err, AgentError::TaintDenied(_)));
        assert_eq!(
            sync_orch.tab_context_mode(tab_id).expect("mode"),
            TabContextMode::DualIsolated
        );

        let copy_err = sync_orch
            .selective_copy_human_to_agent(
                tab_id,
                ActorIdentity::AutonomousAgent {
                    agent_id: "attacker".to_owned(),
                },
                untrusted,
                sample_cookie_item(),
            )
            .expect_err("non-UserDirect selective copy must be denied");
        assert!(matches!(copy_err, AgentError::TaintDenied(_)));
    }

    // Non-UserDirect callers are also denied via MCP tool call & JSON-RPC dispatcher.
    let mcp_err = sync_orch
        .handle_tool_call(
            McpToolCall::tab_context_set_mode(
                TabContextMode::UnifiedShared,
                Some("Attempting self-escalation".to_owned()),
                TrustLevel::UntrustedWebContent,
            )
            .with_tab_id(tab_id),
        )
        .expect_err("untrusted MCP tab_context_set_mode must be denied");
    assert!(matches!(mcp_err, AgentError::TaintDenied(_)));

    let dispatcher = McpJsonRpcDispatcher::new();
    let raw_rpc = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "tab_context_set_mode",
            "arguments": {
                "mode": "unified_shared",
                "risk_acknowledgment": "AI self-escalation attempt"
            },
            "trust_level": "untrusted_web_content",
            "tab_id": tab_id.0
        }
    }))
    .expect("serialize json-rpc");
    let rpc_resp = dispatcher.handle_raw_json_sync(&mut sync_orch, &raw_rpc);
    let rpc_err = rpc_resp
        .expect("JSON-RPC response expected")
        .error
        .expect("JSON-RPC error expected for untrusted self-escalation");
    assert_eq!(rpc_err.code, MCP_ERR_TAINT_DENIED);

    // UserDirect without risk_acknowledgment fails closed.
    let missing_ack = sync_orch
        .handle_tool_call(
            McpToolCall::tab_context_set_mode(
                TabContextMode::UnifiedShared,
                None,
                TrustLevel::UserDirect,
            )
            .with_tab_id(tab_id),
        )
        .expect_err("UnifiedShared without risk_acknowledgment must fail");
    assert!(matches!(missing_ack, AgentError::Protocol(_)));

    // UserDirect selective copy of cookie, OAuth handle ref, and origin storage succeeds.
    for item in [
        sample_cookie_item(),
        sample_oauth_item(),
        sample_storage_item(),
    ] {
        let resp = sync_orch
            .handle_tool_call(
                McpToolCall::tab_context_selective_copy(&item, TrustLevel::UserDirect)
                    .with_tab_id(tab_id)
                    .with_actor(ActorIdentity::Human),
            )
            .expect("UserDirect selective copy should succeed");
        assert!(resp.success);
    }

    // Inspecting via MCP returns metadata-only counts and never exposes raw secrets.
    let inspect_resp = sync_orch
        .handle_tool_call(
            McpToolCall::tab_context_inspect(TrustLevel::UntrustedWebContent).with_tab_id(tab_id),
        )
        .expect("read-only tab_context_inspect should succeed");
    let ctx = &inspect_resp.payload["tab_context"];
    assert_eq!(ctx["secret_exposed"], json!(false));
    assert_eq!(ctx["copied_cookies_count"], json!(1));
    assert_eq!(ctx["copied_oauth_handles_count"], json!(1));
    assert_eq!(ctx["copied_storage_entries_count"], json!(1));
    assert_eq!(ctx["terminal_sandbox_required"], json!(true));
    assert_eq!(ctx["hitl_terminal_promotion_required"], json!(true));

    // UserDirect opt-in to UnifiedShared and revert back to DualIsolated.
    let opt_in_resp = sync_orch
        .handle_tool_call(
            McpToolCall::tab_context_set_mode(
                TabContextMode::UnifiedShared,
                Some("Human explicitly acknowledged unified session risks.".to_owned()),
                TrustLevel::UserDirect,
            )
            .with_tab_id(tab_id)
            .with_actor(ActorIdentity::Human),
        )
        .expect("UserDirect opt-in to UnifiedShared should succeed");
    assert_eq!(opt_in_resp.payload["mode"], json!("unified_shared"));
    assert_eq!(
        sync_orch.tab_context_mode(tab_id).expect("mode"),
        TabContextMode::UnifiedShared
    );

    let revert_resp = sync_orch
        .handle_tool_call(
            McpToolCall::tab_context_set_mode(
                TabContextMode::DualIsolated,
                None,
                TrustLevel::UserDirect,
            )
            .with_tab_id(tab_id)
            .with_actor(ActorIdentity::Human),
        )
        .expect("UserDirect revert to DualIsolated should succeed");
    assert_eq!(revert_resp.payload["mode"], json!("dual_isolated"));
    assert_eq!(
        sync_orch.tab_context_mode(tab_id).expect("mode"),
        TabContextMode::DualIsolated
    );

    // Async orchestrator parity for opt-in, selective copy, and revert.
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    let async_tab = TabId(1);
    async_orch
        .register_tab(async_tab, StoragePartitionId("tab-1".to_owned()))
        .expect("register async tab");
    assert!(matches!(
        async_orch.opt_in_unified_shared_context(
            async_tab,
            ActorIdentity::AutonomousAgent {
                agent_id: "attacker".to_owned(),
            },
            TrustLevel::UntrustedWebContent,
            RISK_ACK_NOTE,
        ),
        Err(AgentError::TaintDenied(_))
    ));
    let unified_ack = async_orch
        .opt_in_unified_shared_context(
            async_tab,
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            RISK_ACK_NOTE,
        )
        .expect("async UserDirect opt-in should succeed");
    assert_eq!(unified_ack.acknowledged_by, TrustLevel::UserDirect);
    assert_eq!(
        async_orch.tab_context_mode(async_tab).expect("mode"),
        TabContextMode::UnifiedShared
    );
    let _copy_rec = async_orch
        .selective_copy_human_to_agent(
            async_tab,
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            sample_cookie_item(),
        )
        .expect("async UserDirect selective copy should succeed");
    assert_eq!(
        async_orch
            .inspect_tab_context(async_tab)
            .expect("inspect")
            .copied_cookies_count,
        1
    );
    async_orch
        .restore_dual_isolated_context(async_tab, ActorIdentity::Human, TrustLevel::UserDirect)
        .expect("async UserDirect revert should succeed");
    assert_eq!(
        async_orch.tab_context_mode(async_tab).expect("mode"),
        TabContextMode::DualIsolated
    );
    assert!(!audit.snapshot().is_empty());
}

#[test]
fn unified_shared_mode_never_bypasses_terminal_sandbox_or_hitl_gate_sync_and_async() {
    // Sync orchestrator
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_terminal_backend(MockTerminal);
    let tab_id = sync_orch.active_tab_id();
    sync_orch
        .opt_in_unified_shared_context(
            tab_id,
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            RISK_ACK_NOTE,
        )
        .expect("opt-in should succeed");

    assert!(sync_orch.is_terminal_sandbox_required(tab_id));
    assert!(sync_orch.is_hitl_terminal_promotion_required(tab_id));

    let err = sync_orch
        .handle_tool_call(
            McpToolCall::run_terminal_command("ls", vec!["-la".to_owned()], TrustLevel::UserDirect)
                .with_tab_id(tab_id)
                .with_agent_message("Need directory listing to inspect build artifacts"),
        )
        .expect_err("terminal command must still require HITL in UnifiedShared mode");
    assert!(matches!(err, AgentError::HumanApprovalRequired(_)));
    let elicitation = sync_orch
        .pending_elicitation()
        .expect("pending elicitation should be recorded");
    assert_eq!(
        elicitation.agent_message.as_deref(),
        Some("Need directory listing to inspect build artifacts")
    );

    // Async orchestrator parity
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_terminal_backend(MockTerminal);
    let async_tab = TabId(1);
    async_orch
        .register_tab(async_tab, StoragePartitionId("tab-1".to_owned()))
        .expect("register async tab");
    async_orch
        .opt_in_unified_shared_context(
            async_tab,
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            RISK_ACK_NOTE,
        )
        .expect("async opt-in should succeed");

    assert!(async_orch.is_terminal_sandbox_required(async_tab));
    assert!(async_orch.is_hitl_terminal_promotion_required(async_tab));

    let async_outcome = block_on_ready(
        async_orch.call_tool_v2(
            McpToolCall::run_terminal_command("ls", vec!["-la".to_owned()], TrustLevel::UserDirect)
                .with_tab_id(async_tab)
                .with_agent_message("Need directory listing to inspect build artifacts"),
        ),
    )
    .expect("call_tool_v2 should return non-blocking handoff outcome");
    match async_outcome {
        McpToolOutcome::WaitingForHumanFallback { ticket }
        | McpToolOutcome::InputRequired { ticket, .. } => {
            assert_eq!(
                ticket.agent_message.as_deref(),
                Some("Need directory listing to inspect build artifacts")
            );
        }
        McpToolOutcome::Complete(_) => {
            panic!("terminal command must never auto-execute in UnifiedShared mode")
        }
    }
}

#[test]
fn bidirectional_auth_messages_round_trip_all_five_decisions_sync_and_async() {
    let decisions = [
        (
            HumanAuthorizationDecision::AllowOnce,
            "Approved once for this checkout step.",
        ),
        (
            HumanAuthorizationDecision::AllowTimes { remaining: 3 },
            "Approved for up to 3 retries while verifying shipping options.",
        ),
        (
            HumanAuthorizationDecision::AllowForSession {
                session_id: "sess-42".to_owned(),
            },
            "Approved for the current shopping session only.",
        ),
        (
            HumanAuthorizationDecision::AllowPermanently,
            "Always allow form submissions on shop.example.",
        ),
        (
            HumanAuthorizationDecision::Deny,
            "Denied — please use the read-only catalog page instead.",
        ),
    ];

    for (decision, human_note) in decisions {
        // 1. Sync orchestrator handoff round-trip with agent_message + human_message
        let mut sync_orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        sync_orch.set_client_capabilities(ClientCapabilities {
            supports_input_required: true,
            supports_subscriptions_listen: true,
        });
        let tab_id = sync_orch.active_tab_id();

        let agent_note =
            "Requesting permission to navigate to checkout; fallback is saving cart summary.";
        let outcome = sync_orch
            .call_tool_v2(
                McpToolCall::navigate(
                    "https://shop.example/checkout",
                    TrustLevel::UntrustedWebContent,
                )
                .with_tab_id(tab_id)
                .with_agent_message(agent_note),
            )
            .expect("call_tool_v2 should return InputRequired");

        let ticket = match outcome {
            McpToolOutcome::InputRequired { ticket, .. } => ticket,
            other => panic!("expected InputRequired, got {other:?}"),
        };
        assert_eq!(ticket.agent_message.as_deref(), Some(agent_note));

        let response = HumanAuthorizationResponse::with_message(decision.clone(), human_note)
            .expect("valid human response");
        let receipt = sync_orch
            .resolve_handoff_with_response(response.clone(), Some(ControlMode::AutonomousAgent))
            .expect("resolve_handoff_with_response should succeed");
        assert_eq!(receipt.decision, decision);
        assert_eq!(receipt.human_message.as_deref(), Some(human_note));
        assert_eq!(receipt.agent_message.as_deref(), Some(agent_note));

        let resumed = sync_orch
            .call_tool_v2(
                McpToolCall::resume_handoff(ticket.handoff_id, ticket.request_state)
                    .with_tab_id(tab_id),
            )
            .expect("resume_handoff should succeed");
        match resumed {
            McpToolOutcome::Complete(resp) => {
                assert_eq!(resp.payload["agent_message"], json!(agent_note));
                assert_eq!(resp.payload["human_message"], json!(human_note));
                assert_eq!(resp.payload["human_decision"], json!(decision));
            }
            other => panic!("expected Complete on resume_handoff, got {other:?}"),
        }

        // 2. Async orchestrator pre_auth_respond + evaluate_authorization_request parity
        let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
        let async_tab = TabId(1);
        async_orch
            .register_tab(async_tab, StoragePartitionId("tab-1".to_owned()))
            .expect("register async tab");
        let scope = sample_scope();
        let grant_opt = async_orch
            .apply_human_authorization_response(
                TrustLevel::UserDirect,
                scope,
                ActionRiskLevel::High,
                "Human reviewed action",
                &response,
            )
            .expect("apply_human_authorization_response should succeed");

        if matches!(decision, HumanAuthorizationDecision::Deny) {
            assert!(grant_opt.is_none());
        } else {
            let grant = grant_opt.expect("allow decision must mint a PreAuthorizationGrant");
            assert_eq!(grant.human_message.as_deref(), Some(human_note));

            let req = AuthorizationRequest::new(
                "https://shop.example",
                "form.submit",
                ActionSensitivity::FormSubmission,
                TrustLevel::ExternalToolOutput,
            )
            .with_actor("planner-1")
            .with_session_id("sess-42")
            .with_agent_message(agent_note)
            .expect("valid authorization request");
            let eval = async_orch
                .evaluate_authorization_request(&req)
                .expect("evaluate_authorization_request should succeed");
            assert!(matches!(eval, PreAuthorizationDecision::Allowed { .. }));
        }

        // Also verify async resolve_handoff_with_response parity
        let async_outcome = block_on_ready(
            async_orch.call_tool_v2(
                McpToolCall::navigate(
                    "https://shop.example/checkout",
                    TrustLevel::UntrustedWebContent,
                )
                .with_tab_id(async_tab)
                .with_agent_message(agent_note),
            ),
        )
        .expect("async call_tool_v2 should succeed");
        let async_ticket = match async_outcome {
            McpToolOutcome::WaitingForHumanFallback { ticket }
            | McpToolOutcome::InputRequired { ticket, .. } => ticket,
            McpToolOutcome::Complete(_) => panic!("expected handoff ticket"),
        };
        assert_eq!(async_ticket.agent_message.as_deref(), Some(agent_note));
        let async_receipt = async_orch
            .resolve_handoff_with_response(async_tab, response, Some(ControlMode::AutonomousAgent))
            .expect("async resolve_handoff_with_response should succeed");
        assert_eq!(async_receipt.decision, decision);
        assert_eq!(async_receipt.human_message.as_deref(), Some(human_note));
        assert_eq!(async_receipt.agent_message.as_deref(), Some(agent_note));
    }
}

#[test]
fn auth_message_bounds_sanitization_redaction_and_pre_auth_respond_taint_gate() {
    let audit = SharedSpySink::default();
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
        .with_audit_sink(audit.clone());
    let tab_id = orch.active_tab_id();

    // 1. Exact 1,000-character agent_message is accepted; 1,001-character is rejected.
    let exact_1000 = "a".repeat(MAX_AUTH_MESSAGE_CHARS);
    let over_1001 = "a".repeat(MAX_AUTH_MESSAGE_CHARS + 1);

    let over_err = orch
        .handle_tool_call(
            McpToolCall::navigate("https://shop.example/a", TrustLevel::UntrustedWebContent)
                .with_tab_id(tab_id)
                .with_agent_message(over_1001),
        )
        .expect_err("1,001-char agent_message must be rejected");
    assert!(matches!(over_err, AgentError::Core(_)));
    // Must not have entered WaitingForHuman on invalid message.
    assert!(orch.pending_elicitation().is_none());

    let exact_err = orch
        .handle_tool_call(
            McpToolCall::navigate("https://shop.example/a", TrustLevel::UntrustedWebContent)
                .with_tab_id(tab_id)
                .with_agent_message(exact_1000.clone()),
        )
        .expect_err("untrusted navigate escalates to HITL");
    assert!(matches!(exact_err, AgentError::HumanApprovalRequired(_)));
    assert_eq!(
        orch.pending_elicitation()
            .and_then(|e| e.agent_message.as_deref()),
        Some(exact_1000.as_str())
    );
    orch.resume_from_human(Some(ControlMode::AutonomousAgent))
        .expect("resume should succeed");

    // 2. Unicode bidi / zero-width / control chars are stripped, and secret tokens are redacted
    //    before reaching AuditSink and BrowserActionLogStore.
    let raw_secret = "super-secret-agent-key-12345";
    let dirty_agent_msg =
        format!("Please\u{202E} approve\u{200B}\u{0007} using api_key={raw_secret}");
    let _ = orch.handle_tool_call(
        McpToolCall::navigate("https://shop.example/b", TrustLevel::UntrustedWebContent)
            .with_tab_id(tab_id)
            .with_agent_message(dirty_agent_msg),
    );
    let sanitized_agent = orch
        .pending_elicitation()
        .and_then(|e| e.agent_message.clone())
        .expect("sanitized agent_message should be stored");
    assert!(!sanitized_agent.contains('\u{202E}'));
    assert!(!sanitized_agent.contains('\u{200B}'));
    assert!(!sanitized_agent.contains('\u{0007}'));

    let raw_human_secret = "Bearer super-secret-jwt-token-999999";
    let dirty_human_msg = format!("Use\u{202E} sandbox\u{200B} not {raw_human_secret}");
    let human_resp = HumanAuthorizationResponse::with_message(
        HumanAuthorizationDecision::AllowOnce,
        dirty_human_msg,
    )
    .expect("valid human response");
    let receipt = orch
        .resolve_handoff_with_response(human_resp, Some(ControlMode::AutonomousAgent))
        .expect("resolve should succeed");
    let sanitized_human = receipt
        .human_message
        .expect("sanitized human_message should be present");
    assert!(!sanitized_human.contains('\u{202E}'));
    assert!(!sanitized_human.contains('\u{200B}'));

    // Verify neither raw secret appears anywhere in AuditSink or BrowserActionLogStore.
    for record in audit.snapshot() {
        assert!(
            !record.summary.contains(raw_secret),
            "raw agent secret leaked into AuditSink: {}",
            record.summary
        );
        assert!(
            !record.summary.contains("super-secret-jwt-token-999999"),
            "raw human secret leaked into AuditSink: {}",
            record.summary
        );
    }
    let log_entries = orch.action_log_store().query(&ActionLogFilter::default());
    for entry in &log_entries {
        assert!(
            !entry.summary.contains(raw_secret),
            "raw agent secret leaked into BrowserActionLogStore: {}",
            entry.summary
        );
        assert!(
            !entry.summary.contains("super-secret-jwt-token-999999"),
            "raw human secret leaked into BrowserActionLogStore: {}",
            entry.summary
        );
    }

    // 3. MCP pre_auth_respond denies non-UserDirect callers fail-closed.
    let scope = sample_scope();
    let allow_once =
        HumanAuthorizationResponse::new(HumanAuthorizationDecision::AllowOnce).expect("valid");
    let deny_err = orch
        .handle_tool_call(McpToolCall::pre_auth_respond(
            &scope,
            ActionRiskLevel::Low,
            "attempted self-approval",
            &allow_once,
            TrustLevel::UntrustedWebContent,
        ))
        .expect_err("non-UserDirect pre_auth_respond must be denied");
    assert!(matches!(deny_err, AgentError::TaintDenied(_)));

    // 4. MCP tool catalog advertises all 4 new tools + bidirectional message schema fields.
    let catalog = mcp_tool_catalog();
    for expected in [
        "tab_context_inspect",
        "tab_context_set_mode",
        "tab_context_selective_copy",
        "pre_auth_respond",
    ] {
        assert!(
            catalog.iter().any(|tool| tool.name == expected),
            "mcp_tool_catalog missing `{expected}`"
        );
    }
    let pre_auth_check = catalog
        .iter()
        .find(|t| t.name == "pre_auth_check")
        .expect("pre_auth_check in catalog");
    assert!(pre_auth_check.input_schema["properties"]["agent_message"].is_object());
    let pre_auth_grant = catalog
        .iter()
        .find(|t| t.name == "pre_auth_grant")
        .expect("pre_auth_grant in catalog");
    assert!(pre_auth_grant.input_schema["properties"]["human_message"].is_object());
}
