use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    ActionCheckpointId, AgentError, AsyncMcpServerInterface, AsyncSharedStateOrchestrator,
    HANDOFF_PACKET_SCHEMA_VERSION, HandoffArtifactRef, HandoffPacket, HandoffTabContext,
    LOOPED_AGENT_HANDOFF_SKILL_MD, McpServerInterface, McpToolCall, SessionHandoffError,
    SessionHandoffId, SessionHandoffWorkspace, SharedStateOrchestrator,
};
use browser_core::{
    ActionActorSegment, ActionLogAnalysisReport, ActionLogFileFormat, ActionLogFilter,
    ActionRiskLevel, ActionSensitivity, ActorIdentity, ControlMode, GrantDuration,
    PreAuthorizationDecision, PreAuthorizationScope, StoragePartitionId, TabId, TrustLevel,
    parse_skill_markdown,
};
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::as_mut(&mut fut).poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("expected mock async future to resolve immediately"),
    }
}

fn sample_packet(session_id: &str, objective: &str, watermark: TrustLevel) -> HandoffPacket {
    let mut packet = HandoffPacket::new(session_id, "looped-planner-1", objective, watermark);
    packet
        .completed_steps
        .push("Navigated to documentation portal".to_owned());
    packet
        .pending_steps
        .push("Extract release checklist and confirm with human".to_owned());
    packet
        .verified_facts
        .push("Target page rendered cleanly with Merkle root verified".to_owned());
    packet
        .open_blockers
        .push("Awaiting UserDirect approval before form submission".to_owned());
    packet.active_tabs.push(HandoffTabContext {
        tab_id: TabId(1),
        url: "https://docs.example.org/release?tab=summary".to_owned(),
        title: "Release Summary".to_owned(),
        semantic_merkle_root: Some(0xdead_beef_cafe_1234),
        last_checkpoint_id: Some(ActionCheckpointId(7)),
    });
    packet.artifacts.push(HandoffArtifactRef {
        kind: "action_log".to_owned(),
        path_or_uri: "browser://session/logs/run-1.json".to_owned(),
        summary: "Segmented action log snapshot".to_owned(),
    });
    packet.next_session_prompt =
        "Resume from pending step 1 and verify tab 1 Merkle root before continuing.".to_owned();
    packet
}

#[test]
fn workspace_save_load_list_delete_clear_and_bounded_eviction() {
    let workspace = SessionHandoffWorkspace::with_capacity(2);
    assert!(workspace.is_empty());
    assert_eq!(workspace.capacity(), 2);

    let p1 = workspace
        .save_packet(sample_packet(
            "sess-1",
            "First objective",
            TrustLevel::ExternalToolOutput,
        ))
        .expect("p1 saves");
    assert_eq!(p1.handoff_id, SessionHandoffId::new("handoff-1"));
    assert_eq!(p1.schema_version, HANDOFF_PACKET_SCHEMA_VERSION);
    assert!(p1.created_at_ms > 0);

    let p2 = workspace
        .save_packet(sample_packet(
            "sess-2",
            "Second objective",
            TrustLevel::UserDirect,
        ))
        .expect("p2 saves");
    assert_eq!(p2.handoff_id, SessionHandoffId::new("handoff-2"));
    assert_eq!(workspace.len(), 2);
    assert_eq!(
        workspace.load_latest().map(|p| p.handoff_id),
        Some(p2.handoff_id.clone())
    );

    // Saving a third packet evicts the oldest (handoff-1) due to capacity=2.
    let p3 = workspace
        .save_packet(sample_packet(
            "sess-3",
            "Third objective",
            TrustLevel::ExternalToolOutput,
        ))
        .expect("p3 saves");
    assert_eq!(workspace.len(), 2);
    assert!(workspace.load_by_id(&p1.handoff_id).is_none());
    assert!(workspace.load_by_id(&p2.handoff_id).is_some());
    assert_eq!(
        workspace.load_latest().map(|p| p.handoff_id),
        Some(p3.handoff_id.clone())
    );

    // list_packets returns newest-first.
    let listed = workspace.list_packets();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].handoff_id, p3.handoff_id);
    assert_eq!(listed[1].handoff_id, p2.handoff_id);

    // Delete specific packet, then clear remainder.
    assert!(workspace.delete_packet(&p2.handoff_id));
    assert!(!workspace.delete_packet(&p2.handoff_id));
    assert_eq!(workspace.len(), 1);

    let cleared = workspace.clear();
    assert_eq!(cleared, 1);
    assert!(workspace.is_empty());
    assert!(workspace.load_latest().is_none());
}

#[test]
fn secret_redaction_on_save_debug_and_markdown_render() {
    let workspace = SessionHandoffWorkspace::new();
    let mut packet = sample_packet(
        "sess-secret",
        "Complete OAuth flow with Authorization: Bearer super_secret_bearer_token_999",
        TrustLevel::ExternalToolOutput,
    );
    packet
        .verified_facts
        .push("Saw api_key=sk-ant-secretvalue1234567890 in response".to_owned());
    packet.active_tabs[0].url =
        "https://alice:hunter2@app.example.com/callback?token=tok_secret_abc&tab=billing"
            .to_owned();
    packet.artifacts[0].path_or_uri =
        "https://api.example.com/export?access_token=ghp_1234567890abcdef123456".to_owned();
    packet.next_session_prompt =
        "Do NOT reuse password=my_top_secret_pw; ask human to re-authenticate.".to_owned();

    // Redacted fmt::Debug even BEFORE save.
    let debug_before_save = format!("{packet:?}");
    for secret in [
        "super_secret_bearer_token_999",
        "sk-ant-secretvalue1234567890",
        "hunter2",
        "tok_secret_abc",
        "ghp_1234567890abcdef123456",
        "my_top_secret_pw",
    ] {
        assert!(
            !debug_before_save.contains(secret),
            "Debug leaked secret `{secret}`: {debug_before_save}"
        );
    }
    assert!(debug_before_save.contains("[REDACTED]"));

    // Save scrubs all fields in storage.
    let saved = workspace.save_packet(packet).expect("packet saves");
    let serialized = serde_json::to_string(&saved).expect("packet serializes");
    for secret in [
        "super_secret_bearer_token_999",
        "sk-ant-secretvalue1234567890",
        "hunter2",
        "tok_secret_abc",
        "ghp_1234567890abcdef123456",
        "my_top_secret_pw",
    ] {
        assert!(
            !serialized.contains(secret),
            "saved packet leaked secret `{secret}`: {serialized}"
        );
    }
    assert!(saved.active_tabs[0].url.contains("tab=billing"));

    // Even if mutated in memory after save, render_handoff_markdown scrubs again.
    let mut mutated = saved;
    mutated.next_session_prompt = "Bearer leaked_after_save_token_777".to_owned();
    let md = workspace.render_handoff_markdown(&mutated);
    assert!(!md.contains("leaked_after_save_token_777"));
    assert!(md.contains("[REDACTED]"));
}

#[test]
fn strict_taint_monotonicity_and_markdown_taint_banners() {
    let workspace = SessionHandoffWorkspace::new();

    // 1. Omitted taint_watermark deserializes fail-closed to UntrustedWebContent.
    let parsed: HandoffPacket = serde_json::from_value(serde_json::json!({
        "objective": "Continue parsing untrusted page"
    }))
    .expect("minimal packet deserializes");
    assert_eq!(parsed.taint_watermark, TrustLevel::UntrustedWebContent);

    // 2. save_packet_with_trust clamps taint_watermark down to caller_trust.
    let mut inflated = sample_packet("sess-taint", "Untrusted claim", TrustLevel::UserDirect);
    inflated.handoff_id = SessionHandoffId::new("taint-check-1");
    let saved = workspace
        .save_packet_with_trust(inflated, TrustLevel::UntrustedWebContent)
        .expect("clamped save succeeds");
    assert_eq!(saved.taint_watermark, TrustLevel::UntrustedWebContent);

    // 3. Overwriting the same handoff_id with a higher trust level fails closed.
    let mut escalated = saved.clone();
    escalated.taint_watermark = TrustLevel::UserDirect;
    let err = workspace
        .save_packet(escalated)
        .expect_err("overwriting with higher trust must fail");
    assert_eq!(
        err,
        SessionHandoffError::TaintEscalationDenied {
            existing: TrustLevel::UntrustedWebContent,
            requested: TrustLevel::UserDirect,
        }
    );

    // 4. effective_load_trust never elevates untrusted watermark even for TrustedSystem consumers.
    assert_eq!(
        saved.effective_load_trust(TrustLevel::TrustedSystem),
        TrustLevel::UntrustedWebContent
    );
    assert_eq!(
        saved.effective_load_trust(TrustLevel::UserDirect),
        TrustLevel::UntrustedWebContent
    );

    // 5. Markdown rendering emits explicit taint banner when watermark < UserDirect.
    let untrusted_md = workspace.render_handoff_markdown(&saved);
    assert!(untrusted_md.contains("taint_watermark: untrusted_web_content"));
    assert!(untrusted_md.contains("TAINT WARNING (`untrusted_web_content`)"));
    assert!(untrusted_md.contains("## Objective"));
    assert!(untrusted_md.contains("## Active Tabs"));
    assert!(untrusted_md.contains("0xdeadbeefcafe1234"));
    assert!(untrusted_md.contains("checkpoint-7"));

    // 6. UserDirect packets do NOT emit the untrusted taint warning banner.
    let trusted_packet = sample_packet("sess-human", "Human handoff", TrustLevel::UserDirect);
    let trusted_md = workspace.render_handoff_markdown(&trusted_packet);
    assert!(trusted_md.contains("taint_watermark: user_direct"));
    assert!(!trusted_md.contains("TAINT WARNING"));

    // 7. Built-in SKILL.md guidance parses cleanly with browser_core::parse_skill_markdown.
    let skill = parse_skill_markdown(LOOPED_AGENT_HANDOFF_SKILL_MD)
        .expect("LOOPED_AGENT_HANDOFF_SKILL_MD must be valid SKILL.md");
    assert_eq!(skill.name, "looped-agent-session-handoff");
    assert!(skill.body.contains("handoff_workspace_save"));
    assert!(skill.body.contains("handoff_workspace_load"));
}

#[test]
fn sync_orchestrator_handoff_workspace_action_log_and_pre_auth_mcp_wiring() {
    let mut orchestrator =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    let agent_actor = ActorIdentity::AutonomousAgent {
        agent_id: "loop-agent-alpha".to_owned(),
    };
    let llm_actor = ActorIdentity::HeadlessGrounding {
        client_id: "grounder-1".to_owned(),
    };

    // 1. Save, list, load, and delete handoff packets via MCP tools.
    let mut packet = sample_packet(
        "sess-loop-1",
        "Complete release audit",
        TrustLevel::UserDirect,
    );
    packet.handoff_id = SessionHandoffId::new("loop-1");

    // Agent at ExternalToolOutput cannot mint a UserDirect watermark (clamped monotonically).
    let save_resp = orchestrator
        .handle_tool_call(
            McpToolCall::handoff_workspace_save(&packet, TrustLevel::ExternalToolOutput)
                .with_actor(agent_actor.clone())
                .with_correlation_id("corr-save-1"),
        )
        .expect("handoff_workspace_save should succeed");
    assert!(save_resp.success);
    assert_eq!(
        save_resp.payload["effective_trust"],
        serde_json::json!("external_tool_output")
    );
    assert!(
        save_resp.payload["markdown"]
            .as_str()
            .is_some_and(|md| md.contains("TAINT WARNING (`external_tool_output`)"))
    );

    // Loading as UserDirect preserves the lower watermark (no trust elevation).
    let load_resp = orchestrator
        .handle_tool_call(
            McpToolCall::handoff_workspace_load(None, true, TrustLevel::UserDirect)
                .with_actor(ActorIdentity::Human),
        )
        .expect("handoff_workspace_load should succeed");
    assert_eq!(load_resp.payload["found"], serde_json::json!(true));
    assert_eq!(
        load_resp.payload["effective_trust"],
        serde_json::json!("external_tool_output")
    );

    let list_resp = orchestrator
        .handle_tool_call(
            McpToolCall::handoff_workspace_list(Some(10), TrustLevel::ExternalToolOutput)
                .with_actor(llm_actor.clone()),
        )
        .expect("handoff_workspace_list should succeed");
    assert_eq!(list_resp.payload["count"], serde_json::json!(1));

    // Untrusted web content cannot delete handoff packets.
    let untrusted_del = orchestrator
        .handle_tool_call(McpToolCall::handoff_workspace_delete(
            &SessionHandoffId::new("loop-1"),
            TrustLevel::UntrustedWebContent,
        ))
        .expect_err("untrusted delete must be denied");
    assert!(matches!(untrusted_del, AgentError::TaintDenied(_)));

    // Agent can delete the handoff packet.
    let del_resp = orchestrator
        .handle_tool_call(
            McpToolCall::handoff_workspace_delete(
                &SessionHandoffId::new("loop-1"),
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(agent_actor.clone()),
        )
        .expect("agent delete succeeds");
    assert_eq!(del_resp.payload["deleted"], serde_json::json!(true));

    // 2. Segmented BrowserActionLogStore: verify AiAgent, Human, and NonAgenticLlm entries.
    let agent_query = orchestrator
        .handle_tool_call(
            McpToolCall::action_log_query(
                &ActionLogFilter::all().with_segment(ActionActorSegment::AiAgent),
                TrustLevel::UserDirect,
            )
            .with_actor(ActorIdentity::Human),
        )
        .expect("action_log_query succeeds");
    assert!(agent_query.payload["total_matching"].as_u64().unwrap_or(0) >= 2);

    let llm_query = orchestrator
        .handle_tool_call(
            McpToolCall::action_log_query(
                &ActionLogFilter::all().with_segment(ActionActorSegment::NonAgenticLlm),
                TrustLevel::UserDirect,
            )
            .with_actor(ActorIdentity::Human),
        )
        .expect("llm segment query succeeds");
    assert_eq!(llm_query.payload["total_matching"], serde_json::json!(1));

    // Analyze action log via MCP tool and verify policy denial is captured.
    let analyze_resp = orchestrator
        .handle_tool_call(
            McpToolCall::action_log_analyze(&ActionLogFilter::all(), TrustLevel::UserDirect)
                .with_actor(ActorIdentity::Human),
        )
        .expect("action_log_analyze succeeds");
    let report: ActionLogAnalysisReport =
        serde_json::from_value(analyze_resp.payload["report"].clone())
            .expect("valid ActionLogAnalysisReport");
    assert!(report.total_entries_analyzed >= 5);
    assert!(report.policy_denial_count >= 1);
    assert!(
        analyze_resp.payload["human_summary"]
            .as_str()
            .is_some_and(|s| s.contains("Action Log Analysis"))
    );

    // Export JSON and NDJSON via MCP tool.
    let json_export = orchestrator
        .handle_tool_call(
            McpToolCall::action_log_export(
                ActionLogFileFormat::Json,
                &ActionLogFilter::all(),
                TrustLevel::UserDirect,
            )
            .with_actor(ActorIdentity::Human),
        )
        .expect("JSON export succeeds");
    let json_payload = json_export.payload["payload"]
        .as_str()
        .expect("payload string");
    let parsed_export: serde_json::Value =
        serde_json::from_str(json_payload).expect("valid JSON export");
    assert_eq!(parsed_export["schema_version"], serde_json::json!(1));

    let ndjson_export = orchestrator
        .handle_tool_call(
            McpToolCall::action_log_export(
                ActionLogFileFormat::Ndjson,
                &ActionLogFilter::all(),
                TrustLevel::UserDirect,
            )
            .with_actor(ActorIdentity::Human),
        )
        .expect("NDJSON export succeeds");
    assert!(
        ndjson_export.payload["payload"]
            .as_str()
            .is_some_and(|s| s.lines().count() >= 5)
    );

    // Non-UserDirect action_log_delete is strictly denied.
    let denied_log_del = orchestrator
        .handle_tool_call(
            McpToolCall::action_log_clear_all(TrustLevel::ExternalToolOutput)
                .with_actor(agent_actor.clone()),
        )
        .expect_err("non-UserDirect action_log_delete must fail");
    assert!(matches!(denied_log_del, AgentError::TaintDenied(_)));

    // UserDirect action_log_delete succeeds.
    let ok_log_del = orchestrator
        .handle_tool_call(
            McpToolCall::action_log_clear_all(TrustLevel::UserDirect)
                .with_actor(ActorIdentity::Human),
        )
        .expect("UserDirect action_log_delete succeeds");
    assert!(ok_log_del.payload["deleted_count"].as_u64().unwrap_or(0) >= 5);
    assert_eq!(ok_log_del.payload["remaining_count"], serde_json::json!(0));

    // 3. PreAuthorizationStore MCP wiring: strict UserDirect gating for grant & revoke.
    let scope = PreAuthorizationScope::new(
        "https://api.example.com",
        "form.submit",
        Some("loop-agent-alpha".to_owned()),
    )
    .expect("valid scope");

    let denied_grant = orchestrator
        .handle_tool_call(
            McpToolCall::pre_auth_grant(
                &scope,
                &GrantDuration::AllowOnce,
                ActionRiskLevel::High,
                "Agent trying to self-grant",
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(agent_actor.clone()),
        )
        .expect_err("non-UserDirect pre_auth_grant must be denied");
    assert!(matches!(denied_grant, AgentError::TaintDenied(_)));

    let grant_resp = orchestrator
        .handle_tool_call(
            McpToolCall::pre_auth_grant(
                &scope,
                &GrantDuration::AllowTimes { remaining: 2 },
                ActionRiskLevel::High,
                "Human approves 2 form submissions for release workflow",
                TrustLevel::UserDirect,
            )
            .with_actor(ActorIdentity::Human),
        )
        .expect("UserDirect pre_auth_grant succeeds");
    let grant_id = grant_resp.payload["grant"]["grant_id"]
        .as_str()
        .expect("grant_id")
        .to_owned();

    // Agent checks & consumes 1 use.
    let check_1 = orchestrator
        .handle_tool_call(
            McpToolCall::pre_auth_check(
                "https://api.example.com",
                "form.submit",
                ActionSensitivity::FormSubmission,
                Some("loop-agent-alpha".to_owned()),
                None,
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(agent_actor.clone()),
        )
        .expect("pre_auth_check succeeds");
    let decision_1: PreAuthorizationDecision =
        serde_json::from_value(check_1.payload["decision"].clone()).expect("valid decision");
    assert_eq!(
        decision_1,
        PreAuthorizationDecision::Allowed {
            grant_id: grant_id.clone(),
            remaining_uses: Some(1),
        }
    );

    // Non-UserDirect revoke is denied.
    let denied_revoke = orchestrator
        .handle_tool_call(
            McpToolCall::pre_auth_revoke(&grant_id, TrustLevel::ExternalToolOutput)
                .with_actor(agent_actor.clone()),
        )
        .expect_err("non-UserDirect pre_auth_revoke must be denied");
    assert!(matches!(denied_revoke, AgentError::TaintDenied(_)));

    // UserDirect revoke succeeds, and subsequent check requires human approval.
    let revoke_resp = orchestrator
        .handle_tool_call(
            McpToolCall::pre_auth_revoke(&grant_id, TrustLevel::UserDirect)
                .with_actor(ActorIdentity::Human),
        )
        .expect("UserDirect pre_auth_revoke succeeds");
    assert_eq!(revoke_resp.payload["revoked"], serde_json::json!(true));

    let check_after_revoke = orchestrator
        .handle_tool_call(
            McpToolCall::pre_auth_check(
                "https://api.example.com",
                "form.submit",
                ActionSensitivity::FormSubmission,
                Some("loop-agent-alpha".to_owned()),
                None,
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(agent_actor),
        )
        .expect("pre_auth_check after revoke succeeds");
    let decision_after: PreAuthorizationDecision =
        serde_json::from_value(check_after_revoke.payload["decision"].clone())
            .expect("valid decision");
    assert!(matches!(
        decision_after,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));
}

#[test]
fn async_orchestrator_handoff_workspace_action_log_and_pre_auth_mcp_wiring() {
    let orchestrator = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    orchestrator
        .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
        .expect("tab 1 registers");

    let agent_actor = ActorIdentity::AutonomousAgent {
        agent_id: "async-loop-agent".to_owned(),
    };

    // Save handoff packet via async MCP tool.
    let packet = sample_packet(
        "async-sess-1",
        "Async handoff with token=secret_async_tok_42",
        TrustLevel::ExternalToolOutput,
    );
    let save_resp = poll_ready(
        orchestrator.handle_tool_call(
            McpToolCall::handoff_workspace_save(&packet, TrustLevel::ExternalToolOutput)
                .with_tab_id(TabId(1))
                .with_actor(agent_actor.clone()),
        ),
    )
    .expect("async handoff_workspace_save succeeds");
    assert!(
        !save_resp.payload["packet"]["objective"]
            .as_str()
            .unwrap_or("")
            .contains("secret_async_tok_42")
    );

    // Load latest via async MCP tool.
    let load_resp = poll_ready(
        orchestrator.handle_tool_call(
            McpToolCall::handoff_workspace_load(None, true, TrustLevel::UserDirect)
                .with_tab_id(TabId(1))
                .with_actor(ActorIdentity::Human),
        ),
    )
    .expect("async handoff_workspace_load succeeds");
    assert_eq!(load_resp.payload["found"], serde_json::json!(true));
    assert_eq!(
        load_resp.payload["effective_trust"],
        serde_json::json!("external_tool_output")
    );

    // Pre-auth grant (UserDirect) and check (ExternalToolOutput) via async orchestrator.
    let scope = PreAuthorizationScope::new("https://docs.example.org", "navigate", None)
        .expect("valid scope");
    let grant_err = poll_ready(
        orchestrator.handle_tool_call(
            McpToolCall::pre_auth_grant(
                &scope,
                &GrantDuration::AllowForSession {
                    session_id: "async-sess-1".to_owned(),
                },
                ActionRiskLevel::Medium,
                "Untrusted self-grant attempt",
                TrustLevel::UntrustedWebContent,
            )
            .with_tab_id(TabId(1)),
        ),
    )
    .expect_err("untrusted pre_auth_grant must fail");
    assert!(matches!(grant_err, AgentError::TaintDenied(_)));

    let grant_ok = poll_ready(
        orchestrator.handle_tool_call(
            McpToolCall::pre_auth_grant(
                &scope,
                &GrantDuration::AllowForSession {
                    session_id: "async-sess-1".to_owned(),
                },
                ActionRiskLevel::Medium,
                "Human authorizes session navigation",
                TrustLevel::UserDirect,
            )
            .with_tab_id(TabId(1))
            .with_actor(ActorIdentity::Human),
        ),
    )
    .expect("UserDirect pre_auth_grant succeeds");
    assert!(grant_ok.payload["grant"]["grant_id"].is_string());

    let check_ok = poll_ready(
        orchestrator.handle_tool_call(
            McpToolCall::pre_auth_check(
                "https://docs.example.org",
                "navigate",
                ActionSensitivity::Navigation,
                None,
                Some("async-sess-1".to_owned()),
                TrustLevel::ExternalToolOutput,
            )
            .with_tab_id(TabId(1))
            .with_actor(agent_actor.clone()),
        ),
    )
    .expect("async pre_auth_check succeeds");
    let decision: PreAuthorizationDecision =
        serde_json::from_value(check_ok.payload["decision"].clone()).expect("valid decision");
    assert!(matches!(
        decision,
        PreAuthorizationDecision::Allowed {
            remaining_uses: None,
            ..
        }
    ));

    // Revoke session grants as UserDirect.
    let revoke_ok = poll_ready(
        orchestrator.handle_tool_call(
            McpToolCall::pre_auth_revoke_session("async-sess-1", TrustLevel::UserDirect)
                .with_tab_id(TabId(1))
                .with_actor(ActorIdentity::Human),
        ),
    )
    .expect("UserDirect session revoke succeeds");
    assert_eq!(revoke_ok.payload["revoked_count"], serde_json::json!(1));

    // Action log query & delete gating on async orchestrator.
    let query_resp = poll_ready(
        orchestrator.handle_tool_call(
            McpToolCall::action_log_query(&ActionLogFilter::all(), TrustLevel::UserDirect)
                .with_tab_id(TabId(1))
                .with_actor(ActorIdentity::Human),
        ),
    )
    .expect("async action_log_query succeeds");
    assert!(query_resp.payload["total_matching"].as_u64().unwrap_or(0) >= 5);

    let del_denied = poll_ready(
        orchestrator.handle_tool_call(
            McpToolCall::action_log_clear_all(TrustLevel::ExternalToolOutput)
                .with_tab_id(TabId(1))
                .with_actor(agent_actor),
        ),
    )
    .expect_err("non-UserDirect async action_log_delete must fail");
    assert!(matches!(del_denied, AgentError::TaintDenied(_)));
}

#[test]
fn pre_auth_check_blocks_untrusted_and_cross_agent_actor_spoofing_and_message_leaks() {
    let mut orchestrator =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    let scoped = PreAuthorizationScope::new(
        "https://checkout.example.com",
        "checkout.submit",
        Some("checkout-agent".to_owned()),
    )
    .expect("valid scoped pre-auth");
    let scoped_grant = orchestrator
        .pre_authorization_store()
        .grant_with_message(
            TrustLevel::UserDirect,
            scoped,
            GrantDuration::AllowOnce,
            ActionRiskLevel::High,
            "One-time checkout approval",
            Some("private test directive"),
        )
        .expect("scoped grant ok");

    // 1. UntrustedWebContent + AnonymousUntrusted claiming actor="checkout-agent"
    //    must fail closed with TaintDenied, leave grant active, and never disclose human_message.
    let untrusted_spoof_err = orchestrator
        .handle_tool_call(
            McpToolCall::pre_auth_check(
                "https://checkout.example.com",
                "checkout.submit",
                ActionSensitivity::ReadOnly,
                Some("checkout-agent".to_owned()),
                None,
                TrustLevel::UntrustedWebContent,
            )
            .with_actor(ActorIdentity::AnonymousUntrusted),
        )
        .expect_err("UntrustedWebContent spoofing actor must be denied");
    assert!(
        matches!(untrusted_spoof_err, AgentError::TaintDenied(_)),
        "expected TaintDenied, got {untrusted_spoof_err:?}"
    );
    assert!(
        !untrusted_spoof_err
            .to_string()
            .contains("private test directive")
    );
    assert!(
        orchestrator
            .pre_authorization_store()
            .is_grant_active(&scoped_grant.grant_id)
            .expect("active check"),
        "scoped AllowOnce grant must stay active after untrusted spoofing attempt"
    );

    // 2. Cross-agent actor spoofing at ExternalToolOutput must fail closed with TaintDenied,
    //    leave grant active, and never disclose human_message.
    let cross_agent_err = orchestrator
        .handle_tool_call(
            McpToolCall::pre_auth_check(
                "https://checkout.example.com",
                "checkout.submit",
                ActionSensitivity::ReadOnly,
                Some("checkout-agent".to_owned()),
                None,
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "rogue-agent".to_owned(),
            }),
        )
        .expect_err("cross-agent actor spoofing must be denied");
    assert!(
        matches!(cross_agent_err, AgentError::TaintDenied(_)),
        "expected TaintDenied, got {cross_agent_err:?}"
    );
    assert!(
        !cross_agent_err
            .to_string()
            .contains("private test directive")
    );
    assert!(
        orchestrator
            .pre_authorization_store()
            .is_grant_active(&scoped_grant.grant_id)
            .expect("active check"),
        "scoped AllowOnce grant must stay active after cross-agent spoofing attempt"
    );

    // 3. Human actor with non-UserDirect trust must fail closed with TaintDenied.
    let spoofed_human_err = orchestrator
        .handle_tool_call(
            McpToolCall::pre_auth_check(
                "https://checkout.example.com",
                "checkout.submit",
                ActionSensitivity::ReadOnly,
                Some("checkout-agent".to_owned()),
                None,
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(ActorIdentity::Human),
        )
        .expect_err("Human actor without UserDirect trust must be denied");
    assert!(matches!(spoofed_human_err, AgentError::TaintDenied(_)));
    assert!(
        orchestrator
            .pre_authorization_store()
            .is_grant_active(&scoped_grant.grant_id)
            .expect("active check")
    );

    // 4. UntrustedWebContent + AnonymousUntrusted probing a wildcard-actor grant with no actor
    //    field must return Denied, human_message: null, and leave the grant unconsumed.
    let wildcard_scope =
        PreAuthorizationScope::new("https://wildcard.example.com", "read.summary", None)
            .expect("valid wildcard scope");
    let wildcard_grant = orchestrator
        .pre_authorization_store()
        .grant_with_message(
            TrustLevel::UserDirect,
            wildcard_scope,
            GrantDuration::AllowOnce,
            ActionRiskLevel::High,
            "One-time wildcard approval",
            Some("private test directive"),
        )
        .expect("wildcard grant ok");

    let wildcard_probe = orchestrator
        .handle_tool_call(
            McpToolCall::pre_auth_check(
                "https://wildcard.example.com",
                "read.summary",
                ActionSensitivity::ReadOnly,
                None,
                None,
                TrustLevel::UntrustedWebContent,
            )
            .with_actor(ActorIdentity::AnonymousUntrusted),
        )
        .expect("omitted-actor UntrustedWebContent probe returns non-error Denied decision");
    let probe_decision: PreAuthorizationDecision =
        serde_json::from_value(wildcard_probe.payload["decision"].clone()).expect("valid decision");
    assert!(
        matches!(probe_decision, PreAuthorizationDecision::Denied { .. }),
        "expected Denied for UntrustedWebContent wildcard probe, got {probe_decision:?}"
    );
    assert!(wildcard_probe.payload["human_message"].is_null());
    assert!(
        !wildcard_probe
            .payload
            .to_string()
            .contains("private test directive")
    );
    assert!(
        orchestrator
            .pre_authorization_store()
            .is_grant_active(&wildcard_grant.grant_id)
            .expect("active check"),
        "wildcard AllowOnce grant must stay active after UntrustedWebContent probe"
    );

    // 5. Legitimate AutonomousAgent caller still consumes its scoped grant and receives human_message.
    let legit_resp = orchestrator
        .handle_tool_call(
            McpToolCall::pre_auth_check(
                "https://checkout.example.com",
                "checkout.submit",
                ActionSensitivity::ReadOnly,
                None,
                None,
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "checkout-agent".to_owned(),
            }),
        )
        .expect("legitimate checkout-agent pre_auth_check succeeds");
    let legit_decision: PreAuthorizationDecision =
        serde_json::from_value(legit_resp.payload["decision"].clone()).expect("valid decision");
    assert_eq!(
        legit_decision,
        PreAuthorizationDecision::Allowed {
            grant_id: scoped_grant.grant_id.clone(),
            remaining_uses: Some(0),
        }
    );
    assert_eq!(
        legit_resp.payload["human_message"],
        serde_json::json!("private test directive")
    );
    assert!(
        !orchestrator
            .pre_authorization_store()
            .is_grant_active(&scoped_grant.grant_id)
            .expect("active check")
    );
}
