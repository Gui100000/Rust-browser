//! Wave 18 integration tests for mandatory `GovernanceCore` pre-authorization gating across
//! mutating MCP tools and mutating CDP methods (sync + async orchestrator parity), fail-closed
//! `UntrustedWebContent` / `run_terminal_command` HITL invariants, and live BYOK vault key
//! verification.

use std::sync::Arc;

use agent_mcp::{
    AgentError, AsyncCdpBridge, AsyncSharedStateOrchestrator, CdpBridge, CdpCommand,
    McpServerInterface, McpToolCall, SharedStateOrchestrator,
};
use browser_core::{
    ActionRiskLevel, AuditEventKind, AuditOutcome, ByokCredentialVerifier, ByokProviderRef,
    ControlMode, CoreError, DefaultTaintFirewall, DeviceFormFactor, GrantDuration,
    HandoffResolution, HandoffState, LlmProviderId, NavigationPolicy,
    PolicyCheckingTerminalBackend, PreAuthorizationScope, SandboxExecutionPolicy, SecretApiKey,
    StoragePartitionId, TabId, TaintGuardedVault, TerminalApprovalToken, TerminalBackend,
    TerminalCommandRequest, TerminalCommandResult, TrustLevel, VaultConfig, VaultKeyHandle,
    WasiExecutionRequest, WasiExecutionResult, WasiResourceLimits, WasiSandbox,
    ZeroizingMemoryVault,
};
use serde_json::json;
use web_engine::{AsyncMockWebEngineFactory, PureRustWebEngine};

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Box::pin(future);
    loop {
        match Pin::as_mut(&mut pinned).poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

#[derive(Debug, Default)]
struct DummyWasiSandbox;

impl WasiSandbox for DummyWasiSandbox {
    fn execute_wasi(
        &self,
        _request: &WasiExecutionRequest,
        _limits: &WasiResourceLimits,
    ) -> Result<WasiExecutionResult, CoreError> {
        Ok(WasiExecutionResult {
            stdout: "wasi-ok".to_owned(),
            stderr: String::new(),
            exit_code: 0,
            fuel_consumed: 42,
            truncated: false,
        })
    }
}

#[derive(Debug, Default)]
struct DummyTerminalBackend;

impl TerminalBackend for DummyTerminalBackend {
    fn execute_command(
        &self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        approval: TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        approval.verify(tab_id, request)?;
        Ok(TerminalCommandResult::with_bounded_output(
            "ok".to_owned(),
            String::new(),
            0,
            request.max_output_bytes,
        ))
    }
}

fn make_sync_orchestrator() -> (
    SharedStateOrchestrator<PureRustWebEngine>,
    Arc<TaintGuardedVault<ZeroizingMemoryVault, DefaultTaintFirewall>>,
) {
    let mut orchestrator = SharedStateOrchestrator::with_policies(
        PureRustWebEngine::new(),
        ControlMode::AutonomousAgent,
        DefaultTaintFirewall::new(true),
        NavigationPolicy::default(),
    );
    orchestrator.set_session_id(Some("wave18-session-1".to_owned()));
    orchestrator.set_device_form_factor(DeviceFormFactor::Desktop);
    let sandbox_policy = SandboxExecutionPolicy::new(true).with_desktop_terminal(true);
    orchestrator.set_sandbox_policy(sandbox_policy);
    orchestrator.set_wasi_sandbox(DummyWasiSandbox);
    orchestrator.set_terminal_backend(PolicyCheckingTerminalBackend::new(
        DeviceFormFactor::Desktop,
        sandbox_policy,
        DummyTerminalBackend,
    ));

    let vault = Arc::new(TaintGuardedVault::new(
        ZeroizingMemoryVault::new(),
        DefaultTaintFirewall::new(true),
    ));
    orchestrator.set_byok_vault(Arc::clone(&vault) as Arc<dyn ByokCredentialVerifier>);
    let vault_cfg = VaultConfig {
        providers: vec![ByokProviderRef {
            provider: LlmProviderId::new("openai").expect("valid provider id"),
            key_handle: VaultKeyHandle::new("openai/default").expect("valid key handle"),
            endpoint_url: None,
        }],
    };
    orchestrator.set_vault_config(vault_cfg);
    (orchestrator, vault)
}

fn make_async_orchestrator() -> (
    AsyncSharedStateOrchestrator<AsyncMockWebEngineFactory>,
    Arc<TaintGuardedVault<ZeroizingMemoryVault, DefaultTaintFirewall>>,
) {
    let orchestrator = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::default());
    orchestrator.set_session_id(Some("wave18-session-1".to_owned()));
    let vault = Arc::new(TaintGuardedVault::new(
        ZeroizingMemoryVault::new(),
        DefaultTaintFirewall::new(true),
    ));
    orchestrator.set_byok_vault(Arc::clone(&vault) as Arc<dyn ByokCredentialVerifier>);
    (orchestrator, vault)
}

fn grant_action(
    orchestrator: &SharedStateOrchestrator<PureRustWebEngine>,
    origin: &str,
    action_kind: &str,
    duration: GrantDuration,
    max_risk: ActionRiskLevel,
) -> String {
    orchestrator
        .pre_authorization_store()
        .grant(
            TrustLevel::UserDirect,
            PreAuthorizationScope::new(origin, action_kind, None).expect("valid scope"),
            duration,
            max_risk,
            "wave18 test grant",
        )
        .expect("grant creation succeeds")
        .grant_id
}

fn tool_call(
    tool_name: &str,
    trust: TrustLevel,
    tab_id: Option<TabId>,
    arguments: serde_json::Value,
) -> McpToolCall {
    McpToolCall {
        tool_name: tool_name.to_owned(),
        arguments,
        trust,
        tab_id,
        actor: None,
        correlation_id: None,
    }
}

fn cdp_cmd(
    id: u64,
    method: &str,
    params: serde_json::Value,
    trust: TrustLevel,
    tab_id: Option<TabId>,
) -> CdpCommand {
    CdpCommand {
        id,
        method: method.to_owned(),
        params,
        trust,
        tab_id,
        actor: None,
        correlation_id: None,
    }
}

#[test]
fn mutating_mcp_tools_require_pre_auth_trigger_handoff_and_audit_grant_consumption() {
    let (mut orchestrator, _vault) = make_sync_orchestrator();
    let tab_id = TabId(1);
    orchestrator.register_tab(tab_id);
    orchestrator.set_active_tab(tab_id).expect("set active tab");

    // 1. ExternalToolOutput navigate without a grant -> RequiresHumanApproval -> WaitingForHuman
    let req = tool_call(
        "navigate",
        TrustLevel::ExternalToolOutput,
        Some(tab_id),
        json!({ "url": "https://example.com/app" }),
    );
    let err = orchestrator
        .handle_tool_call(req.clone())
        .expect_err("navigate without grant must require human approval");
    assert!(
        matches!(err, AgentError::HumanApprovalRequired(_)),
        "expected HumanApprovalRequired, got {err:?}"
    );
    assert!(
        matches!(
            orchestrator.handoff().state(),
            HandoffState::WaitingForHuman { .. }
        ),
        "RequiresHumanApproval must transition handoff state to WaitingForHuman"
    );

    // Resume autonomous mode and mint an AllowTimes(2) grant for example.com navigate.
    orchestrator
        .resolve_handoff(
            HandoffResolution::Approved,
            Some(ControlMode::AutonomousAgent),
        )
        .expect("resolve handoff");
    let grant_id = grant_action(
        &orchestrator,
        "https://example.com",
        "navigate",
        GrantDuration::AllowTimes { remaining: 2 },
        ActionRiskLevel::High,
    );

    // First use succeeds (remaining_uses = 1) and records grant_id in AuditSink.
    let resp1 = orchestrator
        .handle_tool_call(req.clone())
        .expect("first navigate with AllowTimes(2) grant should succeed");
    assert!(resp1.success);
    let records = orchestrator.audit_sink().snapshot();
    assert!(
        records.iter().any(|r| {
            r.event == AuditEventKind::SensitiveAction
                && r.outcome == AuditOutcome::Allowed
                && r.summary.contains(&grant_id)
                && r.summary.contains("remaining_uses=1")
        }),
        "audit sink must record grant_id and remaining_uses=Some(1)"
    );

    // Second use succeeds (remaining_uses = 0).
    let resp2 = orchestrator
        .handle_tool_call(req.clone())
        .expect("second navigate with AllowTimes(2) grant should succeed");
    assert!(resp2.success);

    // Third use is exhausted -> RequiresHumanApproval again!
    let err3 = orchestrator
        .handle_tool_call(req)
        .expect_err("exhausted AllowTimes(2) grant must require approval again");
    assert!(matches!(err3, AgentError::HumanApprovalRequired(_)));
}

#[test]
fn untrusted_web_content_never_matches_or_consumes_any_grant() {
    let (mut orchestrator, _vault) = make_sync_orchestrator();
    let tab_id = TabId(1);
    orchestrator.register_tab(tab_id);
    orchestrator.set_active_tab(tab_id).expect("set active tab");

    let grant_id = grant_action(
        &orchestrator,
        "*",
        "navigate",
        GrantDuration::AllowOnce,
        ActionRiskLevel::Critical,
    );

    let err = orchestrator
        .handle_tool_call(tool_call(
            "navigate",
            TrustLevel::UntrustedWebContent,
            Some(tab_id),
            json!({ "url": "https://example.com/untrusted" }),
        ))
        .expect_err("UntrustedWebContent must never be allowed to navigate via grant");
    assert!(matches!(
        err,
        AgentError::Core(CoreError::TaintBlocked(_)) | AgentError::HumanApprovalRequired(_)
    ));

    // Confirm the AllowOnce grant was NOT consumed!
    let grants = orchestrator
        .pre_authorization_store()
        .list_grants()
        .expect("list grants");
    let grant = grants
        .iter()
        .find(|g| g.grant_id == grant_id)
        .expect("grant must still exist");
    assert_eq!(
        grant.consumed_uses, 0,
        "UntrustedWebContent must never consume a pre-auth grant"
    );
}

#[test]
fn run_terminal_command_retains_mandatory_hitl_token_even_with_grant() {
    let (mut orchestrator, _vault) = make_sync_orchestrator();
    let tab_id = TabId(1);
    orchestrator.register_tab(tab_id);
    orchestrator.set_active_tab(tab_id).expect("set active tab");

    let _grant_id = grant_action(
        &orchestrator,
        "*",
        "run_terminal_command",
        GrantDuration::AllowPermanently,
        ActionRiskLevel::Critical,
    );

    // Even with a wildcard permanent grant, missing/forged HITL approval must fail closed!
    let err = orchestrator
        .handle_tool_call(tool_call(
            "run_terminal_command",
            TrustLevel::UserDirect,
            Some(tab_id),
            json!({
                "program": "echo",
                "args": ["hello"],
                "human_approved": false
            }),
        ))
        .expect_err("run_terminal_command without HITL approval must fail closed");
    assert!(matches!(
        err,
        AgentError::HumanApprovalRequired(_) | AgentError::Core(CoreError::TaintBlocked(_))
    ));
}

#[test]
fn run_terminal_command_preserves_finite_grants_and_avoids_contradictory_allowed_audit() {
    let (mut orchestrator, _vault) = make_sync_orchestrator();
    let tab_id = TabId(1);
    orchestrator.register_tab(tab_id);
    orchestrator.set_active_tab(tab_id).expect("set active tab");

    let once_grant_id = grant_action(
        &orchestrator,
        "terminal://echo",
        "run_terminal_command",
        GrantDuration::AllowOnce,
        ActionRiskLevel::Critical,
    );
    let times_grant_id = grant_action(
        &orchestrator,
        "terminal://ls",
        "run_terminal_command",
        GrantDuration::AllowTimes { remaining: 2 },
        ActionRiskLevel::Critical,
    );

    // Rejected terminal call matching AllowOnce must return HumanApprovalRequired without
    // consuming the grant or logging AuditOutcome::Allowed.
    let echo_err = orchestrator
        .handle_tool_call(tool_call(
            "run_terminal_command",
            TrustLevel::UserDirect,
            Some(tab_id),
            json!({
                "program": "echo",
                "args": ["hello"],
                "human_approved": false
            }),
        ))
        .expect_err("run_terminal_command must still require human approval");
    assert!(
        matches!(echo_err, AgentError::HumanApprovalRequired(_)),
        "expected HumanApprovalRequired, got {echo_err:?}"
    );
    orchestrator
        .resolve_handoff(
            HandoffResolution::Approved,
            Some(ControlMode::AutonomousAgent),
        )
        .expect("resolve handoff");

    // Rejected terminal call matching AllowTimes(2) must also leave the grant completely intact.
    let ls_err = orchestrator
        .handle_tool_call(tool_call(
            "run_terminal_command",
            TrustLevel::UserDirect,
            Some(tab_id),
            json!({
                "program": "ls",
                "args": ["-la"],
                "human_approved": false
            }),
        ))
        .expect_err("run_terminal_command must still require human approval");
    assert!(
        matches!(ls_err, AgentError::HumanApprovalRequired(_)),
        "expected HumanApprovalRequired, got {ls_err:?}"
    );

    let grants = orchestrator
        .pre_authorization_store()
        .list_grants()
        .expect("list grants");
    let once_grant = grants
        .iter()
        .find(|g| g.grant_id == once_grant_id)
        .expect("AllowOnce grant present");
    assert_eq!(once_grant.consumed_uses, 0);
    assert!(
        orchestrator
            .pre_authorization_store()
            .is_grant_active(&once_grant_id)
            .expect("active check")
    );

    let times_grant = grants
        .iter()
        .find(|g| g.grant_id == times_grant_id)
        .expect("AllowTimes grant present");
    assert_eq!(times_grant.consumed_uses, 0);
    assert_eq!(
        times_grant.duration,
        GrantDuration::AllowTimes { remaining: 2 }
    );

    let records = orchestrator.audit_sink().snapshot();
    assert!(
        records
            .iter()
            .any(|r| r.event == AuditEventKind::SensitiveAction
                && r.outcome == AuditOutcome::HumanApprovalRequired),
        "expected HumanApprovalRequired audit entry for rejected terminal commands"
    );
    assert!(
        !records
            .iter()
            .any(|r| r.event == AuditEventKind::SensitiveAction
                && r.outcome == AuditOutcome::Allowed),
        "rejected terminal commands must not record contradictory AuditOutcome::Allowed entries"
    );
}

#[test]
fn run_terminal_command_risk_ceiling_denial_returns_taint_denied_without_allowed_audit() {
    let (mut orchestrator, _vault) = make_sync_orchestrator();
    let tab_id = TabId(1);
    orchestrator.register_tab(tab_id);
    orchestrator.set_active_tab(tab_id).expect("set active tab");

    // PaymentOrDestructive exceeds Medium risk ceiling -> must return AgentError::TaintDenied.
    let grant_id = grant_action(
        &orchestrator,
        "terminal://rm",
        "run_terminal_command",
        GrantDuration::AllowTimes { remaining: 2 },
        ActionRiskLevel::Medium,
    );

    let err = orchestrator
        .handle_tool_call(tool_call(
            "run_terminal_command",
            TrustLevel::UserDirect,
            Some(tab_id),
            json!({
                "program": "rm",
                "args": ["-rf", "/tmp/demo"],
                "human_approved": false
            }),
        ))
        .expect_err("risk-ceiling violation on run_terminal_command must fail closed");
    assert!(
        matches!(err, AgentError::TaintDenied(_)),
        "expected AgentError::TaintDenied on risk-ceiling denial, got {err:?}"
    );

    let grant = orchestrator
        .pre_authorization_store()
        .list_grants()
        .expect("list grants")
        .into_iter()
        .find(|g| g.grant_id == grant_id)
        .expect("grant present");
    assert_eq!(grant.consumed_uses, 0);
    assert_eq!(grant.duration, GrantDuration::AllowTimes { remaining: 2 });

    let records = orchestrator.audit_sink().snapshot();
    assert!(
        records.iter().any(|r| {
            r.event == AuditEventKind::SensitiveAction
                && matches!(r.outcome, AuditOutcome::Denied { .. })
        }),
        "expected AuditOutcome::Denied entry for risk-ceiling violation"
    );
    assert!(
        !records
            .iter()
            .any(|r| r.event == AuditEventKind::SensitiveAction
                && r.outcome == AuditOutcome::Allowed),
        "risk-ceiling denial must not record AuditOutcome::Allowed"
    );
}

#[test]
fn wasi_virtual_dir_download_and_exact_copy_export_enforce_pre_auth() {
    let (mut orchestrator, _vault) = make_sync_orchestrator();
    let tab_id = TabId(1);
    orchestrator.register_tab(tab_id);
    orchestrator.set_active_tab(tab_id).expect("set active tab");

    // 1. Download without grant -> HumanApprovalRequired
    let dl_req = tool_call(
        "download",
        TrustLevel::ExternalToolOutput,
        Some(tab_id),
        json!({
            "url": "https://example.com/archive.zip",
            "filename": "archive.zip"
        }),
    );
    assert!(matches!(
        orchestrator.handle_tool_call(dl_req.clone()),
        Err(AgentError::HumanApprovalRequired(_))
    ));
    orchestrator
        .resolve_handoff(
            HandoffResolution::Approved,
            Some(ControlMode::AutonomousAgent),
        )
        .expect("resolve handoff");
    grant_action(
        &orchestrator,
        "https://example.com",
        "download",
        GrantDuration::AllowOnce,
        ActionRiskLevel::High,
    );
    let dl_resp = orchestrator
        .handle_tool_call(dl_req)
        .expect("download should succeed after grant");
    assert!(dl_resp.success);

    // 2. WASI tool with virtual dir without grant -> HumanApprovalRequired
    let wasi_req = tool_call(
        "run_wasi_tool",
        TrustLevel::ExternalToolOutput,
        Some(tab_id),
        json!({
            "module_id": "reader",
            "module_bytes": "AGFzbQEAAAA=",
            "limits": {
                "allowed_virtual_dirs": ["/workspace"]
            }
        }),
    );
    assert!(matches!(
        orchestrator.handle_tool_call(wasi_req.clone()),
        Err(AgentError::HumanApprovalRequired(_))
    ));
    orchestrator
        .resolve_handoff(
            HandoffResolution::Approved,
            Some(ControlMode::AutonomousAgent),
        )
        .expect("resolve handoff");
    grant_action(
        &orchestrator,
        "wasi://reader",
        "run_wasi_tool",
        GrantDuration::AllowOnce,
        ActionRiskLevel::High,
    );
    let wasi_resp = orchestrator
        .handle_tool_call(wasi_req)
        .expect("wasi tool with virtual dir should succeed after grant");
    assert!(wasi_resp.success);

    // 3. exact_copy_text disk export without grant -> HumanApprovalRequired
    let export_req = tool_call(
        "exact_copy_text",
        TrustLevel::ExternalToolOutput,
        Some(tab_id),
        json!({
            "raw_text": "this payload exceeds max_inline_chars so it triggers disk export",
            "max_inline_chars": 8
        }),
    );
    assert!(matches!(
        orchestrator.handle_tool_call(export_req),
        Err(AgentError::HumanApprovalRequired(_))
    ));
}

#[test]
fn live_byok_vault_verification_fails_closed_when_missing_and_never_exposes_secret() {
    let (mut orchestrator, vault) = make_sync_orchestrator();
    let tab_id = TabId(1);
    orchestrator.register_tab(tab_id);
    orchestrator.set_active_tab(tab_id).expect("set active tab");

    // Mint pre-auth grants for request_byok_credential and use_byok_key
    grant_action(
        &orchestrator,
        "*",
        "request_byok_credential",
        GrantDuration::AllowForSession {
            session_id: "wave18-session-1".to_owned(),
        },
        ActionRiskLevel::Critical,
    );
    grant_action(
        &orchestrator,
        "*",
        "use_byok_key",
        GrantDuration::AllowForSession {
            session_id: "wave18-session-1".to_owned(),
        },
        ActionRiskLevel::Critical,
    );

    // Key is NOT yet stored in live vault -> must fail closed!
    let byok_req = tool_call(
        "use_byok_key",
        TrustLevel::UserDirect,
        Some(tab_id),
        json!({ "provider": "openai" }),
    );
    let err = orchestrator
        .handle_tool_call(byok_req.clone())
        .expect_err("use_byok_key must fail closed when live vault has no key stored");
    assert!(
        matches!(err, AgentError::Protocol(_)),
        "expected Protocol error when key missing from vault, got {err:?}"
    );

    // Store key in live vault
    let handle = VaultKeyHandle::new("openai/default").expect("valid handle");
    let raw_key = "sk-test-wave18-live-byok-key-999";
    vault
        .store_key(
            TrustLevel::UserDirect,
            &handle,
            SecretApiKey::new(raw_key).expect("valid key"),
        )
        .expect("store key succeeds");

    // Now use_byok_key succeeds and never exposes secret!
    let resp = orchestrator
        .handle_tool_call(byok_req)
        .expect("use_byok_key should succeed when key exists in live vault");
    assert!(resp.success);
    assert_eq!(resp.payload["secret_exposed"], json!(false));
    assert_eq!(resp.payload["authorized"], json!(true));
    let serialized = serde_json::to_string(&resp.payload).expect("serialize payload");
    assert!(
        !serialized.contains(raw_key),
        "BYOK tool response must never contain raw credential bytes"
    );

    // Verify UntrustedWebContent is still denied for BYOK
    let untrusted_byok = tool_call(
        "request_byok_credential",
        TrustLevel::UntrustedWebContent,
        Some(tab_id),
        json!({ "provider": "openai" }),
    );
    assert!(orchestrator.handle_tool_call(untrusted_byok).is_err());
}

#[test]
fn mutating_cdp_methods_enforce_pre_auth_across_sync_and_async_orchestrators() {
    let mutating_methods = [
        ("Page.navigate", json!({ "url": "https://example.com/cdp" })),
        ("Page.reload", json!({})),
        ("Runtime.evaluate", json!({ "expression": "1 + 1" })),
        (
            "Input.dispatchMouseEvent",
            json!({ "type": "mousePressed", "x": 10, "y": 10 }),
        ),
        (
            "DOM.setFileInputFiles",
            json!({ "files": ["/tmp/demo.txt"] }),
        ),
        (
            "Network.setCookie",
            json!({ "name": "sid", "value": "v1", "url": "https://example.com" }),
        ),
        ("Network.deleteCookies", json!({ "name": "sid" })),
    ];

    // Sync orchestrator check
    let (mut sync_orch, _vault) = make_sync_orchestrator();
    let tab_id = TabId(1);
    sync_orch.register_tab(tab_id);
    sync_orch.set_active_tab(tab_id).expect("set active tab");

    for (method, params) in &mutating_methods {
        let cmd = cdp_cmd(
            1,
            method,
            params.clone(),
            TrustLevel::ExternalToolOutput,
            Some(tab_id),
        );
        let err = sync_orch
            .dispatch_cdp(cmd)
            .expect_err("mutating CDP method without grant must require approval");
        assert!(
            matches!(err, AgentError::HumanApprovalRequired(_)),
            "sync CDP {method} expected HumanApprovalRequired, got {err:?}"
        );
        sync_orch
            .resolve_handoff(
                HandoffResolution::Approved,
                Some(ControlMode::AutonomousAgent),
            )
            .expect("resolve sync handoff");
    }

    // Async orchestrator parity check
    block_on(async {
        let (async_orch, _vault) = make_async_orchestrator();
        async_orch
            .register_tab(tab_id, StoragePartitionId("p1".to_owned()))
            .expect("register tab");
        async_orch.set_active_tab(tab_id).expect("set active tab");

        for (method, params) in &mutating_methods {
            let cmd = cdp_cmd(
                2,
                method,
                params.clone(),
                TrustLevel::ExternalToolOutput,
                Some(tab_id),
            );
            let err = async_orch
                .send_command(cmd)
                .await
                .expect_err("async mutating CDP method without grant must require approval");
            assert!(
                matches!(err, AgentError::HumanApprovalRequired(_)),
                "async CDP {method} expected HumanApprovalRequired, got {err:?}"
            );
            async_orch
                .resolve_handoff(
                    tab_id,
                    HandoffResolution::Approved,
                    Some("reset".to_owned()),
                )
                .expect("resolve async handoff");
        }

        // Grant Page.navigate and confirm async CDP succeeds!
        async_orch
            .pre_authorization_store()
            .grant(
                TrustLevel::UserDirect,
                PreAuthorizationScope::new("https://example.com", "Page.navigate", None)
                    .expect("valid scope"),
                GrantDuration::AllowOnce,
                ActionRiskLevel::High,
                "async cdp nav",
            )
            .expect("create cdp grant");
        let resp = async_orch
            .send_command(cdp_cmd(
                3,
                "Page.navigate",
                json!({ "url": "https://example.com/async-ok" }),
                TrustLevel::ExternalToolOutput,
                Some(tab_id),
            ))
            .await
            .expect("async CDP Page.navigate should succeed with matching grant");
        assert_eq!(resp.id, 3);
    });
}
