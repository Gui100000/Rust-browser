//! Integration tests for cross-device WASI sandbox (`run_wasi_tool`) and desktop-gated
//! HITL terminal boundaries (`run_terminal_command` + `approve_and_run_terminal_command`)
//! across both [`SharedStateOrchestrator`] and [`AsyncSharedStateOrchestrator`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, AsyncMcpServerInterface, AsyncSharedStateOrchestrator, ClientCapabilities,
    HandoffGateEvent, McpServerInterface, McpToolCall, McpToolOutcome, SharedStateOrchestrator,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, CoreError, DeviceFormFactor,
    HandoffResolution, HandoffState, PolicyCheckingTerminalBackend, PolicyCheckingWasiSandbox,
    SandboxExecutionPolicy, StoragePartitionId, TabId, TerminalApprovalToken, TerminalBackend,
    TerminalCommandRequest, TerminalCommandResult, TrustLevel, WasiExecutionRequest,
    WasiExecutionResult, WasiResourceLimits, WasiSandbox,
};
use serde_json::json;
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn poll_ready<F: Future + Unpin>(mut fut: F) -> F::Output {
    let mut pinned = Pin::new(&mut fut);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected future to resolve immediately"),
    }
}

struct EchoWasiSandbox;

impl WasiSandbox for EchoWasiSandbox {
    fn execute_wasi(
        &self,
        request: &WasiExecutionRequest,
        limits: &WasiResourceLimits,
    ) -> Result<WasiExecutionResult, CoreError> {
        limits.validate()?;
        request.validate()?;
        Ok(WasiExecutionResult {
            stdout: format!("wasi:{} {:?}", request.module_id, request.args),
            stderr: String::new(),
            exit_code: 0,
            fuel_consumed: 42.min(limits.fuel_budget),
            truncated: false,
        })
    }
}

struct CountingTerminalBackend {
    executions: Arc<AtomicUsize>,
}

impl CountingTerminalBackend {
    fn new(executions: Arc<AtomicUsize>) -> Self {
        Self { executions }
    }
}

impl TerminalBackend for CountingTerminalBackend {
    fn execute_command(
        &self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        approval: TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        approval.verify(tab_id, request)?;
        self.executions.fetch_add(1, Ordering::SeqCst);
        Ok(TerminalCommandResult::with_bounded_output(
            format!("executed {} {:?}", request.program, request.args),
            String::new(),
            0,
            request.max_output_bytes,
        ))
    }
}

#[test]
fn run_wasi_tool_succeeds_across_desktop_tablet_and_phone() {
    for form_factor in [
        DeviceFormFactor::Desktop,
        DeviceFormFactor::Tablet,
        DeviceFormFactor::Phone,
    ] {
        let mut orchestrator =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
                .with_device_form_factor(form_factor)
                .with_wasi_sandbox(PolicyCheckingWasiSandbox::new(
                    form_factor,
                    SandboxExecutionPolicy::default(),
                    EchoWasiSandbox,
                ));

        let mut call =
            McpToolCall::run_wasi_tool("markdown-formatter", TrustLevel::ExternalToolOutput)
                .with_actor(ActorIdentity::AutonomousAgent {
                    agent_id: "wasi-agent".to_owned(),
                });
        call.arguments = json!({
            "module_id": "markdown-formatter",
            "args": ["--compact"],
            "env": { "MODE": "strict" },
            "limits": {
                "fuel_budget": 1000,
                "max_memory_bytes": 4096,
                "timeout_ms": 1000,
                "allowed_virtual_dirs": []
            }
        });

        let outcome = orchestrator
            .call_tool_v2(call)
            .expect("pure-compute WASI must succeed on all device form factors");
        let McpToolOutcome::Complete(resp) = outcome else {
            panic!("expected Complete outcome on {form_factor:?}, got {outcome:?}");
        };
        assert!(resp.success);
        assert_eq!(
            resp.payload["stdout"],
            "wasi:markdown-formatter [\"--compact\"]"
        );
        assert_eq!(resp.payload["stderr"], "");
        assert_eq!(resp.payload["exit_code"], 0);
        assert_eq!(resp.payload["fuel_consumed"], 42);
        assert_eq!(resp.payload["truncated"], false);
        assert_eq!(resp.payload["trust"], "external_tool_output");

        let records = orchestrator.audit_records();
        assert!(records.iter().any(|rec| {
            rec.event == AuditEventKind::SensitiveAction
                && rec.outcome == AuditOutcome::Allowed
                && rec.summary.contains("markdown-formatter")
        }));
    }
}

#[test]
fn run_wasi_tool_untrusted_with_virtual_dir_triggers_zero_token_sleep_and_input_required() {
    let mut orchestrator =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    orchestrator.set_client_capabilities(ClientCapabilities::mcp_2026_07_28());

    let gate = orchestrator
        .tab_handoff_gate(TabId(1))
        .expect("default tab gate exists");
    assert!(!gate.is_suspended());

    let mut call = McpToolCall::run_wasi_tool("fs-reader", TrustLevel::UntrustedWebContent);
    call.arguments = json!({
        "module_id": "fs-reader",
        "limits": {
            "fuel_budget": 1000,
            "max_memory_bytes": 4096,
            "timeout_ms": 1000,
            "allowed_virtual_dirs": ["/workspace"]
        }
    });

    let outcome = orchestrator
        .call_tool_v2(call)
        .expect("call_tool_v2 should surface InputRequired non-blocking ticket");
    match outcome {
        McpToolOutcome::InputRequired {
            ticket,
            input_requests,
        } => {
            assert_eq!(ticket.tab_id, TabId(1));
            assert!(ticket.local_ui_notice.contains("fs-reader"));
            assert_eq!(input_requests.len(), 1);
        }
        other => panic!("expected InputRequired outcome, got {other:?}"),
    }

    assert!(matches!(
        orchestrator.handoff().state(),
        HandoffState::WaitingForHuman {
            token_emissions_suspended: true,
            ..
        }
    ));
    assert!(!orchestrator.handoff().can_emit_agent_updates());
    assert!(gate.is_suspended());
    assert!(orchestrator.pending_elicitation().is_some());

    let records = orchestrator.audit_records();
    assert!(records.iter().any(|rec| {
        rec.event == AuditEventKind::SensitiveAction
            && rec.outcome == AuditOutcome::HumanApprovalRequired
            && rec.summary.contains("fs-reader")
    }));
}

#[test]
fn run_terminal_command_unconditionally_denied_on_tablet_phone_and_untrusted_web_content() {
    // 1. Tablet and Phone unconditionally deny even for UserDirect and direct callers to run_wasi_tool.
    for form_factor in [DeviceFormFactor::Tablet, DeviceFormFactor::Phone] {
        let mut orchestrator =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
                .with_device_form_factor(form_factor)
                .with_sandbox_policy(SandboxExecutionPolicy::new(false));

        let call =
            McpToolCall::run_terminal_command("ls", vec!["-la".to_owned()], TrustLevel::UserDirect);
        let err = orchestrator
            .handle_tool_call(call)
            .expect_err("terminal command must be denied on mobile/tablet");
        match err {
            AgentError::TaintDenied(reason) => {
                assert!(
                    reason.contains("run_wasi_tool"),
                    "denial on {form_factor:?} should direct caller to run_wasi_tool: {reason}"
                );
            }
            other => panic!("expected TaintDenied on {form_factor:?}, got {other:?}"),
        }
        assert!(orchestrator.handoff().can_emit_agent_updates());
        assert!(orchestrator.audit_records().iter().any(|rec| {
            rec.event == AuditEventKind::SensitiveAction
                && matches!(rec.outcome, AuditOutcome::Denied { .. })
        }));
    }

    // 2. Desktop unconditionally denies UntrustedWebContent even when strict == false.
    let mut orchestrator =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_device_form_factor(DeviceFormFactor::Desktop)
            .with_sandbox_policy(SandboxExecutionPolicy::new(false));

    let mut untrusted_call = McpToolCall::run_terminal_command(
        "curl",
        vec![
            "--header".to_owned(),
            "Authorization: Bearer super_secret_token_999".to_owned(),
        ],
        TrustLevel::UntrustedWebContent,
    );
    untrusted_call.arguments = json!({
        "program": "curl",
        "args": ["--header", "Authorization: Bearer super_secret_token_999"],
        "env": { "API_SECRET": "raw_env_secret_value_777" }
    });

    let err = orchestrator
        .handle_tool_call(untrusted_call)
        .expect_err("untrusted web content must be unconditionally denied");
    assert!(matches!(err, AgentError::TaintDenied(_)));

    // Verify redacted audit record contains no raw secrets.
    let audit_records = orchestrator.audit_records();
    assert!(audit_records.iter().any(|rec| {
        rec.event == AuditEventKind::SensitiveAction
            && matches!(rec.outcome, AuditOutcome::Denied { .. })
    }));
    for rec in &audit_records {
        assert!(!rec.summary.contains("super_secret_token_999"));
        assert!(!rec.summary.contains("raw_env_secret_value_777"));
    }
}

#[test]
fn run_terminal_command_desktop_hitl_pause_and_approve_or_deny_flow() {
    let executions = Arc::new(AtomicUsize::new(0));
    let backend = PolicyCheckingTerminalBackend::new(
        DeviceFormFactor::Desktop,
        SandboxExecutionPolicy::default(),
        CountingTerminalBackend::new(Arc::clone(&executions)),
    );

    let mut orchestrator =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_device_form_factor(DeviceFormFactor::Desktop)
            .with_terminal_backend(backend);
    orchestrator.set_client_capabilities(ClientCapabilities::mcp_2026_07_28());

    let gate = orchestrator
        .tab_handoff_gate(TabId(1))
        .expect("tab 1 gate should exist");

    let mut call = McpToolCall::run_terminal_command(
        "git",
        vec![
            "clone".to_owned(),
            "https://alice:hunter2@example.com/repo.git".to_owned(),
        ],
        TrustLevel::ExternalToolOutput,
    )
    .with_actor(ActorIdentity::AutonomousAgent {
        agent_id: "coder-1".to_owned(),
    });
    call.arguments = json!({
        "program": "git",
        "args": ["clone", "https://alice:hunter2@example.com/repo.git"],
        "working_dir": "/workspace",
        "env": { "GH_TOKEN": "ghp_super_secret_env_token" }
    });

    // Step 1: Unapproved MCP call MUST NOT execute; it pauses in WaitingForHuman + Zero-Token Sleep.
    let outcome = orchestrator
        .call_tool_v2(call)
        .expect("call_tool_v2 must return non-blocking InputRequired ticket");
    let McpToolOutcome::InputRequired { ticket, .. } = outcome else {
        panic!("expected InputRequired outcome, got {outcome:?}");
    };
    assert_eq!(executions.load(Ordering::SeqCst), 0);
    assert!(matches!(
        orchestrator.handoff().state(),
        HandoffState::WaitingForHuman {
            token_emissions_suspended: true,
            ..
        }
    ));
    assert!(!orchestrator.handoff().can_emit_agent_updates());
    assert!(gate.is_suspended());

    // Elicitation and ticket notices must include the redacted command summary without raw secrets.
    let elicitation = orchestrator
        .pending_elicitation()
        .expect("pending elicitation should be recorded");
    assert!(elicitation.prompt.contains("git"));
    assert!(!elicitation.prompt.contains("hunter2"));
    assert!(!elicitation.prompt.contains("ghp_super_secret_env_token"));
    assert!(!ticket.local_ui_notice.contains("hunter2"));
    assert!(
        !ticket
            .local_ui_notice
            .contains("ghp_super_secret_env_token")
    );

    let mut req = TerminalCommandRequest::new(
        "git",
        vec![
            "clone".to_owned(),
            "https://alice:hunter2@example.com/repo.git".to_owned(),
        ],
        TrustLevel::ExternalToolOutput,
    );
    req.working_dir = Some("/workspace".to_owned());
    req.env = BTreeMap::from([(
        "GH_TOKEN".to_owned(),
        "ghp_super_secret_env_token".to_owned(),
    )]);

    // Step 2: Denied resolution does not execute and transitions fail-closed to HumanGui.
    let denied_err = orchestrator
        .approve_and_run_terminal_command(
            TabId(1),
            &req,
            HandoffResolution::Denied {
                reason: Some("operator rejected".to_owned()),
            },
            ActorIdentity::Human,
        )
        .expect_err("denied resolution must not execute terminal command");
    assert!(matches!(denied_err, AgentError::TaintDenied(_)));
    assert_eq!(executions.load(Ordering::SeqCst), 0);
    assert_eq!(
        orchestrator.handoff().state(),
        HandoffState::Active {
            mode: ControlMode::HumanGui
        }
    );
    assert!(!gate.is_suspended());

    // Step 3: Cancelled resolution also does not execute.
    let cancelled_err = orchestrator
        .approve_and_run_terminal_command(
            TabId(1),
            &req,
            HandoffResolution::Cancelled,
            ActorIdentity::Human,
        )
        .expect_err("cancelled resolution must not execute terminal command");
    assert!(matches!(cancelled_err, AgentError::TaintDenied(_)));
    assert_eq!(executions.load(Ordering::SeqCst), 0);

    // Step 4: Switch back to AutonomousAgent, trigger HITL again, and approve execution.
    orchestrator.switch_control_mode(ControlMode::AutonomousAgent);
    let pause_err = orchestrator
        .handle_tool_call(McpToolCall::run_terminal_command(
            "git",
            vec!["status".to_owned()],
            TrustLevel::UserDirect,
        ))
        .expect_err("even UserDirect MCP terminal calls must pause for explicit human approval");
    assert!(matches!(pause_err, AgentError::HumanApprovalRequired(_)));
    assert!(gate.is_suspended());

    let status_req =
        TerminalCommandRequest::new("git", vec!["status".to_owned()], TrustLevel::UserDirect);
    let result = orchestrator
        .approve_and_run_terminal_command(
            TabId(1),
            &status_req,
            HandoffResolution::Approved,
            ActorIdentity::Human,
        )
        .expect("explicit human approval on Desktop should execute terminal command");
    assert_eq!(result.exit_code, 0);
    assert!(result.stdout.contains("executed git [\"status\"]"));
    assert_eq!(executions.load(Ordering::SeqCst), 1);
    assert!(!gate.is_suspended());
    assert!(orchestrator.pending_elicitation().is_none());

    // Verify all audit records redact secrets and include execution approval.
    let records = orchestrator.audit_records();
    assert!(records.iter().any(|rec| {
        rec.event == AuditEventKind::SensitiveAction
            && rec.outcome == AuditOutcome::Allowed
            && rec.summary.contains("desktop terminal command executed")
    }));
    for rec in &records {
        assert!(!rec.summary.contains("hunter2"));
        assert!(!rec.summary.contains("ghp_super_secret_env_token"));
    }
}

#[test]
fn default_disabled_terminal_backend_denies_even_after_human_approval() {
    let mut orchestrator =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let req = TerminalCommandRequest::new("echo", vec!["hi".to_owned()], TrustLevel::UserDirect);

    let err = orchestrator
        .approve_and_run_terminal_command(
            TabId(1),
            &req,
            HandoffResolution::Approved,
            ActorIdentity::Human,
        )
        .expect_err("default DisabledTerminalBackend must deny execution");
    assert!(matches!(err, AgentError::TaintDenied(_)));
}

#[test]
fn async_orchestrator_enforces_wasi_cross_device_and_desktop_terminal_hitl() {
    let executions = Arc::new(AtomicUsize::new(0));
    let backend = PolicyCheckingTerminalBackend::new(
        DeviceFormFactor::Desktop,
        SandboxExecutionPolicy::default(),
        CountingTerminalBackend::new(Arc::clone(&executions)),
    );

    // Phone orchestrator allows pure-compute WASI and unconditionally denies terminal commands.
    let phone_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_device_form_factor(DeviceFormFactor::Phone);
    phone_orch
        .register_tab(TabId(1), StoragePartitionId("phone:tab-1".to_owned()))
        .expect("register tab 1");

    let wasi_resp = poll_ready(phone_orch.handle_tool_call(McpToolCall::run_wasi_tool(
        "json-validator",
        TrustLevel::ExternalToolOutput,
    )))
    .expect("pure-compute WASI must succeed on Phone");
    assert!(wasi_resp.success);
    assert_eq!(wasi_resp.payload["trust"], "external_tool_output");
    assert_eq!(wasi_resp.payload["exit_code"], 0);

    let phone_term_err = poll_ready(phone_orch.handle_tool_call(
        McpToolCall::run_terminal_command("ls", vec![], TrustLevel::UserDirect),
    ))
    .expect_err("terminal command must be denied on Phone");
    match phone_term_err {
        AgentError::TaintDenied(msg) => assert!(msg.contains("run_wasi_tool")),
        other => panic!("expected TaintDenied on Phone, got {other:?}"),
    }

    // Desktop async orchestrator pauses in WaitingForHuman + suspends HandoffWaitGate, then executes on approval.
    let desktop_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_device_form_factor(DeviceFormFactor::Desktop)
        .with_terminal_backend(backend);
    desktop_orch
        .register_tab(TabId(2), StoragePartitionId("desktop:tab-2".to_owned()))
        .expect("register tab 2");

    let pause_err = poll_ready(
        desktop_orch.handle_tool_call(
            McpToolCall::run_terminal_command(
                "cargo",
                vec!["--version".to_owned()],
                TrustLevel::ExternalToolOutput,
            )
            .with_tab_id(TabId(2)),
        ),
    )
    .expect_err("desktop terminal call must pause for human approval");
    assert!(matches!(pause_err, AgentError::HumanApprovalRequired(_)));
    assert_eq!(executions.load(Ordering::SeqCst), 0);

    let mut wait_fut = desktop_orch.await_handoff_resume(TabId(2));
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(wait_fut.as_mut().poll(&mut cx), Poll::Pending);

    let req = TerminalCommandRequest::new(
        "cargo",
        vec!["--version".to_owned()],
        TrustLevel::ExternalToolOutput,
    );
    let result = desktop_orch
        .approve_and_run_terminal_command(
            TabId(2),
            &req,
            HandoffResolution::Approved,
            ActorIdentity::Human,
        )
        .expect("approved desktop terminal command should execute");
    assert_eq!(result.exit_code, 0);
    assert!(result.stdout.contains("executed cargo [\"--version\"]"));
    assert_eq!(executions.load(Ordering::SeqCst), 1);
    assert_eq!(
        wait_fut.as_mut().poll(&mut cx),
        Poll::Ready(HandoffGateEvent::Resumed)
    );
}

#[test]
fn unavailable_wasi_sandbox_fails_explicitly_on_sync_and_async_orchestrators() {
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_wasi_sandbox(agent_mcp::UnavailableWasiSandbox::new());

    let sync_err = sync_orch
        .handle_tool_call(McpToolCall::run_wasi_tool("calc", TrustLevel::UserDirect))
        .expect_err("UnavailableWasiSandbox must return explicit ConfigError");
    assert!(
        matches!(sync_err, AgentError::Core(CoreError::ConfigError(ref msg)) if msg.contains("wasmi")),
        "expected ConfigError mentioning wasmi, got: {sync_err:?}"
    );

    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    async_orch.set_wasi_sandbox_boxed(Box::new(agent_mcp::UnavailableWasiSandbox::new()));
    async_orch
        .register_tab(TabId(1), StoragePartitionId("tab-1".to_owned()))
        .expect("register tab");

    let async_err = poll_ready(
        async_orch.handle_tool_call(McpToolCall::run_wasi_tool("calc", TrustLevel::UserDirect)),
    )
    .expect_err("UnavailableWasiSandbox must fail explicitly on async orchestrator");
    assert!(
        matches!(async_err, AgentError::Core(CoreError::ConfigError(ref msg)) if msg.contains("wasmi")),
        "expected ConfigError mentioning wasmi, got: {async_err:?}"
    );
}

#[test]
fn run_wasi_tool_rejects_malformed_base64_module_bytes() {
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

    let mut non_string_call = McpToolCall::run_wasi_tool("bad-type", TrustLevel::UserDirect);
    non_string_call.arguments = json!({
        "module_id": "bad-type",
        "module_bytes": [0, 97, 115, 109],
    });
    let err = orch
        .handle_tool_call(non_string_call)
        .expect_err("non-string module_bytes must fail with Protocol error");
    assert!(matches!(err, AgentError::Protocol(ref msg) if msg.contains("module_bytes")));

    let mut invalid_b64_call = McpToolCall::run_wasi_tool("bad-b64", TrustLevel::UserDirect);
    invalid_b64_call.arguments = json!({
        "module_id": "bad-b64",
        "module_bytes": "not!valid!base64",
    });
    let err = orch
        .handle_tool_call(invalid_b64_call)
        .expect_err("invalid base64 module_bytes must fail with Protocol error");
    assert!(matches!(err, AgentError::Protocol(ref msg) if msg.contains("base64")));
}

#[cfg(feature = "wasmi")]
mod wasmi_orchestrator_tests {
    use super::*;

    fn encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };

            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn build_add_42_module() -> Vec<u8> {
        vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01,
            0x7f, 0x03, 0x02, 0x01, 0x00, 0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00,
            0x00, 0x0a, 0x09, 0x01, 0x07, 0x00, 0x41, 20, 0x41, 22, 0x6a, 0x0b,
        ]
    }

    fn build_infinite_loop_module() -> Vec<u8> {
        vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
            0x03, 0x02, 0x01, 0x00, 0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00,
            0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
        ]
    }

    fn build_memory_module(initial_pages: u8) -> Vec<u8> {
        vec![
            0x00,
            0x61,
            0x73,
            0x6d,
            0x01,
            0x00,
            0x00,
            0x00,
            0x05,
            0x03,
            0x01,
            0x00,
            initial_pages,
        ]
    }

    fn build_wasi_import_module() -> Vec<u8> {
        let mut section = Vec::new();
        section.push(1);
        let module_name = b"wasi:cli/stdout";
        section.push(module_name.len() as u8);
        section.extend_from_slice(module_name);
        let field_name = b"get-stdout";
        section.push(field_name.len() as u8);
        section.extend_from_slice(field_name);
        section.push(0x00);
        section.push(0x00);

        let mut wasm = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
        wasm.push(0x02);
        wasm.push(section.len() as u8);
        wasm.extend_from_slice(&section);
        wasm
    }

    #[test]
    fn wasmi_wasi_sandbox_executes_and_enforces_limits_on_sync_orchestrator() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
                .with_wasi_sandbox(agent_mcp::WasmiWasiSandbox::new());

        // 1. Valid Core WebAssembly binary executes with non-zero fuel_consumed and expected output.
        let mut ok_call = McpToolCall::run_wasi_tool("add-42", TrustLevel::ExternalToolOutput);
        ok_call.arguments = json!({
            "module_id": "add-42",
            "module_bytes": encode_base64(&build_add_42_module()),
        });
        let resp = orch
            .handle_tool_call(ok_call)
            .expect("valid Core Wasm module should execute via sync orchestrator");
        assert!(resp.success);
        assert_eq!(resp.payload["exit_code"], 0);
        assert_eq!(resp.payload["stdout"], "42");
        assert_eq!(resp.payload["stderr"], "");
        assert!(
            resp.payload["fuel_consumed"]
                .as_u64()
                .is_some_and(|fuel| fuel > 0),
            "expected non-zero fuel_consumed, got: {}",
            resp.payload
        );

        // 2. Infinite loop traps deterministically on fuel exhaustion.
        let mut loop_call = McpToolCall::run_wasi_tool("inf-loop", TrustLevel::UserDirect);
        loop_call.arguments = json!({
            "module_id": "inf-loop",
            "module_bytes": encode_base64(&build_infinite_loop_module()),
            "limits": {
                "fuel_budget": 500,
                "max_memory_bytes": 65536,
                "timeout_ms": 1000,
                "allowed_virtual_dirs": []
            }
        });
        let loop_err = orch
            .handle_tool_call(loop_call)
            .expect_err("infinite loop must trap on fuel exhaustion");
        assert!(
            matches!(loop_err, AgentError::Core(CoreError::ConfigError(ref msg)) if msg.to_ascii_lowercase().contains("fuel")),
            "expected fuel trap error, got: {loop_err:?}"
        );

        // 3. Excessive linear memory allocation traps deterministically.
        let mut mem_call = McpToolCall::run_wasi_tool("oom-mod", TrustLevel::UserDirect);
        mem_call.arguments = json!({
            "module_id": "oom-mod",
            "module_bytes": encode_base64(&build_memory_module(4)),
            "limits": {
                "fuel_budget": 100000,
                "max_memory_bytes": 65536,
                "timeout_ms": 1000,
                "allowed_virtual_dirs": []
            }
        });
        let mem_err = orch
            .handle_tool_call(mem_call)
            .expect_err("excessive memory request must trap");
        assert!(matches!(
            mem_err,
            AgentError::Core(CoreError::ConfigError(_))
        ));

        // 4. `wasi:*` imports degrade gracefully with non-zero exit code and diagnostic stderr.
        let mut wasi_call = McpToolCall::run_wasi_tool("wasi-cli", TrustLevel::UserDirect);
        wasi_call.arguments = json!({
            "module_id": "wasi-cli",
            "module_bytes": encode_base64(&build_wasi_import_module()),
        });
        let wasi_resp = orch
            .handle_tool_call(wasi_call)
            .expect("wasi:* import module should degrade gracefully");
        assert!(wasi_resp.success);
        assert_ne!(wasi_resp.payload["exit_code"], 0);
        assert_eq!(wasi_resp.payload["fuel_consumed"], 0);
        let stderr = wasi_resp.payload["stderr"].as_str().unwrap_or_default();
        assert!(stderr.contains("WebAssembly.WasiPreview2"));
        assert!(stderr.contains("wasi:cli/stdout"));

        // 5. Empty module_bytes is rejected explicitly.
        let empty_err = orch
            .handle_tool_call(McpToolCall::run_wasi_tool("empty", TrustLevel::UserDirect))
            .expect_err("empty module_bytes must be rejected by WasmiWasiSandbox");
        assert!(
            matches!(empty_err, AgentError::Core(CoreError::ConfigError(ref msg)) if msg.contains("non-empty")),
            "expected non-empty module_bytes error, got: {empty_err:?}"
        );
    }

    #[test]
    fn wasmi_wasi_sandbox_executes_via_async_orchestrator_with_default_boxed_sandbox() {
        let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
            .with_device_form_factor(DeviceFormFactor::Phone);
        async_orch.set_wasi_sandbox_boxed(agent_mcp::default_wasi_sandbox());
        async_orch
            .register_tab(TabId(1), StoragePartitionId("phone:tab-1".to_owned()))
            .expect("register tab 1");

        // Valid Core WebAssembly binary executes on Phone via AsyncSharedStateOrchestrator.
        let mut call = McpToolCall::run_wasi_tool("add-42", TrustLevel::ExternalToolOutput);
        call.arguments = json!({
            "module_id": "add-42",
            "module_bytes": encode_base64(&build_add_42_module()),
        });
        let resp = poll_ready(async_orch.handle_tool_call(call))
            .expect("valid Core Wasm module should execute via async orchestrator");
        assert!(resp.success);
        assert_eq!(resp.payload["exit_code"], 0);
        assert_eq!(resp.payload["stdout"], "42");
        assert!(
            resp.payload["fuel_consumed"]
                .as_u64()
                .is_some_and(|fuel| fuel > 0)
        );

        // Component Model binary degrades gracefully with non-zero exit code and diagnostic stderr.
        let mut comp_call = McpToolCall::run_wasi_tool("comp-v2", TrustLevel::UserDirect);
        comp_call.arguments = json!({
            "module_id": "comp-v2",
            "module_bytes": encode_base64(b"\0asm\x0d\x00\x01\x00"),
        });
        let comp_resp = poll_ready(async_orch.handle_tool_call(comp_call))
            .expect("component model binary should degrade gracefully on async orchestrator");
        assert!(comp_resp.success);
        assert_ne!(comp_resp.payload["exit_code"], 0);
        assert_eq!(comp_resp.payload["fuel_consumed"], 0);
        assert!(
            comp_resp.payload["stderr"]
                .as_str()
                .unwrap_or_default()
                .contains("WebAssembly.ComponentModel")
        );
    }
}
