#![forbid(unsafe_code)]

use std::pin::pin;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, AsyncMcpServerInterface, AsyncSharedStateOrchestrator, ClientCapabilities,
    McpServerInterface, McpToolCall, McpToolOutcome, SharedStateOrchestrator, SubscriptionEvent,
    SubscriptionEventKind, SubscriptionFilter,
};
use browser_core::{
    ControlMode, CoreError, DeviceFormFactor, HandoffResolution, SandboxExecutionPolicy,
    StoragePartitionId, TabId, TerminalApprovalToken, TerminalBackend, TerminalCommandRequest,
    TerminalCommandResult, TrustLevel, WasiExecutionRequest, WasiExecutionResult,
    WasiResourceLimits, WasiSandbox,
};
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn block_on_ready<F: std::future::Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

/// Recording [`WasiSandbox`] that captures the effective limits & call count passed by `run_wasi_tool`.
struct RecordingWasiSandbox {
    calls: Arc<AtomicUsize>,
    observed_limits: Arc<Mutex<Option<WasiResourceLimits>>>,
}

impl WasiSandbox for RecordingWasiSandbox {
    fn execute_wasi(
        &self,
        _request: &WasiExecutionRequest,
        limits: &WasiResourceLimits,
    ) -> Result<WasiExecutionResult, CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.observed_limits.lock().unwrap() = Some(limits.clone());
        Ok(WasiExecutionResult {
            stdout: "ok".to_owned(),
            stderr: String::new(),
            exit_code: 0,
            fuel_consumed: 10,
            truncated: false,
        })
    }
}

/// Recording [`TerminalBackend`] that verifies the HITL token and returns bounded output.
struct RecordingTerminalBackend {
    calls: Arc<AtomicUsize>,
    stdout: String,
}

impl TerminalBackend for RecordingTerminalBackend {
    fn execute_command(
        &self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        approval: TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        approval.verify(tab_id, request)?;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(TerminalCommandResult::with_bounded_output(
            self.stdout.clone(),
            String::new(),
            0,
            request.max_output_bytes,
        ))
    }
}

#[test]
fn run_wasi_tool_clamps_limits_to_host_ceilings_sync_and_async() {
    let host_limits = WasiResourceLimits {
        fuel_budget: 25_000,
        max_memory_bytes: 2 * 1024 * 1024,
        timeout_ms: 400,
        allowed_virtual_dirs: vec!["/sandbox".to_owned()],
    };

    // Sync orchestrator test
    let sync_calls = Arc::new(AtomicUsize::new(0));
    let sync_observed = Arc::new(Mutex::new(None));
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
        .with_wasi_limits(host_limits.clone())
        .with_wasi_sandbox(RecordingWasiSandbox {
            calls: Arc::clone(&sync_calls),
            observed_limits: Arc::clone(&sync_observed),
        });

    let mut call = McpToolCall::run_wasi_tool("tool-clamp", TrustLevel::UserDirect);
    call.arguments["limits"] = serde_json::json!({
        "fuel_budget": 9_000_000,
        "max_memory_bytes": 64 * 1024 * 1024,
        "timeout_ms": 20_000,
        "allowed_virtual_dirs": ["/sandbox", "/extra-dir"]
    });

    let response = orch
        .handle_tool_call(call.clone())
        .expect("clamped WASI tool call should succeed");
    assert!(response.success);
    assert_eq!(sync_calls.load(Ordering::SeqCst), 1);

    let clamped = sync_observed
        .lock()
        .unwrap()
        .clone()
        .expect("sandbox must have observed clamped limits");
    assert_eq!(clamped.fuel_budget, 25_000);
    assert_eq!(clamped.max_memory_bytes, 2 * 1024 * 1024);
    assert_eq!(clamped.timeout_ms, 400);
    assert_eq!(clamped.allowed_virtual_dirs, vec!["/sandbox".to_owned()]);

    // Async orchestrator parity test
    let async_calls = Arc::new(AtomicUsize::new(0));
    let async_observed = Arc::new(Mutex::new(None));
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_initial_mode(ControlMode::AutonomousAgent)
        .with_wasi_limits(host_limits);
    async_orch
        .register_tab(TabId(1), StoragePartitionId("tab-1".to_owned()))
        .unwrap();
    async_orch.set_wasi_sandbox(RecordingWasiSandbox {
        calls: Arc::clone(&async_calls),
        observed_limits: Arc::clone(&async_observed),
    });

    let async_response = block_on_ready(async_orch.handle_tool_call(call))
        .expect("async clamped WASI tool call should succeed");
    assert!(async_response.success);
    assert_eq!(async_calls.load(Ordering::SeqCst), 1);
    let async_clamped = async_observed.lock().unwrap().clone().unwrap();
    assert_eq!(async_clamped, clamped);
}

#[test]
fn run_wasi_tool_rejects_malformed_or_mismatched_module_sha256_before_sandbox_compilation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::new(Mutex::new(None));
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
        .with_wasi_sandbox(RecordingWasiSandbox {
            calls: Arc::clone(&calls),
            observed_limits: Arc::clone(&observed),
        });

    let wasm_b64 = agent_mcp::wasi_runtime::encode_base64(b"\0asm\x01\0\0\0");

    // 1. Non-hex sha256 rejected fail-closed before sandbox runs
    let mut bad_hex = McpToolCall::run_wasi_tool("tool-sha", TrustLevel::UserDirect)
        .with_wasi_module_bytes_base64(wasm_b64.clone());
    bad_hex.arguments["module_sha256"] = serde_json::json!("not-valid-hex");
    let err = orch
        .handle_tool_call(bad_hex)
        .expect_err("malformed hex module_sha256 must fail closed");
    assert!(matches!(err, AgentError::Core(CoreError::ConfigError(_))));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 2. Wrong 64-hex digest rejected fail-closed before sandbox runs
    let mut wrong_digest = McpToolCall::run_wasi_tool("tool-sha", TrustLevel::UserDirect)
        .with_wasi_module_bytes_base64(wasm_b64);
    wrong_digest.arguments["module_sha256"] = serde_json::json!("0".repeat(64));
    let err = orch
        .handle_tool_call(wrong_digest)
        .expect_err("mismatched module_sha256 must fail closed");
    assert!(err.to_string().contains("SHA-256 verification failed"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn mcp_run_terminal_command_executes_on_human_approval_and_publishes_result_sync_and_async() {
    // Sync orchestrator end-to-end test
    let term_calls = Arc::new(AtomicUsize::new(0));
    let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
        .with_device_form_factor(DeviceFormFactor::Desktop)
        .with_sandbox_policy(SandboxExecutionPolicy::new(true).with_desktop_terminal(true))
        .with_terminal_backend(RecordingTerminalBackend {
            calls: Arc::clone(&term_calls),
            stdout: "hello-approved-terminal".to_owned(),
        });
    orch.set_client_capabilities(ClientCapabilities::mcp_2026_07_28());

    // Untrusted web content is denied fail-closed immediately
    let untrusted = McpToolCall::run_terminal_command(
        "echo",
        vec!["nope".to_owned()],
        TrustLevel::UntrustedWebContent,
    );
    let err = orch
        .call_tool_v2(untrusted)
        .expect_err("untrusted terminal request must be denied");
    assert!(matches!(err, AgentError::TaintDenied(_)));
    assert_eq!(term_calls.load(Ordering::SeqCst), 0);

    // Trusted request pauses for human approval and binds the pending terminal command to the ticket
    let call =
        McpToolCall::run_terminal_command("echo", vec!["hi".to_owned()], TrustLevel::UserDirect);
    let outcome = orch
        .call_tool_v2(call)
        .expect("trusted desktop terminal request should pause for human approval");
    let ticket = match outcome {
        McpToolOutcome::InputRequired { ticket, .. } => ticket,
        other => panic!("expected InputRequired outcome, got {other:?}"),
    };
    assert_eq!(term_calls.load(Ordering::SeqCst), 0);

    // Human approves -> terminal executes and publishes TerminalCommandCompleted + completed record
    orch.resolve_handoff(HandoffResolution::Approved, None)
        .expect("human approval should succeed");
    assert_eq!(term_calls.load(Ordering::SeqCst), 1);

    let events = orch.drain_subscription_events(&SubscriptionFilter {
        event_kinds: vec![SubscriptionEventKind::TerminalCommandCompleted],
        ..SubscriptionFilter::default()
    });
    assert_eq!(events.len(), 1);
    match &events[0] {
        SubscriptionEvent::TerminalCommandCompleted {
            handoff_id,
            tab_id,
            result,
        } => {
            assert_eq!(handoff_id, &ticket.handoff_id);
            assert_eq!(*tab_id, ticket.tab_id);
            assert_eq!(result.stdout, "hello-approved-terminal");
            assert_eq!(result.exit_code, 0);
        }
        other => panic!("unexpected event: {other:?}"),
    }

    // Completed handoff resource and resume_handoff both surface terminal_result
    let resource_uri = format!("browser://session/handoff/{}", ticket.handoff_id);
    let resource = orch
        .read_resource(&resource_uri)
        .expect("completed handoff resource should be readable");
    let resource_text = resource["contents"][0]["text"]
        .as_str()
        .expect("resource should have text JSON content");
    let resource_json: serde_json::Value =
        serde_json::from_str(resource_text).expect("resource text should be valid JSON");
    assert_eq!(
        resource_json["terminal_result"]["stdout"],
        "hello-approved-terminal"
    );

    let resumed = orch
        .call_tool_v2(McpToolCall::resume_handoff(
            &ticket.handoff_id,
            &ticket.request_state,
        ))
        .expect("resume_handoff should succeed");
    match resumed {
        McpToolOutcome::Complete(resp) => {
            assert_eq!(
                resp.payload["terminal_result"]["stdout"],
                "hello-approved-terminal"
            );
            assert!(resp.payload["terminal_error"].is_null());
        }
        other => panic!("expected Complete outcome, got {other:?}"),
    }

    // Human denial does NOT execute the terminal command and records terminal_error
    let denied_call = McpToolCall::run_terminal_command(
        "echo",
        vec!["blocked".to_owned()],
        TrustLevel::UserDirect,
    );
    let denied_ticket = match orch.call_tool_v2(denied_call).unwrap() {
        McpToolOutcome::InputRequired { ticket, .. } => ticket,
        other => panic!("expected InputRequired, got {other:?}"),
    };
    orch.resolve_handoff(
        HandoffResolution::Denied {
            reason: Some("operator rejected command".to_owned()),
        },
        Some(ControlMode::AutonomousAgent),
    )
    .expect("human denial should resolve handoff");
    assert_eq!(
        term_calls.load(Ordering::SeqCst),
        1,
        "denied terminal command must not execute"
    );
    let denied_resumed = orch
        .call_tool_v2(McpToolCall::resume_handoff(
            &denied_ticket.handoff_id,
            &denied_ticket.request_state,
        ))
        .unwrap();
    match denied_resumed {
        McpToolOutcome::Complete(resp) => {
            assert!(resp.payload["terminal_result"].is_null());
            assert!(resp.payload["terminal_error"].is_string());
        }
        other => panic!("expected Complete outcome, got {other:?}"),
    }

    // Async orchestrator parity test
    let async_term_calls = Arc::new(AtomicUsize::new(0));
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_initial_mode(ControlMode::AutonomousAgent);
    async_orch
        .register_tab(TabId(1), StoragePartitionId("tab-1".to_owned()))
        .unwrap();
    async_orch.set_device_form_factor(DeviceFormFactor::Desktop);
    async_orch.set_sandbox_policy(SandboxExecutionPolicy::new(true).with_desktop_terminal(true));
    async_orch.set_terminal_backend(RecordingTerminalBackend {
        calls: Arc::clone(&async_term_calls),
        stdout: "async-approved-terminal".to_owned(),
    });
    async_orch.set_client_capabilities(ClientCapabilities::mcp_2026_07_28());

    let async_outcome = block_on_ready(async_orch.call_tool_v2(McpToolCall::run_terminal_command(
        "echo",
        vec!["async".to_owned()],
        TrustLevel::UserDirect,
    )))
    .unwrap();
    let async_ticket = match async_outcome {
        McpToolOutcome::InputRequired { ticket, .. } => ticket,
        other => panic!("expected InputRequired, got {other:?}"),
    };
    async_orch
        .resolve_handoff(async_ticket.tab_id, HandoffResolution::Approved, None)
        .unwrap();
    assert_eq!(async_term_calls.load(Ordering::SeqCst), 1);

    let async_events = async_orch.drain_subscription_events(&SubscriptionFilter {
        event_kinds: vec![SubscriptionEventKind::TerminalCommandCompleted],
        ..SubscriptionFilter::default()
    });
    assert_eq!(async_events.len(), 1);
}
