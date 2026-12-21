#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use agent_mcp::{McpServerInterface, McpToolCall};
use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{
    BrowserConfig, ControlMode, CoreError, TrustLevel, ViewportSize, WasiExecutionRequest,
    WasiExecutionResult, WasiResourceLimits, WasiSandbox,
};

struct ObservingWasiSandbox {
    observed_limits: Arc<Mutex<Option<WasiResourceLimits>>>,
}

impl WasiSandbox for ObservingWasiSandbox {
    fn execute_wasi(
        &self,
        _request: &WasiExecutionRequest,
        limits: &WasiResourceLimits,
    ) -> Result<WasiExecutionResult, CoreError> {
        *self.observed_limits.lock().unwrap() = Some(limits.clone());
        Ok(WasiExecutionResult {
            stdout: "ok".to_owned(),
            stderr: String::new(),
            exit_code: 0,
            fuel_consumed: 1,
            truncated: false,
        })
    }
}

#[test]
fn browser_app_with_wasi_limits_clamps_mcp_run_wasi_tool_requests() {
    let observed = Arc::new(Mutex::new(None));
    let strict_limits = WasiResourceLimits {
        fuel_budget: 12_345,
        max_memory_bytes: 1024 * 1024,
        timeout_ms: 250,
        allowed_virtual_dirs: vec!["/allowed".to_owned()],
    };

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 720, 1.0),
    )
    .with_wasi_limits(strict_limits)
    .with_wasi_sandbox(Box::new(ObservingWasiSandbox {
        observed_limits: Arc::clone(&observed),
    }));
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::AutonomousAgent);

    let requested_limits = WasiResourceLimits {
        fuel_budget: 9_999_999,
        max_memory_bytes: 64 * 1024 * 1024,
        timeout_ms: 30_000,
        allowed_virtual_dirs: vec!["/allowed".to_owned(), "/extra-disallowed".to_owned()],
    };
    let call = McpToolCall::run_wasi_tool("demo", TrustLevel::UserDirect)
        .with_wasi_limits(&requested_limits);

    let resp = app
        .orchestrator_mut()
        .handle_tool_call(call)
        .expect("clamped WASI tool call via BrowserApp should succeed");
    assert!(resp.success);

    let effective = observed.lock().unwrap().clone().unwrap();
    assert_eq!(effective.fuel_budget, 12_345);
    assert_eq!(effective.max_memory_bytes, 1024 * 1024);
    assert_eq!(effective.timeout_ms, 250);
    assert_eq!(effective.allowed_virtual_dirs, vec!["/allowed".to_owned()]);
}

#[cfg(feature = "desktop-profiles")]
#[test]
fn with_desktop_os_terminal_runner_wraps_runner_in_policy_checking_backend() {
    use browser_app::{DesktopOsTerminalRunner, DesktopTerminalRunnerConfig};
    use browser_core::{
        ActorIdentity, DeviceFormFactor, HandoffResolution, SandboxExecutionPolicy, TabId,
        TerminalBackend, TerminalCommandRequest,
    };

    let tmp_dir = std::env::temp_dir();
    let runner_cfg = DesktopTerminalRunnerConfig::with_working_dir(&tmp_dir);

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 720, 1.0),
    )
    .with_desktop_os_terminal_runner(runner_cfg.clone())
    .expect("desktop terminal runner attachment should succeed");
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::AutonomousAgent);

    // Verify untrusted requests are rejected fail-closed through the policy wrapper
    let tab_id = app.orchestrator().active_tab_id();
    let untrusted_req =
        TerminalCommandRequest::new("echo", vec![], TrustLevel::UntrustedWebContent);
    let err = app
        .orchestrator_mut()
        .approve_and_run_terminal_command(
            tab_id,
            &untrusted_req,
            HandoffResolution::Approved,
            ActorIdentity::Human,
        )
        .expect_err("untrusted terminal command must be denied");
    assert!(matches!(err, agent_mcp::AgentError::TaintDenied(_)));

    // Also verify DesktopOsTerminalRunner itself rejects invalid tokens directly
    let runner = DesktopOsTerminalRunner::new(runner_cfg).unwrap();
    let policy = SandboxExecutionPolicy::new(true).with_desktop_terminal(true);
    let req = TerminalCommandRequest::new("echo", vec![], TrustLevel::UserDirect);
    let token = policy
        .authorize_terminal_with_human(
            DeviceFormFactor::Desktop,
            &HandoffResolution::Approved,
            TabId(99),
            &req,
        )
        .unwrap();
    let err = runner
        .execute_command(TabId(1), &req, token)
        .expect_err("mismatched tab_id approval token must fail closed");
    assert!(matches!(err, CoreError::TaintBlocked(_)));
}

#[cfg(all(feature = "desktop-profiles", unix))]
#[test]
fn desktop_os_terminal_runner_kills_grandchild_holding_stdout_on_timeout_promptly() {
    use std::time::{Duration, Instant};

    use browser_app::{DesktopOsTerminalRunner, DesktopTerminalRunnerConfig};
    use browser_core::{
        DeviceFormFactor, HandoffResolution, SandboxExecutionPolicy, TabId, TerminalBackend,
        TerminalCommandRequest,
    };

    let tmp_dir = std::env::temp_dir();
    let mut cfg = DesktopTerminalRunnerConfig::with_working_dir(&tmp_dir);
    cfg.allowed_env_keys = vec!["PATH".to_owned()];
    cfg.max_timeout_ms = 5_000;

    let runner = DesktopOsTerminalRunner::new(cfg).expect("runner should construct");
    // Spawn a background grandchild that sleeps for 30s while inheriting stdout, then wait.
    let mut req = TerminalCommandRequest::new(
        "sh",
        vec!["-c".to_owned(), "sleep 30 & echo started; wait".to_owned()],
        TrustLevel::UserDirect,
    );
    req.timeout_ms = 150;

    let policy = SandboxExecutionPolicy::new(true).with_desktop_terminal(true);
    let token = policy
        .authorize_terminal_with_human(
            DeviceFormFactor::Desktop,
            &HandoffResolution::Approved,
            TabId(1),
            &req,
        )
        .expect("human approval token should mint");

    let start = Instant::now();
    let err = runner
        .execute_command(TabId(1), &req, token)
        .expect_err("command with sleeping grandchild must time out");
    let elapsed = start.elapsed();

    assert!(
        err.to_string().contains("exceeded timeout"),
        "expected timeout error, got: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "process-group cleanup must return promptly instead of hanging on grandchild pipe; elapsed={elapsed:?}"
    );
}
