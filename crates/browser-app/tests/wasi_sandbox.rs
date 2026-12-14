//! End-to-end integration tests for Pure-Rust `wasmi 2.0` WASI sandbox wiring in [`BrowserApp`].
//!
//! Verifies both `--no-default-features` / default builds (fail-closed via
//! [`agent_mcp::UnavailableWasiSandbox`]) and `--features wasmi` builds (real fuel-metered
//! `WasmiWasiSandbox` execution through `BrowserApp::run_wasi_tool` and MCP `run_wasi_tool`,
//! `UntrustedWebContent` policy gating, resource-limit enforcement, and viewport-resize
//! persistence).

use agent_mcp::{McpServerInterface, McpToolCall};
use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{
    AuditOutcome, BrowserConfig, CoreError, ExecutionMode, TrustLevel, ViewportSize,
    WasiExecutionRequest, WasiResourceLimits,
};

/// Core Wasm module exporting `main() -> i32` computing `20 + 22 = 42`.
fn build_add_42_module() -> Vec<u8> {
    vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00, 0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00, 0x0a,
        0x09, 0x01, 0x07, 0x00, 0x41, 20, 0x41, 22, 0x6a, 0x0b,
    ]
}

fn app_for(target: AppHostTarget, viewport: ViewportSize) -> BrowserApp {
    BrowserApp::new(
        target,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        viewport,
    )
}

#[test]
fn wasi_sandbox_untrusted_virtual_dir_requires_human_approval_across_targets() {
    let limits = WasiResourceLimits::new(10_000, 1024 * 1024, 1_000, vec!["/workspace".to_owned()])
        .expect("valid WASI limits");

    for (target, viewport) in [
        (AppHostTarget::Desktop, ViewportSize::new(1440, 900, 1.0)),
        (AppHostTarget::Android, ViewportSize::new(840, 1180, 2.0)),
        (AppHostTarget::Ios, ViewportSize::new(390, 844, 3.0)),
    ] {
        let mut app = app_for(target, viewport).with_wasi_limits(limits.clone());
        let mut req =
            WasiExecutionRequest::new("untrusted-fs-reader", TrustLevel::UntrustedWebContent);
        req.module_bytes = build_add_42_module();

        let err = app
            .run_wasi_tool(req)
            .expect_err("UntrustedWebContent with virtual dir mount must pause for human approval");
        assert_eq!(err, CoreError::WaitingForHuman);

        let records = app.audit_sink().snapshot();
        assert_eq!(
            records.last().map(|r| &r.outcome),
            Some(&AuditOutcome::HumanApprovalRequired)
        );
    }
}

#[test]
fn wasi_sandbox_rejects_invalid_module_id_and_records_error_audit() {
    let mut app = app_for(AppHostTarget::Desktop, ViewportSize::new(1440, 900, 1.0));
    let mut req = WasiExecutionRequest::new("   ", TrustLevel::UserDirect);
    req.module_bytes = build_add_42_module();

    let err = app
        .run_wasi_tool(req)
        .expect_err("blank module_id must be rejected");
    assert!(matches!(err, CoreError::ConfigError(_)));

    let records = app.audit_sink().snapshot();
    assert!(matches!(
        records.last().map(|r| &r.outcome),
        Some(AuditOutcome::Error { .. })
    ));
}

#[cfg(not(feature = "wasmi"))]
mod without_wasmi_tests {
    use super::*;
    use agent_mcp::AgentError;

    #[test]
    fn browser_app_and_mcp_run_wasi_tool_fail_closed_without_wasmi_feature() {
        for (target, viewport) in [
            (AppHostTarget::Desktop, ViewportSize::new(1440, 900, 1.0)),
            (AppHostTarget::Android, ViewportSize::new(840, 1180, 2.0)),
            (AppHostTarget::Ios, ViewportSize::new(390, 844, 3.0)),
        ] {
            let mut app = app_for(target, viewport);
            let mut req = WasiExecutionRequest::new("add-42", TrustLevel::ExternalToolOutput);
            req.module_bytes = build_add_42_module();
            req.env
                .insert("TOKEN".to_owned(), "sk-secret-no-wasmi-token".to_owned());

            let err = app
                .run_wasi_tool(req)
                .expect_err("BrowserApp::run_wasi_tool must fail closed without `wasmi`");
            assert!(
                matches!(err, CoreError::ConfigError(ref msg) if msg.contains("wasmi")),
                "expected ConfigError mentioning wasmi on {target:?}, got: {err:?}"
            );

            let records = app.audit_sink().snapshot();
            assert_eq!(records.len(), 1);
            assert!(matches!(records[0].outcome, AuditOutcome::Error { .. }));
            assert!(!records[0].summary.contains("sk-secret-no-wasmi-token"));

            // MCP `run_wasi_tool` shares the same fail-closed sandbox.
            let mcp_err = app
                .orchestrator_mut()
                .handle_tool_call(McpToolCall::run_wasi_tool("add-42", TrustLevel::UserDirect))
                .expect_err("MCP run_wasi_tool must fail closed without `wasmi`");
            assert!(
                matches!(
                    mcp_err,
                    AgentError::Core(CoreError::ConfigError(ref msg)) if msg.contains("wasmi")
                ),
                "expected MCP ConfigError mentioning wasmi on {target:?}, got: {mcp_err:?}"
            );
        }
    }
}

#[cfg(feature = "wasmi")]
mod with_wasmi_tests {
    use super::*;
    use browser_ui::SafeAreaInsets;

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

    /// Core Wasm module exporting `main()` with an infinite loop.
    fn build_infinite_loop_module() -> Vec<u8> {
        vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
            0x03, 0x02, 0x01, 0x00, 0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00,
            0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
        ]
    }

    /// Core Wasm module requesting `initial_pages` (64 KiB each) of linear memory.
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

    #[test]
    fn wasmi_wasi_sandbox_executes_fuel_metered_wasm_end_to_end_across_targets() {
        for (target, viewport) in [
            (AppHostTarget::Desktop, ViewportSize::new(1440, 900, 1.0)),
            (AppHostTarget::Android, ViewportSize::new(840, 1180, 2.0)),
            (AppHostTarget::Ios, ViewportSize::new(390, 844, 3.0)),
        ] {
            let mut app = app_for(target, viewport);
            let mut req = WasiExecutionRequest::new("add-42", TrustLevel::ExternalToolOutput);
            req.module_bytes = build_add_42_module();
            req.env
                .insert("SECRET".to_owned(), "sk-secret-wasmi-env-token".to_owned());

            let res = app
                .run_wasi_tool(req)
                .expect("BrowserApp::run_wasi_tool should execute real Wasm with `wasmi`");
            assert_eq!(res.exit_code, 0);
            assert_eq!(res.stdout, "42");
            assert!(res.stderr.is_empty());
            assert!(res.fuel_consumed > 0);
            assert!(res.fuel_consumed <= app.wasi_limits().fuel_budget);
            assert!(!res.truncated);

            let records = app.audit_sink().snapshot();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].outcome, AuditOutcome::Allowed);
            assert!(records[0].summary.contains("add-42"));
            assert!(!records[0].summary.contains("sk-secret-wasmi-env-token"));
        }
    }

    #[test]
    fn wasmi_wasi_sandbox_executes_via_mcp_run_wasi_tool_end_to_end() {
        let mut app = app_for(AppHostTarget::Ios, ViewportSize::new(390, 844, 3.0));
        let call = McpToolCall::run_wasi_tool("add-42", TrustLevel::ExternalToolOutput)
            .with_wasi_module_bytes_base64(encode_base64(&build_add_42_module()));

        let resp = app
            .orchestrator_mut()
            .handle_tool_call(call)
            .expect("MCP run_wasi_tool should execute real Wasm via default_wasi_sandbox");
        assert!(resp.success);
        assert_eq!(
            resp.payload.get("exit_code").and_then(|v| v.as_i64()),
            Some(0)
        );
        assert_eq!(
            resp.payload.get("stdout").and_then(|v| v.as_str()),
            Some("42")
        );
        assert!(
            resp.payload
                .get("fuel_consumed")
                .and_then(|v| v.as_u64())
                .is_some_and(|fuel| fuel > 0),
            "expected positive fuel_consumed in MCP response: {}",
            resp.payload
        );
    }

    #[test]
    fn wasmi_wasi_sandbox_enforces_fuel_memory_empty_and_component_model_boundaries() {
        // 1. Infinite loop traps deterministically on fuel exhaustion.
        let mut fuel_app = app_for(AppHostTarget::Desktop, ViewportSize::new(1440, 900, 1.0))
            .with_wasi_limits(
                WasiResourceLimits::new(500, 64 * 1024, 1_000, vec![]).expect("valid limits"),
            );
        let mut loop_req = WasiExecutionRequest::new("inf-loop", TrustLevel::UserDirect);
        loop_req.module_bytes = build_infinite_loop_module();
        let fuel_err = fuel_app
            .run_wasi_tool(loop_req)
            .expect_err("infinite loop must trap on fuel exhaustion");
        assert!(
            matches!(fuel_err, CoreError::ConfigError(ref msg) if msg.to_ascii_lowercase().contains("fuel")),
            "expected fuel exhaustion error, got: {fuel_err:?}"
        );
        assert!(matches!(
            fuel_app.audit_sink().snapshot().last().map(|r| &r.outcome),
            Some(AuditOutcome::Error { .. })
        ));

        // 2. Excessive linear memory request traps deterministically.
        let mut mem_app = app_for(AppHostTarget::Desktop, ViewportSize::new(1440, 900, 1.0))
            .with_wasi_limits(
                WasiResourceLimits::new(100_000, 64 * 1024, 1_000, vec![]).expect("valid limits"),
            );
        let mut mem_req = WasiExecutionRequest::new("oom-mod", TrustLevel::UserDirect);
        mem_req.module_bytes = build_memory_module(4);
        let mem_err = mem_app
            .run_wasi_tool(mem_req)
            .expect_err("excessive linear memory request must trap");
        assert!(matches!(mem_err, CoreError::ConfigError(_)));

        // 3. Empty module_bytes is rejected explicitly.
        let mut app = app_for(AppHostTarget::Desktop, ViewportSize::new(1440, 900, 1.0));
        let empty_req = WasiExecutionRequest::new("empty-mod", TrustLevel::UserDirect);
        let empty_err = app
            .run_wasi_tool(empty_req)
            .expect_err("empty module_bytes must be rejected");
        assert!(
            matches!(empty_err, CoreError::ConfigError(ref msg) if msg.contains("non-empty")),
            "expected non-empty module_bytes error, got: {empty_err:?}"
        );

        // 4. Component Model binary degrades gracefully with diagnostic stderr.
        let mut comp_req = WasiExecutionRequest::new("comp-v2", TrustLevel::UserDirect);
        comp_req.module_bytes = b"\0asm\x0d\x00\x01\x00".to_vec();
        let comp_res = app
            .run_wasi_tool(comp_req)
            .expect("component model binary should degrade gracefully");
        assert_ne!(comp_res.exit_code, 0);
        assert!(comp_res.stdout.is_empty());
        assert_eq!(comp_res.fuel_consumed, 0);
        assert!(comp_res.stderr.contains("WebAssembly.ComponentModel"));
    }

    #[test]
    fn wasmi_wasi_sandbox_enforces_untrusted_web_content_policy_and_survives_viewport_resize() {
        let mut app = app_for(AppHostTarget::Desktop, ViewportSize::new(1440, 900, 1.0));

        // Pure-compute UntrustedWebContent (no virtual dirs) runs safely with fuel metering.
        let mut pure_untrusted =
            WasiExecutionRequest::new("untrusted-calc", TrustLevel::UntrustedWebContent);
        pure_untrusted.module_bytes = build_add_42_module();
        let res = app
            .run_wasi_tool(pure_untrusted)
            .expect("pure-compute UntrustedWebContent WASI module should run with fuel limits");
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.stdout, "42");
        assert!(res.fuel_consumed > 0);

        // Resizing viewport to Phone preserves the wired WasmiWasiSandbox.
        app.handle_viewport_resize(ViewportSize::new(390, 844, 3.0), SafeAreaInsets::default());
        let mut after_resize =
            WasiExecutionRequest::new("after-resize", TrustLevel::ExternalToolOutput);
        after_resize.module_bytes = build_add_42_module();
        let res_after = app
            .run_wasi_tool(after_resize)
            .expect("WasmiWasiSandbox must remain wired after viewport resize");
        assert_eq!(res_after.exit_code, 0);
        assert_eq!(res_after.stdout, "42");
        assert!(res_after.fuel_consumed > 0);
    }
}
