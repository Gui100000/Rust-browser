//! Wave 10B integration tests for shared `BrowserAppSession` live transports, loopback
//! `/control/*` endpoints, `--transport-trust-ceiling` fail-closed parsing, event-driven GUI
//! wake-ups, reversible Headless -> GUI re-attachment, and `HandoffWaitGate` resolution.

use std::io::{Cursor, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use agent_mcp::{JsonRpcFraming, LaunchSecret, StreamableHttpConfig};
use browser_app::{
    AppHostTarget, BrowserApp, PreAuthRequest, default_cdp_server_config, default_mcp_http_config,
    default_mcp_stdio_config, parse_transport_trust_ceiling,
};
use browser_core::{
    ActionSensitivity, BrowserConfig, ExecutionMode, HandoffReason, HandoffState, TabManager,
    TrustLevel, ViewportSize,
};

fn send_http_request(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to loopback transport");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream.write_all(request.as_bytes()).expect("write request");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn new_test_app(mode: ExecutionMode) -> BrowserApp {
    let viewport = ViewportSize::new(1440, 900, 1.0);
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: mode,
            ..BrowserConfig::default()
        },
        viewport,
    )
}

#[test]
fn parse_transport_trust_ceiling_accepts_valid_levels_and_rejects_trusted_system() {
    assert_eq!(
        parse_transport_trust_ceiling("untrusted"),
        Ok(TrustLevel::UntrustedWebContent)
    );
    assert_eq!(
        parse_transport_trust_ceiling("external"),
        Ok(TrustLevel::ExternalToolOutput)
    );
    assert_eq!(
        parse_transport_trust_ceiling("user-direct"),
        Ok(TrustLevel::UserDirect)
    );
    assert!(parse_transport_trust_ceiling("trusted-system").is_err());
    assert!(parse_transport_trust_ceiling("system").is_err());
    assert!(parse_transport_trust_ceiling("").is_err());
}

#[test]
fn shared_session_unites_mcp_stdio_http_cdp_and_loopback_control_endpoints() {
    let app = new_test_app(ExecutionMode::Headless);
    let session = app.into_live_session();

    let wakeups = Arc::new(AtomicUsize::new(0));
    let wakeups_cb = Arc::clone(&wakeups);
    session.set_wakeup_callback(Some(Arc::new(move |_reason| {
        wakeups_cb.fetch_add(1, Ordering::SeqCst);
    })));

    let attach_called = Arc::new(AtomicBool::new(false));
    let attach_cb = Arc::clone(&attach_called);
    session.set_attach_callback(Some(Arc::new(move |_viewport| {
        attach_cb.store(true, Ordering::SeqCst);
        Ok(())
    })));

    let operator_secret = LaunchSecret::generate().expect("generate operator control secret");
    let operator_auth = format!("Authorization: Bearer {}", operator_secret.as_str());
    let mcp_cfg = StreamableHttpConfig {
        bind_addr: "127.0.0.1:0".parse().expect("loopback ephemeral addr"),
        ..default_mcp_http_config("127.0.0.1:8787".parse().expect("loopback"))
    }
    .with_operator_control_secret(operator_secret);
    let mut cdp_cfg = default_cdp_server_config(1).expect("valid cdp template");
    cdp_cfg.bind_addr = "127.0.0.1:0".parse().expect("loopback ephemeral addr");

    let handles = session
        .start_live_transports(Some(mcp_cfg), Some(cdp_cfg))
        .expect("start_live_transports should bind both servers");
    let http_addr = handles.mcp_http().expect("mcp http handle").local_addr();
    let cdp_addr = handles.cdp().expect("cdp handle").local_addr();

    // 1. Run MCP stdio initialize + tools/list on the same shared session while HTTP & CDP are live.
    let stdio_input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n"
    );
    let mut stdio_out = Vec::new();
    let stats = session
        .serve_mcp_stdio(
            Cursor::new(stdio_input.as_bytes()),
            &mut stdio_out,
            default_mcp_stdio_config(JsonRpcFraming::NewlineDelimited),
        )
        .expect("serve_mcp_stdio should succeed");
    assert_eq!(stats.requests_handled, 2);
    let stdio_text = String::from_utf8(stdio_out).expect("valid utf8");
    assert!(stdio_text.contains("\"id\":1"));
    assert!(stdio_text.contains("\"id\":2"));

    // 2. Verify CDP discovery responds on the same session.
    let cdp_resp = send_http_request(
        cdp_addr,
        &format!("GET /json/version HTTP/1.1\r\nHost: {cdp_addr}\r\nConnection: close\r\n\r\n"),
    );
    assert!(
        cdp_resp.contains("200 OK"),
        "CDP version failed: {cdp_resp}"
    );

    // 3. Verify POST /control/attach invokes the registered attach callback.
    let attach_resp = send_http_request(
        http_addr,
        &format!(
            "POST /control/attach HTTP/1.1\r\nHost: {http_addr}\r\n{operator_auth}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        attach_resp.contains("200 OK") && attach_resp.contains("\"attached\":true"),
        "POST /control/attach failed: {attach_resp}"
    );
    assert!(
        attach_called.load(Ordering::SeqCst),
        "POST /control/attach must invoke the session attach callback"
    );

    // 4. Trigger WaitingForHuman + pre-auth prompt and resolve via POST /control/approve.
    {
        let mut guard = session.app().lock().expect("lock app");
        let active_tab = guard.tabs().active_tab().expect("active tab").id;
        let _ = guard.evaluate_agent_action_pre_auth(PreAuthRequest::new(
            "https://checkout.example",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            "Submit payment",
        ));
        guard.orchestrator_mut().trigger_human_handoff(
            active_tab,
            HandoffReason::ManualEmergencyStop,
            "operator approval required",
        );
    }
    let approve_body = r#"{"rationale":"verified in headless terminal"}"#;
    let approve_resp = send_http_request(
        http_addr,
        &format!(
            "POST /control/approve HTTP/1.1\r\nHost: {http_addr}\r\n{operator_auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{approve_body}",
            approve_body.len()
        ),
    );
    assert!(
        approve_resp.contains("200 OK") && approve_resp.contains("\"approved\":true"),
        "POST /control/approve failed: {approve_resp}"
    );
    assert!(
        wakeups.load(Ordering::SeqCst) >= 1,
        "operator approval must emit a wakeup notification"
    );
    {
        let guard = session.app().lock().expect("lock app");
        assert!(
            matches!(
                guard.orchestrator().handoff().state(),
                HandoffState::Active { .. }
            ),
            "handoff state should resume to Active after POST /control/approve"
        );
    }

    // 5. Verify POST /control/shutdown exits wait_until_shutdown promptly (no 60s sleep loop).
    let shutdown_resp = send_http_request(
        http_addr,
        &format!(
            "POST /control/shutdown HTTP/1.1\r\nHost: {http_addr}\r\n{operator_auth}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        shutdown_resp.contains("200 OK") && shutdown_resp.contains("\"shutdown\":true"),
        "POST /control/shutdown failed: {shutdown_resp}"
    );
    let started = Instant::now();
    handles.wait_until_shutdown();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "wait_until_shutdown must return immediately after POST /control/shutdown"
    );
    handles.shutdown();
}

#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
#[test]
fn desktop_empty_message_pre_auth_decision_resumes_waiting_for_human_handoff() {
    use browser_app::desktop_host;
    use browser_ui::{
        PreAuthDecisionCommand, ShellActionCommand, SurfaceAttachmentState, UiHostEvent,
        WgpuHostProxy,
    };

    let mut app = new_test_app(ExecutionMode::Gui);
    let mut shell = app.ui().clone();
    let proxy = WgpuHostProxy::recording();

    // 1. Simulate SurfaceDetached host event forwarded from DesktopEventLoopRunner.
    desktop_host::process_desktop_frame(&mut app, &mut shell, &[], Some(&proxy));
    app.process_host_event(UiHostEvent::SurfaceDetached);
    assert_eq!(
        app.surface_attachment_state(),
        SurfaceAttachmentState::Detached
    );

    // 2. Simulate background transport triggering WaitingForHuman + pre-auth prompt.
    let active_tab = app.tabs().active_tab().expect("active tab").id;
    let _ = app.evaluate_agent_action_pre_auth(PreAuthRequest::new(
        "https://bank.example",
        "transfer.confirm",
        ActionSensitivity::FormSubmission,
        TrustLevel::ExternalToolOutput,
        "Confirm wire transfer",
    ));
    app.orchestrator_mut().trigger_human_handoff(
        active_tab,
        HandoffReason::ManualEmergencyStop,
        "human approval needed",
    );

    let _ = proxy.drain_recorded_commands();
    desktop_host::sync_shell_from_app(&app, &mut shell);
    assert!(shell.active_safety_prompt().is_some());
    assert!(matches!(
        app.orchestrator().handoff().state(),
        HandoffState::WaitingForHuman { .. }
    ));

    // 3. Enqueue an empty-message PreAuthDecision on live_shell and process the frame.
    shell.push_shell_command(ShellActionCommand::PreAuthDecision(
        PreAuthDecisionCommand::AllowOnce,
    ));
    desktop_host::process_desktop_frame(&mut app, &mut shell, &[], Some(&proxy));
    assert!(
        matches!(
            app.orchestrator().handoff().state(),
            HandoffState::Active { .. }
        ),
        "empty-message PreAuthDecision must wake/resume WaitingForHuman via handoff-aware resolver"
    );
    assert!(shell.active_safety_prompt().is_none());
    assert!(app.tabs().active_tab().is_some());
}
