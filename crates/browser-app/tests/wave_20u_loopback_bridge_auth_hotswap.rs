//! Wave 20U integration tests for headless-to-GUI main-thread attach hook registration,
//! `LiveTransportHandles::wait_until_shutdown_or_attach`, tab/transport preservation across
//! headless attach, and `POST /control/shutdown` forwarding to `UiHostCommand::Shutdown`.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::Duration;

use agent_mcp::{LaunchSecret, StreamableHttpConfig};
use browser_app::{AppHostTarget, BrowserApp, HeadlessWaitOutcome, default_mcp_http_config};
use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};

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

fn new_headless_app(viewport: ViewportSize) -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        viewport,
    )
}

#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
#[test]
fn headless_session_attach_hook_wakes_main_thread_and_preserves_tabs_and_transports() {
    use std::sync::Arc;
    use std::time::Instant;

    use agent_mcp::OrchestratorHost;
    use browser_app::default_cdp_server_config;
    use browser_app::desktop_hotswap::{HeadlessGuiAttachTrigger, prepare_session_for_gui_attach};
    use browser_core::TabManager;
    use browser_ui::{UiHostCommand, WgpuHostProxy};

    let viewport = ViewportSize::new(1440, 900, 1.0);
    let mut app = new_headless_app(viewport);
    app.open_tab("https://www.rust-lang.org")
        .expect("open second tab in headless session");
    let expected_tabs = app.tabs().list_tabs().len();
    assert_eq!(expected_tabs, 2);

    let session = app.into_live_session();
    let trigger = HeadlessGuiAttachTrigger::new();
    trigger.register_on_session(&session);

    // Direct OrchestratorHost::request_surface_attach returns Ok(true) and arms the trigger.
    assert_eq!(
        session.request_surface_attach(),
        Ok(true),
        "headless session with registered trigger must return Ok(true)"
    );
    assert_eq!(trigger.take_requested_viewport(), Some(viewport));

    // Bind live HTTP MCP and CDP transports on the same headless session.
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

    // Send POST /control/attach from a background client thread while the current thread waits in
    // wait_until_shutdown_or_attach (simulating the process main thread).
    let auth_for_attach = operator_auth.clone();
    let attach_client = thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        send_http_request(
            http_addr,
            &format!(
                "POST /control/attach HTTP/1.1\r\nHost: {http_addr}\r\n{auth_for_attach}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        )
    });

    let wait_started = Instant::now();
    let outcome = handles.wait_until_shutdown_or_attach(|| trigger.take_requested_viewport());
    assert_eq!(
        outcome,
        HeadlessWaitOutcome::AttachGui(viewport),
        "POST /control/attach must wake main thread with AttachGui(viewport)"
    );
    assert!(
        wait_started.elapsed() < Duration::from_secs(3),
        "wait_until_shutdown_or_attach must wake promptly on POST /control/attach"
    );
    let attach_resp = attach_client.join().expect("attach client thread");
    assert!(
        attach_resp.contains("200 OK") && attach_resp.contains("\"attached\":true"),
        "POST /control/attach must return 200 OK attached=true: {attach_resp}"
    );

    // Transition session to Gui mode on the main thread while keeping all tabs and transports live.
    prepare_session_for_gui_attach(&session);
    {
        let guard = session.app().lock().expect("lock app");
        assert_eq!(guard.status_summary().execution_mode, ExecutionMode::Gui);
        assert_eq!(
            guard.tabs().list_tabs().len(),
            expected_tabs,
            "open tabs must be preserved across headless-to-GUI attach"
        );
    }

    // Active CDP and HTTP transports must still be serving requests after waking for GUI attach.
    assert!(
        !handles.is_shutdown(),
        "live transports must remain running after AttachGui wakeup"
    );
    let cdp_resp = send_http_request(
        cdp_addr,
        &format!("GET /json/version HTTP/1.1\r\nHost: {cdp_addr}\r\nConnection: close\r\n\r\n"),
    );
    assert!(
        cdp_resp.contains("200 OK"),
        "CDP transport must stay live after headless-to-GUI attach: {cdp_resp}"
    );

    // Simulate active desktop GUI host registering its shutdown callback + shutdown forwarder,
    // then verify POST /control/shutdown forwards UiHostCommand::Shutdown to WgpuHostProxy.
    let proxy = WgpuHostProxy::recording();
    let shutdown_proxy = proxy.clone();
    session.set_shutdown_callback(Some(Arc::new(move || {
        let _ = shutdown_proxy.send_command(UiHostCommand::Shutdown);
    })));
    let shutdown_forwarder = handles.spawn_session_shutdown_forwarder();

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

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut received_shutdown = false;
    while Instant::now() < deadline {
        if proxy
            .drain_recorded_commands()
            .into_iter()
            .any(|cmd| matches!(cmd, UiHostCommand::Shutdown))
        {
            received_shutdown = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        received_shutdown,
        "POST /control/shutdown must forward UiHostCommand::Shutdown to active desktop host"
    );

    session.set_shutdown_callback(None);
    drop(shutdown_forwarder);
    handles.shutdown();
    drop(handles);
}

#[test]
fn wait_until_shutdown_or_attach_returns_shutdown_on_control_shutdown() {
    let viewport = ViewportSize::new(1280, 720, 1.0);
    let session = new_headless_app(viewport).into_live_session();
    let operator_secret = LaunchSecret::generate().expect("generate operator control secret");
    let operator_auth = format!("Authorization: Bearer {}", operator_secret.as_str());
    let mcp_cfg = StreamableHttpConfig {
        bind_addr: "127.0.0.1:0".parse().expect("loopback ephemeral addr"),
        ..default_mcp_http_config("127.0.0.1:8787".parse().expect("loopback"))
    }
    .with_operator_control_secret(operator_secret);

    let handles = session
        .start_live_transports(Some(mcp_cfg), None)
        .expect("start_live_transports should bind mcp http");
    let http_addr = handles.mcp_http().expect("mcp http handle").local_addr();

    let shutdown_client = thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        send_http_request(
            http_addr,
            &format!(
                "POST /control/shutdown HTTP/1.1\r\nHost: {http_addr}\r\n{operator_auth}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        )
    });

    let outcome = handles.wait_until_shutdown_or_attach(|| None);
    assert_eq!(outcome, HeadlessWaitOutcome::Shutdown);
    let resp = shutdown_client.join().expect("shutdown client thread");
    assert!(resp.contains("200 OK"));
    handles.shutdown();
}
