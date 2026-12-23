//! Unit tests for [`super::BrowserAppSession`].

use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use agent_mcp::{CdpCommand, JsonRpcFraming, McpJsonRpcDispatcher, OrchestratorHost};
use browser_core::{
    BrowserConfig, ControlMode, ExecutionMode, HandoffReason, TabManager, TrustLevel, ViewportSize,
};
use browser_ui::RecordingAccessibilityBridge;

use crate::{AppHostTarget, BrowserApp, default_mcp_stdio_config};

#[test]
fn read_only_mcp_stdio_http_and_cdp_calls_skip_rebuilds_announcements_and_wakeups() {
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Gui,
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1280, 800, 1.0),
    );
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::Collaborative);
    app.reconcile_from_orchestrator();
    let bridge = RecordingAccessibilityBridge::new();
    app.ui_mut()
        .set_accessibility_bridge(Box::new(bridge.clone()));
    app.ui_mut().attach_accessibility_adapter();
    app.web_engine_mut().load_html(
        "https://steady.example/page",
        "<html><head><title>Steady</title></head><body><h1>Steady State</h1></body></html>",
    );
    app.sync_viewport_accessibility();

    // Ensure steady-state reconcile is a no-op before wrapping into a live session.
    assert!(!app.reconcile_from_orchestrator());
    let initial_publishes = bridge.snapshots().len();
    let initial_subtree = app.ui().viewport_accessibility().cloned();

    let session = app.into_live_session();
    let wakeups = Arc::new(AtomicUsize::new(0));
    let wakeups_cb = Arc::clone(&wakeups);
    let waiting_wakeups = Arc::new(AtomicUsize::new(0));
    let waiting_cb = Arc::clone(&waiting_wakeups);
    session.set_wakeup_callback(Some(Arc::new(move |reason| {
        wakeups_cb.fetch_add(1, Ordering::SeqCst);
        if reason.waiting_for_human {
            waiting_cb.fetch_add(1, Ordering::SeqCst);
        }
    })));

    // 1. Consecutive read-only MCP stdio calls (initialize, ping, tools/list).
    let stdio_input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{}}\n"
    );
    let mut stdio_out = Vec::new();
    let stats = session
        .serve_mcp_stdio(
            Cursor::new(stdio_input.as_bytes()),
            &mut stdio_out,
            default_mcp_stdio_config(JsonRpcFraming::NewlineDelimited),
        )
        .expect("stdio read-only calls should succeed");
    assert_eq!(stats.requests_handled, 3);
    assert_eq!(
        bridge.snapshots().len(),
        initial_publishes,
        "read-only MCP stdio calls must not rebuild accessibility or emit duplicate handoff announcements"
    );
    assert_eq!(
        wakeups.load(Ordering::SeqCst),
        0,
        "read-only MCP stdio calls must not trigger needless GUI wakeups"
    );

    // 2. Consecutive read-only MCP HTTP calls via dispatch_mcp_json_sync.
    let dispatcher = McpJsonRpcDispatcher::new();
    let ping_resp = session
        .dispatch_mcp_json_sync(
            &dispatcher,
            r#"{"jsonrpc":"2.0","id":10,"method":"ping","params":{}}"#,
        )
        .expect("host should handle ping");
    assert!(ping_resp.is_some());
    let list_resp = session
        .dispatch_mcp_json_sync(
            &dispatcher,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/list","params":{}}"#,
        )
        .expect("host should handle tools/list");
    assert!(list_resp.is_some());
    assert_eq!(
        bridge.snapshots().len(),
        initial_publishes,
        "read-only MCP HTTP calls must not rebuild accessibility or emit duplicate announcements"
    );
    assert_eq!(
        wakeups.load(Ordering::SeqCst),
        0,
        "read-only MCP HTTP calls must not trigger needless GUI wakeups"
    );

    // 3. Consecutive read-only CDP calls via dispatch_cdp (DOM.getDocument).
    for id in [20, 21] {
        let cdp_resp = session
            .dispatch_cdp(CdpCommand {
                id,
                method: "DOM.getDocument".to_owned(),
                params: Default::default(),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("host should handle CDP command");
        assert!(cdp_resp.is_ok(), "DOM.getDocument should succeed");
    }
    assert_eq!(
        bridge.snapshots().len(),
        initial_publishes,
        "read-only CDP calls must not rebuild accessibility or emit duplicate announcements"
    );
    assert_eq!(
        wakeups.load(Ordering::SeqCst),
        0,
        "read-only CDP calls must not trigger needless GUI wakeups"
    );
    {
        let guard = session.app().lock().expect("lock app");
        assert_eq!(
            guard.ui().viewport_accessibility(),
            initial_subtree.as_ref(),
            "mounted ViewportAccessibilitySubtree must remain unchanged across read-only calls"
        );
    }

    // 4. Transitioning into WaitingForHuman must invalidate the fingerprint, update UI,
    //    and trigger a GUI wakeup with waiting_for_human = true.
    let active_tab = session
        .app()
        .lock()
        .expect("lock app")
        .tabs()
        .active_tab()
        .expect("active tab")
        .id;
    {
        let mut guard = session.app().lock().expect("lock app");
        guard.orchestrator_mut().trigger_human_handoff(
            active_tab,
            HandoffReason::ManualEmergencyStop,
            "operator approval needed",
        );
    }
    let mut stdio_out_after_handoff = Vec::new();
    let _ = session
        .serve_mcp_stdio(
            Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":30,\"method\":\"ping\",\"params\":{}}\n"),
            &mut stdio_out_after_handoff,
            default_mcp_stdio_config(JsonRpcFraming::NewlineDelimited),
        )
        .expect("stdio ping during handoff should succeed");
    assert!(
        bridge.snapshots().len() > initial_publishes,
        "handoff transition must update UI and remount accessibility immediately"
    );
    assert!(
        waiting_wakeups.load(Ordering::SeqCst) >= 1,
        "WaitingForHuman must trigger GUI wakeup"
    );
}

#[test]
fn read_only_mcp_and_cdp_dispatches_never_block_when_app_mutex_is_held() {
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use agent_mcp::{JsonRpcId, JsonRpcRequest};

    let config = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        ..BrowserConfig::default()
    };
    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1280, 800, 1.0),
    );
    let session = app.into_live_session();

    // Hold `session.app().lock()` on the main thread for the entire duration of the
    // read-only RPC dispatches on a background worker thread. If any read-only dispatch
    // attempts to acquire `session.app().lock()`, it would deadlock until timeout.
    let _app_guard = session.app().lock().expect("lock app");

    let worker_session = Arc::clone(&session);
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let dispatcher = McpJsonRpcDispatcher::new();

        // 1. Read-only dispatch_mcp_json_sync (ping)
        let ping_resp = worker_session
            .dispatch_mcp_json_sync(
                &dispatcher,
                r#"{"jsonrpc":"2.0","id":101,"method":"ping","params":{}}"#,
            )
            .expect("dispatch_mcp_json_sync should return Some");
        assert!(ping_resp.is_some());

        // 2. Read-only dispatch_mcp_request_sync (tools/list)
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_owned(),
            id: Some(JsonRpcId::Number(102)),
            method: "tools/list".to_owned(),
            params: None,
        };
        let list_resp = worker_session
            .dispatch_mcp_request_sync(&dispatcher, req)
            .expect("dispatch_mcp_request_sync should return Some");
        assert!(list_resp.is_some());

        // 3. Read-only dispatch_cdp (DOM.getDocument)
        let cdp_resp = worker_session
            .dispatch_cdp(CdpCommand {
                id: 103,
                method: "DOM.getDocument".to_owned(),
                params: Default::default(),
                trust: TrustLevel::UserDirect,
                tab_id: None,
                actor: None,
                correlation_id: None,
            })
            .expect("dispatch_cdp should return Some");
        assert!(cdp_resp.is_ok(), "DOM.getDocument should succeed");

        let _ = tx.send(());
    });

    rx.recv_timeout(Duration::from_secs(5))
        .expect("read-only MCP/CDP calls must complete without blocking on session.app().lock()");
    drop(_app_guard);
    worker.join().expect("worker thread must not panic");
}
