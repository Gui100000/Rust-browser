//! Wave 19 Slot A regression tests for separate `operator_control_secret` authentication
//! and fail-closed HTTP `403` gating on `/control/*` endpoints in `StreamableHttpServer`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_mcp::{
    LaunchSecret, McpJsonRpcDispatcher, OrchestratorHost, SharedStateOrchestrator,
    StreamableHttpConfig, StreamableHttpServer,
};
use browser_core::ControlMode;
use web_engine::MockWebEngine;

fn send_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to loopback server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream.write_all(request.as_bytes()).expect("write request");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn post_control(addr: SocketAddr, path: &str, auth_header: Option<&str>, body: &str) -> String {
    let auth_line = auth_header
        .map(|h| format!("Authorization: {h}\r\n"))
        .unwrap_or_default();
    let content_type = if body.is_empty() {
        ""
    } else {
        "Content-Type: application/json\r\n"
    };
    send_http(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{auth_line}{content_type}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn post_mcp_initialize(addr: SocketAddr, auth_header: Option<&str>) -> String {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let auth_line = auth_header
        .map(|h| format!("Authorization: {h}\r\n"))
        .unwrap_or_default();
    send_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{auth_line}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

struct MockControlHost {
    orch: Arc<Mutex<SharedStateOrchestrator<MockWebEngine>>>,
    attach_called: AtomicBool,
    approve_called: AtomicBool,
    deny_called: AtomicBool,
}

impl MockControlHost {
    fn new() -> Self {
        Self {
            orch: Arc::new(Mutex::new(SharedStateOrchestrator::new(
                MockWebEngine::new(),
                ControlMode::AutonomousAgent,
            ))),
            attach_called: AtomicBool::new(false),
            approve_called: AtomicBool::new(false),
            deny_called: AtomicBool::new(false),
        }
    }
}

impl OrchestratorHost for MockControlHost {
    fn dispatch_mcp_json_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        raw_json: &str,
    ) -> Option<Option<agent_mcp::JsonRpcResponse>> {
        self.orch.dispatch_mcp_json_sync(dispatcher, raw_json)
    }

    fn dispatch_mcp_request_sync(
        &self,
        dispatcher: &McpJsonRpcDispatcher,
        request: agent_mcp::JsonRpcRequest,
    ) -> Option<Option<agent_mcp::JsonRpcResponse>> {
        self.orch.dispatch_mcp_request_sync(dispatcher, request)
    }

    fn poll_subscription_events(
        &self,
        filter: &agent_mcp::SubscriptionFilter,
    ) -> Option<(bool, Vec<agent_mcp::SubscriptionEvent>)> {
        self.orch.poll_subscription_events(filter)
    }

    fn poll_subscription_events_since(
        &self,
        last_seen_seq: &mut u64,
        filter: &agent_mcp::SubscriptionFilter,
    ) -> Option<(bool, Vec<agent_mcp::SubscriptionEvent>)> {
        self.orch
            .poll_subscription_events_since(last_seen_seq, filter)
    }

    fn tab_targets_snapshot(&self) -> Option<Vec<agent_mcp::TabTargetSnapshot>> {
        self.orch.tab_targets_snapshot()
    }

    fn dispatch_cdp(
        &self,
        command: agent_mcp::CdpCommand,
    ) -> Option<Result<agent_mcp::CdpResponse, agent_mcp::AgentError>> {
        self.orch.dispatch_cdp(command)
    }

    fn request_surface_attach(&self) -> Result<bool, String> {
        self.attach_called.store(true, Ordering::SeqCst);
        Ok(true)
    }

    fn resolve_operator_handoff(
        &self,
        approve: bool,
        _rationale: Option<&str>,
    ) -> Result<String, String> {
        if approve {
            self.approve_called.store(true, Ordering::SeqCst);
            Ok(r#"{"approved":true}"#.to_owned())
        } else {
            self.deny_called.store(true, Ordering::SeqCst);
            Ok(r#"{"approved":false}"#.to_owned())
        }
    }
}

#[test]
fn launch_secret_constant_time_eq_detects_aliasing_and_distinct_tokens() {
    let a = LaunchSecret::from_token("secret-alpha-0123456789").expect("valid secret");
    let a_clone = LaunchSecret::from_token("secret-alpha-0123456789").expect("valid secret");
    let b = LaunchSecret::from_token("secret-beta--0123456789").expect("valid secret");
    let shorter = LaunchSecret::from_token("secret-alpha").expect("valid secret");

    assert!(a.constant_time_eq(&a_clone));
    assert!(!a.constant_time_eq(&b));
    assert!(!a.constant_time_eq(&shorter));
    assert!(!shorter.constant_time_eq(&a));
}

#[test]
fn control_endpoints_fail_closed_403_when_operator_secret_is_unset_while_mcp_works() {
    let agent_secret = LaunchSecret::generate().expect("generate agent secret");
    let host = Arc::new(MockControlHost::new());
    let cfg = StreamableHttpConfig::default().with_launch_secret(agent_secret.clone());
    assert!(cfg.operator_control_secret.is_none());

    let handle =
        StreamableHttpServer::bind_host(Arc::clone(&host) as Arc<dyn OrchestratorHost>, cfg)
            .expect("bind server");
    let addr = handle.local_addr();
    let agent_bearer = format!("Bearer {}", agent_secret.as_str());

    for path in [
        "/control/attach",
        "/control/approve",
        "/control/deny",
        "/control/shutdown",
    ] {
        let resp_no_auth = post_control(addr, path, None, "");
        assert!(
            resp_no_auth.starts_with("HTTP/1.1 403 Forbidden"),
            "{path} without auth must return 403 when operator secret unset: {resp_no_auth}"
        );
        let resp_agent = post_control(addr, path, Some(&agent_bearer), "");
        assert!(
            resp_agent.starts_with("HTTP/1.1 403 Forbidden"),
            "{path} with agent token must return 403 when operator secret unset: {resp_agent}"
        );
        assert!(
            !resp_agent.contains(agent_secret.as_str()),
            "403 response must never echo raw agent secret"
        );
    }

    assert!(!host.attach_called.load(Ordering::SeqCst));
    assert!(!host.approve_called.load(Ordering::SeqCst));
    assert!(!host.deny_called.load(Ordering::SeqCst));
    assert!(!handle.is_shutdown());

    // /mcp continues to work normally with agent launch_secret.
    let mcp_resp = post_mcp_initialize(addr, Some(&agent_bearer));
    assert!(
        mcp_resp.starts_with("HTTP/1.1 200 OK"),
        "/mcp with valid agent launch_secret must succeed: {mcp_resp}"
    );
}

#[test]
fn control_endpoints_reject_aliased_secrets_with_403() {
    let shared_secret = LaunchSecret::generate().expect("generate shared secret");
    let host = Arc::new(MockControlHost::new());
    let cfg = StreamableHttpConfig::default()
        .with_launch_secret(shared_secret.clone())
        .with_operator_control_secret(shared_secret.clone());

    let handle =
        StreamableHttpServer::bind_host(Arc::clone(&host) as Arc<dyn OrchestratorHost>, cfg)
            .expect("bind server");
    let addr = handle.local_addr();
    let bearer = format!("Bearer {}", shared_secret.as_str());

    for path in [
        "/control/attach",
        "/control/approve",
        "/control/deny",
        "/control/shutdown",
    ] {
        let resp = post_control(addr, path, Some(&bearer), "");
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "{path} must fail closed with 403 when operator secret aliases launch secret: {resp}"
        );
        assert!(
            !resp.contains(shared_secret.as_str()),
            "403 response must never echo aliased secret"
        );
    }

    assert!(!host.attach_called.load(Ordering::SeqCst));
    assert!(!host.approve_called.load(Ordering::SeqCst));
    assert!(!host.deny_called.load(Ordering::SeqCst));
    assert!(!handle.is_shutdown());
}

#[test]
fn control_endpoints_enforce_distinct_operator_secret_403_401_and_200_flows() {
    let agent_secret = LaunchSecret::generate().expect("generate agent secret");
    let operator_secret = LaunchSecret::generate().expect("generate operator secret");
    assert!(!agent_secret.constant_time_eq(&operator_secret));

    let host = Arc::new(MockControlHost::new());
    let cfg = StreamableHttpConfig::default()
        .with_launch_secret(agent_secret.clone())
        .with_operator_control_secret(operator_secret.clone());

    let handle =
        StreamableHttpServer::bind_host(Arc::clone(&host) as Arc<dyn OrchestratorHost>, cfg)
            .expect("bind server");
    let addr = handle.local_addr();
    let agent_bearer = format!("Bearer {}", agent_secret.as_str());
    let operator_bearer = format!("Bearer {}", operator_secret.as_str());

    // 1. Agent token must fail closed with 403 on all four /control/* endpoints.
    for path in [
        "/control/attach",
        "/control/approve",
        "/control/deny",
        "/control/shutdown",
    ] {
        let resp = post_control(addr, path, Some(&agent_bearer), "");
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "{path} with agent launch_secret must return 403: {resp}"
        );
        assert!(!resp.contains(agent_secret.as_str()));
        assert!(!resp.contains(operator_secret.as_str()));
    }

    // 2. Missing or invalid Authorization header must return 401 with WWW-Authenticate realm.
    for auth in [None, Some("Bearer wrong-token"), Some("Basic dXNlcjpwYXNz")] {
        let resp = post_control(addr, "/control/approve", auth, "");
        assert!(
            resp.starts_with("HTTP/1.1 401 Unauthorized"),
            "missing/invalid header ({auth:?}) must return 401: {resp}"
        );
        assert!(
            resp.contains("WWW-Authenticate: Bearer realm=\"rust-browser-control\""),
            "401 response must include rust-browser-control realm: {resp}"
        );
    }

    // 3. Operator token must NOT authenticate /mcp (privilege separation works both ways).
    let mcp_with_op = post_mcp_initialize(addr, Some(&operator_bearer));
    assert!(
        mcp_with_op.starts_with("HTTP/1.1 401 Unauthorized"),
        "/mcp must reject operator_control_secret with 401: {mcp_with_op}"
    );

    // 4. Non-loopback Host/Origin must still be rejected 403 even with valid operator secret.
    let bad_origin = send_http(
        addr,
        &format!(
            "POST /control/attach HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\nAuthorization: {operator_bearer}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        bad_origin.starts_with("HTTP/1.1 403 Forbidden"),
        "non-loopback Origin must fail closed with 403 before control auth: {bad_origin}"
    );
    assert!(!host.attach_called.load(Ordering::SeqCst));

    // 5. Valid distinct operator_control_secret succeeds on all four /control/* endpoints.
    let attach = post_control(addr, "/control/attach", Some(&operator_bearer), "");
    assert!(
        attach.starts_with("HTTP/1.1 200 OK") && attach.contains("\"attached\":true"),
        "attach should succeed with operator secret: {attach}"
    );
    assert!(host.attach_called.load(Ordering::SeqCst));

    let approve = post_control(
        addr,
        "/control/approve",
        Some(&operator_bearer),
        r#"{"rationale":"human verified"}"#,
    );
    assert!(
        approve.starts_with("HTTP/1.1 200 OK") && approve.contains("\"approved\":true"),
        "approve should succeed with operator secret: {approve}"
    );
    assert!(host.approve_called.load(Ordering::SeqCst));

    let deny = post_control(
        addr,
        "/control/deny",
        Some(&operator_bearer),
        r#"{"rationale":"human denied"}"#,
    );
    assert!(
        deny.starts_with("HTTP/1.1 200 OK") && deny.contains("\"approved\":false"),
        "deny should succeed with operator secret: {deny}"
    );
    assert!(host.deny_called.load(Ordering::SeqCst));

    let shutdown = post_control(addr, "/control/shutdown", Some(&operator_bearer), "");
    assert!(
        shutdown.starts_with("HTTP/1.1 200 OK") && shutdown.contains("\"shutdown\":true"),
        "shutdown should succeed with operator secret: {shutdown}"
    );
    assert!(handle.is_shutdown());
}
