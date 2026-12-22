//! End-to-end regression tests for per-tab human-vs-agent cookie isolation, explicit
//! `TrustLevel::UserDirect` selective cookie copy handoff, `TabContextMode::UnifiedShared`
//! opt-in/restore, and tab-close partition cleanup in `BrowserApp`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use agent_mcp::{AgentError, McpServerInterface, McpToolCall};
use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{
    ActorIdentity, BrowserConfig, ControlMode, NavigationPolicy, SelectiveCopyItem, TabManager,
    TrustLevel, ViewportSize,
};
use web_engine::net::PureRustHttpFetcher;
use web_engine::{EngineNavigationPolicy, HttpFetcher};

type SeenCookies = Arc<Mutex<Vec<(String, Option<String>)>>>;

struct LoopbackCookieServer {
    addr: std::net::SocketAddr,
    base_url: String,
    seen_cookies: SeenCookies,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LoopbackCookieServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let port = addr.port();
        let seen_cookies: SeenCookies = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_cookies);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_clone.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = stream else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_text.lines().next().unwrap_or("");
                let path = first_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_owned();
                let cookie_hdr = req_text.lines().find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("cookie")
                        .then(|| v.trim().to_owned())
                });
                seen_clone
                    .lock()
                    .expect("lock seen")
                    .push((path.clone(), cookie_hdr));

                let response = if path == "/robots.txt" || path.starts_with("/.well-known/") {
                    "HTTP/1.1 404 Not Found\r\n\
                     Content-Length: 0\r\n\
                     Connection: close\r\n\r\n"
                } else if path == "/login" {
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: text/html\r\n\
                     Set-Cookie: human_session=alpha_val; Path=/\r\n\
                     Set-Cookie: shareable_hint=beta_val; Path=/\r\n\
                     Content-Length: 39\r\n\
                     Connection: close\r\n\r\n\
                     <html><body><h1>Login</h1></body></html>"
                } else {
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: text/html\r\n\
                     Content-Length: 38\r\n\
                     Connection: close\r\n\r\n\
                     <html><body><h1>Page</h1></body></html>"
                };
                let _ = stream.write_all(response.as_bytes());
            }
        });

        Self {
            addr,
            base_url: format!("http://127.0.0.1:{port}"),
            seen_cookies,
            stop,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> Vec<(String, Option<String>)> {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            handle.join().expect("join server");
        }
        self.seen_cookies.lock().expect("lock seen").clone()
    }
}

fn agent_actor() -> ActorIdentity {
    ActorIdentity::AutonomousAgent {
        agent_id: "assistant".to_owned(),
    }
}

fn build_loopback_app() -> BrowserApp {
    let config = BrowserConfig {
        navigation: NavigationPolicy {
            block_private_networks: false,
            ..NavigationPolicy::default()
        },
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1280, 800, 1.0),
    );
    let fetcher: Arc<dyn HttpFetcher> = Arc::new(
        PureRustHttpFetcher::new()
            .with_navigation_policy(EngineNavigationPolicy {
                block_private_networks: false,
                ..EngineNavigationPolicy::default()
            })
            .with_cookie_jar(app.cookie_jar()),
    );
    app.with_http_fetcher(fetcher);
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::Collaborative);
    app
}

#[test]
fn human_tab1_cookies_are_isolated_from_tab2_and_dual_isolated_agent() {
    let server = LoopbackCookieServer::start();
    let base = server.base_url.clone();
    let mut app = build_loopback_app();

    let tab1 = app
        .open_tab(format!("{base}/login"))
        .expect("open tab1 login");
    app.open_tab(format!("{base}/check-tab2"))
        .expect("open tab2");
    app.activate_tab(tab1).expect("reactivate tab1");

    // Agent MCP navigation on tab1 under default DualIsolated mode.
    app.orchestrator_mut()
        .handle_tool_call(
            McpToolCall::navigate(format!("{base}/check-agent"), TrustLevel::UserDirect)
                .with_tab_id(tab1)
                .with_actor(agent_actor()),
        )
        .expect("agent dual-isolated navigate");

    let seen = server.finish();
    let by_path = |target: &str| {
        seen.iter()
            .filter(|(p, _)| p == target)
            .map(|(_, c)| c.clone())
            .collect::<Vec<_>>()
    };

    // First /login had no cookies; second /login (from reactivating tab1) carried tab1 cookies.
    let login_reqs = by_path("/login");
    assert_eq!(login_reqs.len(), 2);
    assert!(login_reqs[0].is_none());
    let second_hdr = login_reqs[1].as_deref().unwrap_or("");
    assert!(second_hdr.contains("human_session=alpha_val"));
    assert!(second_hdr.contains("shareable_hint=beta_val"));

    // Tab 2 saw zero cookies from Tab 1.
    assert_eq!(by_path("/check-tab2"), vec![None]);

    // Autonomous agent on Tab 1 under DualIsolated saw zero cookies from Tab 1.
    assert_eq!(by_path("/check-agent"), vec![None]);
}

#[test]
fn selective_copy_copies_only_named_cookie_and_rejects_untrusted_callers() {
    let server = LoopbackCookieServer::start();
    let base = server.base_url.clone();
    let mut app = build_loopback_app();

    let tab1 = app
        .open_tab(format!("{base}/login"))
        .expect("open tab1 login");

    // Untrusted callers MUST fail closed and copy nothing.
    for untrusted in [
        TrustLevel::ExternalToolOutput,
        TrustLevel::UntrustedWebContent,
    ] {
        let err = app
            .selective_copy_to_agent(
                tab1,
                untrusted,
                SelectiveCopyItem::CookiePartitionEntry {
                    domain: "127.0.0.1".to_owned(),
                    name: "shareable_hint".to_owned(),
                    partition_id: format!("agent-oauth-tab-{}", tab1.0),
                },
            )
            .expect_err("non-UserDirect selective copy must fail closed");
        assert!(matches!(err, AgentError::TaintDenied(_)));
    }
    assert_eq!(
        app.cookie_jar()
            .partition_len(&format!("agent-oauth-tab-{}", tab1.0)),
        0
    );

    // Explicit UserDirect selective copy copies ONLY `shareable_hint` (not `human_session`).
    let record = app
        .selective_copy_to_agent(
            tab1,
            TrustLevel::UserDirect,
            SelectiveCopyItem::CookiePartitionEntry {
                domain: "127.0.0.1".to_owned(),
                name: "shareable_hint".to_owned(),
                partition_id: format!("agent-oauth-tab-{}", tab1.0),
            },
        )
        .expect("UserDirect selective copy succeeds");
    assert_eq!(record.item_kind, "cookie_partition_entry");
    assert!(!record.redacted_summary.contains("beta_val"));
    assert!(!record.redacted_summary.contains("alpha_val"));

    app.orchestrator_mut()
        .handle_tool_call(
            McpToolCall::navigate(format!("{base}/agent-after-copy"), TrustLevel::UserDirect)
                .with_tab_id(tab1)
                .with_actor(agent_actor()),
        )
        .expect("agent navigate after selective copy");

    let seen = server.finish();
    let agent_hdr = seen
        .iter()
        .find(|(p, _)| p == "/agent-after-copy")
        .and_then(|(_, c)| c.as_deref())
        .unwrap_or("");
    assert_eq!(agent_hdr, "shareable_hint=beta_val");
    assert!(!agent_hdr.contains("human_session"));
}

#[test]
fn unified_shared_shares_human_partition_and_restore_reisolates_and_close_clears() {
    let server = LoopbackCookieServer::start();
    let base = server.base_url.clone();
    let mut app = build_loopback_app();

    let tab1 = app
        .open_tab(format!("{base}/login"))
        .expect("open tab1 login");
    let human_pid = app
        .tabs()
        .get_tab(tab1)
        .expect("tab1 exists")
        .storage_partition
        .0
        .clone();
    let agent_pid = format!("agent-oauth-tab-{}", tab1.0);

    // Switch Tab 1 to UnifiedShared.
    app.opt_in_unified_shared_tab_context(
        tab1,
        TrustLevel::UserDirect,
        "Operator accepts shared browsing cookies for tab 1",
    )
    .expect("opt in unified shared");

    app.orchestrator_mut()
        .handle_tool_call(
            McpToolCall::navigate(format!("{base}/agent-shared"), TrustLevel::UserDirect)
                .with_tab_id(tab1)
                .with_actor(agent_actor()),
        )
        .expect("agent navigate in unified shared");

    // Restore DualIsolated immediately re-isolates agent traffic.
    app.restore_dual_isolated_tab_context(tab1, TrustLevel::UserDirect)
        .expect("restore dual isolated");

    app.orchestrator_mut()
        .handle_tool_call(
            McpToolCall::navigate(format!("{base}/agent-restored"), TrustLevel::UserDirect)
                .with_tab_id(tab1)
                .with_actor(agent_actor()),
        )
        .expect("agent navigate after restore");

    let seen = server.finish();
    let shared_hdr = seen
        .iter()
        .find(|(p, _)| p == "/agent-shared")
        .and_then(|(_, c)| c.as_deref())
        .unwrap_or("");
    assert!(shared_hdr.contains("human_session=alpha_val"));
    assert!(shared_hdr.contains("shareable_hint=beta_val"));

    let restored_hdr = seen
        .iter()
        .find(|(p, _)| p == "/agent-restored")
        .and_then(|(_, c)| c.as_deref());
    assert!(restored_hdr.is_none());

    // Copy one cookie into agent partition, then close tab1 -> BOTH partitions cleared!
    app.selective_copy_to_agent(
        tab1,
        TrustLevel::UserDirect,
        SelectiveCopyItem::CookiePartitionEntry {
            domain: "127.0.0.1".to_owned(),
            name: "shareable_hint".to_owned(),
            partition_id: agent_pid.clone(),
        },
    )
    .expect("copy cookie before close");
    assert!(app.cookie_jar().partition_len(&human_pid) > 0);
    assert_eq!(app.cookie_jar().partition_len(&agent_pid), 1);

    app.close_tab(tab1).expect("close tab1");
    assert_eq!(app.cookie_jar().partition_len(&human_pid), 0);
    assert_eq!(app.cookie_jar().partition_len(&agent_pid), 0);
}
