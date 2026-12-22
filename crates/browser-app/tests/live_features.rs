//! Integration tests for live loopback transports (`--mcp-http`, `--remote-debugging-port`),
//! `net` TLS/HTTP fetcher wiring, `persistence` (`RedbTabManager`/`RedbAuditSink`), and
//! `desktop-keyring` (`OsKeyringVault`) host builders in `browser-app`.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use agent_mcp::{CdpServerConfig, CdpServerError, HttpTransportError, StreamableHttpConfig};
#[cfg(feature = "net")]
use browser_app::TlsProviderProfile;
use browser_app::{
    AppHostTarget, BrowserApp, default_cdp_server_config, default_mcp_http_config,
    parse_loopback_socket_addr, parse_remote_debugging_port,
};
use browser_core::{BrowserConfig, ExecutionMode, TabManager, TrustLevel, ViewportSize};
#[cfg(feature = "net")]
use browser_core::{ClearBrowsingDataScope, PrivacyConfig};

fn headless_app() -> BrowserApp {
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        ..BrowserConfig::default()
    };
    BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1280, 720, 1.0),
    )
}

fn send_raw_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to loopback server");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .expect("set write timeout");
    stream
        .write_all(request.as_bytes())
        .expect("write HTTP request");
    stream.flush().expect("flush HTTP request");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(feature = "cdp-tungstenite")]
fn encode_masked_client_text_frame(payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x81); // FIN + Text
    let len = payload.len();
    if len <= 125 {
        out.push(0x80 | (len as u8));
    } else if len <= 65535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (idx, b) in payload.iter().enumerate() {
        out.push(b ^ mask[idx % 4]);
    }
    out
}

#[cfg(feature = "cdp-tungstenite")]
fn read_unmasked_server_text_frame(stream: &mut TcpStream) -> String {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).expect("read ws header");
    assert_eq!(hdr[0] & 0x0f, 0x01, "expected text frame");
    assert_eq!(hdr[1] & 0x80, 0, "server frames must be unmasked");
    let len_code = hdr[1] & 0x7f;
    let payload_len = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).expect("read 16-bit len");
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).expect("read 64-bit len");
            usize::try_from(u64::from_be_bytes(ext)).expect("length fits usize")
        }
        _ => unreachable!(),
    };
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload).expect("read ws payload");
    String::from_utf8(payload).expect("valid utf8 ws frame")
}

#[test]
fn loopback_parsers_and_servers_reject_non_loopback_fail_closed() {
    assert!(parse_loopback_socket_addr("127.0.0.1:8787").is_ok());
    assert!(parse_loopback_socket_addr("[::1]:8787").is_ok());
    assert!(parse_loopback_socket_addr("0.0.0.0:8787").is_err());
    assert!(parse_loopback_socket_addr("10.0.0.1:8787").is_err());
    assert!(parse_loopback_socket_addr("[::]:8787").is_err());

    assert_eq!(parse_remote_debugging_port("9222"), Ok(9222));
    assert!(parse_remote_debugging_port("0").is_err());
    assert!(parse_remote_debugging_port("not-a-port").is_err());
    assert!(default_cdp_server_config(0).is_err());

    let non_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 8787);
    let err = headless_app()
        .serve_mcp_http(default_mcp_http_config(non_loopback))
        .err()
        .expect("non-loopback MCP HTTP bind must fail closed");
    assert!(matches!(err, HttpTransportError::NonLoopbackBindDenied(_)));

    let cdp_err = headless_app()
        .serve_cdp(CdpServerConfig::default().with_bind_addr(non_loopback))
        .err()
        .expect("non-loopback CDP bind must fail closed");
    assert!(matches!(cdp_err, CdpServerError::NonLoopbackBindDenied(_)));
}

#[test]
fn live_loopback_mcp_http_initialize_tools_and_taint_clamping() {
    let app = headless_app();
    let cfg = StreamableHttpConfig::default()
        .with_bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        // Even if caller tries to pass TrustedSystem, it must clamp to UserDirect.
        .with_max_trust_level(TrustLevel::TrustedSystem);
    assert_eq!(cfg.effective_max_trust_level(), TrustLevel::UserDirect);

    // Default config fails closed to UntrustedWebContent.
    let default_cfg = default_mcp_http_config(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    assert_eq!(
        default_cfg.effective_max_trust_level(),
        TrustLevel::UntrustedWebContent
    );

    let handle = app
        .serve_mcp_http(default_cfg)
        .expect("bind loopback MCP HTTP server");
    let addr = handle.local_addr();
    assert!(addr.ip().is_loopback());

    // 1. POST /mcp initialize
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"smoke","version":"0.1"}}}"#;
    let init_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
        init_body.len()
    );
    let init_resp = send_raw_http(addr, &init_req);
    assert!(
        init_resp.starts_with("HTTP/1.1 200 OK"),
        "unexpected init response: {init_resp}"
    );
    assert!(init_resp.contains("MCP-Protocol-Version: 2026-07-28"));

    let session_id = init_resp
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("Mcp-Session-Id") {
                Some(v.trim().to_owned())
            } else {
                None
            }
        })
        .expect("Mcp-Session-Id header returned on initialize");

    // 2. POST /mcp tools/call navigate with omitted trust -> fail-closed UntrustedWebContent
    //    must trigger TaintFirewall / HumanApprovalRequired (never bypass HITL).
    let nav_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"navigate","arguments":{"url":"https://www.rust-lang.org"}}}"#;
    let nav_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nMcp-Session-Id: {session_id}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{nav_body}",
        nav_body.len()
    );
    let nav_resp = send_raw_http(addr, &nav_req);
    assert!(nav_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(
        nav_resp.contains("\"waitingForHuman\":true")
            && nav_resp.contains("strict taint firewall requires human approval"),
        "untrusted navigate must be gated by TaintFirewall/HITL: {nav_resp}"
    );

    // 3. DELETE /mcp tears down session cleanly.
    let del_req = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: {addr}\r\nMcp-Session-Id: {session_id}\r\nConnection: close\r\n\r\n"
    );
    let del_resp = send_raw_http(addr, &del_req);
    assert!(
        del_resp.starts_with("HTTP/1.1 204 No Content"),
        "expected 204 on session teardown: {del_resp}"
    );

    handle.shutdown();
}

#[test]
fn live_loopback_cdp_discovery_and_websocket_roundtrip() {
    let app = headless_app();
    let tab_id = app.tabs().active_tab().expect("initial tab exists").id;

    let cdp_cfg = CdpServerConfig::default()
        .with_bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let handle = app.serve_cdp(cdp_cfg).expect("bind loopback CDP server");
    let addr = handle.local_addr();
    assert!(addr.ip().is_loopback());

    // 1. GET /json/version
    let ver_req =
        format!("GET /json/version HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    let ver_resp = send_raw_http(addr, &ver_req);
    assert!(ver_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(ver_resp.contains("Rust-browser/"));
    assert!(ver_resp.contains("/devtools/browser"));

    // 2. GET /json/list
    let list_req = format!("GET /json/list HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    let list_resp = send_raw_http(addr, &list_req);
    assert!(list_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(list_resp.contains(&format!("/devtools/page/{}", tab_id.0)));

    // 3. RFC 6455 WebSocket upgrade on /devtools/page/{tab_id} + command dispatch
    #[cfg(feature = "cdp-tungstenite")]
    {
        let mut ws = TcpStream::connect(addr).expect("connect to CDP WS");
        ws.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set read timeout");
        let upgrade_req = format!(
            "GET /devtools/page/{} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            tab_id.0
        );
        ws.write_all(upgrade_req.as_bytes())
            .expect("write upgrade request");
        ws.flush().expect("flush upgrade request");

        let mut resp_bytes = Vec::new();
        let mut byte = [0u8; 1];
        while !resp_bytes.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut byte).expect("read upgrade header");
            resp_bytes.push(byte[0]);
        }
        let upgrade_resp = String::from_utf8_lossy(&resp_bytes);
        assert!(
            upgrade_resp.starts_with("HTTP/1.1 101 Switching Protocols"),
            "expected 101 Switching Protocols, got: {upgrade_resp}"
        );

        // Send a masked CDP text frame for Page.navigate without trust -> fail-closed gated.
        let cmd =
            r#"{"id":7,"method":"Page.navigate","params":{"url":"https://www.rust-lang.org"}}"#;
        let frame = encode_masked_client_text_frame(cmd.as_bytes(), [0x12, 0x34, 0x56, 0x78]);
        ws.write_all(&frame).expect("write masked WS text frame");
        ws.flush().expect("flush WS frame");

        let reply = read_unmasked_server_text_frame(&mut ws);
        assert!(
            reply.contains("\"id\":7"),
            "expected reply matching id 7: {reply}"
        );
        assert!(
            reply.contains("\"error\""),
            "untrusted Page.navigate must fail closed under TaintFirewall/HITL: {reply}"
        );
    }
    #[cfg(not(feature = "cdp-tungstenite"))]
    {
        let upgrade_req = format!(
            "GET /devtools/page/{} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            tab_id.0
        );
        let upgrade_resp = send_raw_http(addr, &upgrade_req);
        assert!(
            upgrade_resp.starts_with("HTTP/1.1 501 Not Implemented"),
            "expected 501 Not Implemented without cdp-tungstenite, got: {upgrade_resp}"
        );
    }

    handle.shutdown();
}

#[test]
fn dual_live_transports_share_orchestrator_cleanly() {
    let app = headless_app();
    let mcp_cfg = default_mcp_http_config(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let cdp_cfg = CdpServerConfig::default()
        .with_bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));

    let handles = app
        .start_live_transports(Some(mcp_cfg), Some(cdp_cfg))
        .expect("start both loopback transports");
    let mcp_addr = handles.mcp_http().expect("mcp handle").local_addr();
    let cdp_addr = handles.cdp().expect("cdp handle").local_addr();

    let init = r#"{"jsonrpc":"2.0","id":9,"method":"initialize"}"#;
    let init_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {mcp_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init}",
        init.len()
    );
    let init_resp = send_raw_http(mcp_addr, &init_req);
    assert!(init_resp.starts_with("HTTP/1.1 200 OK"));

    let ver_req =
        format!("GET /json/version HTTP/1.1\r\nHost: {cdp_addr}\r\nConnection: close\r\n\r\n");
    let ver_resp = send_raw_http(cdp_addr, &ver_req);
    assert!(ver_resp.starts_with("HTTP/1.1 200 OK"));

    handles.shutdown();
}

#[cfg(feature = "net")]
#[test]
fn net_feature_attaches_live_http_fetcher_and_updates_tls_profile() {
    use browser_app::{ExperimentalTlsOptIn, TlsBuildChannel, TlsGuardError};
    use browser_core::{AuditEventKind, AuditOutcome};

    assert!(TlsProviderProfile::is_live_tls_compiled());
    assert!(TlsProviderProfile::verify_compiled_tls_provider().is_ok());

    let mut app = headless_app().with_tls_build_channel(TlsBuildChannel::NonProduction);
    assert!(!app.has_http_fetcher());
    assert_eq!(
        app.tls_provider_profile(),
        TlsProviderProfile::PureRustOfflineDefault
    );
    assert!(!app.tls_provider_profile().live_tls_active());

    // Reject offline profile even when `net` feature is compiled.
    let offline_err = app
        .try_enable_experimental_pure_rust_tls(ExperimentalTlsOptIn::new(
            TlsProviderProfile::PureRustOfflineDefault,
            true,
        ))
        .expect_err("offline profile must reject live HTTPS attachment");
    assert_eq!(offline_err, TlsGuardError::OfflineProfileRequested);
    assert!(!app.has_http_fetcher());

    // Reject missing explicit opt-in.
    let missing_opt_in_err = app
        .try_enable_experimental_pure_rust_tls(ExperimentalTlsOptIn::new(
            TlsProviderProfile::PureRustRustCryptoExperimental,
            false,
        ))
        .expect_err("missing explicit opt-in must be denied");
    assert_eq!(
        missing_opt_in_err,
        TlsGuardError::MissingExplicitOptIn {
            profile: TlsProviderProfile::PureRustRustCryptoExperimental,
        }
    );
    assert!(!app.has_http_fetcher());

    // Allow explicit non-production opt-in on a non-production build channel.
    app = app
        .with_live_http_fetcher(ExperimentalTlsOptIn::pure_rust_experimental())
        .expect("explicit non-production opt-in should succeed on non-production channel");
    assert!(app.has_http_fetcher());
    assert_eq!(
        app.tls_provider_profile(),
        TlsProviderProfile::PureRustRustCryptoExperimental
    );
    assert!(app.tls_provider_profile().is_pure_rust());
    assert!(
        app.tls_provider_profile()
            .supports_post_quantum_x25519mlkem768()
    );
    assert!(!app.tls_provider_profile().is_production_release_allowed());
    assert!(app.tls_provider_profile().live_tls_active());
    let diagnostic = app.tls_policy_diagnostic();
    assert!(diagnostic.contains("pure_rust=true"));
    assert!(diagnostic.contains("post_quantum_x25519mlkem768=true"));
    assert!(diagnostic.contains("production_release_allowed=false"));

    let records = app.audit_sink().snapshot();
    assert!(records.iter().any(|rec| {
        rec.event == AuditEventKind::SensitiveAction
            && matches!(rec.outcome, AuditOutcome::Denied { .. })
            && rec.summary.contains("denied experimental TLS activation")
    }));
    assert!(records.iter().any(|rec| {
        rec.event == AuditEventKind::SensitiveAction
            && rec.outcome == AuditOutcome::Allowed
            && rec.summary.contains("enabled experimental Pure-Rust TLS")
    }));

    app.clear_http_fetcher();
    assert!(!app.has_http_fetcher());
    assert_eq!(
        app.tls_provider_profile(),
        TlsProviderProfile::PureRustOfflineDefault
    );
    assert!(!app.tls_provider_profile().live_tls_active());
}

#[cfg(feature = "net")]
#[test]
fn production_channel_rejects_experimental_tls_and_records_denied_audit() {
    use browser_app::{ExperimentalTlsOptIn, TlsBuildChannel, TlsGuardError};
    use browser_core::{AuditEventKind, AuditOutcome};

    let mut app = headless_app().with_tls_build_channel(TlsBuildChannel::Production);
    assert!(!app.has_http_fetcher());
    assert_eq!(
        app.tls_provider_profile(),
        TlsProviderProfile::PureRustOfflineDefault
    );

    let err = app
        .try_enable_experimental_pure_rust_tls(ExperimentalTlsOptIn::pure_rust_experimental())
        .expect_err("production channel must reject experimental TLS");
    assert_eq!(
        err,
        TlsGuardError::ProductionReleaseDisallowed {
            profile: TlsProviderProfile::PureRustRustCryptoExperimental,
        }
    );
    assert!(err.to_string().contains("ADR 0005"));
    assert!(!app.has_http_fetcher());
    assert_eq!(
        app.tls_provider_profile(),
        TlsProviderProfile::PureRustOfflineDefault
    );

    let records = app.audit_sink().snapshot();
    assert!(
        records.iter().any(|rec| {
            rec.event == AuditEventKind::SensitiveAction
                && matches!(rec.outcome, AuditOutcome::Denied { .. })
                && rec.summary.contains("channel=production")
                && rec.summary.contains("production_release_allowed=false")
        }),
        "denied experimental TLS attempt in production must emit structured AuditRecord"
    );
}

#[cfg(feature = "net")]
#[test]
fn net_feature_attaches_shared_cookie_jar_and_preserves_wiring_across_erasure() {
    use std::sync::Arc;
    use web_engine::WebEngineBackend;

    let config = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        privacy: PrivacyConfig {
            adblock_enabled: false,
            ..PrivacyConfig::default()
        },
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1280, 720, 1.0),
    )
    .with_tls_build_channel(browser_app::TlsBuildChannel::NonProduction);
    let jar = app.cookie_jar();
    let count_before_live = Arc::strong_count(&jar);

    app = app
        .with_live_http_fetcher(browser_app::ExperimentalTlsOptIn::pure_rust_experimental())
        .expect("explicit non-production opt-in should attach live fetcher");
    assert!(app.has_http_fetcher());
    assert!(
        Arc::strong_count(&jar) > count_before_live,
        "with_live_http_fetcher must attach BrowserApp's shared CookieJar to PureRustHttpFetcher"
    );

    jar.store_from_response(
        "https://app.example.org/login",
        &["sid=live-cookie-1; Path=/; Secure; HttpOnly"],
    );
    assert_eq!(jar.len(), 1);

    // History-only erasure preserves the live HttpFetcher, adblock_enabled=false, and CookieJar.
    app.clear_browsing_data(ClearBrowsingDataScope {
        history: true,
        cookies: false,
        storage: false,
        cache: false,
        open_tabs: false,
    });
    assert!(app.has_http_fetcher());
    assert!(!app.orchestrator().engine().adblock_enabled());
    assert_eq!(jar.len(), 1);

    // Cookie erasure clears the shared CookieJar while preserving the live HttpFetcher and policy.
    app.clear_browsing_data(ClearBrowsingDataScope {
        history: false,
        cookies: true,
        storage: false,
        cache: false,
        open_tabs: false,
    });
    assert!(app.has_http_fetcher());
    assert!(!app.orchestrator().engine().adblock_enabled());
    assert!(jar.is_empty());

    // Detaching the live fetcher releases its reference to the shared CookieJar.
    app.clear_http_fetcher();
    assert!(!app.has_http_fetcher());
    assert_eq!(Arc::strong_count(&jar), count_before_live);
}

#[cfg(feature = "persistence")]
#[test]
fn persistence_feature_attaches_redb_tab_manager_and_audit_sink() {
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-app-persistence-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    let tabs_db = dir.join("tabs.redb");
    let audit_db = dir.join("audit.redb");

    {
        let mut app = headless_app()
            .with_redb_audit_sink(&audit_db)
            .expect("open redb audit sink")
            .with_redb_tab_manager(&tabs_db, "persist-session")
            .expect("open redb tab manager");
        assert!(app.tabs().is_persistent());
        app.open_tab("https://www.rust-lang.org")
            .expect("open persisted tab");
        assert_eq!(app.tabs().list_tabs().len(), 1);
    }

    // Reopen in a fresh BrowserApp and confirm persisted tab restoration.
    let restored = headless_app()
        .with_redb_tab_manager(&tabs_db, "persist-session")
        .expect("reopen redb tab manager");
    assert!(restored.tabs().is_persistent());
    let tabs = restored.tabs().list_tabs();
    assert_eq!(tabs.len(), 1);
    assert_eq!(tabs[0].url, "https://www.rust-lang.org");

    drop(restored);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "desktop-keyring")]
#[test]
fn desktop_keyring_feature_attaches_os_keyring_and_rejects_mobile_and_invalid_service() {
    let desktop = headless_app()
        .with_default_os_keyring_vault()
        .expect("desktop host should attach OsKeyringVault");
    assert!(desktop.is_os_keyring_vault_active());

    // Empty service name must fail closed.
    assert!(headless_app().with_os_keyring_vault("   ").is_err());

    // Non-desktop targets must fail closed.
    let mobile = BrowserApp::new(
        AppHostTarget::Android,
        BrowserConfig::default(),
        ViewportSize::new(390, 844, 3.0),
    );
    assert!(mobile.with_default_os_keyring_vault().is_err());
}

#[cfg(feature = "persistence")]
#[test]
fn live_transports_retain_redb_tab_manager_and_persist_mcp_navigation_across_restart() {
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-live-transport-persist-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    let tabs_db = dir.join("tabs.redb");

    {
        let mut app = headless_app()
            .with_redb_tab_manager(&tabs_db, "live-session")
            .expect("attach redb tab manager");
        let _tab = app
            .open_tab("https://example.org/start")
            .expect("open initial persisted tab");

        let mcp_cfg = StreamableHttpConfig::default()
            .with_bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_max_trust_level(TrustLevel::UserDirect);
        let cdp_cfg = CdpServerConfig::default()
            .with_bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));

        let handles = app
            .start_live_transports(Some(mcp_cfg), Some(cdp_cfg))
            .expect("start live transports");
        let mcp_addr = handles.mcp_http().expect("mcp handle").local_addr();

        // Initialize MCP session.
        let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"persist-test","version":"0.1"}}}"#;
        let init_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {mcp_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            init_body.len()
        );
        let init_resp = send_raw_http(mcp_addr, &init_req);
        assert!(init_resp.starts_with("HTTP/1.1 200 OK"));
        let session_id = init_resp
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("Mcp-Session-Id")
                    .then(|| v.trim().to_owned())
            })
            .expect("Mcp-Session-Id header returned");

        // Perform a trusted navigation over live MCP HTTP.
        let nav_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"navigate","arguments":{"url":"https://www.rust-lang.org"},"trust":"user_direct"}}"#;
        let nav_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {mcp_addr}\r\nMcp-Session-Id: {session_id}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{nav_body}",
            nav_body.len()
        );
        let nav_resp = send_raw_http(mcp_addr, &nav_req);
        assert!(
            nav_resp.starts_with("HTTP/1.1 200 OK"),
            "unexpected navigate response: {nav_resp}"
        );

        // Shared BrowserApp session retains tabs, UI, and persistence live.
        {
            let locked = handles.app().lock().expect("lock shared BrowserApp");
            assert!(locked.tabs().is_persistent());
            assert_eq!(
                locked.tabs().active_tab().map(|t| t.url.as_str()),
                Some("https://www.rust-lang.org")
            );
            assert_eq!(locked.ui().url_bar().value, "https://www.rust-lang.org");
        }

        handles.shutdown();
        handles.wait_until_shutdown();
    }

    // Reopen tabs.redb in a fresh manager and confirm the navigated URL persisted.
    let reopened =
        browser_core::RedbTabManager::open(&tabs_db, "live-session").expect("reopen tabs.redb");
    let tabs = reopened.list_tabs();
    assert_eq!(tabs.len(), 1);
    assert_eq!(tabs[0].url, "https://www.rust-lang.org");

    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "persistence")]
#[test]
fn with_attached_redb_tab_manager_removes_ghost_tab1_and_syncs_engine_url() {
    use web_engine::WebEngineBackend as _;

    let dir = std::env::temp_dir().join(format!(
        "rust-browser-redb-hydration-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    let tabs_db = dir.join("tabs.redb");

    let restored_tab_id = {
        let mut manager =
            browser_core::RedbTabManager::open(&tabs_db, "hydration-session").expect("open redb");
        let first = manager
            .create_tab("https://example.org/temp")
            .expect("create TabId(1)");
        let second = manager
            .create_tab("https://www.rust-lang.org")
            .expect("create TabId(2)");
        manager.close_tab(first).expect("close TabId(1)");
        assert_ne!(second, browser_core::TabId(1));
        second
    };

    let opened =
        browser_core::RedbTabManager::open(&tabs_db, "hydration-session").expect("reopen redb");
    let app = headless_app().with_attached_redb_tab_manager(opened);

    let targets = app.orchestrator().tab_targets_snapshot();
    assert_eq!(
        targets.len(),
        1,
        "orchestrator must contain only restored tabs (no ghost TabId(1)): {targets:?}"
    );
    assert_eq!(targets[0].tab_id, restored_tab_id);
    assert_eq!(targets[0].url, "https://www.rust-lang.org");
    assert!(targets[0].active);
    assert_eq!(app.web_engine().current_url(), "https://www.rust-lang.org");
    assert_eq!(app.ui().url_bar().value, "https://www.rust-lang.org");

    drop(app);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn launch_secret_resolution_owner_only_file_and_authenticated_transports() {
    use browser_app::{
        LAUNCH_SECRET_ENV_VAR, LaunchSecretSource, default_cdp_server_config_with_secret,
        default_mcp_http_config_with_secret, format_launch_secret_stderr_notice,
        format_loopback_auth_stderr_notice, resolve_launch_secret_from_env_value,
        runtime_auth_file_path, write_runtime_launch_secret_file,
    };

    // 1. Auto-generated default secret produces 256-bit hex token.
    let generated =
        resolve_launch_secret_from_env_value(None).expect("CSPRNG LaunchSecret generation");
    assert_eq!(generated.source, LaunchSecretSource::Generated);
    assert_eq!(generated.secret.as_str().len(), 64);

    // 2. Explicit env value succeeds for valid tokens and fails closed without echoing bad values.
    let from_env = resolve_launch_secret_from_env_value(Some("dev-loopback-secret-01"))
        .expect("valid env token");
    assert_eq!(from_env.source, LaunchSecretSource::Environment);
    assert_eq!(from_env.secret.as_str(), "dev-loopback-secret-01");

    for bad_token in ["", "secret with spaces", "bad\nsecret", "bad\tsecret"] {
        let err = resolve_launch_secret_from_env_value(Some(bad_token))
            .expect_err("invalid env token must fail closed");
        assert!(
            err.contains(LAUNCH_SECRET_ENV_VAR),
            "error must reference {LAUNCH_SECRET_ENV_VAR}: {err}"
        );
        if !bad_token.is_empty() {
            assert!(
                !err.contains(bad_token),
                "error must never echo invalid secret value: {err}"
            );
        }
    }

    // 3. Owner-only runtime token file has 0o600 permissions on Unix and cleans up on Drop.
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-launch-secret-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let token_path = {
        let guard = write_runtime_launch_secret_file(&dir, &generated.secret)
            .expect("write owner-only runtime launch secret file");
        let path = guard.path().to_path_buf();
        assert!(path.exists(), "runtime token file must exist while active");
        let contents = std::fs::read_to_string(&path).expect("read runtime token file");
        assert_eq!(contents.trim(), generated.secret.as_str());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::symlink_metadata(&path)
                .expect("stat runtime token file")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "runtime token file must be owner-only 0o600, got {mode:o}"
            );
        }

        // Plain-language stderr notice includes file path + Authorization: Bearer + env var,
        // and never leaks the raw secret token.
        assert_eq!(path, runtime_auth_file_path(&dir));
        let notice = format_loopback_auth_stderr_notice(false, Some(&path));
        assert_eq!(
            notice,
            format_launch_secret_stderr_notice(LaunchSecretSource::Generated, Some(&path))
        );
        assert!(notice.contains(&path.display().to_string()));
        assert!(notice.contains("Authorization: Bearer"));
        assert!(notice.contains(LAUNCH_SECRET_ENV_VAR));
        assert!(
            !notice.contains(generated.secret.as_str()),
            "stderr notice must never print the raw bearer token"
        );

        let generated_no_path_notice = format_loopback_auth_stderr_notice(false, None);
        assert!(generated_no_path_notice.contains("Authorization: Bearer"));
        assert!(generated_no_path_notice.contains(LAUNCH_SECRET_ENV_VAR));
        assert!(!generated_no_path_notice.contains(generated.secret.as_str()));

        let env_notice = format_loopback_auth_stderr_notice(true, None);
        assert_eq!(
            env_notice,
            format_launch_secret_stderr_notice(LaunchSecretSource::Environment, None)
        );
        assert!(env_notice.contains("Authorization: Bearer"));
        assert!(env_notice.contains(LAUNCH_SECRET_ENV_VAR));
        assert!(!env_notice.contains(from_env.secret.as_str()));
        path
    };
    assert!(
        !token_path.exists(),
        "runtime token file must be removed on Drop"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // 4. Authenticated config builders enforce bearer auth on both MCP HTTP and CDP.
    let app = headless_app();
    let mcp_cfg = default_mcp_http_config_with_secret(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        from_env.secret.clone(),
    );
    let mut cdp_cfg = default_cdp_server_config_with_secret(9222, from_env.secret.clone())
        .expect("valid CDP config");
    cdp_cfg.bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let handles = app
        .start_live_transports(Some(mcp_cfg), Some(cdp_cfg))
        .expect("start authenticated transports");
    let mcp_addr = handles.mcp_http().expect("mcp handle").local_addr();
    let cdp_addr = handles.cdp().expect("cdp handle").local_addr();

    let unauth_cdp = send_raw_http(
        cdp_addr,
        &format!("GET /json/version HTTP/1.1\r\nHost: {cdp_addr}\r\nConnection: close\r\n\r\n"),
    );
    assert!(
        unauth_cdp.starts_with("HTTP/1.1 401 Unauthorized"),
        "unauthenticated CDP must return 401: {unauth_cdp}"
    );

    let auth_cdp = send_raw_http(
        cdp_addr,
        &format!(
            "GET /json/version HTTP/1.1\r\nHost: {cdp_addr}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            from_env.secret.as_str()
        ),
    );
    assert!(
        auth_cdp.starts_with("HTTP/1.1 200 OK"),
        "authenticated CDP must return 200: {auth_cdp}"
    );

    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#;
    let unauth_mcp = send_raw_http(
        mcp_addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {mcp_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init}",
            init.len()
        ),
    );
    assert!(
        unauth_mcp.starts_with("HTTP/1.1 401 Unauthorized"),
        "unauthenticated MCP HTTP must return 401: {unauth_mcp}"
    );

    let auth_mcp = send_raw_http(
        mcp_addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {mcp_addr}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init}",
            from_env.secret.as_str(),
            init.len()
        ),
    );
    assert!(
        auth_mcp.starts_with("HTTP/1.1 200 OK"),
        "authenticated MCP HTTP must return 200: {auth_mcp}"
    );

    handles.shutdown();
}
