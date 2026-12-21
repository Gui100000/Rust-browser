//! Integration tests verifying live [`SharedPrivacySignals`] propagation across
//! [`BrowserApp::new`], [`BrowserApp::with_live_http_fetcher`], [`BrowserApp::update_settings`],
//! `PureRustWebEngine`, and `CookieJar` preservation.

use std::sync::Arc;

#[cfg(feature = "js")]
use browser_app::WebEngineBackend;
use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};

#[test]
fn update_settings_propagates_privacy_signals_in_place_and_records_zero_pii_audit() {
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1280, 800, 1.0),
    );

    let shared_signals = app.privacy_signals();
    let initial_cookie_jar = app.cookie_jar();
    assert!(shared_signals.global_privacy_control());
    assert!(!shared_signals.send_do_not_track());
    assert!(app.settings().global_privacy_control);
    assert!(!app.settings().send_do_not_track);

    let mut next_settings = app.settings().clone();
    next_settings.global_privacy_control = false;
    next_settings.send_do_not_track = true;
    app.update_settings(next_settings)
        .expect("updating privacy signals should succeed");

    // Same atomic handle flipped in place; CookieJar identity preserved.
    assert!(!shared_signals.global_privacy_control());
    assert!(shared_signals.send_do_not_track());
    assert!(Arc::ptr_eq(&initial_cookie_jar, &app.cookie_jar()));

    let records = app.audit_sink().snapshot();
    assert!(
        records.iter().any(|record| {
            record.summary.contains(
                "updated privacy signals (global_privacy_control=false, send_do_not_track=true)",
            )
        }),
        "expected zero-PII audit record for privacy signal update"
    );
}

#[cfg(feature = "js")]
#[test]
fn update_settings_propagates_live_navigator_gpc_and_dnt_in_browser_app_engine() {
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1280, 800, 1.0),
    );

    let before = app
        .web_engine_mut()
        .evaluate_script(
            "String(navigator.globalPrivacyControl === true) + ':' + String(navigator.doNotTrack === null)",
        )
        .expect("default navigator evaluation should succeed");
    assert_eq!(before, "true:true");

    let mut updated = app.settings().clone();
    updated.global_privacy_control = false;
    updated.send_do_not_track = true;
    app.update_settings(updated)
        .expect("update_settings should succeed");

    let after = app
        .web_engine_mut()
        .evaluate_script(
            "String(navigator.globalPrivacyControl === false) + ':' + String(navigator.doNotTrack === '1')",
        )
        .expect("updated navigator evaluation should succeed");
    assert_eq!(after, "true:true");
}

#[cfg(feature = "net")]
#[test]
fn live_http_fetcher_shares_privacy_signals_and_preserves_cookie_jar_across_updates() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;
    use std::thread;

    use browser_app::{ExperimentalTlsOptIn, TlsBuildChannel};
    use web_engine::{EngineNavigationPolicy, PureRustHttpFetcher};

    type HeaderList = Vec<(String, String)>;

    // 1. Verify `with_live_http_fetcher` attaches a live fetcher under valid default config
    //    (SSRF `block_private_networks = true`) and preserves fetcher + CookieJar identity
    //    across `BrowserApp::update_settings`.
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1280, 800, 1.0),
    )
    .with_tls_build_channel(TlsBuildChannel::NonProduction)
    .with_live_http_fetcher(ExperimentalTlsOptIn::pure_rust_experimental())
    .expect("live http fetcher should attach in dev channel");

    let live_fetcher_before = app.http_fetcher().expect("live fetcher should be attached");
    let cookie_jar_before = app.cookie_jar();
    let mut toggled = app.settings().clone();
    toggled.global_privacy_control = false;
    toggled.send_do_not_track = true;
    app.update_settings(toggled)
        .expect("update_settings should succeed on valid default config");
    let live_fetcher_after = app.http_fetcher().expect("live fetcher still attached");
    assert!(Arc::ptr_eq(&live_fetcher_before, &live_fetcher_after));
    assert!(Arc::ptr_eq(&cookie_jar_before, &app.cookie_jar()));
    assert!(!app.privacy_signals().global_privacy_control());
    assert!(app.privacy_signals().send_do_not_track());

    // Reset back to default (GPC=true, DNT=false) before live loopback wire verification.
    let mut reset = app.settings().clone();
    reset.global_privacy_control = true;
    reset.send_do_not_track = false;
    app.update_settings(reset)
        .expect("resetting privacy signals should succeed");

    // 2. Verify live wire-level header propagation and CookieJar preservation against a
    //    loopback server using a PureRustHttpFetcher sharing `app.privacy_signals()` and
    //    `app.cookie_jar()`.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
    let port = listener.local_addr().expect("local addr").port();
    let seen_headers: Arc<Mutex<Vec<HeaderList>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_headers);

    let server = thread::spawn(move || {
        for req_idx in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept connection");
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line);
            let mut headers = Vec::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).expect("read header");
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((name, value)) = line.trim_end_matches(['\r', '\n']).split_once(':') {
                    headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
                }
            }
            seen_clone.lock().expect("lock headers").push(headers);
            let set_cookie = if req_idx == 0 {
                "Set-Cookie: session=preserved123; Path=/\r\n"
            } else {
                ""
            };
            let body = "<html><head><title>Live</title></head><body>ok</body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{set_cookie}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write response");
            let _ = stream.flush();
        }
    });

    let loopback_policy = EngineNavigationPolicy {
        block_private_networks: false,
        ..EngineNavigationPolicy::default()
    };
    let loopback_fetcher = PureRustHttpFetcher::new()
        .with_navigation_policy(loopback_policy)
        .with_cookie_jar(app.cookie_jar())
        .with_privacy_signals(app.privacy_signals());
    app.with_http_fetcher(Arc::new(loopback_fetcher));

    let fetcher_before = app.http_fetcher().expect("fetcher should be attached");
    let url = format!("http://127.0.0.1:{port}/page");

    let resp1 = fetcher_before
        .get(&url)
        .expect("first fetch should succeed");
    assert_eq!(resp1.metadata.status_code, 200);

    // Flip privacy signals live via BrowserApp::update_settings.
    let mut next_settings = app.settings().clone();
    next_settings.global_privacy_control = false;
    next_settings.send_do_not_track = true;
    app.update_settings(next_settings)
        .expect("update_settings should succeed");

    // Fetcher and CookieJar instances must NOT have been replaced.
    let fetcher_after = app.http_fetcher().expect("fetcher still attached");
    assert!(Arc::ptr_eq(&fetcher_before, &fetcher_after));
    assert!(Arc::ptr_eq(&cookie_jar_before, &app.cookie_jar()));

    let resp2 = fetcher_after
        .get(&url)
        .expect("second fetch should succeed");
    assert_eq!(resp2.metadata.status_code, 200);

    server.join().expect("server thread finished");
    let captured = seen_headers.lock().expect("lock headers");
    assert_eq!(captured.len(), 2);

    let find = |idx: usize, name: &str| -> Option<String> {
        captured[idx]
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(find(0, "sec-gpc").as_deref(), Some("1"));
    assert_eq!(find(0, "dnt"), None);

    assert_eq!(find(1, "sec-gpc"), None);
    assert_eq!(find(1, "dnt").as_deref(), Some("1"));
    assert_eq!(find(1, "cookie").as_deref(), Some("session=preserved123"));
}
