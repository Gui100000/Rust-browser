//! Wire-level HTTP and runtime JS integration tests for lock-free [`SharedPrivacySignals`]
//! (`Sec-GPC: 1`, `DNT: 1`, `navigator.globalPrivacyControl`, and `navigator.doNotTrack`).

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use web_engine::{
    EngineNavigationPolicy, HttpFetcher, HttpRequest, PureRustHttpFetcher, SharedPrivacySignals,
};
#[cfg(feature = "js")]
use web_engine::{PureRustWebEngine, WebEngineBackend};

type CapturedHeaders = Arc<Mutex<Vec<Vec<(String, String)>>>>;

fn loopback_policy() -> EngineNavigationPolicy {
    EngineNavigationPolicy {
        block_private_networks: false,
        ..EngineNavigationPolicy::default()
    }
}

fn spawn_header_capture_server(
    expected_requests: usize,
) -> (u16, CapturedHeaders, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback test server");
    let port = listener.local_addr().expect("local addr").port();
    let captured: CapturedHeaders = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured);

    let handle = thread::spawn(move || {
        for _ in 0..expected_requests {
            let (mut stream, _) = listener.accept().expect("accept connection");
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut request_line = String::new();
            let _ = reader.read_line(&mut request_line);
            let mut headers = Vec::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).expect("read header line");
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((name, value)) = line.trim_end_matches(['\r', '\n']).split_once(':') {
                    headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
                }
            }
            captured_clone.lock().expect("lock captured").push(headers);
            let response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            stream
                .write_all(response.as_bytes())
                .expect("write response");
            let _ = stream.flush();
        }
    });

    (port, captured, handle)
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

#[test]
fn http_fetcher_emits_and_toggles_gpc_and_dnt_headers_live() {
    let (port, captured, server) = spawn_header_capture_server(4);
    let signals = SharedPrivacySignals::default();
    let fetcher = PureRustHttpFetcher::new()
        .with_navigation_policy(loopback_policy())
        .with_privacy_signals(signals.clone());
    let url = format!("http://127.0.0.1:{port}/check");

    // 1. Default: GPC = true, DNT = false.
    let resp = fetcher.get(&url).expect("default fetch should succeed");
    assert_eq!(resp.metadata.status_code, 200);

    // 2. Flip DNT = true in place (no fetcher rebuild).
    signals.set_send_do_not_track(true);
    let resp = fetcher.get(&url).expect("gpc+dnt fetch should succeed");
    assert_eq!(resp.metadata.status_code, 200);

    // 3. Flip GPC = false in place.
    signals.set_global_privacy_control(false);
    let resp = fetcher.get(&url).expect("dnt-only fetch should succeed");
    assert_eq!(resp.metadata.status_code, 200);

    // 4. Flip both false, and test caller-supplied header preservation.
    signals.update(true, true);
    let custom_req = HttpRequest::get(&url)
        .with_header("Sec-GPC", "0")
        .with_header("dnt", "0");
    let resp = fetcher
        .fetch(&custom_req)
        .expect("caller override fetch should succeed");
    assert_eq!(resp.metadata.status_code, 200);

    server.join().expect("server thread should finish");
    let requests = captured.lock().expect("lock captured");
    assert_eq!(requests.len(), 4);

    assert_eq!(find_header(&requests[0], "sec-gpc"), Some("1"));
    assert_eq!(find_header(&requests[0], "dnt"), None);

    assert_eq!(find_header(&requests[1], "sec-gpc"), Some("1"));
    assert_eq!(find_header(&requests[1], "dnt"), Some("1"));

    assert_eq!(find_header(&requests[2], "sec-gpc"), None);
    assert_eq!(find_header(&requests[2], "dnt"), Some("1"));

    assert_eq!(find_header(&requests[3], "sec-gpc"), Some("0"));
    assert_eq!(find_header(&requests[3], "dnt"), Some("0"));
}

#[test]
fn cross_origin_redirect_preserves_gpc_and_dnt_while_stripping_credentials() {
    let (target_port, target_captured, target_server) = spawn_header_capture_server(1);

    // First origin redirects to second origin (different port => cross-origin).
    let redirect_listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect server");
    let redirect_port = redirect_listener.local_addr().expect("local addr").port();
    let origin1_captured: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let origin1_clone = Arc::clone(&origin1_captured);

    let redirect_server = thread::spawn(move || {
        let (mut stream, _) = redirect_listener.accept().expect("accept redirect hop");
        let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
        let mut request_line = String::new();
        let _ = reader.read_line(&mut request_line);
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).expect("read header line");
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((name, value)) = line.trim_end_matches(['\r', '\n']).split_once(':') {
                headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
            }
        }
        *origin1_clone.lock().expect("lock origin1") = headers;
        let response = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/landed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(response.as_bytes())
            .expect("write redirect response");
        let _ = stream.flush();
    });

    let signals = SharedPrivacySignals::new(true, true);
    let fetcher = PureRustHttpFetcher::new()
        .with_navigation_policy(loopback_policy())
        .with_privacy_signals(signals);

    let req = HttpRequest::get(format!("http://127.0.0.1:{redirect_port}/start"))
        .with_header("Authorization", "Bearer top-secret")
        .with_header("Cookie", "sid=secret-cookie")
        .with_header("Proxy-Authorization", "Basic dXNlcjpwYXNz");
    let resp = fetcher.fetch(&req).expect("redirect fetch should succeed");
    assert_eq!(resp.metadata.status_code, 200);

    redirect_server.join().expect("redirect server join");
    target_server.join().expect("target server join");

    let hop1 = origin1_captured.lock().expect("lock origin1");
    assert_eq!(find_header(&hop1, "sec-gpc"), Some("1"));
    assert_eq!(find_header(&hop1, "dnt"), Some("1"));
    assert_eq!(
        find_header(&hop1, "authorization"),
        Some("Bearer top-secret")
    );
    assert_eq!(find_header(&hop1, "cookie"), Some("sid=secret-cookie"));
    assert_eq!(
        find_header(&hop1, "proxy-authorization"),
        Some("Basic dXNlcjpwYXNz")
    );

    let hop2_list = target_captured.lock().expect("lock target");
    assert_eq!(hop2_list.len(), 1);
    let hop2 = &hop2_list[0];
    assert_eq!(find_header(hop2, "sec-gpc"), Some("1"));
    assert_eq!(find_header(hop2, "dnt"), Some("1"));
    assert_eq!(find_header(hop2, "authorization"), None);
    assert_eq!(find_header(hop2, "cookie"), None);
    assert_eq!(find_header(hop2, "proxy-authorization"), None);
}

#[cfg(feature = "js")]
#[test]
fn pure_rust_web_engine_reads_live_shared_privacy_signals_in_evaluate_script() {
    let signals = SharedPrivacySignals::default();
    let mut engine = PureRustWebEngine::new().with_privacy_signals(signals.clone());
    engine.load_html(
        "https://example.org",
        "<html><head><title>Privacy Test</title></head><body></body></html>",
    );

    let initial = engine
        .evaluate_script(
            "String(navigator.globalPrivacyControl === true) + ':' + String(navigator.doNotTrack === null)",
        )
        .expect("initial script should evaluate");
    assert_eq!(initial, "true:true");

    // Flip shared atomics in place without recreating the engine.
    signals.update(false, true);
    let updated = engine
        .evaluate_script(
            "String(navigator.globalPrivacyControl === false) + ':' + String(navigator.doNotTrack === '1')",
        )
        .expect("updated script should evaluate");
    assert_eq!(updated, "true:true");
}
