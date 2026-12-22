#![forbid(unsafe_code)]

//! Black-box adversarial security, fuzzing, and regression integration tests for
//! `web-engine`'s 100% Pure-Rust HTTP/1.1 & HTTPS networking transport layer (`src/net/`).

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use web_engine::{
    CookieJar, DEFAULT_MAX_RESPONSE_BODY_BYTES, DisabledHttpFetcher, EngineError,
    EngineNavigationPolicy, HttpFetchError, HttpFetchLimits, HttpFetcher, HttpMethod, HttpRequest,
    InMemoryHttpFetcher, PureRustHttpFetcher, PureRustWebEngine, WebEngineBackend,
    origin_robots_txt_url, redact_url_for_error,
};

// --- Shared Pure-Rust test helpers (zero new dependencies, loopback-only) ---

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn gzip_compress(payload: &[u8], level: u8) -> Vec<u8> {
    let deflated = miniz_oxide::deflate::compress_to_vec(payload, level);
    let mut out = Vec::with_capacity(10 + deflated.len() + 8);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc32_ieee(payload).to_le_bytes());
    out.extend_from_slice(&((payload.len() as u64 & 0xffff_ffff) as u32).to_le_bytes());
    out
}

fn loopback_policy() -> EngineNavigationPolicy {
    EngineNavigationPolicy {
        block_private_networks: false,
        ..EngineNavigationPolicy::default()
    }
}

fn loopback_fetcher() -> PureRustHttpFetcher {
    PureRustHttpFetcher::new()
        .with_navigation_policy(loopback_policy())
        .with_limits(HttpFetchLimits {
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_secs(2),
            write_timeout: Duration::from_secs(2),
            ..HttpFetchLimits::default()
        })
}

fn read_retry_eintr<R: Read>(stream: &mut R, chunk: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match stream.read(chunk) {
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

fn response_declares_connection_close(resp: &[u8]) -> bool {
    let head_end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(resp.len());
    let head = String::from_utf8_lossy(&resp[..head_end]);
    head.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("connection")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("close"))
        })
    })
}

fn read_mock_http_request<R: Read>(stream: &mut R) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let n = read_retry_eintr(stream, &mut chunk).unwrap_or(0);
    if n == 0 {
        return buf;
    }
    buf.extend_from_slice(&chunk[..n]);

    // Only frame HTTP headers/body for plaintext HTTP requests so raw binary
    // probes (e.g. TLS ClientHello tests) return immediately without blocking.
    let looks_like_http = [
        b"GET ".as_slice(),
        b"POST ",
        b"PUT ",
        b"HEAD ",
        b"DELETE ",
        b"PATCH ",
        b"OPTIONS ",
    ]
    .iter()
    .any(|prefix| buf.starts_with(prefix));
    if !looks_like_http {
        return buf;
    }

    let mut header_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4);
    while header_end.is_none() && buf.len() < 65_536 {
        let Ok(read_n) = read_retry_eintr(stream, &mut chunk) else {
            break;
        };
        if read_n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..read_n]);
        header_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4);
    }

    if let Some(hdr_end) = header_end {
        let header_str = String::from_utf8_lossy(&buf[..hdr_end]);
        let content_length = header_str
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.trim().eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let expected_total = hdr_end.saturating_add(content_length).min(65_536);
        while buf.len() < expected_total {
            let Ok(read_n) = read_retry_eintr(stream, &mut chunk) else {
                break;
            };
            if read_n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..read_n]);
        }
    }

    buf
}

fn spawn_mock_server<F>(max_requests: usize, handler: F) -> (String, thread::JoinHandle<()>)
where
    F: Fn(&str) -> Vec<u8> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local mock HTTP listener");
    let base_url = format!(
        "http://127.0.0.1:{}",
        listener.local_addr().expect("listener addr").port()
    );
    let handle = thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let req_bytes = read_mock_http_request(&mut stream);
            if req_bytes.is_empty() {
                continue;
            }
            let resp = handler(&String::from_utf8_lossy(&req_bytes));
            let _ = stream.write_all(&resp);
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            // When the response declares `Connection: close`, wait for the peer to finish
            // reading and close its write half before dropping the socket so neither Linux nor
            // Windows emits a premature TCP reset racing with client response parsing.
            if response_declares_connection_close(&resp) {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let mut drain = [0u8; 256];
                while matches!(read_retry_eintr(&mut stream, &mut drain), Ok(n) if n > 0) {}
            }
        }
    });
    (base_url, handle)
}

fn spawn_sequence_server(responses: Vec<Vec<u8>>) -> (String, thread::JoinHandle<()>) {
    let count = responses.len();
    let queue = Mutex::new(std::collections::VecDeque::from(responses));
    spawn_mock_server(count, move |_| {
        queue
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .unwrap_or_default()
    })
}

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound.max(1)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

// --- 1. SSRF & DNS-rebinding defense-in-depth ---

#[test]
fn ssrf_blocks_loopback_private_metadata_and_ipv6_transition_urls() {
    let fetcher = PureRustHttpFetcher::new();
    let blocked_urls = "\
        http://127.0.0.1/admin?token=SECRET_SSRF_1 \
        http://127.255.255.254:8080/internal \
        http://0.0.0.0/ \
        http://10.0.0.1/secret \
        http://172.16.0.1/internal \
        http://172.31.255.254/internal \
        http://192.168.0.1/router \
        http://169.254.169.254/latest/meta-data/iam/security-credentials/ \
        http://100.64.0.1/cgnat \
        http://240.0.0.1/reserved \
        http://[::1]/loopback \
        http://[::]/unspecified \
        http://[fc00::1]/ula \
        http://[fd12:3456::1]/ula \
        http://[fe80::1]/link-local \
        http://[fec0::1]/site-local \
        http://[100::1]/discard-only \
        http://[2001:db8::1]/documentation \
        http://[2001:2::1]/benchmarking \
        http://[::ffff:127.0.0.1]/mapped-loopback \
        http://[::ffff:169.254.169.254]/mapped-metadata \
        http://[64:ff9b::127.0.0.1]/nat64-loopback \
        http://[64:ff9b::169.254.169.254]/nat64-metadata \
        http://[64:ff9b::10.0.0.1]/nat64-private \
        http://[64:ff9b:1::1]/local-nat64 \
        http://[::ffff:0:127.0.0.1]/siit-loopback \
        http://[::ffff:0:169.254.169.254]/siit-metadata \
        http://[::ffff:0:10.0.0.1]/siit-rfc1918 \
        http://[2002:7f00:0001::1]/6to4-loopback \
        http://[2002:a9fe:a9fe::1]/6to4-metadata \
        http://[2002:0a00:0001::1]/6to4-rfc1918 \
        http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/teredo \
        http://localhost/admin \
        http://api.localhost/v1 \
        http://metadata.internal/token \
        http://printer.local/status \
        http://ip6-localhost/ \
        http://ip6-loopback/ \
        http://2130706433/decimal-loopback \
        http://0x7f000001/hex-loopback";

    for url in blocked_urls.split_whitespace() {
        let err = fetcher.get(url).expect_err(url);
        assert!(
            matches!(err, HttpFetchError::SsrfBlocked { .. }),
            "{url}: {err:?}"
        );
        let msg = err.to_string();
        assert!(
            !msg.contains("SECRET_SSRF_1") && msg.contains("<redacted>"),
            "{msg}"
        );
    }
}

#[test]
fn navigation_policy_validate_resolved_ip_enforces_all_ssrf_ranges_with_redaction() {
    let policy = EngineNavigationPolicy::default();
    let forbidden = "127.0.0.1 10.0.0.1 172.16.0.1 192.168.1.1 169.254.169.254 100.64.0.1 \
        ::1 fc00::1 fe80::1 fec0::1 100::1 2001:db8::1 2001:2::1 2001:0::1 \
        ::ffff:127.0.0.1 64:ff9b::169.254.169.254 64:ff9b:1::1 ::ffff:0:10.0.0.1 2002:7f00:0001::1";
    for raw in forbidden.split_whitespace() {
        let ip: IpAddr = raw.parse().expect("valid IP literal");
        let err = policy.validate_resolved_ip(&ip).expect_err(raw);
        assert!(
            matches!(err, EngineError::NavigationFailed { ref url, .. } if url == "<redacted>"),
            "{ip}: {err:?}"
        );
    }

    let allowed = "93.184.216.34 2606:2800:220:1:248:1893:25c8:1946 \
        64:ff9b::93.184.216.34 ::ffff:0:93.184.216.34 2002:5db8:d822::1";
    for raw in allowed.split_whitespace() {
        let ip: IpAddr = raw.parse().expect("valid public IP literal");
        assert!(policy.validate_resolved_ip(&ip).is_ok(), "{ip} should pass");
    }
}

#[test]
fn default_fetcher_blocks_real_loopback_listener_without_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    listener.set_nonblocking(true).expect("set nonblocking");
    let port = listener.local_addr().expect("listener addr").port();

    let err = PureRustHttpFetcher::new()
        .get(&format!("http://127.0.0.1:{port}/secret?api_key=LEAKME"))
        .expect_err("default fetcher must block loopback before TCP connect");
    assert!(matches!(err, HttpFetchError::SsrfBlocked { .. }));
    assert!(!err.to_string().contains("LEAKME"));

    match listener.accept() {
        Err(io_err) if io_err.kind() == ErrorKind::WouldBlock => {}
        other => panic!("expected no incoming TCP connection, got {other:?}"),
    }
}

#[test]
fn disallowed_schemes_rejected_on_initial_url_and_redirect_hops() {
    let disallowed = [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "gopher://127.0.0.1:70/_GET",
        "data:text/html,<h1>pwn</h1>",
        "ftp://example.org/pub",
        "about:blank",
    ];

    let default_fetcher = PureRustHttpFetcher::new();
    let mut engine =
        PureRustWebEngine::new().with_http_fetcher(Box::new(PureRustHttpFetcher::new()));
    for url in disallowed {
        let err = default_fetcher.get(url).expect_err(url);
        assert!(
            matches!(err, HttpFetchError::DisallowedScheme { .. }),
            "{url}: {err:?}"
        );
        assert!(err.to_string().contains("<redacted>"));

        let engine_err = engine.fetch_and_load_url(url).expect_err(url);
        assert!(engine_err.to_string().contains("<redacted>"));
    }

    let responses = disallowed
        .iter()
        .map(|target| {
            format!("HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\n\r\n")
                .into_bytes()
        })
        .collect();
    let (base_url, handle) = spawn_sequence_server(responses);
    let fetcher = loopback_fetcher();

    for (idx, target) in disallowed.iter().enumerate() {
        let err = fetcher
            .get(&format!("{base_url}/redir-{idx}"))
            .expect_err(&format!("redirect to {target} must fail"));
        assert!(
            matches!(err, HttpFetchError::DisallowedScheme { .. }),
            "redirect to {target}: {err:?}"
        );
    }
    handle.join().expect("sequence server finished");
}

// --- 2. Redirect loop, hop-limit, cross-origin stripping & cross-scheme ---

#[test]
fn redirect_chains_loops_and_malformed_location_headers_fail_closed() {
    let redir = |status: &str, loc: &str| {
        format!("HTTP/1.1 {status}\r\nLocation: {loc}\r\nContent-Length: 0\r\n\r\n").into_bytes()
    };

    // 2a. Max redirect hops exceeded (/0 -> /1 -> /2 -> /3 with max_redirects = 2)
    let (hop_url, hop_handle) = spawn_sequence_server(vec![
        redir("302 Found", "/1"),
        redir("301 Moved Permanently", "/2"),
        redir("307 Temporary Redirect", "/3"),
    ]);
    let limited = loopback_fetcher().with_limits(HttpFetchLimits {
        max_redirects: 2,
        ..HttpFetchLimits::default()
    });
    assert!(matches!(
        limited.get(&format!("{hop_url}/0")),
        Err(HttpFetchError::TooManyRedirects {
            max_redirects: 2,
            ..
        })
    ));
    hop_handle.join().expect("hop server finished");

    // 2b. Self-redirect (/self -> /self) and 3-hop cycle (/a -> /b -> /c -> /a)
    let fetcher = loopback_fetcher();
    let (self_url, self_handle) = spawn_sequence_server(vec![redir("302 Found", "/self")]);
    assert!(matches!(
        fetcher.get(&format!("{self_url}/self")),
        Err(HttpFetchError::RedirectLoop { .. })
    ));
    self_handle.join().expect("self-redirect server finished");

    let (cycle_url, cycle_handle) = spawn_sequence_server(vec![
        redir("302 Found", "/b"),
        redir("303 See Other", "/c"),
        redir("308 Permanent Redirect", "/a"),
    ]);
    assert!(matches!(
        fetcher.get(&format!("{cycle_url}/a")),
        Err(HttpFetchError::RedirectLoop { .. })
    ));
    cycle_handle.join().expect("cycle server finished");

    // 2c. Missing / empty / malformed Location headers
    let (bad_url, bad_handle) = spawn_sequence_server(vec![
        b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
        redir("301 Moved Permanently", "   "),
        redir("302 Found", "/bad path"),
        redir("302 Found", "http://user:SECRET_REDIR@127.0.0.1/x"),
        redir("302 Found", "http://[::1/unterminated"),
    ]);
    for idx in 0..5 {
        let err = fetcher
            .get(&format!("{bad_url}/bad-{idx}"))
            .expect_err("bad");
        assert!(
            matches!(
                err,
                HttpFetchError::InvalidRedirect { .. } | HttpFetchError::InvalidUrl { .. }
            ),
            "case #{idx}: {err:?}"
        );
        assert!(!err.to_string().contains("SECRET_REDIR"));
    }
    bad_handle
        .join()
        .expect("malformed redirect server finished");
}

#[test]
fn cross_origin_redirect_strips_sensitive_credentials_and_preserves_head_on_303() {
    let captured = Arc::new(Mutex::new(String::new()));
    let captured_clone = Arc::clone(&captured);

    let (server_b_url, handle_b) = spawn_mock_server(1, move |req| {
        if let Ok(mut guard) = captured_clone.lock() {
            *guard = req.to_owned();
        }
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
    });
    let target_location = format!("{server_b_url}/landing");
    let (server_a_url, handle_a) = spawn_mock_server(1, move |_| {
        format!(
            "HTTP/1.1 303 See Other\r\nLocation: {target_location}\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes()
    });

    let req = HttpRequest::head(format!("{server_a_url}/start"))
        .with_header("Authorization", "Bearer TOP_SECRET_BEARER")
        .with_header("Cookie", "session=SUPER_SECRET_COOKIE")
        .with_header("Proxy-Authorization", "Basic SECRET_PROXY")
        .with_header("X-API-Key", "SECRET_CUSTOM_API_KEY")
        .with_header("X-Safe-Trace", "trace-42")
        .with_header("Accept-Language", "en-US");

    let resp = loopback_fetcher()
        .fetch(&req)
        .expect("cross-origin 303 HEAD");
    assert_eq!(resp.metadata.status_code, 200);
    assert!(resp.body.is_empty());

    handle_a.join().expect("server A finished");
    handle_b.join().expect("server B finished");

    let forwarded = captured.lock().expect("lock captured").clone();
    assert!(forwarded.starts_with("HEAD /landing HTTP/1.1\r\n"));
    assert!(!forwarded.contains("TOP_SECRET_BEARER"));
    assert!(!forwarded.contains("SUPER_SECRET_COOKIE"));
    assert!(!forwarded.contains("SECRET_PROXY"));
    assert!(!forwarded.contains("SECRET_CUSTOM_API_KEY"));
    assert!(!forwarded.contains("trace-42"));
    assert!(forwarded.contains("Accept-Language: en-US"));
}

#[test]
fn cross_origin_307_and_308_body_redirects_fail_closed_without_connecting_to_second_origin() {
    let second_origin = TcpListener::bind("127.0.0.1:0").expect("bind second origin listener");
    second_origin
        .set_nonblocking(true)
        .expect("set second origin nonblocking");
    let second_port = second_origin.local_addr().expect("second addr").port();

    let responses = vec![
        format!(
            "HTTP/1.1 307 Temporary Redirect\r\n\
             Location: http://127.0.0.1:{second_port}/steal?token=SECRET_307\r\n\
             Connection: close\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes(),
        format!(
            "HTTP/1.1 308 Permanent Redirect\r\n\
             Location: http://127.0.0.1:{second_port}/steal?token=SECRET_308\r\n\
             Connection: close\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes(),
    ];
    let (origin_a, handle_a) = spawn_sequence_server(responses);
    let fetcher = loopback_fetcher();

    for (idx, (method, secret_tag)) in [
        (HttpMethod::Post, "SECRET_307"),
        (HttpMethod::Put, "SECRET_308"),
    ]
    .into_iter()
    .enumerate()
    {
        let req = HttpRequest {
            method,
            url: format!("{origin_a}/submit-{idx}"),
            headers: BTreeMap::from([
                ("Content-Type".to_owned(), "application/json".to_owned()),
                ("X-API-Key".to_owned(), "NEVER_REPLAY_KEY".to_owned()),
            ]),
            sensitive_headers: std::collections::BTreeSet::new(),
            body: Some(b"{\"password\":\"hunter2\"}".to_vec()),
            cookie_partition: None,
            top_level_site: None,
        };
        let err = fetcher
            .fetch(&req)
            .expect_err("cross-origin 307/308 with body must fail closed");
        assert!(
            matches!(err, HttpFetchError::InvalidRedirect { .. }),
            "case #{idx} ({method:?}): expected InvalidRedirect, got {err:?}"
        );
        let msg = err.to_string();
        assert!(!msg.contains(secret_tag), "leaked {secret_tag}: {msg}");
    }

    // Confirm zero TCP connections reached the second origin.
    match second_origin.accept() {
        Err(io_err) if io_err.kind() == ErrorKind::WouldBlock => {}
        other => panic!("expected zero connections to second origin, got {other:?}"),
    }

    handle_a.join().expect("origin A finished");
}

#[test]
fn adversarial_cookie_jar_blocks_secure_overwrites_public_suffixes_and_bad_prefixes() {
    let jar = CookieJar::new().with_max_cookies(2);
    jar.store_from_response(
        "https://auth.example.org/",
        &[
            "__Host-session=top_secret; Secure; Path=/; HttpOnly",
            "__Secure-csrf=token_1; Secure; Path=/",
        ],
    );
    assert_eq!(jar.len(), 2);

    // Plaintext HTTP attempts to set Secure cookies, overwrite/delete existing Secure cookies,
    // and flood the jar to evict Secure entries.
    jar.store_from_response(
        "http://auth.example.org/",
        &[
            "spoof=1; Secure; Path=/",
            "__Host-session=evil; Path=/",
            "__Host-session=gone; Path=/; Max-Age=0",
            "__Secure-csrf=evil; Path=/",
            "flood_a=1; Path=/",
            "flood_b=2; Path=/",
            "flood_c=3; Path=/",
        ],
    );
    let header = jar
        .cookie_header_for_request("https://auth.example.org/", HttpMethod::Get, false)
        .expect("HTTPS Secure cookies must remain intact");
    assert!(header.contains("__Host-session=top_secret"));
    assert!(header.contains("__Secure-csrf=token_1"));
    assert!(!header.contains("evil"));
    assert!(!header.contains("flood"));

    // Multi-label public suffix supercookie attempts and invalid prefixes must be rejected.
    let psl_jar = CookieJar::new();
    for (url, set_cookie) in [
        ("https://a.co.uk/", "x=1; Domain=co.uk; Path=/"),
        ("https://a.com.au/", "x=1; Domain=com.au; Path=/"),
        ("https://a.co.jp/", "x=1; Domain=co.jp; Path=/"),
        ("https://a.gov.uk/", "x=1; Domain=gov.uk; Path=/"),
        ("https://a.github.io/", "x=1; Domain=github.io; Path=/"),
        (
            "https://auth.example.org/",
            "__Host-bad=1; Secure; Domain=auth.example.org; Path=/",
        ),
        (
            "https://auth.example.org/sub",
            "__Host-bad2=1; Secure; Path=/sub",
        ),
        ("https://auth.example.org/", "__Secure-bad=1; Path=/"),
    ] {
        psl_jar.store_from_response(url, &[set_cookie]);
    }
    assert!(psl_jar.is_empty());
}

#[test]
fn cross_scheme_redirect_to_https_fails_closed_against_non_tls_server() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind cross-scheme listener");
    let port = listener.local_addr().expect("cross-scheme addr").port();
    let http_url = format!("http://127.0.0.1:{port}/upgrade");
    let https_target = format!("https://127.0.0.1:{port}/secure?api_key=SECRET_DOWNGRADE");

    let expected_connections = if cfg!(feature = "net") { 2 } else { 1 };
    let handle = thread::spawn(move || {
        for idx in 0..expected_connections {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            if idx == 0 {
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {https_target}\r\nContent-Length: 0\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
            } else {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
            }
            let _ = stream.flush();
        }
    });

    let err = loopback_fetcher()
        .get(&http_url)
        .expect_err("redirect to non-TLS https:// server must fail closed");

    #[cfg(not(feature = "net"))]
    assert!(matches!(err, HttpFetchError::TlsFeatureDisabled { .. }));

    #[cfg(feature = "net")]
    assert!(matches!(
        err,
        HttpFetchError::TlsError { .. } | HttpFetchError::Io { .. }
    ));

    assert!(!err.to_string().contains("SECRET_DOWNGRADE"));
    handle.join().expect("cross-scheme server finished");
}

// --- 3. Zip-bomb & oversized payload protection ---

#[test]
fn zip_bombs_exceeding_default_10mib_cap_fail_closed_without_oom() {
    let twelve_mib = vec![0u8; 12 * 1024 * 1024];
    let gzip_bomb = gzip_compress(&twelve_mib, 1);
    let zlib_bomb = miniz_oxide::deflate::compress_to_vec_zlib(&twelve_mib, 1);
    let raw_deflate_bomb = miniz_oxide::deflate::compress_to_vec(&twelve_mib, 1);
    let double_gzip_bomb = gzip_compress(&gzip_bomb, 1);
    assert!(gzip_bomb.len() < 64 * 1024);

    let make_resp = |enc: &str, payload: &[u8]| -> Vec<u8> {
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: {enc}\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        resp.extend_from_slice(payload);
        resp
    };

    let (base_url, handle) = spawn_sequence_server(vec![
        make_resp("gzip", &gzip_bomb),
        make_resp("deflate", &zlib_bomb),
        make_resp("deflate", &raw_deflate_bomb),
        make_resp("gzip, gzip", &double_gzip_bomb),
    ]);
    let fetcher = loopback_fetcher();
    assert_eq!(
        fetcher.limits().max_body_bytes,
        DEFAULT_MAX_RESPONSE_BODY_BYTES
    );

    for (idx, label) in ["gzip", "zlib-deflate", "raw-deflate", "double-gzip"]
        .iter()
        .enumerate()
    {
        let err = fetcher
            .get(&format!("{base_url}/bomb-{idx}"))
            .expect_err(&format!("{label} zip bomb must be rejected"));
        assert!(
            matches!(
                err,
                HttpFetchError::ResponseTooLarge {
                    limit_bytes: DEFAULT_MAX_RESPONSE_BODY_BYTES,
                    ..
                }
            ),
            "{label}: {err:?}"
        );
    }
    handle.join().expect("zip-bomb server finished");
}

#[test]
fn malformed_gzip_deflate_and_unsupported_encodings_fail_closed() {
    let valid_gz = gzip_compress(b"hello world", 6);
    let mut bad_crc = valid_gz.clone();
    let crc_idx = bad_crc.len() - 8;
    bad_crc[crc_idx] ^= 0xff;
    let mut bad_isize = valid_gz;
    let last_idx = bad_isize.len() - 1;
    bad_isize[last_idx] ^= 0x01;

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("gzip", b"short".to_vec()),
        ("gzip", vec![0x00; 24]),
        (
            "gzip",
            b"\x1f\x8b\x08\xe0\0\0\0\0\0\x03\0\0\0\0\0\0\0\0".to_vec(),
        ),
        (
            "gzip",
            b"\x1f\x8b\x08\x04\0\0\0\0\0\x03\xf4\x01\0\0\0\0\0\0\0\0".to_vec(),
        ),
        (
            "gzip",
            b"\x1f\x8b\x08\x08\0\0\0\0\0\x03ab\0\0\0\0\0\0\0\0".to_vec(),
        ),
        (
            "gzip",
            b"\x1f\x8b\x08\x10\0\0\0\0\0\x03xy\0\0\0\0\0\0\0\0".to_vec(),
        ),
        (
            "gzip",
            b"\x1f\x8b\x08\x02\0\0\0\0\0\x03\xaa\0\0\0\0\0\0\0\0\0".to_vec(),
        ),
        ("gzip", bad_crc),
        ("gzip", bad_isize),
        ("deflate", b"\xde\xad\xbe\xef\x01\x02".to_vec()),
        ("br", b"unsupported-brotli".to_vec()),
    ];

    let responses = cases
        .iter()
        .map(|(enc, body)| {
            let mut resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: {enc}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            resp.extend_from_slice(body);
            resp
        })
        .collect();

    let (base_url, handle) = spawn_sequence_server(responses);
    let fetcher = loopback_fetcher();
    for idx in 0..cases.len() {
        let err = fetcher
            .get(&format!("{base_url}/bad-{idx}"))
            .expect_err("bad codec");
        assert!(
            matches!(err, HttpFetchError::DecompressionError { .. }),
            "case #{idx}: {err:?}"
        );
    }
    handle.join().expect("malformed codec server finished");
}

#[test]
fn oversized_headers_status_lines_and_truncated_chunked_bodies_fail_closed() {
    let huge_status = format!("HTTP/1.1 200 {}\r\n\r\n", "X".repeat(2048));
    let mut too_many_headers = String::from("HTTP/1.1 200 OK\r\n");
    for idx in 0..16 {
        too_many_headers.push_str(&format!("X-H-{idx}: v\r\n"));
    }
    too_many_headers.push_str("Content-Length: 0\r\n\r\n");
    let eof_oversized = format!("HTTP/1.1 200 OK\r\n\r\n{}", "Z".repeat(1024));

    let responses = vec![
        huge_status.into_bytes(),
        too_many_headers.into_bytes(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nshort".to_vec(),
        eof_oversized.into_bytes(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nabc".to_vec(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntestXX0\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\nabc\r\n0\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n".to_vec(),
    ];

    let (base_url, handle) = spawn_sequence_server(responses);
    let fetcher = loopback_fetcher().with_limits(HttpFetchLimits {
        max_header_bytes: 512,
        max_header_count: 8,
        max_body_bytes: 256,
        ..HttpFetchLimits::default()
    });

    let expected = [
        "header", "header", "proto", "proto", "large", "proto", "proto", "proto", "proto",
    ];
    for (idx, kind) in expected.iter().enumerate() {
        let err = fetcher
            .get(&format!("{base_url}/{idx}"))
            .expect_err("framing");
        let ok = match *kind {
            "header" => matches!(err, HttpFetchError::HeaderLimitExceeded { .. }),
            "large" => matches!(
                err,
                HttpFetchError::ResponseTooLarge {
                    limit_bytes: 256,
                    ..
                }
            ),
            _ => matches!(err, HttpFetchError::ProtocolError { .. }),
        };
        assert!(ok, "case #{idx} expected {kind}, got {err:?}");
    }
    handle.join().expect("framing server finished");
}

// --- 4. CRLF / header-injection & secret redaction ---

#[test]
fn crlf_null_byte_and_credential_urls_are_rejected_and_redacted() {
    let fetcher = PureRustHttpFetcher::new();
    let adversarial_urls = [
        "http://example.org/ok\r\nX-Injected: pwned",
        "http://example.org/ok\nX-Injected: pwned",
        "http://example.org/ok\rX-Injected: pwned",
        "http://example.org/ok\0hidden",
        "http://example.org/path with space",
        "https://alice:TopSecretPass99@example.org/v1?api_key=SK_LIVE_12345&auth=Bearer_XYZ#frag",
        "http://user:hunter2@127.0.0.1/admin?token=TOK_999",
    ];
    let secrets = "pwned alice TopSecretPass99 SK_LIVE_12345 Bearer_XYZ frag hunter2 TOK_999";

    for url in adversarial_urls {
        let err = fetcher.get(url).expect_err("adversarial URL must fail");
        assert!(
            matches!(err, HttpFetchError::InvalidUrl { .. }),
            "{url:?}: {err:?}"
        );
        let rendered = err.to_string();
        assert!(rendered.contains("<redacted>"));
        for secret in secrets.split_whitespace() {
            assert!(!rendered.contains(secret), "leaked '{secret}': {rendered}");
        }
    }

    assert_eq!(
        redact_url_for_error(
            "https://bob:MyPass@api.example.org/v2/items?api_key=SECRET&token=Bearer%20ABC#sec"
        ),
        "https://api.example.org/v2/items"
    );
    assert_eq!(
        redact_url_for_error("http://example.org/bad\r\npath?api_key=SECRET"),
        "http://example.org/<redacted>"
    );
    assert_eq!(
        redact_url_for_error("javascript:fetch('https://evil?k=SECRET')"),
        "javascript:<redacted>"
    );

    let secret_url = "https://u:pw@example.org/p?api_key=SECRET_KEY&bearer=Bearer_TOKEN";
    for err in [
        DisabledHttpFetcher.get(secret_url).expect_err("disabled"),
        InMemoryHttpFetcher::new()
            .get(secret_url)
            .expect_err("missing"),
    ] {
        let rendered = err.to_string();
        assert!(!rendered.contains("SECRET_KEY"));
        assert!(!rendered.contains("Bearer_TOKEN"));
        assert!(!rendered.contains("pw"));
    }
}

#[test]
fn outbound_crlf_and_null_header_injection_is_rejected_before_wire_write() {
    let saw_request = Arc::new(Mutex::new(false));
    let saw_clone = Arc::clone(&saw_request);
    let (base_url, handle) = spawn_mock_server(5, move |_| {
        if let Ok(mut guard) = saw_clone.lock() {
            *guard = true;
        }
        Vec::new()
    });

    let fetcher = loopback_fetcher();
    let bad_requests = [
        HttpRequest::get(format!("{base_url}/1")).with_header("X-Test", "ok\r\nX-Injected: evil"),
        HttpRequest::get(format!("{base_url}/2")).with_header("X-Test\r\nEvil", "val"),
        HttpRequest::get(format!("{base_url}/3")).with_header("X-Null", "abc\0def"),
        HttpRequest::get(format!("{base_url}/4")).with_header("", "empty-name"),
    ];
    for req in &bad_requests {
        assert!(matches!(
            fetcher.fetch(req),
            Err(HttpFetchError::ProtocolError { .. })
        ));
    }

    let ua_err = loopback_fetcher()
        .with_user_agent("Agent/1.0\r\nX-Smuggled: 1")
        .get(&format!("{base_url}/5"));
    assert!(matches!(ua_err, Err(HttpFetchError::ProtocolError { .. })));

    handle.join().expect("header injection server finished");
    assert!(!*saw_request.lock().expect("lock"));
}

// --- 5. Rights & crawl-control header extraction ---

#[test]
fn rights_and_crawl_control_headers_and_robots_txt_surface_through_engine() {
    let html = "<html><head><title>Rights Page</title></head><body><h1>Notice</h1></body></html>";
    let robots_body = "User-agent: *\nDisallow: /private/\nCrawl-delay: 10\n";

    let (base_url, handle) = spawn_mock_server(3, move |req| {
        if req.starts_with("GET /robots.txt ") {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{robots_body}",
                robots_body.len()
            )
            .into_bytes()
        } else {
            format!(
                "HTTP/1.1 200 OK\r\n\
                 cOnTeNt-TyPe: text/html; charset=utf-8\r\n\
                 cOnTeNt-LaNgUaGe:  fr-CA \r\n\
                 x-rObOtS-tAg: noai\r\n\
                 X-ROBOTS-TAG: noimageai\r\n\
                 tDm-ReSeRvAtIoN: 1\r\n\
                 TdM-pOlIcY: https://publisher.example/tdm.json\r\n\
                 Content-Length: {}\r\n\r\n{html}",
                html.len()
            )
            .into_bytes()
        }
    });

    let direct = loopback_fetcher()
        .get(&format!("{base_url}/article"))
        .expect("direct fetch");
    let m = &direct.metadata;
    assert_eq!(m.content_type.as_deref(), Some("text/html; charset=utf-8"));
    assert_eq!(m.content_language.as_deref(), Some("fr-CA"));
    assert_eq!(m.x_robots_tag.as_deref(), Some("noai, noimageai"));
    assert_eq!(m.tdm_reservation.as_deref(), Some("1"));
    assert_eq!(
        m.tdm_policy.as_deref(),
        Some("https://publisher.example/tdm.json")
    );

    let mut engine = PureRustWebEngine::new()
        .with_navigation_policy(loopback_policy())
        .with_http_fetcher(Box::new(loopback_fetcher()));
    let page_meta = engine
        .fetch_and_load_url(&format!("{base_url}/article"))
        .expect("fetch_and_load_url");
    assert_eq!(
        page_meta.response.x_robots_tag.as_deref(),
        Some("noai, noimageai")
    );
    assert_eq!(page_meta.response.tdm_reservation.as_deref(), Some("1"));
    assert_eq!(page_meta.robots_txt.as_deref(), Some(robots_body));
    assert_eq!(engine.last_page_metadata(), Some(&page_meta));
    assert_eq!(engine.extract_semantic_graph().title, "Rights Page");
    handle.join().expect("rights server finished");

    let (no_robots_url, no_robots_handle) = spawn_mock_server(2, move |req| {
        if req.starts_with("GET /robots.txt ") {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found".to_vec()
        } else {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Robots-Tag: noindex\r\nContent-Length: {}\r\n\r\n{html}",
                html.len()
            )
            .into_bytes()
        }
    });
    let page_no_robots = engine
        .fetch_and_load_url(&format!("{no_robots_url}/doc"))
        .expect("404 robots.txt must not fail page load");
    assert_eq!(page_no_robots.robots_txt, None);
    assert_eq!(
        page_no_robots.response.x_robots_tag.as_deref(),
        Some("noindex")
    );
    no_robots_handle.join().expect("no-robots server finished");

    assert_eq!(
        origin_robots_txt_url("https://[2606:2800:220:1:248:1893:25c8:1946]:8443/a/b?k=1")
            .as_deref(),
        Some("https://[2606:2800:220:1:248:1893:25c8:1946]:8443/robots.txt")
    );
    assert_eq!(
        origin_robots_txt_url("http://example.org:80/a").as_deref(),
        Some("http://example.org/robots.txt")
    );
    assert_eq!(origin_robots_txt_url("gopher://example.org/"), None);
}

// --- 6. Deterministic SplitMix64 malformed HTTP response fuzzing ---

#[test]
fn deterministic_splitmix64_malformed_http_response_fuzz_never_panics() {
    let mut rng = SplitMix64::new(0xD659_F748_5184_4454);
    let iterations = 96usize;
    let mut responses = Vec::with_capacity(iterations);

    for i in 0..iterations {
        let payload = match i % 4 {
            0 => {
                let mut buf = vec![0u8; rng.next_usize(128)];
                rng.fill_bytes(&mut buf);
                if i % 8 == 0 {
                    let mut line = format!(
                        "HTTP/1.{} {}\r\n\r\n",
                        rng.next_usize(9),
                        rng.next_u64() % 1200
                    )
                    .into_bytes();
                    line.extend_from_slice(&buf);
                    line
                } else {
                    buf
                }
            }
            1 => {
                let mut raw = b"HTTP/1.1 200 OK\r\n".to_vec();
                for h in 0..(1 + rng.next_usize(10)) {
                    let mut garbage = vec![0u8; rng.next_usize(32)];
                    rng.fill_bytes(&mut garbage);
                    if h % 3 == 0 {
                        raw.extend_from_slice(
                            format!("Content-Length: {}\r\n", rng.next_u64()).as_bytes(),
                        );
                    } else if h % 3 == 1 {
                        raw.extend_from_slice(b"NoColonHeaderLine\r\n");
                    } else {
                        raw.extend_from_slice(format!("X-Fuzz-{h}: ").as_bytes());
                        raw.extend_from_slice(&garbage);
                        raw.extend_from_slice(b"\r\n");
                    }
                }
                raw.extend_from_slice(b"\r\nbody");
                raw
            }
            2 => {
                let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
                let chunk_len = rng.next_usize(64);
                let mut body = vec![0u8; chunk_len];
                rng.fill_bytes(&mut body);
                match (i / 4) % 4 {
                    0 => {
                        raw.extend_from_slice(format!("{:x};ext=1\r\n", rng.next_u64()).as_bytes())
                    }
                    1 => raw.extend_from_slice(b"-10\r\n"),
                    2 => raw.extend_from_slice(format!("{chunk_len:x}\r\n").as_bytes()),
                    _ => raw.extend_from_slice(b"not-hex\r\n"),
                }
                raw.extend_from_slice(&body);
                if rng.next_u64().is_multiple_of(2) {
                    raw.extend_from_slice(b"\r\n0\r\n\r\n");
                }
                raw
            }
            _ => {
                let enc = if (i / 4) % 2 == 0 { "gzip" } else { "deflate" };
                let mut body = vec![0u8; rng.next_usize(96)];
                rng.fill_bytes(&mut body);
                if enc == "gzip" && body.len() >= 4 && rng.next_u64().is_multiple_of(2) {
                    body[0] = 0x1f;
                    body[1] = 0x8b;
                    body[2] = 0x08;
                }
                let mut raw = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: {enc}\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                raw.extend_from_slice(&body);
                raw
            }
        };
        responses.push(payload);
    }

    let (base_url, handle) = spawn_sequence_server(responses);
    let fetcher = loopback_fetcher().with_limits(HttpFetchLimits {
        max_body_bytes: 4096,
        max_header_bytes: 2048,
        max_header_count: 32,
        connect_timeout: Duration::from_millis(500),
        read_timeout: Duration::from_millis(500),
        write_timeout: Duration::from_millis(500),
        ..HttpFetchLimits::default()
    });

    for idx in 0..iterations {
        let req = HttpRequest {
            method: if idx % 7 == 0 {
                HttpMethod::Head
            } else {
                HttpMethod::Get
            },
            url: format!("{base_url}/fuzz-{idx}?secret=FUZZ_SECRET_{idx}"),
            headers: BTreeMap::new(),
            sensitive_headers: std::collections::BTreeSet::new(),
            body: None,
            cookie_partition: None,
            top_level_site: None,
        };
        if let Err(err) = fetcher.fetch(&req) {
            assert!(!err.to_string().contains(&format!("FUZZ_SECRET_{idx}")));
        }
    }
    handle.join().expect("fuzz server finished");
}

// --- 7. Feature-gated Pure-Rust TLS (`feature = "net"`) vs disabled ---

#[cfg(feature = "net")]
mod net_tls_adversarial_tests {
    use super::*;
    use web_engine::{build_pure_rust_tls_config, default_pure_rust_crypto_provider};

    #[test]
    fn pure_rust_tls_config_and_https_ssrf_defense_in_depth() {
        let provider = default_pure_rust_crypto_provider();
        assert!(!provider.cipher_suites.is_empty());
        assert!(!provider.kx_groups.is_empty());

        let tls_config =
            build_pure_rust_tls_config(provider.clone()).expect("build_pure_rust_tls_config");
        let fetcher = PureRustHttpFetcher::new()
            .with_tls_crypto_provider(provider)
            .with_tls_client_config(tls_config);
        assert!(fetcher.tls_client_config().is_ok());

        for https_ssrf in [
            "https://127.0.0.1/admin?token=TLS_SECRET",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/loopback",
            "https://[64:ff9b::10.0.0.1]/nat64",
            "https://[2002:7f00:0001::1]/6to4",
        ] {
            let err = fetcher.get(https_ssrf).expect_err("HTTPS SSRF must block");
            assert!(matches!(err, HttpFetchError::SsrfBlocked { .. }));
            assert!(!err.to_string().contains("TLS_SECRET"));
        }
    }

    #[test]
    fn https_handshake_against_non_tls_loopback_fails_closed_with_redaction() {
        let (http_url, handle) =
            spawn_mock_server(1, |_| b"NOT_A_TLS_SERVER_HELLO\r\n\r\n".to_vec());
        let https_url = format!(
            "{}/secure?api_key=TOP_SECRET_TLS_KEY",
            http_url.replacen("http://", "https://", 1)
        );
        let err = loopback_fetcher()
            .get(&https_url)
            .expect_err("HTTPS against non-TLS server must fail closed");
        assert!(matches!(
            err,
            HttpFetchError::TlsError { .. } | HttpFetchError::Io { .. }
        ));
        assert!(!err.to_string().contains("TOP_SECRET_TLS_KEY"));
        handle.join().expect("non-TLS server finished");
    }

    fn hex_decode(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let s = std::str::from_utf8(pair).expect("valid hex utf8");
                u8::from_str_radix(s, 16).expect("valid hex byte")
            })
            .collect()
    }

    // Test-only P-256 CA + end-entity certificate + PKCS#8 key for loopback IP 127.0.0.1.
    const TEST_LOOPBACK_CA_DER_HEX: &str = "\
        3082019f30820145a00302010202146493f13c36c2abcd19fd6387ac33e4a2f6493b6f300a06082a8648ce3d\
        040302301c311a301806035504030c115275737442726f777365725465737443413020170d32363132313631\
        37333435315a180f32313236313132323137333435315a301c311a301806035504030c115275737442726f77\
        7365725465737443413059301306072a8648ce3d020106082a8648ce3d030107034200040fee3480f52626f4\
        3d0c016152be84bb4dd370258bb758c4e29d4b02c48eaef70ce599c985d9504771ec48aef7dd515da6907c35\
        5cf65b801a2d3d8af6c1398ca3633061301d0603551d0e04160414f3319afb9d8eabc0b8f14cbb3c8da8a028\
        d796bf301f0603551d23041830168014f3319afb9d8eabc0b8f14cbb3c8da8a028d796bf300f0603551d1301\
        01ff040530030101ff300e0603551d0f0101ff040403020204300a06082a8648ce3d04030203480030450221\
        00970b8ce092b1934bceca1d11cbd313bfd6de640e284603a0de3d7b6d005cc60c0220411db189e6b553971f\
        59d8ab28ee380bf0c5ceb3f4e14e3bf9eaf99892f9e294";
    const TEST_LOOPBACK_CERT_DER_HEX: &str = "\
        308201b53082015ba003020102021410074aa583334bb8d18879021044f3b06fae839e300a06082a8648ce3d\
        040302301c311a301806035504030c115275737442726f777365725465737443413020170d32363132313631\
        37333435315a180f32313236313132323137333435315a30143112301006035504030c093132372e302e302e\
        313059301306072a8648ce3d020106082a8648ce3d03010703420004defc895a4f9ee3cf027eca240ecaeb05\
        18eeafdea062dc293159070294ac6868a5796be1810ef72de406b86e378c394bc88598160a9ea61977851932\
        35bb7caea38180307e30090603551d1304023000300b0603551d0f04040302078030130603551d25040c300a\
        06082b06010505070301300f0603551d110408300687047f000001301d0603551d0e0416041418ec4de47aa0\
        9d4bec6c2ed64a753908700b0e16301f0603551d23041830168014f3319afb9d8eabc0b8f14cbb3c8da8a028\
        d796bf300a06082a8648ce3d0403020348003045022013235a6e972f84612cb2cf5b915ec80f9bd06fdcb3b5\
        86813f86bfc15b8c7921022100d25941caf2b5c9124cae7154fb95da569f60b315c4bf64c37557b331852b49\
        8f";
    const TEST_LOOPBACK_KEY_DER_HEX: &str = "\
        308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420397a70385e3d38e6\
        72edc13279e0006cac4df8e00d7e23ee0aee65e6cc8c4f91a14403420004defc895a4f9ee3cf027eca240eca\
        eb0518eeafdea062dc293159070294ac6868a5796be1810ef72de406b86e378c394bc88598160a9ea6197785\
        193235bb7cae";

    #[test]
    fn https_to_http_downgrade_redirect_fails_closed_before_plaintext_socket_and_never_leaks_lax_cookies()
     {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ClientConfig, RootCertStore, ServerConfig, ServerConnection, StreamOwned};

        let provider = default_pure_rust_crypto_provider();
        let ca_der = CertificateDer::from(hex_decode(TEST_LOOPBACK_CA_DER_HEX));
        let cert_der = CertificateDer::from(hex_decode(TEST_LOOPBACK_CERT_DER_HEX));
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(hex_decode(
            TEST_LOOPBACK_KEY_DER_HEX,
        )));

        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .expect("server TLS versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .expect("server cert"),
        );

        let mut roots = RootCertStore::empty();
        roots.add(ca_der).expect("add test root CA");
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("client TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        // Plaintext HTTP listener that must NEVER receive a connection when default fail-closed.
        let plain_listener = TcpListener::bind("127.0.0.1:0").expect("bind plaintext listener");
        plain_listener
            .set_nonblocking(true)
            .expect("plaintext listener nonblocking");
        let plain_port = plain_listener.local_addr().expect("plain addr").port();

        // Loopback TLS server issuing 301/302/303/307/308 HTTPS->HTTP downgrade redirects.
        let tls_listener = TcpListener::bind("127.0.0.1:0").expect("bind tls listener");
        let tls_port = tls_listener.local_addr().expect("tls addr").port();

        let statuses = [
            "301 Moved Permanently",
            "302 Found",
            "303 See Other",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ];
        let tls_handle = thread::spawn(move || {
            for status in statuses {
                let Ok((tcp, _)) = tls_listener.accept() else {
                    break;
                };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
                let conn = ServerConnection::new(Arc::clone(&server_cfg)).expect("server conn");
                let mut tls_stream = StreamOwned::new(conn, tcp);
                let _ = read_mock_http_request(&mut tls_stream);
                let resp = format!(
                    "HTTP/1.1 {status}\r\n\
                     Location: http://127.0.0.1:{plain_port}/plain?secret=DOWNGRADE_LEAK\r\n\
                     Connection: close\r\n\
                     Content-Length: 0\r\n\r\n"
                );
                let _ = tls_stream.write_all(resp.as_bytes());
                tls_stream.conn.send_close_notify();
                let _ = tls_stream.flush();
            }
        });

        let jar = Arc::new(CookieJar::new());
        jar.store_from_response(
            &format!("https://127.0.0.1:{tls_port}/"),
            &["lax_session=LAX_SECRET_VALUE; Path=/; SameSite=Lax"],
        );

        let fetcher = loopback_fetcher()
            .with_cookie_jar(jar)
            .with_tls_client_config(client_cfg);

        for (idx, method) in [
            HttpMethod::Get,
            HttpMethod::Head,
            HttpMethod::Get,
            HttpMethod::Post,
            HttpMethod::Put,
        ]
        .into_iter()
        .enumerate()
        {
            let req = HttpRequest {
                method,
                url: format!("https://127.0.0.1:{tls_port}/hop-{idx}"),
                headers: BTreeMap::from([("X-Secret-Token".to_owned(), "HEADER_LEAK".to_owned())]),
                sensitive_headers: std::collections::BTreeSet::new(),
                body: matches!(method, HttpMethod::Post | HttpMethod::Put)
                    .then(|| b"sensitive-body".to_vec()),
                cookie_partition: None,
                top_level_site: None,
            };
            let err = fetcher
                .fetch(&req)
                .expect_err("HTTPS-to-HTTP downgrade must fail closed");
            assert!(
                matches!(err, HttpFetchError::InvalidRedirect { .. }),
                "hop #{idx}: {err:?}"
            );
            assert!(!err.to_string().contains("DOWNGRADE_LEAK"));
        }

        // Zero TCP connections should have reached the plaintext HTTP listener, proving
        // SameSite=Lax cookies, headers, and bodies were never transmitted in plaintext.
        match plain_listener.accept() {
            Err(io_err) if io_err.kind() == ErrorKind::WouldBlock => {}
            other => panic!("expected zero plaintext TCP connections, got {other:?}"),
        }

        tls_handle.join().expect("TLS downgrade server finished");
    }

    #[test]
    fn http2_alpn_negotiation_and_connection_pool_reuse_over_single_tls_tcp_socket() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use bytes::Bytes;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ClientConfig, RootCertStore, ServerConfig};

        let provider = default_pure_rust_crypto_provider();
        let ca_der = CertificateDer::from(hex_decode(TEST_LOOPBACK_CA_DER_HEX));
        let cert_der = CertificateDer::from(hex_decode(TEST_LOOPBACK_CERT_DER_HEX));
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(hex_decode(
            TEST_LOOPBACK_KEY_DER_HEX,
        )));

        let mut server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .expect("server TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("server cert");
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let server_cfg = Arc::new(server_cfg);

        let mut roots = RootCertStore::empty();
        roots.add(ca_der).expect("add test root CA");
        let mut client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("client TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let client_cfg = Arc::new(client_cfg);

        let std_listener = TcpListener::bind("127.0.0.1:0").expect("bind h2 loopback listener");
        let port = std_listener.local_addr().expect("h2 addr").port();
        std_listener
            .set_nonblocking(true)
            .expect("set h2 listener nonblocking");

        let accepts = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let saw_h2_alpn = Arc::new(AtomicBool::new(false));
        let accepts_srv = Arc::clone(&accepts);
        let requests_srv = Arc::clone(&requests);
        let saw_h2_srv = Arc::clone(&saw_h2_alpn);

        let server_handle = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build test h2 server runtime");
            rt.block_on(async move {
                let listener =
                    tokio::net::TcpListener::from_std(std_listener).expect("tokio TcpListener");
                let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);

                let accept_res =
                    tokio::time::timeout(Duration::from_secs(5), listener.accept()).await;
                let Ok(Ok((tcp, _))) = accept_res else {
                    return;
                };
                accepts_srv.fetch_add(1, Ordering::SeqCst);

                let tls = acceptor.accept(tcp).await.expect("TLS accept");
                if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                    saw_h2_srv.store(true, Ordering::SeqCst);
                }

                let mut h2_conn = h2::server::handshake(tls).await.expect("h2 handshake");
                while let Some(stream_res) = h2_conn.accept().await {
                    let (req, mut respond) = stream_res.expect("h2 accept stream");
                    let count = requests_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    let path = req
                        .uri()
                        .path_and_query()
                        .map_or("/", |pq| pq.as_str())
                        .to_owned();
                    let body = format!("h2:{count}:{}:{path}", req.method());
                    let resp = http::Response::builder()
                        .status(200)
                        .header("content-type", "text/plain")
                        .header("x-protocol", "h2")
                        .body(())
                        .expect("h2 response head");
                    let mut send = respond.send_response(resp, false).expect("send h2 head");
                    send.send_data(Bytes::from(body), true)
                        .expect("send h2 body");
                    if count >= 3 {
                        break;
                    }
                }
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    std::future::poll_fn(|cx| h2_conn.poll_closed(cx)),
                )
                .await;
            });
        });

        let fetcher = loopback_fetcher().with_tls_client_config(client_cfg);
        let base = format!("https://127.0.0.1:{port}");

        let r1 = fetcher.get(&format!("{base}/one")).expect("h2 req 1");
        assert_eq!(r1.metadata.status_code, 200);
        assert_eq!(
            r1.metadata.headers.get("x-protocol").map(String::as_str),
            Some("h2")
        );
        assert_eq!(r1.body_text_lossy(), "h2:1:GET:/one");

        let r2 = fetcher.get(&format!("{base}/two?x=1")).expect("h2 req 2");
        assert_eq!(r2.metadata.status_code, 200);
        assert_eq!(r2.body_text_lossy(), "h2:2:GET:/two?x=1");

        let r3 = fetcher
            .fetch(&HttpRequest::post(
                format!("{base}/three"),
                "text/plain",
                b"payload".to_vec(),
            ))
            .expect("h2 req 3");
        assert_eq!(r3.metadata.status_code, 200);
        assert_eq!(r3.body_text_lossy(), "h2:3:POST:/three");

        drop(fetcher);
        server_handle.join().expect("h2 server finished");

        assert!(
            saw_h2_alpn.load(Ordering::SeqCst),
            "TLS ALPN must negotiate HTTP/2 (h2)"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "all 3 HTTPS requests must reuse a single multiplexed HTTP/2 TCP+TLS connection"
        );
        assert_eq!(requests.load(Ordering::SeqCst), 3);
    }
}

#[cfg(not(feature = "net"))]
#[test]
fn https_direct_request_returns_tls_feature_disabled_with_redaction() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    listener
        .set_nonblocking(true)
        .expect("set listener nonblocking");
    let addr = listener.local_addr().expect("listener local_addr");
    let https_url = format!(
        "https://127.0.0.1:{}/secure?api_key=TOP_SECRET_NO_NET",
        addr.port()
    );
    let err = loopback_fetcher()
        .get(&https_url)
        .expect_err("HTTPS without `net` feature must return TlsFeatureDisabled");
    assert!(matches!(err, HttpFetchError::TlsFeatureDisabled { .. }));
    assert!(!err.to_string().contains("TOP_SECRET_NO_NET"));

    // Fail-closed: zero TCP connections should have been attempted.
    assert!(
        listener.accept().is_err(),
        "HTTPS without `net` feature must not open a TCP socket"
    );

    // Fail-closed before DNS lookup as well: unresolvable hostname still returns TlsFeatureDisabled.
    let dns_err = PureRustHttpFetcher::new()
        .get("https://nonexistent.invalid/secure?token=DNS_SECRET")
        .expect_err("HTTPS hostname without `net` feature must return TlsFeatureDisabled");
    assert!(matches!(dns_err, HttpFetchError::TlsFeatureDisabled { .. }));
    assert!(!dns_err.to_string().contains("DNS_SECRET"));
}
