use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use crate::backend::{EngineNavigationPolicy, PureRustWebEngine, WebEngineBackend};

use super::codec::{crc32_ieee, decode_content_encoding};
use super::{
    DisabledHttpFetcher, HttpFetchError, HttpFetchLimits, HttpFetcher, HttpRequest,
    InMemoryHttpFetcher, PureRustHttpFetcher, origin_robots_txt_url, redact_url_for_error,
};

/// Encodes `payload` into a valid RFC 1952 gzip byte stream using Pure-Rust `miniz_oxide`.
fn gzip_compress(payload: &[u8]) -> Vec<u8> {
    let deflated = miniz_oxide::deflate::compress_to_vec(payload, 6);
    let mut out = Vec::with_capacity(10 + deflated.len() + 8);
    // RFC 1952 minimal 10-byte gzip header.
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc32_ieee(payload).to_le_bytes());
    let isize_val = (payload.len() as u64 & 0xffff_ffff) as u32;
    out.extend_from_slice(&isize_val.to_le_bytes());
    out
}

/// Spawns a single-use or multi-request local HTTP/1.1 loopback server on an ephemeral port
/// (closing each accepted TCP socket after one response per RFC 9112 §9.6).
fn spawn_mock_server<F>(max_requests: usize, handler: F) -> (String, thread::JoinHandle<()>)
where
    F: Fn(&str) -> Vec<u8> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local_addr");
    let base_url = format!("http://127.0.0.1:{}", addr.port());

    let handle = thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut req_buf = [0u8; 4096];
            let n = stream.read(&mut req_buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            let mut response_bytes = handler(&req_text);
            // Because this test harness closes the TCP socket after a single response, advertise
            // `Connection: close` when the handler did not specify a `Connection` header so
            // HTTP/1.1 keep-alive clients do not race with immediate socket teardown.
            if let Some(header_end) = response_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                let head_lower =
                    String::from_utf8_lossy(&response_bytes[..header_end]).to_ascii_lowercase();
                if !head_lower.contains("\r\nconnection:") {
                    let mut patched = Vec::with_capacity(response_bytes.len() + 19);
                    patched.extend_from_slice(&response_bytes[..header_end]);
                    patched.extend_from_slice(b"\r\nConnection: close");
                    patched.extend_from_slice(&response_bytes[header_end..]);
                    response_bytes = patched;
                }
            }
            let _ = stream.write_all(&response_bytes);
            let _ = stream.flush();
        }
    });

    (base_url, handle)
}

#[test]
fn ssrf_blocks_private_loopback_metadata_and_ipv6_transition_addresses() {
    let fetcher = PureRustHttpFetcher::new();
    let blocked_urls = [
        "http://127.0.0.1/admin",
        "http://10.0.0.1/internal",
        "http://172.16.0.1/internal",
        "http://192.168.1.1/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/cgnat",
        "http://[::1]/loopback",
        "http://[fc00::1]/ula",
        "http://[fe80::1]/link-local",
        "http://[::ffff:169.254.169.254]/mapped-meta",
        "http://[64:ff9b::169.254.169.254]/nat64-meta",
        "http://[::ffff:0:127.0.0.1]/siit-loopback",
        "http://[2002:7f00:0001::1]/6to4-loopback",
        "http://[2001:0000::1]/teredo",
        "http://localhost/local",
        "http://service.internal/api",
        "http://printer.local/status",
    ];

    for url in blocked_urls {
        let err = fetcher
            .get(url)
            .expect_err(&format!("expected SSRF block for {url}"));
        assert!(
            matches!(err, HttpFetchError::SsrfBlocked { .. }),
            "expected SsrfBlocked for {url}, got {err:?}"
        );
    }

    let disallowed_schemes = [
        "file:///etc/passwd",
        "ftp://example.org/file",
        "javascript:alert(1)",
        "data:text/html,<h1>hi</h1>",
        "about:blank",
    ];
    for url in disallowed_schemes {
        let err = fetcher
            .get(url)
            .expect_err(&format!("expected scheme rejection for {url}"));
        assert!(
            matches!(err, HttpFetchError::DisallowedScheme { .. }),
            "expected DisallowedScheme for {url}, got {err:?}"
        );
    }
}

#[test]
fn default_fetcher_blocks_real_loopback_server() {
    let (base_url, _handle) = spawn_mock_server(0, |_| Vec::new());
    let fetcher = PureRustHttpFetcher::new();
    let err = fetcher
        .get(&format!("{base_url}/"))
        .expect_err("default fetcher must block 127.0.0.1");
    assert!(matches!(err, HttpFetchError::SsrfBlocked { .. }));
}

#[test]
fn error_messages_redact_credentials_query_secrets_and_fragments() {
    let secret_url =
        "https://alice:SuperSecretPass@169.254.169.254/v1/keys?token=TOP_SECRET_123#frag";
    let redacted = redact_url_for_error(secret_url);
    assert!(!redacted.contains("alice"));
    assert!(!redacted.contains("SuperSecretPass"));
    assert!(!redacted.contains("TOP_SECRET_123"));
    assert!(!redacted.contains("frag"));
    assert_eq!(redacted, "https://169.254.169.254/v1/keys");

    let fetcher = PureRustHttpFetcher::new();
    let err = fetcher
        .get(secret_url)
        .expect_err("userinfo URL must be rejected");
    let rendered = err.to_string();
    assert!(!rendered.contains("SuperSecretPass"));
    assert!(!rendered.contains("TOP_SECRET_123"));
    assert!(!rendered.contains("alice"));
}

#[test]
fn loopback_http1_captures_headers_and_decodes_gzip_and_chunked() {
    let html =
        "<html><head><title>Gzipped</title></head><body><h1>Hello Pure Rust</h1></body></html>";
    let gz = gzip_compress(html.as_bytes());

    let (base_url, handle) = spawn_mock_server(1, move |_| {
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: text/html; charset=utf-8\r\n\
             Content-Language: en-US\r\n\
             X-Robots-Tag: noindex\r\n\
             X-Robots-Tag: noai\r\n\
             TDM-Reservation: 1\r\n\
             TDM-Policy: https://example.org/tdm-policy\r\n\
             Content-Encoding: gzip\r\n\
             Transfer-Encoding: chunked\r\n\
             \r\n\
             {:x}\r\n",
            gz.len()
        )
        .into_bytes();
        resp.extend_from_slice(&gz);
        resp.extend_from_slice(b"\r\n0\r\n\r\n");
        resp
    });

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let response = fetcher
        .get(&format!("{base_url}/page"))
        .expect("fetch gzipped chunked page");

    assert_eq!(response.metadata.status_code, 200);
    assert_eq!(response.metadata.final_url, format!("{base_url}/page"));
    assert_eq!(
        response.metadata.content_type.as_deref(),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(response.metadata.content_language.as_deref(), Some("en-US"));
    assert_eq!(
        response.metadata.x_robots_tag.as_deref(),
        Some("noindex, noai")
    );
    assert_eq!(response.metadata.tdm_reservation.as_deref(), Some("1"));
    assert_eq!(
        response.metadata.tdm_policy.as_deref(),
        Some("https://example.org/tdm-policy")
    );
    assert_eq!(response.body_text_lossy(), html);
    handle.join().expect("server thread finished");
}

#[test]
fn deflate_decoding_supports_zlib_and_raw_deflate() {
    let original = b"Pure-Rust deflate payload test 1234567890!";
    let zlib_bytes = miniz_oxide::deflate::compress_to_vec_zlib(original, 6);
    let raw_bytes = miniz_oxide::deflate::compress_to_vec(original, 6);

    let decoded_zlib = decode_content_encoding(&zlib_bytes, "deflate", "http://example.org/", 1024)
        .expect("zlib deflate should decode");
    assert_eq!(decoded_zlib, original);

    let decoded_raw = decode_content_encoding(&raw_bytes, "deflate", "http://example.org/", 1024)
        .expect("raw deflate should decode");
    assert_eq!(decoded_raw, original);
}

#[test]
fn zip_bomb_decompression_is_strictly_capped() {
    // 256 KiB of zeros compresses to ~300 bytes in gzip, far under wire size limit,
    // but exceeds max_body_bytes = 4096 during decompression.
    let zeros = vec![0u8; 256 * 1024];
    let bomb = gzip_compress(&zeros);
    assert!(bomb.len() < 1024, "compressed bomb should be tiny");

    let (base_url, handle) = spawn_mock_server(1, move |_| {
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Encoding: gzip\r\n\
             Content-Length: {}\r\n\
             \r\n",
            bomb.len()
        )
        .into_bytes();
        resp.extend_from_slice(&bomb);
        resp
    });

    let limits = HttpFetchLimits {
        max_body_bytes: 4096,
        ..HttpFetchLimits::default()
    };
    let fetcher = PureRustHttpFetcher::new()
        .with_limits(limits)
        .with_allow_loopback_for_tests(true);

    let err = fetcher
        .get(&format!("{base_url}/bomb"))
        .expect_err("zip bomb must be rejected");
    assert!(matches!(
        err,
        HttpFetchError::ResponseTooLarge {
            limit_bytes: 4096,
            ..
        }
    ));
    handle.join().expect("server thread finished");
}

#[test]
fn response_size_cap_rejects_oversized_content_length_and_chunked() {
    let (base_url, handle) = spawn_mock_server(2, |req| {
        if req.starts_with("GET /cl ") {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2048\r\n\r\n".to_vec()
        } else {
            let chunk = "A".repeat(2048);
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{chunk}\r\n0\r\n\r\n",
                chunk.len()
            )
            .into_bytes()
        }
    });

    let limits = HttpFetchLimits {
        max_body_bytes: 512,
        ..HttpFetchLimits::default()
    };
    let fetcher = PureRustHttpFetcher::new()
        .with_limits(limits)
        .with_allow_loopback_for_tests(true);

    let err_cl = fetcher
        .get(&format!("{base_url}/cl"))
        .expect_err("oversized Content-Length must fail");
    assert!(matches!(
        err_cl,
        HttpFetchError::ResponseTooLarge {
            limit_bytes: 512,
            ..
        }
    ));

    let err_chunked = fetcher
        .get(&format!("{base_url}/chunked"))
        .expect_err("oversized chunked body must fail");
    assert!(matches!(
        err_chunked,
        HttpFetchError::ResponseTooLarge {
            limit_bytes: 512,
            ..
        }
    ));

    handle.join().expect("server thread finished");
}

#[test]
fn header_count_limit_rejects_excessive_headers() {
    let (base_url, handle) = spawn_mock_server(1, |_| {
        let mut resp = String::from("HTTP/1.1 200 OK\r\n");
        for idx in 0..20 {
            resp.push_str(&format!("X-Extra-{idx}: value\r\n"));
        }
        resp.push_str("Content-Length: 2\r\n\r\nok");
        resp.into_bytes()
    });

    let limits = HttpFetchLimits {
        max_header_count: 5,
        ..HttpFetchLimits::default()
    };
    let fetcher = PureRustHttpFetcher::new()
        .with_limits(limits)
        .with_allow_loopback_for_tests(true);

    let err = fetcher
        .get(&format!("{base_url}/many-headers"))
        .expect_err("excessive headers must fail");
    assert!(matches!(err, HttpFetchError::HeaderLimitExceeded { .. }));
    handle.join().expect("server thread finished");
}

#[test]
fn redirects_enforce_loop_detection_hop_limit_and_ssrf_blocking() {
    // 1. Redirect loop (/a -> /b -> /a)
    let (loop_url, loop_handle) = spawn_mock_server(2, |req| {
        if req.starts_with("GET /a ") {
            b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n".to_vec()
        } else {
            b"HTTP/1.1 302 Found\r\nLocation: /a\r\nContent-Length: 0\r\n\r\n".to_vec()
        }
    });
    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let err = fetcher
        .get(&format!("{loop_url}/a"))
        .expect_err("redirect loop must be rejected");
    assert!(matches!(err, HttpFetchError::RedirectLoop { .. }));
    loop_handle.join().expect("loop server finished");

    // 2. Max redirects exceeded (/hop0 -> /hop1 -> /hop2 with max_redirects = 1)
    let (hop_url, hop_handle) = spawn_mock_server(2, |req| {
        if req.starts_with("GET /hop0 ") {
            b"HTTP/1.1 302 Found\r\nLocation: /hop1\r\nContent-Length: 0\r\n\r\n".to_vec()
        } else {
            b"HTTP/1.1 302 Found\r\nLocation: /hop2\r\nContent-Length: 0\r\n\r\n".to_vec()
        }
    });
    let limited_fetcher = PureRustHttpFetcher::new()
        .with_limits(HttpFetchLimits {
            max_redirects: 1,
            ..HttpFetchLimits::default()
        })
        .with_allow_loopback_for_tests(true);
    let err = limited_fetcher
        .get(&format!("{hop_url}/hop0"))
        .expect_err("exceeding max_redirects must fail");
    assert!(matches!(
        err,
        HttpFetchError::TooManyRedirects {
            max_redirects: 1,
            ..
        }
    ));
    hop_handle.join().expect("hop server finished");

    // 3. SSRF-on-redirect (loopback server redirects to AWS metadata / RFC1918 / file://)
    let (ssrf_url, ssrf_handle) = spawn_mock_server(3, |req| {
        if req.starts_with("GET /meta ") {
            b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n".to_vec()
        } else if req.starts_with("GET /nat64 ") {
            b"HTTP/1.1 302 Found\r\nLocation: http://[64:ff9b::10.0.0.1]/secret\r\nContent-Length: 0\r\n\r\n".to_vec()
        } else {
            b"HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\n\r\n"
                .to_vec()
        }
    });
    let err_meta = fetcher
        .get(&format!("{ssrf_url}/meta"))
        .expect_err("SSRF redirect to metadata IP must be blocked");
    assert!(matches!(err_meta, HttpFetchError::SsrfBlocked { .. }));

    let err_nat64 = fetcher
        .get(&format!("{ssrf_url}/nat64"))
        .expect_err("SSRF redirect to NAT64 private IP must be blocked");
    assert!(matches!(err_nat64, HttpFetchError::SsrfBlocked { .. }));

    let err_file = fetcher
        .get(&format!("{ssrf_url}/file"))
        .expect_err("redirect to file:// must be blocked");
    assert!(matches!(err_file, HttpFetchError::DisallowedScheme { .. }));
    ssrf_handle.join().expect("ssrf server finished");
}

#[test]
fn pure_rust_web_engine_fetch_and_load_url_wires_html_css_semantic_and_rights_metadata() {
    let mut headers = BTreeMap::new();
    headers.insert("X-Robots-Tag".to_owned(), "noai, noimageai".to_owned());
    headers.insert("TDM-Reservation".to_owned(), "1".to_owned());
    headers.insert(
        "TDM-Policy".to_owned(),
        "https://example.org/tdm".to_owned(),
    );
    headers.insert("Content-Language".to_owned(), "en".to_owned());

    let html = r#"<html>
        <head>
            <title>Pure Rust Transport</title>
            <style>
                @media (min-width: 800px) {
                    button { width: 160px; height: 44px; }
                }
            </style>
        </head>
        <body>
            <main>
                <h1>Article Title</h1>
                <button>Subscribe</button>
            </main>
        </body>
    </html>"#;

    let fetcher = InMemoryHttpFetcher::new()
        .with_html("https://example.org/article", html, headers)
        .with_html(
            "https://example.org/robots.txt",
            "User-agent: *\nDisallow: /private/\n",
            BTreeMap::new(),
        );

    let mut engine = PureRustWebEngine::new().with_http_fetcher(Box::new(fetcher));
    assert!(engine.has_http_fetcher());

    let meta = engine
        .fetch_and_load_url("https://example.org/article")
        .expect("fetch_and_load_url should succeed");

    assert_eq!(meta.response.final_url, "https://example.org/article");
    assert_eq!(meta.response.status_code, 200);
    assert_eq!(
        meta.response.x_robots_tag.as_deref(),
        Some("noai, noimageai")
    );
    assert_eq!(meta.response.tdm_reservation.as_deref(), Some("1"));
    assert_eq!(
        meta.response.tdm_policy.as_deref(),
        Some("https://example.org/tdm")
    );
    assert_eq!(meta.response.content_language.as_deref(), Some("en"));
    assert_eq!(
        meta.robots_txt.as_deref(),
        Some("User-agent: *\nDisallow: /private/\n")
    );
    assert_eq!(engine.last_page_metadata(), Some(&meta));

    let graph = engine.extract_semantic_graph();
    assert_eq!(graph.title, "Pure Rust Transport");
    assert!(graph.nodes.values().any(|n| n.text == "Subscribe"));
}

#[test]
fn pure_rust_web_engine_end_to_end_with_loopback_http_fetcher() {
    let html =
        "<html><head><title>Live Loopback</title></head><body><button>Go</button></body></html>";
    let gz = gzip_compress(html.as_bytes());
    let robots = "User-agent: *\nAllow: /\n";

    let (base_url, handle) = spawn_mock_server(2, move |req| {
        if req.starts_with("GET /robots.txt ") {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{robots}",
                robots.len()
            )
            .into_bytes()
        } else {
            let mut resp = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/html; charset=utf-8\r\n\
                 Content-Encoding: gzip\r\n\
                 X-Robots-Tag: noai\r\n\
                 TDM-Reservation: 1\r\n\
                 Content-Length: {}\r\n\
                 \r\n",
                gz.len()
            )
            .into_bytes();
            resp.extend_from_slice(&gz);
            resp
        }
    });

    let policy = EngineNavigationPolicy {
        block_private_networks: false,
        ..EngineNavigationPolicy::default()
    };
    let fetcher = PureRustHttpFetcher::new().with_navigation_policy(policy.clone());
    let mut engine = PureRustWebEngine::new()
        .with_navigation_policy(policy)
        .with_http_fetcher(Box::new(fetcher));

    engine
        .navigate(&format!("{base_url}/live"))
        .expect("navigate via PureRustHttpFetcher should succeed");

    let graph = engine.extract_semantic_graph();
    assert_eq!(graph.title, "Live Loopback");
    assert!(graph.nodes.values().any(|n| n.text == "Go"));

    let meta = engine
        .last_page_metadata()
        .expect("metadata should be captured");
    assert_eq!(meta.response.x_robots_tag.as_deref(), Some("noai"));
    assert_eq!(meta.response.tdm_reservation.as_deref(), Some("1"));
    assert_eq!(meta.robots_txt.as_deref(), Some(robots));

    handle.join().expect("server thread finished");
}

#[test]
fn disabled_fetcher_and_origin_robots_url_helpers() {
    let disabled = DisabledHttpFetcher;
    let err = disabled
        .fetch(&HttpRequest::get(
            "https://user:pass@example.org/p?k=secret",
        ))
        .expect_err("disabled fetcher must error");
    assert!(matches!(err, HttpFetchError::Disabled { .. }));
    assert!(!err.to_string().contains("secret"));
    assert!(!err.to_string().contains("pass"));

    assert_eq!(
        origin_robots_txt_url("https://example.org/a/b?c=1").as_deref(),
        Some("https://example.org/robots.txt")
    );
    assert_eq!(
        origin_robots_txt_url("http://example.org:8080/a/b").as_deref(),
        Some("http://example.org:8080/robots.txt")
    );
    assert_eq!(origin_robots_txt_url("file:///etc/passwd"), None);
}

#[cfg(feature = "net")]
#[test]
fn pure_rust_tls_provider_and_client_config_construct_offline() {
    let provider = super::default_pure_rust_crypto_provider();
    assert!(
        !provider.cipher_suites.is_empty(),
        "Pure-Rust rustls-pq-rustcrypto provider must expose cipher suites"
    );
    assert!(
        !provider.kx_groups.is_empty(),
        "Pure-Rust rustls-pq-rustcrypto provider must expose key exchange groups"
    );
    assert!(
        provider
            .kx_groups
            .iter()
            .any(|group| group.name() == rustls::NamedGroup::X25519MLKEM768),
        "Pure-Rust rustls-pq-rustcrypto provider must expose hybrid post-quantum X25519MLKEM768 key exchange"
    );

    let tls_config = super::build_pure_rust_tls_config(provider.clone())
        .expect("build_pure_rust_tls_config must succeed with webpki-roots");
    assert_eq!(
        tls_config.alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );

    let fetcher = PureRustHttpFetcher::new().with_tls_crypto_provider(provider);
    assert!(fetcher.tls_client_config().is_ok());
}

#[cfg(not(feature = "net"))]
#[test]
fn https_returns_tls_feature_disabled_without_net_feature() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    listener
        .set_nonblocking(true)
        .expect("set listener nonblocking");
    let addr = listener.local_addr().expect("listener local_addr");
    let https_url = format!("https://127.0.0.1:{}/secure", addr.port());
    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let err = fetcher
        .get(&https_url)
        .expect_err("HTTPS must report TlsFeatureDisabled when `net` feature is off");
    assert!(matches!(err, HttpFetchError::TlsFeatureDisabled { .. }));
    assert!(
        listener.accept().is_err(),
        "no TCP socket should be opened before returning TlsFeatureDisabled"
    );

    let unresolvable_err = PureRustHttpFetcher::new()
        .get("https://nonexistent.invalid/api")
        .expect_err("HTTPS must fail before DNS lookup when `net` feature is off");
    assert!(matches!(
        unresolvable_err,
        HttpFetchError::TlsFeatureDisabled { .. }
    ));
}

#[test]
fn post_put_delete_with_bounded_bodies_and_crlf_rejection() {
    let (base_url, handle) = spawn_mock_server(4, |req| {
        let first_line = req.lines().next().unwrap_or("");
        let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
        let resp_body = format!("{first_line}|{body}");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{resp_body}",
            resp_body.len()
        )
        .into_bytes()
    });

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);

    let post_resp = fetcher
        .fetch(&HttpRequest::post(
            format!("{base_url}/submit"),
            "application/json",
            b"{\"k\":\"v\"}".to_vec(),
        ))
        .expect("POST should succeed");
    assert_eq!(
        post_resp.body_text_lossy(),
        "POST /submit HTTP/1.1|{\"k\":\"v\"}"
    );

    let put_resp = fetcher
        .fetch(&HttpRequest::put(
            format!("{base_url}/item/1"),
            "text/plain",
            b"updated".to_vec(),
        ))
        .expect("PUT should succeed");
    assert_eq!(put_resp.body_text_lossy(), "PUT /item/1 HTTP/1.1|updated");

    let del_resp = fetcher
        .fetch(&HttpRequest::delete(format!("{base_url}/item/1")))
        .expect("DELETE should succeed");
    assert_eq!(del_resp.body_text_lossy(), "DELETE /item/1 HTTP/1.1|");

    // CRLF header injection must fail closed.
    let crlf_err = fetcher
        .fetch(
            &HttpRequest::post(format!("{base_url}/crlf"), "text/plain", b"ok".to_vec())
                .with_header("X-Bad", "val\r\nInjected: yes"),
        )
        .expect_err("CRLF header injection must fail");
    assert!(matches!(crlf_err, HttpFetchError::ProtocolError { .. }));

    // Oversized request body must fail closed before network I/O.
    let small_fetcher = PureRustHttpFetcher::new()
        .with_limits(HttpFetchLimits {
            max_body_bytes: 4,
            ..HttpFetchLimits::default()
        })
        .with_allow_loopback_for_tests(true);
    let size_err = small_fetcher
        .fetch(&HttpRequest::post(
            format!("{base_url}/too-big"),
            "text/plain",
            b"0123456789".to_vec(),
        ))
        .expect_err("oversized request body must fail");
    assert!(matches!(
        size_err,
        HttpFetchError::RequestTooLarge { limit_bytes: 4, .. }
    ));

    handle.join().expect("server thread finished");
}

#[test]
fn rfc9110_redirect_method_semantics_301_302_303_vs_307_308() {
    // 5 redirect pairs = 10 requests total.
    let (base_url, handle) = spawn_mock_server(10, |req| {
        let first_line = req.lines().next().unwrap_or("");
        let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
        if first_line.starts_with("POST /r301 ") {
            b"HTTP/1.1 301 Moved Permanently\r\nLocation: /target\r\nContent-Length: 0\r\n\r\n"
                .to_vec()
        } else if first_line.starts_with("POST /r302 ") {
            b"HTTP/1.1 302 Found\r\nLocation: /target\r\nContent-Length: 0\r\n\r\n".to_vec()
        } else if first_line.starts_with("POST /r303 ") {
            b"HTTP/1.1 303 See Other\r\nLocation: /target\r\nContent-Length: 0\r\n\r\n".to_vec()
        } else if first_line.starts_with("POST /r307 ") {
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /target\r\nContent-Length: 0\r\n\r\n"
                .to_vec()
        } else if first_line.starts_with("POST /r308 ") {
            b"HTTP/1.1 308 Permanent Redirect\r\nLocation: /target\r\nContent-Length: 0\r\n\r\n"
                .to_vec()
        } else {
            let out = format!("{first_line}|{body}");
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{out}",
                out.len()
            )
            .into_bytes()
        }
    });

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);

    for path in ["/r301", "/r302", "/r303"] {
        let resp = fetcher
            .fetch(&HttpRequest::post(
                format!("{base_url}{path}"),
                "application/json",
                b"payload".to_vec(),
            ))
            .expect("301/302/303 redirect should succeed");
        assert_eq!(
            resp.body_text_lossy(),
            "GET /target HTTP/1.1|",
            "{path} must switch POST to GET and drop body"
        );
    }

    for path in ["/r307", "/r308"] {
        let resp = fetcher
            .fetch(&HttpRequest::post(
                format!("{base_url}{path}"),
                "application/json",
                b"payload".to_vec(),
            ))
            .expect("307/308 redirect should succeed");
        assert_eq!(
            resp.body_text_lossy(),
            "POST /target HTTP/1.1|payload",
            "{path} must preserve POST method and body"
        );
    }

    handle.join().expect("server thread finished");
}

#[test]
fn multi_value_set_cookie_headers_are_not_comma_folded_and_cookie_jar_enforces_rfc6265() {
    use super::{CookieJar, HttpMethod, SameSite};
    use std::sync::Arc;

    let (base_url, handle) = spawn_mock_server(2, |req| {
        if req.starts_with("GET /login ") {
            b"HTTP/1.1 200 OK\r\n\
              Set-Cookie: sid=abc123; Path=/; HttpOnly; SameSite=Strict; Expires=Wed, 21 Oct 2099 07:28:00 GMT\r\n\
              Set-Cookie: theme=dark; Path=/app\r\n\
              Set-Cookie: sec=onlyhttps; Path=/; Secure\r\n\
              Content-Length: 2\r\n\r\nok"
                .to_vec()
        } else {
            let cookie_line = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                .unwrap_or("NO_COOKIE");
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{cookie_line}",
                cookie_line.len()
            )
            .into_bytes()
        }
    });

    let jar = Arc::new(CookieJar::new());
    let fetcher = PureRustHttpFetcher::new()
        .with_cookie_jar(Arc::clone(&jar))
        .with_allow_loopback_for_tests(true);

    let login_resp = fetcher
        .get(&format!("{base_url}/login"))
        .expect("login request should succeed");

    let set_cookies = login_resp.metadata.header_values("Set-Cookie");
    assert_eq!(
        set_cookies.len(),
        3,
        "Set-Cookie headers must not be folded"
    );
    assert!(set_cookies[0].starts_with("sid=abc123;"));
    assert!(set_cookies[0].contains("Expires=Wed, 21 Oct 2099 07:28:00 GMT"));
    assert_eq!(set_cookies[1], "theme=dark; Path=/app");

    // Next request to /app/home over HTTP should send `theme=dark` (longer path first) and `sid=abc123`,
    // but NOT `sec=onlyhttps` because Secure cookies are HTTPS-only.
    let app_resp = fetcher
        .get(&format!("{base_url}/app/home"))
        .expect("app request should succeed");
    let sent_cookie = app_resp.body_text_lossy();
    assert!(sent_cookie.contains("theme=dark"));
    assert!(sent_cookie.contains("sid=abc123"));
    assert!(!sent_cookie.contains("sec=onlyhttps"));

    // HttpOnly enforcement: script access (`include_http_only = false`) must hide `sid`.
    let script_cookies = jar.cookies_for_url(&format!("{base_url}/app/home"), false);
    assert!(script_cookies.iter().any(|c| c.name == "theme"));
    assert!(!script_cookies.iter().any(|c| c.name == "sid"));

    // Domain, SameSite, Secure, and Max-Age=0 unit checks.
    let unit_jar = CookieJar::new();
    unit_jar.store_from_response(
        "https://app.example.org/dashboard",
        &[
            "dom=1; Domain=example.org; Path=/; SameSite=Strict; Secure",
            "lax=2; Path=/; SameSite=Lax",
            "bad_none=3; SameSite=None", // rejected without Secure
            "bad_tld=4; Domain=org",     // rejected single-label public suffix
        ],
    );
    assert_eq!(unit_jar.len(), 2);
    // Same-site HTTPS to sibling subdomain matches `dom` (`Domain=example.org`).
    let same_site = unit_jar
        .cookie_header_for_request("https://api.example.org/v1", HttpMethod::Get, false)
        .expect("Domain cookie should match sibling subdomain");
    assert_eq!(same_site, "dom=1");
    // Cross-site request strips SameSite=Strict cookie.
    assert_eq!(
        unit_jar.cookie_header_for_request(
            "https://app.example.org/dashboard",
            HttpMethod::Get,
            true
        ),
        Some("lax=2".to_owned())
    );
    // Cross-site POST strips SameSite=Lax cookie as well.
    assert_eq!(
        unit_jar.cookie_header_for_request(
            "https://app.example.org/dashboard",
            HttpMethod::Post,
            true
        ),
        None
    );
    // Max-Age=0 deletes cookie.
    unit_jar.store_from_response(
        "https://app.example.org/",
        &["lax=deleted; Path=/; Max-Age=0"],
    );
    assert_eq!(unit_jar.len(), 1);
    assert_eq!(SameSite::default(), SameSite::Lax);

    handle.join().expect("server thread finished");
}

#[test]
fn cross_origin_redirect_strips_authorization_and_strict_cookies() {
    use super::CookieJar;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    // Server C (app.example.com — same registrable domain as Server A, reached after a cross-site
    // hop through evil.org, so `is_cross_site` must remain `true` and suppress `SameSite=Strict`).
    let (origin_c, handle_c) = spawn_mock_server(1, |req| {
        let lower = req.to_ascii_lowercase();
        let has_auth = lower.contains("authorization:");
        let has_cookie = lower.contains("cookie:");
        let out = format!("auth={has_auth};cookie={has_cookie}");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{out}",
            out.len()
        )
        .into_bytes()
    });
    let port_c = origin_c
        .rsplit_once(':')
        .expect("origin_c port")
        .1
        .to_owned();

    // Server B (evil.org — cross-site hop that must receive neither Authorization nor Cookie).
    let port_c_for_b = port_c.clone();
    let (origin_b, handle_b) = spawn_mock_server(1, move |req| {
        let lower = req.to_ascii_lowercase();
        assert!(
            !lower.contains("authorization:"),
            "cross-site hop must strip Authorization header"
        );
        assert!(
            !lower.contains("cookie:"),
            "cross-site hop must strip explicit Cookie header"
        );
        format!(
            "HTTP/1.1 302 Found\r\n\
             Location: http://app.example.com:{port_c_for_b}/dest\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes()
    });
    let port_b = origin_b
        .rsplit_once(':')
        .expect("origin_b port")
        .1
        .to_owned();

    // Server A (login.example.com — sets a Domain=example.com SameSite=Strict cookie and redirects
    // cross-site to evil.org).
    let (origin_a, handle_a) = spawn_mock_server(1, move |_| {
        format!(
            "HTTP/1.1 302 Found\r\n\
             Set-Cookie: strict_sid=val1; Domain=example.com; Path=/; SameSite=Strict\r\n\
             Location: http://evil.org:{port_b}/bounce\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes()
    });
    let port_a = origin_a
        .rsplit_once(':')
        .expect("origin_a port")
        .1
        .to_owned();

    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let jar = Arc::new(CookieJar::new());
    let fetcher = PureRustHttpFetcher::new()
        .with_cookie_jar(jar)
        .with_allow_loopback_for_tests(true)
        .with_test_dns_override("login.example.com", loopback)
        .with_test_dns_override("evil.org", loopback)
        .with_test_dns_override("app.example.com", loopback);

    let resp = fetcher
        .fetch(
            &HttpRequest::get(format!("http://login.example.com:{port_a}/start"))
                .with_header("Authorization", "Bearer header_val")
                .with_header("Cookie", "explicit=val0"),
        )
        .expect("cross-site redirect chain should succeed");

    assert_eq!(resp.body_text_lossy(), "auth=false;cookie=false");
    handle_a.join().expect("server A finished");
    handle_b.join().expect("server B finished");
    handle_c.join().expect("server C finished");
}

#[test]
fn https_to_http_downgrade_redirects_fail_closed_by_default_with_redaction() {
    use super::url_util::ParsedHttpUrl;

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let current = ParsedHttpUrl::parse("https://example.org/checkout?session=SRC_SECRET")
        .expect("parse source https url");
    let next = ParsedHttpUrl::parse("http://example.org/plain?token=LEAK_SECRET")
        .expect("parse target http url");

    for status in [301u16, 302, 303, 307, 308] {
        let err = fetcher
            .validate_redirect_hop(&current, &next, status, false)
            .expect_err("HTTPS-to-HTTP downgrade must fail closed by default");
        assert!(
            matches!(
                err,
                HttpFetchError::InvalidRedirect {
                    ref redacted_url,
                    ..
                } if redacted_url == "http://example.org/plain"
            ),
            "status {status}: {err:?}"
        );
        let msg = err.to_string();
        assert!(!msg.contains("LEAK_SECRET"), "secret leaked: {msg}");
        assert!(!msg.contains("SRC_SECRET"), "source secret leaked: {msg}");
    }

    // Explicit opt-in permits the downgrade hop.
    let opted_in = PureRustHttpFetcher::new()
        .with_allow_loopback_for_tests(true)
        .with_allow_https_downgrade_redirects(true);
    for status in [301u16, 302, 303, 307, 308] {
        assert!(
            opted_in
                .validate_redirect_hop(&current, &next, status, false)
                .is_ok(),
            "opted-in fetcher should allow status {status} downgrade without body"
        );
    }

    // HTTP-to-HTTPS upgrades remain allowed by default.
    let http_src = ParsedHttpUrl::parse("http://example.org/start").expect("parse http");
    let https_dst = ParsedHttpUrl::parse("https://example.org/secure").expect("parse https");
    assert!(
        fetcher
            .validate_redirect_hop(&http_src, &https_dst, 301, false)
            .is_ok()
    );
}

#[test]
fn cross_origin_redirect_allowlists_safe_headers_and_blocks_307_308_body_replay() {
    // Origin B records whether it ever receives a connection, headers, or body.
    let (origin_b, handle_b) = spawn_mock_server(2, |req| {
        let out = req.to_owned();
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{out}",
            out.len()
        )
        .into_bytes()
    });

    let origin_b_for_a = origin_b.clone();
    let (origin_a, handle_a) = spawn_mock_server(4, move |req| {
        let first_line = req.lines().next().unwrap_or("");
        let (status, target) = if first_line.starts_with("POST /r307 ") {
            ("307 Temporary Redirect", "/target?token=BODY_SECRET")
        } else if first_line.starts_with("PUT /r308 ") {
            ("308 Permanent Redirect", "/target?token=BODY_SECRET")
        } else if first_line.starts_with("GET /r302 ") {
            ("302 Found", "/headers")
        } else {
            ("307 Temporary Redirect", "/opt-in-body")
        };
        format!(
            "HTTP/1.1 {status}\r\nLocation: {origin_b_for_a}{target}\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes()
    });

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);

    // Cross-origin 307 POST with body fails closed by default.
    let err_307 = fetcher
        .fetch(
            &HttpRequest::post(
                format!("{origin_a}/r307"),
                "application/json",
                b"{\"secret\":\"payload\"}".to_vec(),
            )
            .with_header("X-API-Key", "SUPER_SECRET_KEY"),
        )
        .expect_err("cross-origin 307 with body must fail closed by default");
    assert!(matches!(err_307, HttpFetchError::InvalidRedirect { .. }));
    assert!(!err_307.to_string().contains("BODY_SECRET"));

    // Cross-origin 308 PUT with body fails closed by default.
    let err_308 = fetcher
        .fetch(&HttpRequest::put(
            format!("{origin_a}/r308"),
            "application/json",
            b"{\"secret\":\"payload\"}".to_vec(),
        ))
        .expect_err("cross-origin 308 with body must fail closed by default");
    assert!(matches!(err_308, HttpFetchError::InvalidRedirect { .. }));
    assert!(!err_308.to_string().contains("BODY_SECRET"));

    // Cross-origin 302 GET strips custom/sensitive headers via allowlist but preserves safe ones.
    let resp_302 = fetcher
        .fetch(
            &HttpRequest::get(format!("{origin_a}/r302"))
                .with_header("Authorization", "Bearer SECRET_BEARER")
                .with_header("X-API-Key", "SECRET_API_KEY")
                .with_header("X-CSRF-Token", "SECRET_CSRF")
                .with_header("Accept-Language", "en-US"),
        )
        .expect("cross-origin 302 GET should succeed");
    let forwarded = resp_302.body_text_lossy();
    assert!(!forwarded.contains("SECRET_BEARER"));
    assert!(!forwarded.contains("SECRET_API_KEY"));
    assert!(!forwarded.contains("SECRET_CSRF"));
    assert!(forwarded.contains("Accept-Language: en-US"));

    // Explicit opt-in permits cross-origin 307 body replay while still stripping custom headers.
    let opted_in = PureRustHttpFetcher::new()
        .with_allow_loopback_for_tests(true)
        .with_allow_cross_origin_body_redirects(true);
    let resp_opt_in = opted_in
        .fetch(
            &HttpRequest::post(
                format!("{origin_a}/optin"),
                "text/plain",
                b"allowed-body".to_vec(),
            )
            .with_header("X-API-Key", "SHOULD_NOT_FORWARD"),
        )
        .expect("opted-in cross-origin 307 body redirect should succeed");
    let opt_in_wire = resp_opt_in.body_text_lossy();
    assert!(opt_in_wire.contains("allowed-body"));
    assert!(!opt_in_wire.contains("SHOULD_NOT_FORWARD"));

    handle_a.join().expect("server A finished");
    handle_b.join().expect("server B finished");
}

#[test]
fn cookie_jar_enforces_secure_isolation_prefixes_and_public_suffixes() {
    use super::cookies::COMMON_MULTI_LABEL_PUBLIC_SUFFIXES;
    use super::{CookieJar, HttpMethod};

    // Built-in public suffix table must stay strictly sorted for binary_search correctness.
    assert!(
        COMMON_MULTI_LABEL_PUBLIC_SUFFIXES
            .windows(2)
            .all(|w| w[0] < w[1]),
        "COMMON_MULTI_LABEL_PUBLIC_SUFFIXES must be strictly sorted and deduplicated"
    );

    let jar = CookieJar::new();

    // 1. Non-HTTPS responses cannot set `Secure` cookies.
    jar.store_from_response(
        "http://app.example.org/login",
        &["sec_http=spoof; Path=/; Secure"],
    );
    assert!(jar.is_empty(), "HTTP response must not set a Secure cookie");

    // 2. HTTPS sets a `Secure` cookie; HTTP cannot overwrite or expire it.
    jar.store_from_response(
        "https://app.example.org/login",
        &["sid=real_https_token; Path=/; Secure; HttpOnly"],
    );
    assert_eq!(jar.len(), 1);

    jar.store_from_response(
        "http://app.example.org/login",
        &[
            "sid=evil_http_overwrite; Path=/",
            "sid=deleted; Path=/; Max-Age=0",
            "sid=expired; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        ],
    );
    assert_eq!(
        jar.cookie_header_for_request("https://app.example.org/", HttpMethod::Get, false),
        Some("sid=real_https_token".to_owned()),
        "HTTP must not overwrite or expire existing HTTPS Secure cookie"
    );

    // 3. HTTP cookie flood cannot evict an existing HTTPS `Secure` cookie when jar is full.
    let bounded_jar = CookieJar::new().with_max_cookies(2);
    bounded_jar.store_from_response(
        "https://bank.example.org/",
        &["sec1=alpha; Path=/; Secure", "sec2=beta; Path=/; Secure"],
    );
    bounded_jar.store_from_response(
        "http://bank.example.org/",
        &["flood1=1; Path=/", "flood2=2; Path=/", "flood3=3; Path=/"],
    );
    let surviving = bounded_jar
        .cookie_header_for_request("https://bank.example.org/", HttpMethod::Get, false)
        .expect("HTTPS Secure cookies must survive HTTP eviction flood");
    assert!(surviving.contains("sec1=alpha"));
    assert!(surviving.contains("sec2=beta"));
    assert!(!surviving.contains("flood"));

    // 4. RFC 6265bis `__Secure-` and `__Host-` prefix rules (case-insensitive).
    let prefix_jar = CookieJar::new();
    prefix_jar.store_from_response(
        "http://example.org/",
        &[
            "__Secure-a=1; Path=/",
            "__Secure-b=1; Path=/; Secure",
            "__Host-a=1; Path=/; Secure",
        ],
    );
    prefix_jar.store_from_response(
        "https://sub.example.org/app/page",
        &[
            "__Secure-noflag=1; Path=/",                            // missing Secure
            "__secure-lower-noflag=1; Path=/",                      // case-insensitive prefix
            "__Host-noflag=1; Path=/",                              // missing Secure
            "__Host-withdom=1; Secure; Path=/; Domain=example.org", // Domain forbidden
            "__Host-badpath=1; Secure; Path=/app",                  // Path must be /
            "__Host-defaultpath=1; Secure",                         // default path is /app, not /
            "__host-lower-badpath=1; Secure; Path=/sub",            // case-insensitive prefix
            "__Secure-ok=good; Secure; Domain=example.org; Path=/app",
            "__Host-ok=best; Secure; Path=/",
        ],
    );
    assert_eq!(prefix_jar.len(), 2);
    let got_prefix = prefix_jar
        .cookie_header_for_request("https://sub.example.org/app/page", HttpMethod::Get, false)
        .expect("valid prefixed cookies should be stored");
    assert!(got_prefix.contains("__Secure-ok=good"));
    assert!(got_prefix.contains("__Host-ok=best"));

    // 5. Multi-label public suffix `Domain` rejection vs valid registrable domains.
    let psl_jar = CookieJar::new();
    for (url, cookie) in [
        ("https://shop.co.uk/", "a=1; Domain=co.uk; Path=/"),
        ("https://shop.co.uk/", "a=1; Domain=.co.uk; Path=/"),
        ("https://shop.co.uk/", "a=1; Domain=CO.UK.; Path=/"),
        ("https://news.com.au/", "b=1; Domain=com.au; Path=/"),
        ("https://site.co.jp/", "c=1; Domain=co.jp; Path=/"),
        ("https://portal.gov.uk/", "d=1; Domain=gov.uk; Path=/"),
        ("https://alice.github.io/", "e=1; Domain=github.io; Path=/"),
    ] {
        psl_jar.store_from_response(url, &[cookie]);
    }
    assert!(
        psl_jar.is_empty(),
        "multi-label public suffix Domain attributes must be rejected"
    );

    // Valid registrable subdomains under those public suffixes are accepted.
    psl_jar.store_from_response(
        "https://www.shop.co.uk/",
        &["ok_uk=1; Domain=shop.co.uk; Path=/; Secure"],
    );
    psl_jar.store_from_response(
        "https://alice.github.io/",
        &["ok_gh=2; Domain=alice.github.io; Path=/; Secure"],
    );
    assert_eq!(psl_jar.len(), 2);
    assert_eq!(
        psl_jar.cookie_header_for_request("https://api.shop.co.uk/", HttpMethod::Get, false),
        Some("ok_uk=1".to_owned())
    );
    assert_eq!(
        psl_jar.cookie_header_for_request("https://bob.github.io/", HttpMethod::Get, false),
        None
    );
}

#[test]
fn cookie_jar_rejects_trailing_dot_tld_supercookies_and_http_secure_shadowing() {
    use super::{CookieJar, HttpMethod};

    // 1. Trailing-dot TLD / FQDN Domain attributes must be rejected and never leak cross-origin.
    let jar_tld = CookieJar::new();
    jar_tld.store_from_response(
        "https://origin-a.com./",
        &[
            "marker=inert_tld; Domain=com.; Path=/; Secure",
            "dot_tld=inert; Domain=.com.; Path=/; Secure",
            "fqdn_dom=inert; Domain=origin-a.com.; Path=/; Secure",
            "only_dot=inert; Domain=.; Path=/; Secure",
        ],
    );
    assert!(
        jar_tld.is_empty(),
        "trailing-dot Domain attributes must be rejected"
    );
    assert_eq!(
        jar_tld.cookie_header_for_request("https://origin-b.com./", HttpMethod::Get, false),
        None
    );

    // Host-only cookies on a trailing-dot origin remain isolated to that exact host.
    jar_tld.store_from_response("https://origin-a.com./", &["hostonly=1; Path=/; Secure"]);
    assert_eq!(
        jar_tld.cookie_header_for_request("https://origin-a.com./", HttpMethod::Get, false),
        Some("hostonly=1".to_owned())
    );
    assert_eq!(
        jar_tld.cookie_header_for_request("https://origin-b.com./", HttpMethod::Get, false),
        None
    );

    // 2. Plain-HTTP narrower-path shadowing of an existing HTTPS Secure cookie must be rejected.
    let jar_path = CookieJar::new();
    jar_path.store_from_response(
        "https://example.com/",
        &["sid=inert_https; Domain=example.com; Path=/; Secure"],
    );
    jar_path.store_from_response(
        "http://example.com/admin/",
        &["sid=inert_http; Path=/admin"],
    );
    assert_eq!(
        jar_path.cookie_header_for_request(
            "https://example.com/admin/panel",
            HttpMethod::Get,
            false
        ),
        Some("sid=inert_https".to_owned())
    );

    // 3. Plain-HTTP subdomain shadowing of an existing HTTPS Secure cookie must be rejected.
    let jar_sub = CookieJar::new();
    jar_sub.store_from_response(
        "https://example.com/",
        &["sid=inert_https; Domain=example.com; Path=/; Secure"],
    );
    jar_sub.store_from_response("http://sub.example.com/", &["sid=inert_http_sub; Path=/"]);
    assert_eq!(
        jar_sub.cookie_header_for_request("https://sub.example.com/", HttpMethod::Get, false),
        Some("sid=inert_https".to_owned())
    );

    // 4. Plain-HTTP broader-domain / broader-path shadowing of a narrower HTTPS Secure cookie
    // must also be rejected (bidirectional overlap).
    let jar_broad = CookieJar::new();
    jar_broad.store_from_response(
        "https://sub.example.com/admin/",
        &["sid=sub_https; Path=/admin; Secure"],
    );
    jar_broad.store_from_response(
        "http://sub.example.com/",
        &["sid=broad_http; Domain=example.com; Path=/"],
    );
    assert_eq!(
        jar_broad.cookie_header_for_request(
            "https://sub.example.com/admin/panel",
            HttpMethod::Get,
            false
        ),
        Some("sid=sub_https".to_owned())
    );

    // 5. Non-overlapping plain-HTTP cookies (different name, disjoint path, or sibling host)
    // and legitimate HTTPS updates/expirations must still succeed.
    jar_broad.store_from_response(
        "http://sub.example.com/public/",
        &["sid=public_http; Path=/public", "theme=light; Path=/admin"],
    );
    jar_broad.store_from_response(
        "http://other.example.com/admin/",
        &["sid=other_host_http; Path=/admin"],
    );
    assert_eq!(
        jar_broad.cookie_header_for_request(
            "http://sub.example.com/public/info",
            HttpMethod::Get,
            false
        ),
        Some("sid=public_http".to_owned())
    );
    assert_eq!(
        jar_broad.cookie_header_for_request(
            "http://other.example.com/admin/panel",
            HttpMethod::Get,
            false
        ),
        Some("sid=other_host_http".to_owned())
    );
    let admin_https = jar_broad
        .cookie_header_for_request(
            "https://sub.example.com/admin/panel",
            HttpMethod::Get,
            false,
        )
        .expect("Secure sid and non-overlapping theme cookies should be present");
    assert!(admin_https.contains("sid=sub_https"));
    assert!(admin_https.contains("theme=light"));
    assert!(!admin_https.contains("public_http"));

    // HTTPS response can update and expire the existing Secure cookie.
    jar_broad.store_from_response(
        "https://sub.example.com/admin/",
        &["sid=rotated_https; Path=/admin; Secure"],
    );
    let rotated = jar_broad
        .cookie_header_for_request(
            "https://sub.example.com/admin/panel",
            HttpMethod::Get,
            false,
        )
        .expect("updated Secure cookie should be present");
    assert!(rotated.contains("sid=rotated_https"));

    jar_broad.store_from_response(
        "https://sub.example.com/admin/",
        &["sid=deleted; Path=/admin; Max-Age=0"],
    );
    assert_eq!(
        jar_broad.cookie_header_for_request(
            "https://sub.example.com/admin/panel",
            HttpMethod::Get,
            false
        ),
        Some("theme=light".to_owned())
    );
}

#[test]
fn multi_member_gzip_decodes_concatenated_streams_and_enforces_cumulative_limit() {
    let part1 = b"First gzip member payload. ";
    let part2 = b"Second gzip member payload! ";
    let part3 = b"Third gzip member payload.";
    let mut multi = gzip_compress(part1);
    multi.extend_from_slice(&gzip_compress(part2));
    multi.extend_from_slice(&gzip_compress(part3));

    let expected = [part1.as_slice(), part2.as_slice(), part3.as_slice()].concat();
    let decoded = decode_content_encoding(&multi, "gzip", "http://example.org/multi", 4096)
        .expect("multi-member gzip must decode");
    assert_eq!(decoded, expected);

    // Cumulative output exceeds max_output_bytes across members -> ResponseTooLarge.
    let limit = part1.len() + 5;
    let err = decode_content_encoding(&multi, "gzip", "http://example.org/multi", limit)
        .expect_err("multi-member gzip exceeding cumulative limit must fail");
    assert!(matches!(
        err,
        HttpFetchError::ResponseTooLarge { limit_bytes, .. } if limit_bytes == limit
    ));
}

/// Encodes `payload` into a valid RFC 7932 Brotli stream using an uncompressed metablock
/// followed by an empty last metablock.
#[cfg(feature = "net")]
fn brotli_uncompressed_frame(payload: &[u8]) -> Vec<u8> {
    if payload.is_empty() {
        return vec![0x06];
    }
    assert!(payload.len() <= 65_536);
    let mlen_minus_1 = (payload.len() - 1) as u32;
    // WBITS=16 (bit 0 = 0), ISLAST=0 (bit 1 = 0), MNIBBLES=00 (bits 2..3 = 0),
    // MLEN-1 (bits 4..19), ISUNCOMPRESSED=1 (bit 20 = 1), 3 zero pad bits (bits 21..23).
    let header = (mlen_minus_1 << 4) | (1u32 << 20);
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push((header & 0xff) as u8);
    out.push(((header >> 8) & 0xff) as u8);
    out.push(((header >> 16) & 0xff) as u8);
    out.extend_from_slice(payload);
    // Final empty last metablock: ISLAST=1, ISLASTEMPTY=1 (0x03).
    out.push(0x03);
    out
}

#[cfg(feature = "net")]
#[test]
fn brotli_content_encoding_decodes_and_enforces_decompression_bomb_limit() {
    let payload =
        b"<html><head><title>Brotli</title></head><body><h1>Pure-Rust br</h1></body></html>";
    let encoded = brotli_uncompressed_frame(payload);

    // Direct codec round-trip.
    let decoded = decode_content_encoding(&encoded, "br", "http://example.org/br", 4096)
        .expect("valid Brotli stream must decode");
    assert_eq!(decoded, payload);

    // Valid empty Brotli stream (`0x06`) decodes cleanly even with limit 0.
    let empty_decoded = decode_content_encoding(&[0x06], "br", "http://example.org/empty", 0)
        .expect("empty Brotli stream must decode");
    assert!(empty_decoded.is_empty());

    // Decompression-bomb enforcement: output exceeding max_body_bytes fails closed with ResponseTooLarge.
    let large_payload = vec![b'A'; 4096];
    let large_br = brotli_uncompressed_frame(&large_payload);
    let limit = 128usize;
    let bomb_err = decode_content_encoding(&large_br, "br", "http://example.org/bomb", limit)
        .expect_err("Brotli stream exceeding max_body_bytes must be rejected");
    assert!(matches!(
        bomb_err,
        HttpFetchError::ResponseTooLarge { limit_bytes, .. } if limit_bytes == limit
    ));

    // Empty or corrupt Brotli input fails closed with DecompressionError.
    let empty_err = decode_content_encoding(&[], "br", "http://example.org/bad", 1024)
        .expect_err("zero-byte input must fail Brotli decompression");
    assert!(matches!(
        empty_err,
        HttpFetchError::DecompressionError { .. }
    ));

    let corrupt_err = decode_content_encoding(
        &[0xff, 0x00, 0xde, 0xad, 0xbe, 0xef],
        "br",
        "http://example.org/corrupt",
        1024,
    )
    .expect_err("corrupt Brotli bytes must fail");
    assert!(matches!(
        corrupt_err,
        HttpFetchError::DecompressionError { .. }
    ));

    // Loopback HTTP server verifying `Accept-Encoding` advertises `br` and decodes `Content-Encoding: br`.
    let wire_br = encoded.clone();
    let (base_url, handle) = spawn_mock_server(1, move |req| {
        assert!(
            req.to_ascii_lowercase()
                .contains("accept-encoding: gzip, deflate, br"),
            "Accept-Encoding must advertise br when net feature is enabled; got:\n{req}"
        );
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: br\r\nContent-Length: {}\r\n\r\n",
            wire_br.len()
        )
        .into_bytes();
        resp.extend_from_slice(&wire_br);
        resp
    });

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let resp = fetcher
        .get(&format!("{base_url}/br-page"))
        .expect("loopback Brotli fetch should succeed");
    assert_eq!(resp.body, payload);
    assert_eq!(resp.decode_body_text(), String::from_utf8_lossy(payload));

    handle.join().expect("server thread finished");
}

#[cfg(not(feature = "net"))]
#[test]
fn brotli_content_encoding_is_rejected_and_not_advertised_without_net_feature() {
    let err = decode_content_encoding(&[0x06], "br", "http://example.org/br", 1024)
        .expect_err("Brotli must fail closed when net feature is disabled");
    assert!(matches!(err, HttpFetchError::DecompressionError { .. }));

    let (base_url, handle) = spawn_mock_server(1, |req| {
        let lower = req.to_ascii_lowercase();
        assert!(
            lower.contains("accept-encoding: gzip, deflate\r\n"),
            "Accept-Encoding must omit br when net feature is disabled; got:\n{req}"
        );
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
    });

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let resp = fetcher
        .get(&format!("{base_url}/plain"))
        .expect("loopback plain fetch should succeed");
    assert_eq!(resp.decode_body_text(), "ok");

    handle.join().expect("server thread finished");
}

/// Encodes `payload` (up to 255 bytes) into a valid RFC 8878 single-segment raw Zstandard frame.
#[cfg(feature = "net")]
fn zstd_raw_frame(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= 255);
    let mut out = Vec::with_capacity(9 + payload.len());
    // RFC 8878 Zstandard magic number (0xFD2FB528 LE).
    out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
    // Frame_Header_Descriptor: Single_Segment_flag=1 (0x20), FCS_flag=0 (1-byte FCS).
    out.push(0x20);
    // Frame_Content_Size (1 byte).
    out.push(payload.len() as u8);
    // Block_Header (3 bytes LE): Last_Block=1, Block_Type=0 (Raw), Block_Size=payload.len().
    let block_header = 1u32 | ((payload.len() as u32) << 3);
    out.push((block_header & 0xff) as u8);
    out.push(((block_header >> 8) & 0xff) as u8);
    out.push(((block_header >> 16) & 0xff) as u8);
    out.extend_from_slice(payload);
    out
}

/// Encodes an RFC 8878 Zstandard frame containing `num_blocks` RLE blocks of 1024 repeated bytes
/// each (1 KiB window descriptor so it passes the window cap and exercises output-bound bomb
/// enforcement).
#[cfg(feature = "net")]
fn zstd_rle_bomb_frame(byte: u8, num_blocks: usize) -> Vec<u8> {
    assert!(num_blocks > 0);
    let mut out = Vec::with_capacity(6 + num_blocks * 4);
    out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
    // FHD = 0x00 (Window_Descriptor present, no FCS, no checksum).
    out.push(0x00);
    // Window_Descriptor = 0x00 (1 KiB window).
    out.push(0x00);
    for idx in 0..num_blocks {
        let is_last = u32::from(idx + 1 == num_blocks);
        // Block_Type = 1 (RLE_Block), Block_Size = 1024.
        let block_header = is_last | (1u32 << 1) | (1024u32 << 3);
        out.push((block_header & 0xff) as u8);
        out.push(((block_header >> 8) & 0xff) as u8);
        out.push(((block_header >> 16) & 0xff) as u8);
        out.push(byte);
    }
    out
}

#[cfg(feature = "net")]
#[test]
fn zstd_content_encoding_decodes_single_empty_multi_frame_and_enforces_bounds() {
    let payload =
        b"<html><head><title>Zstd</title></head><body><h1>Pure-Rust zstd</h1></body></html>";
    let encoded = zstd_raw_frame(payload);

    // 1. Single-frame decode.
    let decoded = decode_content_encoding(&encoded, "zstd", "http://example.org/zstd", 4096)
        .expect("valid Zstandard frame must decode");
    assert_eq!(decoded, payload);

    // 2. Valid zero-byte RFC 8878 zstd frame returns Ok(Vec::new()) even with limit 0.
    let empty_frame = zstd_raw_frame(&[]);
    let empty_decoded =
        decode_content_encoding(&empty_frame, "zstd", "http://example.org/empty-zstd", 0)
            .expect("valid empty Zstandard frame must decode");
    assert!(empty_decoded.is_empty());

    // 3. Concatenated multi-frame RFC 8878 payload + cumulative max_output_bytes enforcement.
    let part1 = b"First zstd frame. ";
    let part2 = b"Second zstd frame! ";
    let part3 = b"Third zstd frame.";
    let mut multi = zstd_raw_frame(part1);
    multi.extend_from_slice(&zstd_raw_frame(part2));
    multi.extend_from_slice(&zstd_raw_frame(part3));
    let expected_multi = [part1.as_slice(), part2.as_slice(), part3.as_slice()].concat();

    let decoded_multi =
        decode_content_encoding(&multi, "zstd", "http://example.org/multi-zstd", 4096)
            .expect("multi-frame Zstandard payload must decode");
    assert_eq!(decoded_multi, expected_multi);

    let cumulative_limit = part1.len() + 5;
    let multi_err = decode_content_encoding(
        &multi,
        "zstd",
        "http://example.org/multi-zstd-limit",
        cumulative_limit,
    )
    .expect_err("multi-frame Zstandard exceeding cumulative limit must fail");
    assert!(matches!(
        multi_err,
        HttpFetchError::ResponseTooLarge { limit_bytes, .. } if limit_bytes == cumulative_limit
    ));

    // 4. RLE decompression bomb bounding -> ResponseTooLarge.
    let rle_bomb = zstd_rle_bomb_frame(b'Z', 16); // 16 KiB expanded from ~70 bytes
    let bomb_limit = 128usize;
    let bomb_err = decode_content_encoding(
        &rle_bomb,
        "zstd",
        "http://example.org/zstd-bomb",
        bomb_limit,
    )
    .expect_err("Zstandard RLE bomb exceeding max_body_bytes must be rejected");
    assert!(matches!(
        bomb_err,
        HttpFetchError::ResponseTooLarge { limit_bytes, .. } if limit_bytes == bomb_limit
    ));

    // 5. Oversized RFC 8878 window descriptor (3.75 GiB, Window_Descriptor = 0xFF) rejected before
    //    allocation with DecompressionError.
    let oversized_window = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0xFF, 0x01, 0x00, 0x00];
    let window_err = decode_content_encoding(
        &oversized_window,
        "zstd",
        "http://example.org/zstd-window",
        4096,
    )
    .expect_err("oversized Zstandard window descriptor must fail closed");
    assert!(matches!(
        window_err,
        HttpFetchError::DecompressionError { .. }
    ));

    // 6. Empty input, truncated frame, and corrupt trailing bytes fail closed with DecompressionError.
    let empty_input_err =
        decode_content_encoding(&[], "zstd", "http://example.org/zstd-empty", 1024)
            .expect_err("empty byte slice must fail Zstandard decompression");
    assert!(matches!(
        empty_input_err,
        HttpFetchError::DecompressionError { .. }
    ));

    let truncated = &encoded[..encoded.len() - 4];
    let trunc_err =
        decode_content_encoding(truncated, "zstd", "http://example.org/zstd-trunc", 1024)
            .expect_err("truncated Zstandard frame must fail");
    assert!(matches!(
        trunc_err,
        HttpFetchError::DecompressionError { .. }
    ));

    let mut corrupt_trailing = encoded.clone();
    corrupt_trailing.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let trailing_err = decode_content_encoding(
        &corrupt_trailing,
        "zstd",
        "http://example.org/zstd-trailing",
        4096,
    )
    .expect_err("corrupt trailing bytes after valid Zstandard frame must fail");
    assert!(matches!(
        trailing_err,
        HttpFetchError::DecompressionError { .. }
    ));

    // 7. Loopback HTTP server verifying `Accept-Encoding` advertises `zstd` and decodes `Content-Encoding: zstd`.
    let wire_zstd = encoded.clone();
    let (base_url, handle) = spawn_mock_server(1, move |req| {
        assert!(
            req.to_ascii_lowercase()
                .contains("accept-encoding: gzip, deflate, br, zstd"),
            "Accept-Encoding must advertise zstd when net feature is enabled; got:\n{req}"
        );
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: zstd\r\nContent-Length: {}\r\n\r\n",
            wire_zstd.len()
        )
        .into_bytes();
        resp.extend_from_slice(&wire_zstd);
        resp
    });

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let resp = fetcher
        .get(&format!("{base_url}/zstd-page"))
        .expect("loopback Zstandard fetch should succeed");
    assert_eq!(resp.body, payload);
    assert_eq!(resp.decode_body_text(), String::from_utf8_lossy(payload));

    handle.join().expect("server thread finished");
}

#[cfg(not(feature = "net"))]
#[test]
fn zstd_content_encoding_is_rejected_and_not_advertised_without_net_feature() {
    let empty_zstd_frame = [0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00, 0x01, 0x00, 0x00];
    let err = decode_content_encoding(&empty_zstd_frame, "zstd", "http://example.org/zstd", 1024)
        .expect_err("Zstandard must fail closed when net feature is disabled");
    assert!(matches!(err, HttpFetchError::DecompressionError { .. }));

    let (base_url, handle) = spawn_mock_server(1, |req| {
        let lower = req.to_ascii_lowercase();
        assert!(
            lower.contains("accept-encoding: gzip, deflate\r\n"),
            "Accept-Encoding must omit zstd when net feature is disabled; got:\n{req}"
        );
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
    });

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let resp = fetcher
        .get(&format!("{base_url}/plain-no-zstd"))
        .expect("loopback plain fetch should succeed");
    assert_eq!(resp.decode_body_text(), "ok");

    handle.join().expect("server thread finished");
}

#[test]
fn charset_aware_decode_body_text_handles_content_type_and_boms() {
    use super::{HttpResponse, HttpResponseMetadata};

    let make_resp = |content_type: Option<&str>, body: Vec<u8>| {
        let mut headers = BTreeMap::new();
        if let Some(ct) = content_type {
            headers.insert("content-type".to_owned(), ct.to_owned());
        }
        HttpResponse {
            metadata: HttpResponseMetadata::from_headers(
                "http://example.org/doc".to_owned(),
                200,
                headers,
            ),
            body,
        }
    };

    // UTF-8 BOM is stripped in all feature configurations.
    let utf8_bom = make_resp(
        Some("text/html; charset=utf-8"),
        b"\xEF\xBB\xBF<p>Hello</p>".to_vec(),
    );
    assert_eq!(utf8_bom.decode_body_text(), "<p>Hello</p>");

    #[cfg(feature = "net")]
    {
        // windows-1252: 0x80 = '€', 0xE9 = 'é', 0x93/0x94 = curly quotes.
        let win1252 = make_resp(
            Some("text/html; charset=windows-1252"),
            b"<p>Caf\xE9: 10\x80 \x93ok\x94</p>".to_vec(),
        );
        assert_eq!(win1252.decode_body_text(), "<p>Café: 10€ “ok”</p>");

        // Quoted iso-8859-1 parameter (WHATWG maps iso-8859-1 to windows-1252).
        let latin1 = make_resp(
            Some("text/html; version=1; CHARSET=\"iso-8859-1\""),
            b"<p>R\xE9sum\xE9</p>".to_vec(),
        );
        assert_eq!(latin1.decode_body_text(), "<p>Résumé</p>");

        // UTF-16LE BOM takes precedence over Content-Type charset.
        let mut utf16_le = vec![0xFF, 0xFE];
        for unit in "<p>Hi €</p>".encode_utf16() {
            utf16_le.extend_from_slice(&unit.to_le_bytes());
        }
        let bom_le = make_resp(Some("text/html; charset=windows-1252"), utf16_le);
        assert_eq!(bom_le.decode_body_text(), "<p>Hi €</p>");

        // UTF-16BE BOM takes precedence over Content-Type charset.
        let mut utf16_be = vec![0xFE, 0xFF];
        for unit in "<p>Café</p>".encode_utf16() {
            utf16_be.extend_from_slice(&unit.to_be_bytes());
        }
        let bom_be = make_resp(Some("text/html; charset=utf-8"), utf16_be);
        assert_eq!(bom_be.decode_body_text(), "<p>Café</p>");
    }
}

#[cfg(feature = "net")]
#[test]
fn pure_rust_web_engine_fetch_and_load_url_decodes_non_utf8_html() {
    use super::{HttpResponse, HttpResponseMetadata};
    use crate::{InMemoryHttpFetcher, PureRustWebEngine, WebEngineBackend};

    let mut headers = BTreeMap::new();
    headers.insert(
        "content-type".to_owned(),
        "text/html; charset=windows-1252".to_owned(),
    );
    let url = "https://example.org/cafe";
    let resp = HttpResponse {
        metadata: HttpResponseMetadata::from_headers(url.to_owned(), 200, headers),
        body:
            b"<html><head><title>Caf\xE9</title></head><body><h1>Caf\xE9 5\x80</h1></body></html>"
                .to_vec(),
    };

    let fetcher = InMemoryHttpFetcher::new().with_response(url, resp);
    let mut engine = PureRustWebEngine::new().with_http_fetcher(Box::new(fetcher));
    let meta = engine
        .fetch_and_load_url(url)
        .expect("fetch_and_load_url should decode windows-1252 HTML");
    assert_eq!(meta.response.status_code, 200);

    let graph = engine.extract_semantic_graph();
    assert_eq!(graph.title, "Café");
    assert!(
        graph
            .nodes
            .values()
            .any(|node| node.text.contains("Café 5€")),
        "SemanticGraph must contain decoded windows-1252 heading; nodes = {:?}",
        graph.nodes
    );
}

#[test]
fn policy_block_https_downgrades_and_allowed_schemes_control_fetcher_redirects() {
    use super::url_util::ParsedHttpUrl;

    let https_src = ParsedHttpUrl::parse("https://example.org/form?secret=SRC").expect("parse");
    let http_dst = ParsedHttpUrl::parse("http://example.org/plain?secret=DST").expect("parse");
    let https_dst = ParsedHttpUrl::parse("https://example.org/next").expect("parse");

    // Policy with block_https_downgrades = false allows downgrade hops.
    let permissive = PureRustHttpFetcher::new()
        .with_allow_loopback_for_tests(true)
        .with_navigation_policy(EngineNavigationPolicy {
            block_https_downgrades: false,
            ..EngineNavigationPolicy::default()
        });
    for status in [301u16, 302, 303, 307, 308] {
        assert!(
            permissive
                .validate_redirect_hop(&https_src, &http_dst, status, false)
                .is_ok(),
            "policy with block_https_downgrades=false should allow status {status}"
        );
    }

    // HTTPS-to-HTTPS redirects always succeed under default policy.
    let default_fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    for status in [301u16, 302, 303, 307, 308] {
        assert!(
            default_fetcher
                .validate_redirect_hop(&https_src, &https_dst, status, true)
                .is_ok(),
            "same-origin HTTPS-to-HTTPS redirect should succeed for status {status}"
        );
    }

    // HTTPS-only policy via `with_https_only(true)` rejects initial plaintext http:// requests
    // AND every HTTPS -> HTTP redirect status code (301/302/303/307/308) before opening a socket,
    // even if `block_https_downgrades` is false or `allowed_schemes` still contains `"http"`.
    let https_only_policy = EngineNavigationPolicy::default().with_https_only(true);
    assert!(https_only_policy.https_only);
    assert!(!EngineNavigationPolicy::default().https_only);
    assert!(EngineNavigationPolicy::default().is_scheme_allowed("http"));
    assert!(!https_only_policy.is_scheme_allowed("http"));
    assert!(https_only_policy.is_scheme_allowed("https"));
    assert!(
        https_only_policy
            .validate_url("http://example.org/plain")
            .is_err()
    );
    assert!(
        https_only_policy
            .validate_url("https://example.org/secure")
            .is_ok()
    );

    let https_only_fetcher = PureRustHttpFetcher::new()
        .with_allow_loopback_for_tests(true)
        .with_navigation_policy(EngineNavigationPolicy {
            block_https_downgrades: false,
            ..EngineNavigationPolicy::default().with_https_only(true)
        });
    for status in [301u16, 302, 303, 307, 308] {
        let err = https_only_fetcher
            .validate_redirect_hop(&https_src, &http_dst, status, false)
            .expect_err("https_only=true must reject HTTPS -> HTTP redirect");
        assert!(
            matches!(err, HttpFetchError::DisallowedScheme { .. }),
            "expected DisallowedScheme for status {status}, got {err:?}"
        );
        assert!(!err.to_string().contains("DST"));
    }
    for url in [
        "http://example.org/plain?token=SECRET",
        "http://127.0.0.1:8080/local?token=SECRET",
    ] {
        let err = https_only_fetcher
            .get(url)
            .expect_err("HTTPS-only policy must reject plaintext http://");
        assert!(
            matches!(err, HttpFetchError::DisallowedScheme { .. }),
            "expected DisallowedScheme for {url}, got {err:?}"
        );
        assert!(!err.to_string().contains("SECRET"));
    }
}

#[test]
fn strip_sensitive_headers_strips_api_keys_tokens_and_caller_marked_headers_case_insensitively() {
    use std::collections::BTreeSet;

    use super::client::{KNOWN_SENSITIVE_HEADERS, strip_sensitive_headers};

    assert!(
        KNOWN_SENSITIVE_HEADERS.windows(2).all(|w| w[0] < w[1]),
        "KNOWN_SENSITIVE_HEADERS must be strictly sorted and deduplicated"
    );

    let mut headers = BTreeMap::from([
        (
            "Authorization".to_owned(),
            "Bearer inert-canary-bearer".to_owned(),
        ),
        ("CoOkIe".to_owned(), "sid=inert-canary-cookie".to_owned()),
        (
            "Proxy-Authorization".to_owned(),
            "Basic inert-canary-proxy".to_owned(),
        ),
        (
            "X-Api-Key".to_owned(),
            "inert-canary-x-api-key-1".to_owned(),
        ),
        (
            "x-api-key".to_owned(),
            "inert-canary-x-api-key-2".to_owned(),
        ),
        (
            "X-API-KEY".to_owned(),
            "inert-canary-x-api-key-3".to_owned(),
        ),
        ("API-Key".to_owned(), "inert-canary-api-key".to_owned()),
        (
            "X-Goog-Api-Key".to_owned(),
            "inert-canary-goog-key".to_owned(),
        ),
        (
            "X-Auth-Token".to_owned(),
            "inert-canary-auth-token".to_owned(),
        ),
        (
            "X-Access-Token".to_owned(),
            "inert-canary-access-token".to_owned(),
        ),
        (
            "X-Api-Token".to_owned(),
            "inert-canary-api-token".to_owned(),
        ),
        (
            "X-Csrf-Token".to_owned(),
            "inert-canary-csrf-token".to_owned(),
        ),
        (
            "X-Xsrf-Token".to_owned(),
            "inert-canary-xsrf-token".to_owned(),
        ),
        (
            "X-Custom-Provider-Secret".to_owned(),
            "inert-canary-custom".to_owned(),
        ),
        // Explicitly marked sensitive by caller even though User-Agent is normally allowlisted.
        ("User-Agent".to_owned(), "inert-custom-ua-token".to_owned()),
        ("Accept".to_owned(), "application/json".to_owned()),
        ("Accept-Language".to_owned(), "en-US".to_owned()),
    ]);
    let sensitive = BTreeSet::from([
        "X-Custom-Provider-Secret".to_owned(),
        "user-agent".to_owned(),
    ]);

    strip_sensitive_headers(&mut headers, &sensitive);

    assert_eq!(headers.len(), 2, "remaining headers: {headers:?}");
    assert_eq!(
        headers.get("Accept").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(
        headers.get("Accept-Language").map(String::as_str),
        Some("en-US")
    );
}

#[test]
fn cross_origin_302_and_307_redirects_strip_api_keys_and_custom_headers_while_preserving_accept() {
    let (origin_b, handle_b) = spawn_mock_server(2, |req| {
        let out = req.to_owned();
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{out}",
            out.len()
        )
        .into_bytes()
    });

    let origin_b_for_a = origin_b.clone();
    let (origin_a, handle_a) = spawn_mock_server(4, move |req| {
        let first_line = req.lines().next().unwrap_or("");
        if first_line.starts_with("POST /r302 ") {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: {origin_b_for_a}/sink302\r\nContent-Length: 0\r\n\r\n"
            )
            .into_bytes()
        } else if first_line.starts_with("POST /r307 ") {
            format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {origin_b_for_a}/sink307\r\nContent-Length: 0\r\n\r\n"
            )
            .into_bytes()
        } else if first_line.starts_with("GET /same-origin ") {
            b"HTTP/1.1 302 Found\r\nLocation: /same-dest\r\nContent-Length: 0\r\n\r\n".to_vec()
        } else {
            let out = req.to_owned();
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{out}",
                out.len()
            )
            .into_bytes()
        }
    });

    let fetcher = PureRustHttpFetcher::new()
        .with_allow_loopback_for_tests(true)
        .with_allow_cross_origin_body_redirects(true);

    for path in ["/r302", "/r307"] {
        let req = HttpRequest::post(
            format!("{origin_a}{path}"),
            "application/json",
            b"{}".to_vec(),
        )
        .with_header("Accept", "application/json")
        .with_header("Authorization", "Bearer inert-canary-bearer-456")
        .with_header("x-api-key", "inert-canary-api-key-123")
        .with_header("API-Key", "inert-canary-api-key-alt")
        .with_header("X-Goog-Api-Key", "inert-canary-goog-key-789")
        .with_sensitive_header("X-Custom-Auth", "inert-canary-custom-999");

        let resp = fetcher
            .fetch(&req)
            .unwrap_or_else(|err| panic!("cross-origin {path} redirect should succeed: {err}"));
        let wire = resp.body_text_lossy();
        let lower = wire.to_ascii_lowercase();

        for forbidden in [
            "authorization:",
            "x-api-key:",
            "api-key:",
            "x-goog-api-key:",
            "x-custom-auth:",
            "inert-canary-bearer-456",
            "inert-canary-api-key-123",
            "inert-canary-api-key-alt",
            "inert-canary-goog-key-789",
            "inert-canary-custom-999",
        ] {
            assert!(
                !lower.contains(forbidden),
                "{path} cross-origin redirect leaked `{forbidden}`:\n{wire}"
            );
        }
        assert!(
            lower.contains("accept: application/json"),
            "{path} cross-origin redirect must preserve Accept header:\n{wire}"
        );
    }

    // Same-origin redirects must continue preserving credentials and Accept.
    let same_origin_req = HttpRequest::get(format!("{origin_a}/same-origin"))
        .with_header("Accept", "application/json")
        .with_sensitive_header("x-api-key", "inert-same-origin-key");
    let same_resp = fetcher
        .fetch(&same_origin_req)
        .expect("same-origin redirect should succeed");
    let same_wire = same_resp.body_text_lossy();
    assert!(same_wire.contains("inert-same-origin-key"));
    assert!(same_wire.contains("Accept: application/json"));

    handle_a.join().expect("server A finished");
    handle_b.join().expect("server B finished");
}

#[test]
fn http1_codec_skips_1xx_interim_responses_and_enforces_cap_and_101_terminal() {
    use super::HttpMethod;
    use super::codec::{MAX_INTERIM_RESPONSES, read_http1_response};

    let limits = HttpFetchLimits::default();
    let url = "http://example.org/early";

    // 1. Single 103 Early Hints before 200 OK.
    let wire_103 = b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload; as=style\r\n\r\n\
                     HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 11\r\n\r\nhello world";
    let (head, body) = read_http1_response(&wire_103[..], HttpMethod::Get, url, &limits)
        .expect("103 Early Hints followed by 200 OK must succeed");
    assert_eq!(head.status_code, 200);
    assert_eq!(body, b"hello world");

    // 2. Multiple 1xx interim heads (100 Continue + 103 Early Hints) before 200 OK.
    let wire_multi = b"HTTP/1.1 100 Continue\r\n\r\n\
                       HTTP/1.1 103 Early Hints\r\nLink: </a.js>; rel=preload\r\n\r\n\
                       HTTP/1.1 103 Early Hints\r\nLink: </b.css>; rel=preload\r\n\r\n\
                       HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let (head, body) = read_http1_response(&wire_multi[..], HttpMethod::Get, url, &limits)
        .expect("multiple 1xx heads before 200 OK must succeed");
    assert_eq!(head.status_code, 200);
    assert_eq!(body, b"ok");

    // 3. Exactly MAX_INTERIM_RESPONSES interim heads before 200 OK succeeds.
    let mut wire_at_cap = Vec::new();
    for _ in 0..MAX_INTERIM_RESPONSES {
        wire_at_cap
            .extend_from_slice(b"HTTP/1.1 103 Early Hints\r\nLink: </x.css>; rel=preload\r\n\r\n");
    }
    wire_at_cap.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ncap");
    let (head, body) = read_http1_response(&wire_at_cap[..], HttpMethod::Get, url, &limits)
        .expect("MAX_INTERIM_RESPONSES interim heads must be accepted");
    assert_eq!(head.status_code, 200);
    assert_eq!(body, b"cap");

    // 4. Exceeding MAX_INTERIM_RESPONSES fails closed with ProtocolError.
    let mut wire_over_cap = Vec::new();
    for _ in 0..=MAX_INTERIM_RESPONSES {
        wire_over_cap.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n\r\n");
    }
    wire_over_cap.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let err = read_http1_response(&wire_over_cap[..], HttpMethod::Get, url, &limits)
        .expect_err("exceeding MAX_INTERIM_RESPONSES must fail closed");
    assert!(
        matches!(err, HttpFetchError::ProtocolError { .. }),
        "expected ProtocolError for interim cap overflow, got {err:?}"
    );

    // 5. Peer closing stream immediately after 1xx fails closed with ProtocolError.
    let wire_eof_after_1xx = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n";
    let err = read_http1_response(&wire_eof_after_1xx[..], HttpMethod::Get, url, &limits)
        .expect_err("EOF after 1xx without final response must fail closed");
    assert!(
        matches!(err, HttpFetchError::ProtocolError { .. }),
        "expected ProtocolError for EOF after 1xx, got {err:?}"
    );

    // 6. 101 Switching Protocols remains terminal with an empty body (does not loop).
    let wire_101 =
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\
                     subprotocol-frame-bytes";
    let (head, body) = read_http1_response(&wire_101[..], HttpMethod::Get, url, &limits)
        .expect("101 Switching Protocols must return terminally");
    assert_eq!(head.status_code, 101);
    assert_eq!(
        head.headers.get("upgrade").map(String::as_str),
        Some("websocket")
    );
    assert!(body.is_empty());

    // 7. HEAD, 204 No Content, and 304 Not Modified after 1xx return empty bodies.
    let wire_head_after_1xx = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n\
          HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nContent-Encoding: gzip\r\n\r\n";
    let (head, body) =
        read_http1_response(&wire_head_after_1xx[..], HttpMethod::Head, url, &limits)
            .expect("HEAD after 103 must succeed without reading body");
    assert_eq!(head.status_code, 200);
    assert!(body.is_empty());

    for (status_line, expected_code) in [
        ("HTTP/1.1 204 No Content", 204u16),
        ("HTTP/1.1 304 Not Modified", 304u16),
    ] {
        let wire =
            format!("HTTP/1.1 100 Continue\r\n\r\n{status_line}\r\nContent-Encoding: gzip\r\n\r\n");
        let (head, body) = read_http1_response(wire.as_bytes(), HttpMethod::Get, url, &limits)
            .expect("204/304 after 100 must succeed with empty body");
        assert_eq!(head.status_code, expected_code);
        assert!(body.is_empty());
    }
}

#[test]
fn http1_codec_skips_decompression_for_empty_compressed_bodies() {
    use super::HttpMethod;
    use super::codec::read_http1_response;

    let limits = HttpFetchLimits::default();
    let url = "http://example.org/redirect";

    let encodings: &[&str] = &[
        "gzip",
        "deflate",
        #[cfg(feature = "net")]
        "br",
    ];

    for &enc in encodings {
        // 1. Content-Length: 0 on 301 redirect.
        let wire_cl0 = format!(
            "HTTP/1.1 301 Moved Permanently\r\nLocation: /dest\r\nContent-Encoding: {enc}\r\nContent-Length: 0\r\n\r\n"
        );
        let (head, body) = read_http1_response(wire_cl0.as_bytes(), HttpMethod::Get, url, &limits)
            .unwrap_or_else(|e| panic!("CL=0 {enc} failed: {e}"));
        assert_eq!(head.status_code, 301);
        assert!(body.is_empty());

        // 2. Empty chunked (0\r\n\r\n) on 302 redirect.
        let wire_chunked = format!(
            "HTTP/1.1 302 Found\r\nLocation: /dest\r\nContent-Encoding: {enc}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        );
        let (head, body) =
            read_http1_response(wire_chunked.as_bytes(), HttpMethod::Get, url, &limits)
                .unwrap_or_else(|e| panic!("chunked empty {enc} failed: {e}"));
        assert_eq!(head.status_code, 302);
        assert!(body.is_empty());

        // 3. EOF zero-byte body (no Content-Length or Transfer-Encoding) on 302 redirect.
        let wire_eof =
            format!("HTTP/1.1 302 Found\r\nLocation: /dest\r\nContent-Encoding: {enc}\r\n\r\n");
        let (head, body) = read_http1_response(wire_eof.as_bytes(), HttpMethod::Get, url, &limits)
            .unwrap_or_else(|e| panic!("EOF empty {enc} failed: {e}"));
        assert_eq!(head.status_code, 302);
        assert!(body.is_empty());
    }
}

#[test]
fn loopback_fetcher_handles_103_early_hints_and_empty_compressed_redirects() {
    let encodings: &[(&str, &str)] = &[
        ("/r301-gzip", "gzip"),
        ("/r302-deflate", "deflate"),
        #[cfg(feature = "net")]
        ("/r301-br", "br"),
    ];
    // 1 request for /early + 2 requests (redirect + /final) per encoding.
    let total_requests = 1 + encodings.len() * 2;

    let (base_url, handle) = spawn_mock_server(total_requests, |req| {
        let first_line = req.lines().next().unwrap_or("");
        if first_line.starts_with("GET /early ") {
            b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload; as=style\r\n\r\n\
              HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nearly-done"
                .to_vec()
        } else if first_line.starts_with("GET /r301-gzip ") {
            b"HTTP/1.1 301 Moved Permanently\r\nLocation: /final\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n"
                .to_vec()
        } else if first_line.starts_with("GET /r302-deflate ") {
            b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Encoding: deflate\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                .to_vec()
        } else if first_line.starts_with("GET /r301-br ") {
            b"HTTP/1.1 301 Moved Permanently\r\nLocation: /final\r\nContent-Encoding: br\r\n\r\n"
                .to_vec()
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nredirect-ok"
                .to_vec()
        }
    });

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);

    let early_resp = fetcher
        .get(&format!("{base_url}/early"))
        .expect("103 Early Hints before 200 OK should succeed over loopback");
    assert_eq!(early_resp.metadata.status_code, 200);
    assert_eq!(early_resp.decode_body_text(), "early-done");

    for &(path, enc) in encodings {
        let resp = fetcher
            .get(&format!("{base_url}{path}"))
            .unwrap_or_else(|e| panic!("empty {enc} redirect at {path} should succeed: {e}"));
        assert_eq!(resp.metadata.status_code, 200);
        assert_eq!(resp.decode_body_text(), "redirect-ok");
    }

    handle.join().expect("server thread finished");
}

#[test]
fn fetch_cancellation_aborts_precancelled_request_without_connecting() {
    use super::FetchCancellation;

    let cancellation = FetchCancellation::new();
    cancellation.cancel();
    assert!(cancellation.is_cancelled());

    let fetcher = PureRustHttpFetcher::new();
    let err = fetcher
        .get_cancellable("https://example.com/slow?token=secret", &cancellation)
        .expect_err("pre-cancelled request must fail with Cancelled");
    assert!(
        matches!(err, HttpFetchError::Cancelled { ref redacted_url } if !redacted_url.contains("secret")),
        "expected redacted HttpFetchError::Cancelled, got {err:?}"
    );
}

#[test]
fn fetch_cancellation_unblocks_stalled_tcp_read_under_200ms() {
    use std::sync::mpsc;
    use std::time::Instant;

    use super::FetchCancellation;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local_addr");
    let url = format!("http://127.0.0.1:{}/stalled", addr.port());

    let (accepted_tx, accepted_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let _ = accepted_tx.send(());
            // Hold the socket open without writing any response bytes until released.
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        }
    });

    let cancellation = FetchCancellation::new();
    let cancel_for_worker = cancellation.clone();
    let fetcher = PureRustHttpFetcher::new()
        .with_allow_loopback_for_tests(true)
        .with_limits(HttpFetchLimits {
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(5),
            ..HttpFetchLimits::default()
        });

    let worker = thread::spawn(move || fetcher.get_cancellable(&url, &cancel_for_worker));

    accepted_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("server should accept connection");
    let cancel_started = Instant::now();
    cancellation.cancel();

    let result = worker.join().expect("fetch worker should not panic");
    let elapsed = cancel_started.elapsed();
    let _ = release_tx.send(());
    let _ = server.join();

    assert!(
        matches!(result, Err(HttpFetchError::Cancelled { .. })),
        "expected HttpFetchError::Cancelled, got {result:?}"
    );
    assert!(
        elapsed < Duration::from_millis(200),
        "cancellation should unblock stalled TCP read in <200ms, took {elapsed:?}"
    );
}

#[test]
fn cancellable_stream_unblocks_stalled_read_via_poll_slice_without_shutdown() {
    use std::io::Read as _;
    use std::net::TcpStream;
    use std::sync::mpsc;
    use std::time::Instant;

    use super::FetchCancellation;
    use super::client::CancellableTcpStream;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local_addr");

    let (accepted_tx, accepted_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        if let Ok((_stream, _)) = listener.accept() {
            let _ = accepted_tx.send(());
            // Hold socket open without writing bytes so client stays blocked in read().
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        }
    });

    let client = TcpStream::connect(addr).expect("connect to loopback listener");
    accepted_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("server should accept connection");

    // Deliberately do NOT call `cancellation.register_stream(&client)` to simulate Windows
    // Winsock where `shutdown(Shutdown::Both)` from another thread does not wake blocked `recv()`.
    let cancellation = FetchCancellation::new();
    let cancel_for_worker = cancellation.clone();
    let worker = thread::spawn(move || {
        let mut wrapped = CancellableTcpStream::new(
            client,
            Some(&cancel_for_worker),
            Duration::from_secs(15),
            Duration::from_secs(5),
        );
        let mut buf = [0u8; 64];
        wrapped.read(&mut buf)
    });

    // Give the worker a moment to enter the blocking `read()` call.
    thread::sleep(Duration::from_millis(20));
    let cancel_started = Instant::now();
    cancellation.cancel();

    let result = worker.join().expect("reader thread should not panic");
    let elapsed = cancel_started.elapsed();
    let _ = release_tx.send(());
    let _ = server.join();

    let err = result.expect_err("poll-slice cancellation must fail stalled read");
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
    assert!(
        elapsed < Duration::from_millis(200),
        "poll-slice cancellation should unblock stalled read in <200ms without shutdown(), took {elapsed:?}"
    );
}

#[test]
fn cancellable_stream_write_all_and_read_exact_abort_immediately_on_cancel() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    use std::time::Instant;

    use super::FetchCancellation;
    use super::client::CancellableTcpStream;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local_addr");
    let client = TcpStream::connect(addr).expect("connect to loopback listener");
    let (_server_stream, _) = listener.accept().expect("accept loopback connection");

    let cancellation = FetchCancellation::new();
    cancellation.cancel();

    let mut wrapped = CancellableTcpStream::new(
        client,
        Some(&cancellation),
        Duration::from_secs(5),
        Duration::from_secs(5),
    );

    let started = Instant::now();
    let write_err = wrapped
        .write_all(b"GET / HTTP/1.1\r\n\r\n")
        .expect_err("write_all on cancelled stream must fail immediately without retrying");
    assert_eq!(write_err.kind(), std::io::ErrorKind::ConnectionAborted);

    let mut buf = [0u8; 16];
    let read_err = wrapped
        .read_exact(&mut buf)
        .expect_err("read_exact on cancelled stream must fail immediately without retrying");
    assert_eq!(read_err.kind(), std::io::ErrorKind::ConnectionAborted);

    assert!(
        started.elapsed() < Duration::from_millis(200),
        "cancelled write_all/read_exact must return immediately, took {:?}",
        started.elapsed()
    );
}

#[test]
fn fetch_cancellation_tracks_and_shuts_down_multiple_concurrent_sockets() {
    use std::io::Read as _;
    use std::net::TcpStream;
    use std::sync::mpsc;
    use std::time::Instant;

    use super::FetchCancellation;
    use super::client::CancellableTcpStream;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local_addr");

    let (accepted_tx, accepted_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let mut held = Vec::new();
        for _ in 0..4 {
            if let Ok((stream, _)) = listener.accept() {
                held.push(stream);
                let _ = accepted_tx.send(());
            }
        }
        let _ = release_rx.recv_timeout(Duration::from_secs(5));
    });

    let cancellation = FetchCancellation::new();
    let mut tokens = Vec::new();
    let mut workers = Vec::new();

    for _ in 0..4 {
        let client = TcpStream::connect(addr).expect("connect to loopback listener");
        accepted_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("server should accept connection");
        let token = cancellation
            .register_stream(&client)
            .expect("stream registration must return monotonic token");
        tokens.push(token);

        let cancel_clone = cancellation.clone();
        workers.push(thread::spawn(move || {
            let mut wrapped = CancellableTcpStream::new(
                client,
                Some(&cancel_clone),
                Duration::from_secs(15),
                Duration::from_secs(5),
            );
            let mut buf = [0u8; 64];
            wrapped.read(&mut buf)
        }));
    }

    // Tokens must be strictly increasing.
    assert!(tokens.windows(2).all(|w| w[0] < w[1]));

    thread::sleep(Duration::from_millis(20));
    let cancel_started = Instant::now();
    cancellation.cancel();

    for handle in workers {
        let err = handle
            .join()
            .expect("worker thread should not panic")
            .expect_err("cancelled socket read must return error");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
    }

    let elapsed = cancel_started.elapsed();
    let _ = release_tx.send(());
    let _ = server.join();
    assert!(
        elapsed < Duration::from_millis(250),
        "cancelling 4 registered sockets must unblock all workers immediately, took {elapsed:?}"
    );
}

#[test]
fn fetch_cancellation_unblocks_stalled_body_read_under_200ms() {
    use std::sync::mpsc;
    use std::time::Instant;

    use super::FetchCancellation;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local_addr");
    let url = format!("http://127.0.0.1:{}/stalled-body", addr.port());

    let (body_started_tx, body_started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\nhello",
            );
            let _ = stream.flush();
            let _ = body_started_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        }
    });

    let cancellation = FetchCancellation::new();
    let cancel_for_worker = cancellation.clone();
    let fetcher = PureRustHttpFetcher::new()
        .with_allow_loopback_for_tests(true)
        .with_limits(HttpFetchLimits {
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(5),
            ..HttpFetchLimits::default()
        });

    let worker = thread::spawn(move || fetcher.get_cancellable(&url, &cancel_for_worker));

    body_started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("server should send partial body");
    let cancel_started = Instant::now();
    cancellation.cancel();

    let result = worker.join().expect("fetch worker should not panic");
    let elapsed = cancel_started.elapsed();
    let _ = release_tx.send(());
    let _ = server.join();

    assert!(
        matches!(result, Err(HttpFetchError::Cancelled { .. })),
        "expected HttpFetchError::Cancelled, got {result:?}"
    );
    assert!(
        elapsed < Duration::from_millis(200),
        "cancellation should unblock stalled body read in <200ms, took {elapsed:?}"
    );
}

#[test]
fn fetch_cancellable_honors_overall_read_timeout_when_not_cancelled() {
    use std::sync::mpsc;
    use std::time::Instant;

    use super::FetchCancellation;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local_addr");
    let url = format!("http://127.0.0.1:{}/timeout", addr.port());

    let (release_tx, release_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        }
    });

    let cancellation = FetchCancellation::new();
    let fetcher = PureRustHttpFetcher::new()
        .with_allow_loopback_for_tests(true)
        .with_limits(HttpFetchLimits {
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_millis(150),
            write_timeout: Duration::from_secs(5),
            ..HttpFetchLimits::default()
        });

    let started = Instant::now();
    let result = fetcher.get_cancellable(&url, &cancellation);
    let elapsed = started.elapsed();
    let _ = release_tx.send(());
    let _ = server.join();

    assert!(
        matches!(result, Err(HttpFetchError::Io { .. })),
        "expected HttpFetchError::Io timeout when not cancelled, got {result:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(100) && elapsed < Duration::from_millis(1500),
        "overall read_timeout (150ms) should be honored without premature slice timeout, took {elapsed:?}"
    );
}

#[test]
fn fetch_cancellable_succeeds_across_multiple_poll_slices() {
    use super::FetchCancellation;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local_addr");
    let url = format!("http://127.0.0.1:{}/delayed-ok", addr.port());

    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            // Delay longer than multiple 25ms poll slices before replying.
            thread::sleep(Duration::from_millis(90));
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = stream.flush();
        }
    });

    let cancellation = FetchCancellation::new();
    let fetcher = PureRustHttpFetcher::new()
        .with_allow_loopback_for_tests(true)
        .with_limits(HttpFetchLimits {
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(2),
            write_timeout: Duration::from_secs(5),
            ..HttpFetchLimits::default()
        });

    let response = fetcher
        .get_cancellable(&url, &cancellation)
        .expect("delayed response within read_timeout must succeed across poll slices");
    let _ = server.join();

    assert_eq!(response.metadata.status_code, 200);
    assert_eq!(response.body, b"ok");
}

#[test]
fn fetch_remote_document_cancellable_skips_robots_txt_when_cancelled_after_document() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{FetchCancellation, HttpResponse, HttpResponseMetadata};

    struct CancelAfterDocFetcher {
        cancellation: FetchCancellation,
        robots_calls: AtomicUsize,
    }

    impl HttpFetcher for CancelAfterDocFetcher {
        fn fetch(&self, _request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            unreachable!("fetch_cancellable should be called")
        }

        fn fetch_cancellable(
            &self,
            request: &HttpRequest,
            cancellation: &FetchCancellation,
        ) -> Result<HttpResponse, HttpFetchError> {
            if request.url.ends_with("/robots.txt") {
                self.robots_calls.fetch_add(1, Ordering::SeqCst);
                return Err(HttpFetchError::Cancelled {
                    redacted_url: redact_url_for_error(&request.url),
                });
            }
            assert!(!cancellation.is_cancelled());
            // Cancel right as the main document finishes so robots.txt must never run.
            self.cancellation.cancel();
            Ok(HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    request.url.clone(),
                    200,
                    BTreeMap::from([(
                        "content-type".to_owned(),
                        "text/html; charset=utf-8".to_owned(),
                    )]),
                ),
                body: b"<html><head><title>Doc</title></head><body>Hi</body></html>".to_vec(),
            })
        }
    }

    let cancellation = FetchCancellation::new();
    let fetcher = CancelAfterDocFetcher {
        cancellation: cancellation.clone(),
        robots_calls: AtomicUsize::new(0),
    };
    let policy = EngineNavigationPolicy::default();
    let err = PureRustWebEngine::fetch_remote_document_cancellable(
        &fetcher,
        &policy,
        "https://example.com/page",
        &cancellation,
    )
    .expect_err("cancelled fetch must not succeed");
    assert!(err.to_string().contains("cancelled"));
    assert_eq!(
        fetcher.robots_calls.load(Ordering::SeqCst),
        0,
        "robots.txt must not be fetched after cancellation"
    );
}

#[cfg(feature = "net")]
#[test]
fn pure_rust_http_fetcher_caches_tls_client_config_and_invalidates_on_override() {
    use std::sync::Arc;

    use super::{build_pure_rust_tls_config, default_pure_rust_crypto_provider};

    let fetcher = PureRustHttpFetcher::new();
    let cfg1 = fetcher.tls_client_config().expect("initial TLS config");
    let cfg2 = fetcher.tls_client_config().expect("cached TLS config");
    assert!(
        Arc::ptr_eq(&cfg1, &cfg2),
        "repeated tls_client_config() calls must reuse the same cached Arc<ClientConfig>"
    );

    // Concurrent calls across redirect hops or tabs must also observe the exact same Arc pointer.
    let shared = Arc::new(fetcher);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let shared = Arc::clone(&shared);
                scope.spawn(move || shared.tls_client_config().expect("concurrent TLS config"))
            })
            .collect();
        for handle in handles {
            let cfg = handle.join().expect("thread should not panic");
            assert!(Arc::ptr_eq(&cfg1, &cfg));
        }
    });

    // Reconfiguring the crypto provider must invalidate the cached Arc<ClientConfig>.
    let rebuilt_fetcher =
        PureRustHttpFetcher::new().with_tls_crypto_provider(default_pure_rust_crypto_provider());
    let cfg3 = rebuilt_fetcher
        .tls_client_config()
        .expect("rebuilt TLS config");
    let cfg4 = rebuilt_fetcher
        .tls_client_config()
        .expect("cached rebuilt TLS config");
    assert!(!Arc::ptr_eq(&cfg1, &cfg3));
    assert!(Arc::ptr_eq(&cfg3, &cfg4));

    // Injecting an explicit ClientConfig override must also take precedence and return ptr_eq.
    let custom =
        build_pure_rust_tls_config(default_pure_rust_crypto_provider()).expect("custom TLS config");
    let overridden = PureRustHttpFetcher::new().with_tls_client_config(Arc::clone(&custom));
    let got = overridden
        .tls_client_config()
        .expect("overridden TLS config");
    assert!(Arc::ptr_eq(&custom, &got));
}

#[test]
fn codec_write_request_chunked_and_identity_decode_avoid_extra_body_copies() {
    use std::borrow::Cow;
    use std::io::Cursor;

    use super::codec::{decode_content_encoding_cow, read_http1_response, write_http1_request};
    use super::url_util::ParsedHttpUrl;
    use super::{DEFAULT_USER_AGENT, HttpMethod};

    // 1. write_http1_request writes headers + body without mutating/copying body slice.
    let parsed = ParsedHttpUrl::parse("http://example.org/upload").expect("valid URL");
    let mut wire = Vec::new();
    let payload = b"zero-copy-request-payload";
    write_http1_request(
        &mut wire,
        HttpMethod::Post,
        &parsed,
        DEFAULT_USER_AGENT,
        &BTreeMap::new(),
        Some(payload),
        1024,
    )
    .expect("write_http1_request should succeed");
    let wire_str = String::from_utf8(wire).expect("valid UTF-8 request");
    assert!(wire_str.starts_with("POST /upload HTTP/1.1\r\n"));
    assert!(wire_str.contains("Content-Length: 25\r\n"));
    assert!(wire_str.ends_with("\r\n\r\nzero-copy-request-payload"));

    // 2. decode_content_encoding_cow borrows input without allocating for `identity`.
    let raw = b"plain-identity-body";
    let decoded = decode_content_encoding_cow(raw, "identity", "http://example.org/id", 1024)
        .expect("identity decode should succeed");
    assert!(
        matches!(decoded, Cow::Borrowed(slice) if std::ptr::eq(slice.as_ptr(), raw.as_ptr())),
        "identity decoding must borrow without copying"
    );

    // 3. read_http1_response decodes chunked + identity response cleanly.
    let raw_response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: identity\r\n\r\n5\r\nHello\r\n7\r\n, world\r\n0\r\n\r\n";
    let (head, body) = read_http1_response(
        Cursor::new(&raw_response[..]),
        HttpMethod::Get,
        "http://example.org/chunked",
        &HttpFetchLimits::default(),
    )
    .expect("chunked identity response should parse");
    assert_eq!(head.status_code, 200);
    assert_eq!(body, b"Hello, world");
}

#[test]
fn content_encoding_layer_cap_allows_valid_chains_and_rejects_excessive_layers() {
    use std::borrow::Cow;
    use std::io::Cursor;

    use super::HttpMethod;
    use super::codec::{
        MAX_CONTENT_ENCODING_LAYERS, decode_content_encoding_cow, read_http1_response,
    };

    let payload = b"Pure-Rust chained Content-Encoding regression payload";

    // Empty and single `identity` headers keep zero-allocation borrowing.
    for header in ["", "   ", "identity", "  IDENTITY  "] {
        let decoded = decode_content_encoding_cow(payload, header, "http://example.org/id", 4096)
            .expect("empty or single identity header must succeed");
        assert!(
            matches!(decoded, Cow::Borrowed(slice) if std::ptr::eq(slice.as_ptr(), payload.as_ptr())),
            "header {header:?} must borrow input without copying"
        );
    }

    // Single-layer gzip succeeds.
    let gz1 = gzip_compress(payload);
    let dec1 = decode_content_encoding_cow(&gz1, "gzip", "http://example.org/1", 4096)
        .expect("single-layer gzip must succeed");
    assert_eq!(dec1.as_ref(), payload);

    // Two-layer gzip succeeds.
    let gz2 = gzip_compress(&gz1);
    let dec2 = decode_content_encoding_cow(&gz2, "gzip, gzip", "http://example.org/2", 4096)
        .expect("two-layer gzip must succeed");
    assert_eq!(dec2.as_ref(), payload);

    // Exactly MAX_CONTENT_ENCODING_LAYERS (4) succeeds.
    let mut gz_max = payload.to_vec();
    for _ in 0..MAX_CONTENT_ENCODING_LAYERS {
        gz_max = gzip_compress(&gz_max);
    }
    let max_header = ["gzip"; MAX_CONTENT_ENCODING_LAYERS].join(", ");
    let dec_max = decode_content_encoding_cow(&gz_max, &max_header, "http://example.org/max", 4096)
        .expect("MAX_CONTENT_ENCODING_LAYERS gzip chain must succeed");
    assert_eq!(dec_max.as_ref(), payload);

    // Over-limit gzip chain (MAX_CONTENT_ENCODING_LAYERS + 1) is rejected before decompression.
    let over_limit_header = ["gzip"; MAX_CONTENT_ENCODING_LAYERS + 1].join(", ");
    let err_5 = decode_content_encoding_cow(
        b"not-even-gzip",
        &over_limit_header,
        "http://example.org/over5",
        4096,
    )
    .expect_err("5-layer gzip chain must be rejected");
    assert!(
        matches!(err_5, HttpFetchError::DecompressionError { ref reason, .. } if reason.contains("exceeding maximum")),
        "expected DecompressionError for 5-layer chain, got {err_5:?}"
    );

    // 100-layer stacked gzip chain (Red-Team PoC) is rejected end-to-end in HTTP/1.1 codec.
    let mut gz100 = payload.to_vec();
    for _ in 0..100 {
        gz100 = gzip_compress(&gz100);
    }
    let header_100 = ["gzip"; 100].join(", ");
    let mut raw_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: {header_100}\r\nContent-Length: {}\r\n\r\n",
        gz100.len()
    )
    .into_bytes();
    raw_resp.extend_from_slice(&gz100);
    let err_100 = read_http1_response(
        Cursor::new(&raw_resp[..]),
        HttpMethod::Get,
        "http://example.org/over100",
        &HttpFetchLimits::default(),
    )
    .expect_err("100-layer gzip chain must be rejected");
    assert!(
        matches!(err_100, HttpFetchError::DecompressionError { .. }),
        "expected DecompressionError for 100-layer chain, got {err_100:?}"
    );

    // Repeated `identity` tokens count toward MAX_CONTENT_ENCODING_LAYERS.
    let padded_identity = ["identity"; MAX_CONTENT_ENCODING_LAYERS + 1].join(", ");
    let err_id =
        decode_content_encoding_cow(payload, &padded_identity, "http://example.org/id-pad", 4096)
            .expect_err("repeated identity tokens exceeding layer cap must be rejected");
    assert!(
        matches!(err_id, HttpFetchError::DecompressionError { .. }),
        "expected DecompressionError for identity padding, got {err_id:?}"
    );

    let padded_gzip = format!(
        "gzip, {}",
        ["identity"; MAX_CONTENT_ENCODING_LAYERS].join(", ")
    );
    let err_pad_gzip =
        decode_content_encoding_cow(&gz1, &padded_gzip, "http://example.org/gzip-id-pad", 4096)
            .expect_err("gzip padded with repeated identity tokens exceeding cap must be rejected");
    assert!(
        matches!(err_pad_gzip, HttpFetchError::DecompressionError { .. }),
        "expected DecompressionError for gzip + identity padding, got {err_pad_gzip:?}"
    );
}

#[test]
fn content_encoding_cumulative_byte_budget_rejects_multi_layer_expansion() {
    use super::codec::decode_content_encoding_cow;

    // Build a deterministic incompressible 450-byte payload so each gzip wrapper stays near ~470B
    // (individually <= max_body_bytes = 512), while 3 stacked layers exceed the 2x cumulative
    // decoded byte budget (1024 bytes).
    let mut payload = Vec::with_capacity(450);
    let mut state: u32 = 0x1234_5678;
    for _ in 0..450 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        payload.push((state >> 24) as u8);
    }

    let gz1 = gzip_compress(&payload);
    let gz2 = gzip_compress(&gz1);
    let gz3 = gzip_compress(&gz2);
    assert!(gz1.len() <= 512 && gz2.len() <= 512);

    // 2 layers decode to gz1.len() + payload.len() (~920B <= 1024B): allowed.
    let ok2 = decode_content_encoding_cow(&gz2, "gzip, gzip", "http://example.org/2l", 512)
        .expect("2-layer chain within cumulative budget should succeed");
    assert_eq!(ok2.as_ref(), payload.as_slice());

    // 3 layers decode to gz2.len() + gz1.len() + payload.len() (~1400B > 1024B): rejected.
    let err3 = decode_content_encoding_cow(&gz3, "gzip, gzip, gzip", "http://example.org/3l", 512)
        .expect_err("3-layer chain exceeding cumulative byte budget must be rejected");
    assert!(
        matches!(
            err3,
            HttpFetchError::ResponseTooLarge {
                limit_bytes: 1024,
                ..
            }
        ),
        "expected ResponseTooLarge with cumulative limit 1024, got {err3:?}"
    );
}

#[test]
fn robots_txt_cache_hits_on_consecutive_fetch_and_load_url_and_expires_after_ttl() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::HttpResponse;
    use super::HttpResponseMetadata;

    struct CountingRobotsFetcher {
        robots_status: u16,
        robots_body: String,
        robots_hits: Arc<AtomicUsize>,
        doc_hits: Arc<AtomicUsize>,
    }

    impl HttpFetcher for CountingRobotsFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            if request.url.ends_with("/robots.txt") {
                self.robots_hits.fetch_add(1, Ordering::SeqCst);
                let mut headers = BTreeMap::new();
                headers.insert("content-type".to_owned(), "text/plain".to_owned());
                return Ok(HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        request.url.clone(),
                        self.robots_status,
                        headers,
                    ),
                    body: self.robots_body.as_bytes().to_vec(),
                });
            }
            self.doc_hits.fetch_add(1, Ordering::SeqCst);
            let mut headers = BTreeMap::new();
            headers.insert(
                "content-type".to_owned(),
                "text/html; charset=utf-8".to_owned(),
            );
            Ok(HttpResponse {
                metadata: HttpResponseMetadata::from_headers(request.url.clone(), 200, headers),
                body: b"<html><head><title>Cached</title></head><body><p>ok</p></body></html>"
                    .to_vec(),
            })
        }
    }

    // 1. Positive 200 caching + TTL expiration.
    let robots_hits = Arc::new(AtomicUsize::new(0));
    let doc_hits = Arc::new(AtomicUsize::new(0));
    let fetcher = CountingRobotsFetcher {
        robots_status: 200,
        robots_body: "User-agent: *\nDisallow: /private\n".to_owned(),
        robots_hits: Arc::clone(&robots_hits),
        doc_hits: Arc::clone(&doc_hits),
    };
    let mut engine = PureRustWebEngine::new()
        .with_http_fetcher(Box::new(fetcher))
        .with_robots_txt_cache_config(Duration::from_millis(60), Duration::from_millis(20), 4);

    let meta1 = engine
        .fetch_and_load_url("https://robots-pos-test.example/a")
        .expect("first fetch should succeed");
    let meta2 = engine
        .fetch_and_load_url("https://robots-pos-test.example/b")
        .expect("second fetch should succeed");
    assert_eq!(doc_hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        robots_hits.load(Ordering::SeqCst),
        1,
        "second same-origin navigation must reuse cached robots.txt"
    );
    assert_eq!(meta1.robots_txt, meta2.robots_txt);
    assert_eq!(
        meta1.robots_txt.as_deref(),
        Some("User-agent: *\nDisallow: /private\n")
    );

    thread::sleep(Duration::from_millis(75));
    let meta3 = engine
        .fetch_and_load_url("https://robots-pos-test.example/c")
        .expect("third fetch after TTL expiry should succeed");
    assert_eq!(
        robots_hits.load(Ordering::SeqCst),
        2,
        "expired robots.txt cache entry must trigger a fresh fetch"
    );
    assert_eq!(meta3.robots_txt, meta1.robots_txt);

    // 2. Negative 404 caching with shorter negative TTL.
    let neg_robots_hits = Arc::new(AtomicUsize::new(0));
    let neg_doc_hits = Arc::new(AtomicUsize::new(0));
    let neg_fetcher = CountingRobotsFetcher {
        robots_status: 404,
        robots_body: "Not Found".to_owned(),
        robots_hits: Arc::clone(&neg_robots_hits),
        doc_hits: Arc::clone(&neg_doc_hits),
    };
    let mut neg_engine = PureRustWebEngine::new()
        .with_http_fetcher(Box::new(neg_fetcher))
        .with_robots_txt_cache_config(Duration::from_secs(60), Duration::from_millis(40), 4);

    let n1 = neg_engine
        .fetch_and_load_url("https://robots-neg-test.example/a")
        .expect("first negative robots fetch should succeed");
    let n2 = neg_engine
        .fetch_and_load_url("https://robots-neg-test.example/b")
        .expect("second negative robots fetch should hit negative cache");
    assert_eq!(n1.robots_txt, None);
    assert_eq!(n2.robots_txt, None);
    assert_eq!(
        neg_robots_hits.load(Ordering::SeqCst),
        1,
        "404 robots.txt outcome must be negatively cached"
    );

    thread::sleep(Duration::from_millis(55));
    let _ = neg_engine
        .fetch_and_load_url("https://robots-neg-test.example/c")
        .expect("fetch after negative TTL expiry should succeed");
    assert_eq!(
        neg_robots_hits.load(Ordering::SeqCst),
        2,
        "expired negative robots.txt entry must trigger a fresh fetch"
    );
}

#[test]
fn robots_txt_cache_hits_on_fetch_remote_document_cancellable_and_never_caches_cancelled() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::{FetchCancellation, HttpResponse, HttpResponseMetadata};

    struct CancelOnceRobotsFetcher {
        cancel_first_robots: AtomicBool,
        robots_hits: Arc<AtomicUsize>,
    }

    impl HttpFetcher for CancelOnceRobotsFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            self.fetch_cancellable(request, &FetchCancellation::new())
        }

        fn fetch_cancellable(
            &self,
            request: &HttpRequest,
            cancellation: &FetchCancellation,
        ) -> Result<HttpResponse, HttpFetchError> {
            if request.url.ends_with("/robots.txt") {
                self.robots_hits.fetch_add(1, Ordering::SeqCst);
                if self.cancel_first_robots.swap(false, Ordering::SeqCst) {
                    cancellation.cancel();
                    return Err(HttpFetchError::Cancelled {
                        redacted_url: redact_url_for_error(&request.url),
                    });
                }
                let mut headers = BTreeMap::new();
                headers.insert("content-type".to_owned(), "text/plain".to_owned());
                return Ok(HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(request.url.clone(), 200, headers),
                    body: b"User-agent: *\nAllow: /\n".to_vec(),
                });
            }
            let mut headers = BTreeMap::new();
            headers.insert(
                "content-type".to_owned(),
                "text/html; charset=utf-8".to_owned(),
            );
            Ok(HttpResponse {
                metadata: HttpResponseMetadata::from_headers(request.url.clone(), 200, headers),
                body: b"<html><head><title>Static</title></head><body>ok</body></html>".to_vec(),
            })
        }
    }

    let robots_hits = Arc::new(AtomicUsize::new(0));
    let fetcher = CancelOnceRobotsFetcher {
        cancel_first_robots: AtomicBool::new(true),
        robots_hits: Arc::clone(&robots_hits),
    };
    let policy = EngineNavigationPolicy::default();

    // First call cancels during robots.txt: must fail and MUST NOT populate cache.
    let cancel1 = FetchCancellation::new();
    let err = PureRustWebEngine::fetch_remote_document_cancellable(
        &fetcher,
        &policy,
        "https://robots-cancellable-unique.example/page1",
        &cancel1,
    )
    .expect_err("cancelled robots.txt lookup must abort navigation");
    assert!(err.to_string().contains("cancelled"));
    assert_eq!(robots_hits.load(Ordering::SeqCst), 1);

    // Second call to the same origin must fetch robots.txt fresh (since cancel was never cached).
    let cancel2 = FetchCancellation::new();
    let (_, meta2) = PureRustWebEngine::fetch_remote_document_cancellable(
        &fetcher,
        &policy,
        "https://robots-cancellable-unique.example/page2",
        &cancel2,
    )
    .expect("uncancelled fetch should succeed");
    assert_eq!(robots_hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        meta2.robots_txt.as_deref(),
        Some("User-agent: *\nAllow: /\n")
    );

    // Third call to the same origin must hit the shared robots.txt cache without another fetch.
    let cancel3 = FetchCancellation::new();
    let (_, meta3) = PureRustWebEngine::fetch_remote_document_cancellable(
        &fetcher,
        &policy,
        "https://robots-cancellable-unique.example/page3",
        &cancel3,
    )
    .expect("cached fetch should succeed");
    assert_eq!(
        robots_hits.load(Ordering::SeqCst),
        2,
        "consecutive fetch_remote_document_cancellable calls must reuse cached robots.txt"
    );
    assert_eq!(meta3.robots_txt, meta2.robots_txt);
}

#[test]
fn http1_keep_alive_pool_reuses_single_tcp_connection_and_defaults_keep_alive_header() {
    use std::io::{BufRead, BufReader};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::codec::write_http1_request;
    use super::url_util::ParsedHttpUrl;
    use super::{DEFAULT_USER_AGENT, HttpMethod};

    // 1. Verify write_http1_request defaults to `Connection: keep-alive` when omitted, and
    //    honors explicit `Connection: close`.
    let parsed = ParsedHttpUrl::parse("http://example.org/keepalive").expect("valid URL");
    let mut wire_default = Vec::new();
    write_http1_request(
        &mut wire_default,
        HttpMethod::Get,
        &parsed,
        DEFAULT_USER_AGENT,
        &BTreeMap::new(),
        None,
        1024,
    )
    .expect("default request should serialize");
    let wire_default_str = String::from_utf8(wire_default).expect("utf8");
    assert!(
        wire_default_str.contains("Connection: keep-alive\r\n"),
        "expected default Connection: keep-alive header, got:\n{wire_default_str}"
    );

    let mut close_headers = BTreeMap::new();
    close_headers.insert("Connection".to_owned(), "close".to_owned());
    let mut wire_close = Vec::new();
    write_http1_request(
        &mut wire_close,
        HttpMethod::Get,
        &parsed,
        DEFAULT_USER_AGENT,
        &close_headers,
        None,
        1024,
    )
    .expect("explicit close request should serialize");
    let wire_close_str = String::from_utf8(wire_close).expect("utf8");
    assert!(wire_close_str.contains("Connection: close\r\n"));
    assert!(!wire_close_str.contains("Connection: keep-alive\r\n"));

    // 2. Persistent keep-alive HTTP/1.1 loopback server: 3 sequential GETs reuse 1 TCP socket.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind keep-alive listener");
    let addr = listener.local_addr().expect("local_addr");
    let accepts = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let requests_srv = Arc::clone(&requests);

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept single keep-alive socket");
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let mut writer = stream.try_clone().expect("clone stream");
        let mut reader = BufReader::new(stream);

        for idx in 0..3 {
            let mut saw_keep_alive = false;
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).expect("read request line");
                assert!(n > 0, "unexpected EOF on request {idx}");
                if line.to_ascii_lowercase().starts_with("connection:")
                    && line.to_ascii_lowercase().contains("keep-alive")
                {
                    saw_keep_alive = true;
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            assert!(
                saw_keep_alive,
                "client must advertise Connection: keep-alive"
            );
            requests_srv.fetch_add(1, Ordering::SeqCst);
            let resp = match idx {
                0 => b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst".to_vec(),
                1 => {
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nsecond\r\n0\r\n\r\n"
                        .to_vec()
                }
                _ => b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(),
            };
            writer.write_all(&resp).expect("write response");
            writer.flush().expect("flush response");
        }
    });

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let base = format!("http://127.0.0.1:{}", addr.port());

    let r1 = fetcher.get(&format!("{base}/one")).expect("req 1");
    assert_eq!(r1.body_text_lossy(), "first");
    assert_eq!(fetcher.pooled_connection_count(), 1);

    let r2 = fetcher.get(&format!("{base}/two")).expect("req 2");
    assert_eq!(r2.body_text_lossy(), "second");
    assert_eq!(fetcher.pooled_connection_count(), 1);

    let r3 = fetcher.get(&format!("{base}/three")).expect("req 3");
    assert_eq!(r3.metadata.status_code, 204);
    assert!(r3.body.is_empty());
    assert_eq!(fetcher.pooled_connection_count(), 1);

    server.join().expect("server thread finished");
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "all 3 sequential same-origin requests must reuse a single TCP connection"
    );
    assert_eq!(requests.load(Ordering::SeqCst), 3);
}

#[test]
fn http1_keep_alive_pool_retries_stale_socket_for_get_and_head_but_not_post_put_delete() {
    use std::io::{BufRead, BufReader};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::HttpMethod;

    // Helper: server accepts conn 1, serves GET /prime (keep-alive), waits for the 2nd request on
    // conn 1 and drops conn 1 without responding (simulating a mid-flight idle-timeout close).
    // If `expect_retry` is true, it also accepts conn 2 and serves 200 OK.
    fn run_stale_socket_case(method: HttpMethod, expect_retry: bool) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let addr = listener.local_addr().expect("local_addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);

        let server = thread::spawn(move || {
            // Connection 1: serve prime GET, then accept 2nd request bytes and drop socket.
            let (stream1, _) = listener.accept().expect("accept conn 1");
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let _ = stream1.set_read_timeout(Some(Duration::from_secs(2)));
            let mut writer1 = stream1.try_clone().expect("clone stream1");
            let mut reader1 = BufReader::new(stream1);
            loop {
                let mut line = String::new();
                let n = reader1.read_line(&mut line).expect("read prime");
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            writer1
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nprime")
                .expect("write prime");
            writer1.flush().expect("flush prime");

            // Read the start of the 2nd request on conn 1, then drop conn 1 with zero response bytes.
            let mut line2 = String::new();
            let _ = reader1.read_line(&mut line2);
            drop(writer1);
            drop(reader1);

            if expect_retry {
                let (stream2, _) = listener.accept().expect("accept retry conn 2");
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let _ = stream2.set_read_timeout(Some(Duration::from_secs(2)));
                let mut writer2 = stream2.try_clone().expect("clone stream2");
                let mut reader2 = BufReader::new(stream2);
                loop {
                    let mut line = String::new();
                    let n = reader2.read_line(&mut line).expect("read retry req");
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                let resp = if method == HttpMethod::Head {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n".to_vec()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nretried"
                        .to_vec()
                };
                writer2.write_all(&resp).expect("write retry resp");
                writer2.flush().expect("flush retry resp");
            }
        });

        let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
        let base = format!("http://127.0.0.1:{}", addr.port());

        let prime = fetcher.get(&format!("{base}/prime")).expect("prime GET");
        assert_eq!(prime.body_text_lossy(), "prime");
        assert_eq!(fetcher.pooled_connection_count(), 1);

        let req = match method {
            HttpMethod::Get => HttpRequest::get(format!("{base}/target")),
            HttpMethod::Head => HttpRequest::head(format!("{base}/target")),
            HttpMethod::Post => HttpRequest::post(format!("{base}/target"), "text/plain", b"x"),
            HttpMethod::Put => HttpRequest::put(format!("{base}/target"), "text/plain", b"x"),
            HttpMethod::Delete => HttpRequest::delete(format!("{base}/target")),
        };

        let result = fetcher.fetch(&req);
        server.join().expect("server thread finished");

        if expect_retry {
            let resp =
                result.expect("idempotent GET/HEAD must retry transparently on stale socket");
            assert_eq!(resp.metadata.status_code, 200);
            assert_eq!(accepts.load(Ordering::SeqCst), 2);
        } else {
            assert!(
                result.is_err(),
                "non-idempotent {method:?} must NOT blindly retry after write on broken pooled socket"
            );
            assert_eq!(accepts.load(Ordering::SeqCst), 1);
        }
    }

    run_stale_socket_case(HttpMethod::Get, true);
    run_stale_socket_case(HttpMethod::Head, true);
    run_stale_socket_case(HttpMethod::Post, false);
    run_stale_socket_case(HttpMethod::Put, false);
    run_stale_socket_case(HttpMethod::Delete, false);
}

#[test]
fn http1_keep_alive_codec_reuse_rules_and_pool_idle_expiry() {
    use std::io::Cursor;

    use super::HttpMethod;
    use super::codec::read_http1_response_with_stream;

    let limits = HttpFetchLimits::default();
    let url = "http://example.org/reuse";

    // Reusable cases: HTTP/1.1 + explicit framing + no close + no trailing bytes.
    let cl_ok = read_http1_response_with_stream(
        Cursor::new(&b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"[..]),
        HttpMethod::Get,
        url,
        &limits,
        false,
    )
    .expect("CL response");
    assert!(cl_ok.reusable);

    let chunked_ok = read_http1_response_with_stream(
        Cursor::new(
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"[..],
        ),
        HttpMethod::Get,
        url,
        &limits,
        false,
    )
    .expect("chunked response");
    assert!(chunked_ok.reusable);

    let head_ok = read_http1_response_with_stream(
        Cursor::new(&b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n"[..]),
        HttpMethod::Head,
        url,
        &limits,
        false,
    )
    .expect("HEAD response");
    assert!(head_ok.reusable);

    // Non-reusable cases:
    let req_close = read_http1_response_with_stream(
        Cursor::new(&b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"[..]),
        HttpMethod::Get,
        url,
        &limits,
        true,
    )
    .expect("request close");
    assert!(!req_close.reusable);

    let resp_close = read_http1_response_with_stream(
        Cursor::new(&b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"[..]),
        HttpMethod::Get,
        url,
        &limits,
        false,
    )
    .expect("response close");
    assert!(!resp_close.reusable);

    let http10 = read_http1_response_with_stream(
        Cursor::new(&b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok"[..]),
        HttpMethod::Get,
        url,
        &limits,
        false,
    )
    .expect("HTTP/1.0 response");
    assert!(!http10.reusable);

    let eof_body = read_http1_response_with_stream(
        Cursor::new(&b"HTTP/1.1 200 OK\r\n\r\neof-delimited"[..]),
        HttpMethod::Get,
        url,
        &limits,
        false,
    )
    .expect("EOF response");
    assert!(!eof_body.reusable);

    let switching_101 = read_http1_response_with_stream(
        Cursor::new(&b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"[..]),
        HttpMethod::Get,
        url,
        &limits,
        false,
    )
    .expect("101 response");
    assert!(!switching_101.reusable);

    let trailing_bytes = read_http1_response_with_stream(
        Cursor::new(&b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA"[..]),
        HttpMethod::Get,
        url,
        &limits,
        false,
    )
    .expect("trailing bytes response");
    assert!(!trailing_bytes.reusable);

    // Pool idle expiration: socket expires after short idle timeout.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind idle expiry listener");
    let addr = listener.local_addr().expect("local_addr");
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut req_buf = [0u8; 1024];
        let _ = stream.read(&mut req_buf);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let _ = stream.flush();
        let _ = done_rx.recv_timeout(Duration::from_secs(2));
    });
    let fetcher = PureRustHttpFetcher::new()
        .with_allow_loopback_for_tests(true)
        .with_connection_pool_config(2, 4, Duration::from_millis(30));
    let _ = fetcher
        .get(&format!("http://127.0.0.1:{}/a", addr.port()))
        .expect("req");
    assert_eq!(fetcher.pooled_connection_count(), 1);
    thread::sleep(Duration::from_millis(45));
    assert_eq!(fetcher.pooled_connection_count(), 0);
    let _ = done_tx.send(());
    handle.join().expect("server thread");
}

#[test]
fn http1_keep_alive_pool_rejects_ssrf_before_checkout_and_cleans_up_on_cancellation() {
    use std::io::{BufRead, BufReader};
    use std::sync::mpsc;

    use super::FetchCancellation;

    // 1. Prime pool on loopback, then verify SSRF-blocked target is rejected BEFORE pool checkout
    //    and leaves the pooled entry untouched.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let addr = listener.local_addr().expect("local_addr");
    let (second_req_tx, second_req_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept keep-alive socket");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let mut writer = stream.try_clone().expect("clone stream");
        let mut reader = BufReader::new(stream);

        // Request 1: respond immediately with keep-alive.
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).expect("read req 1");
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
        }
        writer
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .expect("write resp 1");
        writer.flush().expect("flush resp 1");

        // Request 2 (reused socket): read headers, signal test thread, then hold until released.
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap_or(0);
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
        }
        let _ = second_req_tx.send(());
        let _ = release_rx.recv_timeout(Duration::from_secs(3));
    });

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let base = format!("http://127.0.0.1:{}", addr.port());

    let r1 = fetcher.get(&format!("{base}/prime")).expect("prime GET");
    assert_eq!(r1.body_text_lossy(), "ok");
    assert_eq!(fetcher.pooled_connection_count(), 1);

    // SSRF-blocked target must fail closed BEFORE any pool checkout or socket open.
    let ssrf_err = fetcher
        .get("http://169.254.169.254/latest/meta-data/")
        .expect_err("metadata IP must be blocked by SSRF policy");
    assert!(matches!(ssrf_err, HttpFetchError::SsrfBlocked { .. }));
    assert_eq!(fetcher.pooled_connection_count(), 1);

    // Strict default policy (loopback disabled) must also block loopback before checkout.
    let strict_fetcher = PureRustHttpFetcher::new();
    let strict_err = strict_fetcher
        .get(&format!("{base}/prime"))
        .expect_err("loopback must be blocked by default SSRF policy");
    assert!(matches!(strict_err, HttpFetchError::SsrfBlocked { .. }));

    // 2. Cancelling an in-flight request on the reused pooled socket must abort with Cancelled
    //    and NEVER return the cancelled socket to the pool.
    let cancel = FetchCancellation::new();
    let cancel_trigger = cancel.clone();
    let canceller = thread::spawn(move || {
        let _ = second_req_rx.recv_timeout(Duration::from_secs(2));
        cancel_trigger.cancel();
    });

    let cancel_err = fetcher
        .get_cancellable(&format!("{base}/hang"), &cancel)
        .expect_err("cancelled in-flight pooled request must abort");
    assert!(
        matches!(cancel_err, HttpFetchError::Cancelled { .. }),
        "expected HttpFetchError::Cancelled, got {cancel_err:?}"
    );
    assert_eq!(
        fetcher.pooled_connection_count(),
        0,
        "cancelled socket must be closed and never returned to the pool"
    );

    let _ = release_tx.send(());
    canceller.join().expect("canceller thread");
    server.join().expect("server thread");
}

#[test]
fn blanket_arc_and_box_http_fetcher_forward_midflight_cancellation() {
    use std::sync::{Arc, mpsc};
    use std::thread;

    use super::{FetchCancellation, HttpResponse, HttpResponseMetadata};

    struct MidFlightCancelFetcher {
        entered_tx: std::sync::Mutex<Option<mpsc::Sender<()>>>,
    }

    impl MidFlightCancelFetcher {
        fn new() -> (Self, mpsc::Receiver<()>) {
            let (tx, rx) = mpsc::channel();
            (
                Self {
                    entered_tx: std::sync::Mutex::new(Some(tx)),
                },
                rx,
            )
        }
    }

    impl HttpFetcher for MidFlightCancelFetcher {
        fn fetch(&self, _request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            panic!("blanket Arc/Box HttpFetcher must forward fetch_cancellable, not fetch");
        }

        fn fetch_cancellable(
            &self,
            request: &HttpRequest,
            cancellation: &FetchCancellation,
        ) -> Result<HttpResponse, HttpFetchError> {
            if let Some(tx) = self.entered_tx.lock().expect("lock entered_tx").take() {
                let _ = tx.send(());
            }
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !cancellation.is_cancelled() {
                if std::time::Instant::now() >= deadline {
                    return Ok(HttpResponse {
                        metadata: HttpResponseMetadata::from_headers(
                            request.url.clone(),
                            200,
                            BTreeMap::new(),
                        ),
                        body: b"<html><body>timed out waiting for cancel</body></html>".to_vec(),
                    });
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(HttpFetchError::Cancelled {
                redacted_url: redact_url_for_error(&request.url),
            })
        }
    }

    // 1. Arc<dyn HttpFetcher>
    let (inner_arc, entered_rx) = MidFlightCancelFetcher::new();
    let arc_fetcher: Arc<dyn HttpFetcher> = Arc::new(inner_arc);
    let cancel = FetchCancellation::new();
    let cancel_trigger = cancel.clone();
    let canceller = thread::spawn(move || {
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Arc fetch_cancellable entered");
        cancel_trigger.cancel();
    });
    let err = arc_fetcher
        .fetch_cancellable(&HttpRequest::get("https://example.com/arc"), &cancel)
        .expect_err("mid-flight cancel through Arc<dyn HttpFetcher> must abort");
    assert!(
        matches!(err, HttpFetchError::Cancelled { .. }),
        "expected Cancelled through Arc<dyn HttpFetcher>, got {err:?}"
    );
    canceller.join().expect("canceller thread");

    // 2. Box<dyn HttpFetcher>
    let (inner_box, entered_rx) = MidFlightCancelFetcher::new();
    let box_fetcher: Box<dyn HttpFetcher> = Box::new(inner_box);
    let cancel = FetchCancellation::new();
    let cancel_trigger = cancel.clone();
    let canceller = thread::spawn(move || {
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Box fetch_cancellable entered");
        cancel_trigger.cancel();
    });
    let err = box_fetcher
        .fetch_cancellable(&HttpRequest::get("https://example.com/box"), &cancel)
        .expect_err("mid-flight cancel through Box<dyn HttpFetcher> must abort");
    assert!(
        matches!(err, HttpFetchError::Cancelled { .. }),
        "expected Cancelled through Box<dyn HttpFetcher>, got {err:?}"
    );
    canceller.join().expect("canceller thread");

    // 3. Box<dyn HttpFetcher> wrapping Arc<dyn HttpFetcher> through PureRustWebEngine
    let (inner_nested, entered_rx) = MidFlightCancelFetcher::new();
    let shared_fetcher: Arc<dyn HttpFetcher> = Arc::new(inner_nested);
    let boxed_arc: Box<dyn HttpFetcher> = Box::new(Arc::clone(&shared_fetcher));
    let cancel = FetchCancellation::new();
    let cancel_trigger = cancel.clone();
    let canceller = thread::spawn(move || {
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("nested Box<Arc> fetch_cancellable entered");
        cancel_trigger.cancel();
    });
    let policy = EngineNavigationPolicy::default();
    let engine_err = PureRustWebEngine::fetch_remote_document_cancellable(
        boxed_arc.as_ref(),
        &policy,
        "https://example.com/nested",
        &cancel,
    )
    .expect_err(
        "mid-flight cancel through PureRustWebEngine + Box<Arc<dyn HttpFetcher>> must abort",
    );
    assert!(
        engine_err.to_string().contains("cancelled"),
        "expected cancelled error from PureRustWebEngine, got {engine_err}"
    );
    canceller.join().expect("canceller thread");
}

#[test]
fn blanket_boxed_arc_pure_rust_http_fetcher_cancels_inflight_socket_read() {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Arc, mpsc};
    use std::thread;

    use super::FetchCancellation;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let (arrived_tx, arrived_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream);
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap_or(0);
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
        }
        let _ = arrived_tx.send(());
        let _ = release_rx.recv_timeout(Duration::from_secs(3));
    });

    let live_fetcher: Arc<dyn HttpFetcher> =
        Arc::new(PureRustHttpFetcher::new().with_allow_loopback_for_tests(true));
    let boxed_arc: Box<dyn HttpFetcher> = Box::new(Arc::clone(&live_fetcher));
    let cancel = FetchCancellation::new();
    let cancel_trigger = cancel.clone();
    let canceller = thread::spawn(move || {
        arrived_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("server received HTTP request");
        cancel_trigger.cancel();
    });

    let url = format!("http://127.0.0.1:{}/slow", addr.port());
    let err = boxed_arc
        .get_cancellable(&url, &cancel)
        .expect_err("mid-flight socket read through Box<Arc<dyn HttpFetcher>> must abort");
    assert!(
        matches!(err, HttpFetchError::Cancelled { .. }),
        "expected HttpFetchError::Cancelled, got {err:?}"
    );

    let _ = release_tx.send(());
    canceller.join().expect("canceller thread");
    server.join().expect("server thread");
}

#[test]
fn connect_validated_tcp_stops_iterating_remaining_addresses_on_cancellation() {
    use std::io;
    use std::net::SocketAddr;

    use super::FetchCancellation;

    let fetcher = PureRustHttpFetcher::new();
    let addrs: Vec<SocketAddr> = [
        "127.0.0.1:41001",
        "127.0.0.1:41002",
        "127.0.0.1:41003",
        "127.0.0.1:41004",
    ]
    .into_iter()
    .map(|s| s.parse().expect("valid socket addr"))
    .collect();

    // 1. Pre-cancelled handle must abort before trying any address.
    let pre_cancel = FetchCancellation::new();
    pre_cancel.cancel();
    let mut pre_attempts = 0usize;
    let err = fetcher
        .connect_validated_tcp_with(
            &addrs,
            "http://example.test/",
            Some(&pre_cancel),
            |_addr, _timeout| {
                pre_attempts += 1;
                Err(io::Error::new(io::ErrorKind::TimedOut, "should not run"))
            },
        )
        .expect_err("pre-cancelled connect must fail with Cancelled");
    assert!(matches!(err, HttpFetchError::Cancelled { .. }));
    assert_eq!(pre_attempts, 0);

    // 2. Cancelling during the first address attempt must abort immediately without trying
    //    addresses 2..=4.
    let mid_cancel = FetchCancellation::new();
    let mut attempted = Vec::new();
    let err = fetcher
        .connect_validated_tcp_with(
            &addrs,
            "http://example.test/",
            Some(&mid_cancel),
            |addr, _timeout| {
                attempted.push(*addr);
                mid_cancel.cancel();
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "simulated slow connect",
                ))
            },
        )
        .expect_err("mid-connect cancellation must abort with Cancelled");
    assert!(
        matches!(err, HttpFetchError::Cancelled { .. }),
        "expected HttpFetchError::Cancelled, got {err:?}"
    );
    assert_eq!(
        attempted,
        vec![addrs[0]],
        "connect_validated_tcp must stop iterating remaining addresses once cancelled"
    );
}

#[test]
fn connect_validated_tcp_enforces_single_shared_deadline_across_multiple_addresses() {
    use std::io;
    use std::net::SocketAddr;
    use std::time::Instant;

    let shared_budget = Duration::from_millis(400);
    let fetcher = PureRustHttpFetcher::new().with_limits(HttpFetchLimits {
        connect_timeout: shared_budget,
        ..HttpFetchLimits::default()
    });
    let addrs: Vec<SocketAddr> = [
        "127.0.0.1:42001",
        "127.0.0.1:42002",
        "127.0.0.1:42003",
        "127.0.0.1:42004",
        "127.0.0.1:42005",
        "127.0.0.1:42006",
    ]
    .into_iter()
    .map(|s| s.parse().expect("valid socket addr"))
    .collect();

    let mut observed_timeouts = Vec::new();
    let start = Instant::now();
    let err = fetcher
        .connect_validated_tcp_with(&addrs, "http://example.test/", None, |_addr, timeout| {
            observed_timeouts.push(timeout);
            // Keep the first attempt's sleep tiny relative to the shared budget so even
            // loaded macOS/Windows CI runners reliably observe a second attempt with a
            // strictly smaller remaining timeout, then exhaust the remaining budget on
            // the second attempt so remaining addresses are never tried.
            if observed_timeouts.len() == 1 {
                thread::sleep(timeout.min(Duration::from_millis(20)));
            } else {
                thread::sleep(timeout.saturating_add(Duration::from_millis(15)));
            }
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "simulated slow connect",
            ))
        })
        .expect_err("exhausted shared connect deadline must return Io error");
    let elapsed = start.elapsed();

    assert!(
        matches!(err, HttpFetchError::Io { .. }),
        "expected HttpFetchError::Io, got {err:?}"
    );
    assert!(
        observed_timeouts.len() >= 2 && observed_timeouts.len() < addrs.len(),
        "shared deadline should stop before trying all {} addresses (attempted {})",
        addrs.len(),
        observed_timeouts.len()
    );
    for pair in observed_timeouts.windows(2) {
        assert!(
            pair[1] < pair[0],
            "each subsequent connect attempt must receive a strictly smaller remaining deadline: {observed_timeouts:?}"
        );
    }
    assert!(
        elapsed < shared_budget * 4,
        "total multi-address connect time ({elapsed:?}) must stay bounded to one shared deadline instead of N * connect_timeout"
    );
}

#[test]
fn connect_validated_tcp_succeeds_on_fallback_loopback_address_within_shared_deadline() {
    use super::FetchCancellation;

    let live_listener = TcpListener::bind("127.0.0.1:0").expect("bind live loopback listener");
    let live_addr = live_listener.local_addr().expect("live local_addr");

    let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind temp loopback listener");
    let closed_addr = closed_listener.local_addr().expect("closed local_addr");
    drop(closed_listener);

    let accept_handle = thread::spawn(move || {
        let _ = live_listener.accept();
    });

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let cancel = FetchCancellation::new();
    let (_stream, ip) = fetcher
        .connect_validated_tcp(
            &[closed_addr, live_addr],
            "http://127.0.0.1/",
            Some(&cancel),
        )
        .expect("connect_validated_tcp should fall back from refused address to live address");
    assert_eq!(ip, live_addr.ip());

    accept_handle.join().expect("accept thread");
}

#[test]
fn cookie_jar_registrable_domain_key_groups_subdomains_suffixes_ips_and_single_labels() {
    use super::cookies::registrable_domain_key;
    use super::{CookieJar, HttpMethod};

    // Standard domains and nested subdomains share the same eTLD+1 bucket.
    assert_eq!(registrable_domain_key("example.com", false), "example.com");
    assert_eq!(
        registrable_domain_key("a.b.example.com", false),
        "example.com"
    );

    // Multi-label public suffixes group subdomains under `<label>.<suffix>`.
    assert_eq!(registrable_domain_key("site.co.uk", false), "site.co.uk");
    assert_eq!(
        registrable_domain_key("app.site.co.uk", false),
        "site.co.uk"
    );
    assert_eq!(registrable_domain_key("co.uk", false), "co.uk");

    // Three-label public suffixes (`s3.amazonaws.com`) match before shorter suffixes
    // (`amazonaws.com`).
    assert_eq!(
        registrable_domain_key("x.bucket.s3.amazonaws.com", false),
        "bucket.s3.amazonaws.com"
    );
    assert_eq!(
        registrable_domain_key("bucket.s3.amazonaws.com", false),
        "bucket.s3.amazonaws.com"
    );
    assert_eq!(
        registrable_domain_key("s3.amazonaws.com", false),
        "s3.amazonaws.com"
    );
    assert_eq!(
        registrable_domain_key("foo.amazonaws.com", false),
        "foo.amazonaws.com"
    );
    assert_eq!(
        registrable_domain_key("a.foo.amazonaws.com", false),
        "foo.amazonaws.com"
    );

    // IP literals, single-label hosts, and trailing-dot hosts remain exact keys.
    assert_eq!(registrable_domain_key("127.0.0.1", true), "127.0.0.1");
    assert_eq!(registrable_domain_key("::1", true), "::1");
    assert_eq!(registrable_domain_key("localhost", false), "localhost");
    assert_eq!(registrable_domain_key("intranet", false), "intranet");
    assert_eq!(
        registrable_domain_key("origin-a.com.", false),
        "origin-a.com."
    );
    assert_eq!(registrable_domain_key("", false), "");

    // End-to-end bucket isolation for 3-label suffixes in CookieJar.
    let jar = CookieJar::new();
    jar.store_from_response(
        "https://x.bucket.s3.amazonaws.com/",
        &["k=1; Domain=bucket.s3.amazonaws.com; Path=/; Secure"],
    );
    jar.store_from_response("https://other.s3.amazonaws.com/", &["k=2; Path=/; Secure"]);
    assert_eq!(jar.bucket_count(), 2);
    assert_eq!(jar.bucket_len("bucket.s3.amazonaws.com"), 1);
    assert_eq!(jar.bucket_len("other.s3.amazonaws.com"), 1);
    assert_eq!(
        jar.cookie_header_for_request("https://y.bucket.s3.amazonaws.com/", HttpMethod::Get, false),
        Some("k=1".to_owned())
    );
    assert_eq!(
        jar.cookie_header_for_request("https://other.s3.amazonaws.com/", HttpMethod::Get, false),
        Some("k=2".to_owned())
    );
}

#[test]
fn cookie_jar_batched_store_set_cookies_preserves_order_deletion_shadowing_and_fifo_eviction() {
    use super::url_util::ParsedHttpUrl;
    use super::{CookieJar, HttpMethod};

    let jar = CookieJar::new();
    let https_url = ParsedHttpUrl::parse("https://app.example.com/account").expect("parse https");
    let http_url = ParsedHttpUrl::parse("http://app.example.com/account").expect("parse http");
    let now = 1_700_000_000_i64;

    // 1. Empty or invalid-only batches are no-ops.
    jar.store_set_cookies_for_url(&https_url, std::iter::empty::<&str>(), now);
    jar.store_set_cookies_for_url(&http_url, ["bad=1; Secure", "also_bad; Path=/"], now);
    assert!(jar.is_empty());
    assert_eq!(jar.bucket_count(), 0);

    // 2. Header order & Max-Age=0 deletion inside a single batch.
    jar.store_set_cookies_for_url(
        &https_url,
        [
            "first=1; Path=/; Secure",
            "temp=old; Path=/; Secure",
            "first=2; Path=/; Secure",
            "temp=gone; Path=/; Max-Age=0; Secure",
            "second=3; Path=/account; Secure",
        ],
        now,
    );
    assert_eq!(jar.len(), 2);
    assert_eq!(jar.bucket_count(), 1);
    assert_eq!(
        jar.cookie_header_for_parsed_url(&https_url, HttpMethod::Get, false, now),
        Some("second=3; first=2".to_owned())
    );

    // Deleting remaining cookies via Max-Age=0 removes the empty bucket.
    jar.store_set_cookies_for_url(
        &https_url,
        [
            "first=0; Path=/; Max-Age=0; Secure",
            "second=0; Path=/account; Max-Age=0; Secure",
        ],
        now,
    );
    assert!(jar.is_empty());
    assert_eq!(jar.bucket_count(), 0);

    // 3. Non-HTTPS batch cannot overwrite, expire, or shadow an existing Secure cookie,
    // while unrelated cookies in the same batch still apply.
    jar.store_set_cookies_for_url(&https_url, ["sid=real_https; Path=/; Secure"], now);
    jar.store_set_cookies_for_url(
        &http_url,
        [
            "before=ok; Path=/",
            "sid=evil_http; Path=/",
            "sid=del_http; Path=/; Max-Age=0",
            "sid=narrow_shadow; Path=/account",
            "after=ok; Path=/",
        ],
        now,
    );
    assert_eq!(jar.len(), 3);
    let https_header = jar
        .cookie_header_for_parsed_url(&https_url, HttpMethod::Get, false, now)
        .expect("https cookies");
    assert!(https_header.contains("sid=real_https"));
    assert!(https_header.contains("before=ok"));
    assert!(https_header.contains("after=ok"));
    assert!(!https_header.contains("evil_http"));
    assert!(!https_header.contains("narrow_shadow"));

    // 4. Global FIFO eviction under `with_max_cookies`: non-Secure evicted before Secure,
    // non-HTTPS never evicts Secure, empty buckets removed, and expired entries swept first.
    let bounded = CookieJar::new().with_max_cookies(3);
    let url_a = ParsedHttpUrl::parse("https://a.test/").expect("parse a");
    let url_b = ParsedHttpUrl::parse("http://b.test/").expect("parse b");
    let url_c = ParsedHttpUrl::parse("http://c.test/").expect("parse c");
    let url_d = ParsedHttpUrl::parse("https://d.test/").expect("parse d");
    let url_e = ParsedHttpUrl::parse("https://e.test/").expect("parse e");

    // seq 0: Secure on a.test, seq 1: non-Secure on b.test, seq 2: non-Secure on c.test
    bounded.store_set_cookies_for_url(&url_a, ["sa=1; Path=/; Secure"], now);
    bounded.store_set_cookies_for_url(&url_b, ["pb=1; Path=/"], now);
    bounded.store_set_cookies_for_url(&url_c, ["pc=1; Path=/"], now);
    assert_eq!(bounded.len(), 3);
    assert_eq!(bounded.bucket_count(), 3);

    // Inserting 2 Secure cookies on d.test must evict pb (seq 1) then pc (seq 2) before sa (seq 0).
    bounded.store_set_cookies_for_url(
        &url_d,
        ["sd1=1; Path=/; Secure", "sd2=2; Path=/; Secure"],
        now,
    );
    assert_eq!(bounded.len(), 3);
    assert_eq!(bounded.bucket_count(), 2);
    assert_eq!(bounded.bucket_len("b.test"), 0);
    assert_eq!(bounded.bucket_len("c.test"), 0);
    assert_eq!(
        bounded.cookie_header_for_parsed_url(&url_a, HttpMethod::Get, false, now),
        Some("sa=1".to_owned())
    );

    // Non-HTTPS response must NOT evict any Secure cookie when jar is full of Secure cookies.
    bounded.store_set_cookies_for_url(&url_b, ["flood=1; Path=/", "flood=2; Path=/"], now);
    assert_eq!(bounded.len(), 3);
    assert_eq!(bounded.bucket_len("b.test"), 0);

    // HTTPS response evicts the oldest Secure cookie (sa on a.test, seq 0) and removes empty bucket.
    bounded.store_set_cookies_for_url(&url_e, ["se=1; Path=/; Secure"], now);
    assert_eq!(bounded.len(), 3);
    assert_eq!(bounded.bucket_count(), 2);
    assert_eq!(bounded.bucket_len("a.test"), 0);
    assert_eq!(
        bounded.cookie_header_for_parsed_url(&url_a, HttpMethod::Get, false, now),
        None
    );
    assert_eq!(
        bounded.cookie_header_for_parsed_url(&url_e, HttpMethod::Get, false, now),
        Some("se=1".to_owned())
    );

    // Expired cookies in other buckets are purged at capacity before evicting live entries.
    let exp_jar = CookieJar::new().with_max_cookies(2);
    exp_jar.store_set_cookies_for_url(&url_a, ["short=1; Path=/; Max-Age=10; Secure"], now);
    exp_jar.store_set_cookies_for_url(&url_d, ["live=1; Path=/; Secure"], now);
    exp_jar.store_set_cookies_for_url(&url_e, ["fresh=1; Path=/; Secure"], now + 20);
    assert_eq!(exp_jar.len(), 2);
    assert_eq!(exp_jar.bucket_len("a.test"), 0);
    assert_eq!(
        exp_jar.cookie_header_for_parsed_url(&url_d, HttpMethod::Get, false, now + 20),
        Some("live=1".to_owned())
    );
    assert_eq!(
        exp_jar.cookie_header_for_parsed_url(&url_e, HttpMethod::Get, false, now + 20),
        Some("fresh=1".to_owned())
    );
}

#[test]
fn cookie_jar_bucketed_lookup_across_1024_cookies_and_64_domains() {
    use super::url_util::ParsedHttpUrl;
    use super::{CookieJar, DEFAULT_MAX_COOKIES, HttpMethod};

    let jar = CookieJar::new();
    let now = 1_700_000_000_i64;

    // Populate 1,024 cookies across 64 distinct registrable domains (16 per domain).
    for domain_idx in 0..64 {
        let host = format!("app.site{domain_idx:02}.test");
        let url = ParsedHttpUrl::parse(&format!("https://{host}/a/b")).expect("parse domain url");
        let mut headers = Vec::with_capacity(16);
        for cookie_idx in 0..16 {
            if cookie_idx < 8 {
                headers.push(format!(
                    "dom_{cookie_idx}=v{domain_idx}_{cookie_idx}; Domain=site{domain_idx:02}.test; Path=/a; Secure"
                ));
            } else {
                headers.push(format!(
                    "host_{cookie_idx}=v{domain_idx}_{cookie_idx}; Path=/a/b; Secure; HttpOnly"
                ));
            }
        }
        let header_refs: Vec<&str> = headers.iter().map(String::as_str).collect();
        jar.store_set_cookies_for_url(&url, header_refs, now);
    }

    assert_eq!(jar.len(), DEFAULT_MAX_COOKIES);
    assert_eq!(jar.bucket_count(), 64);
    assert_eq!(jar.bucket_len("site07.test"), 16);

    // Uppercase host lookup resolves only the matching bucket with RFC 6265 longest-path-first order.
    let target_url = ParsedHttpUrl::parse("https://APP.SITE07.TEST/a/b/page").expect("parse");
    let header = jar
        .cookie_header_for_parsed_url(&target_url, HttpMethod::Get, false, now)
        .expect("matching cookies for site07.test");
    let pairs: Vec<&str> = header.split("; ").collect();
    assert_eq!(pairs.len(), 16);
    // First 8 entries must be the longer `/a/b` path cookies (`host_8..host_15`), followed by `/a`.
    assert!(pairs[..8].iter().all(|p| p.starts_with("host_")));
    assert!(pairs[8..].iter().all(|p| p.starts_with("dom_")));

    // Sibling subdomain sees only the 8 domain-scoped cookies from the same bucket.
    let sibling_url = ParsedHttpUrl::parse("https://api.site07.test/a/b/page").expect("parse");
    let sibling_header = jar
        .cookie_header_for_parsed_url(&sibling_url, HttpMethod::Get, false, now)
        .expect("domain cookies for sibling subdomain");
    assert_eq!(sibling_header.split("; ").count(), 8);

    // `cookies_for_url` with `include_http_only = false` hides the 8 HttpOnly cookies.
    let script_cookies = jar.cookies_for_url("https://app.site07.test/a/b/page", false);
    assert_eq!(script_cookies.len(), 8);
    assert!(script_cookies.iter().all(|c| !c.http_only));

    // Verify lookup purges expired entries ONLY in the queried bucket (not unrelated buckets).
    let exp_jar = CookieJar::new();
    let u0 = ParsedHttpUrl::parse("https://a.site00.test/").expect("parse u0");
    let u1 = ParsedHttpUrl::parse("https://a.site01.test/").expect("parse u1");
    exp_jar.store_set_cookies_for_url(&u0, ["e0=1; Path=/; Max-Age=5; Secure"], now);
    exp_jar.store_set_cookies_for_url(&u1, ["e1=1; Path=/; Max-Age=5; Secure"], now);
    assert_eq!(exp_jar.len(), 2);
    assert_eq!(exp_jar.bucket_count(), 2);

    assert_eq!(
        exp_jar.cookie_header_for_parsed_url(&u0, HttpMethod::Get, false, now + 10),
        None
    );
    assert_eq!(exp_jar.bucket_len("site00.test"), 0);
    assert_eq!(
        exp_jar.bucket_len("site01.test"),
        1,
        "unrelated bucket must not be scanned or mutated during site00.test lookup"
    );
}

#[cfg(feature = "net")]
#[test]
fn net_url_idna_punycode_and_relative_redirect_dot_segment_normalization() {
    use super::url_util::ParsedHttpUrl;

    // 1. IDNA Punycode hostname encoding + dot-segment normalization via `url 2.5.9`.
    let parsed = ParsedHttpUrl::parse("https://münchen.de/a/b/../c/./page?k=1")
        .expect("IDNA URL must parse under net feature");
    assert_eq!(parsed.host, "xn--mnchen-3ya.de");
    assert_eq!(parsed.request_target, "/a/c/page?k=1");
    assert_eq!(
        parsed.canonical_url,
        "https://xn--mnchen-3ya.de/a/c/page?k=1"
    );

    // 2. Relative redirect dot-segment normalization (`/../`, `../sibling`).
    let base = ParsedHttpUrl::parse("https://example.org/dir/sub/index.html").expect("base URL");
    let up_one = base
        .resolve_redirect("../sibling/page.html?v=2")
        .expect("relative parent redirect");
    assert_eq!(up_one.request_target, "/dir/sibling/page.html?v=2");
    assert_eq!(
        up_one.canonical_url,
        "https://example.org/dir/sibling/page.html?v=2"
    );

    let clamped_root = base
        .resolve_redirect("/../../../../etc/passwd")
        .expect("root-clamped dot-segment redirect");
    assert_eq!(clamped_root.request_target, "/etc/passwd");
    assert_eq!(clamped_root.canonical_url, "https://example.org/etc/passwd");
}

#[cfg(feature = "net")]
#[test]
fn net_cookie_store_psl_supercookies_prefixes_and_asctime_expires() {
    use super::url_util::ParsedHttpUrl;
    use super::{CookieJar, HttpMethod};

    let jar = CookieJar::new();
    // 1. Full Mozilla PSL supercookie rejection (including multi-label suffixes beyond the static
    //    no-default-features fallback list, such as `cloudfront.net` and `k12.ak.us`).
    jar.store_from_response(
        "https://alice.cloudfront.net/",
        &[
            "bad_psl_1=1; Domain=cloudfront.net; Path=/; Secure",
            "good_host=1; Path=/; Secure",
        ],
    );
    jar.store_from_response(
        "https://shop.co.uk/",
        &["bad_psl_2=1; Domain=co.uk; Path=/; Secure"],
    );
    jar.store_from_response(
        "https://school.k12.ak.us/",
        &["bad_psl_3=1; Domain=k12.ak.us; Path=/; Secure"],
    );
    assert_eq!(
        jar.cookie_header_for_request("https://bob.cloudfront.net/", HttpMethod::Get, false),
        None
    );
    assert_eq!(
        jar.cookie_header_for_request("https://other.co.uk/", HttpMethod::Get, false),
        None
    );
    assert_eq!(
        jar.cookie_header_for_request("https://other.k12.ak.us/", HttpMethod::Get, false),
        None
    );
    assert_eq!(
        jar.cookie_header_for_request("https://alice.cloudfront.net/", HttpMethod::Get, false),
        Some("good_host=1".to_owned())
    );

    // 2. `__Secure-` and `__Host-` prefix rules enforced under `cookie_store` path.
    let prefix_jar = CookieJar::new();
    prefix_jar.store_from_response(
        "https://app.example.org/sub/",
        &[
            "__Secure-bad=1; Path=/",
            "__Host-bad-dom=1; Secure; Domain=app.example.org; Path=/",
            "__Host-bad-path=1; Secure; Path=/sub",
            "__Secure-ok=yes; Secure; Path=/sub",
            "__Host-ok=yes; Secure; Path=/",
        ],
    );
    assert_eq!(
        prefix_jar.cookie_header_for_request(
            "https://app.example.org/sub/",
            HttpMethod::Get,
            false
        ),
        Some("__Secure-ok=yes; __Host-ok=yes".to_owned())
    );

    // 3. ANSI C `asctime()` `Expires` date format (both future stored and past deleted).
    let date_jar = CookieJar::new();
    let url = ParsedHttpUrl::parse("https://dates.example.org/").expect("dates URL");
    let now = 1_750_000_000i64;
    date_jar.store_set_cookies_for_url(
        &url,
        [
            "future_asctime=alive; Path=/; Secure; Expires=Wed Oct 21 07:28:00 2037",
            "past_asctime=dead; Path=/; Secure; Expires=Sun Nov  6 08:49:37 1994",
        ],
        now,
    );
    assert_eq!(
        date_jar.cookie_header_for_parsed_url(&url, HttpMethod::Get, false, now),
        Some("future_asctime=alive".to_owned())
    );
}

#[cfg(feature = "net")]
#[test]
fn fetch_cancellation_cancelled_async_never_loses_concurrent_wakeup() {
    use std::sync::{Arc, Barrier};

    use super::FetchCancellation;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("build tokio runtime");

    for iter in 0..250 {
        let cancel = FetchCancellation::new();
        let cancel_bg = cancel.clone();
        let barrier = Arc::new(Barrier::new(2));
        let barrier_bg = Arc::clone(&barrier);

        let canceller = thread::spawn(move || {
            barrier_bg.wait();
            cancel_bg.cancel();
        });

        rt.block_on(async {
            barrier.wait();
            tokio::time::timeout(Duration::from_secs(2), cancel.cancelled_async())
                .await
                .unwrap_or_else(|_| {
                    panic!("cancelled_async lost concurrent wakeup on iteration {iter}")
                });
        });

        canceller.join().expect("canceller thread finished");
        assert!(cancel.is_cancelled());
    }
}

#[test]
fn prg_post_to_303_and_302_same_url_succeeds_without_redirect_loop() {
    for status in [303u16, 302] {
        let (base_url, handle) = spawn_mock_server(2, move |req| {
            if req.starts_with("POST /login ") {
                format!(
                    "HTTP/1.1 {status} Redirect\r\n\
                     Location: /login\r\n\
                     Content-Length: 0\r\n\r\n"
                )
                .into_bytes()
            } else if req.starts_with("GET /login ") {
                let lower = req.to_ascii_lowercase();
                let has_cl = lower.contains("content-length:");
                let has_ct = lower.contains("content-type:");
                let body = format!("method=GET;has_cl={has_cl};has_ct={has_ct}");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .into_bytes()
            } else {
                b"HTTP/1.1 500 Unexpected\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
        });

        let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
        let resp = fetcher
            .fetch(&HttpRequest::post(
                format!("{base_url}/login"),
                "application/x-www-form-urlencoded",
                b"user=alice".to_vec(),
            ))
            .expect("PRG redirect to same URL must succeed");
        assert_eq!(resp.metadata.status_code, 200);
        assert_eq!(resp.metadata.final_url, format!("{base_url}/login"));
        assert_eq!(
            resp.body_text_lossy(),
            "method=GET;has_cl=false;has_ct=false"
        );
        handle.join().expect("PRG server finished");
    }

    // A POST -> 303 GET -> 302 GET cycle on the same URL without cookie changes must still fail
    // immediately with RedirectLoop on the second GET.
    let (loop_url, loop_handle) = spawn_mock_server(2, |req| {
        if req.starts_with("POST /login ") {
            b"HTTP/1.1 303 See Other\r\nLocation: /login\r\nContent-Length: 0\r\n\r\n".to_vec()
        } else {
            b"HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\n\r\n".to_vec()
        }
    });
    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let err = fetcher
        .fetch(&HttpRequest::post(
            format!("{loop_url}/login"),
            "application/x-www-form-urlencoded",
            b"user=alice".to_vec(),
        ))
        .expect_err("repeated GET /login redirect without state change must fail");
    assert!(matches!(err, HttpFetchError::RedirectLoop { .. }));
    loop_handle.join().expect("PRG loop server finished");
}

#[test]
fn redirect_cookie_bounce_succeeds_when_intermediate_set_cookie_changes_state() {
    use super::CookieJar;
    use std::sync::Arc;

    let (base_url, handle) = spawn_mock_server(3, |req| {
        if req.starts_with("GET /article ") {
            if req.to_ascii_lowercase().contains("cookie: consent=ok") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\narticle".to_vec()
            } else {
                b"HTTP/1.1 302 Found\r\nLocation: /set-cookie\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
        } else if req.starts_with("GET /set-cookie ") {
            b"HTTP/1.1 302 Found\r\n\
              Set-Cookie: consent=ok; Path=/\r\n\
              Location: /article\r\n\
              Content-Length: 0\r\n\r\n"
                .to_vec()
        } else {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
        }
    });

    let jar = Arc::new(CookieJar::new());
    let fetcher = PureRustHttpFetcher::new()
        .with_cookie_jar(jar)
        .with_allow_loopback_for_tests(true);

    let resp = fetcher
        .get(&format!("{base_url}/article"))
        .expect("cookie-setting bounce must succeed");
    assert_eq!(resp.metadata.status_code, 200);
    assert_eq!(resp.metadata.final_url, format!("{base_url}/article"));
    assert_eq!(resp.body_text_lossy(), "article");
    handle.join().expect("cookie bounce server finished");
}

#[test]
fn redirect_cookie_churn_loop_aborts_at_max_redirects() {
    use super::CookieJar;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = Arc::clone(&counter);
    let (base_url, handle) = spawn_mock_server(4, move |_| {
        let step = counter_clone.fetch_add(1, Ordering::Relaxed) + 1;
        format!(
            "HTTP/1.1 302 Found\r\n\
             Set-Cookie: churn=v{step}; Path=/\r\n\
             Location: /churn\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes()
    });

    let jar = Arc::new(CookieJar::new());
    let fetcher = PureRustHttpFetcher::new()
        .with_cookie_jar(jar)
        .with_limits(HttpFetchLimits {
            max_redirects: 3,
            ..HttpFetchLimits::default()
        })
        .with_allow_loopback_for_tests(true);

    let err = fetcher
        .get(&format!("{base_url}/churn"))
        .expect_err("cookie-churning loop must abort at max_redirects");
    assert!(matches!(
        err,
        HttpFetchError::TooManyRedirects {
            max_redirects: 3,
            ..
        }
    ));
    assert_eq!(counter.load(Ordering::Relaxed), 4);
    handle.join().expect("cookie churn server finished");
}

#[test]
fn same_site_subdomain_redirect_retains_cookies_while_stripping_cross_origin_headers() {
    use super::CookieJar;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    // Server B (app.example.com — same registrable domain as login.example.com, different origin).
    let (origin_b, handle_b) = spawn_mock_server(1, |req| {
        let lower = req.to_ascii_lowercase();
        let has_auth = lower.contains("authorization:");
        let has_explicit = lower.contains("explicit=initial");
        let has_strict = lower.contains("strict_sid=s1");
        let has_lax = lower.contains("lax_sid=l1");
        let out =
            format!("auth={has_auth};explicit={has_explicit};strict={has_strict};lax={has_lax}");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{out}",
            out.len()
        )
        .into_bytes()
    });
    let port_b = origin_b
        .rsplit_once(':')
        .expect("origin_b port")
        .1
        .to_owned();

    // Server A (login.example.com — sets SameSite=Strict and SameSite=Lax cookies for example.com).
    let (origin_a, handle_a) = spawn_mock_server(1, move |_| {
        format!(
            "HTTP/1.1 302 Found\r\n\
             Set-Cookie: strict_sid=s1; Domain=example.com; Path=/; SameSite=Strict\r\n\
             Set-Cookie: lax_sid=l1; Domain=example.com; Path=/; SameSite=Lax\r\n\
             Location: http://app.example.com:{port_b}/dashboard\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes()
    });
    let port_a = origin_a
        .rsplit_once(':')
        .expect("origin_a port")
        .1
        .to_owned();

    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let jar = Arc::new(CookieJar::new());
    let fetcher = PureRustHttpFetcher::new()
        .with_cookie_jar(jar)
        .with_allow_loopback_for_tests(true)
        .with_test_dns_override("login.example.com", loopback)
        .with_test_dns_override("app.example.com", loopback);

    let resp = fetcher
        .fetch(
            &HttpRequest::get(format!("http://login.example.com:{port_a}/login"))
                .with_header("Authorization", "Bearer hdr_val")
                .with_header("Cookie", "explicit=initial"),
        )
        .expect("same-site subdomain redirect should succeed");

    assert_eq!(
        resp.body_text_lossy(),
        "auth=false;explicit=false;strict=true;lax=true"
    );
    handle_a.join().expect("server A finished");
    handle_b.join().expect("server B finished");
}

#[test]
fn schemeful_same_site_classification_and_cookie_enforcement() {
    use super::url_util::ParsedHttpUrl;
    use super::{CookieJar, HttpMethod};

    let parse = |u: &str| ParsedHttpUrl::parse(u).expect("valid URL");

    // 1. Same-scheme subdomains and identical same-scheme IP literals remain same_site = true
    // (with same_origin = false), while HTTP -> HTTPS scheme upgrades are cross-site per RFC
    // 6265bis Section 5.2.
    let http_root = parse("http://example.com/start");
    let https_www = parse("https://www.example.com/app");
    assert!(!http_root.same_origin(&https_www));
    assert!(!http_root.same_site(&https_www));

    let https_auth = parse("https://auth.example.com/login");
    let https_app = parse("https://app.example.com/home");
    assert!(!https_auth.same_origin(&https_app));
    assert!(https_auth.same_site(&https_app));

    let co_uk_a = parse("https://a.shop.co.uk/");
    let co_uk_b = parse("https://b.shop.co.uk/");
    assert!(co_uk_a.same_site(&co_uk_b));

    // 2. Both HTTPS -> HTTP downgrades and HTTP -> HTTPS upgrades are cross-site even on the
    // identical host.
    let https_origin = parse("https://example.com/secure");
    let http_origin = parse("http://example.com/plain");
    assert!(!https_origin.same_site(&http_origin));
    assert!(!http_origin.same_site(&https_origin));

    // 3. Cross-registrable-domain, PSL shared-hosting boundaries, and IP-literal host changes are
    // cross-site, whereas identical same-scheme IP literals remain same-site.
    let other_domain = parse("https://other.org/");
    assert!(!https_app.same_site(&other_domain));

    let alice_gh = parse("https://alice.github.io/");
    let bob_gh = parse("https://bob.github.io/");
    assert!(!alice_gh.same_site(&bob_gh));

    let ip_a = parse("http://127.0.0.1:8080/a");
    let ip_a_other_port = parse("http://127.0.0.1:9090/b");
    let ip_a_https = parse("https://127.0.0.1:8443/a");
    let ip_b = parse("http://127.0.0.2:8080/b");
    let ip_v6 = parse("http://[::1]:8080/b");
    assert!(ip_a.same_site(&ip_a_other_port));
    assert!(!ip_a.same_site(&ip_a_https));
    assert!(!ip_a.same_site(&ip_b));
    assert!(!ip_a.same_site(&ip_v6));
    assert!(!ip_a.same_site(&http_root));

    // 4. Verify CookieJar behavior under both HTTP -> HTTPS upgrades and HTTPS -> HTTP downgrades
    // (both set is_cross_site = true).
    let jar = CookieJar::new();
    let now = 1_750_000_000i64;
    jar.store_set_cookies_for_url(
        &http_root,
        [
            "strict_c=s; Domain=example.com; Path=/; SameSite=Strict",
            "lax_c=l; Domain=example.com; Path=/; SameSite=Lax",
        ],
        now,
    );

    // HTTP -> HTTPS upgrade sets is_cross_site = true: strips Strict on GET (retaining Lax) and
    // blocks both Strict and Lax on unsafe POST requests.
    let upgrade_cross_site = !http_root.same_site(&https_www);
    assert!(upgrade_cross_site);
    let upgrade_get = jar
        .cookie_header_for_parsed_url(&https_www, HttpMethod::Get, upgrade_cross_site, now)
        .expect("GET cross-site after HTTP->HTTPS upgrade still permits SameSite=Lax");
    assert!(!upgrade_get.contains("strict_c=s"));
    assert!(upgrade_get.contains("lax_c=l"));
    assert_eq!(
        jar.cookie_header_for_parsed_url(&https_www, HttpMethod::Post, upgrade_cross_site, now),
        None,
        "POST cross-site after HTTP->HTTPS upgrade must block both Strict and Lax cookies"
    );

    // HTTPS -> HTTP downgrade sets is_cross_site = true, blocking Strict on GET and both on POST.
    let downgrade_cross_site = !https_origin.same_site(&http_origin);
    assert!(downgrade_cross_site);
    let downgrade_get = jar
        .cookie_header_for_parsed_url(&http_origin, HttpMethod::Get, downgrade_cross_site, now)
        .expect("GET cross-site still permits SameSite=Lax");
    assert!(!downgrade_get.contains("strict_c=s"));
    assert!(downgrade_get.contains("lax_c=l"));
    assert_eq!(
        jar.cookie_header_for_parsed_url(&http_origin, HttpMethod::Post, downgrade_cross_site, now),
        None,
        "POST cross-site after HTTPS->HTTP downgrade must block both Strict and Lax cookies"
    );
}

#[cfg(feature = "net")]
#[test]
fn http_to_https_redirect_enforces_cross_site_samesite_cookies() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ClientConfig, RootCertStore, ServerConfig, ServerConnection, StreamOwned};

    use super::{CookieJar, default_pure_rust_crypto_provider};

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

    // HTTPS destination on 127.0.0.1 echoing the received method and SameSite cookie presence.
    let tls_listener = TcpListener::bind("127.0.0.1:0").expect("bind tls listener");
    let tls_port = tls_listener.local_addr().expect("tls addr").port();
    let tls_handle = thread::spawn(move || {
        for _ in 0..4 {
            let Ok((tcp, _)) = tls_listener.accept() else {
                break;
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).expect("server conn");
            let mut tls_stream = StreamOwned::new(conn, tcp);
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 2048];
            while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") && req_buf.len() < 16384 {
                match tls_stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req_buf.extend_from_slice(&chunk[..n]),
                }
            }
            let req_text = String::from_utf8_lossy(&req_buf);
            let method = req_text
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().next())
                .unwrap_or("UNKNOWN");
            let lower = req_text.to_ascii_lowercase();
            let has_strict = lower.contains("strict_sid=s1");
            let has_lax = lower.contains("lax_sid=l1");
            let out = format!("method={method};strict={has_strict};lax={has_lax}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{out}",
                out.len()
            );
            let _ = tls_stream.write_all(resp.as_bytes());
            let _ = tls_stream.flush();
        }
    });

    // Plaintext HTTP server on 127.0.0.1 redirecting to HTTPS on the same host (scheme upgrade).
    let (http_origin, http_handle) = spawn_mock_server(4, move |req| {
        let first_line = req.lines().next().unwrap_or("");
        let (status, target_path) = if first_line.starts_with("POST /r307 ") {
            ("307 Temporary Redirect", "/post-target")
        } else if first_line.starts_with("POST /r308 ") {
            ("308 Permanent Redirect", "/post-target")
        } else if first_line.starts_with("GET /r302 ") {
            ("302 Found", "/get-target")
        } else {
            ("307 Temporary Redirect", "/get-target")
        };
        format!(
            "HTTP/1.1 {status}\r\n\
             Location: https://127.0.0.1:{tls_port}{target_path}\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes()
    });

    let jar = Arc::new(CookieJar::new());
    jar.store_from_response(
        &format!("https://127.0.0.1:{tls_port}/"),
        &[
            "strict_sid=s1; Path=/; SameSite=Strict; Secure",
            "lax_sid=l1; Path=/; SameSite=Lax; Secure",
        ],
    );

    let fetcher = PureRustHttpFetcher::new()
        .with_cookie_jar(jar)
        .with_allow_loopback_for_tests(true)
        .with_tls_client_config(client_cfg)
        .with_allow_cross_origin_body_redirects(true);

    // 1. HTTP -> HTTPS 307 and 308 POST redirects are cross-site and must strip both Strict & Lax.
    for path in ["/r307", "/r308"] {
        let resp = fetcher
            .fetch(&HttpRequest::post(
                format!("{http_origin}{path}"),
                "application/x-www-form-urlencoded",
                b"payload=1".to_vec(),
            ))
            .expect("HTTP->HTTPS POST redirect should succeed");
        assert_eq!(
            resp.body_text_lossy(),
            "method=POST;strict=false;lax=false",
            "HTTP->HTTPS {path} POST redirect must strip both SameSite=Strict and SameSite=Lax"
        );
    }

    // 2. HTTP -> HTTPS safe GET redirects strip SameSite=Strict while preserving SameSite=Lax.
    for path in ["/r302", "/r307"] {
        let resp = fetcher
            .fetch(&HttpRequest::get(format!("{http_origin}{path}")))
            .expect("HTTP->HTTPS GET redirect should succeed");
        assert_eq!(
            resp.body_text_lossy(),
            "method=GET;strict=false;lax=true",
            "HTTP->HTTPS {path} GET redirect must strip SameSite=Strict and preserve SameSite=Lax"
        );
    }

    http_handle.join().expect("http redirect server finished");
    tls_handle.join().expect("https target server finished");
}

#[cfg(feature = "net")]
#[test]
fn duplicate_and_folded_content_type_headers_resolve_last_valid_charset() {
    use super::{HttpResponse, HttpResponseMetadata, parse_content_type_charset};

    // Direct comma-folded fallback in `parse_content_type_charset`.
    assert_eq!(
        parse_content_type_charset("text/html; charset=windows-1252, text/html"),
        Some("windows-1252")
    );
    assert_eq!(
        parse_content_type_charset("text/html; charset=windows-1252, text/html; charset=shift_jis"),
        Some("shift_jis")
    );

    // 1. Duplicate Content-Type headers via `from_raw_headers`:
    //    `text/html; charset=windows-1252` followed by `text/html`.
    let dup_meta = HttpResponseMetadata::from_raw_headers(
        "http://example.org/dup".to_owned(),
        200,
        vec![
            (
                "content-type".to_owned(),
                "text/html; charset=windows-1252".to_owned(),
            ),
            ("content-type".to_owned(), "text/html".to_owned()),
        ],
    );
    let dup_resp = HttpResponse {
        metadata: dup_meta,
        body: b"<p>Caf\xE9 10\x80</p>".to_vec(),
    };
    assert_eq!(dup_resp.decode_body_text(), "<p>Café 10€</p>");

    // 2. Duplicate Content-Type headers where the last header specifies a valid charset (Shift_JIS
    //    overrides earlier windows-1252 per Fetch MIME sniffing rules).
    //    Shift_JIS bytes for "こんにちは": 0x82 0xB1 0x82 0xF1 0x82 0xC9 0x82 0xBF 0x82 0xCD
    let override_meta = HttpResponseMetadata::from_raw_headers(
        "http://example.org/override".to_owned(),
        200,
        vec![
            (
                "content-type".to_owned(),
                "text/html; charset=windows-1252".to_owned(),
            ),
            (
                "content-type".to_owned(),
                "text/html; charset=shift_jis".to_owned(),
            ),
        ],
    );
    let override_resp = HttpResponse {
        metadata: override_meta,
        body: b"<p>\x82\xB1\x82\xF1\x82\xC9\x82\xBF\x82\xCD</p>".to_vec(),
    };
    assert_eq!(override_resp.decode_body_text(), "<p>こんにちは</p>");

    // 3. Duplicate Content-Type where the last header has an unknown charset falls back to the
    //    preceding valid charset.
    let invalid_last_meta = HttpResponseMetadata::from_raw_headers(
        "http://example.org/invalid-last".to_owned(),
        200,
        vec![
            (
                "content-type".to_owned(),
                "text/html; charset=windows-1252".to_owned(),
            ),
            (
                "content-type".to_owned(),
                "text/html; charset=not-a-real-charset".to_owned(),
            ),
        ],
    );
    let invalid_last_resp = HttpResponse {
        metadata: invalid_last_meta,
        body: b"<p>R\xE9sum\xE9</p>".to_vec(),
    };
    assert_eq!(invalid_last_resp.decode_body_text(), "<p>Résumé</p>");

    // 4. Manually constructed `HttpResponseMetadata` with a comma-folded `content_type` and empty
    //    `raw_headers` / `headers`.
    let manual_meta = HttpResponseMetadata {
        final_url: "http://example.org/manual".to_owned(),
        status_code: 200,
        content_type: Some("text/html; charset=windows-1252, text/html".to_owned()),
        content_language: None,
        x_robots_tag: None,
        tdm_reservation: None,
        tdm_policy: None,
        headers: BTreeMap::new(),
        raw_headers: Vec::new(),
    };
    let manual_resp = HttpResponse {
        metadata: manual_meta,
        body: b"<p>Caf\xE9 10\x80</p>".to_vec(),
    };
    assert_eq!(manual_resp.decode_body_text(), "<p>Café 10€</p>");
}

#[cfg(feature = "net")]
#[test]
fn html_meta_charset_prescan_decodes_shift_jis_and_windows_1252_variants() {
    use super::{HttpResponse, HttpResponseMetadata};

    let make_resp = |content_type: Option<&str>, body: Vec<u8>| {
        let mut headers = BTreeMap::new();
        if let Some(ct) = content_type {
            headers.insert("content-type".to_owned(), ct.to_owned());
        }
        HttpResponse {
            metadata: HttpResponseMetadata::from_headers(
                "http://example.org/meta".to_owned(),
                200,
                headers,
            ),
            body,
        }
    };

    // 1. Shift_JIS via `<meta charset="Shift_JIS">` (double-quoted).
    let sjis_meta = make_resp(
        Some("text/html"),
        b"<!DOCTYPE html><html><head><meta charset=\"Shift_JIS\"></head><body>\x82\xB1\x82\xF1\x82\xC9\x82\xBF\x82\xCD</body></html>"
            .to_vec(),
    );
    assert!(
        sjis_meta
            .decode_body_text()
            .contains("<body>こんにちは</body>")
    );

    // 2. Windows-1252 via single-quoted `<META CHARSET='windows-1252'>` (case-insensitive).
    let win1252_single = make_resp(
        Some("text/html"),
        b"<html><head><META CHARSET='windows-1252'></head><body>Caf\xE9 10\x80</body></html>"
            .to_vec(),
    );
    assert!(
        win1252_single
            .decode_body_text()
            .contains("<body>Café 10€</body>")
    );

    // 3. Windows-1252 via unquoted `<meta charset=windows-1252/>` with absent Content-Type.
    let win1252_unquoted = make_resp(
        None,
        b"<html><head><meta charset=windows-1252/></head><body>R\xE9sum\xE9</body></html>".to_vec(),
    );
    assert!(
        win1252_unquoted
            .decode_body_text()
            .contains("<body>Résumé</body>")
    );

    // 4. Shift_JIS via `<meta http-equiv="Content-Type" content="text/html; charset=shift_jis">`.
    let sjis_http_equiv = make_resp(
        Some("text/html"),
        b"<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=shift_jis\"></head><body>\x93\xFA\x96\x7B\x8C\xEA</body></html>"
            .to_vec(),
    );
    assert!(
        sjis_http_equiv
            .decode_body_text()
            .contains("<body>日本語</body>")
    );

    // 5. Reversed attribute order + `application/xhtml+xml` MIME type.
    let xhtml_reversed = make_resp(
        Some("application/xhtml+xml"),
        b"<html xmlns=\"http://www.w3.org/1999/xhtml\"><head><meta content='text/html; charset=windows-1252' http-equiv=CONTENT-TYPE /></head><body>10\x80</body></html>"
            .to_vec(),
    );
    assert!(
        xhtml_reversed
            .decode_body_text()
            .contains("<body>10€</body>")
    );
}

#[cfg(feature = "net")]
#[test]
fn html_meta_charset_prescan_respects_precedence_comments_bounds_utf16_and_mime_types() {
    use super::{HttpResponse, HttpResponseMetadata};

    let make_resp = |content_type: Option<&str>, body: Vec<u8>| {
        let mut headers = BTreeMap::new();
        if let Some(ct) = content_type {
            headers.insert("content-type".to_owned(), ct.to_owned());
        }
        HttpResponse {
            metadata: HttpResponseMetadata::from_headers(
                "http://example.org/edge".to_owned(),
                200,
                headers,
            ),
            body,
        }
    };

    // 1. BOM takes precedence over both HTTP Content-Type and `<meta>`.
    let mut utf8_bom_body = b"\xEF\xBB\xBF<meta charset=\"windows-1252\"><p>".to_vec();
    utf8_bom_body.extend_from_slice("Café €".as_bytes());
    utf8_bom_body.extend_from_slice(b"</p>");
    let bom_resp = make_resp(Some("text/html; charset=windows-1252"), utf8_bom_body);
    assert!(bom_resp.decode_body_text().contains("<p>Café €</p>"));

    // 2. HTTP Content-Type charset takes precedence over `<meta charset>`.
    let header_wins = make_resp(
        Some("text/html; charset=windows-1252"),
        b"<meta charset=\"utf-8\"><p>Caf\xE9 10\x80</p>".to_vec(),
    );
    assert!(header_wins.decode_body_text().contains("<p>Café 10€</p>"));

    // 3. Commented-out `<meta>` tags are ignored, while a real `<meta>` after the comment works.
    let commented_only = make_resp(
        Some("text/html"),
        b"<!-- <meta charset=\"windows-1252\"> --><p>Caf\xE9</p>".to_vec(),
    );
    assert!(
        commented_only.decode_body_text().contains('\u{FFFD}'),
        "commented-out <meta> must not activate windows-1252"
    );
    let commented_then_real = make_resp(
        Some("text/html"),
        b"<!-- <meta charset=\"shift_jis\"> --><meta charset=\"windows-1252\"><p>Caf\xE9</p>"
            .to_vec(),
    );
    assert!(
        commented_then_real
            .decode_body_text()
            .contains("<p>Café</p>")
    );

    // 4. `<meta>` inside another element's attribute is ignored.
    let attr_spoof = make_resp(
        Some("text/html"),
        b"<div data-meta=\"<meta charset='windows-1252'>\"><p>Caf\xE9</p></div>".to_vec(),
    );
    assert!(
        attr_spoof.decode_body_text().contains('\u{FFFD}'),
        "<meta> inside another element attribute must be ignored"
    );

    // 5. `<meta>` beyond byte 1,024 is ignored.
    let mut late_meta = b"<html><head>".to_vec();
    late_meta.extend(std::iter::repeat_n(b' ', 1024));
    late_meta
        .extend_from_slice(b"<meta charset=\"windows-1252\"></head><body>Caf\xE9</body></html>");
    let late_resp = make_resp(Some("text/html"), late_meta);
    assert!(
        late_resp.decode_body_text().contains('\u{FFFD}'),
        "<meta> beyond byte 1,024 must be ignored"
    );

    // 6. UTF-16 labels in `<meta>` map to UTF-8 per WHATWG HTML encoding sniffing rules.
    for label in ["utf-16", "utf-16le", "utf-16be"] {
        let html = format!("<meta charset=\"{label}\"><p>Café € 日本語</p>");
        let utf16_meta = make_resp(Some("text/html"), html.into_bytes());
        assert_eq!(
            utf16_meta.decode_body_text(),
            format!("<meta charset=\"{label}\"><p>Café € 日本語</p>"),
            "UTF-16 label `{label}` in <meta> must decode as UTF-8"
        );
    }

    // 7. Non-HTML MIME types (`text/css`, `application/javascript`, `text/plain`) skip prescan.
    for mime in ["text/css", "application/javascript", "text/plain"] {
        let non_html = make_resp(
            Some(mime),
            b"/* <meta charset=\"windows-1252\"> */ Caf\xE9".to_vec(),
        );
        assert!(
            non_html.decode_body_text().contains('\u{FFFD}'),
            "non-HTML MIME `{mime}` must skip HTML <meta> prescan"
        );
    }
}

#[cfg(not(feature = "net"))]
#[test]
fn decode_body_text_without_net_feature_strips_utf8_bom_and_falls_back_lossily() {
    use super::{HttpResponse, HttpResponseMetadata};

    let resp = HttpResponse {
        metadata: HttpResponseMetadata::from_raw_headers(
            "http://example.org/no-net".to_owned(),
            200,
            vec![(
                "content-type".to_owned(),
                "text/html; charset=windows-1252".to_owned(),
            )],
        ),
        body: b"\xEF\xBB\xBF<meta charset=\"windows-1252\"><p>Caf\xE9</p>".to_vec(),
    };
    let decoded = resp.decode_body_text();
    assert!(decoded.starts_with("<meta charset=\"windows-1252\">"));
    assert!(decoded.contains("Caf\u{FFFD}"));
}

#[test]
fn strip_sensitive_headers_preserves_agent_disclosure_and_keeps_allowlist_sorted() {
    use std::collections::BTreeSet;

    use super::privacy::{SAFE_CROSS_ORIGIN_REDIRECT_HEADERS, strip_sensitive_headers};

    assert!(
        SAFE_CROSS_ORIGIN_REDIRECT_HEADERS
            .windows(2)
            .all(|w| w[0] < w[1]),
        "SAFE_CROSS_ORIGIN_REDIRECT_HEADERS must be strictly sorted lowercase for binary search"
    );
    assert!(
        SAFE_CROSS_ORIGIN_REDIRECT_HEADERS
            .binary_search(&"agent-disclosure")
            .is_ok(),
        "SAFE_CROSS_ORIGIN_REDIRECT_HEADERS must include agent-disclosure"
    );

    let mut headers = BTreeMap::from([
        (
            "Agent-Disclosure".to_owned(),
            "automated; agent=\"RustBrowserAgent\"; compliance=\"eu-ai-act-art50\"".to_owned(),
        ),
        ("Authorization".to_owned(), "Bearer secret-token".to_owned()),
        ("Cookie".to_owned(), "session=secret-cookie".to_owned()),
        ("X-Api-Key".to_owned(), "secret-api-key".to_owned()),
        ("Accept".to_owned(), "text/html".to_owned()),
    ]);
    let sensitive = BTreeSet::new();

    strip_sensitive_headers(&mut headers, &sensitive);

    assert_eq!(headers.len(), 2, "remaining headers: {headers:?}");
    assert_eq!(
        headers.get("Agent-Disclosure").map(String::as_str),
        Some("automated; agent=\"RustBrowserAgent\"; compliance=\"eu-ai-act-art50\"")
    );
    assert_eq!(headers.get("Accept").map(String::as_str), Some("text/html"));
    assert!(!headers.contains_key("Authorization"));
    assert!(!headers.contains_key("Cookie"));
    assert!(!headers.contains_key("X-Api-Key"));
}

#[test]
fn cross_origin_redirect_preserves_agent_disclosure_while_stripping_auth_and_cookies() {
    let (origin_b, handle_b) = spawn_mock_server(1, |req| {
        let out = req.to_owned();
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{out}",
            out.len()
        )
        .into_bytes()
    });

    let origin_b_for_a = origin_b.clone();
    let (origin_a, handle_a) = spawn_mock_server(1, move |_| {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: {origin_b_for_a}/dest\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes()
    });

    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let disclosure_val = "automated; agent=\"RustBrowserAgent\"; compliance=\"eu-ai-act-art50\"";
    let mut req = HttpRequest::get(format!("{origin_a}/start"));
    req.headers
        .insert("Agent-Disclosure".to_owned(), disclosure_val.to_owned());
    req.headers
        .insert("Authorization".to_owned(), "Bearer top-secret".to_owned());
    req.headers
        .insert("Cookie".to_owned(), "sid=top-secret".to_owned());

    let resp = fetcher
        .fetch(&req)
        .expect("cross-origin redirect should succeed");
    let echoed = resp.body_text_lossy();
    let echoed_lower = echoed.to_ascii_lowercase();

    assert!(
        echoed_lower.contains("agent-disclosure:") && echoed.contains("RustBrowserAgent"),
        "destination origin must receive Agent-Disclosure across cross-origin redirect, got:\n{echoed}"
    );
    assert!(
        !echoed_lower.contains("authorization:"),
        "Authorization must be stripped on cross-origin redirect, got:\n{echoed}"
    );
    assert!(
        !echoed_lower.contains("cookie:"),
        "Cookie must be stripped on cross-origin redirect, got:\n{echoed}"
    );

    handle_a.join().expect("origin A thread finished");
    handle_b.join().expect("origin B thread finished");
}
