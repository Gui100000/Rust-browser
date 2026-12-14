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

/// Spawns a single-use or multi-request local HTTP/1.1 loopback server on an ephemeral port.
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
            let response_bytes = handler(&req_text);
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
        "Pure-Rust rustls-rustcrypto provider must expose cipher suites"
    );
    assert!(
        !provider.kx_groups.is_empty(),
        "Pure-Rust rustls-rustcrypto provider must expose key exchange groups"
    );

    let tls_config = super::build_pure_rust_tls_config(provider.clone())
        .expect("build_pure_rust_tls_config must succeed with webpki-roots");
    assert!(tls_config.alpn_protocols.is_empty());

    let fetcher = PureRustHttpFetcher::new().with_tls_crypto_provider(provider);
    assert!(fetcher.tls_client_config().is_ok());
}

#[cfg(not(feature = "net"))]
#[test]
fn https_returns_tls_feature_disabled_without_net_feature() {
    let (base_url, handle) = spawn_mock_server(1, |_| Vec::new());
    let https_url = base_url.replacen("http://", "https://", 1);
    let fetcher = PureRustHttpFetcher::new().with_allow_loopback_for_tests(true);
    let err = fetcher
        .get(&https_url)
        .expect_err("HTTPS must report TlsFeatureDisabled when `net` feature is off");
    assert!(matches!(err, HttpFetchError::TlsFeatureDisabled { .. }));
    handle.join().expect("server thread finished");
}
