//! End-to-end integration and security regression tests for the bounded two-phase
//! Pure-Rust subresource loader and load-time script execution pipeline.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use web_engine::net::FetchCancellation;
use web_engine::{
    BlockDecision, ContentBlocker, DomDocument, DomNodeData, EngineNavigationPolicy,
    FetchedPageMetadata, FetchedSubresourceBundle, HttpFetchError, HttpFetcher, HttpRequest,
    HttpResponse, HttpResponseMetadata, InMemoryHttpFetcher, PureRustHttpFetcher,
    PureRustWebEngine, ScriptResource, StylesheetResource, SubresourceBudget, WebEngineBackend,
};

/// Builds a minimal valid PNG header with explicit `(width, height)` in the `IHDR` chunk.
fn minimal_png_bytes(width: u32, height: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(33);
    bytes.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    bytes.extend_from_slice(&13u32.to_be_bytes());
    bytes.extend_from_slice(b"IHDR");
    bytes.extend_from_slice(&width.to_be_bytes());
    bytes.extend_from_slice(&height.to_be_bytes());
    bytes.extend_from_slice(&[8, 6, 0, 0, 0]); // bit depth, color type, compression, filter, interlace
    bytes.extend_from_slice(&[0, 0, 0, 0]); // placeholder CRC
    bytes
}

struct RecordingFetcher {
    routes: Mutex<BTreeMap<String, HttpResponse>>,
    requested_urls: Arc<Mutex<Vec<String>>>,
}

impl RecordingFetcher {
    fn new() -> (Self, Arc<Mutex<Vec<String>>>) {
        let requested_urls = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                routes: Mutex::new(BTreeMap::new()),
                requested_urls: Arc::clone(&requested_urls),
            },
            requested_urls,
        )
    }

    fn insert_text(&self, url: &str, final_url: &str, content_type: &str, body: &str) {
        self.insert_bytes(url, final_url, content_type, body.as_bytes().to_vec());
    }

    fn insert_bytes(&self, url: &str, final_url: &str, content_type: &str, body: Vec<u8>) {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), content_type.to_owned());
        self.routes.lock().unwrap().insert(
            url.to_owned(),
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(final_url.to_owned(), 200, headers),
                body,
            },
        );
    }
}

impl HttpFetcher for RecordingFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.requested_urls
            .lock()
            .unwrap()
            .push(request.url.clone());
        self.routes
            .lock()
            .unwrap()
            .get(&request.url)
            .cloned()
            .ok_or_else(|| HttpFetchError::Io {
                redacted_url: request.url.clone(),
                reason: "not found".to_owned(),
            })
    }
}

struct HostListBlocker {
    blocked_substrings: Vec<String>,
}

impl ContentBlocker for HostListBlocker {
    fn check_request(
        &self,
        request_url: &str,
        _source_url: &str,
        _request_type: &str,
    ) -> BlockDecision {
        for needle in &self.blocked_substrings {
            if request_url.contains(needle.as_str()) {
                return BlockDecision::block(format!("||{needle}^"));
            }
        }
        BlockDecision::allow()
    }
}

#[test]
fn dom_resource_discovery_extracts_ordered_stylesheets_scripts_and_images() {
    let html = r#"<!doctype html>
<html>
<head>
  <style>.a { color: #111111; }</style>
  <link rel="stylesheet" href="/css/theme.css" media="screen">
  <link rel="alternate stylesheet" href="/css/alt.css">
  <style>.b { color: #222222; }</style>
  <script type="application/json">{"ignored": true}</script>
  <script src="/js/first.js"></script>
  <script>globalThis.inlineStep = 2;</script>
  <template><img src="/inside-template.png"><script src="/inside-template.js"></script></template>
</head>
<body>
  <img src="images/hero.png" alt="Hero">
  <script src="js/third.js" type="text/javascript; charset=utf-8"></script>
</body>
</html>"#;

    let doc = DomDocument::parse_html(html);
    assert_eq!(doc.resources.stylesheets.len(), 3);
    assert!(matches!(
        &doc.resources.stylesheets[0],
        StylesheetResource::Inline { css, .. } if css.contains("#111111")
    ));
    assert!(matches!(
        &doc.resources.stylesheets[1],
        StylesheetResource::External { href, media, .. }
            if href == "/css/theme.css" && media.as_deref() == Some("screen")
    ));
    assert!(matches!(
        &doc.resources.stylesheets[2],
        StylesheetResource::Inline { css, .. } if css.contains("#222222")
    ));

    assert_eq!(doc.resources.scripts.len(), 3);
    assert!(matches!(
        &doc.resources.scripts[0],
        ScriptResource::External { src, .. } if src == "/js/first.js"
    ));
    assert!(matches!(
        &doc.resources.scripts[1],
        ScriptResource::Inline { source, .. } if source.contains("inlineStep")
    ));
    assert!(matches!(
        &doc.resources.scripts[2],
        ScriptResource::External { src, .. } if src == "js/third.js"
    ));

    assert_eq!(doc.resources.images.len(), 1);
    assert_eq!(doc.resources.images[0].src, "images/hero.png");
    assert_eq!(doc.resources.images[0].alt.as_deref(), Some("Hero"));
}

#[test]
fn e2e_local_http_server_loads_external_css_ordered_scripts_and_image() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback test server");
    let addr = listener.local_addr().expect("local addr");
    let png_bytes = minimal_png_bytes(320, 180);
    let png_for_server = png_bytes.clone();

    let server_handle = thread::spawn(move || {
        // Handle up to 6 requests: /start (302), /articles/post.html, /robots.txt,
        // /assets/theme.css, /assets/boot.js, /articles/banner.png.
        for _ in 0..6 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                continue;
            }
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr).unwrap_or(0) == 0 || hdr == "\r\n" || hdr == "\n" {
                    break;
                }
            }
            let path = req_line.split_whitespace().nth(1).unwrap_or("/");
            match path {
                "/start" => {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: /articles/post.html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                }
                "/articles/post.html" => {
                    let html = r#"<!doctype html>
<html>
<head>
  <title>Live Page</title>
  <style>#title { color: #111111; font-size: 16px; }</style>
  <link rel="stylesheet" href="../assets/theme.css">
  <style>#title { font-weight: 700; }</style>
  <script src="../assets/boot.js"></script>
  <script>
    globalThis.order.push("inline");
    document.setText(2, "Script Order: " + globalThis.order.join("->"));
  </script>
</head>
<body>
  <h1 id="title">Initial Heading</h1>
  <img id="hero" src="banner.png" alt="Banner">
</body>
</html>"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        html.len(),
                        html
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                "/robots.txt" => {
                    let body = "User-agent: *\nAllow: /\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                "/assets/theme.css" => {
                    let css = "#title { color: #cc2244; font-size: 28px; }";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        css.len(),
                        css
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                "/assets/boot.js" => {
                    let js = r#"globalThis.order = ["external"];"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        js.len(),
                        js
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                "/articles/banner.png" => {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        png_for_server.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(&png_for_server);
                }
                _ => {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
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

    let url = format!("http://{addr}/start");
    let meta = engine
        .fetch_and_load_url(&url)
        .expect("live HTTP navigation with subresources must succeed");
    assert_eq!(
        meta.response.final_url,
        format!("http://{addr}/articles/post.html")
    );

    // 1. External CSS applied in document order (overrode #111111 -> #cc2244 and 16px -> 28px,
    //    while later inline <style> kept font-weight: 700).
    let title_node = engine
        .dom()
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("title")))
        .expect("title element must exist");
    assert_eq!(
        title_node.computed_style.color,
        Some([0xCC, 0x22, 0x44, 0xFF])
    );
    assert_eq!(title_node.computed_style.font_size, Some(28.0));
    assert_eq!(title_node.computed_style.font_weight, 700);

    // 2. External image retained with decoded intrinsic PNG dimensions reflected in layout bounds.
    assert_eq!(engine.fetched_images().len(), 1);
    let img_asset = engine.fetched_images().values().next().unwrap();
    assert_eq!(img_asset.bytes, png_bytes);
    assert_eq!(img_asset.intrinsic_dimensions, Some((320, 180)));

    let graph = engine.extract_semantic_graph();
    let img_semantic = graph
        .nodes
        .values()
        .find(|n| n.text == "Banner" || n.attributes.get("id").map(String::as_str) == Some("hero"))
        .expect("image semantic node must exist");
    let img_bounds = img_semantic.bounds.expect("image bounds must be computed");
    assert!((img_bounds.width - 320.0).abs() < 0.01);
    assert!((img_bounds.height - 180.0).abs() < 0.01);

    // 3. When JS feature is enabled, external + inline scripts executed in document order and
    //    flushed DOM mutations into SemanticGraph.
    #[cfg(feature = "js")]
    {
        let heading = graph
            .nodes
            .values()
            .find(|n| n.text.contains("Script Order:"))
            .expect("load-time scripts must flush DOM mutation into SemanticGraph");
        assert_eq!(heading.text, "Script Order: external->inline");
    }

    let _ = server_handle.join();
}

#[test]
fn security_regression_blocks_ssrf_https_downgrade_and_adblocked_subresources() {
    let (fetcher, requested_urls) = RecordingFetcher::new();
    let html = r#"<!doctype html>
<html>
<head>
  <title>Security Page</title>
  <link rel="stylesheet" href="https://safe.example/app.css">
  <link rel="stylesheet" href="http://insecure.example/downgrade.css">
  <link rel="stylesheet" href="http://127.0.0.1:8080/internal.css">
  <link rel="stylesheet" href="https://ads.example/banner.css">
  <script src="https://169.254.169.254/latest/meta-data"></script>
  <script src="https://cdn.example/redirect-downgrade.js"></script>
  <script src="https://ads.example/tracker.js"></script>
  <img src="http://[::1]/secret.png" alt="Secret">
  <img src="https://ads.example/pixel.png" alt="Pixel">
</head>
<body><p id="body">Content</p></body>
</html>"#;

    fetcher.insert_text(
        "https://safe.example/page",
        "https://safe.example/page",
        "text/html",
        html,
    );
    fetcher.insert_text(
        "https://safe.example/app.css",
        "https://safe.example/app.css",
        "text/css",
        "#body { color: #008800; }",
    );
    // Simulates an HTTPS subresource that redirects to plain HTTP (downgrade redirect).
    fetcher.insert_text(
        "https://cdn.example/redirect-downgrade.js",
        "http://cdn.example/downgraded.js",
        "application/javascript",
        "globalThis.pwned = true;",
    );

    let blocker = HostListBlocker {
        blocked_substrings: vec!["ads.example".to_owned()],
    };
    let mut engine = PureRustWebEngine::new()
        .with_navigation_policy(EngineNavigationPolicy::default())
        .with_content_blocker(Box::new(blocker))
        .with_http_fetcher(Box::new(fetcher));

    engine
        .fetch_and_load_url("https://safe.example/page")
        .expect("main document load must succeed while blocking unsafe subresources");

    // Safe stylesheet applied.
    let body_node = engine
        .dom()
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("body")))
        .unwrap();
    assert_eq!(
        body_node.computed_style.color,
        Some([0x00, 0x88, 0x00, 0xFF])
    );

    // Blocked private-network, downgrade, and adblocked URLs were NEVER sent to the fetcher.
    let sent = requested_urls.lock().unwrap().clone();
    assert!(sent.iter().any(|u| u == "https://safe.example/app.css"));
    assert!(
        !sent.iter().any(|u| u.contains("127.0.0.1")
            || u.contains("169.254.169.254")
            || u.contains("[::1]")
            || u.contains("insecure.example")
            || u.contains("ads.example")),
        "SSRF, downgrade, and adblocked URLs must be blocked before network I/O; sent={sent:?}"
    );
    assert!(engine.fetched_images().is_empty());

    // Redirect-downgraded JS must NOT have executed.
    #[cfg(feature = "js")]
    {
        let pwned = engine
            .evaluate_script("typeof globalThis.pwned")
            .expect("eval succeeds");
        assert_eq!(pwned, "undefined");
    }
}

#[test]
fn subresource_budgets_and_script_error_isolation_degrade_gracefully() {
    let fetcher = InMemoryHttpFetcher::new()
        .with_html(
            "https://budget.example/",
            r#"<!doctype html>
<html>
<head>
  <link rel="stylesheet" href="/ok.css">
  <link rel="stylesheet" href="/too-big.css">
  <link rel="stylesheet" href="/over-count.css">
  <script>throw new Error("boom in script 0");</script>
  <script>document.setText(2, "Recovered After Error");</script>
</head>
<body>
  <h1 id="headline">Before</h1>
</body>
</html>"#,
            BTreeMap::new(),
        )
        .with_response(
            "https://budget.example/ok.css",
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    "https://budget.example/ok.css".to_owned(),
                    200,
                    BTreeMap::new(),
                ),
                body: b"#headline { color: #224466; }".to_vec(),
            },
        )
        .with_response(
            "https://budget.example/too-big.css",
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    "https://budget.example/too-big.css".to_owned(),
                    200,
                    BTreeMap::new(),
                ),
                body: vec![b'a'; 512],
            },
        )
        .with_response(
            "https://budget.example/over-count.css",
            HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    "https://budget.example/over-count.css".to_owned(),
                    200,
                    BTreeMap::new(),
                ),
                body: b"#headline { color: #ff0000; }".to_vec(),
            },
        );

    let budget = SubresourceBudget {
        max_subresources: 1,
        max_resource_bytes: 128,
        max_total_bytes: 128,
    };
    let mut engine = PureRustWebEngine::new()
        .with_subresource_budget(budget)
        .with_http_fetcher(Box::new(fetcher));

    engine
        .fetch_and_load_url("https://budget.example/")
        .expect("budget-capped navigation must still succeed");

    // First stylesheet applied; subsequent ones skipped due to count/byte budgets.
    let headline = engine
        .dom()
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("headline")))
        .unwrap();
    assert_eq!(
        headline.computed_style.color,
        Some([0x22, 0x44, 0x66, 0xFF])
    );

    // Budget diagnostic recorded.
    let diags = engine.diagnostics();
    assert!(
        diags
            .iter()
            .any(|d| d.feature == "subresource-budget-count"),
        "expected budget diagnostic, got {diags:?}"
    );

    // Per-script error isolation: script 0 threw, recorded warning diagnostic, and script 1 ran.
    #[cfg(feature = "js")]
    {
        assert!(
            diags.iter().any(|d| d.feature == "inline-script[0]"),
            "expected non-fatal script error diagnostic, got {diags:?}"
        );
        let graph = engine.extract_semantic_graph();
        assert!(
            graph
                .nodes
                .values()
                .any(|n| n.text == "Recovered After Error"),
            "subsequent script must still execute after earlier script throws"
        );
    }
}

#[test]
fn commit_fetched_page_with_subresources_revalidates_bundle_against_policy() {
    let mut engine =
        PureRustWebEngine::new().with_navigation_policy(EngineNavigationPolicy::default());
    let html = r#"<html><head><link rel="stylesheet" href="http://127.0.0.1/evil.css"></head><body><p id="p">Hi</p></body></html>"#;
    let resources = DomDocument::discover_resources(html);
    let link_node_id = match resources.stylesheets.first().unwrap() {
        StylesheetResource::External { node_id, .. } => *node_id,
        StylesheetResource::Inline { .. } => panic!("expected external link"),
    };

    let mut malicious_bundle = FetchedSubresourceBundle::default();
    malicious_bundle.stylesheets.insert(
        link_node_id,
        (
            "http://127.0.0.1/evil.css".to_owned(),
            "#p { color: #ff0000; }".to_owned(),
        ),
    );
    let metadata = FetchedPageMetadata {
        response: HttpResponseMetadata::from_headers(
            "https://trusted.example/".to_owned(),
            200,
            BTreeMap::new(),
        ),
        robots_txt: None,
    };

    engine
        .commit_fetched_page_with_subresources(
            "https://trusted.example/",
            html,
            metadata,
            malicious_bundle,
        )
        .expect("commit succeeds after stripping disallowed subresources");

    let p_node = engine
        .dom()
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("p")))
        .unwrap();
    assert_eq!(
        p_node.computed_style.color, None,
        "private-network stylesheet injected into bundle must be stripped on commit"
    );
}

#[test]
fn fetch_remote_document_with_subresources_respects_cancellation_between_assets() {
    struct CancellingFetcher {
        cancel: FetchCancellation,
    }

    impl HttpFetcher for CancellingFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            if request.url == "https://cancel.example/page" {
                return Ok(HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        request.url.clone(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: br#"<html><head><link rel="stylesheet" href="/a.css"><link rel="stylesheet" href="/b.css"></head><body></body></html>"#.to_vec(),
                });
            }
            if request.url == "https://cancel.example/a.css" {
                self.cancel.cancel();
                return Ok(HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        request.url.clone(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: b"body { color: #111111; }".to_vec(),
                });
            }
            Err(HttpFetchError::Io {
                redacted_url: request.url.clone(),
                reason: "unexpected request after cancellation".to_owned(),
            })
        }
    }

    let cancel = FetchCancellation::new();
    let fetcher = CancellingFetcher {
        cancel: cancel.clone(),
    };
    let err = PureRustWebEngine::fetch_remote_document_with_subresources_cancellable(
        &fetcher,
        &EngineNavigationPolicy::default(),
        None,
        "https://cancel.example/page",
        &cancel,
        SubresourceBudget::default(),
    )
    .expect_err("cancellation mid-subresource fetch must abort navigation");
    assert!(err.to_string().contains("cancelled"));
}

#[test]
fn prepared_document_single_parse_matches_legacy_commit_and_applies_mutating_scripts() {
    use web_engine::DomDocument;

    let html = r#"<!doctype html>
    <html>
      <head>
        <title>Single Parse Demo</title>
        <link rel="stylesheet" href="/theme.css">
        <script src="/a.js"></script>
        <script>
          if (typeof globalThis.order === 'undefined') { globalThis.order = []; }
          globalThis.order.push('inline:' + document.title);
          throw new Error('non-fatal inline failure');
        </script>
        <script src="/b.js"></script>
      </head>
      <body>
        <main>
          <h1>Original Heading</h1>
          <img src="/logo.png" alt="Logo">
        </main>
      </body>
    </html>"#;

    // Verify parse_html_uncomputed parses resources without computing CSS cascade.
    let uncomputed = DomDocument::parse_html_uncomputed(html);
    assert_eq!(uncomputed.resources, DomDocument::discover_resources(html));
    assert_eq!(uncomputed.title().as_deref(), Some("Single Parse Demo"));

    let (fetcher, _) = RecordingFetcher::new();
    fetcher.insert_text(
        "https://single.example/index.html",
        "https://single.example/index.html",
        "text/html",
        html,
    );
    fetcher.insert_text(
        "https://single.example/theme.css",
        "https://single.example/theme.css",
        "text/css",
        "h1 { font-size: 32px; color: #112233; }",
    );
    fetcher.insert_text(
        "https://single.example/a.js",
        "https://single.example/a.js",
        "application/javascript",
        "globalThis.order = ['ext-a'];",
    );
    fetcher.insert_text(
        "https://single.example/b.js",
        "https://single.example/b.js",
        "application/javascript",
        "globalThis.order.push('ext-b'); document.setText(2, 'Mutated By Script');",
    );
    fetcher.insert_bytes(
        "https://single.example/logo.png",
        "https://single.example/logo.png",
        "image/png",
        minimal_png_bytes(120, 48),
    );

    let policy = EngineNavigationPolicy::default();
    let cancel = FetchCancellation::new();
    let prepared = PureRustWebEngine::fetch_prepared_document_cancellable(
        &fetcher,
        &policy,
        None,
        "https://single.example/index.html",
        &cancel,
        SubresourceBudget::default(),
    )
    .expect("prepared fetch should succeed");

    let mut prepared_engine = PureRustWebEngine::new();
    prepared_engine
        .commit_prepared_document("https://single.example/index.html", prepared)
        .expect("prepared commit should succeed");

    let mut fetch_and_load_engine = PureRustWebEngine::new().with_http_fetcher(Box::new(fetcher));
    fetch_and_load_engine
        .fetch_and_load_url("https://single.example/index.html")
        .expect("fetch_and_load_url should succeed");

    let graph_a = prepared_engine.extract_semantic_graph();
    let graph_b = fetch_and_load_engine.extract_semantic_graph();
    assert_eq!(graph_a.merkle_root_hash(), graph_b.merkle_root_hash());
    assert_eq!(
        prepared_engine.diagnostics(),
        fetch_and_load_engine.diagnostics()
    );
    #[cfg(feature = "js")]
    {
        assert!(
            graph_a
                .nodes
                .values()
                .any(|n| n.text.contains("Mutated By Script")),
            "load-time script DOM mutation must be reflected in final SemanticGraph"
        );
        assert!(
            prepared_engine
                .diagnostics()
                .iter()
                .any(|d| d.feature.starts_with("inline-script[")),
            "non-fatal inline script error must be preserved as a CompatibilityDiagnostic"
        );
        assert_eq!(
            prepared_engine
                .evaluate_script("globalThis.order.join(',')")
                .expect("script order should persist"),
            "ext-a,inline:Single Parse Demo,ext-b"
        );
    }
    #[cfg(not(feature = "js"))]
    {
        assert!(
            graph_a
                .nodes
                .values()
                .any(|n| n.text.contains("Original Heading")),
            "without JS feature, original heading text should remain intact"
        );
    }
}

#[test]
fn duplicate_subresource_urls_fetch_once_populate_all_nodes_and_charge_budget_once() {
    let html = r#"<!doctype html>
    <html>
      <head>
        <link rel="stylesheet" href="/shared.css">
        <link rel="stylesheet" href="https://dedup.example/shared.css">
        <script src="/shared.js"></script>
        <script src="./shared.js"></script>
      </head>
      <body>
        <img src="/icon.png" alt="Icon 1">
        <img src="https://dedup.example/icon.png" alt="Icon 2">
        <img src="./icon.png" alt="Icon 3">
      </body>
    </html>"#;

    let css = "body { color: #123456; }";
    let js = "globalThis.hits = (globalThis.hits || 0) + 1;";
    let png = minimal_png_bytes(32, 32);

    let (fetcher, requested) = RecordingFetcher::new();
    fetcher.insert_text(
        "https://dedup.example/page",
        "https://dedup.example/page",
        "text/html",
        html,
    );
    fetcher.insert_text(
        "https://dedup.example/shared.css",
        "https://dedup.example/shared.css",
        "text/css",
        css,
    );
    fetcher.insert_text(
        "https://dedup.example/shared.js",
        "https://dedup.example/shared.js",
        "application/javascript",
        js,
    );
    fetcher.insert_bytes(
        "https://dedup.example/icon.png",
        "https://dedup.example/icon.png",
        "image/png",
        png.clone(),
    );

    // Budget of 3 unique assets is enough for all 7 DOM tags once deduplicated.
    let budget = SubresourceBudget {
        max_subresources: 3,
        max_resource_bytes: 1024,
        max_total_bytes: css.len() + js.len() + png.len(),
    };

    let prepared = PureRustWebEngine::fetch_prepared_document_cancellable(
        &fetcher,
        &EngineNavigationPolicy::default(),
        None,
        "https://dedup.example/page",
        &FetchCancellation::new(),
        budget,
    )
    .expect("deduplicated fetch should succeed");

    let calls = requested.lock().unwrap();
    let count_url = |u: &str| calls.iter().filter(|entry| entry.as_str() == u).count();
    assert_eq!(count_url("https://dedup.example/shared.css"), 1);
    assert_eq!(count_url("https://dedup.example/shared.js"), 1);
    assert_eq!(count_url("https://dedup.example/icon.png"), 1);

    // Every referencing DomNodeId is populated while SubresourceBudget is charged once per unique URL.
    assert_eq!(prepared.subresources.stylesheets.len(), 2);
    assert_eq!(prepared.subresources.scripts.len(), 2);
    assert_eq!(prepared.subresources.images.len(), 3);
    assert_eq!(prepared.subresources.fetched_count, 3);
    assert_eq!(
        prepared.subresources.total_bytes_fetched,
        css.len() + js.len() + png.len()
    );
}

#[test]
fn concurrent_subresource_fetch_runs_four_workers_in_parallel_and_enforces_priority_budget() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    struct BarrierFetcher {
        barrier: Arc<Barrier>,
        in_flight: Arc<AtomicUsize>,
        peak_in_flight: Arc<AtomicUsize>,
    }

    impl HttpFetcher for BarrierFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            if request.url == "https://parallel.example/page" {
                let html = r#"<!doctype html>
                <html>
                  <head>
                    <link rel="stylesheet" href="/s1.css">
                    <link rel="stylesheet" href="/s2.css">
                    <script src="/j1.js"></script>
                  </head>
                  <body>
                    <img src="/i1.png" alt="One">
                    <img src="/i2.png" alt="Two">
                  </body>
                </html>"#;
                return Ok(HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        request.url.clone(),
                        200,
                        BTreeMap::new(),
                    ),
                    body: html.as_bytes().to_vec(),
                });
            }

            if request.url == "https://parallel.example/robots.txt" {
                return Ok(HttpResponse {
                    metadata: HttpResponseMetadata::from_headers(
                        request.url.clone(),
                        404,
                        BTreeMap::new(),
                    ),
                    body: Vec::new(),
                });
            }

            let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak_in_flight.fetch_max(active, Ordering::SeqCst);

            // The first 4 unique subresources MUST arrive at the barrier concurrently to proceed.
            if matches!(
                request.url.as_str(),
                "https://parallel.example/s1.css"
                    | "https://parallel.example/s2.css"
                    | "https://parallel.example/j1.js"
                    | "https://parallel.example/i1.png"
            ) {
                self.barrier.wait();
            }

            self.in_flight.fetch_sub(1, Ordering::SeqCst);

            let body = if request.url.ends_with(".png") {
                minimal_png_bytes(16, 16)
            } else if request.url.ends_with(".css") {
                b"body { margin: 0; }".to_vec()
            } else {
                b"globalThis.ok = true;".to_vec()
            };

            Ok(HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    request.url.clone(),
                    200,
                    BTreeMap::new(),
                ),
                body,
            })
        }
    }

    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));
    let fetcher = BarrierFetcher {
        barrier: Arc::new(Barrier::new(4)),
        in_flight: Arc::clone(&in_flight),
        peak_in_flight: Arc::clone(&peak_in_flight),
    };

    // Budget of 4 allows both stylesheets, the script, and the first image, deterministically
    // skipping the 5th asset (i2.png) in document priority order.
    let budget = SubresourceBudget {
        max_subresources: 4,
        max_resource_bytes: 4096,
        max_total_bytes: 16_384,
    };

    let prepared = PureRustWebEngine::fetch_prepared_document_cancellable(
        &fetcher,
        &EngineNavigationPolicy::default(),
        None,
        "https://parallel.example/page",
        &FetchCancellation::new(),
        budget,
    )
    .expect("4-worker concurrent fetch should complete");

    assert_eq!(
        peak_in_flight.load(Ordering::SeqCst),
        4,
        "up to 4 subresources must execute concurrently without exceeding the 4-worker cap"
    );
    assert_eq!(prepared.subresources.fetched_count, 4);
    assert_eq!(prepared.subresources.stylesheets.len(), 2);
    assert_eq!(prepared.subresources.scripts.len(), 1);
    assert_eq!(prepared.subresources.images.len(), 1);
    assert!(
        prepared
            .subresources
            .images
            .values()
            .all(|img| img.url.ends_with("/i1.png")),
        "deterministic priority assembly must keep i1.png and skip i2.png"
    );
}

#[test]
fn concurrent_subresource_cancellation_aborts_all_in_flight_sockets_immediately() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr");
    let base = format!("http://127.0.0.1:{}", addr.port());

    let stalled_count = Arc::new(AtomicUsize::new(0));
    let (all_stalled_tx, all_stalled_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));

    let server_stalled = Arc::clone(&stalled_count);
    let server = thread::spawn(move || {
        let mut held_streams = Vec::new();
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");

            if path == "/" {
                let html = r#"<!doctype html>
                <html><head>
                  <link rel="stylesheet" href="/stall-1.css">
                  <link rel="stylesheet" href="/stall-2.css">
                  <script src="/stall-3.js"></script>
                </head><body>
                  <img src="/stall-4.png" alt="Stall">
                </body></html>"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    html.len(),
                    html
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            } else if path == "/robots.txt" {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = stream.flush();
            } else {
                // Hold all 4 concurrent subresource sockets open without sending a response.
                held_streams.push(stream);
                if server_stalled.fetch_add(1, Ordering::SeqCst) + 1 == 4 {
                    let _ = all_stalled_tx.send(());
                    let _ = release_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5));
                    break;
                }
            }
        }
    });

    let policy = EngineNavigationPolicy {
        block_private_networks: false,
        ..EngineNavigationPolicy::default()
    };
    let fetcher = PureRustHttpFetcher::new().with_navigation_policy(policy.clone());
    let cancel = FetchCancellation::new();
    let cancel_for_fetch = cancel.clone();
    let url = format!("{base}/");

    let fetch_thread = thread::spawn(move || {
        PureRustWebEngine::fetch_prepared_document_cancellable(
            &fetcher,
            &policy,
            None,
            &url,
            &cancel_for_fetch,
            SubresourceBudget::default(),
        )
    });

    all_stalled_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("all 4 concurrent subresource sockets should reach the server");

    let cancel_started = Instant::now();
    cancel.cancel();

    let result = fetch_thread
        .join()
        .expect("fetch thread must join cleanly without leaking workers");
    let elapsed = cancel_started.elapsed();
    let _ = release_tx.send(());
    let _ = server.join();

    let err = result.expect_err("cancelling 4 in-flight sockets must abort navigation");
    assert!(
        err.to_string().contains("cancelled"),
        "expected cancelled error, got: {err}"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "multi-socket cancellation must abort promptly, took {elapsed:?}"
    );
}
