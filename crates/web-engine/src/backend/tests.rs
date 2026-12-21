use std::path::{Path, PathBuf};

use crate::adblock::{BlockDecision, ContentBlocker};
use crate::diagnostics::CompatibilitySeverity;
use crate::layout::LayoutViewport;
use crate::render::RenderMode;
use crate::wasm::{ValidatingWasmRuntime, WasmExecutionLimits, WasmRuntime, WasmRuntimeKind};

use super::policy::{
    format_canonical_file_url, normalize_canonical_path, parse_file_url_path,
    strip_windows_verbatim_prefix,
};
use super::*;
use crate::diagnostics::WebFeatureCategory;

#[test]
fn mock_engine_navigates_and_builds_set_of_mark() {
    let mut engine = MockWebEngine::new();
    engine
        .navigate("https://rust-lang.org")
        .expect("navigation should succeed");

    assert_eq!(engine.current_url(), "https://rust-lang.org");
    let graph = engine.extract_semantic_graph();
    assert_eq!(graph.nodes.len(), 2);

    let som = engine.capture_set_of_mark(1280, 720);
    assert_eq!(som.items.len(), 1);
    assert_eq!(som.items[0].mark_id, 1);
    assert_eq!(som.items[0].node_id, NodeId(2));
    assert_eq!(som.items[0].role, AriaRole::Button);
    assert_eq!(som.items[0].label, "Continue");
}

#[test]
fn pure_rust_engine_parses_html_emits_som_diffs_and_diagnostics() {
    let mut engine = PureRustWebEngine::new();
    let html_v1 = r#"<!doctype html>
    <html>
      <head>
        <title>Checkout</title>
        <style>.legacy { display: -webkit-box; }</style>
      </head>
      <body>
        <main>
          <h1>Order Summary</h1>
          <a href="/cart">Back to Cart</a>
          <button style="width: 160px; height: 44px;">Pay Now</button>
        </main>
      </body>
    </html>"#;

    engine.load_html("https://shop.example.org/checkout", html_v1);
    assert!(engine.take_semantic_diff().is_none());

    let som = engine.capture_set_of_mark(1280, 720);
    assert_eq!(som.items.len(), 2);
    assert!(
        som.items
            .iter()
            .any(|i| i.role == AriaRole::Button && i.label == "Pay Now")
    );
    assert!(
        som.items
            .iter()
            .any(|i| i.role == AriaRole::Link && i.label == "Back to Cart")
    );

    let diags = engine.diagnostics();
    assert!(
        diags
            .iter()
            .any(|d| d.category == WebFeatureCategory::NonStandardCss)
    );

    let html_v2 = html_v1.replace("Pay Now", "Processing...");
    engine.load_html("https://shop.example.org/checkout", &html_v2);
    let diff = engine
        .take_semantic_diff()
        .expect("second snapshot should emit incremental diff");
    assert!(!diff.is_empty());
    assert!(diff.modified.iter().any(|n| n.text == "Processing..."));
}

#[cfg(feature = "js")]
#[test]
fn pure_rust_engine_evaluates_js_with_boa() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://example.org",
        "<html><head><title>JS Page</title></head><body></body></html>",
    );
    let res = engine
        .evaluate_script("document.title + ':' + (6 * 7)")
        .expect("boa eval should succeed");
    assert_eq!(res, "JS Page:42");
}

#[cfg(feature = "js")]
#[test]
fn pure_rust_engine_persists_js_state_and_closures_and_resets_on_navigation() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://example.org/page-a",
        "<html><head><title>Page A</title></head><body></body></html>",
    );

    // Global state persists across consecutive evaluate_script calls.
    assert_eq!(
        engine
            .evaluate_script("globalThis.x = 41")
            .expect("setting globalThis.x should succeed"),
        "41"
    );
    assert_eq!(
        engine
            .evaluate_script("globalThis.x + 1")
            .expect("reading globalThis.x should succeed"),
        "42"
    );

    // Closures and functions persist across consecutive evaluations in the same document.
    engine
        .evaluate_script(
            "function makeCounter(start) { let n = start; return () => ++n; } globalThis.counter = makeCounter(10);",
        )
        .expect("defining closure should succeed");
    assert_eq!(
        engine.evaluate_script("globalThis.counter()").unwrap(),
        "11"
    );
    assert_eq!(
        engine.evaluate_script("globalThis.counter()").unwrap(),
        "12"
    );

    // Adversarial scripts fail cleanly and leave the persistent realm healthy.
    assert!(matches!(
        engine.evaluate_script("while (true) {}"),
        Err(EngineError::ScriptError(_))
    ));
    assert!(matches!(
        engine.evaluate_script("(function f() { return f(); })()"),
        Err(EngineError::ScriptError(_))
    ));
    assert_eq!(
        engine
            .evaluate_script("globalThis.counter()")
            .expect("realm should remain healthy after adversarial scripts"),
        "13"
    );

    // Calling load_html resets the JS realm so state never leaks across pages.
    engine.load_html(
        "https://example.org/page-b",
        "<html><head><title>Page B</title></head><body></body></html>",
    );
    assert_eq!(
        engine.evaluate_script("typeof globalThis.x").unwrap(),
        "undefined"
    );
    assert_eq!(
        engine.evaluate_script("typeof globalThis.counter").unwrap(),
        "undefined"
    );
    assert_eq!(engine.evaluate_script("document.title").unwrap(), "Page B");

    // Top-level navigate also resets the JS realm.
    engine
        .evaluate_script("globalThis.secret = 'leak'")
        .unwrap();
    assert_eq!(engine.evaluate_script("globalThis.secret").unwrap(), "leak");
    engine
        .navigate("https://example.org/page-c")
        .expect("navigation should succeed");
    assert_eq!(
        engine.evaluate_script("typeof globalThis.secret").unwrap(),
        "undefined"
    );
}

#[cfg(feature = "js")]
#[test]
fn pure_rust_engine_enforces_default_js_limits_on_adversarial_scripts() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://example.org/\"quoted\"'single'\\\u{2028}\u{2029}",
        "<html><head><title>Adversarial</title></head><body></body></html>",
    );

    assert!(matches!(
        engine.evaluate_script("while (true) {}"),
        Err(EngineError::ScriptError(_))
    ));
    assert!(matches!(
        engine.evaluate_script("(function f() { return f(); })()"),
        Err(EngineError::ScriptError(_))
    ));
    assert!(matches!(
        engine.evaluate_script("({ toString() { while (true) {} } })"),
        Err(EngineError::ScriptError(_))
    ));
    assert!(matches!(
        engine.evaluate_script("({ [Symbol.toPrimitive]() { while (true) {} } })"),
        Err(EngineError::ScriptError(_))
    ));

    let oversized = "1+".repeat(crate::js::JsExecutionLimits::DEFAULT_MAX_SCRIPT_BYTES);
    assert!(matches!(
        engine.evaluate_script(&oversized),
        Err(EngineError::ScriptError(_))
    ));
}

#[cfg(not(feature = "js"))]
#[test]
fn pure_rust_engine_uses_disabled_js_runtime_without_js_feature() {
    let mut engine = PureRustWebEngine::new();
    let err = engine.evaluate_script("1 + 1").unwrap_err();
    assert!(matches!(err, EngineError::ScriptError(_)));
}

#[test]
fn pure_rust_engine_supports_custom_disabled_js_runtime() {
    let mut engine =
        PureRustWebEngine::new().with_js_runtime(Box::new(crate::js::DisabledJsRuntime));
    let err = engine.evaluate_script("1 + 1").unwrap_err();
    assert!(matches!(err, EngineError::ScriptError(_)));
}

#[test]
fn engines_block_ssrf_and_dangerous_schemes_without_mutating_state() {
    let mut pure = PureRustWebEngine::new();
    let mut mock = MockWebEngine::new();

    let forbidden_urls = [
        "http://169.254.169.254/ssrf-marker",
        "http://127.0.0.1:1/ssrf-marker",
        "http://[::1]/ssrf-marker",
        "http://[::ffff:127.0.0.1]/ssrf-marker",
        "http://10.0.0.1/ssrf-marker",
        "http://172.16.0.1/ssrf-marker",
        "http://192.168.1.1/ssrf-marker",
        "http://localhost/admin",
        "http://service.local/",
        "http://metadata.google.internal/",
        "file:///tmp/ssrf-marker",
        "javascript:void(0)",
        "data:text/html,<button>Injected</button>",
        "http://example.com@127.0.0.1/",
    ];

    for bad_url in forbidden_urls {
        assert!(
            matches!(
                pure.navigate(bad_url),
                Err(EngineError::NavigationFailed { .. })
            ),
            "PureRustWebEngine::navigate must reject '{bad_url}'"
        );
        assert_eq!(pure.current_url(), "about:blank");

        assert!(
            matches!(
                mock.navigate(bad_url),
                Err(EngineError::NavigationFailed { .. })
            ),
            "MockWebEngine::navigate must reject '{bad_url}'"
        );
        assert_eq!(mock.current_url(), "about:blank");
    }
}

#[test]
fn engine_policy_blocks_ipv6_transition_and_special_purpose_ssrf_and_allows_public_unicast() {
    use std::net::IpAddr;

    let policy = EngineNavigationPolicy::default();
    let mut pure = PureRustWebEngine::new();
    let mut mock = MockWebEngine::new();

    let blocked_urls = [
        // RFC 6052 well-known NAT64 (64:ff9b::/96) embedding forbidden IPv4
        "http://[64:ff9b::127.0.0.1]/ssrf-marker",
        "http://[64:ff9b::169.254.169.254]/ssrf-marker",
        "http://[64:ff9b::10.0.0.1]/ssrf-marker",
        "http://[64:ff9b::100.64.0.1]/ssrf-marker",
        // RFC 8215 local-use NAT64 (64:ff9b:1::/48) blocked unconditionally
        "http://[64:ff9b:1::127.0.0.1]/ssrf-marker",
        "http://[64:ff9b:1::93.184.216.34]/ssrf-marker",
        // RFC 2765 SIIT IPv4-translated (::ffff:0:0:0/96) embedding forbidden IPv4
        "http://[::ffff:0:127.0.0.1]/ssrf-marker",
        "http://[::ffff:0:169.254.169.254]/ssrf-marker",
        // RFC 3056 6to4 (2002::/16) embedding forbidden IPv4
        "http://[2002:7f00:0001::1]/ssrf-marker",
        "http://[2002:a9fe:a9fe::1]/ssrf-marker",
        "http://[2002:0a00:0001::1]/ssrf-marker",
        // RFC 4380 Teredo (2001::/32) blocked unconditionally
        "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/ssrf-marker",
        // Non-globally-routable special-purpose ranges
        "http://[100::1]/ssrf-marker",
        "http://[2001:db8::1]/ssrf-marker",
        "http://[2001:2::1]/ssrf-marker",
        "http://[fec0::1]/ssrf-marker",
        "http://[feff::1]/ssrf-marker",
    ];

    for bad_url in blocked_urls {
        let err = policy.validate_url(bad_url).err().unwrap_or_else(|| {
            panic!("EngineNavigationPolicy::validate_url must reject '{bad_url}'")
        });
        assert!(
            matches!(err, EngineError::NavigationFailed { ref url, .. } if url == "<redacted>"),
            "expected redacted NavigationFailed for '{bad_url}', got {err:?}"
        );
        let msg = err.to_string();
        assert!(
            !msg.contains("ssrf-marker") && !msg.contains("64:ff9b"),
            "error message must not leak raw URL: {msg}"
        );

        assert!(
            matches!(
                pure.navigate(bad_url),
                Err(EngineError::NavigationFailed { .. })
            ),
            "PureRustWebEngine::navigate must reject '{bad_url}'"
        );
        assert_eq!(pure.current_url(), "about:blank");

        assert!(
            matches!(
                mock.navigate(bad_url),
                Err(EngineError::NavigationFailed { .. })
            ),
            "MockWebEngine::navigate must reject '{bad_url}'"
        );
        assert_eq!(mock.current_url(), "about:blank");
    }

    let blocked_ips = [
        "64:ff9b::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::127.0.0.1",
        "64:ff9b:1::93.184.216.34",
        "::ffff:0:127.0.0.1",
        "::ffff:0:169.254.169.254",
        "2002:7f00:0001::1",
        "2002:a9fe:a9fe::1",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        "100::1",
        "2001:db8::1",
        "2001:2::1",
        "fec0::1",
        "feff::1",
    ];

    for ip_str in blocked_ips {
        let ip: IpAddr = IpAddr::V6(ip_str.parse().unwrap());
        assert!(
            matches!(
                policy.validate_resolved_ip(&ip),
                Err(EngineError::NavigationFailed { ref url, .. }) if url == "<redacted>"
            ),
            "expected resolved IPv6 {ip_str} to be blocked"
        );
    }

    // Public global unicast IPv6 and public IPv4-embedding transition addresses remain allowed.
    let allowed_urls = [
        "https://[2606:2800:220:1:248:1893:25c8:1946]/",
        "https://[2001:4860:4860::8888]/",
        "https://[64:ff9b::93.184.216.34]/",
        "https://[::ffff:0:93.184.216.34]/",
        "https://[2002:5db8:d822::1]/",
    ];

    for ok_url in allowed_urls {
        assert!(
            policy.validate_url(ok_url).is_ok(),
            "expected public IPv6 URL '{ok_url}' to be allowed"
        );
        assert!(
            pure.navigate(ok_url).is_ok(),
            "PureRustWebEngine::navigate should allow '{ok_url}'"
        );
    }

    for ip_str in [
        "2606:2800:220:1:248:1893:25c8:1946",
        "2001:4860:4860::8888",
        "64:ff9b::93.184.216.34",
        "::ffff:0:93.184.216.34",
        "2002:5db8:d822::1",
    ] {
        let ip: IpAddr = IpAddr::V6(ip_str.parse().unwrap());
        assert!(
            policy.validate_resolved_ip(&ip).is_ok(),
            "expected public IPv6 {ip_str} to be allowed"
        );
    }
}

#[test]
fn pure_rust_engine_escapes_html_in_fallback_markup_preventing_dom_injection() {
    let mut engine = PureRustWebEngine::new();
    let payload_url =
        "https://example.org/?q=<button>Injected</button><script>alert(1)</script>&a=\"b\"'c'";
    engine
        .navigate(payload_url)
        .expect("public https URL should navigate");

    let graph = engine.extract_semantic_graph();
    assert!(
        !graph.nodes.values().any(|n| n.role == AriaRole::Button),
        "HTML-bearing URL must not inject interactive Button nodes into SemanticGraph"
    );
    assert!(
        graph.title.contains("<button>Injected</button>"),
        "escaped text should decode as plain title text, got: {}",
        graph.title
    );
    let som = engine.capture_set_of_mark(1280, 720);
    assert!(
        som.items.is_empty(),
        "no injected interactive Set-of-Mark items should appear"
    );
}

fn path_to_file_url(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let normalized = trimmed.replace('\\', "/");
    if normalized.starts_with('/') {
        format!("file://{normalized}")
    } else {
        format!("file:///{normalized}")
    }
}

#[test]
fn pure_rust_engine_enforces_canonical_file_root_containment_when_enabled() {
    let base = std::env::temp_dir().join(format!(
        "rust_browser_engine_file_root_test_{}",
        std::process::id()
    ));
    let allowed_dir = base.join("allowed");
    let outside_dir = base.join("outside");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");
    std::fs::create_dir_all(&outside_dir).expect("create outside dir");

    let allowed_file = allowed_dir.join("page.html");
    let outside_file = outside_dir.join("secret.html");
    std::fs::write(
        &allowed_file,
        "<html><head><title>Local OK</title></head><body><h1>Safe Local</h1></body></html>",
    )
    .expect("write allowed file");
    std::fs::write(&outside_file, "<html><body>TOP SECRET</body></html>")
        .expect("write outside file");

    let policy =
        EngineNavigationPolicy::default().with_allowed_file_roots(vec![allowed_dir.clone()]);
    let mut engine = PureRustWebEngine::new().with_navigation_policy(policy);

    // Allowed file inside root loads cleanly and produces an idempotent RFC 8089 file:/// URL
    let ok_url = path_to_file_url(&allowed_file);
    engine
        .navigate(&ok_url)
        .expect("allowlisted local file should load");
    assert_eq!(engine.extract_semantic_graph().title, "Local OK");
    let canonical_url = engine.current_url().to_owned();
    assert!(
        canonical_url.starts_with("file:///"),
        "expected canonical file:/// URL, got: {canonical_url}"
    );
    engine
        .navigate(&canonical_url)
        .expect("canonical file:/// URL should be idempotent");
    assert_eq!(engine.current_url(), canonical_url);

    // RFC 8089 file://localhost/... for an allowlisted local file loads cleanly
    let localhost_url = ok_url.replacen("file:///", "file://localhost/", 1);
    engine
        .navigate(&localhost_url)
        .expect("allowlisted file://localhost/ URL should load");
    assert_eq!(engine.extract_semantic_graph().title, "Local OK");

    // Path traversal escaping root is blocked
    let traversal_url = format!("{}/../outside/secret.html", path_to_file_url(&allowed_dir));
    assert!(matches!(
        engine.navigate(&traversal_url),
        Err(EngineError::NavigationFailed { .. })
    ));
    assert_eq!(engine.extract_semantic_graph().title, "Local OK");

    // Direct outside file is blocked
    let outside_url = path_to_file_url(&outside_file);
    assert!(matches!(
        engine.navigate(&outside_url),
        Err(EngineError::NavigationFailed { .. })
    ));
    assert_eq!(engine.extract_semantic_graph().title, "Local OK");

    // Remote host, UNC network shares, and non-localhost authorities are blocked
    for blocked in [
        "file://evil.example/etc/passwd",
        "file://server/share/page.html",
        "file:////server/share/page.html",
        "file://localhost//server/share/page.html",
        "file://localhost:80/etc/passwd",
        "file://127.0.0.1/etc/passwd",
    ] {
        assert!(
            matches!(
                engine.navigate(blocked),
                Err(EngineError::NavigationFailed { .. })
            ),
            "expected '{blocked}' to be blocked"
        );
    }

    // Symlink escaping root is blocked
    #[cfg(unix)]
    {
        let link_path = allowed_dir.join("escape.html");
        std::os::unix::fs::symlink(&outside_file, &link_path).expect("create symlink");
        let symlink_url = path_to_file_url(&link_path);
        assert!(matches!(
            engine.navigate(&symlink_url),
            Err(EngineError::NavigationFailed { .. })
        ));
        assert_eq!(engine.extract_semantic_graph().title, "Local OK");
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn windows_file_url_parsing_normalizes_drive_paths_and_rejects_unc_or_malformed() {
    // Valid RFC 8089 Windows drive-letter file:// URLs
    assert_eq!(
        parse_file_url_path("///C:/Users/alice/index.html", true).unwrap(),
        r"C:\Users\alice\index.html"
    );
    assert_eq!(
        parse_file_url_path("///c:/Users/alice/index.html", true).unwrap(),
        r"c:\Users\alice\index.html"
    );
    assert_eq!(
        parse_file_url_path("//localhost/C:/Users/alice/index.html", true).unwrap(),
        r"C:\Users\alice\index.html"
    );
    assert_eq!(
        parse_file_url_path("//LOCALHOST/D:/docs/readme.md", true).unwrap(),
        r"D:\docs\readme.md"
    );
    assert_eq!(parse_file_url_path("///C:/", true).unwrap(), r"C:\");

    // Rejected UNC shares, device paths, non-localhost authorities, drive-relative paths, ADS, and backslashes
    for rejected in [
        "//server/share/file.txt",
        "////server/share/file.txt",
        "//localhost//server/share/file.txt",
        "////?/C:/Windows/win.ini",
        "////./PhysicalDrive0",
        "//127.0.0.1/C:/file.txt",
        "//localhost:80/C:/file.txt",
        "//localhost",
        "/C:/Users/alice/index.html",
        "///C:relative/file.txt",
        "///C:",
        "///1:/Users/alice/index.html",
        "///Windows/System32/cmd.exe",
        "///C:/allowed/index.html:Zone.Identifier",
        r"///C:\Users\alice\index.html",
        "///C:/allowed/index.html?query=1",
        "///C:/allowed/index.html#frag",
        "///C:/allowed/index.html\0",
    ] {
        assert!(
            matches!(
                parse_file_url_path(rejected, true),
                Err(EngineError::NavigationFailed { .. })
            ),
            "expected Windows file URL suffix '{rejected}' to be rejected"
        );
    }
}

#[test]
fn windows_verbatim_prefix_normalization_and_url_formatting() {
    assert_eq!(
        strip_windows_verbatim_prefix(r"\\?\C:\Users\alice\index.html").unwrap(),
        r"C:\Users\alice\index.html"
    );
    assert_eq!(
        strip_windows_verbatim_prefix(r"C:\Users\alice\index.html").unwrap(),
        r"C:\Users\alice\index.html"
    );
    assert_eq!(
        normalize_canonical_path(Path::new(r"\\?\C:\Users\alice\index.html"), true).unwrap(),
        PathBuf::from(r"C:\Users\alice\index.html")
    );
    assert_eq!(
        format_canonical_file_url(Path::new(r"\\?\C:\Users\alice\index.html"), true).unwrap(),
        "file:///C:/Users/alice/index.html"
    );
    assert_eq!(
        format_canonical_file_url(Path::new("/tmp/allowed/index.html"), false).unwrap(),
        "file:///tmp/allowed/index.html"
    );

    for rejected in [
        r"\\?\UNC\server\share\secret.txt",
        r"\\?\unc\server\share\secret.txt",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\file.txt",
        r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\file.txt",
        r"\\.\PhysicalDrive0",
        r"\\server\share\secret.txt",
        "//server/share/secret.txt",
    ] {
        assert!(
            matches!(
                strip_windows_verbatim_prefix(rejected),
                Err(EngineError::NavigationFailed { .. })
            ),
            "expected Windows canonical path '{rejected}' to be rejected"
        );
    }
}

#[test]
fn capture_set_of_mark_reuses_cached_layout_and_recomputes_on_viewport_mismatch() {
    let mut engine = PureRustWebEngine::new();
    let html = r#"<!doctype html>
    <html>
      <head><title>Viewport Cache</title></head>
      <body>
        <button>Primary Action Button With Very Long Label For Width Clamping</button>
        <div style="height: 400px;">Spacer</div>
        <a href="/footer">Footer Link</a>
      </body>
    </html>"#;

    engine.load_html("https://example.org/viewport", html);

    // Cache hit: matching viewport (1280x720) reuses cached `self.graph` directly.
    let cached_som = engine.capture_set_of_mark(1280, 720);
    assert_eq!(cached_som.viewport_width, 1280);
    assert_eq!(cached_som.viewport_height, 720);
    assert_eq!(cached_som.items.len(), 2);
    let expected_from_graph = build_set_of_mark_overlay(&engine.graph, 1280, 720);
    assert_eq!(cached_som, expected_from_graph);
    let wide_button_width = cached_som.items[0].bounds.width;
    assert!(wide_button_width > 200.0);

    // Cache miss: requesting a smaller viewport recomputes layout for 200x150
    // without mutating the engine's cached viewport or graph.
    let resized_som = engine.capture_set_of_mark(200, 150);
    assert_eq!(resized_som.viewport_width, 200);
    assert_eq!(resized_som.viewport_height, 150);
    assert_eq!(resized_som.items.len(), 1);
    assert!(resized_som.items[0].bounds.width <= 200.0);
    assert!(resized_som.items[0].bounds.width < wide_button_width);

    // Cached viewport remains unchanged after an ad-hoc resized capture.
    assert_eq!(engine.viewport_width, 1280);
    assert_eq!(engine.viewport_height, 720);
    assert_eq!(engine.capture_set_of_mark(1280, 720), cached_som);

    // Updating viewport via `set_viewport` refreshes the cache for 200x150.
    engine.set_viewport(200, 150);
    let after_resize_som = engine.capture_set_of_mark(200, 150);
    assert_eq!(after_resize_som, resized_som);
    assert_eq!(
        after_resize_som,
        build_set_of_mark_overlay(&engine.graph, 200, 150)
    );
}

#[test]
fn capture_set_of_mark_clips_to_viewport_excludes_hidden_and_marks_all_interactive_roles() {
    use crate::semantic::AriaStates;

    let mut engine = MockWebEngine::new();
    let mut graph = SemanticGraph::new("https://example.org/som", "SoM");

    // Partially visible on left/top edge -> clipped to (0, 0, 60, 30)
    graph.upsert_node(
        SemanticNode::new(NodeId(1), AriaRole::CheckBox, "Agree").with_bounds(BoundingBox {
            x: -40.0,
            y: -10.0,
            width: 100.0,
            height: 40.0,
        }),
    );
    // Partially visible on right/bottom edge of 400x300 -> clipped to (350, 270, 50, 30)
    graph.upsert_node(
        SemanticNode::new(NodeId(2), AriaRole::Radio, "Option A").with_bounds(BoundingBox {
            x: 350.0,
            y: 270.0,
            width: 120.0,
            height: 60.0,
        }),
    );
    // Fully visible ComboBox and Tab
    graph.upsert_node(
        SemanticNode::new(NodeId(3), AriaRole::ComboBox, "Country").with_bounds(BoundingBox {
            x: 20.0,
            y: 80.0,
            width: 140.0,
            height: 32.0,
        }),
    );
    graph.upsert_node(
        SemanticNode::new(NodeId(4), AriaRole::Tab, "General").with_bounds(BoundingBox {
            x: 20.0,
            y: 120.0,
            width: 90.0,
            height: 28.0,
        }),
    );
    // Off-screen (negative) -> excluded
    graph.upsert_node(
        SemanticNode::new(NodeId(5), AriaRole::Button, "Scrolled Above").with_bounds(BoundingBox {
            x: 10.0,
            y: -80.0,
            width: 100.0,
            height: 40.0,
        }),
    );
    // Off-screen (beyond viewport) -> excluded
    graph.upsert_node(
        SemanticNode::new(NodeId(6), AriaRole::Button, "Below Fold").with_bounds(BoundingBox {
            x: 10.0,
            y: 320.0,
            width: 100.0,
            height: 40.0,
        }),
    );
    // Hidden interactive node -> excluded
    graph.upsert_node(
        SemanticNode::new(NodeId(7), AriaRole::Button, "Hidden CTA")
            .with_bounds(BoundingBox {
                x: 50.0,
                y: 50.0,
                width: 100.0,
                height: 30.0,
            })
            .with_aria_states(&AriaStates {
                hidden: true,
                ..AriaStates::default()
            }),
    );

    engine.set_graph(graph);
    let som = engine.capture_set_of_mark(400, 300);

    assert_eq!(som.items.len(), 4);
    assert_eq!(som.items[0].role, AriaRole::CheckBox);
    assert_eq!(
        som.items[0].bounds,
        BoundingBox {
            x: 0.0,
            y: 0.0,
            width: 60.0,
            height: 30.0,
        }
    );
    assert_eq!(som.items[1].role, AriaRole::Radio);
    assert_eq!(
        som.items[1].bounds,
        BoundingBox {
            x: 350.0,
            y: 270.0,
            width: 50.0,
            height: 30.0,
        }
    );
    assert_eq!(som.items[2].role, AriaRole::ComboBox);
    assert_eq!(som.items[3].role, AriaRole::Tab);
}

#[test]
fn sync_mutations_tracks_incremental_diffs_on_pure_and_mock_engines() {
    let mut pure = PureRustWebEngine::new();
    pure.load_html(
        "https://example.org/sync",
        "<html><body><button>Initial</button></body></html>",
    );
    let first = pure.sync_mutations();
    assert!(!first.added.is_empty());
    assert!(pure.sync_mutations().is_empty());

    pure.load_html(
        "https://example.org/sync",
        "<html><body><button>Updated</button></body></html>",
    );
    let second = pure.sync_mutations();
    assert!(second.modified.iter().any(|n| n.text == "Updated"));

    let mut mock = MockWebEngine::new();
    mock.navigate("https://example.org/a").expect("nav");
    let m1 = mock.sync_mutations();
    assert_eq!(m1.added.len(), 2);
    assert!(mock.sync_mutations().is_empty());

    let mut updated = mock.extract_semantic_graph();
    updated.upsert_node(SemanticNode::new(NodeId(2), AriaRole::Button, "Done"));
    mock.set_graph(updated);
    let m2 = mock.sync_mutations();
    assert_eq!(m2.modified.len(), 1);
    assert_eq!(m2.modified[0].text, "Done");
}

#[test]
fn adblock_toggle_gates_and_bypasses_request_blocking() {
    let mut mock = MockWebEngine::new()
        .with_adblock(true)
        .with_adblock_rules(vec!["ads.example.com".to_owned()]);
    assert!(mock.adblock_enabled());
    assert!(matches!(
        mock.navigate("https://ads.example.com/banner"),
        Err(EngineError::RequestBlocked { .. })
    ));

    mock.set_adblock_enabled(false);
    assert!(!mock.adblock_enabled());
    mock.navigate("https://ads.example.com/banner")
        .expect("disabling adblock should bypass block rules");
    assert_eq!(mock.current_url(), "https://ads.example.com/banner");

    struct AlwaysBlock;
    impl ContentBlocker for AlwaysBlock {
        fn check_request(&self, _: &str, _: &str, _: &str) -> BlockDecision {
            BlockDecision::block("always-block")
        }
    }

    let mut pure = PureRustWebEngine::new().with_content_blocker(Box::new(AlwaysBlock));
    assert!(pure.adblock_enabled());
    assert!(
        pure.check_request("https://ads.example.com/x.js", "script")
            .blocked
    );
    assert!(pure.navigate("https://ads.example.com/page").is_err());

    pure.set_adblock_enabled(false);
    assert!(!pure.adblock_enabled());
    assert!(
        !pure
            .check_request("https://ads.example.com/x.js", "script")
            .blocked
    );
    pure.navigate("https://ads.example.com/page")
        .expect("disabling adblock on PureRustWebEngine should allow navigation");
}

#[test]
fn execute_wasm_validates_magic_header_and_records_unsupported_diagnostic() {
    let valid_wasm = b"\0asm\x01\x00\x00\x00";

    let mut pure =
        PureRustWebEngine::new().with_wasm_runtime(Box::new(ValidatingWasmRuntime::new()));
    assert!(matches!(
        pure.execute_wasm(b""),
        Err(EngineError::WasmError(_))
    ));
    assert!(matches!(
        pure.execute_wasm(b"not-wasm"),
        Err(EngineError::WasmError(_))
    ));
    let pure_res = pure
        .execute_wasm(valid_wasm)
        .expect("valid wasm magic header should return structured result");
    assert!(!pure_res.executed);
    assert_eq!(pure_res.module_size_bytes, valid_wasm.len());
    assert!(pure.diagnostics().iter().any(|d| {
        d.category == WebFeatureCategory::WebAssembly
            && d.severity == CompatibilitySeverity::Unsupported
    }));

    let mut mock = MockWebEngine::new();
    assert!(matches!(
        mock.execute_wasm(b"\0as"),
        Err(EngineError::WasmError(_))
    ));
    let mock_res = mock
        .execute_wasm(valid_wasm)
        .expect("valid wasm magic header should return structured result");
    assert!(!mock_res.executed);
    assert_eq!(mock_res.module_size_bytes, valid_wasm.len());
    assert!(mock.diagnostics().iter().any(|d| {
        d.category == WebFeatureCategory::WebAssembly
            && d.severity == CompatibilitySeverity::Unsupported
    }));
}

#[test]
fn pure_rust_engine_supports_custom_wasm_runtime_and_limits() {
    use crate::wasm::{WasmBinaryKind, WasmExecutionReport, detect_wasm_binary_kind};

    struct MockInterpreterRuntime;

    impl WasmRuntime for MockInterpreterRuntime {
        fn runtime_kind(&self) -> WasmRuntimeKind {
            WasmRuntimeKind::PureRustInterpreter
        }

        fn execute_module(
            &self,
            wasm_bytes: &[u8],
            limits: &WasmExecutionLimits,
        ) -> Result<WasmExecutionReport, EngineError> {
            if wasm_bytes.len() > limits.max_module_bytes {
                return Err(EngineError::WasmError("module exceeds limit".to_owned()));
            }
            let kind = detect_wasm_binary_kind(wasm_bytes)?;
            assert_eq!(kind, WasmBinaryKind::CoreModule);
            Ok(WasmExecutionReport {
                kind,
                runtime_kind: self.runtime_kind(),
                module_bytes: wasm_bytes.len(),
                fuel_consumed: 0,
                output: Some("42".to_owned()),
                diagnostics: Vec::new(),
            })
        }
    }

    let mut engine = PureRustWebEngine::new().with_wasm_runtime(Box::new(MockInterpreterRuntime));
    assert_eq!(
        engine.wasm_runtime_kind(),
        WasmRuntimeKind::PureRustInterpreter
    );

    let res = engine
        .execute_wasm(b"\0asm\x01\x00\x00\x00")
        .expect("custom interpreter runtime should execute core module");
    assert!(res.executed);
    assert_eq!(res.module_size_bytes, 8);
    assert_eq!(res.output.as_deref(), Some("42"));
    assert!(res.diagnostic.is_none());

    engine.set_wasm_limits(WasmExecutionLimits::default().with_max_module_bytes(8));
    assert_eq!(engine.wasm_limits().max_module_bytes, 8);
    assert!(matches!(
        engine.execute_wasm(b"\0asm\x01\x00\x00\x00\x00"),
        Err(EngineError::WasmError(_))
    ));
}

#[test]
fn mock_engine_evaluate_script_plays_back_dom_mutation_journal_and_emits_incremental_diff() {
    let mut mock = MockWebEngine::new();
    mock.navigate("https://app.example.org/form")
        .expect("nav should succeed");
    let _ = mock.sync_mutations(); // establish baseline snapshot

    // Queue InsertNode, SetAttribute, SetText, and MoveNode via MutationJournal playback.
    let mut feedback_panel = SemanticNode::new(NodeId(10), AriaRole::Region, "Feedback");
    feedback_panel
        .attributes
        .insert("id".to_owned(), "feedback".to_owned());
    let alert_node = SemanticNode::new(NodeId(11), AriaRole::Alert, "Saving...");

    mock.queue_script_mutations(vec![
        DomMutation::InsertNode {
            parent_id: Some(NodeId(1)),
            index: None,
            node: feedback_panel,
        },
        DomMutation::InsertNode {
            parent_id: Some(NodeId(10)),
            index: None,
            node: alert_node,
        },
        DomMutation::SetText {
            node_id: NodeId(2),
            text: "Submitting...".to_owned(),
        },
        DomMutation::SetAttribute {
            node_id: NodeId(2),
            name: "disabled".to_owned(),
            value: Some("true".to_owned()),
        },
    ]);

    let out = mock
        .evaluate_script("submitForm()")
        .expect("script eval should succeed");
    assert!(out.contains("submitForm()"));
    assert_eq!(mock.pending_mutations_len(), 0);

    let diff1 = mock.sync_mutations();
    assert_eq!(diff1.added.len(), 2);
    assert!(diff1.added.iter().any(|n| n.id == NodeId(10)));
    assert!(diff1.added.iter().any(|n| n.id == NodeId(11)));
    assert!(
        diff1
            .modified
            .iter()
            .any(|n| n.id == NodeId(2) && n.text == "Submitting...")
    );

    // MoveNode and RemoveNode via apply_mutations.
    let diff2 = mock.apply_mutations(vec![
        DomMutation::MoveNode {
            node_id: NodeId(11),
            new_parent_id: NodeId(1),
            index: Some(0),
        },
        DomMutation::RemoveNode {
            node_id: NodeId(10),
        },
    ]);
    assert_eq!(diff2.removed, vec![NodeId(10)]);
    let graph = mock.extract_semantic_graph();
    assert!(graph.nodes.contains_key(&NodeId(11)));
    assert_eq!(graph.nodes[&NodeId(1)].children.first(), Some(&NodeId(11)));
    assert!(!graph.nodes.contains_key(&NodeId(10)));
}

#[test]
fn pure_rust_engine_applies_mutation_journal_and_updates_ancestor_hashes() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://app.example.org/items",
        "<html><head><title>Items</title></head><body><main><button id=\"go\">Go</button></main></body></html>",
    );
    let _ = engine.sync_mutations();

    let btn_id = engine
        .extract_semantic_graph()
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("go"))
        .expect("button should exist")
        .id;

    engine.record_mutation(DomMutation::SetText {
        node_id: btn_id,
        text: "Running".to_owned(),
    });
    assert_eq!(engine.pending_mutations_len(), 1);

    let diff = engine.sync_mutations();
    assert_eq!(engine.pending_mutations_len(), 0);
    assert_ne!(diff.previous_root_hash, diff.current_root_hash);
    let modified_btn = diff
        .modified
        .iter()
        .find(|n| n.id == btn_id)
        .expect("mutated button should appear in diff.modified");
    assert_eq!(modified_btn.text, "Running");
}

#[cfg(feature = "js")]
#[test]
fn pure_rust_engine_js_host_bindings_flush_mutations_into_semantic_graph() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://app.example.org/js-dom",
        "<html><head><title>JS DOM</title></head><body><button id=\"cta\">Click</button></body></html>",
    );
    let _ = engine.sync_mutations();

    let btn_id = engine
        .extract_semantic_graph()
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("cta"))
        .expect("cta button should exist")
        .id;

    let script = format!(
        "document.setText({}, 'Clicked'); document.setAttribute({}, 'aria-pressed', 'true'); 'ok'",
        btn_id.0, btn_id.0
    );
    let res = engine
        .evaluate_script(&script)
        .expect("script with host bindings should succeed");
    assert_eq!(res, "ok");

    let diff = engine.sync_mutations();
    assert_ne!(diff.previous_root_hash, diff.current_root_hash);
    let modified_btn = diff
        .modified
        .iter()
        .find(|n| n.id == btn_id)
        .expect("mutated button should appear in diff.modified");
    assert_eq!(modified_btn.text, "Clicked");
    assert_eq!(
        modified_btn
            .attributes
            .get("aria-pressed")
            .map(String::as_str),
        Some("true")
    );
}

#[test]
fn pure_rust_engine_set_viewport_metrics_recomputes_layout_and_set_of_mark_bounds() {
    let mut engine = PureRustWebEngine::new();
    assert_eq!(
        engine.viewport_metrics(),
        LayoutViewport::new(1280, 720, 1.0, 1.0)
    );

    engine.load_html(
        "https://example.org/zoom",
        r#"<html><body>
            <h1>Zoom Test</h1>
            <button>Submit</button>
        </body></html>"#,
    );
    let som_1x = engine.capture_set_of_mark(1280, 720);
    assert_eq!(som_1x.items.len(), 1);
    let btn_1x = som_1x.items[0].bounds;

    // Increasing scale_factor and font_scale with the same (width, height) must invalidate
    // and recompute cached layout & Set-of-Mark bounds immediately.
    engine.set_viewport_metrics(1280, 720, 2.0, 2.0);
    assert_eq!(
        engine.viewport_metrics(),
        LayoutViewport::new(1280, 720, 2.0, 2.0)
    );

    let som_2x = engine.capture_set_of_mark(1280, 720);
    assert_eq!(som_2x.items.len(), 1);
    let btn_2x = som_2x.items[0].bounds;
    assert!(btn_2x.height > btn_1x.height);
    assert!(btn_2x.width > btn_1x.width);

    // Calling backwards-compatible set_viewport preserves scale_factor and font_scale.
    engine.set_viewport(800, 600);
    assert_eq!(
        engine.viewport_metrics(),
        LayoutViewport::new(800, 600, 2.0, 2.0)
    );

    // Non-finite and out-of-range inputs are sanitized cleanly.
    engine.set_viewport_metrics(0, 0, f32::NAN, f32::INFINITY);
    assert_eq!(
        engine.viewport_metrics(),
        LayoutViewport::new(1, 1, 1.0, 1.0)
    );
}

fn poll_immediate<T>(mut fut: BoxFuture<'_, T>) -> T {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(value) => value,
        std::task::Poll::Pending => panic!("expected immediate BoxFuture resolution"),
    }
}

struct ThreadParkWaker(std::thread::Thread);

impl std::task::Wake for ThreadParkWaker {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &std::sync::Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on_future<T>(mut fut: BoxFuture<'_, T>) -> T {
    let waker =
        std::task::Waker::from(std::sync::Arc::new(ThreadParkWaker(std::thread::current())));
    let mut cx = std::task::Context::from_waker(&waker);
    loop {
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(value) => return value,
            std::task::Poll::Pending => std::thread::park(),
        }
    }
}

#[test]
fn async_engine_traits_and_adapters_are_send_sync_and_object_safe() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<AsyncMockWebEngine>();
    assert_send_sync::<AsyncMockWebEngineFactory>();
    assert_send_sync::<SyncToAsyncEngine<PureRustWebEngine>>();
    assert_send_sync::<AsyncPureRustWebEngine>();
    assert_send_sync::<AsyncPureRustWebEngineFactory>();
    assert_send_sync::<Box<dyn AsyncWebEngineBackend>>();
    assert_send_sync::<std::sync::Arc<dyn AsyncWebEngineBackend>>();

    let boxed: Box<dyn AsyncWebEngineBackend> = Box::new(AsyncMockWebEngine::new());
    assert_eq!(
        poll_immediate(boxed.current_url()).as_deref(),
        Some("about:blank")
    );
}

#[test]
fn async_mock_and_sync_to_async_recover_cleanly_from_poisoned_locks() {
    let mock = std::sync::Arc::new(AsyncMockWebEngine::new());
    let mock_clone = std::sync::Arc::clone(&mock);
    let _ = std::thread::spawn(move || {
        mock_clone.with_inner(|_| panic!("intentional poison for test"));
    })
    .join();
    assert!(mock.inner.is_poisoned());

    poll_immediate(mock.navigate("https://example.org/recovered"))
        .expect("poisoned AsyncMockWebEngine should recover cleanly");
    assert_eq!(
        poll_immediate(mock.current_url()).as_deref(),
        Some("https://example.org/recovered")
    );
    assert_eq!(poll_immediate(mock.extract_semantic_graph()).nodes.len(), 2);
    assert_eq!(
        poll_immediate(mock.evaluate_script("1 + 1")).expect("script eval"),
        "mock_eval(1 + 1)"
    );
    assert_eq!(poll_immediate(mock.capture_set_of_mark()).items.len(), 1);
    assert!(poll_immediate(mock.diagnostics()).is_empty());

    let pure = std::sync::Arc::new(AsyncPureRustWebEngine::default());
    let pure_clone = std::sync::Arc::clone(&pure);
    let _ = std::thread::spawn(move || {
        pure_clone.with_inner(|_| panic!("intentional poison for pure engine"));
    })
    .join();
    assert!(pure.inner.is_poisoned());

    poll_immediate(pure.navigate("https://example.org/pure-recovered"))
        .expect("poisoned AsyncPureRustWebEngine should recover cleanly");
    assert_eq!(
        poll_immediate(pure.current_url()).as_deref(),
        Some("https://example.org/pure-recovered")
    );
}

#[test]
fn async_mock_engine_supports_sync_mutations_and_render_viewport_png() {
    let engine = AsyncMockWebEngine::new();
    poll_immediate(engine.navigate("https://example.org/async-mock"))
        .expect("navigate should succeed");

    let applied = poll_immediate(engine.sync_mutations(&[DomMutation::SetText {
        node_id: NodeId(2),
        text: "Updated Async".to_owned(),
    }]))
    .expect("sync_mutations should succeed");
    assert_eq!(applied, 1);

    let graph = poll_immediate(engine.extract_semantic_graph());
    assert_eq!(graph.nodes[&NodeId(2)].text, "Updated Async");

    let frame = poll_immediate(engine.render_viewport_png(RenderMode::Auto, true))
        .expect("render_viewport_png should succeed");
    assert_eq!(frame.width, 1280);
    assert_eq!(frame.height, 720);
    assert_eq!(frame.mode_used, RenderMode::CpuSoftware);
    assert!(frame.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(frame.som_marker_count, 1);
}

#[test]
fn concurrent_16_tab_isolation_across_async_mock_and_pure_rust_factories() {
    const TAB_COUNT: usize = 16;

    let mock_factory = AsyncMockWebEngineFactory::new();
    let mock_engines: Vec<AsyncMockWebEngine> = (0..TAB_COUNT)
        .map(|idx| mock_factory.create_engine(idx as u64 + 1))
        .collect();

    std::thread::scope(|scope| {
        for (idx, engine) in mock_engines.iter().enumerate() {
            scope.spawn(move || {
                let url = format!("https://mock.example.org/tab-{idx}");
                poll_immediate(engine.navigate(&url)).expect("mock navigate");
                assert_eq!(
                    poll_immediate(engine.current_url()).as_deref(),
                    Some(url.as_str())
                );
                let graph = poll_immediate(engine.extract_semantic_graph());
                assert_eq!(graph.url, url);
                let res = poll_immediate(engine.evaluate_script(&format!("tab_{idx}")))
                    .expect("mock eval");
                assert_eq!(res, format!("mock_eval(tab_{idx})"));
            });
        }
    });

    let pure_factory = AsyncPureRustWebEngineFactory::new();
    let pure_engines: Vec<AsyncPureRustWebEngine> = (0..TAB_COUNT)
        .map(|idx| pure_factory.create_engine(idx as u64 + 100))
        .collect();

    std::thread::scope(|scope| {
        for (idx, engine) in pure_engines.iter().enumerate() {
            scope.spawn(move || {
                let url = format!("https://pure.example.org/tab-{idx}");
                poll_immediate(engine.navigate(&url)).expect("pure navigate");
                assert_eq!(
                    poll_immediate(engine.current_url()).as_deref(),
                    Some(url.as_str())
                );
                let graph = poll_immediate(engine.extract_semantic_graph());
                assert_eq!(graph.url, url);

                #[cfg(feature = "js")]
                {
                    let setup = format!("globalThis.tabKey = {idx}; globalThis.tabKey");
                    assert_eq!(
                        block_on_future(engine.evaluate_script(&setup)).expect("js set"),
                        idx.to_string()
                    );
                    assert_eq!(
                        block_on_future(engine.evaluate_script("globalThis.tabKey"))
                            .expect("js read"),
                        idx.to_string()
                    );
                }
                #[cfg(not(feature = "js"))]
                {
                    assert!(matches!(
                        block_on_future(engine.evaluate_script("1 + 1")),
                        Err(EngineError::ScriptError(_))
                    ));
                }
            });
        }
    });

    // Verify post-concurrency isolation: every tab still retains its own URL and state.
    for (idx, engine) in pure_engines.iter().enumerate() {
        let expected = format!("https://pure.example.org/tab-{idx}");
        assert_eq!(
            poll_immediate(engine.current_url()).as_deref(),
            Some(expected.as_str())
        );
        #[cfg(feature = "js")]
        assert_eq!(
            block_on_future(engine.evaluate_script("globalThis.tabKey")).expect("js verify"),
            idx.to_string()
        );
    }
}

#[test]
fn async_pure_rust_navigate_slow_http_server_returns_pending_without_blocking_second_tab() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, mpsc};
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant};

    use crate::net::PureRustHttpFetcher;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr");
    let (accepted_tx, accepted_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();

    let server = std::thread::spawn(move || {
        // Handle document request (held until release_rx fires) and optional robots.txt request.
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf);
            let _ = accepted_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            let body =
                "<html><head><title>Slow Server</title></head><body><h1>Loaded</h1></body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
        // Best-effort robots.txt follow-up connection.
        let _ = listener.set_nonblocking(true);
        let deadline = Instant::now() + Duration::from_millis(250);
        while Instant::now() < deadline {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = stream.flush();
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });

    let pool = Arc::new(BlockingOffloadPool::new(2));
    let fetcher = Arc::new(PureRustHttpFetcher::new().with_allow_loopback_for_tests(true));
    let policy = EngineNavigationPolicy {
        block_private_networks: false,
        ..EngineNavigationPolicy::default()
    };

    let factory = AsyncPureRustWebEngineFactory::new()
        .with_navigation_policy(policy)
        .with_http_fetcher(fetcher)
        .with_blocking_spawner(pool);

    let tab1 = factory.create_engine(1);
    let tab2 = AsyncPureRustWebEngineFactory::new().create_engine(2);

    let slow_url = format!("http://{addr}/slow");
    let mut nav1 = tab1.navigate(&slow_url);
    let waker = Waker::from(Arc::new(ThreadParkWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);

    let poll_start = Instant::now();
    let first_poll = nav1.as_mut().poll(&mut cx);
    assert!(
        matches!(first_poll, Poll::Pending),
        "polling navigate against a slow HTTP server must return Poll::Pending immediately"
    );
    assert!(
        poll_start.elapsed() < Duration::from_secs(2),
        "single-threaded executor must not block during first poll"
    );

    // Wait until the worker thread has actually connected to the slow server.
    accepted_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("offload worker should connect to slow server");

    // While tab1 is blocked on the slow HTTP server, tab2 completes immediately on the same
    // single-threaded executor.
    poll_immediate(tab2.navigate("https://fast.example.org/tab-2"))
        .expect("second tab must not be blocked by tab1");
    assert_eq!(
        poll_immediate(tab2.current_url()).as_deref(),
        Some("https://fast.example.org/tab-2")
    );

    // Unblock the slow HTTP server and poll tab1 to completion via Waker notifications.
    release_tx.send(()).expect("release slow server");
    let nav1_result = block_on_future(nav1);
    nav1_result.expect("slow HTTP navigation should succeed once server responds");

    let graph = poll_immediate(tab1.extract_semantic_graph());
    assert_eq!(graph.title, "Slow Server");
    assert_eq!(
        poll_immediate(tab1.current_url()).as_deref(),
        Some(slow_url.as_str())
    );

    server.join().expect("mock slow server thread should exit");
}

#[test]
fn sync_to_async_render_viewport_png_offloads_to_worker_thread() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::task::{Context, Poll, Waker};
    use std::thread::ThreadId;
    use std::time::Duration;

    struct CountingSpawner {
        pool: BlockingOffloadPool,
        spawned: AtomicUsize,
        last_worker: Arc<Mutex<Option<ThreadId>>>,
        first_job_gate: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl CountingSpawner {
        fn new(max_workers: usize, first_job_gate: mpsc::Receiver<()>) -> Self {
            Self {
                pool: BlockingOffloadPool::new(max_workers),
                spawned: AtomicUsize::new(0),
                last_worker: Arc::new(Mutex::new(None)),
                first_job_gate: Mutex::new(Some(first_job_gate)),
            }
        }
    }

    impl BlockingSpawner for CountingSpawner {
        fn spawn_blocking(&self, job: Box<dyn FnOnce() + Send + 'static>) {
            self.spawned.fetch_add(1, Ordering::SeqCst);
            let last_worker = Arc::clone(&self.last_worker);
            let gate_rx = self
                .first_job_gate
                .lock()
                .expect("first job gate lock")
                .take();
            self.pool.spawn_blocking(Box::new(move || {
                if let Some(rx) = gate_rx {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
                *last_worker.lock().expect("worker id lock") = Some(std::thread::current().id());
                job();
            }));
        }
    }

    let (release_tx, release_rx) = mpsc::channel();
    let spawner = Arc::new(CountingSpawner::new(2, release_rx));
    let engine = SyncToAsyncEngine::with_blocking_spawner(
        PureRustWebEngine::new(),
        Arc::clone(&spawner) as Arc<dyn BlockingSpawner>,
    );
    engine.with_inner(|inner| {
        inner.load_html(
            "https://render.example.org/offload",
            "<html><head><title>Offload Render</title></head><body><button>Capture</button></body></html>",
        );
    });

    let caller_thread = std::thread::current().id();
    let waker = Waker::from(Arc::new(ThreadParkWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);

    let mut render_fut = engine.render_viewport_png(RenderMode::Auto, true);
    assert!(
        matches!(render_fut.as_mut().poll(&mut cx), Poll::Pending),
        "SyncToAsyncEngine::render_viewport_png must return Poll::Pending on its first poll"
    );
    assert_eq!(spawner.spawned.load(Ordering::SeqCst), 1);

    release_tx
        .send(())
        .expect("release render worker gate after observing Poll::Pending");
    let frame = block_on_future(render_fut).expect("offloaded render_viewport_png should succeed");
    assert_eq!(frame.width, 1280);
    assert_eq!(frame.height, 720);
    assert!(frame.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(frame.som_marker_count, 1);
    let worker_thread = spawner
        .last_worker
        .lock()
        .expect("worker id lock")
        .expect("render job should record worker thread");
    assert_ne!(
        worker_thread, caller_thread,
        "render_viewport_png must execute on a blocking worker thread"
    );

    let frame_no_som = block_on_future(engine.render_viewport_png(RenderMode::CpuSoftware, false))
        .expect("offloaded render_viewport_png without SoM should succeed");
    assert_eq!(frame_no_som.som_marker_count, 0);
    assert_eq!(spawner.spawned.load(Ordering::SeqCst), 2);
}

#[test]
fn sync_to_async_uncontended_reads_and_mutations_complete_inline_without_spawning() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct PanicOnSpawn(AtomicUsize);

    impl BlockingSpawner for PanicOnSpawn {
        fn spawn_blocking(&self, _job: Box<dyn FnOnce() + Send + 'static>) {
            self.0.fetch_add(1, Ordering::SeqCst);
            panic!("uncontended SyncToAsyncEngine reads/mutations must not hop to worker pool");
        }
    }

    let spawner = Arc::new(PanicOnSpawn(AtomicUsize::new(0)));
    let engine = Arc::new(SyncToAsyncEngine::with_blocking_spawner(
        MockWebEngine::new(),
        Arc::clone(&spawner) as Arc<dyn BlockingSpawner>,
    ));
    engine.with_inner(|inner| {
        inner
            .navigate("https://example.org/inline")
            .expect("mock navigate should succeed");
    });

    assert_eq!(
        poll_immediate(engine.current_url()).as_deref(),
        Some("https://example.org/inline")
    );
    assert_eq!(
        poll_immediate(engine.extract_semantic_graph()).nodes.len(),
        2
    );
    assert_eq!(poll_immediate(engine.capture_set_of_mark()).items.len(), 1);
    assert!(poll_immediate(engine.diagnostics()).is_empty());
    let applied = poll_immediate(engine.sync_mutations(&[DomMutation::SetText {
        node_id: NodeId(2),
        text: "Inline Updated".to_owned(),
    }]))
    .expect("uncontended sync_mutations should succeed inline");
    assert_eq!(applied, 1);
    assert_eq!(
        poll_immediate(engine.extract_semantic_graph()).nodes[&NodeId(2)].text,
        "Inline Updated"
    );
    assert_eq!(spawner.0.load(Ordering::SeqCst), 0);

    // Poison the mutex and confirm all uncontended operations still recover cleanly inline.
    let engine_clone = Arc::clone(&engine);
    let _ = std::thread::spawn(move || {
        engine_clone.with_inner(|_| panic!("intentional poison for inline read recovery"));
    })
    .join();
    assert!(engine.inner.is_poisoned());

    assert_eq!(
        poll_immediate(engine.current_url()).as_deref(),
        Some("https://example.org/inline")
    );
    assert_eq!(
        poll_immediate(engine.extract_semantic_graph()).nodes.len(),
        2
    );
    assert_eq!(poll_immediate(engine.capture_set_of_mark()).items.len(), 1);
    assert!(poll_immediate(engine.diagnostics()).is_empty());
    assert_eq!(
        poll_immediate(engine.sync_mutations(&[DomMutation::SetText {
            node_id: NodeId(2),
            text: "Recovered Inline".to_owned(),
        }]))
        .expect("poisoned uncontended sync_mutations should recover inline"),
        1
    );
    assert_eq!(spawner.0.load(Ordering::SeqCst), 0);
}

#[test]
fn sync_to_async_contended_reads_mutations_and_render_yield_pending_until_lock_releases() {
    use std::sync::{Arc, mpsc};
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant};

    struct GatedBackend {
        inner: MockWebEngine,
        nav_gate: Option<(mpsc::Sender<()>, std::sync::Mutex<mpsc::Receiver<()>>)>,
        eval_gate: Option<(mpsc::Sender<()>, std::sync::Mutex<mpsc::Receiver<()>>)>,
    }

    impl WebEngineBackend for GatedBackend {
        fn navigate(&mut self, url: &str) -> Result<(), EngineError> {
            if let Some((entered_tx, release_rx)) = self.nav_gate.take() {
                let _ = entered_tx.send(());
                let _ = release_rx
                    .lock()
                    .expect("nav release lock")
                    .recv_timeout(Duration::from_secs(5));
            }
            self.inner.navigate(url)
        }

        fn current_url(&self) -> &str {
            self.inner.current_url()
        }

        fn extract_semantic_graph(&self) -> SemanticGraph {
            self.inner.extract_semantic_graph()
        }

        fn evaluate_script(&mut self, script: &str) -> Result<String, EngineError> {
            if let Some((entered_tx, release_rx)) = self.eval_gate.take() {
                let _ = entered_tx.send(());
                let _ = release_rx
                    .lock()
                    .expect("eval release lock")
                    .recv_timeout(Duration::from_secs(5));
            }
            self.inner.evaluate_script(script)
        }

        fn capture_set_of_mark(
            &self,
            viewport_width: u32,
            viewport_height: u32,
        ) -> SetOfMarkOverlay {
            self.inner
                .capture_set_of_mark(viewport_width, viewport_height)
        }

        fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
            self.inner.diagnostics()
        }

        fn record_mutation(&mut self, mutation: DomMutation) {
            self.inner.record_mutation(mutation);
        }

        fn sync_mutations(&mut self) -> SemanticDiff {
            self.inner.sync_mutations()
        }
    }

    let (nav_entered_tx, nav_entered_rx) = mpsc::channel();
    let (nav_release_tx, nav_release_rx) = mpsc::channel();
    let (eval_entered_tx, eval_entered_rx) = mpsc::channel();
    let (eval_release_tx, eval_release_rx) = mpsc::channel();

    let backend = GatedBackend {
        inner: MockWebEngine::new(),
        nav_gate: Some((nav_entered_tx, std::sync::Mutex::new(nav_release_rx))),
        eval_gate: Some((eval_entered_tx, std::sync::Mutex::new(eval_release_rx))),
    };
    let pool = Arc::new(BlockingOffloadPool::new(8));
    let engine = SyncToAsyncEngine::with_blocking_spawner(backend, pool);

    let waker = Waker::from(Arc::new(ThreadParkWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);

    // Phase 1: hold mutex inside offloaded navigate().
    let mut nav_fut = engine.navigate("https://gated.example.org/nav");
    assert!(matches!(nav_fut.as_mut().poll(&mut cx), Poll::Pending));
    nav_entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("navigate worker should acquire lock and reach gate");

    let mut url_fut = engine.current_url();
    let mut graph_fut = engine.extract_semantic_graph();
    let mut som_fut = engine.capture_set_of_mark();
    let mut diag_fut = engine.diagnostics();
    let mut mut_fut = engine.sync_mutations(&[DomMutation::SetText {
        node_id: NodeId(2),
        text: "After Nav".to_owned(),
    }]);
    let mut render_fut = engine.render_viewport_png(RenderMode::CpuSoftware, true);

    let poll_start = Instant::now();
    assert!(matches!(url_fut.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(graph_fut.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(som_fut.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(diag_fut.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(mut_fut.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(render_fut.as_mut().poll(&mut cx), Poll::Pending));
    assert!(
        poll_start.elapsed() < Duration::from_secs(2),
        "contended calls must yield Poll::Pending immediately without stalling executor"
    );

    nav_release_tx.send(()).expect("release navigate gate");
    block_on_future(nav_fut).expect("gated navigate should succeed");
    assert_eq!(
        block_on_future(url_fut).as_deref(),
        Some("https://gated.example.org/nav")
    );
    assert_eq!(
        block_on_future(graph_fut).url,
        "https://gated.example.org/nav"
    );
    assert_eq!(block_on_future(som_fut).items.len(), 1);
    assert!(block_on_future(diag_fut).is_empty());
    assert_eq!(
        block_on_future(mut_fut).expect("contended sync_mutations should succeed"),
        1
    );
    let nav_frame = block_on_future(render_fut).expect("contended render should succeed");
    assert!(nav_frame.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    // Phase 2: hold mutex inside offloaded evaluate_script().
    let mut eval_fut = engine.evaluate_script("slow_js()");
    assert!(matches!(eval_fut.as_mut().poll(&mut cx), Poll::Pending));
    eval_entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("evaluate_script worker should acquire lock and reach gate");

    let mut url_fut = engine.current_url();
    let mut graph_fut = engine.extract_semantic_graph();
    let mut som_fut = engine.capture_set_of_mark();
    let mut diag_fut = engine.diagnostics();
    let mut mut_fut = engine.sync_mutations(&[DomMutation::SetText {
        node_id: NodeId(2),
        text: "After Eval".to_owned(),
    }]);
    let mut render_fut = engine.render_viewport_png(RenderMode::Auto, false);

    let poll_start = Instant::now();
    assert!(matches!(url_fut.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(graph_fut.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(som_fut.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(diag_fut.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(mut_fut.as_mut().poll(&mut cx), Poll::Pending));
    assert!(matches!(render_fut.as_mut().poll(&mut cx), Poll::Pending));
    assert!(
        poll_start.elapsed() < Duration::from_secs(2),
        "contended calls during evaluate_script must yield Poll::Pending immediately"
    );

    eval_release_tx.send(()).expect("release eval gate");
    assert_eq!(
        block_on_future(eval_fut).expect("gated evaluate_script should succeed"),
        "mock_eval(slow_js())"
    );
    assert_eq!(
        block_on_future(url_fut).as_deref(),
        Some("https://gated.example.org/nav")
    );
    assert_eq!(
        block_on_future(graph_fut).url,
        "https://gated.example.org/nav"
    );
    assert_eq!(block_on_future(som_fut).items.len(), 1);
    assert!(block_on_future(diag_fut).is_empty());
    assert_eq!(
        block_on_future(mut_fut).expect("contended sync_mutations after eval should succeed"),
        1
    );
    let eval_frame = block_on_future(render_fut).expect("contended render should succeed");
    assert!(eval_frame.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(eval_frame.som_marker_count, 0);
}

#[test]
fn engine_navigation_policy_enforces_allowed_schemes_and_revalidates_final_url() {
    use std::collections::BTreeMap;

    use crate::net::{HttpResponse, HttpResponseMetadata, InMemoryHttpFetcher};

    let default_policy = EngineNavigationPolicy::default();
    assert_eq!(
        default_policy.allowed_schemes,
        vec!["https".to_owned(), "http".to_owned()]
    );
    assert!(default_policy.block_https_downgrades);

    let https_only = EngineNavigationPolicy {
        allowed_schemes: vec!["https".to_owned()],
        ..EngineNavigationPolicy::default()
    };
    assert!(https_only.validate_url("https://example.org/ok").is_ok());
    assert!(https_only.validate_url("http://example.org/plain").is_err());

    // Even if a non-HTTP scheme is injected into allowed_schemes, validate_url fails closed.
    let bad_scheme_policy = EngineNavigationPolicy {
        allowed_schemes: vec!["https".to_owned(), "javascript".to_owned()],
        ..EngineNavigationPolicy::default()
    };
    assert!(
        bad_scheme_policy
            .validate_url("javascript:alert(1)")
            .is_err()
    );

    // Custom fetcher returning a private SSRF final_url must be rejected by fetch_and_load_url.
    let ssrf_resp = HttpResponse {
        metadata: HttpResponseMetadata::from_headers(
            "http://127.0.0.1/admin".to_owned(),
            200,
            BTreeMap::new(),
        ),
        body: b"<html><body>secret</body></html>".to_vec(),
    };
    // Custom fetcher returning an HTTPS -> HTTP downgraded final_url must be rejected fail-closed.
    let downgrade_resp = HttpResponse {
        metadata: HttpResponseMetadata::from_headers(
            "http://example.org/plain?token=TOP_SECRET".to_owned(),
            200,
            BTreeMap::new(),
        ),
        body: b"<html><body>downgraded</body></html>".to_vec(),
    };
    // Custom fetcher returning an HTTP -> HTTPS upgrade must remain allowed under default policy.
    let upgrade_resp = HttpResponse {
        metadata: HttpResponseMetadata::from_headers(
            "https://example.org/secure".to_owned(),
            200,
            BTreeMap::new(),
        ),
        body: b"<html><head><title>Upgraded</title></head><body>ok</body></html>".to_vec(),
    };
    // Custom fetcher returning a non-network final_url (about:blank) must be rejected.
    let blank_resp = HttpResponse {
        metadata: HttpResponseMetadata::from_headers(
            "about:blank".to_owned(),
            200,
            BTreeMap::new(),
        ),
        body: b"<html><body>blank</body></html>".to_vec(),
    };

    let fetcher = InMemoryHttpFetcher::new()
        .with_response("https://example.org/ssrf", ssrf_resp)
        .with_response("https://example.org/downgrade", downgrade_resp.clone())
        .with_response("http://example.org/start", upgrade_resp)
        .with_response("https://example.org/blank", blank_resp);

    let mut engine = PureRustWebEngine::new().with_http_fetcher(Box::new(fetcher));
    assert!(
        engine
            .fetch_and_load_url("https://example.org/ssrf")
            .is_err()
    );

    let downgrade_err = engine
        .fetch_and_load_url("https://example.org/downgrade")
        .expect_err("HTTPS-to-HTTP final_url downgrade must be rejected by default");
    assert!(
        !downgrade_err.to_string().contains("TOP_SECRET"),
        "error must redact query string: {downgrade_err}"
    );

    assert!(
        engine
            .fetch_and_load_url("https://example.org/blank")
            .is_err()
    );

    let upgraded = engine
        .fetch_and_load_url("http://example.org/start")
        .expect("HTTP-to-HTTPS upgrade must remain allowed");
    assert_eq!(upgraded.response.final_url, "https://example.org/secure");

    // Opting out of block_https_downgrades permits the HTTPS -> HTTP final_url.
    let mut permissive_engine = PureRustWebEngine::new()
        .with_navigation_policy(EngineNavigationPolicy {
            block_https_downgrades: false,
            ..EngineNavigationPolicy::default()
        })
        .with_http_fetcher(Box::new(
            InMemoryHttpFetcher::new()
                .with_response("https://example.org/downgrade", downgrade_resp),
        ));
    assert!(
        permissive_engine
            .fetch_and_load_url("https://example.org/downgrade")
            .is_ok()
    );
}

#[cfg(feature = "js")]
#[test]
fn pure_rust_engine_js_mutations_survive_viewport_resize_and_media_preference_changes() {
    use crate::dom::{PreferredColorScheme, PreferredContrast, PreferredReducedMotion};

    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://app.example.org/responsive",
        r#"<html>
          <head>
            <style>
              @media (prefers-color-scheme: dark) {
                #cta { color: #ffffff; }
              }
              @media (max-width: 600px) {
                #cta { width: 240px; height: 52px; }
              }
            </style>
          </head>
          <body>
            <button id="cta" style="width: 120px; height: 36px;">Start</button>
          </body>
        </html>"#,
    );

    let btn_id = engine
        .extract_semantic_graph()
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("cta"))
        .expect("cta button should exist")
        .id;

    let script = format!(
        "document.setText({}, 'Submitted'); document.setAttribute({}, 'aria-pressed', 'true'); 'done'",
        btn_id.0, btn_id.0
    );
    assert_eq!(engine.evaluate_script(&script).expect("js eval"), "done");

    // Resize viewport via set_viewport and set_viewport_metrics.
    engine.set_viewport(480, 800);
    let after_resize = engine.extract_semantic_graph();
    let resized_btn = after_resize
        .nodes
        .get(&btn_id)
        .expect("button must keep its exact NodeId after viewport resize");
    assert_eq!(resized_btn.text, "Submitted");
    assert_eq!(
        resized_btn
            .attributes
            .get("aria-pressed")
            .map(String::as_str),
        Some("true")
    );

    engine.set_viewport_metrics(900, 700, 2.0, 1.25);
    let after_metrics = engine.extract_semantic_graph();
    assert_eq!(
        after_metrics.nodes.get(&btn_id).map(|n| n.text.as_str()),
        Some("Submitted")
    );

    // Toggle dark mode and high contrast via set_media_preferences.
    engine.set_media_preferences(
        PreferredColorScheme::Dark,
        PreferredContrast::More,
        PreferredReducedMotion::Reduce,
    );
    let after_media = engine.extract_semantic_graph();
    let media_btn = after_media
        .nodes
        .get(&btn_id)
        .expect("button must keep its exact NodeId after media preference change");
    assert_eq!(media_btn.text, "Submitted");
    assert_eq!(
        media_btn.attributes.get("aria-pressed").map(String::as_str),
        Some("true")
    );
}

#[test]
fn pure_rust_engine_mutations_update_layout_bounds_for_style_and_hidden_changes() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://app.example.org/layout-sync",
        r#"<html><body>
            <button id="first" style="width: 120px; height: 40px;">First</button>
            <button id="second" style="width: 120px; height: 40px;">Second</button>
        </body></html>"#,
    );

    let initial = engine.extract_semantic_graph();
    let first_id = initial
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("first"))
        .expect("first button should exist")
        .id;
    let second_id = initial
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("second"))
        .expect("second button should exist")
        .id;

    let initial_first_bounds = initial.nodes[&first_id]
        .bounds
        .expect("first button should have bounds");
    assert!((initial_first_bounds.width - 120.0).abs() < 1.0);
    assert!((initial_first_bounds.height - 40.0).abs() < 1.0);

    // Mutate inline style to resize the first button.
    let _ = engine.apply_mutations(vec![DomMutation::SetAttribute {
        node_id: first_id,
        name: "style".to_owned(),
        value: Some("width: 280px; height: 90px;".to_owned()),
    }]);

    let resized = engine.extract_semantic_graph();
    let resized_first_bounds = resized.nodes[&first_id]
        .bounds
        .expect("resized button should have bounds");
    assert!((resized_first_bounds.width - 280.0).abs() < 1.0);
    assert!((resized_first_bounds.height - 90.0).abs() < 1.0);

    let som_resized = engine.capture_set_of_mark(1280, 720);
    let som_first = som_resized
        .items
        .iter()
        .find(|item| item.node_id == first_id)
        .expect("first button should be in Set-of-Mark");
    assert!((som_first.bounds.width - 280.0).abs() < 1.0);
    assert!((som_first.bounds.height - 90.0).abs() < 1.0);

    // Hide the first button via `hidden` attribute; it should vanish from graph & SoM.
    let _ = engine.apply_mutations(vec![DomMutation::SetAttribute {
        node_id: first_id,
        name: "hidden".to_owned(),
        value: Some(String::new()),
    }]);
    let hidden_graph = engine.extract_semantic_graph();
    assert!(!hidden_graph.nodes.contains_key(&first_id));
    assert!(hidden_graph.nodes.contains_key(&second_id));
    let som_hidden = engine.capture_set_of_mark(1280, 720);
    assert!(!som_hidden.items.iter().any(|item| item.node_id == first_id));

    // Removing `hidden` restores the button with its exact original NodeId and resized bounds.
    let _ = engine.apply_mutations(vec![DomMutation::SetAttribute {
        node_id: first_id,
        name: "hidden".to_owned(),
        value: None,
    }]);
    let restored = engine.extract_semantic_graph();
    let restored_bounds = restored
        .nodes
        .get(&first_id)
        .expect("unhidden button should retain its original NodeId")
        .bounds
        .expect("restored button should have bounds");
    assert!((restored_bounds.width - 280.0).abs() < 1.0);
    assert!((restored_bounds.height - 90.0).abs() < 1.0);
}

#[test]
fn pure_rust_engine_off_viewport_capture_and_exact_text_reflect_flushed_mutations() {
    use crate::capture::{CaptureDeviceProfile, GranularScreenshotRequest};
    use crate::dom::DomNodeData;

    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://app.example.org/capture-sync",
        r#"<html><body>
            <button id="act" style="width: 150px; height: 40px;">Before</button>
            <pre id="snippet">  old line</pre>
        </body></html>"#,
    );

    let graph = engine.extract_semantic_graph();
    let btn_id = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("act"))
        .expect("act button should exist")
        .id;
    let snippet_id = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("snippet"))
        .expect("snippet pre should exist")
        .id;

    let snippet_dom_id = engine
        .dom()
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("snippet")))
        .expect("snippet DOM node should exist")
        .id;

    let _ = engine.apply_mutations(vec![
        DomMutation::SetText {
            node_id: btn_id,
            text: "After Mutation".to_owned(),
        },
        DomMutation::SetText {
            node_id: snippet_id,
            text: "    fn synced() {\n\treturn 42;\n    }".to_owned(),
        },
    ]);

    // Off-viewport Set-of-Mark (non-active 640x480 viewport) must read mutated self.dom.
    let off_som = engine.capture_set_of_mark(640, 480);
    assert!(
        off_som
            .items
            .iter()
            .any(|item| item.role == AriaRole::Button && item.label == "After Mutation")
    );

    // Off-viewport granular screenshot (phone profile != default 1280x720) must succeed cleanly
    // and reflect mutated DOM without mutating active viewport dimensions.
    let mut req = GranularScreenshotRequest::for_device(CaptureDeviceProfile::Phone);
    req.include_set_of_mark = true;
    let shot = engine
        .capture_granular_screenshot(&req)
        .expect("off-viewport granular screenshot should succeed");
    assert!(!shot.png_bytes.is_empty());
    assert_eq!(engine.viewport_dimensions(), (1280, 720));

    // Exact text extraction must reflect post-mutation DOM with raw whitespace preserved.
    let select_all = engine.extract_select_all_exact_text();
    assert!(select_all.contains("After Mutation"));
    assert!(select_all.contains("    fn synced() {\n\treturn 42;\n    }"));
    assert_eq!(
        engine
            .extract_selection_exact_text(snippet_dom_id)
            .as_deref(),
        Some("    fn synced() {\n\treturn 42;\n    }")
    );
}

#[test]
fn pure_rust_engine_handles_structural_mutations_and_rejects_move_cycles() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://app.example.org/struct-mut",
        r#"<html><body>
            <section id="panel-a"><button id="btn-a">Alpha</button></section>
            <section id="panel-b"></section>
        </body></html>"#,
    );
    let _ = engine.sync_mutations();

    let graph = engine.extract_semantic_graph();
    let panel_a = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("panel-a"))
        .expect("panel-a should exist")
        .id;
    let panel_b = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("panel-b"))
        .expect("panel-b should exist")
        .id;
    let btn_a = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("btn-a"))
        .expect("btn-a should exist")
        .id;

    let mut new_alert = SemanticNode::new(NodeId(500), AriaRole::Alert, "Saved!");
    new_alert
        .attributes
        .insert("id".to_owned(), "save-alert".to_owned());

    let diff = engine.apply_mutations(vec![
        DomMutation::InsertNode {
            parent_id: Some(panel_a),
            index: None,
            node: new_alert,
        },
        DomMutation::MoveNode {
            node_id: NodeId(500),
            new_parent_id: panel_b,
            index: Some(0),
        },
    ]);
    assert!(
        diff.added
            .iter()
            .any(|n| n.id == NodeId(500) && n.text == "Saved!")
    );

    // Cycle attempt (moving panel-a into its own child btn-a) must be rejected cleanly.
    engine.record_mutation(DomMutation::MoveNode {
        node_id: panel_a,
        new_parent_id: btn_a,
        index: None,
    });
    assert_eq!(engine.flush_mutations(), 0);

    // Structural mutations must survive a viewport resize with stable NodeIds.
    engine.set_viewport(800, 600);
    let after_resize = engine.extract_semantic_graph();
    assert_eq!(
        after_resize
            .nodes
            .get(&NodeId(500))
            .map(|n| n.text.as_str()),
        Some("Saved!")
    );
    assert!(after_resize.nodes[&panel_b].children.contains(&NodeId(500)));

    // RemoveNode must remove the inserted alert from both DOM and graph.
    let diff2 = engine.apply_mutations(vec![DomMutation::RemoveNode {
        node_id: NodeId(500),
    }]);
    assert!(diff2.removed.contains(&NodeId(500)));
    assert!(
        !engine
            .extract_semantic_graph()
            .nodes
            .contains_key(&NodeId(500))
    );
}

#[test]
fn pure_rust_engine_scroll_preserves_canonical_semantic_graph_and_reclamps_on_resize() {
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(400, 200);
    let mut html = String::from("<html><body><main>");
    for i in 0..30 {
        html.push_str(&format!(
            "<p style=\"height: 40px;\">Scrollable row {i}</p>"
        ));
    }
    html.push_str("<button id=\"tail\" style=\"height: 40px;\">Bottom Action</button>");
    html.push_str("</main></body></html>");
    engine.load_html("https://scroll.example/long", &html);

    let before_graph = engine.extract_semantic_graph();
    let before_hash = engine.semantic_root_hash();
    let (max_x, max_y) = engine.max_scroll_offset();
    assert!(
        max_y > 200.0,
        "tall document must expose positive max_scroll_y (got {max_y})"
    );
    assert!(max_x >= 0.0);

    let (sx, sy) = engine.scroll_by(0.0, 250.0);
    assert!((sx - 0.0).abs() < f32::EPSILON);
    assert!((sy - 250.0).abs() < 0.01);

    // Canonical SemanticGraph and Merkle root hash remain unchanged after scrolling.
    assert_eq!(engine.extract_semantic_graph(), before_graph);
    assert_eq!(engine.semantic_root_hash(), before_hash);

    // Enlarging the viewport past the document height re-clamps scroll_y back to 0.0.
    engine.set_viewport(400, 4000);
    let (_, resized_max_y) = engine.max_scroll_offset();
    assert_eq!(resized_max_y, 0.0);
    assert_eq!(engine.scroll_offset(), (0.0, 0.0));
}

#[test]
fn pure_rust_engine_viewport_zoom_clamps_expands_scroll_and_renders_bounded_rgba() {
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(360, 240);
    engine.load_html(
        "https://zoom.example/page",
        r#"<html><body><main style="width: 360px; height: 240px;">
            <button style="width: 180px; height: 48px;">Zoom Target</button>
        </main></body></html>"#,
    );

    assert!((engine.viewport_zoom() - 1.0).abs() < f32::EPSILON);

    // Lower and upper clamping to [0.5, 4.0].
    assert!((engine.set_viewport_zoom(0.1) - 0.5).abs() < f32::EPSILON);
    assert!((engine.set_viewport_zoom(9.0) - 4.0).abs() < f32::EPSILON);

    // Non-finite and non-positive values are ignored and preserve current zoom.
    assert!((engine.set_viewport_zoom(f32::NAN) - 4.0).abs() < f32::EPSILON);
    assert!((engine.set_viewport_zoom(f32::INFINITY) - 4.0).abs() < f32::EPSILON);
    assert!((engine.set_viewport_zoom(0.0) - 4.0).abs() < f32::EPSILON);
    assert!((engine.set_viewport_zoom(-2.0) - 4.0).abs() < f32::EPSILON);

    // Zooming in to 2.0 expands scrollable extents in both X and Y.
    assert!((engine.set_viewport_zoom(2.0) - 2.0).abs() < f32::EPSILON);
    let (max_x, max_y) = engine.max_scroll_offset();
    assert!(
        max_x > 0.0,
        "zoomed viewport should allow horizontal scroll"
    );
    assert!(max_y > 0.0, "zoomed viewport should allow vertical scroll");

    let (sx, sy) = engine.scroll_by(120.0, 90.0);
    assert!(sx > 0.0);
    assert!(sy > 0.0);

    // Rasterized RGBA output dimensions remain bounded to the logical viewport size.
    let (w, h, rgba) = engine.render_viewport_rgba(false);
    assert_eq!((w, h), (360, 240));
    assert_eq!(rgba.len(), (w as usize) * (h as usize) * 4);

    // Zooming back out to 1.0 re-clamps scroll offsets within updated bounds.
    assert!((engine.set_viewport_zoom(1.0) - 1.0).abs() < f32::EPSILON);
    let (reclamped_max_x, reclamped_max_y) = engine.max_scroll_offset();
    let (after_x, after_y) = engine.scroll_offset();
    assert!(after_x <= reclamped_max_x + 0.01);
    assert!(after_y <= reclamped_max_y + 0.01);

    // Navigating to a different URL resets viewport zoom back to 1.0.
    assert!((engine.set_viewport_zoom(2.5) - 2.5).abs() < f32::EPSILON);
    engine.load_html(
        "https://zoom.example/other",
        "<html><body><p>Other</p></body></html>",
    );
    assert!((engine.viewport_zoom() - 1.0).abs() < f32::EPSILON);
}

#[test]
fn pure_rust_engine_scroll_offset_parity_across_rgba_png_and_set_of_mark() {
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(360, 180);
    let mut html = String::from(
        r#"<html><body><main><button id="top-btn" style="width: 140px; height: 40px;">Top Action</button>"#,
    );
    for i in 0..12 {
        html.push_str(&format!(
            "<p style=\"height: 40px;\">Spacer paragraph {i}</p>"
        ));
    }
    html.push_str(
        r#"<button id="bottom-btn" style="width: 160px; height: 40px;">Bottom Action</button></main></body></html>"#,
    );
    engine.load_html("https://scroll-parity.example/page", &html);

    let graph_before = engine.extract_semantic_graph();
    let hash_before = engine.semantic_root_hash();
    let som_top = engine.capture_set_of_mark(360, 180);
    assert!(
        som_top.items.iter().any(|i| i.label == "Top Action"),
        "top button should be visible before scrolling"
    );
    assert!(
        !som_top.items.iter().any(|i| i.label == "Bottom Action"),
        "bottom button should be off-screen before scrolling"
    );

    let bottom_raw_bounds = graph_before
        .nodes
        .values()
        .find(|n| n.text == "Bottom Action")
        .and_then(|n| n.bounds)
        .expect("bottom button must have layout bounds");

    let (_, _, rgba_top) = engine.render_viewport_rgba(true);
    let png_top = engine
        .render_viewport_png(true)
        .expect("top PNG render should succeed");

    // Scroll down until the bottom button enters the viewport.
    let target_scroll_y = (bottom_raw_bounds.y - 40.0).max(1.0);
    let (_, actual_scroll_y) = engine.scroll_by(0.0, target_scroll_y);
    assert!(actual_scroll_y > 0.0, "scroll_y must be positive");

    // Canonical SemanticGraph and Merkle root hash remain unchanged.
    assert_eq!(engine.extract_semantic_graph(), graph_before);
    assert_eq!(engine.semantic_root_hash(), hash_before);

    // Set-of-Mark reflects the active scroll offset with exact translated Y coordinate.
    let som_scrolled = engine.capture_set_of_mark(360, 180);
    assert!(
        !som_scrolled.items.iter().any(|i| i.label == "Top Action"),
        "top button must scroll out of Set-of-Mark viewport"
    );
    let bottom_mark = som_scrolled
        .items
        .iter()
        .find(|i| i.label == "Bottom Action")
        .expect("bottom button must enter Set-of-Mark viewport after scrolling");
    let expected_y = (bottom_raw_bounds.y - actual_scroll_y).max(0.0);
    assert!(
        (bottom_mark.bounds.y - expected_y).abs() < 0.01,
        "scrolled Set-of-Mark Y ({}) must match raw_y - scroll_y ({expected_y})",
        bottom_mark.bounds.y
    );

    // RGBA and PNG renders both reflect the scrolled viewport and match each other.
    let (rw, rh, rgba_scrolled) = engine.render_viewport_rgba(true);
    assert_eq!((rw, rh), (360, 180));
    assert_ne!(
        rgba_top, rgba_scrolled,
        "scrolled RGBA frame must reflect scroll offset"
    );

    let png_scrolled = engine
        .render_viewport_png(true)
        .expect("scrolled PNG render should succeed");
    assert_eq!((png_scrolled.width, png_scrolled.height), (360, 180));
    assert_eq!(png_scrolled.som_marker_count, som_scrolled.items.len());
    assert_ne!(
        png_top.png_bytes, png_scrolled.png_bytes,
        "scrolled PNG frame must reflect scroll offset"
    );
}

#[test]
fn pure_rust_engine_same_url_load_html_resets_3x_zoom_while_flush_mutations_preserves_zoom() {
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(412, 892);
    let url = "https://zoom-reset.example/page";
    let html = r#"<html><body><main style="width: 412px; height: 892px;">
        <button id="action" style="width: 180px; height: 48px;">Action</button>
    </main></body></html>"#;
    engine.load_html(url, html);

    assert!((engine.set_viewport_zoom(3.0) - 3.0).abs() < f32::EPSILON);
    let (zoomed_max_x, _) = engine.max_scroll_offset();
    assert!(
        (zoomed_max_x - 824.0).abs() < 1.0,
        "3.0x zoom on 412dp viewport should yield ~824dp max_scroll_x, got {zoomed_max_x}"
    );
    let (sx, sy) = engine.scroll_by(200.0, 120.0);
    assert!(sx > 0.0 && sy > 0.0);

    // In-page DOM mutations flush via recompute_styles_layout_and_graph() and preserve active zoom.
    engine.load_html(
        url,
        r#"<html><body><main style="width: 412px; height: 892px;">
            <p id="status">initial</p>
            <script>document.getElementById("status").textContent = "updated";</script>
        </main></body></html>"#,
    );
    assert!(
        (engine.viewport_zoom() - 1.0).abs() < f32::EPSILON,
        "same-URL load_html must reset viewport_zoom from 3.0x to 1.0x"
    );
    assert_eq!(engine.scroll_offset(), (0.0, 0.0));
    let (reset_max_x, _) = engine.max_scroll_offset();
    assert!(
        reset_max_x.abs() < 0.01,
        "1.0x zoom on 412dp viewport should have max_scroll_x == 0.0, got {reset_max_x}"
    );

    // Verify dynamic DOM mutation via execute_inline_scripts_best_effort preserves active 3.0x zoom.
    assert!((engine.set_viewport_zoom(3.0) - 3.0).abs() < f32::EPSILON);
    let _ = engine.execute_inline_scripts_best_effort();
    assert!(
        (engine.viewport_zoom() - 3.0).abs() < f32::EPSILON,
        "in-page script mutations must not reset active pinch zoom"
    );

    // Reloading the exact same URL via load_html resets 3.0x zoom back to 1.0x.
    engine.load_html(url, html);
    assert!((engine.viewport_zoom() - 1.0).abs() < f32::EPSILON);
    let (final_max_x, _) = engine.max_scroll_offset();
    assert!(final_max_x.abs() < 0.01);
}

#[test]
fn pure_rust_engine_offline_navigation_renders_styled_plain_language_notice() {
    let mut engine = PureRustWebEngine::new();
    let url = "https://www.google.com/search?q=wikipedia&lang=<en>";
    engine
        .navigate(url)
        .expect("offline fallback navigation should succeed");

    assert_eq!(engine.current_url(), url);
    let graph = engine.extract_semantic_graph();
    assert_eq!(
        graph.title,
        "Page: https://www.google.com/search?q=wikipedia&lang=<en>"
    );
    assert!(
        graph
            .nodes
            .values()
            .any(|node| node.text.contains("Offline Mode")),
        "offline fallback should display a clear Offline Mode heading"
    );
    assert!(
        graph.nodes.values().any(|node| node
            .text
            .contains("live HTTPS networking is currently offline")),
        "offline fallback should explain in plain language why live page graphics are unavailable"
    );
    assert!(
        graph.nodes.values().any(|node| node
            .text
            .contains("https://www.google.com/search?q=wikipedia&lang=<en>")),
        "offline fallback should display the escaped requested URL"
    );
}

#[test]
fn sync_to_async_render_viewport_png_matches_sync_when_scrolled_and_zoomed() {
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};

    struct ParkWaker(std::thread::Thread);
    impl Wake for ParkWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    fn block_on<T>(mut fut: BoxFuture<'_, T>) -> T {
        let waker = Waker::from(Arc::new(ParkWaker(std::thread::current())));
        let mut cx = Context::from_waker(&waker);
        loop {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(output) => return output,
                Poll::Pending => std::thread::park(),
            }
        }
    }

    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(400, 300);
    engine.load_html(
        "https://example.org/scroll-zoom",
        r#"<html><body>
            <main style="width: 600px; height: 900px;">
                <button style="width: 180px; height: 48px;">Top Action</button>
                <div style="width: 500px; height: 320px;">Spacer</div>
                <button style="width: 220px; height: 48px;">Middle Action</button>
                <div style="width: 500px; height: 320px;">Spacer Two</div>
                <button style="width: 200px; height: 48px;">Bottom Action</button>
            </main>
        </body></html>"#,
    );

    let baseline_png = engine
        .render_viewport_png(true)
        .expect("baseline sync render")
        .png_bytes;

    assert!((engine.set_viewport_zoom(1.5) - 1.5).abs() < f32::EPSILON);
    let (sx, sy) = engine.scroll_by(40.0, 220.0);
    assert!(sx > 0.0 && sy > 0.0, "expected non-zero scroll offsets");
    assert_eq!(engine.viewport_scroll_and_zoom(), (sx, sy, 1.5));

    let sync_with_som = engine
        .render_viewport_png(true)
        .expect("scrolled sync render with SoM");
    let sync_without_som = engine
        .render_viewport_png(false)
        .expect("scrolled sync render without SoM");
    assert_ne!(
        sync_with_som.png_bytes, baseline_png,
        "scrolled and zoomed render must differ from origin 1.0x render"
    );

    let async_engine = SyncToAsyncEngine::new(engine);
    for mode in [
        RenderMode::Auto,
        RenderMode::CpuSoftware,
        RenderMode::GpuVello,
    ] {
        let async_with_som = block_on(async_engine.render_viewport_png(mode, true))
            .expect("async scrolled render with SoM");
        assert_eq!(async_with_som.width, sync_with_som.width);
        assert_eq!(async_with_som.height, sync_with_som.height);
        assert_eq!(
            async_with_som.som_marker_count,
            sync_with_som.som_marker_count
        );
        assert_eq!(
            async_with_som.png_bytes, sync_with_som.png_bytes,
            "async scrolled/zoomed PNG with SoM must be pixel-identical to sync render for {mode:?}"
        );

        let async_without_som = block_on(async_engine.render_viewport_png(mode, false))
            .expect("async scrolled render without SoM");
        assert_eq!(
            async_without_som.png_bytes, sync_without_som.png_bytes,
            "async scrolled/zoomed PNG without SoM must be pixel-identical to sync render for {mode:?}"
        );
    }
}

#[test]
fn cross_viewport_capture_set_of_mark_clamps_scroll_and_retains_visible_markers() {
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(320, 200);
    engine.load_html(
        "https://example.org/responsive-scroll",
        r#"<html>
            <head>
                <style>
                    @media (max-width: 500px) {
                        .hero { height: 600px; }
                    }
                    @media (min-width: 600px) {
                        .hero { height: 120px; }
                    }
                </style>
            </head>
            <body>
                <main class="hero" style="width: 300px;">
                    <button style="width: 140px; height: 40px;">Primary CTA</button>
                    <a href="/docs" style="width: 120px; height: 32px;">Docs</a>
                </main>
            </body>
        </html>"#,
    );

    // Scroll deep while in the tall narrow viewport.
    let (_, sy) = engine.scroll_by(0.0, 350.0);
    assert!(
        sy >= 200.0,
        "expected deep scroll in narrow tall viewport, got {sy}"
    );

    // Capture Set-of-Mark for a shorter/wider viewport where max_scroll_y clamps down to 0.
    let wide_som = engine.capture_set_of_mark(800, 400);
    assert!(
        wide_som
            .items
            .iter()
            .any(|item| item.label == "Primary CTA"),
        "clamped cross-viewport SoM must retain top Primary CTA button; got {:?}",
        wide_som.items
    );
    assert!(
        wide_som.items.iter().any(|item| item.label == "Docs"),
        "clamped cross-viewport SoM must retain Docs link; got {:?}",
        wide_som.items
    );

    // Verify granular screenshot capture at the same alternate viewport agrees on marker count.
    let granular = engine
        .capture_granular_screenshot(
            &crate::capture::GranularScreenshotRequest::new()
                .with_dimensions(800, 400)
                .with_set_of_mark(true),
        )
        .expect("granular capture should succeed");
    assert_eq!(granular.som_marker_count, wide_som.items.len());
}

#[test]
fn alternate_viewport_som_and_granular_capture_preserve_live_node_ids_after_dom_mutations() {
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(1280, 720);
    engine.load_html(
        "https://example.org/mutated-grounding",
        r#"<html><body>
            <main id="container" style="width: 600px; height: 400px;">
                <button id="remove-me" style="width: 120px; height: 36px;">Remove Me</button>
                <button id="keep-me" style="width: 140px; height: 36px;">Keep Target</button>
                <a id="keep-link" href="/next" style="width: 120px; height: 32px;">Next Page</a>
            </main>
        </body></html>"#,
    );

    let initial_graph = engine.extract_semantic_graph();
    let container_id = initial_graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("container"))
        .expect("container node")
        .id;
    let remove_id = initial_graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("remove-me"))
        .expect("remove-me node")
        .id;
    let keep_id = initial_graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("keep-me"))
        .expect("keep-me node")
        .id;
    let link_id = initial_graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("keep-link"))
        .expect("keep-link node")
        .id;

    // Insert a new button at index 0 and remove the original first button so sequential
    // re-extraction without NodeIdRegistry reconciliation would shift every NodeId.
    let mut inserted = SemanticNode::new(NodeId(999), AriaRole::Button, "Inserted Banner");
    inserted
        .attributes
        .insert("style".to_owned(), "width: 140px; height: 36px;".to_owned());
    let diff = engine.apply_mutations(vec![
        DomMutation::InsertNode {
            parent_id: Some(container_id),
            index: Some(0),
            node: inserted,
        },
        DomMutation::RemoveNode { node_id: remove_id },
    ]);
    assert!(!diff.is_empty());

    let live_graph = engine.extract_semantic_graph();
    let live_keep = live_graph
        .nodes
        .values()
        .find(|n| n.text == "Keep Target")
        .expect("live Keep Target")
        .id;
    let live_link = live_graph
        .nodes
        .values()
        .find(|n| n.text == "Next Page")
        .expect("live Next Page")
        .id;
    let live_inserted = live_graph
        .nodes
        .values()
        .find(|n| n.text == "Inserted Banner")
        .expect("live Inserted Banner")
        .id;
    assert_eq!(live_keep, keep_id);
    assert_eq!(live_link, link_id);

    // Snapshot registry bindings before alternate-viewport extraction.
    let dom_before_keep = engine.node_id_registry.lookup_semantic_node(live_keep);
    let dom_before_inserted = engine.node_id_registry.lookup_semantic_node(live_inserted);

    // Alternate-viewport Set-of-Mark and extract_graph_for_viewport (used by granular capture)
    // must preserve the exact live NodeIds from self.graph without mutating node_id_registry.
    let alt_som = engine.capture_set_of_mark(640, 480);
    assert!(
        !alt_som.items.is_empty(),
        "expected interactive items in alternate viewport"
    );
    for item in &alt_som.items {
        let live_node = live_graph
            .nodes
            .get(&item.node_id)
            .expect("every alternate-viewport SoM node_id must exist in self.graph");
        assert_eq!(live_node.text, item.label);
    }
    assert_eq!(
        alt_som
            .items
            .iter()
            .find(|i| i.label == "Keep Target")
            .map(|i| i.node_id),
        Some(live_keep)
    );
    assert_eq!(
        alt_som
            .items
            .iter()
            .find(|i| i.label == "Next Page")
            .map(|i| i.node_id),
        Some(live_link)
    );
    assert_eq!(
        alt_som
            .items
            .iter()
            .find(|i| i.label == "Inserted Banner")
            .map(|i| i.node_id),
        Some(live_inserted)
    );

    let alt_graph = engine.extract_graph_for_viewport(LayoutViewport::from_dimensions(640, 480));
    assert_eq!(
        alt_graph.nodes.get(&live_keep).map(|n| n.text.as_str()),
        Some("Keep Target")
    );
    assert_eq!(
        alt_graph.nodes.get(&live_link).map(|n| n.text.as_str()),
        Some("Next Page")
    );
    assert_eq!(
        alt_graph.nodes.get(&live_inserted).map(|n| n.text.as_str()),
        Some("Inserted Banner")
    );

    // Registry state must remain untouched by read-only alternate-viewport reconciliation.
    assert_eq!(
        engine.node_id_registry.lookup_semantic_node(live_keep),
        dom_before_keep
    );
    assert_eq!(
        engine.node_id_registry.lookup_semantic_node(live_inserted),
        dom_before_inserted
    );
}

#[test]
fn pure_rust_web_engine_semantic_graph_ref_matches_extract_semantic_graph() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://borrow.example/page",
        "<html><head><title>Borrow Test</title></head><body><button>Activate</button></body></html>",
    );

    let borrowed = engine
        .semantic_graph_ref()
        .expect("PureRustWebEngine must expose a borrowed SemanticGraph");
    let extracted = engine.extract_semantic_graph();
    assert_eq!(borrowed, &extracted);
    assert_eq!(borrowed.url, "https://borrow.example/page");
    assert_eq!(borrowed.title, "Borrow Test");

    // Subsequent DOM mutations are immediately reflected through the borrowed reference.
    let btn_id = borrowed
        .nodes
        .values()
        .find(|node| node.text.contains("Activate"))
        .expect("button node must exist")
        .id;
    let _ = engine.apply_mutations(vec![DomMutation::SetAttribute {
        node_id: btn_id,
        name: "aria-pressed".to_owned(),
        value: Some("true".to_owned()),
    }]);
    let updated = engine
        .semantic_graph_ref()
        .expect("PureRustWebEngine must continue returning Some after mutation");
    assert_eq!(
        updated
            .nodes
            .get(&btn_id)
            .and_then(|node| node.attributes.get("aria-pressed"))
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(updated, &engine.extract_semantic_graph());
}

#[test]
fn custom_web_engine_backend_compiles_with_default_semantic_graph_ref_none() {
    struct MinimalCustomBackend {
        url: String,
    }

    impl WebEngineBackend for MinimalCustomBackend {
        fn navigate(&mut self, url: &str) -> Result<(), EngineError> {
            self.url = url.to_owned();
            Ok(())
        }

        fn current_url(&self) -> &str {
            &self.url
        }

        fn extract_semantic_graph(&self) -> SemanticGraph {
            SemanticGraph::new(&self.url, "Minimal")
        }

        fn evaluate_script(&mut self, _script: &str) -> Result<String, EngineError> {
            Ok(String::new())
        }

        fn capture_set_of_mark(
            &self,
            viewport_width: u32,
            viewport_height: u32,
        ) -> SetOfMarkOverlay {
            SetOfMarkOverlay {
                viewport_width,
                viewport_height,
                items: Vec::new(),
            }
        }

        fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
            Vec::new()
        }
    }

    let backend = MinimalCustomBackend {
        url: "https://custom.example".to_owned(),
    };
    assert!(
        backend.semantic_graph_ref().is_none(),
        "default WebEngineBackend::semantic_graph_ref must return None"
    );
    assert_eq!(
        backend.extract_semantic_graph().url,
        "https://custom.example"
    );
}
