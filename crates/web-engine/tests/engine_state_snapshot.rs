//! Wave 33E integration tests for bounded, redacted DOM + CookieJar engine state snapshots.

use std::sync::Arc;

use web_engine::net::{CookieJar, CookiePartitionKey, HttpMethod, PureRustHttpFetcher};
use web_engine::{
    EngineStateSnapshot, MAX_ENGINE_SNAPSHOT_COOKIES, MAX_ENGINE_SNAPSHOT_HTML_BYTES,
    MockWebEngine, PureRustWebEngine, SemanticGraph, WebEngineBackend,
};

#[test]
fn cookie_jar_snapshot_roundtrip_preserves_partitions_and_redacts_debug() {
    let jar = CookieJar::new();
    let default_part = CookiePartitionKey::default();
    let other_part = CookiePartitionKey::new("tab-2");

    jar.store_from_response_in_partition(
        "https://shop.example/checkout",
        &[
            "session=top-secret-token-123; Path=/; Secure; HttpOnly",
            "cart=item-a; Path=/",
        ],
        &default_part,
    );
    jar.store_from_response_in_partition(
        "https://shop.example/checkout",
        &["isolated=part2-secret-999; Path=/"],
        &other_part,
    );

    let snapshot = jar.snapshot();
    assert_eq!(snapshot.len(), 3);

    // Debug output must NEVER leak raw cookie values.
    let debug_str = format!("{snapshot:?}");
    assert!(!debug_str.contains("top-secret-token-123"));
    assert!(!debug_str.contains("part2-secret-999"));
    assert!(debug_str.contains("cookie_count: 3"));

    // Mutate jar after snapshot: overwrite cart, add a new cookie, clear partition 2.
    jar.store_from_response_in_partition(
        "https://shop.example/checkout",
        &[
            "cart=item-mutated; Path=/",
            "post_nav=should-disappear; Path=/",
        ],
        &default_part,
    );
    jar.clear_partition("tab-2");
    assert!(
        jar.cookie_header_for_partition(
            "https://shop.example/checkout",
            HttpMethod::Get,
            false,
            &other_part,
        )
        .is_none()
    );

    // Restore snapshot and verify both partitions revert deterministically.
    jar.restore_snapshot(&snapshot);
    let restored_default = jar
        .cookie_header_for_partition(
            "https://shop.example/checkout",
            HttpMethod::Get,
            false,
            &default_part,
        )
        .expect("default partition cookies restored");
    assert!(restored_default.contains("session=top-secret-token-123"));
    assert!(restored_default.contains("cart=item-a"));
    assert!(!restored_default.contains("post_nav"));

    let restored_other = jar
        .cookie_header_for_partition(
            "https://shop.example/checkout",
            HttpMethod::Get,
            false,
            &other_part,
        )
        .expect("tab-2 partition cookies restored");
    assert_eq!(restored_other, "isolated=part2-secret-999");
}

#[test]
fn pure_rust_engine_captures_and_restores_dom_and_cookie_jar() {
    let jar = Arc::new(CookieJar::new());
    let fetcher = PureRustHttpFetcher::new().with_cookie_jar(Arc::clone(&jar));
    let mut engine = PureRustWebEngine::new().with_http_fetcher(Box::new(fetcher));

    jar.store_from_response(
        "https://app.example/step1",
        &["auth=step1-secret-val; Path=/"],
    );
    engine.load_html(
        "https://app.example/step1",
        "<html><head><title>Step One</title></head><body><h1>Step One</h1><button>Buy</button></body></html>",
    );
    engine.set_viewport_zoom(1.25);

    let snapshot = engine
        .capture_engine_state()
        .expect("PureRustWebEngine should capture EngineStateSnapshot");
    assert_eq!(snapshot.url, "https://app.example/step1");
    assert!(
        snapshot
            .dom_html
            .as_deref()
            .unwrap_or_default()
            .contains("Step One")
    );
    assert_eq!(snapshot.cookies.as_ref().map(|c| c.len()), Some(1));

    // Mutate DOM and CookieJar as if the agent navigated forward.
    jar.store_from_response(
        "https://app.example/step2",
        &["auth=step2-overwritten; Path=/", "extra=step2-only; Path=/"],
    );
    engine.load_html(
        "https://app.example/step2",
        "<html><head><title>Step Two</title></head><body><h1>Step Two</h1></body></html>",
    );
    engine.set_viewport_zoom(1.0);
    assert_eq!(engine.current_url(), "https://app.example/step2");

    // Restore snapshot.
    let restored = engine
        .restore_engine_state(&snapshot)
        .expect("restore_engine_state should succeed");
    assert!(restored);
    assert_eq!(engine.current_url(), "https://app.example/step1");
    assert!((engine.viewport_zoom() - 1.25).abs() < f32::EPSILON);

    let graph = engine.extract_semantic_graph();
    assert_eq!(graph.title, "Step One");
    assert!(graph.nodes.values().any(|n| n.text.contains("Step One")));

    let header = jar
        .cookie_header_for_request("https://app.example/step1", HttpMethod::Get, false)
        .expect("cookie header restored");
    assert_eq!(header, "auth=step1-secret-val");
}

#[test]
fn mock_web_engine_captures_and_restores_state_and_cookies() {
    let jar = Arc::new(CookieJar::new());
    let mut engine = MockWebEngine::new().with_cookie_jar(Arc::clone(&jar));
    engine
        .navigate("https://mock.example/start")
        .expect("navigate start");
    jar.store_from_response("https://mock.example/start", &["sid=mock-secret-a; Path=/"]);

    let snapshot = engine
        .capture_engine_state()
        .expect("MockWebEngine should capture EngineStateSnapshot");

    engine
        .navigate("https://mock.example/after")
        .expect("navigate after");
    jar.store_from_response("https://mock.example/after", &["sid=mock-secret-b; Path=/"]);

    assert!(engine.restore_engine_state(&snapshot).expect("restore"));
    assert_eq!(engine.current_url(), "https://mock.example/start");
    let header = jar
        .cookie_header_for_request("https://mock.example/start", HttpMethod::Get, false)
        .expect("restored cookie");
    assert_eq!(header, "sid=mock-secret-a");
}

#[test]
fn engine_state_snapshot_bounds_and_redacts_credentials_and_cookies() {
    let jar = CookieJar::new();
    for idx in 0..(MAX_ENGINE_SNAPSHOT_COOKIES + 20) {
        let raw = format!("k{idx}=secret_cookie_val_{idx}; Path=/");
        let part = CookiePartitionKey::new(format!("p{}", idx / 200));
        jar.store_from_response_in_partition("https://bounds.example/", &[raw.as_str()], &part);
    }

    let huge_html = "a".repeat(MAX_ENGINE_SNAPSHOT_HTML_BYTES + 4096);
    let snap = EngineStateSnapshot::bounded(
        "https://alice:hunter2@bounds.example/path?token=raw-tok-xyz".to_owned(),
        SemanticGraph::default(),
        Some(huge_html),
        (0.0, 0.0, 1.0),
        Some(jar.snapshot()),
    );

    assert!(
        snap.dom_html.as_ref().map_or(0, String::len) <= MAX_ENGINE_SNAPSHOT_HTML_BYTES,
        "DOM HTML must be truncated to MAX_ENGINE_SNAPSHOT_HTML_BYTES"
    );
    assert!(
        snap.cookies.as_ref().map_or(0, |c| c.len()) <= MAX_ENGINE_SNAPSHOT_COOKIES,
        "Cookie count must be capped at MAX_ENGINE_SNAPSHOT_COOKIES"
    );

    let debug_out = format!("{snap:?}");
    assert!(!debug_out.contains("hunter2"), "password must be redacted");
    assert!(
        !debug_out.contains("secret_cookie_val_0"),
        "cookie value must be redacted"
    );
    assert!(
        !debug_out.contains("raw-tok-xyz"),
        "query token must be redacted"
    );
}
