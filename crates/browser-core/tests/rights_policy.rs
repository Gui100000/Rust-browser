//! Integration tests for the Pure-Rust `browser-core` rights policy engine.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use browser_core::{
    ControlMode, CoreError, OfflineRightsFetcher, OriginRightsBundle, RightsDecision,
    RightsMetadata, RightsOriginFetcher, RightsPolicyEvaluator, RobotsTxt, TdmRep,
    split_http_origin_and_path, wildcard_path_matches,
};

#[test]
fn robots_txt_rfc9309_wildcards_specificity_and_query_strings() {
    let robots = RobotsTxt::parse(
        "User-agent: *\n\
         Disallow: /search?\n\
         Allow: /search?q=public$\n\
         Disallow: /*.pdf$\n\
         Allow: /docs/*.pdf$\n\
         \n\
         User-agent: RustBrowser\n\
         User-agent: RustBrowser-Mobile\n\
         Disallow: /agent-blocked/\n\
         Allow: /agent-blocked/allowed-sub/\n",
    );

    // Wildcard group applies to OtherBot.
    assert!(!robots.is_allowed("OtherBot/1.0", "/search?q=private"));
    assert!(robots.is_allowed("OtherBot/1.0", "/search?q=public"));
    assert!(!robots.is_allowed("OtherBot/1.0", "/reports/q4.pdf"));
    assert!(robots.is_allowed("OtherBot/1.0", "/docs/spec.pdf"));
    assert!(robots.is_allowed("OtherBot/1.0", "/reports/q4.pdf.html"));

    // Specific group overrides wildcard group for RustBrowser.
    assert!(robots.is_allowed("RustBrowser/1.0", "/search?q=private"));
    assert!(!robots.is_allowed("RustBrowser/1.0", "/agent-blocked/secret"));
    assert!(robots.is_allowed("RustBrowser/1.0", "/agent-blocked/allowed-sub/doc"));
}

#[test]
fn tdmrep_json_first_match_order_and_unicode_escapes() {
    let raw = r#"[
        {
            "location": "/public/news/*",
            "tdm-reservation": 0
        },
        {
            "location": "/public/*",
            "tdm-reservation": 1,
            "tdm-policy": "https://example.org/policy?lang=\u0065\u006e"
        }
    ]"#;
    let tdmrep = TdmRep::parse(raw).expect("tdmrep.json should parse");

    // First matching rule wins per W3C TDMRep.
    let news = tdmrep
        .match_path("/public/news/today")
        .expect("should match /public/news/*");
    assert!(!news.tdm_reservation);

    let other = tdmrep
        .match_path("/public/archive/2026")
        .expect("should match /public/*");
    assert!(other.tdm_reservation);
    assert_eq!(
        other.tdm_policy.as_deref(),
        Some("https://example.org/policy?lang=en")
    );
}

#[test]
fn evaluator_enforces_combined_origin_headers_and_meta_rules() {
    let fetcher = OfflineRightsFetcher::new().with_origin(
        "https://news.example",
        OriginRightsBundle {
            robots_txt: Some("User-agent: *\nDisallow: /subscriber-only/\n".to_owned()),
            tdmrep_json: Some(
                r#"[{"location": "/articles/*", "tdm-reservation": 1, "tdm-policy": "https://news.example/tdm"}]"#
                    .to_owned(),
            ),
        },
    );
    let evaluator = RightsPolicyEvaluator::new("RustBrowser/1.0", Arc::new(fetcher));

    // Origin robots.txt disallow blocks automated modes, never HumanGui.
    let decision = evaluator.evaluate_url(
        "https://news.example/subscriber-only/story",
        ControlMode::AutonomousAgent,
        None,
    );
    assert!(decision.is_blocked());
    assert_eq!(
        evaluator.evaluate_url(
            "https://news.example/subscriber-only/story",
            ControlMode::HumanGui,
            None,
        ),
        RightsDecision::Allow
    );

    // Origin tdmrep.json blocks grounding, includes policy URL in reason.
    let tdm_decision = evaluator.evaluate_url(
        "https://news.example/articles/123",
        ControlMode::HeadlessGrounding,
        None,
    );
    match tdm_decision {
        RightsDecision::BlockAutomatedIngestion { reason } => {
            assert!(reason.contains("tdm-reservation=1"));
            assert!(reason.contains("https://news.example/tdm"));
        }
        other => panic!("expected BlockAutomatedIngestion, got {other:?}"),
    }

    // Page-level `X-Robots-Tag: noai` blocks even on open paths.
    let mut headers = BTreeMap::new();
    headers.insert("x-robots-tag".to_owned(), "noai".to_owned());
    let page_meta = RightsMetadata::from_http_headers(&headers, "RustBrowser/1.0");
    assert!(
        evaluator
            .evaluate_url(
                "https://news.example/open/page",
                ControlMode::HeadlessGrounding,
                Some(&page_meta),
            )
            .is_blocked()
    );
    assert_eq!(
        evaluator.evaluate_url(
            "https://news.example/open/page",
            ControlMode::HumanGui,
            Some(&page_meta),
        ),
        RightsDecision::Allow
    );
}

#[test]
fn evaluator_fails_closed_on_malformed_tdmrep_json() {
    let fetcher = OfflineRightsFetcher::new().with_origin(
        "https://broken.example",
        OriginRightsBundle {
            robots_txt: None,
            tdmrep_json: Some("{not valid json".to_owned()),
        },
    );
    let evaluator = RightsPolicyEvaluator::new("RustBrowser", Arc::new(fetcher));

    assert!(
        evaluator
            .evaluate_url(
                "https://broken.example/page",
                ControlMode::AutonomousAgent,
                None,
            )
            .is_blocked()
    );
    assert_eq!(
        evaluator.evaluate_url("https://broken.example/page", ControlMode::HumanGui, None),
        RightsDecision::Allow
    );
}

struct StubFetcher {
    calls: AtomicUsize,
}

impl RightsOriginFetcher for StubFetcher {
    fn fetch_origin_rights(&self, _origin: &str) -> Result<OriginRightsBundle, CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(OriginRightsBundle::default())
    }
}

#[test]
fn evaluator_ttl_zero_disables_caching_and_clear_cache_resets_entries() {
    let fetcher = Arc::new(StubFetcher {
        calls: AtomicUsize::new(0),
    });
    let no_cache = RightsPolicyEvaluator::with_cache_config(
        "RustBrowser",
        Arc::clone(&fetcher) as Arc<dyn RightsOriginFetcher>,
        16,
        Duration::ZERO,
    );
    let _ = no_cache.evaluate_url("https://ttl.example/a", ControlMode::AutonomousAgent, None);
    let _ = no_cache.evaluate_url("https://ttl.example/b", ControlMode::AutonomousAgent, None);
    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 2);
    assert_eq!(no_cache.cache_len(), 0);

    let cached = RightsPolicyEvaluator::with_cache_config(
        "RustBrowser",
        Arc::clone(&fetcher) as Arc<dyn RightsOriginFetcher>,
        16,
        Duration::from_secs(60),
    );
    let _ = cached.evaluate_url("https://ttl.example/a", ControlMode::AutonomousAgent, None);
    assert_eq!(cached.cache_len(), 1);
    cached.clear_cache();
    assert_eq!(cached.cache_len(), 0);
}

#[test]
fn url_origin_splitter_and_wildcard_matcher_edge_cases() {
    assert_eq!(
        split_http_origin_and_path("HTTPS://Example.ORG:8443/path?a=1#frag"),
        Some((
            "https://example.org:8443".to_owned(),
            "/path?a=1".to_owned()
        ))
    );
    assert_eq!(
        split_http_origin_and_path("https://example.org"),
        Some(("https://example.org".to_owned(), "/".to_owned()))
    );
    assert_eq!(split_http_origin_and_path("about:blank"), None);
    assert_eq!(split_http_origin_and_path("file:///tmp/index.html"), None);

    assert!(wildcard_path_matches("/*", "/any/path"));
    assert!(wildcard_path_matches("/a*b*c$", "/a111b222c"));
    assert!(!wildcard_path_matches("/a*b*c$", "/a111b222cd"));
    assert!(!wildcard_path_matches("", "/anything"));
}

#[test]
fn authority_canonicalization_prevents_robots_and_tdmrep_opt_out_bypass() {
    let opt_out_bundle = OriginRightsBundle {
        robots_txt: Some("User-agent: *\nDisallow: /secret\n".to_owned()),
        tdmrep_json: Some(
            r#"[{"location": "/tdm-protected/*", "tdm-reservation": 1, "tdm-policy": "https://example.com/tdm"}]"#
                .to_owned(),
        ),
    };

    let fetcher = OfflineRightsFetcher::new()
        .with_origin("https://example.com", opt_out_bundle.clone())
        .with_origin("http://example.com", opt_out_bundle.clone())
        .with_origin("https://[::1]", opt_out_bundle);
    let evaluator = RightsPolicyEvaluator::new("RustBrowser/1.0", Arc::new(fetcher));

    let blocked_robots_urls = [
        "https://example.com:443/secret",
        "https://user:pass@example.com/secret",
        "https://a@b@example.com:443/secret",
        "http://example.com:80/secret",
        "https://EXAMPLE.COM.:443/secret",
        "https://example.com:/secret",
        "https://[::1]:443/secret",
        "https://[::1]:/secret",
    ];
    for target_url in blocked_robots_urls {
        assert!(
            evaluator
                .evaluate_url(target_url, ControlMode::AutonomousAgent, None)
                .is_blocked(),
            "robots.txt opt-out must block canonical alias: {target_url}"
        );
        assert_eq!(
            evaluator.evaluate_url(target_url, ControlMode::HumanGui, None),
            RightsDecision::Allow
        );
    }

    let blocked_tdm_urls = [
        "https://example.com:443/tdm-protected/doc",
        "https://user:pass@example.com/tdm-protected/doc",
        "https://a@b@example.com:443/tdm-protected/doc",
        "http://example.com:80/tdm-protected/doc",
        "https://EXAMPLE.COM.:443/tdm-protected/doc",
        "https://[::1]:443/tdm-protected/doc",
    ];
    for target_url in blocked_tdm_urls {
        assert!(
            evaluator
                .evaluate_url(target_url, ControlMode::HeadlessGrounding, None)
                .is_blocked(),
            "tdmrep.json opt-out must block canonical alias: {target_url}"
        );
    }

    // All canonical aliases for https://example.com, http://example.com, and https://[::1]
    // must collapse to exactly 3 cache entries.
    assert_eq!(evaluator.cache_len(), 3);

    // Non-default ports remain distinct origins and are not conflated with default ports.
    for distinct_url in [
        "https://example.com:8443/secret",
        "https://example.com:80/secret",
        "http://example.com:443/secret",
        "https://[::1]:8443/secret",
    ] {
        assert_eq!(
            evaluator.evaluate_url(distinct_url, ControlMode::AutonomousAgent, None),
            RightsDecision::Allow,
            "non-default port origin must stay distinct: {distinct_url}"
        );
    }
}

#[test]
fn offline_fetcher_and_splitter_canonicalize_authorities_and_reject_invalid_inputs() {
    // Seeding OfflineRightsFetcher with non-canonical origin forms matches canonical lookups.
    let fetcher = OfflineRightsFetcher::new()
        .with_origin(
            "HTTPS://user:pass@EXAMPLE.COM.:443/",
            OriginRightsBundle {
                robots_txt: Some("User-agent: *\nDisallow: /private/\n".to_owned()),
                tdmrep_json: None,
            },
        )
        .with_origin(
            "HTTP://[::1]:80/",
            OriginRightsBundle {
                robots_txt: None,
                tdmrep_json: Some(r#"[{"location": "/api/*", "tdm-reservation": 1}]"#.to_owned()),
            },
        );
    let evaluator = RightsPolicyEvaluator::new("RustBrowser", Arc::new(fetcher));

    assert!(
        evaluator
            .evaluate_url(
                "https://example.com/private/item",
                ControlMode::AutonomousAgent,
                None,
            )
            .is_blocked()
    );
    assert!(
        evaluator
            .evaluate_url("http://[::1]/api/v1", ControlMode::HeadlessGrounding, None,)
            .is_blocked()
    );

    // Direct splitter checks for canonicalization and edge cases.
    assert_eq!(
        split_http_origin_and_path("https://a@b@EXAMPLE.COM.:443/path?x=1#top"),
        Some(("https://example.com".to_owned(), "/path?x=1".to_owned()))
    );
    assert_eq!(
        split_http_origin_and_path("http://example.com:80/"),
        Some(("http://example.com".to_owned(), "/".to_owned()))
    );
    assert_eq!(
        split_http_origin_and_path("https://example.com:/path"),
        Some(("https://example.com".to_owned(), "/path".to_owned()))
    );
    assert_eq!(
        split_http_origin_and_path("https://[2001:DB8::1]:443/v6"),
        Some(("https://[2001:db8::1]".to_owned(), "/v6".to_owned()))
    );
    assert_eq!(
        split_http_origin_and_path("https://[::1]:8443/v6"),
        Some(("https://[::1]:8443".to_owned(), "/v6".to_owned()))
    );

    // Malformed authorities return None.
    for malformed in [
        "https:///path",
        "https://user@/path",
        "https://:443/path",
        "https://.:443/path",
        "https://example.com:notaport/path",
        "https://example.com:+443/path",
        "https://example.com:99999/path",
        "https://example.com:443:443/path",
        "https://[::1/path",
        "https://[]/path",
        "https://[::1]junk/path",
        "https://[::1]:bad/path",
    ] {
        assert_eq!(
            split_http_origin_and_path(malformed),
            None,
            "malformed URL should return None: {malformed}"
        );
    }
}
