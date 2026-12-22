use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::*;
use crate::error::CoreError;
use crate::handoff::ControlMode;

#[test]
fn robots_txt_longest_match_and_allow_tie_break() {
    let robots = RobotsTxt::parse(
        "\u{feff}# Global rules\n\
         User-agent: *\n\
         Disallow: /private/\n\
         Allow: /private/public/\n\
         Disallow: /exact$\n\
         Disallow: /search*secret\n\
         Allow: /tie\n\
         Disallow: /tie\n",
    );

    assert!(robots.is_allowed("RustBrowser/1.0", "/"));
    assert!(!robots.is_allowed("RustBrowser/1.0", "/private/doc.html"));
    assert!(robots.is_allowed("RustBrowser/1.0", "/private/public/doc.html"));
    assert!(!robots.is_allowed("RustBrowser/1.0", "/exact"));
    assert!(robots.is_allowed("RustBrowser/1.0", "/exact/more"));
    assert!(!robots.is_allowed("RustBrowser/1.0", "/search?q=mysecret"));
    assert!(robots.is_allowed("RustBrowser/1.0", "/tie"));
}

#[test]
fn robots_txt_specific_user_agent_overrides_wildcard_and_merges_groups() {
    let robots = RobotsTxt::parse(
        "User-agent: *\n\
         Disallow: /\n\
         \n\
         User-agent: RustBrowser\n\
         Allow: /docs/\n\
         \n\
         User-agent: rustbrowser\n\
         Disallow: /docs/internal/\n",
    );

    assert!(!robots.is_allowed("OtherBot", "/docs/guide"));
    assert!(robots.is_allowed("RustBrowser/2.0", "/docs/guide"));
    assert!(!robots.is_allowed("RustBrowser/2.0", "/docs/internal/secret"));
}

#[test]
fn robots_txt_empty_disallow_allows_all() {
    let robots = RobotsTxt::parse("User-agent: *\nDisallow:\n");
    assert!(robots.is_allowed("RustBrowser", "/anything"));
}

#[test]
fn tdmrep_json_parses_numeric_string_and_wildcard_rules() {
    let raw = r#"[
        {
            "location": "/open/*",
            "tdm-reservation": 0
        },
        {
            "location": "/articles/*",
            "tdm-reservation": 1,
            "tdm-policy": "https://publisher.example/tdm-policy.json"
        },
        {
            "location": "/legacy$",
            "tdm-reservation": "1"
        }
    ]"#;

    let tdmrep = TdmRep::parse(raw).expect("valid tdmrep.json should parse");
    assert_eq!(tdmrep.rules.len(), 3);

    let open = tdmrep
        .match_path("/open/page.html")
        .expect("matches /open/*");
    assert!(!open.tdm_reservation);
    assert_eq!(open.tdm_policy, None);

    let article = tdmrep
        .match_path("/articles/2026/rust.html")
        .expect("matches /articles/*");
    assert!(article.tdm_reservation);
    assert_eq!(
        article.tdm_policy.as_deref(),
        Some("https://publisher.example/tdm-policy.json")
    );

    assert!(tdmrep.match_path("/legacy").is_some());
    assert!(tdmrep.match_path("/legacy/extra").is_none());
}

#[test]
fn tdmrep_json_rejects_malformed_payloads() {
    for invalid in [
        "",
        "{}",
        r#"[{"location": "/a"}]"#,
        r#"[{"tdm-reservation": 1}]"#,
        r#"[{"location": "/a", "tdm-reservation": 2}]"#,
        r#"[{"location": "/a", "tdm-reservation": 1},]"#,
    ] {
        assert!(
            TdmRep::parse(invalid).is_err(),
            "expected invalid tdmrep.json '{invalid}' to fail"
        );
    }
}

#[test]
fn headers_and_meta_parse_noai_noimageai_noindex_and_tdm() {
    let mut headers = BTreeMap::new();
    headers.insert(
        "X-Robots-Tag".to_owned(),
        "noimageai, noindex, unavailable_after: 2027-01-01".to_owned(),
    );
    headers.insert("TDM-Reservation".to_owned(), "1".to_owned());
    headers.insert(
        "TDM-Policy".to_owned(),
        "https://example.org/tdm.json".to_owned(),
    );

    let mut meta = RightsMetadata::from_http_headers(&headers, "RustBrowser/1.0");
    assert!(meta.noimageai);
    assert!(meta.noindex);
    assert!(!meta.noai);
    assert_eq!(meta.tdm_reservation, Some(true));
    assert_eq!(
        meta.tdm_policy.as_deref(),
        Some("https://example.org/tdm.json")
    );

    // Bot-specific X-Robots-Tag for a different bot must not apply.
    meta.apply_robots_tag("OtherBot: noai", "RustBrowser/1.0");
    assert!(!meta.noai);

    // Bot-specific X-Robots-Tag for our bot applies.
    meta.apply_robots_tag("RustBrowser: noai", "RustBrowser/1.0");
    assert!(meta.noai);

    meta.apply_meta_tag("copyright", "Copyright 2026 Example Corp", "RustBrowser");
    assert_eq!(
        meta.copyright.as_deref(),
        Some("Copyright 2026 Example Corp")
    );
}

#[test]
fn evaluator_never_blocks_human_gui_and_blocks_automated_opt_outs() {
    let fetcher = OfflineRightsFetcher::new().with_origin(
        "https://publisher.example",
        OriginRightsBundle {
            robots_txt: Some("User-agent: *\nDisallow: /blocked/\n".to_owned()),
            tdmrep_json: Some(
                r#"[{"location": "/tdm/*", "tdm-reservation": 1, "tdm-policy": "https://publisher.example/policy"}]"#
                    .to_owned(),
            ),
        },
    );
    let evaluator = RightsPolicyEvaluator::new("RustBrowser/1.0", Arc::new(fetcher));

    // Human interactive browsing is NEVER blocked.
    assert_eq!(
        evaluator.evaluate_url(
            "https://publisher.example/blocked/page",
            ControlMode::HumanGui,
            None,
        ),
        RightsDecision::Allow
    );
    assert_eq!(
        evaluator.evaluate_url(
            "https://publisher.example/tdm/article",
            ControlMode::HumanGui,
            None,
        ),
        RightsDecision::Allow
    );

    // Automated modes are blocked by robots.txt and tdmrep.json.
    for mode in [
        ControlMode::AutonomousAgent,
        ControlMode::HeadlessGrounding,
        ControlMode::Collaborative,
    ] {
        assert!(
            evaluator
                .evaluate_url("https://publisher.example/blocked/page", mode, None)
                .is_blocked()
        );
        assert!(
            evaluator
                .evaluate_url("https://publisher.example/tdm/article", mode, None)
                .is_blocked()
        );
        assert_eq!(
            evaluator.evaluate_url("https://publisher.example/open/article", mode, None),
            RightsDecision::Allow
        );
    }

    // Page-level `noimageai` yields DisallowImageAi without blocking text grounding.
    let image_opt_out = RightsMetadata {
        noimageai: true,
        ..RightsMetadata::default()
    };
    assert_eq!(
        evaluator.evaluate_url(
            "https://publisher.example/open/article",
            ControlMode::HeadlessGrounding,
            Some(&image_opt_out),
        ),
        RightsDecision::DisallowImageAi
    );
}

struct CountingFetcher {
    calls: AtomicUsize,
    fail: bool,
}

impl RightsOriginFetcher for CountingFetcher {
    fn fetch_origin_rights(&self, _origin: &str) -> Result<OriginRightsBundle, CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            return Err(CoreError::NavigationBlocked("network down".to_owned()));
        }
        Ok(OriginRightsBundle::default())
    }
}

#[test]
fn evaluator_caches_origins_with_bounded_capacity_and_fails_closed_on_fetch_error() {
    let fetcher = Arc::new(CountingFetcher {
        calls: AtomicUsize::new(0),
        fail: false,
    });
    let evaluator = RightsPolicyEvaluator::with_cache_config(
        "RustBrowser",
        Arc::clone(&fetcher) as Arc<dyn RightsOriginFetcher>,
        2,
        Duration::from_secs(60),
    );

    assert_eq!(
        evaluator.evaluate_url("https://a.example/1", ControlMode::AutonomousAgent, None),
        RightsDecision::Allow
    );
    assert_eq!(
        evaluator.evaluate_url("https://a.example/2", ControlMode::AutonomousAgent, None),
        RightsDecision::Allow
    );
    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);
    assert_eq!(evaluator.cache_len(), 1);

    let _ = evaluator.evaluate_url("https://b.example/1", ControlMode::AutonomousAgent, None);
    let _ = evaluator.evaluate_url("https://c.example/1", ControlMode::AutonomousAgent, None);
    assert_eq!(evaluator.cache_len(), 2);

    // Failing fetcher fails closed for automated modes, but still allows HumanGui.
    let failing = Arc::new(CountingFetcher {
        calls: AtomicUsize::new(0),
        fail: true,
    });
    let fail_eval = RightsPolicyEvaluator::new("RustBrowser", failing);
    assert!(
        fail_eval
            .evaluate_url("https://down.example/", ControlMode::AutonomousAgent, None)
            .is_blocked()
    );
    assert_eq!(
        fail_eval.evaluate_url("https://down.example/", ControlMode::HumanGui, None),
        RightsDecision::Allow
    );
}

#[test]
fn tdmrep_json_rejects_invalid_rfc8259_numbers_control_chars_and_excessive_depth() {
    for invalid_num in ["01", ".5", "1.", "1e999"] {
        let payload = format!(r#"[{{"location":"/a","tdm-reservation":{invalid_num}}}]"#);
        assert!(
            matches!(TdmRep::parse(&payload), Err(CoreError::ConfigError(_))),
            "expected invalid RFC 8259 number `{invalid_num}` in tdmrep.json to fail"
        );
    }

    // Unescaped control character in JSON string.
    let control_payload = "[{\"location\":\"/a\x07b\",\"tdm-reservation\":1}]";
    assert!(matches!(
        TdmRep::parse(control_payload),
        Err(CoreError::ConfigError(_))
    ));

    // Nesting deeper than MAX_JSON_DEPTH (64) must be rejected with ConfigError.
    let deep_open = "[".repeat(66);
    let deep_close = "]".repeat(66);
    let deep_payload =
        format!(r#"[{{"location":"/a","tdm-reservation":1,"extra":{deep_open}1{deep_close}}}]"#);
    let err = TdmRep::parse(&deep_payload).expect_err("nesting > 64 must fail");
    assert!(
        matches!(err, CoreError::ConfigError(ref msg) if msg.contains("nesting depth")),
        "unexpected error for over-deep tdmrep.json: {err}"
    );
}
