//! Integration tests verifying end-to-end CSS `@media` preference cascade wiring
//! between `BrowserApp`, `AccessibilityConfig` / `GranularSettingsModel`, and `PureRustWebEngine`.

use browser_app::{
    AppHostTarget, BrowserApp, PreferredColorScheme, PreferredContrast, PreferredReducedMotion,
};
use browser_core::{AccessibilityConfig, BrowserConfig, ViewportSize};
use web_engine::{SemanticGraph, SemanticNode, WebEngineBackend};

const MEDIA_TEST_HTML: &str = r#"<!doctype html>
<html>
  <head>
    <title>WCAG 2.2 Media Preference Cascade</title>
    <style>
      #spinner { display: block; width: 40px; height: 40px; }
      #dark-badge { display: none; width: 120px; height: 32px; }
      #light-badge { display: none; width: 120px; height: 32px; }
      #contrast-banner { display: none; width: 240px; height: 36px; }
      #less-contrast-banner { display: none; width: 240px; height: 36px; }
      #card { display: block; width: 200px; height: 60px; padding: 8px; }

      @media (prefers-reduced-motion: reduce) {
        #spinner { display: none; }
      }
      @media (prefers-color-scheme: dark) {
        #dark-badge { display: block; }
        #card { font-family: "JetBrains Mono", monospace; }
      }
      @media (prefers-color-scheme: light) {
        #light-badge { display: block; }
      }
      @media (prefers-contrast: more) {
        #contrast-banner { display: block; }
        #card { width: 320px; padding: 20px; }
      }
      @media (prefers-contrast: less) {
        #less-contrast-banner { display: block; }
      }
    </style>
  </head>
  <body>
    <div id="spinner">Animated Spinner</div>
    <div id="dark-badge">Dark Theme Active</div>
    <div id="light-badge">Light Theme Active</div>
    <div id="contrast-banner">High Contrast Active</div>
    <div id="less-contrast-banner">Reduced Contrast Active</div>
    <section id="card">Accessible Card</section>
  </body>
</html>"#;

fn find_semantic_node_by_id<'a>(graph: &'a SemanticGraph, id: &str) -> Option<&'a SemanticNode> {
    graph
        .nodes
        .values()
        .find(|node| node.attributes.get("id").is_some_and(|val| val == id))
}

#[test]
fn bootstrap_synchronizes_initial_accessibility_config_into_engine_media_preferences() {
    let mut cfg = BrowserConfig::default();
    cfg.accessibility.high_contrast_mode = true;
    cfg.accessibility.prefers_reduced_motion = true;

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        cfg,
        ViewportSize::new(1280, 720, 1.0),
    );

    let ctx = app.media_query_context();
    assert_eq!(ctx.prefers_color_scheme, PreferredColorScheme::Light);
    assert_eq!(ctx.prefers_contrast, PreferredContrast::More);
    assert_eq!(ctx.prefers_reduced_motion, PreferredReducedMotion::Reduce);

    app.web_engine_mut()
        .load_html("https://example.org/bootstrap-a11y", MEDIA_TEST_HTML);
    let graph = app.web_engine().extract_semantic_graph();
    assert!(
        find_semantic_node_by_id(&graph, "spinner").is_none(),
        "prefers-reduced-motion: reduce should hide #spinner on initial load"
    );
    assert!(
        find_semantic_node_by_id(&graph, "contrast-banner").is_some(),
        "prefers-contrast: more should show #contrast-banner on initial load"
    );
    assert!(
        find_semantic_node_by_id(&graph, "light-badge").is_some(),
        "default prefers-color-scheme: light should show #light-badge"
    );
    assert!(find_semantic_node_by_id(&graph, "dark-badge").is_none());
    let card = find_semantic_node_by_id(&graph, "card").expect("#card should be visible");
    assert_eq!(card.bounds.expect("#card bounds").width, 320.0);
}

#[test]
fn toggling_accessibility_and_color_scheme_recascades_active_page_immediately() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 720, 1.0),
    );
    app.web_engine_mut()
        .load_html("https://example.org/live-recascade", MEDIA_TEST_HTML);

    // Baseline: light, no-preference contrast, no-preference reduced motion.
    let baseline_ctx = app.media_query_context();
    assert_eq!(
        baseline_ctx.prefers_color_scheme,
        PreferredColorScheme::Light
    );
    assert_eq!(
        baseline_ctx.prefers_contrast,
        PreferredContrast::NoPreference
    );
    assert_eq!(
        baseline_ctx.prefers_reduced_motion,
        PreferredReducedMotion::NoPreference
    );

    let base_graph = app.web_engine().extract_semantic_graph();
    assert!(find_semantic_node_by_id(&base_graph, "spinner").is_some());
    assert!(find_semantic_node_by_id(&base_graph, "light-badge").is_some());
    assert!(find_semantic_node_by_id(&base_graph, "dark-badge").is_none());
    assert!(find_semantic_node_by_id(&base_graph, "contrast-banner").is_none());
    assert_eq!(
        find_semantic_node_by_id(&base_graph, "card")
            .expect("base #card")
            .bounds
            .expect("base #card bounds")
            .width,
        200.0
    );

    // 1. Switch color scheme to Dark and verify immediate recascade.
    app.set_color_scheme(PreferredColorScheme::Dark);
    let dark_ctx = app.media_query_context();
    assert_eq!(dark_ctx.prefers_color_scheme, PreferredColorScheme::Dark);
    assert_eq!(dark_ctx.prefers_contrast, PreferredContrast::NoPreference);
    assert_eq!(
        dark_ctx.prefers_reduced_motion,
        PreferredReducedMotion::NoPreference
    );

    let dark_graph = app.web_engine().extract_semantic_graph();
    assert!(find_semantic_node_by_id(&dark_graph, "dark-badge").is_some());
    assert!(find_semantic_node_by_id(&dark_graph, "light-badge").is_none());
    assert!(find_semantic_node_by_id(&dark_graph, "spinner").is_some());

    // 2. Enable high_contrast_mode + prefers_reduced_motion via set_accessibility_config
    //    and verify PreferredColorScheme::Dark is preserved.
    let updated_a11y = AccessibilityConfig {
        high_contrast_mode: true,
        prefers_reduced_motion: true,
        ..AccessibilityConfig::default()
    };
    app.set_accessibility_config(updated_a11y);

    let combined_ctx = app.media_query_context();
    assert_eq!(
        combined_ctx.prefers_color_scheme,
        PreferredColorScheme::Dark
    );
    assert_eq!(combined_ctx.prefers_contrast, PreferredContrast::More);
    assert_eq!(
        combined_ctx.prefers_reduced_motion,
        PreferredReducedMotion::Reduce
    );

    let combined_graph = app.web_engine().extract_semantic_graph();
    assert!(find_semantic_node_by_id(&combined_graph, "dark-badge").is_some());
    assert!(find_semantic_node_by_id(&combined_graph, "spinner").is_none());
    assert!(find_semantic_node_by_id(&combined_graph, "contrast-banner").is_some());
    assert_eq!(
        find_semantic_node_by_id(&combined_graph, "card")
            .expect("high-contrast #card")
            .bounds
            .expect("high-contrast #card bounds")
            .width,
        320.0
    );

    // 3. Toggle accessibility flags off through update_settings (GranularSettingsModel)
    //    and verify PreferredColorScheme::Dark is STILL preserved.
    let mut settings = app.settings().clone();
    settings.high_contrast_mode = false;
    settings.prefers_reduced_motion = false;
    app.update_settings(settings)
        .expect("valid accessibility settings update should succeed");

    let cleared_a11y_ctx = app.media_query_context();
    assert_eq!(
        cleared_a11y_ctx.prefers_color_scheme,
        PreferredColorScheme::Dark
    );
    assert_eq!(
        cleared_a11y_ctx.prefers_contrast,
        PreferredContrast::NoPreference
    );
    assert_eq!(
        cleared_a11y_ctx.prefers_reduced_motion,
        PreferredReducedMotion::NoPreference
    );

    let cleared_graph = app.web_engine().extract_semantic_graph();
    assert!(find_semantic_node_by_id(&cleared_graph, "dark-badge").is_some());
    assert!(find_semantic_node_by_id(&cleared_graph, "spinner").is_some());
    assert!(find_semantic_node_by_id(&cleared_graph, "contrast-banner").is_none());
    assert_eq!(
        find_semantic_node_by_id(&cleared_graph, "card")
            .expect("reset #card")
            .bounds
            .expect("reset #card bounds")
            .width,
        200.0
    );

    // 4. Switch color scheme back to Light and verify @media (prefers-color-scheme: light).
    app.set_color_scheme(PreferredColorScheme::Light);
    let light_graph = app.web_engine().extract_semantic_graph();
    assert!(find_semantic_node_by_id(&light_graph, "light-badge").is_some());
    assert!(find_semantic_node_by_id(&light_graph, "dark-badge").is_none());
}

#[test]
fn set_media_preferences_supports_contrast_less_and_syncs_accessibility_snapshot() {
    let mut app = BrowserApp::new(
        AppHostTarget::Ios,
        BrowserConfig::default(),
        ViewportSize::new(390, 844, 3.0),
    );
    app.web_engine_mut()
        .load_html("https://example.org/mobile-media", MEDIA_TEST_HTML);

    app.set_media_preferences(
        PreferredColorScheme::Dark,
        PreferredContrast::Less,
        PreferredReducedMotion::Reduce,
    );

    let ctx = app.media_query_context();
    assert_eq!(ctx.prefers_color_scheme, PreferredColorScheme::Dark);
    assert_eq!(ctx.prefers_contrast, PreferredContrast::Less);
    assert_eq!(ctx.prefers_reduced_motion, PreferredReducedMotion::Reduce);
    assert!(!app.config().accessibility.high_contrast_mode);
    assert!(app.config().accessibility.prefers_reduced_motion);
    assert!(app.ui().accessibility_snapshot().prefers_reduced_motion);

    let graph = app.web_engine().extract_semantic_graph();
    assert!(find_semantic_node_by_id(&graph, "dark-badge").is_some());
    assert!(find_semantic_node_by_id(&graph, "less-contrast-banner").is_some());
    assert!(find_semantic_node_by_id(&graph, "contrast-banner").is_none());
    assert!(find_semantic_node_by_id(&graph, "spinner").is_none());

    // Changing only color scheme preserves PreferredContrast::Less and ReducedMotion::Reduce.
    app.set_color_scheme(PreferredColorScheme::Light);
    let after_scheme = app.media_query_context();
    assert_eq!(
        after_scheme.prefers_color_scheme,
        PreferredColorScheme::Light
    );
    assert_eq!(after_scheme.prefers_contrast, PreferredContrast::Less);
    assert_eq!(
        after_scheme.prefers_reduced_motion,
        PreferredReducedMotion::Reduce
    );
}
