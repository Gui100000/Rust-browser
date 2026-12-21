use web_engine::dom::parse_css_rules;
use web_engine::{
    CssDisplay, CssWhiteSpace, DomDocument, DomNodeData, MAX_MEDIA_CSS_BYTES,
    MAX_MEDIA_NESTING_DEPTH, MAX_MEDIA_QUERY_CLAUSES, MAX_MEDIA_QUERY_LENGTH, MediaOrientation,
    MediaQueryContext, PreferredColorScheme, PreferredContrast, PreferredReducedMotion,
    PureRustWebEngine, SemanticGraph, WebEngineBackend, evaluate_media_query_list,
    parse_stylesheet_for_media,
};

fn find_element_by_id<'a>(doc: &'a DomDocument, id: &str) -> &'a web_engine::DomNode {
    doc.nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(id)))
        .unwrap_or_else(|| panic!("expected element #{id} to exist"))
}

#[test]
fn responsive_desktop_tablet_phone_breakpoints_and_dynamic_recascade() {
    let html = r#"<!doctype html>
    <html>
      <head>
        <style>
          .shell { display: flex; flex-direction: row; width: 1200px; padding: 24px; }
          .sidebar { display: block; width: 300px; }
          .mobile-nav { display: none; }

          @media (max-width: 1024px) and (min-width: 601px) {
            .shell { width: 720px; padding: 16px; }
            .sidebar { width: 200px; }
          }

          @media (max-width: 600px) {
            .shell { flex-direction: column; width: 360px; padding: 8px; }
            .sidebar { display: none; }
            .mobile-nav { display: block; }
          }
        </style>
      </head>
      <body>
        <div id="shell" class="shell">
          <aside id="sidebar" class="sidebar">Nav</aside>
          <nav id="mobile-nav" class="mobile-nav">Menu</nav>
        </div>
      </body>
    </html>"#;

    // 1. Desktop default (1280x720)
    let mut doc = DomDocument::parse_html_with_media(html, &MediaQueryContext::desktop());
    let shell = find_element_by_id(&doc, "shell");
    let sidebar = find_element_by_id(&doc, "sidebar");
    let mobile_nav = find_element_by_id(&doc, "mobile-nav");
    assert_eq!(shell.computed_style.display, CssDisplay::Flex);
    assert!(shell.computed_style.flex_direction_row);
    assert_eq!(shell.computed_style.width_px, Some(1200.0));
    assert_eq!(shell.computed_style.padding_px, 24.0);
    assert_eq!(sidebar.computed_style.display, CssDisplay::Block);
    assert_eq!(sidebar.computed_style.width_px, Some(300.0));
    assert_eq!(mobile_nav.computed_style.display, CssDisplay::None);

    // 2. Tablet (768x1024) via dynamic re-cascade on the same DomDocument
    doc.compute_styles_with_media(&MediaQueryContext::tablet());
    let shell = find_element_by_id(&doc, "shell");
    let sidebar = find_element_by_id(&doc, "sidebar");
    let mobile_nav = find_element_by_id(&doc, "mobile-nav");
    assert!(shell.computed_style.flex_direction_row);
    assert_eq!(shell.computed_style.width_px, Some(720.0));
    assert_eq!(shell.computed_style.padding_px, 16.0);
    assert_eq!(sidebar.computed_style.display, CssDisplay::Block);
    assert_eq!(sidebar.computed_style.width_px, Some(200.0));
    assert_eq!(mobile_nav.computed_style.display, CssDisplay::None);

    // 3. Phone (390x844) via dynamic re-cascade
    doc.compute_styles_with_media(&MediaQueryContext::phone());
    let shell = find_element_by_id(&doc, "shell");
    let sidebar = find_element_by_id(&doc, "sidebar");
    let mobile_nav = find_element_by_id(&doc, "mobile-nav");
    assert!(!shell.computed_style.flex_direction_row);
    assert_eq!(shell.computed_style.width_px, Some(360.0));
    assert_eq!(shell.computed_style.padding_px, 8.0);
    assert_eq!(sidebar.computed_style.display, CssDisplay::None);
    assert_eq!(mobile_nav.computed_style.display, CssDisplay::Block);
}

#[test]
fn orientation_portrait_vs_landscape_derived_and_explicit_override() {
    let html = r#"<html><head><style>
        #panel { width: 500px; flex-direction: row; }
        @media (orientation: portrait) {
            #panel { width: 320px; flex-direction: column; }
        }
        @media (orientation: landscape) {
            #panel { padding: 20px; }
        }
    </style></head><body><div id="panel">Content</div></body></html>"#;

    // Derived portrait (height > width)
    let portrait_ctx = MediaQueryContext::new(390.0, 844.0);
    assert_eq!(
        portrait_ctx.effective_orientation(),
        MediaOrientation::Portrait
    );
    let doc_portrait = DomDocument::parse_html_with_media(html, &portrait_ctx);
    let panel = find_element_by_id(&doc_portrait, "panel");
    assert_eq!(panel.computed_style.width_px, Some(320.0));
    assert!(!panel.computed_style.flex_direction_row);
    assert_eq!(panel.computed_style.padding_px, 0.0);

    // Derived landscape (width >= height, including square 800x800)
    let square_ctx = MediaQueryContext::new(800.0, 800.0);
    assert_eq!(
        square_ctx.effective_orientation(),
        MediaOrientation::Landscape
    );
    let doc_landscape = DomDocument::parse_html_with_media(html, &square_ctx);
    let panel = find_element_by_id(&doc_landscape, "panel");
    assert_eq!(panel.computed_style.width_px, Some(500.0));
    assert!(panel.computed_style.flex_direction_row);
    assert_eq!(panel.computed_style.padding_px, 20.0);

    // Explicit orientation override takes precedence over dimensions
    let forced_portrait =
        MediaQueryContext::new(1280.0, 720.0).with_orientation(MediaOrientation::Portrait);
    let doc_forced = DomDocument::parse_html_with_media(html, &forced_portrait);
    let panel = find_element_by_id(&doc_forced, "panel");
    assert_eq!(panel.computed_style.width_px, Some(320.0));
    assert!(!panel.computed_style.flex_direction_row);
    assert_eq!(panel.computed_style.padding_px, 0.0);
}

#[test]
fn wcag_accessibility_preferences_override_cascade() {
    let html = r#"<html><head><style>
        #banner { display: block; padding: 8px; margin: 4px; font-family: "Inter", sans-serif; }
        #spinner { display: block; }
        #theme-box { width: 100px; }

        @media (prefers-reduced-motion: reduce) {
            #spinner { display: none; }
        }
        @media (prefers-contrast: more) {
            #banner { padding: 16px; margin: 12px; }
        }
        @media (prefers-contrast: less) {
            #banner { margin: 2px; }
        }
        @media (prefers-color-scheme: dark) {
            #theme-box { width: 250px; font-family: "JetBrains Mono", monospace; }
        }
        @media (prefers-color-scheme: light) {
            #theme-box { width: 150px; }
        }
    </style></head><body>
        <div id="banner">Notice</div>
        <div id="spinner">Loading...</div>
        <div id="theme-box">Theme</div>
    </body></html>"#;

    // Default desktop light / no-preference
    let doc_default = DomDocument::parse_html(html);
    assert_eq!(
        find_element_by_id(&doc_default, "spinner")
            .computed_style
            .display,
        CssDisplay::Block
    );
    assert_eq!(
        find_element_by_id(&doc_default, "banner")
            .computed_style
            .padding_px,
        8.0
    );
    assert_eq!(
        find_element_by_id(&doc_default, "theme-box")
            .computed_style
            .width_px,
        Some(150.0)
    );

    // High-contrast dark reduced-motion WCAG 2.2 profile
    let a11y_ctx = MediaQueryContext::desktop()
        .with_reduced_motion(PreferredReducedMotion::Reduce)
        .with_contrast(PreferredContrast::More)
        .with_color_scheme(PreferredColorScheme::Dark);
    let doc_a11y = DomDocument::parse_html_with_media(html, &a11y_ctx);
    assert_eq!(
        find_element_by_id(&doc_a11y, "spinner")
            .computed_style
            .display,
        CssDisplay::None
    );
    assert_eq!(
        find_element_by_id(&doc_a11y, "banner")
            .computed_style
            .padding_px,
        16.0
    );
    assert_eq!(
        find_element_by_id(&doc_a11y, "banner")
            .computed_style
            .margin_px,
        12.0
    );
    let theme_box = find_element_by_id(&doc_a11y, "theme-box");
    assert_eq!(theme_box.computed_style.width_px, Some(250.0));
    assert!(theme_box.computed_style.is_monospace());

    // Reduced contrast (`less`) profile
    let less_ctx = MediaQueryContext::desktop().with_contrast(PreferredContrast::Less);
    let doc_less = DomDocument::parse_html_with_media(html, &less_ctx);
    assert_eq!(
        find_element_by_id(&doc_less, "banner")
            .computed_style
            .margin_px,
        2.0
    );

    // Boolean media feature forms
    assert!(evaluate_media_query_list(
        "(prefers-reduced-motion)",
        &a11y_ctx
    ));
    assert!(!evaluate_media_query_list(
        "(prefers-reduced-motion)",
        &MediaQueryContext::desktop()
    ));
    assert!(evaluate_media_query_list("(prefers-contrast)", &a11y_ctx));
    assert!(!evaluate_media_query_list(
        "(prefers-contrast)",
        &MediaQueryContext::desktop()
    ));
}

#[test]
fn em_rem_height_units_and_custom_root_font_size() {
    // 48em * 16px = 768px; 30rem * 20px = 600px
    let ctx_default_font = MediaQueryContext::new(768.0, 640.0);
    assert!(evaluate_media_query_list(
        "(min-width: 48em) and (max-width: 48rem)",
        &ctx_default_font
    ));
    assert!(evaluate_media_query_list(
        "(min-height: 40rem) and (max-height: 640px)",
        &ctx_default_font
    ));
    assert!(evaluate_media_query_list(
        "(min-width: 0) and (min-height: 0)",
        &ctx_default_font
    ));

    let ctx_large_font = MediaQueryContext::new(600.0, 800.0).with_root_font_size_px(20.0);
    assert!(evaluate_media_query_list(
        "(min-width: 30rem) and (max-width: 30em)",
        &ctx_large_font
    ));
    assert!(!evaluate_media_query_list(
        "(min-width: 31rem)",
        &ctx_large_font
    ));
}

#[test]
fn comma_or_lists_not_only_prefixes_media_types_and_nesting() {
    let desktop_screen = MediaQueryContext::desktop();
    let print_ctx = MediaQueryContext::desktop().with_print(true);

    // Comma-separated OR lists
    assert!(evaluate_media_query_list(
        "(max-width: 400px), (min-width: 1000px)",
        &desktop_screen
    ));
    assert!(evaluate_media_query_list(
        "print, only screen and (min-width: 1024px)",
        &desktop_screen
    ));
    assert!(!evaluate_media_query_list(
        "print, (max-width: 400px)",
        &desktop_screen
    ));

    // `not screen` and `print`
    assert!(!evaluate_media_query_list("not screen", &desktop_screen));
    assert!(evaluate_media_query_list("not screen", &print_ctx));
    assert!(evaluate_media_query_list("print", &print_ctx));
    assert!(!evaluate_media_query_list("print", &desktop_screen));
    assert!(evaluate_media_query_list("all", &desktop_screen));
    assert!(evaluate_media_query_list("all", &print_ctx));
    assert!(evaluate_media_query_list(
        "not screen and (max-width: 500px)",
        &desktop_screen
    ));

    // Nested @media, @media(...) without whitespace, and quoted braces in declarations
    let html = r#"<html><head><style>
        #target { white-space: normal; font-family: "Default"; }
        @media screen {
            @media(min-width: 1000px) {
                #target { white-space: pre-wrap; font-family: "Brace { } Font", monospace; }
            }
        }
        @media not screen {
            #target { display: none; }
        }
    </style></head><body><div id="target">Hello</div></body></html>"#;

    let doc = DomDocument::parse_html_with_media(html, &desktop_screen);
    let target = find_element_by_id(&doc, "target");
    assert_eq!(target.computed_style.display, CssDisplay::Block);
    assert_eq!(target.computed_style.white_space, CssWhiteSpace::PreWrap);
    assert!(target.computed_style.is_monospace());
}

#[test]
fn unknown_features_and_media_types_fail_closed_even_with_not() {
    let ctx = MediaQueryContext::desktop();

    let unsupported = [
        "(hover: invalid)",
        "(pointer: stylus)",
        "(forced-colors: active)",
        "(unknown-feature: foo)",
        "not (unknown-feature: foo)",
        "speech",
        "not speech",
        "screen and (unknown-feature: bar)",
        "not screen and (unknown-feature: bar)",
        "(min-width: 50vw)",
        "(max-width: 100pt)",
        "(min-width: -10px)",
        "(min-width: NaNpx)",
        "(min-width: infpx)",
        "(min-width: abcpx)",
        "(orientation: diagonal)",
        "(prefers-color-scheme: sepia)",
        "(prefers-contrast: ultra)",
        "(prefers-reduced-motion: always)",
        "not",
        "only",
        "screen and",
        "screen (min-width: 100px)",
        "((min-width: 100px))",
        "(min-width: 100px",
        "min-width: 100px)",
        "()",
    ];

    for query in unsupported {
        assert!(
            !evaluate_media_query_list(query, &ctx),
            "expected unsupported/malformed query `{query}` to fail closed"
        );
    }

    // One invalid clause in a comma list still allows a valid sibling clause to match (OR)
    assert!(evaluate_media_query_list(
        "(unknown-feature: 1), (min-width: 800px)",
        &ctx
    ));
}

#[test]
fn adversarial_malformed_deeply_nested_and_huge_media_css_never_panics() {
    let ctx = MediaQueryContext::desktop();

    // 1. Unclosed braces, stray closing braces, and unclosed comments
    let malformed = r#"
        }}}
        @media screen { .unclosed { display: none;
        /* unclosed comment
    "#;
    let rules = parse_stylesheet_for_media(malformed, &ctx);
    assert!(rules.is_empty());

    // Stray closing brace followed by valid rule recovers cleanly
    let recovered = r#"}}} .recovered { display: none; }"#;
    let rules = parse_stylesheet_for_media(recovered, &ctx);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].selector, ".recovered");

    // 2. Deeply nested @media (2,000 levels > MAX_MEDIA_NESTING_DEPTH)
    let deep_levels = 2_000usize;
    let mut deep_css = String::with_capacity(deep_levels * 16 + 64);
    for _ in 0..deep_levels {
        deep_css.push_str("@media all { ");
    }
    deep_css.push_str(".too-deep { display: none; }");
    for _ in 0..deep_levels {
        deep_css.push_str(" }");
    }
    let deep_rules = parse_stylesheet_for_media(&deep_css, &ctx);
    assert!(
        deep_rules.is_empty(),
        "rules nested deeper than MAX_MEDIA_NESTING_DEPTH ({MAX_MEDIA_NESTING_DEPTH}) must be skipped"
    );

    // 3. Huge stylesheet (> MAX_MEDIA_CSS_BYTES) with multibyte UTF-8 near the truncation boundary
    let mut huge_css = String::with_capacity(MAX_MEDIA_CSS_BYTES + 16_384);
    huge_css.push_str("@media (min-width: 100px) { .early { width: 42px; } }\n");
    while huge_css.len() < MAX_MEDIA_CSS_BYTES + 4096 {
        huge_css.push_str("/* 日本語🚀 */ .pad { padding: 1px; }\n");
    }
    let huge_rules = parse_stylesheet_for_media(&huge_css, &ctx);
    assert!(!huge_rules.is_empty());
    assert_eq!(huge_rules[0].selector, ".early");

    // 4. Oversized query prelude (> MAX_MEDIA_QUERY_LENGTH) fails closed
    let huge_query = format!(
        "(min-width: 1px){}",
        " ".repeat(MAX_MEDIA_QUERY_LENGTH + 16)
    );
    assert!(!evaluate_media_query_list(&huge_query, &ctx));

    // 5. Excessive `and` clauses (> MAX_MEDIA_QUERY_CLAUSES) fails closed
    let mut many_and = String::from("screen");
    for _ in 0..(MAX_MEDIA_QUERY_CLAUSES + 5) {
        many_and.push_str(" and (min-width: 1px)");
    }
    assert!(!evaluate_media_query_list(&many_and, &ctx));

    // 6. Non-finite / negative viewport dimensions in MediaQueryContext do not panic
    let hostile_ctx = MediaQueryContext {
        viewport_width_px: f32::NAN,
        viewport_height_px: f32::INFINITY,
        root_font_size_px: f32::NEG_INFINITY,
        ..MediaQueryContext::default()
    };
    assert!(evaluate_media_query_list("(max-width: 0px)", &hostile_ctx));
    assert!(!evaluate_media_query_list("(min-width: 1px)", &hostile_ctx));
    assert_eq!(
        hostile_ctx.effective_orientation(),
        MediaOrientation::Landscape
    );
}

#[test]
fn backwards_compatibility_parse_css_rules_still_ignores_at_rules() {
    let css = r#"
        .base { width: 100px; }
        @media (min-width: 100px) {
            .media-only { width: 200px; }
        }
    "#;
    let legacy_rules = parse_css_rules(css);
    assert_eq!(legacy_rules.len(), 1);
    assert_eq!(legacy_rules[0].selector, ".base");

    let media_rules = parse_stylesheet_for_media(css, &MediaQueryContext::desktop());
    assert_eq!(media_rules.len(), 2);
    assert_eq!(media_rules[0].selector, ".base");
    assert_eq!(media_rules[1].selector, ".media-only");
}

fn find_semantic_node_by_id<'a>(
    graph: &'a SemanticGraph,
    html_id: &str,
) -> Option<&'a web_engine::SemanticNode> {
    graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some(html_id))
}

#[test]
fn pure_rust_engine_responsive_viewport_and_orientation_updates_graph_layout_and_render() {
    let html = r#"<!doctype html>
    <html>
      <head>
        <title>Responsive App</title>
        <style>
          #desktop-nav { display: block; width: 300px; height: 48px; }
          #mobile-nav { display: none; width: 200px; height: 44px; }
          #portrait-banner { display: none; width: 320px; height: 36px; }
          #hero { display: block; width: 960px; height: 120px; }

          @media (max-width: 600px) {
            #desktop-nav { display: none; }
            #mobile-nav { display: block; width: 240px; height: 44px; }
            #hero { width: 340px; height: 80px; }
          }

          @media (orientation: portrait) {
            #portrait-banner { display: block; }
          }
        </style>
      </head>
      <body>
        <nav id="desktop-nav"><button id="desktop-btn">Desktop Menu</button></nav>
        <nav id="mobile-nav"><button id="mobile-btn">Mobile Menu</button></nav>
        <div id="portrait-banner">Portrait Mode</div>
        <main id="hero">Hero Content</main>
      </body>
    </html>"#;

    let mut engine = PureRustWebEngine::new();
    let initial_ctx = engine.media_query_context();
    assert_eq!(initial_ctx.viewport_width_px, 1280.0);
    assert_eq!(initial_ctx.viewport_height_px, 720.0);
    assert_eq!(initial_ctx.orientation, Some(MediaOrientation::Landscape));
    assert_eq!(
        initial_ctx.effective_orientation(),
        MediaOrientation::Landscape
    );

    engine.load_html("https://example.org/responsive", html);

    // 1. Desktop landscape (1280x720): desktop nav visible, mobile nav & portrait banner hidden.
    let desktop_graph = engine.extract_semantic_graph();
    assert!(find_semantic_node_by_id(&desktop_graph, "desktop-nav").is_some());
    assert!(find_semantic_node_by_id(&desktop_graph, "desktop-btn").is_some());
    assert!(find_semantic_node_by_id(&desktop_graph, "mobile-nav").is_none());
    assert!(find_semantic_node_by_id(&desktop_graph, "portrait-banner").is_none());
    let desktop_hero = find_semantic_node_by_id(&desktop_graph, "hero")
        .expect("desktop hero should be present in semantic graph");
    let desktop_hero_bounds = desktop_hero
        .bounds
        .expect("desktop hero should have computed layout bounds");
    assert_eq!(desktop_hero_bounds.width, 960.0);
    assert_eq!(desktop_hero_bounds.height, 120.0);

    // 2. Resize & rotate to portrait phone (390x844): triggers max-width: 600px and orientation: portrait.
    engine.set_viewport(390, 844);
    let phone_ctx = engine.media_query_context();
    assert_eq!(phone_ctx.viewport_width_px, 390.0);
    assert_eq!(phone_ctx.viewport_height_px, 844.0);
    assert_eq!(phone_ctx.orientation, Some(MediaOrientation::Portrait));
    assert_eq!(
        phone_ctx.effective_orientation(),
        MediaOrientation::Portrait
    );

    let phone_graph = engine.extract_semantic_graph();
    assert!(find_semantic_node_by_id(&phone_graph, "desktop-nav").is_none());
    assert!(find_semantic_node_by_id(&phone_graph, "desktop-btn").is_none());
    assert!(find_semantic_node_by_id(&phone_graph, "mobile-nav").is_some());
    assert!(find_semantic_node_by_id(&phone_graph, "mobile-btn").is_some());
    assert!(find_semantic_node_by_id(&phone_graph, "portrait-banner").is_some());

    let phone_hero = find_semantic_node_by_id(&phone_graph, "hero")
        .expect("phone hero should be present in semantic graph");
    let phone_hero_bounds = phone_hero
        .bounds
        .expect("phone hero should have computed layout bounds");
    assert_eq!(phone_hero_bounds.width, 340.0);
    assert_eq!(phone_hero_bounds.height, 80.0);

    // CPU software screenshot rendering reflects the updated viewport without error.
    let phone_frame = engine
        .render_viewport_png(true)
        .expect("CPU screenshot render should succeed on phone viewport");
    assert_eq!(phone_frame.width, 390);
    assert_eq!(phone_frame.height, 844);
    assert!(!phone_frame.png_bytes.is_empty());

    // 3. Rotate phone to landscape (844x390): desktop nav returns, mobile nav & portrait banner hide.
    engine.set_viewport(844, 390);
    let landscape_ctx = engine.media_query_context();
    assert_eq!(landscape_ctx.orientation, Some(MediaOrientation::Landscape));
    let landscape_graph = engine.extract_semantic_graph();
    assert!(find_semantic_node_by_id(&landscape_graph, "desktop-nav").is_some());
    assert!(find_semantic_node_by_id(&landscape_graph, "mobile-nav").is_none());
    assert!(find_semantic_node_by_id(&landscape_graph, "portrait-banner").is_none());
}

#[test]
fn pure_rust_engine_set_media_preferences_updates_styles_and_visibility_without_refetch() {
    let html = r#"<!doctype html>
    <html>
      <head>
        <title>Accessible Theme</title>
        <style>
          #spinner { display: block; width: 40px; height: 40px; }
          #dark-badge { display: none; width: 120px; height: 32px; }
          #card { display: block; width: 200px; height: 60px; padding: 8px; }

          @media (prefers-reduced-motion: reduce) {
            #spinner { display: none; }
          }
          @media (prefers-color-scheme: dark) {
            #dark-badge { display: block; }
            #card { font-family: "JetBrains Mono", monospace; }
          }
          @media (prefers-contrast: more) {
            #card { width: 320px; padding: 20px; }
          }
        </style>
      </head>
      <body>
        <div id="spinner">Animated Spinner</div>
        <div id="dark-badge">Dark Mode Active</div>
        <section id="card">Accessible Card</section>
      </body>
    </html>"#;

    let mut engine = PureRustWebEngine::new();
    engine.load_html("https://example.org/a11y", html);

    // Baseline: light, no-preference contrast, no-preference reduced motion.
    let base_graph = engine.extract_semantic_graph();
    assert!(find_semantic_node_by_id(&base_graph, "spinner").is_some());
    assert!(find_semantic_node_by_id(&base_graph, "dark-badge").is_none());
    let base_card =
        find_semantic_node_by_id(&base_graph, "card").expect("card should be visible in baseline");
    assert_eq!(base_card.bounds.expect("base card bounds").width, 200.0);
    assert_eq!(
        find_element_by_id(engine.dom(), "card")
            .computed_style
            .padding_px,
        8.0
    );
    assert!(
        !find_element_by_id(engine.dom(), "card")
            .computed_style
            .is_monospace()
    );

    // Apply WCAG 2.2 dark + more contrast + reduced motion preferences without re-fetching.
    engine.set_media_preferences(
        PreferredColorScheme::Dark,
        PreferredContrast::More,
        PreferredReducedMotion::Reduce,
    );
    let ctx = engine.media_query_context();
    assert_eq!(ctx.prefers_color_scheme, PreferredColorScheme::Dark);
    assert_eq!(ctx.prefers_contrast, PreferredContrast::More);
    assert_eq!(ctx.prefers_reduced_motion, PreferredReducedMotion::Reduce);
    assert_eq!(ctx.viewport_width_px, 1280.0);
    assert_eq!(ctx.viewport_height_px, 720.0);

    let updated_graph = engine.extract_semantic_graph();
    assert!(find_semantic_node_by_id(&updated_graph, "spinner").is_none());
    assert!(find_semantic_node_by_id(&updated_graph, "dark-badge").is_some());
    let updated_card = find_semantic_node_by_id(&updated_graph, "card")
        .expect("card should remain visible after media preference update");
    assert_eq!(
        updated_card.bounds.expect("updated card bounds").width,
        320.0
    );

    let card_style = &find_element_by_id(engine.dom(), "card").computed_style;
    assert_eq!(card_style.padding_px, 20.0);
    assert!(card_style.is_monospace());

    // Loading a new document while preferences are active applies them immediately on parse.
    engine.load_html("https://example.org/a11y-next", html);
    let reloaded_graph = engine.extract_semantic_graph();
    assert!(find_semantic_node_by_id(&reloaded_graph, "spinner").is_none());
    assert!(find_semantic_node_by_id(&reloaded_graph, "dark-badge").is_some());
}

#[test]
fn media_queries_level4_range_operators_and_intervals() {
    let tablet = MediaQueryContext::new(768.0, 1024.0);
    let phone = MediaQueryContext::new(390.0, 844.0);
    let desktop = MediaQueryContext::new(1280.0, 720.0);

    // Single-bound `<`, `<=`, `>`, `>=`, `=` in both `<feature> <op> <value>` and reversed forms
    assert!(evaluate_media_query_list("(width >= 768px)", &tablet));
    assert!(evaluate_media_query_list("(768px <= width)", &tablet));
    assert!(!evaluate_media_query_list("(width > 768px)", &tablet));
    assert!(evaluate_media_query_list("(width <= 768px)", &tablet));
    assert!(evaluate_media_query_list("(width = 768px)", &tablet));
    assert!(evaluate_media_query_list("(768px = width)", &tablet));
    assert!(evaluate_media_query_list("(width < 600px)", &phone));
    assert!(evaluate_media_query_list("(600px > width)", &phone));
    assert!(!evaluate_media_query_list("(width < 600px)", &desktop));

    // Height ranges and em/rem units (45rem * 16px = 720px)
    assert!(evaluate_media_query_list("(height = 45rem)", &desktop));
    assert!(evaluate_media_query_list("(height >= 50em)", &tablet));
    assert!(!evaluate_media_query_list("(height >= 50em)", &desktop));

    // Double-bounded intervals (ascending and descending)
    assert!(evaluate_media_query_list(
        "(400px <= width <= 1024px)",
        &tablet
    ));
    assert!(!evaluate_media_query_list(
        "(400px <= width <= 1024px)",
        &phone
    ));
    assert!(!evaluate_media_query_list(
        "(400px <= width <= 1024px)",
        &desktop
    ));
    assert!(evaluate_media_query_list(
        "(1024px >= width > 400px)",
        &tablet
    ));
    assert!(!evaluate_media_query_list(
        "(768px > width >= 400px)",
        &tablet
    ));

    // Invalid Level 4 range forms must fail closed (even with `not`)
    for invalid in [
        "(400px <= width >= 800px)",
        "(400px >= width <= 800px)",
        "(400px = width = 800px)",
        "(width < = 800px)",
        "(width >= -10px)",
        "(unknown-feature >= 100px)",
        "not (unknown-feature >= 100px)",
        "(width == 768px)",
        "(width >= 50vw)",
    ] {
        assert!(
            !evaluate_media_query_list(invalid, &tablet),
            "expected invalid Level 4 range `{invalid}` to fail closed"
        );
    }

    // End-to-end stylesheet cascade using Level 4 range syntax
    let html = r#"<html><head><style>
        #box { width: 100px; }
        @media (400px <= width <= 1000px) {
            #box { width: 500px; padding: 14px; }
        }
        @media (width > 1000px) {
            #box { width: 900px; }
        }
    </style></head><body><div id="box">Range</div></body></html>"#;

    let tablet_doc = DomDocument::parse_html_with_media(html, &tablet);
    let box_tablet = find_element_by_id(&tablet_doc, "box");
    assert_eq!(box_tablet.computed_style.width_px, Some(500.0));
    assert_eq!(box_tablet.computed_style.padding_px, 14.0);

    let desktop_doc = DomDocument::parse_html_with_media(html, &desktop);
    let box_desktop = find_element_by_id(&desktop_doc, "box");
    assert_eq!(box_desktop.computed_style.width_px, Some(900.0));
    assert_eq!(box_desktop.computed_style.padding_px, 0.0);

    let phone_doc = DomDocument::parse_html_with_media(html, &phone);
    let box_phone = find_element_by_id(&phone_doc, "box");
    assert_eq!(box_phone.computed_style.width_px, Some(100.0));
}
