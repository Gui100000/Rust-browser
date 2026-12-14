use web_engine::dom::parse_css_rules;
use web_engine::{
    CssDisplay, CssWhiteSpace, DomDocument, DomNodeData, MAX_MEDIA_CSS_BYTES,
    MAX_MEDIA_NESTING_DEPTH, MAX_MEDIA_QUERY_CLAUSES, MAX_MEDIA_QUERY_LENGTH, MediaOrientation,
    MediaQueryContext, PreferredColorScheme, PreferredContrast, PreferredReducedMotion,
    evaluate_media_query_list, parse_stylesheet_for_media,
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
        "(hover: hover)",
        "(pointer: fine)",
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
