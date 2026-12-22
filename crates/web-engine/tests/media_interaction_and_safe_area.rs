//! Tests for CSS Media Queries Level 4 interaction (`pointer`, `any-pointer`, `hover`,
//! `any-hover`), resolution (`resolution`, `min-resolution`, `max-resolution`,
//! `-webkit-min-device-pixel-ratio`, and Level 4 range syntax across `dppx`, `x`, `dpi`, `dpcm`),
//! and `env(safe-area-inset-{top,right,bottom,left})` length parsing & cascade.

use web_engine::dom::{
    AvailablePointers, CssSafeAreaInsets, HoverCapability, PointerCapability, ViewportEnvironment,
    parse_css_length_px, parse_css_length_px_with_env,
};
use web_engine::{
    CssDisplay, DomDocument, DomNodeData, LayoutViewport, MediaQueryContext, PureRustWebEngine,
    WebEngineBackend, evaluate_media_query_list,
};

fn find_element_by_id<'a>(doc: &'a DomDocument, id: &str) -> &'a web_engine::DomNode {
    doc.nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(id)))
        .unwrap_or_else(|| panic!("expected element #{id} to exist"))
}

#[test]
fn default_media_query_context_preserves_desktop_interaction_and_resolution_defaults() {
    let ctx = MediaQueryContext::default();
    assert_eq!(ctx.primary_pointer, PointerCapability::Fine);
    assert_eq!(ctx.available_pointers, AvailablePointers::desktop());
    assert_eq!(ctx.hover, HoverCapability::Hover);
    assert_eq!(ctx.any_hover, HoverCapability::Hover);
    assert_eq!(ctx.scale_factor, 1.0);
    assert_eq!(ctx.safe_area_insets, CssSafeAreaInsets::default());

    assert!(evaluate_media_query_list("(pointer: fine)", &ctx));
    assert!(!evaluate_media_query_list("(pointer: coarse)", &ctx));
    assert!(!evaluate_media_query_list("(pointer: none)", &ctx));
    assert!(evaluate_media_query_list("(any-pointer: fine)", &ctx));
    assert!(!evaluate_media_query_list("(any-pointer: coarse)", &ctx));
    assert!(evaluate_media_query_list("(hover: hover)", &ctx));
    assert!(!evaluate_media_query_list("(hover: none)", &ctx));
    assert!(evaluate_media_query_list("(any-hover: hover)", &ctx));
    assert!(evaluate_media_query_list("(resolution: 1dppx)", &ctx));
}

#[test]
fn interaction_media_features_evaluate_across_desktop_tablet_phone_and_none() {
    // Hybrid tablet: coarse primary pointer, no primary hover, secondary fine pointer + hover.
    let tablet =
        MediaQueryContext::tablet().with_viewport_environment(ViewportEnvironment::tablet());
    assert!(evaluate_media_query_list("(pointer: coarse)", &tablet));
    assert!(!evaluate_media_query_list("(pointer: fine)", &tablet));
    assert!(evaluate_media_query_list("(pointer)", &tablet));
    assert!(evaluate_media_query_list("(any-pointer: coarse)", &tablet));
    assert!(evaluate_media_query_list("(any-pointer: fine)", &tablet));
    assert!(!evaluate_media_query_list("(any-pointer: none)", &tablet));
    assert!(evaluate_media_query_list("(any-pointer)", &tablet));
    assert!(evaluate_media_query_list("(hover: none)", &tablet));
    assert!(!evaluate_media_query_list("(hover: hover)", &tablet));
    assert!(!evaluate_media_query_list("(hover)", &tablet));
    assert!(evaluate_media_query_list("(any-hover: hover)", &tablet));
    assert!(!evaluate_media_query_list("(any-hover: none)", &tablet));
    assert!(evaluate_media_query_list("(any-hover)", &tablet));

    // Phone: touch-only coarse pointer, no hover anywhere.
    let phone = MediaQueryContext::phone().with_viewport_environment(ViewportEnvironment::phone());
    assert!(evaluate_media_query_list("(pointer: coarse)", &phone));
    assert!(evaluate_media_query_list("(any-pointer: coarse)", &phone));
    assert!(!evaluate_media_query_list("(any-pointer: fine)", &phone));
    assert!(evaluate_media_query_list("(hover: none)", &phone));
    assert!(evaluate_media_query_list("(any-hover: none)", &phone));
    assert!(!evaluate_media_query_list("(any-hover)", &phone));

    // Headless / keyboard-only: no pointer, no hover.
    let no_pointer = MediaQueryContext::default()
        .with_primary_pointer(PointerCapability::None)
        .with_available_pointers(AvailablePointers::none())
        .with_hover(HoverCapability::None)
        .with_any_hover(HoverCapability::None);
    assert!(evaluate_media_query_list("(pointer: none)", &no_pointer));
    assert!(!evaluate_media_query_list("(pointer)", &no_pointer));
    assert!(evaluate_media_query_list(
        "(any-pointer: none)",
        &no_pointer
    ));
    assert!(!evaluate_media_query_list("(any-pointer)", &no_pointer));

    // Invalid keywords and range operators on discrete features fail closed (even with `not`).
    assert!(!evaluate_media_query_list("(pointer: stylus)", &tablet));
    assert!(!evaluate_media_query_list("not (pointer: stylus)", &tablet));
    assert!(!evaluate_media_query_list("(hover: maybe)", &tablet));
    assert!(!evaluate_media_query_list("(pointer >= fine)", &tablet));
    assert!(!evaluate_media_query_list("(hover >= hover)", &tablet));
}

#[test]
fn resolution_media_features_support_dppx_x_dpi_dpcm_webkit_and_level4_ranges() {
    let hidpi = MediaQueryContext::default().with_scale_factor(2.0);

    // Exact, min, max across all four units (`2dppx == 2x == 192dpi == ~75.59dpcm`).
    assert!(evaluate_media_query_list("(resolution)", &hidpi));
    assert!(evaluate_media_query_list("(resolution: 2dppx)", &hidpi));
    assert!(evaluate_media_query_list("(resolution: 2x)", &hidpi));
    assert!(evaluate_media_query_list("(resolution: 192dpi)", &hidpi));
    assert!(evaluate_media_query_list("(resolution: 75.59dpcm)", &hidpi));
    assert!(!evaluate_media_query_list("(resolution: 1dppx)", &hidpi));

    assert!(evaluate_media_query_list("(min-resolution: 2dppx)", &hidpi));
    assert!(evaluate_media_query_list("(min-resolution: 1.5x)", &hidpi));
    assert!(evaluate_media_query_list(
        "(min-resolution: 192dpi)",
        &hidpi
    ));
    assert!(evaluate_media_query_list(
        "(min-resolution: 75dpcm)",
        &hidpi
    ));
    assert!(!evaluate_media_query_list(
        "(min-resolution: 2.5dppx)",
        &hidpi
    ));

    assert!(evaluate_media_query_list("(max-resolution: 2dppx)", &hidpi));
    assert!(evaluate_media_query_list("(max-resolution: 3x)", &hidpi));
    assert!(evaluate_media_query_list(
        "(max-resolution: 192dpi)",
        &hidpi
    ));
    assert!(!evaluate_media_query_list(
        "(max-resolution: 144dpi)",
        &hidpi
    ));

    // Legacy WebKit DPR prefix (unitless number).
    assert!(evaluate_media_query_list(
        "(-webkit-min-device-pixel-ratio: 2)",
        &hidpi
    ));
    assert!(evaluate_media_query_list(
        "(-webkit-min-device-pixel-ratio: 1.5)",
        &hidpi
    ));
    assert!(!evaluate_media_query_list(
        "(-webkit-min-device-pixel-ratio: 3)",
        &hidpi
    ));

    // Level 4 range syntax (single and double bounded, mixed resolution units).
    assert!(evaluate_media_query_list("(resolution >= 2dppx)", &hidpi));
    assert!(evaluate_media_query_list("(resolution > 1.5x)", &hidpi));
    assert!(evaluate_media_query_list("(resolution <= 192dpi)", &hidpi));
    assert!(evaluate_media_query_list("(resolution < 3dppx)", &hidpi));
    assert!(evaluate_media_query_list("(resolution = 2x)", &hidpi));
    assert!(evaluate_media_query_list("(192dpi <= resolution)", &hidpi));
    assert!(evaluate_media_query_list(
        "(1dppx <= resolution <= 3x)",
        &hidpi
    ));
    assert!(evaluate_media_query_list(
        "(96dpi < resolution <= 192dpi)",
        &hidpi
    ));
    assert!(evaluate_media_query_list(
        "(288dpi >= resolution >= 37.8dpcm)",
        &hidpi
    ));
    assert!(!evaluate_media_query_list(
        "(2.5dppx <= resolution <= 3dppx)",
        &hidpi
    ));

    // Invalid units, negative values, mixed length/resolution, and mismatched directions fail closed.
    assert!(!evaluate_media_query_list("(resolution: -2dppx)", &hidpi));
    assert!(!evaluate_media_query_list("(resolution: 200px)", &hidpi));
    assert!(!evaluate_media_query_list("(resolution: 2)", &hidpi));
    assert!(!evaluate_media_query_list("(resolution >= 200px)", &hidpi));
    assert!(!evaluate_media_query_list("(width >= 2dppx)", &hidpi));
    assert!(!evaluate_media_query_list(
        "(100px <= resolution <= 3dppx)",
        &hidpi
    ));
    assert!(!evaluate_media_query_list(
        "(1dppx <= resolution >= 3dppx)",
        &hidpi
    ));
    assert!(!evaluate_media_query_list(
        "(-webkit-min-device-pixel-ratio: -1)",
        &hidpi
    ));
    assert!(!evaluate_media_query_list(
        "(-webkit-min-device-pixel-ratio: 2dppx)",
        &hidpi
    ));

    // Non-finite or non-positive scale_factor sanitizes safely to 1.0.
    let hostile = MediaQueryContext {
        scale_factor: f32::NAN,
        ..MediaQueryContext::default()
    };
    assert!(evaluate_media_query_list("(resolution: 1dppx)", &hostile));
    assert!(!evaluate_media_query_list(
        "(min-resolution: 2dppx)",
        &hostile
    ));
}

#[test]
fn env_safe_area_inset_length_parsing_handles_insets_fallbacks_and_invalid_inputs() {
    let insets = CssSafeAreaInsets::new(44.0, 12.0, 34.0, 8.0);

    // Direct resolution with known insets.
    assert_eq!(
        parse_css_length_px_with_env("env(safe-area-inset-top)", 16.0, 16.0, Some(insets)),
        Some(44.0)
    );
    assert_eq!(
        parse_css_length_px_with_env("env(safe-area-inset-right)", 16.0, 16.0, Some(insets)),
        Some(12.0)
    );
    assert_eq!(
        parse_css_length_px_with_env("env(safe-area-inset-bottom)", 16.0, 16.0, Some(insets)),
        Some(34.0)
    );
    assert_eq!(
        parse_css_length_px_with_env("env(safe-area-inset-left)", 16.0, 16.0, Some(insets)),
        Some(8.0)
    );
    // Known inset takes precedence over valid fallback; function name is ASCII case-insensitive.
    assert_eq!(
        parse_css_length_px_with_env(
            "ENV(safe-area-inset-bottom, 16px)",
            16.0,
            16.0,
            Some(insets)
        ),
        Some(34.0)
    );
    // Zero insets on desktop still resolve cleanly to 0.0.
    assert_eq!(
        parse_css_length_px_with_env(
            "env(safe-area-inset-bottom, 16px)",
            16.0,
            16.0,
            Some(CssSafeAreaInsets::default())
        ),
        Some(0.0)
    );
    // Unknown environment variable falls back when a valid fallback is supplied, else None.
    assert_eq!(
        parse_css_length_px_with_env("env(custom-inset, 1.5rem)", 16.0, 20.0, Some(insets)),
        Some(30.0)
    );
    assert_eq!(
        parse_css_length_px_with_env("env(custom-inset)", 16.0, 16.0, Some(insets)),
        None
    );
    // Standalone `parse_css_length_px` (no inset context) uses valid fallback and rejects bare env.
    assert_eq!(
        parse_css_length_px("env(safe-area-inset-bottom, 16px)", 16.0, 16.0),
        Some(16.0)
    );
    assert_eq!(
        parse_css_length_px("env(safe-area-inset-bottom)", 16.0, 16.0),
        None
    );

    // Invalid, negative, malformed, and out-of-scope `calc()` inputs fail closed.
    for bad in [
        "env()",
        "env(   )",
        "env(, 16px)",
        "env(safe-area-inset-top, )",
        "env(safe-area-inset-top, -10px)",
        "env(safe-area-inset-top, -1rem)",
        "env(safe-area-inset-top, invalid)",
        "env(safe-area-inset-top, 10px, 20px)",
        "env(safe-area-inset-top",
        "env(123bad, 10px)",
        "env(safe-area-inset-top, env(safe-area-inset-bottom))",
        "calc(env(safe-area-inset-bottom) + 8px)",
    ] {
        assert_eq!(
            parse_css_length_px_with_env(bad, 16.0, 16.0, Some(insets)),
            None,
            "expected `{bad}` to be rejected"
        );
    }

    // Negative / non-finite insets in struct are sanitized to 0.0.
    let hostile_insets = CssSafeAreaInsets {
        top_px: -20.0,
        right_px: f32::NAN,
        bottom_px: f32::INFINITY,
        left_px: 10.0,
    };
    assert_eq!(
        parse_css_length_px_with_env("env(safe-area-inset-top)", 16.0, 16.0, Some(hostile_insets)),
        Some(0.0)
    );
    assert_eq!(
        parse_css_length_px_with_env(
            "env(safe-area-inset-left)",
            16.0,
            16.0,
            Some(hostile_insets)
        ),
        Some(10.0)
    );
}

#[test]
fn env_safe_area_insets_apply_across_padding_margin_position_and_size_declarations() {
    let html = r#"<!doctype html>
    <html>
      <head>
        <style>
          #header {
            position: fixed;
            top: env(safe-area-inset-top, 12px);
            left: env(safe-area-inset-left, 8px);
            right: env(safe-area-inset-right, 8px);
            height: env(safe-area-inset-top);
            padding: env(safe-area-inset-top) env(safe-area-inset-right) env(safe-area-inset-bottom, 16px) env(safe-area-inset-left);
          }
          #footer {
            position: fixed;
            bottom: env(safe-area-inset-bottom, 16px);
            margin: env(safe-area-inset-top) env(safe-area-inset-right);
            width: env(custom-width, 240px);
          }
          #bad {
            padding-top: 10px;
            padding-top: env(safe-area-inset-top, -5px);
            margin-bottom: 14px;
            margin-bottom: calc(env(safe-area-inset-bottom) + 4px);
          }
          #cta { display: none; height: 32px; }
          @media (pointer: coarse) and (hover: none) and (min-resolution: 2dppx) {
            #cta { display: block; height: 48px; }
          }
        </style>
      </head>
      <body>
        <header id="header">Header</header>
        <footer id="footer">Footer</footer>
        <div id="bad">Bad</div>
        <button id="cta">Tap</button>
      </body>
    </html>"#;

    let phone_ctx = MediaQueryContext::phone()
        .with_scale_factor(3.0)
        .with_viewport_environment(
            ViewportEnvironment::phone()
                .with_safe_area_insets(CssSafeAreaInsets::new(47.0, 10.0, 34.0, 6.0)),
        );

    let doc = DomDocument::parse_html_with_media(html, &phone_ctx);

    let header = find_element_by_id(&doc, "header");
    assert_eq!(header.computed_style.top_px, Some(47.0));
    assert_eq!(header.computed_style.right_px, Some(10.0));
    assert_eq!(header.computed_style.left_px, Some(6.0));
    assert_eq!(header.computed_style.height_px, Some(47.0));
    assert_eq!(header.computed_style.padding_top_px, Some(47.0));
    assert_eq!(header.computed_style.padding_right_px, Some(10.0));
    assert_eq!(header.computed_style.padding_bottom_px, Some(34.0));
    assert_eq!(header.computed_style.padding_left_px, Some(6.0));

    let footer = find_element_by_id(&doc, "footer");
    assert_eq!(footer.computed_style.bottom_px, Some(34.0));
    assert_eq!(footer.computed_style.margin_top_px, Some(47.0));
    assert_eq!(footer.computed_style.margin_right_px, Some(10.0));
    assert_eq!(footer.computed_style.margin_bottom_px, Some(47.0));
    assert_eq!(footer.computed_style.margin_left_px, Some(10.0));
    assert_eq!(footer.computed_style.width_px, Some(240.0));

    // Invalid `env(..., -5px)` and `calc(env(...))` must not overwrite valid earlier declarations.
    let bad = find_element_by_id(&doc, "bad");
    assert_eq!(bad.computed_style.padding_top_px, Some(10.0));
    assert_eq!(bad.computed_style.margin_bottom_px, Some(14.0));

    // Combined interaction + resolution media query matches on HiDPI phone.
    let cta = find_element_by_id(&doc, "cta");
    assert_eq!(cta.computed_style.display, CssDisplay::Block);
    assert_eq!(cta.computed_style.height_px, Some(48.0));
}

#[test]
fn pure_rust_engine_recomputes_only_when_viewport_environment_or_scale_changes() {
    let html = r#"<!doctype html>
    <html>
      <head>
        <style>
          #bar {
            display: block;
            width: 300px;
            height: 40px;
            padding-top: env(safe-area-inset-top);
          }
          #hidpi-only { display: none; width: 100px; height: 24px; }
          @media (resolution >= 2dppx) {
            #hidpi-only { display: block; }
          }
        </style>
      </head>
      <body>
        <div id="bar">Bar</div>
        <div id="hidpi-only">HiDPI</div>
      </body>
    </html>"#;

    let mut engine = PureRustWebEngine::new();
    engine.load_html("https://example.org/env-sync", html);

    // Initially 1dppx desktop: `#hidpi-only` hidden, padding-top = 0.
    let base_hash = engine.semantic_root_hash();
    assert_eq!(engine.media_query_context().scale_factor, 1.0);
    assert_eq!(
        find_element_by_id(engine.dom(), "bar")
            .computed_style
            .padding_top_px,
        Some(0.0)
    );
    assert_eq!(
        find_element_by_id(engine.dom(), "hidpi-only")
            .computed_style
            .display,
        CssDisplay::None
    );

    // Calling with identical metrics & environment does not alter semantic hash.
    engine.set_viewport_metrics_with_environment(
        LayoutViewport::default(),
        ViewportEnvironment::desktop(),
    );
    assert_eq!(engine.semantic_root_hash(), base_hash);

    // Updating scale_factor to 2.0 + notched phone safe-area insets recascades & relayouts.
    let phone_env = ViewportEnvironment::phone()
        .with_safe_area_insets(CssSafeAreaInsets::new(44.0, 0.0, 34.0, 0.0));
    engine
        .set_viewport_metrics_with_environment(LayoutViewport::new(390, 844, 2.0, 1.0), phone_env);
    assert_eq!(engine.media_query_context().scale_factor, 2.0);
    assert_eq!(
        engine.media_query_context().primary_pointer,
        PointerCapability::Coarse
    );
    assert_eq!(
        find_element_by_id(engine.dom(), "bar")
            .computed_style
            .padding_top_px,
        Some(44.0)
    );
    assert_eq!(
        find_element_by_id(engine.dom(), "hidpi-only")
            .computed_style
            .display,
        CssDisplay::Block
    );
    let updated_hash = engine.semantic_root_hash();
    assert_ne!(updated_hash, base_hash);

    // Repeated call with identical phone viewport & environment is a no-op.
    engine
        .set_viewport_metrics_with_environment(LayoutViewport::new(390, 844, 2.0, 1.0), phone_env);
    assert_eq!(engine.semantic_root_hash(), updated_hash);
}
