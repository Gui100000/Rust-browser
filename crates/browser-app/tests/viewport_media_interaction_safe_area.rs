//! Integration tests verifying `BrowserApp::handle_viewport_resize` and
//! `BrowserApp::sync_web_engine_metrics` propagate `scale_factor`, `SafeAreaInsets`, and
//! `DeviceFormFactor`-derived interaction capabilities into `PureRustWebEngine` and recompute
//! CSS `@media` rules and `env(safe-area-inset-*)` layout spacing end to end.

use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{BrowserConfig, ViewportSize};
use browser_ui::SafeAreaInsets;
use web_engine::dom::{AvailablePointers, CssSafeAreaInsets, HoverCapability, PointerCapability};
use web_engine::{CssDisplay, PureRustWebEngine, SemanticGraph, SemanticNode, WebEngineBackend};

const RESPONSIVE_SAFE_AREA_HTML: &str = r#"<!doctype html>
<html>
  <head>
    <title>Responsive Interaction & Safe Area</title>
    <style>
      #app-shell {
        display: block;
        width: 320px;
        padding-top: env(safe-area-inset-top);
        padding-right: env(safe-area-inset-right);
        padding-bottom: env(safe-area-inset-bottom);
        padding-left: env(safe-area-inset-left);
      }
      #action-btn {
        display: block;
        width: 120px;
        height: 32px;
      }
      #desktop-hover-menu { display: none; width: 140px; height: 28px; }
      #touch-drawer-hint { display: none; width: 140px; height: 28px; }
      #hidpi-banner { display: none; width: 180px; height: 28px; }

      @media (pointer: fine) and (hover: hover) {
        #desktop-hover-menu { display: block; }
      }
      @media (pointer: coarse) and (hover: none) {
        #action-btn { height: 48px; }
        #touch-drawer-hint { display: block; }
      }
      @media (min-resolution: 2dppx) {
        #hidpi-banner { display: block; }
      }
    </style>
  </head>
  <body>
    <main id="app-shell">
      <button id="action-btn">Continue</button>
      <div id="desktop-hover-menu">Hover Menu</div>
      <div id="touch-drawer-hint">Touch Controls</div>
      <div id="hidpi-banner">HiDPI Assets</div>
    </main>
  </body>
</html>"#;

fn find_semantic_node_by_id<'a>(graph: &'a SemanticGraph, id: &str) -> Option<&'a SemanticNode> {
    graph
        .nodes
        .values()
        .find(|node| node.attributes.get("id").is_some_and(|val| val == id))
}

fn find_dom_element_style(engine: &PureRustWebEngine, id: &str) -> web_engine::ComputedStyle {
    engine
        .dom()
        .nodes
        .iter()
        .find(|node| {
            matches!(
                &node.data,
                web_engine::DomNodeData::Element(el) if el.attr("id") == Some(id)
            )
        })
        .unwrap_or_else(|| panic!("expected element #{id} in DOM"))
        .computed_style
        .clone()
}

#[test]
fn handle_viewport_resize_updates_engine_media_context_and_safe_area_layout_spacing() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 720, 1.0),
    );
    app.web_engine_mut().load_html(
        "https://example.org/responsive-safe-area",
        RESPONSIVE_SAFE_AREA_HTML,
    );

    // 1. Desktop baseline (1280x720 @ 1x, zero safe-area insets).
    let desktop_ctx = app.media_query_context();
    assert_eq!(desktop_ctx.primary_pointer, PointerCapability::Fine);
    assert_eq!(desktop_ctx.hover, HoverCapability::Hover);
    assert_eq!(desktop_ctx.scale_factor, 1.0);
    assert_eq!(desktop_ctx.safe_area_insets, CssSafeAreaInsets::default());

    let desktop_shell_style = find_dom_element_style(app.web_engine(), "app-shell");
    assert_eq!(desktop_shell_style.padding_top_px, Some(0.0));
    assert_eq!(desktop_shell_style.padding_left_px, Some(0.0));

    let desktop_graph = app.web_engine().extract_semantic_graph();
    assert!(find_semantic_node_by_id(&desktop_graph, "desktop-hover-menu").is_some());
    assert!(find_semantic_node_by_id(&desktop_graph, "touch-drawer-hint").is_none());
    assert!(find_semantic_node_by_id(&desktop_graph, "hidpi-banner").is_none());
    let desktop_btn =
        find_semantic_node_by_id(&desktop_graph, "action-btn").expect("#action-btn visible");
    let desktop_btn_bounds = desktop_btn.bounds.expect("#action-btn bounds");
    assert_eq!(desktop_btn_bounds.height, 32.0);

    // 2. Resize to notched HiDPI portrait phone (390x844 @ 3x, top=44, bottom=34).
    let portrait_insets = SafeAreaInsets {
        top: 44,
        bottom: 34,
        left: 0,
        right: 0,
    };
    app.handle_viewport_resize(ViewportSize::new(390, 844, 3.0), portrait_insets);

    let phone_ctx = app.media_query_context();
    assert_eq!(phone_ctx.primary_pointer, PointerCapability::Coarse);
    assert_eq!(phone_ctx.available_pointers, AvailablePointers::phone());
    assert_eq!(phone_ctx.hover, HoverCapability::None);
    assert_eq!(phone_ctx.any_hover, HoverCapability::None);
    assert_eq!(phone_ctx.scale_factor, 3.0);
    assert_eq!(
        phone_ctx.safe_area_insets,
        CssSafeAreaInsets::new(44.0, 0.0, 34.0, 0.0)
    );

    let phone_shell_style = find_dom_element_style(app.web_engine(), "app-shell");
    assert_eq!(phone_shell_style.padding_top_px, Some(44.0));
    assert_eq!(phone_shell_style.padding_bottom_px, Some(34.0));
    assert_eq!(phone_shell_style.padding_left_px, Some(0.0));
    assert_eq!(phone_shell_style.padding_right_px, Some(0.0));

    let phone_graph = app.web_engine().extract_semantic_graph();
    assert!(find_semantic_node_by_id(&phone_graph, "desktop-hover-menu").is_none());
    assert!(find_semantic_node_by_id(&phone_graph, "touch-drawer-hint").is_some());
    assert!(find_semantic_node_by_id(&phone_graph, "hidpi-banner").is_some());
    let phone_btn =
        find_semantic_node_by_id(&phone_graph, "action-btn").expect("#action-btn visible");
    let phone_btn_bounds = phone_btn.bounds.expect("#action-btn bounds");
    assert_eq!(
        phone_btn_bounds.height, 48.0,
        "coarse/no-hover media query must enlarge touch target height"
    );
    #[cfg(feature = "layout")]
    assert!(
        phone_btn_bounds.y >= desktop_btn_bounds.y + 44.0,
        "safe-area-inset-top padding must push child y down by at least 44px (got {} vs baseline {})",
        phone_btn_bounds.y,
        desktop_btn_bounds.y
    );

    // 3. Rotate phone to landscape with left/right cutout insets (844x390 @ 3x, left=44, right=44).
    let landscape_insets = SafeAreaInsets {
        top: 0,
        bottom: 21,
        left: 44,
        right: 44,
    };
    app.handle_viewport_resize(ViewportSize::new(844, 390, 3.0), landscape_insets);

    let landscape_ctx = app.media_query_context();
    assert_eq!(
        landscape_ctx.safe_area_insets,
        CssSafeAreaInsets::new(0.0, 44.0, 21.0, 44.0)
    );
    let landscape_shell_style = find_dom_element_style(app.web_engine(), "app-shell");
    assert_eq!(landscape_shell_style.padding_top_px, Some(0.0));
    assert_eq!(landscape_shell_style.padding_bottom_px, Some(21.0));
    assert_eq!(landscape_shell_style.padding_left_px, Some(44.0));
    assert_eq!(landscape_shell_style.padding_right_px, Some(44.0));

    #[cfg(feature = "layout")]
    {
        let landscape_graph = app.web_engine().extract_semantic_graph();
        let landscape_btn_bounds = find_semantic_node_by_id(&landscape_graph, "action-btn")
            .expect("#action-btn visible")
            .bounds
            .expect("#action-btn bounds");
        assert!(
            landscape_btn_bounds.x >= desktop_btn_bounds.x + 44.0,
            "safe-area-inset-left padding must shift child x right by at least 44px"
        );
    }

    // 4. Resize to hybrid tablet (768x1024 @ 2x) -> coarse primary pointer + fine any-pointer.
    app.handle_viewport_resize(ViewportSize::new(768, 1024, 2.0), SafeAreaInsets::default());
    let tablet_ctx = app.media_query_context();
    assert_eq!(tablet_ctx.primary_pointer, PointerCapability::Coarse);
    assert_eq!(tablet_ctx.available_pointers, AvailablePointers::tablet());
    assert_eq!(tablet_ctx.hover, HoverCapability::None);
    assert_eq!(tablet_ctx.any_hover, HoverCapability::Hover);
    assert_eq!(tablet_ctx.scale_factor, 2.0);
    assert_eq!(tablet_ctx.safe_area_insets, CssSafeAreaInsets::default());
}

#[test]
fn sync_web_engine_metrics_forwards_scale_safe_area_and_interaction_to_external_engine() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 720, 1.0),
    );
    let insets = SafeAreaInsets {
        top: 32,
        bottom: 24,
        left: 12,
        right: 12,
    };
    app.handle_viewport_resize(ViewportSize::new(390, 844, 2.5), insets);

    let mut external = PureRustWebEngine::new();
    external.load_html(
        "https://example.org/external-sync",
        RESPONSIVE_SAFE_AREA_HTML,
    );
    app.sync_web_engine_metrics(&mut external);

    let ctx = external.media_query_context();
    assert_eq!(ctx.scale_factor, 2.5);
    assert_eq!(ctx.primary_pointer, PointerCapability::Coarse);
    assert_eq!(ctx.hover, HoverCapability::None);
    assert_eq!(
        ctx.safe_area_insets,
        CssSafeAreaInsets::new(32.0, 12.0, 24.0, 12.0)
    );

    let hidpi_style = external
        .dom()
        .nodes
        .iter()
        .find(|n| {
            matches!(
                &n.data,
                web_engine::DomNodeData::Element(el) if el.attr("id") == Some("hidpi-banner")
            )
        })
        .expect("#hidpi-banner node")
        .computed_style
        .clone();
    assert_eq!(hidpi_style.display, CssDisplay::Block);
}
