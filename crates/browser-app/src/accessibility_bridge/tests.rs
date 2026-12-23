use browser_core::ViewportSize;
use browser_ui::{ResponsiveLayout, SafeAreaInsets, ViewportNodeRole};
use web_engine::{
    AriaRole, DomDocument, LayoutBoundsMap, NodeId, SemanticGraph, SemanticNode,
    extract_semantic_graph_from_dom,
};

use super::{map_aria_role_to_viewport_role, project_semantic_graph_to_viewport_subtree};

#[test]
fn maps_group_role_and_projects_lang_inheritance_and_descriptions_from_html() {
    assert_eq!(
        map_aria_role_to_viewport_role(&AriaRole::Group),
        ViewportNodeRole::Group
    );

    let html = r#"<html lang="fr-FR"><head><title>Formulaire</title></head><body>
        <p>Bienvenue <span lang="es-ES"><a href="https://example.org/hola">Hola</a></span></p>
        <fieldset>
            <legend>Préférences</legend>
            <span id="lbl-code">Code postal</span>
            <p id="desc-code">Cinq chiffres requis.</p>
            <input id="postal" type="text" aria-labelledby="lbl-code" aria-describedby="desc-code" />
        </fieldset>
        <table>
            <caption>Tarifs</caption>
            <tr><th>Zone</th><td>10 EUR</td></tr>
        </table>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let graph =
        extract_semantic_graph_from_dom("https://a11y.example/fr", &doc, &LayoutBoundsMap::new());
    let layout = ResponsiveLayout::from_viewport(
        ViewportSize::new(1280, 800, 1.0),
        SafeAreaInsets::default(),
    );
    let subtree = project_semantic_graph_to_viewport_subtree(&graph, &layout, "en-US");

    // Subtree root language comes from `<html lang="fr-FR">`, not the shell fallback `"en-US"`.
    assert_eq!(subtree.lang, "fr-FR");

    // Inline `<span lang="es-ES">` overrides and propagates top-down to its descendant link.
    let hola_link = subtree
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::Link && n.name == "Hola")
        .expect("Hola link should be projected");
    assert_eq!(hola_link.lang, "es-ES");

    // `<fieldset><legend>` projects to `ViewportNodeRole::Group` with legend name and inherited `fr-FR`.
    let fieldset = subtree
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::Group && n.name == "Préférences")
        .expect("fieldset should project to ViewportNodeRole::Group with legend name");
    assert_eq!(fieldset.lang, "fr-FR");

    // `<table><caption>` projects to `ViewportNodeRole::Table` with caption name.
    let table = subtree
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::Table)
        .expect("table should be projected");
    assert_eq!(table.name, "Tarifs");
    assert_eq!(table.lang, "fr-FR");

    // `aria-labelledby` and `aria-describedby` project into `name` and `description`.
    let postal = subtree
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::TextBox && n.name == "Code postal")
        .expect("postal input should use aria-labelledby name");
    assert_eq!(postal.description.as_deref(), Some("Cinq chiffres requis."));
    assert_eq!(postal.lang, "fr-FR");
}

#[test]
fn whitespace_only_lang_falls_back_to_ancestor_or_shell_language() {
    let mut graph = SemanticGraph::new("https://fallback.example", "Fallback Test");

    let mut root = SemanticNode::new(NodeId(1), AriaRole::Document, "Fallback Test");
    root.attributes.insert("lang".to_owned(), "   ".to_owned());
    root.children = vec![NodeId(2)];

    let mut de_group = SemanticNode::new(NodeId(2), AriaRole::Group, "Deutsch");
    de_group
        .attributes
        .insert("lang".to_owned(), " de-DE ".to_owned());
    de_group.children = vec![NodeId(3)];

    let mut ws_child = SemanticNode::new(NodeId(3), AriaRole::Paragraph, "Inner");
    ws_child
        .attributes
        .insert("lang".to_owned(), "\t \n".to_owned());
    ws_child
        .attributes
        .insert("aria-description".to_owned(), "   ".to_owned());

    graph.root_id = Some(NodeId(1));
    graph.upsert_node(root);
    graph.upsert_node(de_group);
    graph.upsert_node(ws_child);

    let layout = ResponsiveLayout::from_viewport(
        ViewportSize::new(1280, 800, 1.0),
        SafeAreaInsets::default(),
    );
    let subtree = project_semantic_graph_to_viewport_subtree(&graph, &layout, "en-GB");

    assert_eq!(subtree.lang, "en-GB");
    assert_eq!(subtree.nodes[&1].lang, "en-GB");
    assert_eq!(subtree.nodes[&2].role, ViewportNodeRole::Group);
    assert_eq!(subtree.nodes[&2].lang, "de-DE");
    assert_eq!(subtree.nodes[&3].lang, "de-DE");
    assert_eq!(subtree.nodes[&3].description, None);
}

#[cfg(any(feature = "accesskit", feature = "gui-wgpu"))]
#[test]
fn end_to_end_html_projects_group_lang_and_description_into_accesskit_tree() {
    use std::collections::BTreeMap;

    use browser_core::BrowserConfig;
    use browser_ui::AccessKitBridge;

    use crate::{AppHostTarget, BrowserApp};

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    );
    let html = r#"<html lang="ja-JP"><head><title>設定</title></head><body>
        <fieldset>
            <legend>通知</legend>
            <span id="hint">メールで通知を受け取ります。</span>
            <input id="notify" type="checkbox" aria-label="メール通知" aria-describedby="hint" />
        </fieldset>
        <p><span lang="en-US"><a href="https://example.org/help">Help</a></span></p>
    </body></html>"#;
    let doc = DomDocument::parse_html(html);
    let graph =
        extract_semantic_graph_from_dom("https://a11y.example/ja", &doc, &LayoutBoundsMap::new());
    app.mount_semantic_graph_accessibility(&graph);

    let snapshot = app.ui().accessibility_snapshot();
    let update = AccessKitBridge::build_tree_update(&snapshot);
    let by_id: BTreeMap<_, _> = update.nodes.iter().map(|(id, node)| (*id, node)).collect();

    let viewport_host = by_id[&AccessKitBridge::WEB_VIEWPORT_NODE_ID];
    assert_eq!(viewport_host.language(), Some("ja-JP"));

    let group_node = update
        .nodes
        .iter()
        .find(|(_, n)| n.label() == Some("通知"))
        .map(|(_, n)| n)
        .expect("fieldset group node should be emitted to AccessKit");
    assert_eq!(format!("{:?}", group_node.role()), "Group");
    assert_eq!(group_node.language(), Some("ja-JP"));

    let checkbox_node = update
        .nodes
        .iter()
        .find(|(_, n)| n.label() == Some("メール通知"))
        .map(|(_, n)| n)
        .expect("checkbox node should be emitted to AccessKit");
    assert_eq!(
        checkbox_node.description(),
        Some("メールで通知を受け取ります。")
    );
    assert_eq!(checkbox_node.language(), Some("ja-JP"));

    let help_paragraph = update
        .nodes
        .iter()
        .find(|(_, n)| format!("{:?}", n.role()) == "Paragraph" && n.label() == Some("Help"))
        .map(|(_, n)| n)
        .expect("outer paragraph should be emitted to AccessKit");
    assert_eq!(help_paragraph.language(), Some("ja-JP"));

    let help_link = update
        .nodes
        .iter()
        .find(|(_, n)| format!("{:?}", n.role()) == "Link" && n.label() == Some("Help"))
        .map(|(_, n)| n)
        .expect("inline en-US link should be emitted to AccessKit");
    assert_eq!(help_link.language(), Some("en-US"));
}

#[test]
fn scrolled_projection_subtracts_scroll_offset_and_scroll_into_view_moves_offscreen_node() {
    use browser_core::{BrowserConfig, ExecutionMode};
    use browser_ui::AccessibilityActionKind;
    use web_engine::{
        PreferredColorScheme, PreferredContrast, PreferredReducedMotion, WebEngineBackend,
    };

    use crate::{AppHostTarget, BrowserApp};

    let config = BrowserConfig {
        execution_mode: ExecutionMode::Gui,
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(800, 300, 1.0),
    );

    let mut html = String::from("<html><head><title>Long Doc</title></head><body><main>");
    for i in 0..35 {
        html.push_str(&format!("<p style=\"height: 40px;\">Line {i}</p>"));
    }
    html.push_str("<button id=\"bottom-btn\" style=\"height: 40px;\">Reach Bottom</button>");
    html.push_str("</main></body></html>");

    app.web_engine_mut()
        .load_html("https://scroll.example/doc", &html);
    app.sync_viewport_accessibility();

    let canonical_graph = app.web_engine().extract_semantic_graph();
    let bottom_btn = canonical_graph
        .nodes
        .values()
        .find(|n| n.text.contains("Reach Bottom"))
        .expect("bottom button must exist");
    let canonical_bounds = bottom_btn.bounds.expect("bottom button must have bounds");
    let initial_vp_h = app.web_engine().viewport_metrics().height as f32;
    assert!(
        canonical_bounds.y > initial_vp_h,
        "bottom button should initially be below the visible viewport"
    );

    // Execute ScrollIntoView on the off-screen button.
    assert!(app.execute_viewport_accessibility_action(
        bottom_btn.id.0,
        AccessibilityActionKind::ScrollIntoView,
    ));
    let (_, scroll_y) = app.web_engine().scroll_offset();
    assert!(
        scroll_y > 0.0,
        "ScrollIntoView must scroll the viewport down (got scroll_y={scroll_y})"
    );
    // Canonical document coordinates remain unchanged.
    assert_eq!(
        app.web_engine().extract_semantic_graph().nodes[&bottom_btn.id].bounds,
        Some(canonical_bounds)
    );

    let subtree = app
        .ui()
        .viewport_accessibility()
        .expect("viewport subtree must be mounted");
    assert!((subtree.scroll_y - scroll_y).abs() < 0.01);
    assert!(subtree.max_scroll_y > 0.0);
    let projected_btn = &subtree.nodes[&bottom_btn.id.0];
    let vb = projected_btn
        .viewport_bounds
        .expect("projected viewport_bounds");
    let wb = projected_btn
        .window_bounds
        .expect("projected window_bounds");
    assert!((vb.y - (canonical_bounds.y - scroll_y)).abs() < 0.01);
    assert!(
        vb.y >= -0.01 && vb.y + vb.height <= initial_vp_h + 0.01,
        "ScrollIntoView must bring node inside visible viewport (vb={vb:?}, vp_h={initial_vp_h})"
    );
    let expected_wb_y = app.layout().web_viewport_rect.y as f32 + vb.y;
    assert!((wb.y - expected_wb_y).abs() < 0.01);

    // Resizing the viewport to be taller than the document re-clamps scroll_y and resyncs.
    app.handle_viewport_resize(ViewportSize::new(800, 4000, 1.0), SafeAreaInsets::default());
    let resized_subtree = app
        .ui()
        .viewport_accessibility()
        .expect("viewport subtree must stay mounted after resize");
    assert_eq!(resized_subtree.scroll_y, 0.0);
    assert_eq!(resized_subtree.max_scroll_y, 0.0);

    // Updating media preferences keeps the subtree mounted and synced.
    app.set_media_preferences(
        PreferredColorScheme::Dark,
        PreferredContrast::More,
        PreferredReducedMotion::Reduce,
    );
    assert!(app.ui().viewport_accessibility().is_some());
}

#[test]
fn fingerprint_gates_idle_sync_and_invalidates_on_every_state_change() {
    use browser_core::{
        BrowserConfig, ClearBrowsingDataScope, ExecutionMode, HandoffReason, TabManager,
    };
    use browser_ui::RecordingAccessibilityBridge;
    use web_engine::{DomMutation, WebEngineBackend};

    use crate::{AppHostTarget, BrowserApp};

    let config = BrowserConfig {
        execution_mode: ExecutionMode::Gui,
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1024, 300, 1.0),
    );
    let bridge = RecordingAccessibilityBridge::new();
    app.ui_mut()
        .set_accessibility_bridge(Box::new(bridge.clone()));
    app.ui_mut().attach_accessibility_adapter();

    let mut long_html = String::from("<html><head><title>Initial</title></head><body><main>");
    long_html.push_str("<button id=\"cta\">Click Me</button>");
    for i in 0..30 {
        long_html.push_str(&format!("<p style=\"height: 40px;\">Paragraph {i}</p>"));
    }
    long_html.push_str("</main></body></html>");

    app.web_engine_mut()
        .load_html("https://fp.example/start", &long_html);
    assert!(app.sync_viewport_accessibility_if_needed());
    let after_initial_sync = bridge.snapshots().len();

    // Repeated idle syncs must be no-ops: zero bridge publishes, identical subtree.
    let mounted_before = app.ui().viewport_accessibility().cloned();
    assert!(!app.sync_viewport_accessibility_if_needed());
    assert!(!app.sync_viewport_accessibility_if_needed());
    assert_eq!(bridge.snapshots().len(), after_initial_sync);
    assert_eq!(app.ui().viewport_accessibility(), mounted_before.as_ref());

    // 1. DOM mutation invalidates fingerprint and remounts immediately.
    let btn_id = app
        .web_engine()
        .extract_semantic_graph()
        .nodes
        .values()
        .find(|n| n.text.contains("Click Me"))
        .expect("button node must exist")
        .id;
    let _ = app
        .web_engine_mut()
        .apply_mutations(vec![DomMutation::SetText {
            node_id: btn_id,
            text: "Clicked Now".to_owned(),
        }]);
    assert!(app.sync_viewport_accessibility_if_needed());
    let after_dom = bridge.snapshots().len();
    assert!(after_dom > after_initial_sync);
    assert!(
        app.ui()
            .viewport_accessibility()
            .expect("mounted")
            .nodes
            .values()
            .any(|n| n.name.contains("Clicked Now"))
    );
    assert!(!app.sync_viewport_accessibility_if_needed());

    // 2. Scroll change invalidates fingerprint and remounts immediately.
    let _ = app.web_engine_mut().scroll_by(0.0, 120.0);
    assert!(app.sync_viewport_accessibility_if_needed());
    let after_scroll = bridge.snapshots().len();
    assert!(after_scroll > after_dom);
    assert!(app.ui().viewport_accessibility().expect("mounted").scroll_y > 0.0);
    assert!(!app.sync_viewport_accessibility_if_needed());

    // 3. Zoom change invalidates fingerprint and remounts immediately.
    app.web_engine_mut().set_viewport_zoom(1.5);
    assert!(app.sync_viewport_accessibility_if_needed());
    let after_zoom = bridge.snapshots().len();
    assert!(after_zoom > after_scroll);
    assert!(!app.sync_viewport_accessibility_if_needed());

    // 4. Viewport resize invalidates fingerprint and remounts immediately.
    app.handle_viewport_resize(ViewportSize::new(390, 844, 3.0), SafeAreaInsets::default());
    let after_resize = bridge.snapshots().len();
    assert!(after_resize > after_zoom);
    assert_eq!(
        app.ui()
            .viewport_accessibility()
            .expect("mounted")
            .viewport_rect,
        Some(app.layout().web_viewport_rect)
    );
    assert!(!app.sync_viewport_accessibility_if_needed());

    // 5. UI language change invalidates fingerprint and remounts immediately.
    let mut next_settings = app.settings().clone();
    next_settings.ui_language = "fr-FR".to_owned();
    app.update_settings(next_settings)
        .expect("valid language setting");
    let after_lang = bridge.snapshots().len();
    assert!(after_lang > after_resize);
    assert_eq!(
        app.ui().viewport_accessibility().expect("mounted").lang,
        "fr-FR"
    );
    #[cfg(any(feature = "accesskit", feature = "gui-wgpu"))]
    {
        let ak_update =
            browser_ui::AccessKitBridge::build_tree_update(&app.ui().accessibility_snapshot());
        let vp_host = ak_update
            .nodes
            .iter()
            .find(|(id, _)| *id == browser_ui::AccessKitBridge::WEB_VIEWPORT_NODE_ID)
            .map(|(_, node)| node)
            .expect("AccessKit viewport host must exist");
        assert_eq!(vp_host.language(), Some("fr-FR"));
    }
    assert!(!app.sync_viewport_accessibility_if_needed());

    // 6. Navigation invalidates fingerprint and remounts immediately.
    app.web_engine_mut().load_html(
        "https://fp.example/next",
        "<html><head><title>Next</title></head><body><h1>Next Page</h1></body></html>",
    );
    assert!(app.sync_viewport_accessibility_if_needed());
    let after_nav = bridge.snapshots().len();
    assert!(after_nav > after_lang);
    assert_eq!(
        app.ui().viewport_accessibility().expect("mounted").url,
        "https://fp.example/next"
    );
    assert!(!app.sync_viewport_accessibility_if_needed());

    // 7. Tab switch invalidates fingerprint and remounts immediately.
    let tab1_id = app.tabs().active_tab().expect("initial tab").id;
    let tab2_id = app.open_tab("about:blank").expect("open second tab");
    assert_ne!(tab1_id, tab2_id);
    let after_tab_open = bridge.snapshots().len();
    assert!(after_tab_open > after_nav);
    app.activate_tab(tab1_id).expect("switch back to tab1");
    let after_tab_switch = bridge.snapshots().len();
    assert!(after_tab_switch > after_tab_open);
    assert!(!app.sync_viewport_accessibility_if_needed());

    // 8. Handoff transition invalidates fingerprint and remounts immediately.
    app.orchestrator_mut().trigger_human_handoff(
        tab1_id,
        HandoffReason::ManualEmergencyStop,
        "human check",
    );
    assert!(app.sync_viewport_accessibility_if_needed());
    let after_handoff = bridge.snapshots().len();
    assert!(after_handoff > after_tab_switch);
    assert!(!app.sync_viewport_accessibility_if_needed());

    // 9. Clearing mounted viewport_accessibility to None must never skip rebuild.
    app.ui_mut().clear_viewport_accessibility();
    assert!(app.ui().viewport_accessibility().is_none());
    assert!(app.sync_viewport_accessibility_if_needed());
    assert!(app.ui().viewport_accessibility().is_some());

    // 10. Detaching accessibility adapter (hot-swap to Headless) clears fingerprint so
    //     re-entering GUI mode and syncing rebuilds unconditionally.
    app.hot_swap_mode(ExecutionMode::Headless);
    assert!(app.viewport_accessibility_fingerprint.is_none());
    app.hot_swap_mode(ExecutionMode::Gui);
    assert!(app.sync_viewport_accessibility_if_needed());
    assert!(app.viewport_accessibility_fingerprint.is_some());

    // 11. Clearing browsing data clears stored fingerprint so next sync rebuilds.
    let _ = app.clear_browsing_data(ClearBrowsingDataScope::session_only());
    assert!(app.viewport_accessibility_fingerprint.is_none());
    assert!(app.sync_viewport_accessibility_if_needed());
    assert!(app.viewport_accessibility_fingerprint.is_some());
}

#[test]
fn projects_programmatic_focus_sorts_positive_tabindex_and_handles_focus_action() {
    let html = r##"<html><head><title>Tabindex Order</title></head><body>
        <a href="#main">Skip Link</a>
        <main id="main" tabindex="-1">
            <button tabindex="2">Second A</button>
            <button tabindex="1">First</button>
            <button tabindex="2">Second B</button>
            <button tabindex="0">Zero</button>
            <button>Natural</button>
            <div tabindex="-1" aria-disabled="true">Disabled Target</div>
            <div tabindex="-1" hidden>Hidden Target</div>
        </main>
    </body></html>"##;

    let doc = DomDocument::parse_html(html);
    let graph = extract_semantic_graph_from_dom(
        "https://a11y.example/tabindex",
        &doc,
        &LayoutBoundsMap::new(),
    );
    let layout = ResponsiveLayout::from_viewport(
        ViewportSize::new(1280, 800, 1.0),
        SafeAreaInsets::default(),
    );
    let subtree = project_semantic_graph_to_viewport_subtree(&graph, &layout, "en-US");

    let main_node = subtree
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::Main)
        .expect("main tabindex=-1 node must be projected");
    assert!(!main_node.focusable);
    assert!(main_node.programmatically_focusable);
    assert!(main_node.can_receive_focus());
    assert!(!main_node.can_receive_sequential_focus());
    assert!(!subtree.focus_order.contains(&main_node.id));

    let disabled_node = subtree
        .nodes
        .values()
        .find(|n| n.name.contains("Disabled Target"))
        .expect("disabled tabindex=-1 node must be projected");
    assert!(!disabled_node.focusable);
    assert!(!disabled_node.programmatically_focusable);
    assert!(!disabled_node.can_receive_focus());

    if let Some(hidden_node) = subtree
        .nodes
        .values()
        .find(|n| n.name.contains("Hidden Target"))
    {
        assert!(!hidden_node.focusable);
        assert!(!hidden_node.programmatically_focusable);
        assert!(!hidden_node.can_receive_focus());
    }

    // Positive tabindex values come first in ascending order (preserving document order on ties),
    // followed by tabindex="0" and naturally interactive elements in document order.
    let ordered_names: Vec<&str> = subtree
        .focus_order
        .iter()
        .filter_map(|id| subtree.nodes.get(id).map(|n| n.name.as_str()))
        .collect();
    assert_eq!(
        ordered_names,
        vec![
            "First",
            "Second A",
            "Second B",
            "Skip Link",
            "Zero",
            "Natural"
        ]
    );

    // Verify Focus action on tabindex="-1" succeeds instead of returning NoOp.
    let mut app = crate::BrowserApp::new(
        crate::AppHostTarget::Desktop,
        browser_core::BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    );
    app.web_engine_mut()
        .load_html("https://a11y.example/tabindex", html);
    app.sync_viewport_accessibility();
    let live_main_id = app
        .ui()
        .viewport_accessibility()
        .expect("mounted subtree")
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::Main)
        .expect("main node in mounted subtree")
        .id;
    let outcome = app.perform_viewport_accessibility_action_deferring_navigation(
        live_main_id,
        browser_ui::AccessibilityActionKind::Focus,
    );
    assert_eq!(outcome, super::ViewportActivationOutcome::LocalUpdate);
    assert_eq!(
        app.ui().focus_state().active_target,
        browser_ui::ChromeFocusTarget::ViewportNode(live_main_id)
    );
}
