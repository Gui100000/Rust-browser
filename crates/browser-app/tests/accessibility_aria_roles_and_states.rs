//! Integration tests for Wave 20T semantic-to-viewport projection, `<summary>`/`<details>`
//! toggling, deterministic DOM IDREF resolution, AccessKit emission, and JSON backward
//! compatibility.

use browser_app::{AppHostTarget, BrowserApp, project_semantic_graph_to_viewport_subtree};
use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};
use browser_ui::{ResponsiveLayout, SafeAreaInsets, ViewportNodeRole};
use web_engine::{DomDocument, LayoutBoundsMap, extract_semantic_graph_from_dom};

#[test]
fn summary_activation_toggles_details_open_and_reveals_descendants() {
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Gui,
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1024, 768, 1.0),
    );
    let html = r#"<!doctype html><html><head><title>FAQ</title></head><body>
        <details id="faq">
            <summary id="faq-toggle">Show answer</summary>
            <p id="faq-body">The answer is 42.</p>
        </details>
    </body></html>"#;

    app.web_engine_mut().load_html("https://faq.example/", html);
    app.sync_viewport_accessibility();

    let subtree_closed = app
        .ui()
        .viewport_accessibility()
        .expect("viewport subtree mounted");
    let summary = subtree_closed
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::DisclosureTriangle && n.name == "Show answer")
        .expect("summary node projected");
    assert_eq!(summary.expanded, Some(false));
    assert!(
        !subtree_closed
            .nodes
            .values()
            .any(|n| n.name.contains("The answer is 42.")),
        "closed details body must be hidden before activation"
    );
    let summary_id = summary.id;

    // Activate `<summary>` -> opens `<details>` and exposes body paragraph.
    assert!(app.execute_viewport_node_activation(summary_id));
    let subtree_open = app
        .ui()
        .viewport_accessibility()
        .expect("viewport subtree mounted after open");
    let summary_open = subtree_open
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::DisclosureTriangle && n.name == "Show answer")
        .expect("summary node still present");
    assert_eq!(summary_open.expanded, Some(true));
    assert!(
        subtree_open
            .nodes
            .values()
            .any(|n| n.name.contains("The answer is 42.")),
        "opening details via summary activation must reveal body text"
    );

    // Activate `<summary>` again -> closes `<details>` and hides body paragraph.
    assert!(app.execute_viewport_node_activation(summary_open.id));
    let subtree_reclosed = app
        .ui()
        .viewport_accessibility()
        .expect("viewport subtree mounted after close");
    let summary_reclosed = subtree_reclosed
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::DisclosureTriangle && n.name == "Show answer")
        .expect("summary node still present after re-close");
    assert_eq!(summary_reclosed.expanded, Some(false));
    assert!(
        !subtree_reclosed
            .nodes
            .values()
            .any(|n| n.name.contains("The answer is 42.")),
        "re-closing details via summary activation must hide body text again"
    );
}

#[test]
fn projection_detects_multiline_textarea_and_resolves_dom_idrefs_in_document_order() {
    let html = r#"<!doctype html><html><head><title>Relations</title></head><body>
        <textarea id="comment" readonly aria-label="Comments">Hello</textarea>
        <div id="combo" role="combobox" aria-haspopup="listbox"
             aria-activedescendant="dup-opt"
             aria-controls="panel-1 missing-id panel-1"
             aria-owns="dup-opt panel-2 nonexistent">
            <div id="dup-opt" role="option" aria-selected="true" aria-posinset="1" aria-setsize="2">First</div>
            <div id="dup-opt" role="option" aria-posinset="2" aria-setsize="2">Duplicate</div>
        </div>
        <section id="panel-1" aria-label="Panel One"></section>
        <section id="panel-2" aria-label="Panel Two"></section>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let graph =
        extract_semantic_graph_from_dom("https://rel.example/", &doc, &LayoutBoundsMap::new());
    let layout = ResponsiveLayout::from_viewport(
        ViewportSize::new(1280, 800, 1.0),
        SafeAreaInsets::default(),
    );
    let subtree = project_semantic_graph_to_viewport_subtree(&graph, &layout, "en-US");

    let comment = subtree
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::TextBox && n.name == "Comments")
        .expect("textarea projected");
    assert!(comment.multiline);
    assert!(comment.read_only);

    let first_opt = subtree
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::Option && n.name == "First")
        .expect("first option projected");
    let panel1 = subtree
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::Region && n.name == "Panel One")
        .expect("panel 1 projected");
    let panel2 = subtree
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::Region && n.name == "Panel Two")
        .expect("panel 2 projected");

    let combo = subtree
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::ComboBox)
        .expect("combobox projected");
    assert_eq!(combo.has_popup.as_deref(), Some("listbox"));
    // First-match document order picks "First", not "Duplicate".
    assert_eq!(combo.active_descendant, Some(first_opt.id));
    // Dangling IDs ignored and duplicates deduplicated.
    assert_eq!(combo.controls, vec![panel1.id]);
    assert_eq!(combo.owns, vec![first_opt.id, panel2.id]);
}

#[cfg(any(feature = "accesskit", feature = "gui-wgpu"))]
#[test]
fn end_to_end_html_projects_new_roles_and_relations_into_accesskit() {
    use std::collections::BTreeMap;

    use browser_ui::AccessKitBridge;

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    );
    let html = r#"<!doctype html><html><head><title>E2E A11y</title></head><body>
        <textarea aria-label="Message"></textarea>
        <input type="range" min="0" max="10" value="7" aria-label="Rating" />
        <svg role="img"><title>Status Icon</title></svg>
        <div role="dialog" aria-modal="true" aria-label="Settings Dialog"></div>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let graph =
        extract_semantic_graph_from_dom("https://e2e.example/", &doc, &LayoutBoundsMap::new());
    app.mount_semantic_graph_accessibility(&graph);

    let snapshot = app.ui().accessibility_snapshot();
    let update = AccessKitBridge::build_tree_update(&snapshot);
    let by_label: BTreeMap<&str, _> = update
        .nodes
        .iter()
        .filter_map(|(_, n)| n.label().map(|l| (l, n)))
        .collect();

    assert_eq!(
        format!("{:?}", by_label["Message"].role()),
        "MultilineTextInput"
    );
    assert_eq!(format!("{:?}", by_label["Rating"].role()), "Slider");
    assert_eq!(by_label["Rating"].min_numeric_value(), Some(0.0));
    assert_eq!(by_label["Rating"].max_numeric_value(), Some(10.0));
    assert_eq!(by_label["Rating"].numeric_value(), Some(7.0));
    assert_eq!(format!("{:?}", by_label["Status Icon"].role()), "Image");
    assert!(by_label["Settings Dialog"].is_modal());
}

#[cfg(feature = "updater")]
#[test]
fn viewport_accessibility_node_json_is_backward_compatible_and_omits_defaults() {
    use browser_ui::ViewportAccessibilityNode;

    // Legacy JSON payload predating Wave 20T (omits all 13 new optional fields).
    let legacy_json = r#"{
        "id": 42,
        "role": "text_box",
        "name": "Email",
        "children": [],
        "focusable": true,
        "disabled": false,
        "hidden": false,
        "lang": "en-US"
    }"#;
    let decoded: ViewportAccessibilityNode =
        serde_json::from_str(legacy_json).expect("legacy ViewportAccessibilityNode JSON parses");
    assert_eq!(decoded.id, 42);
    assert_eq!(decoded.role, ViewportNodeRole::TextBox);
    assert!(!decoded.multiline);
    assert!(!decoded.read_only);
    assert!(!decoded.modal);
    assert!(decoded.has_popup.is_none());
    assert!(decoded.value_min.is_none());
    assert!(decoded.value_max.is_none());
    assert!(decoded.value_text.is_none());
    assert!(decoded.pos_in_set.is_none());
    assert!(decoded.set_size.is_none());
    assert!(!decoded.live_atomic);
    assert!(decoded.active_descendant.is_none());
    assert!(decoded.controls.is_empty());
    assert!(decoded.owns.is_empty());

    // Default fields must be skipped when serializing so mobile FFI payloads stay compact.
    let compact = serde_json::to_string(&decoded).expect("serialize compact node");
    assert!(!compact.contains("multiline"));
    assert!(!compact.contains("read_only"));
    assert!(!compact.contains("modal"));
    assert!(!compact.contains("has_popup"));
    assert!(!compact.contains("value_min"));
    assert!(!compact.contains("value_max"));
    assert!(!compact.contains("value_text"));
    assert!(!compact.contains("pos_in_set"));
    assert!(!compact.contains("set_size"));
    assert!(!compact.contains("live_atomic"));
    assert!(!compact.contains("active_descendant"));
    assert!(!compact.contains("controls"));
    assert!(!compact.contains("owns"));
}
