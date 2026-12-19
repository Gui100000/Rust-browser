//! End-to-end integration tests verifying HTML -> `SemanticGraph` -> `browser-app`
//! `project_semantic_graph_to_viewport_subtree` -> `browser-ui` `ViewportAccessibilitySubtree`.

use browser_app::project_semantic_graph_to_viewport_subtree;
use browser_core::ViewportSize;
use browser_ui::{ResponsiveLayout, SafeAreaInsets, ViewportNodeRole};
use web_engine::{DomDocument, compute_layout, extract_semantic_graph_from_dom};

#[test]
fn end_to_end_accname_hidden_pruning_and_aria_state_forwarding() {
    let html = r#"<!doctype html><html><head><title>Checkout</title></head><body>
        <nav>
            <a id="nav-home" href="/home" aria-current="page"><img src="/logo.png" alt="Store Home" /></a>
        </nav>
        <div role="presentation">
            <button id="mute-btn" aria-pressed="true"><span aria-label="Mute audio">🔇</span></button>
            <button id="tri-btn" aria-pressed="mixed">Mixed toggle</button>
        </div>
        <form>
            <input id="csrf-hidden" type="hidden" value="secret-token" />
            <input id="email" type="text" value="user@example.com" required aria-invalid="true" aria-label="Email address" />
            <input id="all-cb" type="checkbox" aria-checked="mixed" aria-label="Select all items" />
            <input id="submit-btn" type="submit" value="Place Order" />
        </form>
        <dialog id="closed-modal"><button id="closed-modal-btn">Cancel</button></dialog>
        <div inert><button id="inert-btn">Unavailable</button></div>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 800);
    let graph = extract_semantic_graph_from_dom("https://shop.example/checkout", &doc, &bounds);
    let layout = ResponsiveLayout::from_viewport(
        ViewportSize::new(1280, 800, 1.0),
        SafeAreaInsets::default(),
    );
    let subtree = project_semantic_graph_to_viewport_subtree(&graph, &layout, "en-US");

    let find_by_name = |name: &str| {
        subtree
            .nodes
            .values()
            .find(|n| n.name == name)
            .unwrap_or_else(|| panic!("expected projected node named {name:?}"))
    };

    // Icon link & icon button derive names from descendant alt / aria-label.
    let home_link = find_by_name("Store Home");
    assert_eq!(home_link.role, ViewportNodeRole::Link);
    assert_eq!(home_link.current.as_deref(), Some("page"));

    let mute_btn = find_by_name("Mute audio");
    assert_eq!(mute_btn.role, ViewportNodeRole::Button);
    assert_eq!(mute_btn.pressed, Some(true));
    assert!(!mute_btn.pressed_mixed);

    let tri_btn = find_by_name("Mixed toggle");
    assert_eq!(tri_btn.pressed, None);
    assert!(tri_btn.pressed_mixed);

    // Email textbox preserves required + invalid + value without overwriting accessible name.
    let email = find_by_name("Email address");
    assert_eq!(email.role, ViewportNodeRole::TextBox);
    assert!(email.required);
    assert_eq!(email.invalid.as_deref(), Some("true"));
    assert_eq!(email.value.as_deref(), Some("user@example.com"));

    // Mixed checkbox forwards checked_mixed=true while keeping checked=None.
    let all_cb = find_by_name("Select all items");
    assert_eq!(all_cb.role, ViewportNodeRole::CheckBox);
    assert_eq!(all_cb.checked, None);
    assert!(all_cb.checked_mixed);

    // Submit button gets name from value.
    let submit = find_by_name("Place Order");
    assert_eq!(submit.role, ViewportNodeRole::Button);

    // Hidden inputs, closed dialogs, and inert subtrees are absent from nodes AND focus_order.
    for forbidden in ["secret-token", "Cancel", "Unavailable"] {
        assert!(
            !subtree
                .nodes
                .values()
                .any(|n| n.name == forbidden || n.value.as_deref() == Some(forbidden)),
            "forbidden hidden/inert/closed-dialog element {forbidden:?} leaked into viewport subtree"
        );
    }
    assert!(subtree.focus_order.contains(&home_link.id));
    assert!(subtree.focus_order.contains(&mute_btn.id));
    assert!(subtree.focus_order.contains(&email.id));
    assert!(subtree.focus_order.contains(&all_cb.id));
    assert!(subtree.focus_order.contains(&submit.id));
}
