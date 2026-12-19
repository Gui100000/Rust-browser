//! Tests for `ViewportAccessibilityNode` defaults and `AccessKitBridge` projection of
//! `checked_mixed`, `pressed`, `pressed_mixed`, `required`, `current`, and `invalid`.

use browser_ui::{ViewportAccessibilityNode, ViewportNodeRole};

#[test]
fn viewport_accessibility_node_defaults_additive_aria_state_fields() {
    let node = ViewportAccessibilityNode::new(42, ViewportNodeRole::CheckBox, "Accept Terms");
    assert_eq!(node.id, 42);
    assert_eq!(node.role, ViewportNodeRole::CheckBox);
    assert_eq!(node.checked, None);
    assert!(!node.checked_mixed);
    assert_eq!(node.pressed, None);
    assert!(!node.pressed_mixed);
    assert!(!node.required);
    assert_eq!(node.current, None);
    assert_eq!(node.invalid, None);
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_bridge_projects_mixed_pressed_required_current_and_invalid_with_validation() {
    use std::collections::BTreeMap;

    use browser_core::{ControlMode, HandoffState, ViewportSize};
    use browser_ui::{AccessKitBridge, HeadlessUiShell, ViewportAccessibilitySubtree};

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );

    // 1. Checkbox with checked_mixed taking precedence over boolean checked.
    let mut mixed_cb = ViewportAccessibilityNode::new(10, ViewportNodeRole::CheckBox, "Select all");
    mixed_cb.checked = Some(false);
    mixed_cb.checked_mixed = true;

    // 2. Toggle button with pressed = Some(true).
    let mut mute_btn = ViewportAccessibilityNode::new(11, ViewportNodeRole::Button, "Mute");
    mute_btn.pressed = Some(true);

    // 3. Toggle button with pressed_mixed taking precedence over pressed = Some(false).
    let mut tri_btn = ViewportAccessibilityNode::new(12, ViewportNodeRole::Button, "Format");
    tri_btn.pressed = Some(false);
    tri_btn.pressed_mixed = true;

    // 4. Required + invalid="spelling" textbox.
    let mut email_box = ViewportAccessibilityNode::new(13, ViewportNodeRole::TextBox, "Email");
    email_box.required = true;
    email_box.invalid = Some("spelling".to_owned());

    // 5. Navigation link with current="page".
    let mut nav_link = ViewportAccessibilityNode::new(14, ViewportNodeRole::Link, "Dashboard");
    nav_link.current = Some("page".to_owned());

    // 6. Node with unrecognized current/invalid tokens must be ignored safely.
    let mut bogus_node = ViewportAccessibilityNode::new(15, ViewportNodeRole::TextBox, "Notes");
    bogus_node.current = Some("not-a-valid-token".to_owned());
    bogus_node.invalid = Some("bogus".to_owned());

    // 7. Node with aria-invalid="false" must NOT set AccessKit invalid state.
    let mut valid_box = ViewportAccessibilityNode::new(16, ViewportNodeRole::TextBox, "City");
    valid_box.invalid = Some("false".to_owned());

    let mut nodes = BTreeMap::new();
    for n in [
        mixed_cb, mute_btn, tri_btn, email_box, nav_link, bogus_node, valid_box,
    ] {
        nodes.insert(n.id, n);
    }

    let subtree = ViewportAccessibilitySubtree {
        url: "https://example.org/a11y".to_owned(),
        title: "ARIA States".to_owned(),
        root_ids: vec![10, 11, 12, 13, 14, 15, 16],
        nodes,
        focus_order: vec![10, 11, 12, 13, 14, 15, 16],
        ..Default::default()
    };
    shell.mount_viewport_accessibility(subtree);

    let snapshot = shell.accessibility_snapshot();
    let update = AccessKitBridge::build_tree_update(&snapshot);
    let by_id: BTreeMap<_, _> = update.nodes.iter().map(|(id, n)| (*id, n)).collect();

    assert_eq!(
        by_id[&AccessKitBridge::viewport_node_id(10)].toggled(),
        Some(accesskit::Toggled::Mixed)
    );
    assert_eq!(
        by_id[&AccessKitBridge::viewport_node_id(11)].toggled(),
        Some(accesskit::Toggled::True)
    );
    assert_eq!(
        by_id[&AccessKitBridge::viewport_node_id(12)].toggled(),
        Some(accesskit::Toggled::Mixed)
    );

    let ak_email = by_id[&AccessKitBridge::viewport_node_id(13)];
    assert!(ak_email.is_required());
    assert_eq!(ak_email.invalid(), Some(accesskit::Invalid::Spelling));

    let ak_nav = by_id[&AccessKitBridge::viewport_node_id(14)];
    assert_eq!(ak_nav.aria_current(), Some(accesskit::AriaCurrent::Page));

    let ak_bogus = by_id[&AccessKitBridge::viewport_node_id(15)];
    assert_eq!(ak_bogus.aria_current(), None);
    assert_eq!(ak_bogus.invalid(), None);

    let ak_valid = by_id[&AccessKitBridge::viewport_node_id(16)];
    assert_eq!(ak_valid.invalid(), None);
}
