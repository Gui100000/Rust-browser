//! Integration tests for Wave 20T `ViewportNodeRole`, `ViewportAccessibilityNode`, and
//! `AccessKitBridge` WAI-ARIA 1.2 viewport projection.

use browser_ui::{ViewportAccessibilityNode, ViewportNodeRole};

#[test]
fn viewport_node_roles_mirror_html5_widgets_and_interactive_flags() {
    assert!(ViewportNodeRole::Slider.is_interactive());
    assert!(ViewportNodeRole::SpinButton.is_interactive());
    assert!(ViewportNodeRole::Option.is_interactive());
    assert!(ViewportNodeRole::DisclosureTriangle.is_interactive());

    assert!(!ViewportNodeRole::ProgressBar.is_interactive());
    assert!(!ViewportNodeRole::Meter.is_interactive());
    assert!(!ViewportNodeRole::ColumnHeader.is_interactive());
    assert!(!ViewportNodeRole::RowHeader.is_interactive());
    assert!(!ViewportNodeRole::Details.is_interactive());

    let node = ViewportAccessibilityNode::new(1, ViewportNodeRole::Slider, "Volume");
    assert!(node.focusable);
    assert!(!node.multiline);
    assert!(!node.read_only);
    assert!(!node.modal);
    assert!(!node.live_atomic);
    assert!(node.has_popup.is_none());
    assert!(node.value_min.is_none());
    assert!(node.value_max.is_none());
    assert!(node.value_text.is_none());
    assert!(node.pos_in_set.is_none());
    assert!(node.set_size.is_none());
    assert!(node.active_descendant.is_none());
    assert!(node.controls.is_empty());
    assert!(node.owns.is_empty());
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_bridge_emits_multiline_range_modal_set_metrics_and_relations() {
    use std::collections::BTreeMap;

    use browser_core::{ControlMode, HandoffState};
    use browser_ui::{
        AccessKitBridge, AccessibilitySnapshot, ChromeFocusTarget, FocusState, HandoffSwitchState,
        LivePoliteness, StatusAnnouncement, TabNavigationState, TabTreeModel, UrlBarModel,
        ViewportAccessibilitySubtree,
    };

    let mut nodes = BTreeMap::new();

    let mut textarea = ViewportAccessibilityNode::new(10, ViewportNodeRole::TextBox, "Notes");
    textarea.multiline = true;
    textarea.read_only = true;
    textarea.value = Some("Line 1\nLine 2".to_owned());
    nodes.insert(10, textarea);

    let mut slider = ViewportAccessibilityNode::new(11, ViewportNodeRole::Slider, "Volume");
    slider.value = Some("75".to_owned());
    slider.value_min = Some(0.0);
    slider.value_max = Some(100.0);
    slider.value_text = Some("75% loud".to_owned());
    nodes.insert(11, slider);

    let mut dialog = ViewportAccessibilityNode::new(12, ViewportNodeRole::Dialog, "Confirm");
    dialog.modal = true;
    dialog.live = Some(LivePoliteness::Assertive);
    dialog.live_atomic = true;
    nodes.insert(12, dialog);

    let mut combobox = ViewportAccessibilityNode::new(13, ViewportNodeRole::ComboBox, "Country");
    combobox.has_popup = Some("listbox".to_owned());
    combobox.active_descendant = Some(14);
    combobox.controls = vec![15, 999]; // 999 is dangling and must be ignored
    combobox.owns = vec![14, 15, 14]; // duplicate must be deduplicated
    combobox.children = vec![14];
    nodes.insert(13, combobox);

    let mut opt = ViewportAccessibilityNode::new(14, ViewportNodeRole::Option, "France");
    opt.selected = Some(true);
    opt.pos_in_set = Some(2);
    opt.set_size = Some(4);
    nodes.insert(14, opt);

    let panel = ViewportAccessibilityNode::new(15, ViewportNodeRole::Region, "Options panel");
    nodes.insert(15, panel);

    let col_hdr = ViewportAccessibilityNode::new(16, ViewportNodeRole::ColumnHeader, "Name");
    nodes.insert(16, col_hdr);
    let row_hdr = ViewportAccessibilityNode::new(17, ViewportNodeRole::RowHeader, "Row 1");
    nodes.insert(17, row_hdr);
    let summary =
        ViewportAccessibilityNode::new(18, ViewportNodeRole::DisclosureTriangle, "More info");
    nodes.insert(18, summary);
    let mut details = ViewportAccessibilityNode::new(19, ViewportNodeRole::Details, "Details");
    details.children = vec![18];
    nodes.insert(19, details);
    let progress = ViewportAccessibilityNode::new(20, ViewportNodeRole::ProgressBar, "Loading");
    nodes.insert(20, progress);
    let meter = ViewportAccessibilityNode::new(21, ViewportNodeRole::Meter, "Battery");
    nodes.insert(21, meter);
    let spin = ViewportAccessibilityNode::new(22, ViewportNodeRole::SpinButton, "Count");
    nodes.insert(22, spin);

    let subtree = ViewportAccessibilitySubtree {
        url: "https://a11y.example/widgets".to_owned(),
        title: "Widgets".to_owned(),
        root_ids: vec![10, 11, 12, 13, 15, 16, 17, 19, 20, 21, 22],
        nodes,
        focus_order: vec![10, 11, 13, 14, 18, 22],
        ..ViewportAccessibilitySubtree::default()
    };

    let snapshot = AccessibilitySnapshot {
        lang: "en-US".to_owned(),
        prefers_reduced_motion: false,
        focus: FocusState::new(ChromeFocusTarget::UrlBar),
        tab_tree: TabTreeModel::default(),
        url_bar: UrlBarModel::default(),
        handoff_switch: HandoffSwitchState::from_handoff_state(HandoffState::Active {
            mode: ControlMode::HumanGui,
        }),
        safety_prompt: None,
        latest_announcement: StatusAnnouncement::default(),
        viewport_subtree: Some(subtree),
        navigation_state: TabNavigationState::default(),
        active_drawer: None,
        tab_context: None,
        translation_override: None,
        multi_agent_chat: None,
        media_editor: None,
        metadata_inspector: None,
        find_in_page: None,
        layout: None,
    };

    let update = AccessKitBridge::build_tree_update(&snapshot);
    let by_id: BTreeMap<accesskit::NodeId, &accesskit::Node> =
        update.nodes.iter().map(|(id, node)| (*id, node)).collect();

    let ak_textarea = by_id[&AccessKitBridge::viewport_node_id(10)];
    assert_eq!(ak_textarea.role(), accesskit::Role::MultilineTextInput);
    assert!(ak_textarea.is_read_only());
    assert!(!ak_textarea.supports_action(accesskit::Action::SetValue));

    let ak_slider = by_id[&AccessKitBridge::viewport_node_id(11)];
    assert_eq!(ak_slider.role(), accesskit::Role::Slider);
    assert_eq!(ak_slider.min_numeric_value(), Some(0.0));
    assert_eq!(ak_slider.max_numeric_value(), Some(100.0));
    assert_eq!(ak_slider.numeric_value(), Some(75.0));
    assert_eq!(ak_slider.value(), Some("75% loud"));
    assert!(ak_slider.supports_action(accesskit::Action::SetValue));

    let ak_dialog = by_id[&AccessKitBridge::viewport_node_id(12)];
    assert_eq!(ak_dialog.role(), accesskit::Role::Dialog);
    assert!(ak_dialog.is_modal());
    assert!(ak_dialog.is_live_atomic());

    let ak_combo = by_id[&AccessKitBridge::viewport_node_id(13)];
    assert_eq!(ak_combo.role(), accesskit::Role::ComboBox);
    assert_eq!(ak_combo.has_popup(), Some(accesskit::HasPopup::Listbox));
    assert_eq!(
        ak_combo.active_descendant(),
        Some(AccessKitBridge::viewport_node_id(14))
    );
    assert_eq!(
        ak_combo.controls(),
        &[AccessKitBridge::viewport_node_id(15)]
    );
    assert_eq!(
        ak_combo.owns(),
        &[
            AccessKitBridge::viewport_node_id(14),
            AccessKitBridge::viewport_node_id(15),
        ]
    );

    let ak_opt = by_id[&AccessKitBridge::viewport_node_id(14)];
    assert_eq!(ak_opt.role(), accesskit::Role::ListBoxOption);
    assert_eq!(ak_opt.is_selected(), Some(true));
    assert_eq!(ak_opt.position_in_set(), Some(1));
    assert_eq!(ak_opt.size_of_set(), Some(4));

    assert_eq!(
        by_id[&AccessKitBridge::viewport_node_id(16)].role(),
        accesskit::Role::ColumnHeader
    );
    assert_eq!(
        by_id[&AccessKitBridge::viewport_node_id(17)].role(),
        accesskit::Role::RowHeader
    );
    assert_eq!(
        by_id[&AccessKitBridge::viewport_node_id(18)].role(),
        accesskit::Role::DisclosureTriangle
    );
    assert_eq!(
        by_id[&AccessKitBridge::viewport_node_id(19)].role(),
        accesskit::Role::Details
    );
    assert_eq!(
        by_id[&AccessKitBridge::viewport_node_id(20)].role(),
        accesskit::Role::ProgressIndicator
    );
    assert_eq!(
        by_id[&AccessKitBridge::viewport_node_id(21)].role(),
        accesskit::Role::Meter
    );
    assert_eq!(
        by_id[&AccessKitBridge::viewport_node_id(22)].role(),
        accesskit::Role::SpinButton
    );
}
