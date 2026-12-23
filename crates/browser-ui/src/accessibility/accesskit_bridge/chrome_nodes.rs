//! Core browser chrome accessibility node builders (root window, URL bar, tab tree,
//! handoff/settings landmarks, live announcement, and navigation buttons).

use std::collections::{BTreeMap, HashSet};

use browser_core::TabId;

use super::super::accesskit_bounds::apply_node_bounds;
use super::super::{AccessibilitySnapshot, ViewportBounds};
use super::AccessKitBridge;

pub(super) fn push_root_window_node(
    snapshot: &AccessibilitySnapshot,
    chrome_bounds: Option<&BTreeMap<accesskit::NodeId, ViewportBounds>>,
    fallback_bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>,
    nodes: &mut Vec<(accesskit::NodeId, accesskit::Node)>,
) {
    let mut root_children = vec![
        AccessKitBridge::BACK_BUTTON_NODE_ID,
        AccessKitBridge::FORWARD_BUTTON_NODE_ID,
        AccessKitBridge::RELOAD_STOP_BUTTON_NODE_ID,
        AccessKitBridge::URL_BAR_NODE_ID,
        AccessKitBridge::NEW_TAB_BUTTON_NODE_ID,
        AccessKitBridge::TAB_TREE_NODE_ID,
        AccessKitBridge::HANDOFF_SWITCH_NODE_ID,
        AccessKitBridge::EMERGENCY_STOP_NODE_ID,
        AccessKitBridge::SETTINGS_PANEL_NODE_ID,
        AccessKitBridge::WEB_VIEWPORT_NODE_ID,
        AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID,
    ];
    if let Some(drawer) = snapshot.active_drawer {
        root_children.push(AccessKitBridge::drawer_node_id(drawer));
    }
    if snapshot
        .tab_context
        .as_ref()
        .is_some_and(|ctx| ctx.panel_open)
    {
        root_children.push(AccessKitBridge::TAB_CONTEXT_PANEL_NODE_ID);
    }
    if snapshot.translation_override.is_some() {
        root_children.push(AccessKitBridge::TRANSLATION_OVERRIDE_SECTION_NODE_ID);
    }
    if snapshot.media_editor.is_some() {
        root_children.push(AccessKitBridge::MEDIA_EDITOR_SECTION_NODE_ID);
    }
    if snapshot.metadata_inspector.is_some() {
        root_children.push(AccessKitBridge::METADATA_INSPECTOR_SECTION_NODE_ID);
    }
    if snapshot
        .find_in_page
        .as_ref()
        .is_some_and(|model| model.is_open)
    {
        root_children.push(AccessKitBridge::FIND_IN_PAGE_INPUT_NODE_ID);
    }
    if snapshot.safety_prompt.is_some() {
        root_children.push(AccessKitBridge::SAFETY_PROMPT_NODE_ID);
    }

    let mut root_node = accesskit::Node::new(accesskit::Role::Window);
    root_node.set_label("Rust Browser");
    root_node.set_language(snapshot.lang.clone());
    root_node.set_children(root_children);
    apply_node_bounds(
        &mut root_node,
        AccessKitBridge::ROOT_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((AccessKitBridge::ROOT_NODE_ID, root_node));
}

pub(super) fn push_url_bar_node(
    snapshot: &AccessibilitySnapshot,
    chrome_bounds: Option<&BTreeMap<accesskit::NodeId, ViewportBounds>>,
    fallback_bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>,
    nodes: &mut Vec<(accesskit::NodeId, accesskit::Node)>,
) {
    let mut url_bar_node = accesskit::Node::new(AccessKitBridge::map_role(snapshot.url_bar.role));
    url_bar_node.set_label(snapshot.url_bar.accessible_name.clone());
    url_bar_node.set_value(snapshot.url_bar.value.clone());
    url_bar_node.set_language(snapshot.url_bar.lang.clone());
    url_bar_node.set_description(if snapshot.url_bar.is_secure {
        "Secure HTTPS connection"
    } else {
        "Non-HTTPS or blank address"
    });
    url_bar_node.add_action(accesskit::Action::Focus);
    url_bar_node.add_action(accesskit::Action::Click);
    url_bar_node.add_action(accesskit::Action::SetValue);
    apply_node_bounds(
        &mut url_bar_node,
        AccessKitBridge::URL_BAR_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((AccessKitBridge::URL_BAR_NODE_ID, url_bar_node));
}

pub(super) fn push_tab_tree_nodes(
    snapshot: &AccessibilitySnapshot,
    chrome_bounds: Option<&BTreeMap<accesskit::NodeId, ViewportBounds>>,
    fallback_bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>,
    nodes: &mut Vec<(accesskit::NodeId, accesskit::Node)>,
) -> HashSet<TabId> {
    let known_tab_ids: HashSet<TabId> = snapshot
        .tab_tree
        .nodes
        .iter()
        .map(|node| node.tab_id)
        .collect();
    let mut tab_children_map: BTreeMap<Option<TabId>, Vec<accesskit::NodeId>> = BTreeMap::new();
    for tab in &snapshot.tab_tree.nodes {
        let effective_parent = tab
            .parent_id
            .filter(|parent| *parent != tab.tab_id && known_tab_ids.contains(parent));
        tab_children_map
            .entry(effective_parent)
            .or_default()
            .push(AccessKitBridge::tab_node_id(tab.tab_id));
    }

    let mut tab_tree_node = accesskit::Node::new(AccessKitBridge::map_role(snapshot.tab_tree.role));
    tab_tree_node.set_label(snapshot.tab_tree.accessible_name.clone());
    tab_tree_node.set_language(snapshot.tab_tree.lang.clone());
    tab_tree_node.add_action(accesskit::Action::Focus);
    if let Some(root_tab_ids) = tab_children_map.get(&None) {
        tab_tree_node.set_children(root_tab_ids.clone());
    }
    if let Some(active_id) = snapshot
        .tab_tree
        .active_tab_id
        .filter(|id| known_tab_ids.contains(id))
    {
        tab_tree_node.set_active_descendant(AccessKitBridge::tab_node_id(active_id));
    }
    apply_node_bounds(
        &mut tab_tree_node,
        AccessKitBridge::TAB_TREE_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((AccessKitBridge::TAB_TREE_NODE_ID, tab_tree_node));

    for tab in &snapshot.tab_tree.nodes {
        let tab_ak_id = AccessKitBridge::tab_node_id(tab.tab_id);
        let mut item_node = accesskit::Node::new(AccessKitBridge::map_role(tab.role));
        item_node.set_label(tab.accessible_name.clone());
        if !tab.url.is_empty() {
            item_node.set_value(tab.url.clone());
        }
        item_node.set_language(tab.lang.clone());
        item_node.set_level(tab.depth);
        item_node.set_selected(tab.active);
        if tab.has_children {
            item_node.set_expanded(tab.expanded);
        }
        if !tab.visible {
            item_node.set_hidden();
        } else {
            item_node.add_action(accesskit::Action::Focus);
            item_node.add_action(accesskit::Action::Click);
        }
        if let Some(children) = tab_children_map.get(&Some(tab.tab_id)) {
            item_node.set_children(children.clone());
        }
        apply_node_bounds(&mut item_node, tab_ak_id, chrome_bounds, fallback_bounds);
        nodes.push((tab_ak_id, item_node));
    }

    known_tab_ids
}

pub(super) fn push_handoff_and_settings_nodes(
    snapshot: &AccessibilitySnapshot,
    chrome_bounds: Option<&BTreeMap<accesskit::NodeId, ViewportBounds>>,
    fallback_bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>,
    nodes: &mut Vec<(accesskit::NodeId, accesskit::Node)>,
) {
    // 4. Human <-> AI handoff switch control.
    let mut handoff_node = accesskit::Node::new(accesskit::Role::Button);
    handoff_node.set_label("Human-AI Handoff Switch");
    handoff_node.set_value(snapshot.handoff_switch.status_badge.clone());
    handoff_node.set_language(snapshot.handoff_switch.lang.clone());
    handoff_node.add_action(accesskit::Action::Focus);
    handoff_node.add_action(accesskit::Action::Click);
    if snapshot.handoff_switch.waiting_for_human {
        let desc = if snapshot.handoff_switch.zero_token_sleep_active {
            "Waiting for human intervention (Zero-Token Sleep active)"
        } else {
            "Waiting for human intervention"
        };
        handoff_node.set_description(desc);
    }
    apply_node_bounds(
        &mut handoff_node,
        AccessKitBridge::HANDOFF_SWITCH_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((AccessKitBridge::HANDOFF_SWITCH_NODE_ID, handoff_node));

    // 5. Emergency stop action button.
    let mut emergency_stop_node = accesskit::Node::new(accesskit::Role::Button);
    emergency_stop_node.set_label("Emergency Stop");
    emergency_stop_node.set_language(snapshot.handoff_switch.lang.clone());
    if !snapshot.handoff_switch.emergency_stop_armed {
        emergency_stop_node.set_disabled();
    } else {
        emergency_stop_node.add_action(accesskit::Action::Focus);
        emergency_stop_node.add_action(accesskit::Action::Click);
    }
    apply_node_bounds(
        &mut emergency_stop_node,
        AccessKitBridge::EMERGENCY_STOP_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((AccessKitBridge::EMERGENCY_STOP_NODE_ID, emergency_stop_node));

    // 6. Granular settings panel landmark (exposes reduced-motion state).
    let mut settings_node = accesskit::Node::new(accesskit::Role::Region);
    settings_node.set_label("Settings");
    settings_node.set_language(snapshot.lang.clone());
    settings_node.add_action(accesskit::Action::Focus);
    settings_node.set_description(if snapshot.prefers_reduced_motion {
        "Reduced motion enabled"
    } else {
        "Standard motion"
    });
    apply_node_bounds(
        &mut settings_node,
        AccessKitBridge::SETTINGS_PANEL_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((AccessKitBridge::SETTINGS_PANEL_NODE_ID, settings_node));
}

pub(super) fn push_live_announcement_node(
    snapshot: &AccessibilitySnapshot,
    chrome_bounds: Option<&BTreeMap<accesskit::NodeId, ViewportBounds>>,
    fallback_bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>,
    nodes: &mut Vec<(accesskit::NodeId, accesskit::Node)>,
) {
    let mut live_node =
        accesskit::Node::new(AccessKitBridge::map_role(snapshot.latest_announcement.role));
    live_node.set_label(snapshot.latest_announcement.message.clone());
    live_node.set_live(AccessKitBridge::map_live(
        snapshot.latest_announcement.politeness,
    ));
    live_node.set_live_atomic();
    live_node.set_language(snapshot.latest_announcement.lang.clone());
    apply_node_bounds(
        &mut live_node,
        AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID, live_node));
}

pub(super) fn push_navigation_nodes(
    snapshot: &AccessibilitySnapshot,
    chrome_bounds: Option<&BTreeMap<accesskit::NodeId, ViewportBounds>>,
    fallback_bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>,
    nodes: &mut Vec<(accesskit::NodeId, accesskit::Node)>,
) {
    let mut back_node = accesskit::Node::new(accesskit::Role::Button);
    back_node.set_label("Back");
    back_node.set_language(snapshot.lang.clone());
    if !snapshot.navigation_state.can_go_back {
        back_node.set_disabled();
    } else {
        back_node.add_action(accesskit::Action::Focus);
        back_node.add_action(accesskit::Action::Click);
    }
    apply_node_bounds(
        &mut back_node,
        AccessKitBridge::BACK_BUTTON_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((AccessKitBridge::BACK_BUTTON_NODE_ID, back_node));

    let mut forward_node = accesskit::Node::new(accesskit::Role::Button);
    forward_node.set_label("Forward");
    forward_node.set_language(snapshot.lang.clone());
    if !snapshot.navigation_state.can_go_forward {
        forward_node.set_disabled();
    } else {
        forward_node.add_action(accesskit::Action::Focus);
        forward_node.add_action(accesskit::Action::Click);
    }
    apply_node_bounds(
        &mut forward_node,
        AccessKitBridge::FORWARD_BUTTON_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((AccessKitBridge::FORWARD_BUTTON_NODE_ID, forward_node));

    let mut reload_stop_node = accesskit::Node::new(accesskit::Role::Button);
    reload_stop_node.set_label(if snapshot.navigation_state.is_loading {
        "Stop loading"
    } else {
        "Reload page"
    });
    reload_stop_node.set_language(snapshot.lang.clone());
    reload_stop_node.add_action(accesskit::Action::Focus);
    reload_stop_node.add_action(accesskit::Action::Click);
    apply_node_bounds(
        &mut reload_stop_node,
        AccessKitBridge::RELOAD_STOP_BUTTON_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((
        AccessKitBridge::RELOAD_STOP_BUTTON_NODE_ID,
        reload_stop_node,
    ));

    let mut new_tab_node = accesskit::Node::new(accesskit::Role::Button);
    new_tab_node.set_label("New Tab");
    new_tab_node.set_language(snapshot.lang.clone());
    new_tab_node.add_action(accesskit::Action::Focus);
    new_tab_node.add_action(accesskit::Action::Click);
    apply_node_bounds(
        &mut new_tab_node,
        AccessKitBridge::NEW_TAB_BUTTON_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((AccessKitBridge::NEW_TAB_BUTTON_NODE_ID, new_tab_node));
}
