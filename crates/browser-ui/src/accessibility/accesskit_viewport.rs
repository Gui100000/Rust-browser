use std::collections::{BTreeMap, HashSet};

use browser_core::{default_ui_language, sanitize_display_text, validate_bcp47_tag};

use crate::layout::ResponsiveLayout;

use super::accesskit_bounds::apply_node_bounds;
use super::{
    AccessKitBridge, AccessibilitySnapshot, ViewportAccessibilityNode,
    ViewportAccessibilitySubtree, ViewportBounds, ViewportNodeRole, sanitize_finite,
};

/// Emits the primary web viewport host node (`WEB_VIEWPORT_NODE_ID`) and all mounted
/// viewport accessibility subtree nodes into `nodes`.
pub(super) fn push_viewport_nodes(
    snapshot: &AccessibilitySnapshot,
    layout: &ResponsiveLayout,
    chrome_bounds: Option<&BTreeMap<accesskit::NodeId, ViewportBounds>>,
    fallback_bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>,
    nodes: &mut Vec<(accesskit::NodeId, accesskit::Node)>,
) {
    let mut viewport_node = accesskit::Node::new(accesskit::Role::Document);
    viewport_node.add_action(accesskit::Action::Focus);

    let Some(subtree) = &snapshot.viewport_subtree else {
        viewport_node.set_label("Web content");
        viewport_node.set_language(snapshot.lang.clone());
        apply_node_bounds(
            &mut viewport_node,
            AccessKitBridge::WEB_VIEWPORT_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((AccessKitBridge::WEB_VIEWPORT_NODE_ID, viewport_node));
        return;
    };

    let clean_title = sanitize_display_text(&subtree.title, 512);
    if clean_title.is_empty() {
        viewport_node.set_label("Web content");
    } else {
        viewport_node.set_label(clean_title);
    }

    let snapshot_lang = if validate_bcp47_tag(&snapshot.lang) {
        snapshot.lang.clone()
    } else {
        default_ui_language()
    };
    let subtree_lang = if validate_bcp47_tag(subtree.lang.trim()) {
        subtree.lang.trim().to_owned()
    } else {
        snapshot_lang
    };
    viewport_node.set_language(subtree_lang.clone());

    let physical_chrome_active = chrome_bounds.is_some_and(|map| !map.is_empty());
    let physical_scale = if physical_chrome_active {
        let raw = snapshot
            .layout
            .map_or(subtree.scale_factor, |l| l.scale_metrics.scale_factor);
        sanitize_finite(raw).max(1.0)
    } else {
        1.0
    };
    let physical_viewport_origin =
        chrome_bounds.and_then(|map| map.get(&AccessKitBridge::WEB_VIEWPORT_NODE_ID).copied());

    if let Some(bounds) = physical_viewport_origin {
        viewport_node.set_bounds(bounds.to_accesskit_rect());
    } else if let Some(rect) = subtree.viewport_rect {
        let raw = ViewportBounds::from_layout_rect(rect);
        let resolved = if physical_chrome_active {
            ViewportBounds::new(
                raw.x * physical_scale,
                raw.y * physical_scale,
                raw.width * physical_scale,
                raw.height * physical_scale,
            )
        } else {
            raw
        };
        viewport_node.set_bounds(resolved.to_accesskit_rect());
    } else {
        apply_node_bounds(
            &mut viewport_node,
            AccessKitBridge::WEB_VIEWPORT_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
    }

    let mut attached_roots = Vec::new();
    let mut seen_roots = HashSet::new();
    for &root_id in &subtree.root_ids {
        let ak_root_id = AccessKitBridge::viewport_node_id(root_id);
        if subtree.nodes.contains_key(&root_id) && seen_roots.insert(ak_root_id) {
            attached_roots.push(ak_root_id);
        }
    }
    if !attached_roots.is_empty() {
        viewport_node.set_children(attached_roots);
    }
    nodes.push((AccessKitBridge::WEB_VIEWPORT_NODE_ID, viewport_node));

    let mut seen_viewport_ak_ids = HashSet::new();
    for (&node_id, vp_node) in &subtree.nodes {
        let ak_node_id = AccessKitBridge::viewport_node_id(node_id);
        if !seen_viewport_ak_ids.insert(ak_node_id) {
            continue;
        }
        let ak_node = build_viewport_child_node(
            node_id,
            ak_node_id,
            vp_node,
            subtree,
            &subtree_lang,
            layout,
            physical_chrome_active,
            physical_scale,
            physical_viewport_origin,
        );
        nodes.push((ak_node_id, ak_node));
    }
}

#[allow(clippy::too_many_arguments)]
fn build_viewport_child_node(
    node_id: u64,
    ak_node_id: accesskit::NodeId,
    vp_node: &ViewportAccessibilityNode,
    subtree: &ViewportAccessibilitySubtree,
    subtree_lang: &str,
    layout: &ResponsiveLayout,
    physical_chrome_active: bool,
    physical_scale: f32,
    physical_viewport_origin: Option<ViewportBounds>,
) -> accesskit::Node {
    let mut ak_node = accesskit::Node::new(vp_node.accesskit_role());
    let clean_name = sanitize_display_text(&vp_node.name, 512);
    if !clean_name.is_empty() {
        ak_node.set_label(clean_name);
    }
    if let Some(description) = vp_node
        .description
        .as_deref()
        .map(|raw| sanitize_display_text(raw, 1_024))
        .filter(|s| !s.is_empty())
    {
        ak_node.set_description(description);
    }
    if let Some(value_text) = vp_node
        .value_text
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ak_node.set_value(value_text.to_owned());
    } else if let Some(value) = &vp_node.value {
        ak_node.set_value(value.clone());
    }

    let node_lang = if validate_bcp47_tag(vp_node.lang.trim()) {
        vp_node.lang.trim().to_owned()
    } else {
        subtree_lang.to_owned()
    };
    ak_node.set_language(node_lang);

    let resolved_bounds = if physical_chrome_active {
        match (
            physical_viewport_origin,
            vp_node.viewport_bounds,
            vp_node.window_bounds,
        ) {
            (Some(vp_origin), Some(vb), _) => Some(ViewportBounds::new(
                vp_origin.x + vb.x * physical_scale,
                vp_origin.y + vb.y * physical_scale,
                vb.width * physical_scale,
                vb.height * physical_scale,
            )),
            (None, Some(vb), _) => Some(vb.to_physical_window_bounds(layout)),
            (_, None, Some(wb)) => Some(ViewportBounds::new(
                wb.x * physical_scale,
                wb.y * physical_scale,
                wb.width * physical_scale,
                wb.height * physical_scale,
            )),
            (_, None, None) => None,
        }
    } else {
        vp_node.window_bounds.or(vp_node.viewport_bounds)
    };
    if let Some(bounds) = resolved_bounds {
        ak_node.set_bounds(bounds.to_accesskit_rect());
    }

    if vp_node.disabled {
        ak_node.set_disabled();
    }
    if vp_node.hidden {
        ak_node.set_hidden();
    }
    if vp_node.read_only {
        ak_node.set_read_only();
    }
    if vp_node.modal {
        ak_node.set_modal();
    }
    if vp_node.live_atomic {
        ak_node.set_live_atomic();
    }
    if vp_node.can_receive_focus() {
        ak_node.add_action(accesskit::Action::Focus);
    }
    if vp_node.role.is_interactive() && !vp_node.disabled && !vp_node.hidden {
        ak_node.add_action(accesskit::Action::Click);
    }
    if !vp_node.hidden {
        ak_node.add_action(accesskit::Action::ScrollIntoView);
    }
    if matches!(
        vp_node.role,
        ViewportNodeRole::TextBox | ViewportNodeRole::Slider | ViewportNodeRole::SpinButton
    ) && !vp_node.disabled
        && !vp_node.hidden
        && !vp_node.read_only
    {
        ak_node.add_action(accesskit::Action::SetValue);
    }
    if let Some(toggled) = vp_node.accesskit_toggled() {
        ak_node.set_toggled(toggled);
    }
    if vp_node.required {
        ak_node.set_required();
    }
    if let Some(expanded) = vp_node.expanded {
        ak_node.set_expanded(expanded);
    }
    if let Some(selected) = vp_node.selected {
        ak_node.set_selected(selected);
    }
    if let Some(level) = vp_node.level {
        ak_node.set_level(level);
    }
    if let Some(live) = vp_node.live {
        ak_node.set_live(AccessKitBridge::map_live(live));
    }
    if let Some(current) = vp_node.accesskit_aria_current() {
        ak_node.set_aria_current(current);
    }
    if let Some(invalid) = vp_node.accesskit_invalid() {
        ak_node.set_invalid(invalid);
    }
    if let Some(popup) = vp_node.accesskit_has_popup() {
        ak_node.set_has_popup(popup);
    }
    if let Some(min_val) = vp_node.value_min.filter(|v| v.is_finite()) {
        ak_node.set_min_numeric_value(min_val);
    }
    if let Some(max_val) = vp_node.value_max.filter(|v| v.is_finite()) {
        ak_node.set_max_numeric_value(max_val);
    }
    if matches!(
        vp_node.role,
        ViewportNodeRole::Slider
            | ViewportNodeRole::SpinButton
            | ViewportNodeRole::ProgressBar
            | ViewportNodeRole::Meter
    ) && let Some(num_val) = vp_node
        .value
        .as_deref()
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
    {
        ak_node.set_numeric_value(num_val);
    }
    if let Some(pos) = vp_node.pos_in_set.filter(|&p| p >= 1) {
        ak_node.set_position_in_set(pos.saturating_sub(1));
    }
    if let Some(size) = vp_node.set_size.filter(|&s| s >= 1) {
        ak_node.set_size_of_set(size);
    }
    if let Some(active_id) = vp_node
        .active_descendant
        .filter(|id| subtree.nodes.contains_key(id))
    {
        ak_node.set_active_descendant(AccessKitBridge::viewport_node_id(active_id));
    }
    let controls = resolve_viewport_relation_ids(&vp_node.controls, subtree);
    if !controls.is_empty() {
        ak_node.set_controls(controls);
    }
    let owns = resolve_viewport_relation_ids(&vp_node.owns, subtree);
    if !owns.is_empty() {
        ak_node.set_owns(owns);
    }

    let mut seen_children = HashSet::new();
    let child_ids: Vec<accesskit::NodeId> = vp_node
        .children
        .iter()
        .copied()
        .filter_map(|cid| {
            let child_ak_id = AccessKitBridge::viewport_node_id(cid);
            if cid != node_id
                && child_ak_id != ak_node_id
                && subtree.nodes.contains_key(&cid)
                && seen_children.insert(child_ak_id)
            {
                Some(child_ak_id)
            } else {
                None
            }
        })
        .collect();
    if !child_ids.is_empty() {
        ak_node.set_children(child_ids);
    }

    ak_node
}

fn resolve_viewport_relation_ids(
    ids: &[u64],
    subtree: &ViewportAccessibilitySubtree,
) -> Vec<accesskit::NodeId> {
    let mut seen = HashSet::new();
    ids.iter()
        .copied()
        .filter(|id| subtree.nodes.contains_key(id))
        .map(AccessKitBridge::viewport_node_id)
        .filter(|ak_id| seen.insert(*ak_id))
        .collect()
}
