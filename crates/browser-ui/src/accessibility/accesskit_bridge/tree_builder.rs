//! Top-level [`accesskit::TreeUpdate`] assembly for [`AccessKitBridge`].

use std::collections::BTreeMap;

use super::super::accesskit_bounds::{
    compute_fallback_chrome_bounds, effective_layout, push_auxiliary_panel_nodes,
    resolve_focus_node_id,
};
use super::super::accesskit_viewport::push_viewport_nodes;
use super::super::{AccessibilitySnapshot, ViewportBounds};
use super::{AccessKitBridge, chrome_nodes, overlays};

impl AccessKitBridge {
    /// Converts an [`AccessibilitySnapshot`] into a deterministic [`accesskit::TreeUpdate`].
    ///
    /// Every emitted node has a stable [`accesskit::NodeId`], accurate [`accesskit::Role`],
    /// BCP 47 `language` metadata, bounding box (falling back to [`crate::ResponsiveLayout`]
    /// rectangles), supported [`accesskit::Action`] flags, and valid parent-child linkage rooted
    /// at [`Self::ROOT_NODE_ID`]. The returned `focus` target is guaranteed to reference a node
    /// present in `nodes`.
    #[must_use]
    pub fn build_tree_update(snapshot: &AccessibilitySnapshot) -> accesskit::TreeUpdate {
        Self::build_tree_update_with_bounds(snapshot, None)
    }

    /// Converts an [`AccessibilitySnapshot`] into a deterministic [`accesskit::TreeUpdate`],
    /// applying optional live desktop `chrome_bounds` overrides with [`crate::ResponsiveLayout`]
    /// rectangles as the headless fallback.
    #[must_use]
    pub fn build_tree_update_with_bounds(
        snapshot: &AccessibilitySnapshot,
        chrome_bounds: Option<&BTreeMap<accesskit::NodeId, ViewportBounds>>,
    ) -> accesskit::TreeUpdate {
        let mut nodes = Vec::new();
        let layout = effective_layout(snapshot);
        let fallback_bounds = compute_fallback_chrome_bounds(snapshot, &layout);

        // 1. Root chrome window node.
        chrome_nodes::push_root_window_node(snapshot, chrome_bounds, &fallback_bounds, &mut nodes);

        // 2. URL / address bar node.
        chrome_nodes::push_url_bar_node(snapshot, chrome_bounds, &fallback_bounds, &mut nodes);

        // 3. Tab tree container and hierarchical tab items.
        let known_tab_ids = chrome_nodes::push_tab_tree_nodes(
            snapshot,
            chrome_bounds,
            &fallback_bounds,
            &mut nodes,
        );

        // 4..=6. Human <-> AI handoff switch, emergency stop, and settings panel landmarks.
        chrome_nodes::push_handoff_and_settings_nodes(
            snapshot,
            chrome_bounds,
            &fallback_bounds,
            &mut nodes,
        );

        // 7. Primary web content viewport landmark and mounted viewport accessibility subtree.
        push_viewport_nodes(
            snapshot,
            &layout,
            chrome_bounds,
            &fallback_bounds,
            &mut nodes,
        );

        // 8. Live-region status/alert announcement node.
        chrome_nodes::push_live_announcement_node(
            snapshot,
            chrome_bounds,
            &fallback_bounds,
            &mut nodes,
        );

        // 9. Optional modal safety confirmation dialog, bidirectional message nodes, and action buttons.
        overlays::push_safety_prompt_nodes(snapshot, chrome_bounds, &fallback_bounds, &mut nodes);

        // 10. Core browsing navigation controls (Back, Forward, Reload/Stop, New Tab).
        chrome_nodes::push_navigation_nodes(snapshot, chrome_bounds, &fallback_bounds, &mut nodes);

        // 11. Active browsing drawer or inspector panel landmark.
        overlays::push_active_drawer_nodes(snapshot, chrome_bounds, &fallback_bounds, &mut nodes);

        // 12. Dual/Secondary Per-Tab Context panel landmark & un-bypassable sandbox badge.
        overlays::push_tab_context_panel_nodes(
            snapshot,
            chrome_bounds,
            &fallback_bounds,
            &mut nodes,
        );

        // 13..=15. Translation Override, Media Editor, and Metadata Inspector auxiliary regions.
        push_auxiliary_panel_nodes(snapshot, chrome_bounds, &fallback_bounds, &mut nodes);

        let focus = resolve_focus_node_id(snapshot, &known_tab_ids);

        let mut tree_info = accesskit::TreeInfo::new(Self::ROOT_NODE_ID);
        tree_info.toolkit_name = Some("browser-ui".to_owned());
        tree_info.toolkit_version = Some(env!("CARGO_PKG_VERSION").to_owned());

        accesskit::TreeUpdate {
            nodes,
            tree: Some(tree_info),
            tree_id: accesskit::TreeId::ROOT,
            focus,
        }
    }
}
