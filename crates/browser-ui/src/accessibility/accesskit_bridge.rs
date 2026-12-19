use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

use browser_core::{TabId, default_ui_language, sanitize_display_text, validate_bcp47_tag};

use crate::browsing::BrowserDrawerKind;

use super::accesskit_bounds::{
    apply_node_bounds, compute_fallback_chrome_bounds, effective_layout,
};
use super::node_ids;
use super::{
    AccessibilityBridge, AccessibilitySnapshot, AccessibleRole, LivePoliteness,
    VIEWPORT_NODE_ID_BASE, ViewportBounds, ViewportNodeRole,
};

/// Thread-safe, cloneable [`AccessibilityBridge`] that converts every published
/// [`AccessibilitySnapshot`] into a deterministic [`accesskit::TreeUpdate`].
///
/// Cloning an [`AccessKitBridge`] shares the same underlying update buffer so callers can
/// retain an inspection or forwarding handle after installing a boxed clone into
/// [`crate::HeadlessUiShell::set_accessibility_bridge`].
///
/// This type is compiled only when the opt-in `accesskit` Cargo feature is enabled, keeping
/// minimal/headless/mobile builds free of accessibility-tree dependencies.
#[derive(Debug, Default, Clone)]
pub struct AccessKitBridge {
    updates: Arc<Mutex<Vec<accesskit::TreeUpdate>>>,
    chrome_bounds: Arc<Mutex<BTreeMap<accesskit::NodeId, ViewportBounds>>>,
}

impl AccessKitBridge {
    /// Deterministic [`accesskit::NodeId`] for the root browser window node.
    pub const ROOT_NODE_ID: accesskit::NodeId = accesskit::NodeId(1);
    /// Deterministic [`accesskit::NodeId`] for the address / URL bar node.
    pub const URL_BAR_NODE_ID: accesskit::NodeId = accesskit::NodeId(2);
    /// Deterministic [`accesskit::NodeId`] for the open-tabs tree container node.
    pub const TAB_TREE_NODE_ID: accesskit::NodeId = accesskit::NodeId(3);
    /// Deterministic [`accesskit::NodeId`] for the Human <-> AI handoff switch control.
    pub const HANDOFF_SWITCH_NODE_ID: accesskit::NodeId = accesskit::NodeId(4);
    /// Deterministic [`accesskit::NodeId`] for the Emergency Stop action button.
    pub const EMERGENCY_STOP_NODE_ID: accesskit::NodeId = accesskit::NodeId(5);
    /// Deterministic [`accesskit::NodeId`] for the granular settings panel landmark.
    pub const SETTINGS_PANEL_NODE_ID: accesskit::NodeId = accesskit::NodeId(6);
    /// Deterministic [`accesskit::NodeId`] for the primary web content viewport landmark.
    pub const WEB_VIEWPORT_NODE_ID: accesskit::NodeId = accesskit::NodeId(7);
    /// Deterministic [`accesskit::NodeId`] for the live-region status/alert announcement node.
    pub const LIVE_ANNOUNCEMENT_NODE_ID: accesskit::NodeId = accesskit::NodeId(8);
    /// Deterministic [`accesskit::NodeId`] for an active modal safety prompt dialog.
    pub const SAFETY_PROMPT_NODE_ID: accesskit::NodeId = accesskit::NodeId(9);
    /// Deterministic [`accesskit::NodeId`] for the Navigate Back button.
    pub const BACK_BUTTON_NODE_ID: accesskit::NodeId = accesskit::NodeId(10);
    /// Deterministic [`accesskit::NodeId`] for the Navigate Forward button.
    pub const FORWARD_BUTTON_NODE_ID: accesskit::NodeId = accesskit::NodeId(11);
    /// Deterministic [`accesskit::NodeId`] for the Reload / Stop button.
    pub const RELOAD_STOP_BUTTON_NODE_ID: accesskit::NodeId = accesskit::NodeId(12);
    /// Deterministic [`accesskit::NodeId`] for the New Tab button.
    pub const NEW_TAB_BUTTON_NODE_ID: accesskit::NodeId = accesskit::NodeId(13);
    /// Deterministic [`accesskit::NodeId`] for the Bookmarks drawer landmark.
    pub const BOOKMARKS_DRAWER_NODE_ID: accesskit::NodeId = accesskit::NodeId(14);
    /// Deterministic [`accesskit::NodeId`] for the History drawer landmark.
    pub const HISTORY_DRAWER_NODE_ID: accesskit::NodeId = accesskit::NodeId(15);
    /// Deterministic [`accesskit::NodeId`] for the Downloads drawer landmark.
    pub const DOWNLOADS_DRAWER_NODE_ID: accesskit::NodeId = accesskit::NodeId(16);
    /// Deterministic [`accesskit::NodeId`] for the Live AI Inspector panel landmark.
    pub const AI_INSPECTOR_PANEL_NODE_ID: accesskit::NodeId = accesskit::NodeId(17);
    /// Deterministic [`accesskit::NodeId`] for the Segmented Action Log panel landmark.
    pub const ACTION_LOG_PANEL_NODE_ID: accesskit::NodeId = accesskit::NodeId(18);
    /// Deterministic [`accesskit::NodeId`] for the Dual/Secondary Tab Context panel landmark.
    pub const TAB_CONTEXT_PANEL_NODE_ID: accesskit::NodeId = accesskit::NodeId(19);
    /// Deterministic [`accesskit::NodeId`] for the optional Agent -> Human message inside a safety prompt.
    pub const SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID: accesskit::NodeId = accesskit::NodeId(20);
    /// Deterministic [`accesskit::NodeId`] for the editable Human -> Agent message input inside a safety prompt.
    pub const SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID: accesskit::NodeId = accesskit::NodeId(21);
    /// Deterministic [`accesskit::NodeId`] for the active tab's context mode badge inside the Tab Context panel.
    pub const TAB_CONTEXT_MODE_BADGE_NODE_ID: accesskit::NodeId = accesskit::NodeId(22);
    /// Deterministic [`accesskit::NodeId`] for the un-bypassable Terminal Sandbox & HITL Gate status badge.
    pub const TAB_CONTEXT_SANDBOX_BADGE_NODE_ID: accesskit::NodeId = accesskit::NodeId(23);
    /// Deterministic [`accesskit::NodeId`] for the Agent Translation Override controls region.
    pub const TRANSLATION_OVERRIDE_SECTION_NODE_ID: accesskit::NodeId = accesskit::NodeId(24);
    /// Deterministic [`accesskit::NodeId`] for the active Agent Translation Override mode status badge.
    pub const TRANSLATION_OVERRIDE_MODE_NODE_ID: accesskit::NodeId = accesskit::NodeId(25);
    /// Deterministic [`accesskit::NodeId`] for the custom BCP-47 language input field.
    pub const TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID: accesskit::NodeId =
        accesskit::NodeId(26);
    /// Deterministic [`accesskit::NodeId`] for the Multi-Agent Text Chat Controls policy summary badge.
    pub const MULTI_AGENT_CHAT_POLICY_NODE_ID: accesskit::NodeId = accesskit::NodeId(27);
    /// Deterministic [`accesskit::NodeId`] for the permanently banned chat participants status node.
    pub const MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID: accesskit::NodeId = accesskit::NodeId(28);
    /// Deterministic [`accesskit::NodeId`] for the Post-Capture Media Editor controls region.
    pub const MEDIA_EDITOR_SECTION_NODE_ID: accesskit::NodeId = accesskit::NodeId(29);
    /// Deterministic [`accesskit::NodeId`] for the Post-Capture Media Editor status/validation node.
    pub const MEDIA_EDITOR_STATUS_NODE_ID: accesskit::NodeId = accesskit::NodeId(30);
    /// Deterministic [`accesskit::NodeId`] for the Universal File Metadata Inspector region.
    pub const METADATA_INSPECTOR_SECTION_NODE_ID: accesskit::NodeId = accesskit::NodeId(31);
    /// Deterministic [`accesskit::NodeId`] for the File Metadata Inspector status/spoofing alert node.
    pub const METADATA_INSPECTOR_STATUS_NODE_ID: accesskit::NodeId = accesskit::NodeId(32);

    /// Base offset for modal safety prompt action button node IDs.
    const SAFETY_PROMPT_ACTION_BASE: u64 = node_ids::SAFETY_PROMPT_ACTION_BASE;
    /// Base offset for per-tab [`accesskit::Role::TreeItem`] node IDs.
    const TAB_NODE_BASE: u64 = node_ids::TAB_NODE_BASE;
    /// Base offset partitioning mounted web viewport nodes into a namespace completely disjoint
    /// from chrome landmarks, modal actions, and tree-tab nodes.
    pub const VIEWPORT_NODE_ID_BASE: u64 = VIEWPORT_NODE_ID_BASE;

    /// Creates an empty [`AccessKitBridge`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the live desktop chrome bounds overlay (scaled by `pixels_per_point`) used by
    /// subsequent [`AccessibilityBridge::publish`] calls, returning `true` if the overlay changed.
    pub fn set_chrome_bounds(&self, bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>) -> bool {
        let mut guard = self
            .chrome_bounds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard == *bounds {
            return false;
        }
        guard.clone_from(bounds);
        true
    }

    /// Clears any cached live desktop chrome bounds overlay so subsequent updates fall back to
    /// [`crate::ResponsiveLayout`] rectangles.
    pub fn clear_chrome_bounds(&self) {
        self.chrome_bounds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Builds an [`accesskit::TreeUpdate`] from `snapshot` using any live chrome bounds overlay
    /// currently stored on this bridge (falling back to [`crate::ResponsiveLayout`] rectangles).
    #[must_use]
    pub fn build_tree_update_for_bridge(
        &self,
        snapshot: &AccessibilitySnapshot,
    ) -> accesskit::TreeUpdate {
        let guard = self
            .chrome_bounds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let overlay = (!guard.is_empty()).then_some(&*guard);
        Self::build_tree_update_with_bounds(snapshot, overlay)
    }

    /// Returns the deterministic [`accesskit::NodeId`] assigned to a tab with `tab_id`.
    #[must_use]
    pub const fn tab_node_id(tab_id: TabId) -> accesskit::NodeId {
        accesskit::NodeId(Self::TAB_NODE_BASE.saturating_add(tab_id.0))
    }

    /// Returns the deterministic [`accesskit::NodeId`] assigned to the `index`-th action button
    /// inside an active [`crate::SafetyPromptModel`].
    #[must_use]
    pub const fn safety_prompt_action_node_id(index: usize) -> accesskit::NodeId {
        accesskit::NodeId(Self::SAFETY_PROMPT_ACTION_BASE.saturating_add(index as u64))
    }

    /// Maps an engine-local viewport node identifier into the disjoint viewport [`accesskit::NodeId`]
    /// namespace so viewport nodes can never collide with chrome or tab node IDs.
    #[must_use]
    pub const fn viewport_node_id(node_id: u64) -> accesskit::NodeId {
        accesskit::NodeId(Self::VIEWPORT_NODE_ID_BASE.saturating_add(node_id))
    }

    /// Returns `true` if `id` belongs to the disjoint viewport [`accesskit::NodeId`] namespace.
    #[must_use]
    pub const fn is_viewport_node_id(id: accesskit::NodeId) -> bool {
        id.0 >= Self::VIEWPORT_NODE_ID_BASE
    }

    /// Extracts the engine-local viewport `u64` identifier from a namespaced [`accesskit::NodeId`],
    /// returning `None` for chrome, safety-prompt, and tab node IDs.
    #[must_use]
    pub const fn extract_viewport_node_id(id: accesskit::NodeId) -> Option<u64> {
        if id.0 >= Self::VIEWPORT_NODE_ID_BASE {
            Some(id.0 - Self::VIEWPORT_NODE_ID_BASE)
        } else {
            None
        }
    }

    /// Maps a toolkit-agnostic [`AccessibleRole`] to its corresponding [`accesskit::Role`].
    #[must_use]
    pub const fn map_role(role: AccessibleRole) -> accesskit::Role {
        match role {
            AccessibleRole::Tree => accesskit::Role::Tree,
            AccessibleRole::TreeItem => accesskit::Role::TreeItem,
            AccessibleRole::TextInput => accesskit::Role::TextInput,
            AccessibleRole::Status => accesskit::Role::Status,
            AccessibleRole::Alert => accesskit::Role::Alert,
            AccessibleRole::AlertDialog => accesskit::Role::AlertDialog,
            AccessibleRole::Button => accesskit::Role::Button,
        }
    }

    /// Maps a toolkit-agnostic [`LivePoliteness`] to its corresponding [`accesskit::Live`].
    #[must_use]
    pub const fn map_live(politeness: LivePoliteness) -> accesskit::Live {
        match politeness {
            LivePoliteness::Polite => accesskit::Live::Polite,
            LivePoliteness::Assertive => accesskit::Live::Assertive,
        }
    }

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
        let mut root_children = vec![
            Self::BACK_BUTTON_NODE_ID,
            Self::FORWARD_BUTTON_NODE_ID,
            Self::RELOAD_STOP_BUTTON_NODE_ID,
            Self::URL_BAR_NODE_ID,
            Self::NEW_TAB_BUTTON_NODE_ID,
            Self::TAB_TREE_NODE_ID,
            Self::HANDOFF_SWITCH_NODE_ID,
            Self::EMERGENCY_STOP_NODE_ID,
            Self::SETTINGS_PANEL_NODE_ID,
            Self::WEB_VIEWPORT_NODE_ID,
            Self::LIVE_ANNOUNCEMENT_NODE_ID,
        ];
        if let Some(drawer) = snapshot.active_drawer {
            root_children.push(Self::drawer_node_id(drawer));
        }
        if snapshot
            .tab_context
            .as_ref()
            .is_some_and(|ctx| ctx.panel_open)
        {
            root_children.push(Self::TAB_CONTEXT_PANEL_NODE_ID);
        }
        if snapshot.translation_override.is_some() {
            root_children.push(Self::TRANSLATION_OVERRIDE_SECTION_NODE_ID);
        }
        if snapshot.media_editor.is_some() {
            root_children.push(Self::MEDIA_EDITOR_SECTION_NODE_ID);
        }
        if snapshot.metadata_inspector.is_some() {
            root_children.push(Self::METADATA_INSPECTOR_SECTION_NODE_ID);
        }
        if snapshot.safety_prompt.is_some() {
            root_children.push(Self::SAFETY_PROMPT_NODE_ID);
        }

        let mut root_node = accesskit::Node::new(accesskit::Role::Window);
        root_node.set_label("Rust Browser");
        root_node.set_language(snapshot.lang.clone());
        root_node.set_children(root_children);
        apply_node_bounds(
            &mut root_node,
            Self::ROOT_NODE_ID,
            chrome_bounds,
            &fallback_bounds,
        );
        nodes.push((Self::ROOT_NODE_ID, root_node));

        // 2. URL / address bar node.
        let mut url_bar_node = accesskit::Node::new(Self::map_role(snapshot.url_bar.role));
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
            Self::URL_BAR_NODE_ID,
            chrome_bounds,
            &fallback_bounds,
        );
        nodes.push((Self::URL_BAR_NODE_ID, url_bar_node));

        // 3. Tab tree container and hierarchical tab items.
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
                .push(Self::tab_node_id(tab.tab_id));
        }

        let mut tab_tree_node = accesskit::Node::new(Self::map_role(snapshot.tab_tree.role));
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
            tab_tree_node.set_active_descendant(Self::tab_node_id(active_id));
        }
        apply_node_bounds(
            &mut tab_tree_node,
            Self::TAB_TREE_NODE_ID,
            chrome_bounds,
            &fallback_bounds,
        );
        nodes.push((Self::TAB_TREE_NODE_ID, tab_tree_node));

        for tab in &snapshot.tab_tree.nodes {
            let tab_ak_id = Self::tab_node_id(tab.tab_id);
            let mut item_node = accesskit::Node::new(Self::map_role(tab.role));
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
            apply_node_bounds(&mut item_node, tab_ak_id, chrome_bounds, &fallback_bounds);
            nodes.push((tab_ak_id, item_node));
        }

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
            Self::HANDOFF_SWITCH_NODE_ID,
            chrome_bounds,
            &fallback_bounds,
        );
        nodes.push((Self::HANDOFF_SWITCH_NODE_ID, handoff_node));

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
            Self::EMERGENCY_STOP_NODE_ID,
            chrome_bounds,
            &fallback_bounds,
        );
        nodes.push((Self::EMERGENCY_STOP_NODE_ID, emergency_stop_node));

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
            Self::SETTINGS_PANEL_NODE_ID,
            chrome_bounds,
            &fallback_bounds,
        );
        nodes.push((Self::SETTINGS_PANEL_NODE_ID, settings_node));

        // 7. Primary web content viewport landmark and mounted viewport accessibility subtree.
        let mut viewport_node = accesskit::Node::new(accesskit::Role::Document);
        viewport_node.add_action(accesskit::Action::Focus);
        if let Some(subtree) = &snapshot.viewport_subtree {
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
                super::sanitize_finite(raw).max(1.0)
            } else {
                1.0
            };
            let physical_viewport_origin =
                chrome_bounds.and_then(|map| map.get(&Self::WEB_VIEWPORT_NODE_ID).copied());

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
                    Self::WEB_VIEWPORT_NODE_ID,
                    chrome_bounds,
                    &fallback_bounds,
                );
            }

            let mut attached_roots = Vec::new();
            let mut seen_roots = HashSet::new();
            for &root_id in &subtree.root_ids {
                let ak_root_id = Self::viewport_node_id(root_id);
                if subtree.nodes.contains_key(&root_id) && seen_roots.insert(ak_root_id) {
                    attached_roots.push(ak_root_id);
                }
            }
            if !attached_roots.is_empty() {
                viewport_node.set_children(attached_roots);
            }
            nodes.push((Self::WEB_VIEWPORT_NODE_ID, viewport_node));

            let mut seen_viewport_ak_ids = HashSet::new();
            for (&node_id, vp_node) in &subtree.nodes {
                let ak_node_id = Self::viewport_node_id(node_id);
                if !seen_viewport_ak_ids.insert(ak_node_id) {
                    continue;
                }
                let mut ak_node = accesskit::Node::new(vp_node.role.to_accesskit_role());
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
                if let Some(value) = &vp_node.value {
                    ak_node.set_value(value.clone());
                }
                let node_lang = if validate_bcp47_tag(vp_node.lang.trim()) {
                    vp_node.lang.trim().to_owned()
                } else {
                    subtree_lang.clone()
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
                        (None, Some(vb), _) => Some(vb.to_physical_window_bounds(&layout)),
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
                if vp_node.can_receive_focus() {
                    ak_node.add_action(accesskit::Action::Focus);
                }
                if vp_node.role.is_interactive() && !vp_node.disabled && !vp_node.hidden {
                    ak_node.add_action(accesskit::Action::Click);
                }
                if !vp_node.hidden {
                    ak_node.add_action(accesskit::Action::ScrollIntoView);
                }
                if vp_node.role == ViewportNodeRole::TextBox && !vp_node.disabled && !vp_node.hidden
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
                    ak_node.set_live(Self::map_live(live));
                }
                if let Some(current) = vp_node.accesskit_aria_current() {
                    ak_node.set_aria_current(current);
                }
                if let Some(invalid) = vp_node.accesskit_invalid() {
                    ak_node.set_invalid(invalid);
                }

                let mut seen_children = HashSet::new();
                let child_ids: Vec<accesskit::NodeId> = vp_node
                    .children
                    .iter()
                    .copied()
                    .filter_map(|cid| {
                        let child_ak_id = Self::viewport_node_id(cid);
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

                nodes.push((ak_node_id, ak_node));
            }
        } else {
            viewport_node.set_label("Web content");
            viewport_node.set_language(snapshot.lang.clone());
            apply_node_bounds(
                &mut viewport_node,
                Self::WEB_VIEWPORT_NODE_ID,
                chrome_bounds,
                &fallback_bounds,
            );
            nodes.push((Self::WEB_VIEWPORT_NODE_ID, viewport_node));
        }

        // 8. Live-region status/alert announcement node.
        let mut live_node = accesskit::Node::new(Self::map_role(snapshot.latest_announcement.role));
        live_node.set_label(snapshot.latest_announcement.message.clone());
        live_node.set_live(Self::map_live(snapshot.latest_announcement.politeness));
        live_node.set_live_atomic();
        live_node.set_language(snapshot.latest_announcement.lang.clone());
        apply_node_bounds(
            &mut live_node,
            Self::LIVE_ANNOUNCEMENT_NODE_ID,
            chrome_bounds,
            &fallback_bounds,
        );
        nodes.push((Self::LIVE_ANNOUNCEMENT_NODE_ID, live_node));

        // 9. Optional modal safety confirmation dialog, bidirectional message nodes, and action buttons.
        if let Some(prompt) = &snapshot.safety_prompt {
            let mut dialog_children = Vec::with_capacity(prompt.actions.len() + 2);
            if let Some(agent_msg) = &prompt.agent_message {
                let mut agent_msg_node = accesskit::Node::new(accesskit::Role::Label);
                agent_msg_node.set_label("Message from AI Agent");
                agent_msg_node.set_value(agent_msg.clone());
                agent_msg_node.set_language(prompt.lang.clone());
                apply_node_bounds(
                    &mut agent_msg_node,
                    Self::SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID,
                    chrome_bounds,
                    &fallback_bounds,
                );
                nodes.push((Self::SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID, agent_msg_node));
                dialog_children.push(Self::SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID);
            }

            let show_human_message_input = prompt.pre_auth_details.is_some()
                || prompt.agent_message.is_some()
                || !prompt.human_message_draft.is_empty();
            if show_human_message_input {
                let mut human_msg_node = accesskit::Node::new(accesskit::Role::MultilineTextInput);
                human_msg_node.set_label("Optional message to AI Agent (max 1000 chars)");
                human_msg_node.set_value(prompt.human_message_draft.clone());
                human_msg_node.set_description(prompt.human_message_counter_label());
                human_msg_node.set_language(prompt.lang.clone());
                human_msg_node.add_action(accesskit::Action::Focus);
                human_msg_node.add_action(accesskit::Action::Click);
                human_msg_node.add_action(accesskit::Action::SetValue);
                apply_node_bounds(
                    &mut human_msg_node,
                    Self::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID,
                    chrome_bounds,
                    &fallback_bounds,
                );
                nodes.push((Self::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID, human_msg_node));
                dialog_children.push(Self::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID);
            }

            for (index, action) in prompt.actions.iter().enumerate() {
                let action_id = Self::safety_prompt_action_node_id(index);
                dialog_children.push(action_id);
                let mut action_node = accesskit::Node::new(Self::map_role(action.role));
                action_node.set_label(action.label.clone());
                action_node.set_language(prompt.lang.clone());
                action_node.add_action(accesskit::Action::Focus);
                action_node.add_action(accesskit::Action::Click);
                if action.is_default_safe {
                    action_node.set_description("Default safe action");
                }
                apply_node_bounds(&mut action_node, action_id, chrome_bounds, &fallback_bounds);
                nodes.push((action_id, action_node));
            }

            let mut dialog_node = accesskit::Node::new(Self::map_role(prompt.role));
            dialog_node.set_modal();
            dialog_node.set_label(prompt.title.clone());
            dialog_node.add_action(accesskit::Action::Focus);
            let mut desc = format!("{} {}", prompt.description, prompt.provenance_or_reason);
            if let Some(agent_msg) = &prompt.agent_message {
                desc.push_str(" Agent message: ");
                desc.push_str(agent_msg);
            }
            dialog_node.set_description(desc);
            dialog_node.set_language(prompt.lang.clone());
            dialog_node.set_children(dialog_children);
            apply_node_bounds(
                &mut dialog_node,
                Self::SAFETY_PROMPT_NODE_ID,
                chrome_bounds,
                &fallback_bounds,
            );
            nodes.push((Self::SAFETY_PROMPT_NODE_ID, dialog_node));
        }

        // 10. Core browsing navigation controls (Back, Forward, Reload/Stop, New Tab).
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
            Self::BACK_BUTTON_NODE_ID,
            chrome_bounds,
            &fallback_bounds,
        );
        nodes.push((Self::BACK_BUTTON_NODE_ID, back_node));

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
            Self::FORWARD_BUTTON_NODE_ID,
            chrome_bounds,
            &fallback_bounds,
        );
        nodes.push((Self::FORWARD_BUTTON_NODE_ID, forward_node));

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
            Self::RELOAD_STOP_BUTTON_NODE_ID,
            chrome_bounds,
            &fallback_bounds,
        );
        nodes.push((Self::RELOAD_STOP_BUTTON_NODE_ID, reload_stop_node));

        let mut new_tab_node = accesskit::Node::new(accesskit::Role::Button);
        new_tab_node.set_label("New Tab");
        new_tab_node.set_language(snapshot.lang.clone());
        new_tab_node.add_action(accesskit::Action::Focus);
        new_tab_node.add_action(accesskit::Action::Click);
        apply_node_bounds(
            &mut new_tab_node,
            Self::NEW_TAB_BUTTON_NODE_ID,
            chrome_bounds,
            &fallback_bounds,
        );
        nodes.push((Self::NEW_TAB_BUTTON_NODE_ID, new_tab_node));

        // 11. Active browsing drawer or inspector panel landmark.
        if let Some(drawer) = snapshot.active_drawer {
            let drawer_id = Self::drawer_node_id(drawer);
            let mut drawer_node = accesskit::Node::new(accesskit::Role::Region);
            drawer_node.set_label(drawer.accessible_name());
            drawer_node.set_language(snapshot.lang.clone());
            drawer_node.add_action(accesskit::Action::Focus);
            if drawer == BrowserDrawerKind::AiInspector
                && let Some(chat) = &snapshot.multi_agent_chat
            {
                let mut policy_node = accesskit::Node::new(accesskit::Role::Status);
                policy_node.set_label("Multi-Agent Text Chat Policy");
                policy_node.set_value(chat.policy_summary.clone());
                policy_node.set_language(snapshot.lang.clone());
                apply_node_bounds(
                    &mut policy_node,
                    Self::MULTI_AGENT_CHAT_POLICY_NODE_ID,
                    chrome_bounds,
                    &fallback_bounds,
                );
                nodes.push((Self::MULTI_AGENT_CHAT_POLICY_NODE_ID, policy_node));

                let mut banned_node = accesskit::Node::new(accesskit::Role::Status);
                banned_node.set_label("Permanently Banned Chat Participants");
                let banned_value = if chat.banned_participant_ids.is_empty() {
                    "None".to_owned()
                } else {
                    chat.banned_participant_ids.join(", ")
                };
                banned_node.set_value(banned_value);
                if !chat.silenced_participant_ids.is_empty() {
                    banned_node.set_description(format!(
                        "Silenced participants: {}",
                        chat.silenced_participant_ids.join(", ")
                    ));
                }
                banned_node.set_language(snapshot.lang.clone());
                apply_node_bounds(
                    &mut banned_node,
                    Self::MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID,
                    chrome_bounds,
                    &fallback_bounds,
                );
                nodes.push((Self::MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID, banned_node));

                drawer_node.set_children(vec![
                    Self::MULTI_AGENT_CHAT_POLICY_NODE_ID,
                    Self::MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID,
                ]);
            }
            apply_node_bounds(&mut drawer_node, drawer_id, chrome_bounds, &fallback_bounds);
            nodes.push((drawer_id, drawer_node));
        }

        // 12. Dual/Secondary Per-Tab Context panel landmark & un-bypassable sandbox badge.
        if let Some(ctx) = snapshot.tab_context.as_ref().filter(|c| c.panel_open) {
            let mut mode_badge = accesskit::Node::new(accesskit::Role::Status);
            mode_badge.set_label("Tab Context Isolation Mode");
            mode_badge.set_value(ctx.mode_badge.clone());
            mode_badge.set_language(snapshot.lang.clone());
            apply_node_bounds(
                &mut mode_badge,
                Self::TAB_CONTEXT_MODE_BADGE_NODE_ID,
                chrome_bounds,
                &fallback_bounds,
            );
            nodes.push((Self::TAB_CONTEXT_MODE_BADGE_NODE_ID, mode_badge));

            let mut sandbox_badge = accesskit::Node::new(accesskit::Role::Status);
            sandbox_badge.set_label("Terminal Security Boundary");
            sandbox_badge.set_value(ctx.sandbox_invariant_badge.clone());
            sandbox_badge.set_language(snapshot.lang.clone());
            apply_node_bounds(
                &mut sandbox_badge,
                Self::TAB_CONTEXT_SANDBOX_BADGE_NODE_ID,
                chrome_bounds,
                &fallback_bounds,
            );
            nodes.push((Self::TAB_CONTEXT_SANDBOX_BADGE_NODE_ID, sandbox_badge));

            let mut panel_node = accesskit::Node::new(accesskit::Role::Region);
            panel_node.set_label("Dual Tab Context Controls");
            panel_node.set_description(format!(
                "{} | {}",
                ctx.mode_badge, ctx.sandbox_invariant_badge
            ));
            panel_node.set_language(snapshot.lang.clone());
            panel_node.add_action(accesskit::Action::Focus);
            panel_node.set_children(vec![
                Self::TAB_CONTEXT_MODE_BADGE_NODE_ID,
                Self::TAB_CONTEXT_SANDBOX_BADGE_NODE_ID,
            ]);
            apply_node_bounds(
                &mut panel_node,
                Self::TAB_CONTEXT_PANEL_NODE_ID,
                chrome_bounds,
                &fallback_bounds,
            );
            nodes.push((Self::TAB_CONTEXT_PANEL_NODE_ID, panel_node));
        }

        // 13..=15. Translation Override, Media Editor, and Metadata Inspector auxiliary regions.
        super::accesskit_bounds::push_auxiliary_panel_nodes(
            snapshot,
            chrome_bounds,
            &fallback_bounds,
            &mut nodes,
        );

        let focus = super::accesskit_bounds::resolve_focus_node_id(snapshot, &known_tab_ids);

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

    const fn drawer_node_id(drawer: BrowserDrawerKind) -> accesskit::NodeId {
        match drawer {
            BrowserDrawerKind::Bookmarks => Self::BOOKMARKS_DRAWER_NODE_ID,
            BrowserDrawerKind::History => Self::HISTORY_DRAWER_NODE_ID,
            BrowserDrawerKind::Downloads => Self::DOWNLOADS_DRAWER_NODE_ID,
            BrowserDrawerKind::AiInspector => Self::AI_INSPECTOR_PANEL_NODE_ID,
            BrowserDrawerKind::ActionLog => Self::ACTION_LOG_PANEL_NODE_ID,
        }
    }

    /// Returns a cloned copy of all emitted [`accesskit::TreeUpdate`] payloads in emission order.
    #[must_use]
    pub fn updates(&self) -> Vec<accesskit::TreeUpdate> {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns the most recently emitted [`accesskit::TreeUpdate`], if any.
    #[must_use]
    pub fn latest(&self) -> Option<accesskit::TreeUpdate> {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last()
            .cloned()
    }

    /// Returns the number of [`accesskit::TreeUpdate`] payloads emitted so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns `true` if no [`accesskit::TreeUpdate`] payloads have been emitted yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all stored [`accesskit::TreeUpdate`] payloads.
    pub fn clear(&self) {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Drains and returns all buffered [`accesskit::TreeUpdate`] payloads in FIFO order.
    #[must_use]
    pub fn drain_updates(&self) -> Vec<accesskit::TreeUpdate> {
        let mut guard = self
            .updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *guard)
    }
}

impl AccessibilityBridge for AccessKitBridge {
    fn publish(&mut self, snapshot: AccessibilitySnapshot) {
        let update = self.build_tree_update_for_bridge(&snapshot);
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(update);
    }
}
