//! Chrome bounding-box resolution (live `egui` bounds overlay with [`ResponsiveLayout`]
//! fallback) and `accesskit::Action` helpers for [`super::AccessKitBridge`].

use std::collections::{BTreeMap, HashSet};

use browser_core::{TabId, ViewportSize};

use crate::browsing::BrowserDrawerKind;
use crate::layout::{Rect, ResponsiveLayout, SafeAreaInsets};
use crate::safety_prompt::SafetyPromptModel;

use super::{AccessKitBridge, AccessibilitySnapshot, ChromeFocusTarget, ViewportBounds};

/// Default headless desktop layout used when an [`AccessibilitySnapshot`] was constructed
/// without an explicit [`ResponsiveLayout`] (for example, in deserialized legacy snapshots).
pub(super) fn effective_layout(snapshot: &AccessibilitySnapshot) -> ResponsiveLayout {
    snapshot.layout.unwrap_or_else(|| {
        ResponsiveLayout::from_viewport(
            ViewportSize::new(1280, 800, 1.0),
            SafeAreaInsets::default(),
        )
    })
}

/// Computes deterministic fallback [`ViewportBounds`] for every chrome, tab, and safety-prompt
/// node from `layout` so headless snapshots always emit valid, non-panicking rectangles.
pub(super) fn compute_fallback_chrome_bounds(
    snapshot: &AccessibilitySnapshot,
    layout: &ResponsiveLayout,
) -> BTreeMap<accesskit::NodeId, ViewportBounds> {
    let mut map = BTreeMap::new();
    let root_rect = Rect::new(0, 0, layout.viewport.width, layout.viewport.height);
    insert_non_empty(&mut map, AccessKitBridge::ROOT_NODE_ID, root_rect);
    insert_non_empty(
        &mut map,
        AccessKitBridge::BACK_BUTTON_NODE_ID,
        layout.back_button_rect,
    );
    insert_non_empty(
        &mut map,
        AccessKitBridge::FORWARD_BUTTON_NODE_ID,
        layout.forward_button_rect,
    );
    insert_non_empty(
        &mut map,
        AccessKitBridge::RELOAD_STOP_BUTTON_NODE_ID,
        layout.reload_stop_button_rect,
    );
    insert_non_empty(
        &mut map,
        AccessKitBridge::URL_BAR_NODE_ID,
        layout.address_bar_rect,
    );
    insert_non_empty(
        &mut map,
        AccessKitBridge::NEW_TAB_BUTTON_NODE_ID,
        layout.new_tab_button_rect,
    );
    insert_non_empty(
        &mut map,
        AccessKitBridge::TAB_TREE_NODE_ID,
        layout.tab_sidebar_rect,
    );
    insert_non_empty(
        &mut map,
        AccessKitBridge::HANDOFF_SWITCH_NODE_ID,
        layout.handoff_switch_rect,
    );
    insert_non_empty(
        &mut map,
        AccessKitBridge::EMERGENCY_STOP_NODE_ID,
        layout.emergency_stop_rect,
    );
    insert_non_empty(
        &mut map,
        AccessKitBridge::SETTINGS_PANEL_NODE_ID,
        layout.settings_button_rect,
    );
    insert_non_empty(
        &mut map,
        AccessKitBridge::WEB_VIEWPORT_NODE_ID,
        layout.web_viewport_rect,
    );
    insert_non_empty(
        &mut map,
        AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID,
        layout.chrome_bar_rect,
    );

    // Drawer and panel landmarks fall back to drawer_panel_rect.
    let drawer_rect = if layout.drawer_panel_rect.is_empty() {
        layout.safe_area_rect
    } else {
        layout.drawer_panel_rect
    };
    for node_id in [
        AccessKitBridge::BOOKMARKS_DRAWER_NODE_ID,
        AccessKitBridge::HISTORY_DRAWER_NODE_ID,
        AccessKitBridge::DOWNLOADS_DRAWER_NODE_ID,
        AccessKitBridge::AI_INSPECTOR_PANEL_NODE_ID,
        AccessKitBridge::ACTION_LOG_PANEL_NODE_ID,
        AccessKitBridge::TAB_CONTEXT_PANEL_NODE_ID,
        AccessKitBridge::TAB_CONTEXT_MODE_BADGE_NODE_ID,
        AccessKitBridge::TAB_CONTEXT_SANDBOX_BADGE_NODE_ID,
        AccessKitBridge::TRANSLATION_OVERRIDE_SECTION_NODE_ID,
        AccessKitBridge::TRANSLATION_OVERRIDE_MODE_NODE_ID,
        AccessKitBridge::TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID,
        AccessKitBridge::MULTI_AGENT_CHAT_POLICY_NODE_ID,
        AccessKitBridge::MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID,
        AccessKitBridge::MEDIA_EDITOR_SECTION_NODE_ID,
        AccessKitBridge::MEDIA_EDITOR_STATUS_NODE_ID,
        AccessKitBridge::METADATA_INSPECTOR_SECTION_NODE_ID,
        AccessKitBridge::METADATA_INSPECTOR_STATUS_NODE_ID,
    ] {
        insert_non_empty(&mut map, node_id, drawer_rect);
    }

    // Per-tab fallback rows stacked vertically inside tab_sidebar_rect.
    let sidebar = layout.tab_sidebar_rect;
    let row_h = layout.min_touch_target_px.max(24);
    if !sidebar.is_empty() {
        for (idx, tab) in snapshot
            .tab_tree
            .nodes
            .iter()
            .filter(|t| t.visible)
            .enumerate()
        {
            let y_off = u32::try_from(idx).unwrap_or(u32::MAX).saturating_mul(row_h);
            let row_rect = Rect::new(
                sidebar.x,
                sidebar.y.saturating_add(y_off),
                sidebar.width,
                row_h,
            );
            insert_non_empty(&mut map, AccessKitBridge::tab_node_id(tab.tab_id), row_rect);
        }
    }

    // Modal safety prompt fallback bounds from SafetyPromptModel::compute_layout.
    if let Some(prompt) = &snapshot.safety_prompt {
        insert_safety_prompt_fallback_bounds(&mut map, prompt, layout);
    }

    map
}

fn insert_safety_prompt_fallback_bounds(
    map: &mut BTreeMap<accesskit::NodeId, ViewportBounds>,
    prompt: &SafetyPromptModel,
    layout: &ResponsiveLayout,
) {
    let geom = prompt.compute_layout(layout);
    insert_non_empty(
        map,
        AccessKitBridge::SAFETY_PROMPT_NODE_ID,
        geom.dialog_rect,
    );
    insert_non_empty(
        map,
        AccessKitBridge::SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID,
        geom.dialog_rect,
    );
    insert_non_empty(
        map,
        AccessKitBridge::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID,
        geom.dialog_rect,
    );
    insert_non_empty(
        map,
        AccessKitBridge::SAFETY_PROMPT_ALLOW_TIMES_STEPPER_NODE_ID,
        geom.dialog_rect,
    );
    for (idx, rect) in geom.action_rects.iter().enumerate() {
        insert_non_empty(
            map,
            AccessKitBridge::safety_prompt_action_node_id(idx),
            *rect,
        );
    }
}

fn insert_non_empty(
    map: &mut BTreeMap<accesskit::NodeId, ViewportBounds>,
    id: accesskit::NodeId,
    rect: Rect,
) {
    if !rect.is_empty() {
        map.insert(id, ViewportBounds::from_layout_rect(rect));
    }
}

/// Applies live `egui` chrome bounds (if present in `overlay`) or falls back to `fallback`
/// bounds on `node`.
pub(super) fn apply_node_bounds(
    node: &mut accesskit::Node,
    id: accesskit::NodeId,
    overlay: Option<&BTreeMap<accesskit::NodeId, ViewportBounds>>,
    fallback: &BTreeMap<accesskit::NodeId, ViewportBounds>,
) {
    if let Some(bounds) = overlay
        .and_then(|map| map.get(&id))
        .or_else(|| fallback.get(&id))
    {
        node.set_bounds(bounds.to_accesskit_rect());
    }
}

/// Appends the optional Translation Override, Post-Capture Media Editor, and Universal File
/// Metadata Inspector AccessKit subtrees (NodeIds 24..=32) to `nodes`.
pub(super) fn push_auxiliary_panel_nodes(
    snapshot: &AccessibilitySnapshot,
    chrome_bounds: Option<&BTreeMap<accesskit::NodeId, ViewportBounds>>,
    fallback_bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>,
    nodes: &mut Vec<(accesskit::NodeId, accesskit::Node)>,
) {
    // 13. Agent Translation Override controls region, mode status, and BCP-47 input.
    if let Some(tr) = &snapshot.translation_override {
        let mut mode_node = accesskit::Node::new(accesskit::Role::Status);
        mode_node.set_label("Agent Translation Override Mode");
        mode_node.set_value(tr.mode_badge.clone());
        mode_node.set_language(snapshot.lang.clone());
        apply_node_bounds(
            &mut mode_node,
            AccessKitBridge::TRANSLATION_OVERRIDE_MODE_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((
            AccessKitBridge::TRANSLATION_OVERRIDE_MODE_NODE_ID,
            mode_node,
        ));

        let mut lang_input_node = accesskit::Node::new(accesskit::Role::TextInput);
        lang_input_node.set_label("Custom BCP-47 Agent Translation Language");
        lang_input_node.set_value(tr.custom_language_draft.clone());
        if let Some(err) = &tr.validation_error {
            lang_input_node.set_description(format!("Validation error: {err}"));
        } else {
            lang_input_node
                .set_description("Enter RFC 5646 BCP-47 language tag (e.g., fr, pt-BR, zh-Hans)");
        }
        lang_input_node.set_language(snapshot.lang.clone());
        lang_input_node.add_action(accesskit::Action::Focus);
        lang_input_node.add_action(accesskit::Action::Click);
        lang_input_node.add_action(accesskit::Action::SetValue);
        apply_node_bounds(
            &mut lang_input_node,
            AccessKitBridge::TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((
            AccessKitBridge::TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID,
            lang_input_node,
        ));

        let mut section_node = accesskit::Node::new(accesskit::Role::Region);
        section_node.set_label("Agent Translation Override");
        section_node.set_description(tr.mode_badge.clone());
        section_node.set_language(snapshot.lang.clone());
        section_node.add_action(accesskit::Action::Focus);
        section_node.set_children(vec![
            AccessKitBridge::TRANSLATION_OVERRIDE_MODE_NODE_ID,
            AccessKitBridge::TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID,
        ]);
        apply_node_bounds(
            &mut section_node,
            AccessKitBridge::TRANSLATION_OVERRIDE_SECTION_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((
            AccessKitBridge::TRANSLATION_OVERRIDE_SECTION_NODE_ID,
            section_node,
        ));
    }

    // 14. Post-Capture Screenshot & Video Editor region and status/validation node (NodeId 29..=30).
    if let Some(editor) = &snapshot.media_editor {
        let status_role = if editor.validation_error.is_some() {
            accesskit::Role::Alert
        } else {
            accesskit::Role::Status
        };
        let mut status_node = accesskit::Node::new(status_role);
        status_node.set_label("Post-Capture Media Editor Status");
        status_node.set_value(editor.status_summary.clone());
        if let Some(err) = &editor.validation_error {
            status_node.set_description(format!("Validation error: {err}"));
            status_node.set_live(accesskit::Live::Assertive);
        } else {
            status_node.set_live(accesskit::Live::Polite);
        }
        status_node.set_language(snapshot.lang.clone());
        apply_node_bounds(
            &mut status_node,
            AccessKitBridge::MEDIA_EDITOR_STATUS_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((AccessKitBridge::MEDIA_EDITOR_STATUS_NODE_ID, status_node));

        let mut section_node = accesskit::Node::new(accesskit::Role::Region);
        section_node.set_label("Post-Capture Media Editor");
        section_node.set_description(editor.status_summary.clone());
        section_node.set_language(snapshot.lang.clone());
        section_node.add_action(accesskit::Action::Focus);
        section_node.set_children(vec![AccessKitBridge::MEDIA_EDITOR_STATUS_NODE_ID]);
        apply_node_bounds(
            &mut section_node,
            AccessKitBridge::MEDIA_EDITOR_SECTION_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((AccessKitBridge::MEDIA_EDITOR_SECTION_NODE_ID, section_node));
    }

    // 15. Universal File Metadata & Properties Inspector region and status/spoofing alert node (NodeId 31..=32).
    if let Some(inspector) = &snapshot.metadata_inspector {
        let status_role = if inspector.extension_mismatch_warning {
            accesskit::Role::Alert
        } else {
            accesskit::Role::Status
        };
        let mut status_node = accesskit::Node::new(status_role);
        status_node.set_label("File Metadata Inspector Status");
        status_node.set_value(inspector.status_summary.clone());
        if inspector.extension_mismatch_warning {
            status_node.set_description("Extension mismatch spoofing warning active");
            status_node.set_live(accesskit::Live::Assertive);
        } else {
            status_node.set_description(format!(
                "Recent inspected files: {}",
                inspector.recent_file_count
            ));
            status_node.set_live(accesskit::Live::Polite);
        }
        status_node.set_language(snapshot.lang.clone());
        apply_node_bounds(
            &mut status_node,
            AccessKitBridge::METADATA_INSPECTOR_STATUS_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((
            AccessKitBridge::METADATA_INSPECTOR_STATUS_NODE_ID,
            status_node,
        ));

        let mut section_node = accesskit::Node::new(accesskit::Role::Region);
        section_node.set_label("Universal File Metadata Inspector");
        section_node.set_description(inspector.status_summary.clone());
        section_node.set_language(snapshot.lang.clone());
        section_node.add_action(accesskit::Action::Focus);
        section_node.set_children(vec![AccessKitBridge::METADATA_INSPECTOR_STATUS_NODE_ID]);
        apply_node_bounds(
            &mut section_node,
            AccessKitBridge::METADATA_INSPECTOR_SECTION_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((
            AccessKitBridge::METADATA_INSPECTOR_SECTION_NODE_ID,
            section_node,
        ));
    }

    if let Some(find_bar) = snapshot.find_in_page.as_ref().filter(|model| model.is_open) {
        let mut find_node = accesskit::Node::new(accesskit::Role::SearchInput);
        find_node.set_label("Find in page");
        find_node.set_value(find_bar.query.clone());
        let counter = find_bar.counter_label();
        if !counter.is_empty() {
            find_node.set_description(counter);
        }
        find_node.set_language(find_bar.lang.clone());
        find_node.add_action(accesskit::Action::Focus);
        find_node.add_action(accesskit::Action::SetValue);
        apply_node_bounds(
            &mut find_node,
            AccessKitBridge::FIND_IN_PAGE_INPUT_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((AccessKitBridge::FIND_IN_PAGE_INPUT_NODE_ID, find_node));
    }
}

/// Maps the shell's active [`ChromeFocusTarget`] to the corresponding AccessKit [`accesskit::NodeId`],
/// falling back cleanly when a target is not currently mounted in the snapshot.
pub(super) fn resolve_focus_node_id(
    snapshot: &AccessibilitySnapshot,
    known_tab_ids: &HashSet<TabId>,
) -> accesskit::NodeId {
    match snapshot.focus.active_target {
        ChromeFocusTarget::UrlBar => AccessKitBridge::URL_BAR_NODE_ID,
        ChromeFocusTarget::TabTree => AccessKitBridge::TAB_TREE_NODE_ID,
        ChromeFocusTarget::TabItem(tab_id) => {
            if known_tab_ids.contains(&tab_id) {
                AccessKitBridge::tab_node_id(tab_id)
            } else {
                AccessKitBridge::TAB_TREE_NODE_ID
            }
        }
        ChromeFocusTarget::HandoffSwitch => AccessKitBridge::HANDOFF_SWITCH_NODE_ID,
        ChromeFocusTarget::EmergencyStopButton => AccessKitBridge::EMERGENCY_STOP_NODE_ID,
        ChromeFocusTarget::SettingsPanel => AccessKitBridge::SETTINGS_PANEL_NODE_ID,
        ChromeFocusTarget::WebViewport => AccessKitBridge::WEB_VIEWPORT_NODE_ID,
        ChromeFocusTarget::ViewportNode(node_id) => {
            if snapshot
                .viewport_subtree
                .as_ref()
                .is_some_and(|subtree| subtree.nodes.contains_key(&node_id))
            {
                AccessKitBridge::viewport_node_id(node_id)
            } else {
                AccessKitBridge::WEB_VIEWPORT_NODE_ID
            }
        }
        ChromeFocusTarget::SafetyPromptAction(index) => {
            if let Some(prompt) = &snapshot.safety_prompt {
                if index < prompt.actions.len() {
                    AccessKitBridge::safety_prompt_action_node_id(index)
                } else {
                    AccessKitBridge::SAFETY_PROMPT_NODE_ID
                }
            } else {
                AccessKitBridge::ROOT_NODE_ID
            }
        }
        ChromeFocusTarget::BackButton => AccessKitBridge::BACK_BUTTON_NODE_ID,
        ChromeFocusTarget::ForwardButton => AccessKitBridge::FORWARD_BUTTON_NODE_ID,
        ChromeFocusTarget::ReloadStopButton => AccessKitBridge::RELOAD_STOP_BUTTON_NODE_ID,
        ChromeFocusTarget::NewTabButton => AccessKitBridge::NEW_TAB_BUTTON_NODE_ID,
        ChromeFocusTarget::BookmarksDrawer => {
            if snapshot.active_drawer == Some(BrowserDrawerKind::Bookmarks) {
                AccessKitBridge::BOOKMARKS_DRAWER_NODE_ID
            } else {
                AccessKitBridge::ROOT_NODE_ID
            }
        }
        ChromeFocusTarget::HistoryDrawer => {
            if snapshot.active_drawer == Some(BrowserDrawerKind::History) {
                AccessKitBridge::HISTORY_DRAWER_NODE_ID
            } else {
                AccessKitBridge::ROOT_NODE_ID
            }
        }
        ChromeFocusTarget::DownloadsDrawer => {
            if snapshot.active_drawer == Some(BrowserDrawerKind::Downloads) {
                AccessKitBridge::DOWNLOADS_DRAWER_NODE_ID
            } else {
                AccessKitBridge::ROOT_NODE_ID
            }
        }
        ChromeFocusTarget::AiInspectorPanel => {
            if snapshot.active_drawer == Some(BrowserDrawerKind::AiInspector) {
                AccessKitBridge::AI_INSPECTOR_PANEL_NODE_ID
            } else {
                AccessKitBridge::ROOT_NODE_ID
            }
        }
        ChromeFocusTarget::ActionLogPanel => {
            if snapshot.active_drawer == Some(BrowserDrawerKind::ActionLog) {
                AccessKitBridge::ACTION_LOG_PANEL_NODE_ID
            } else {
                AccessKitBridge::ROOT_NODE_ID
            }
        }
        ChromeFocusTarget::TabContextPanel => {
            if snapshot
                .tab_context
                .as_ref()
                .is_some_and(|ctx| ctx.panel_open)
            {
                AccessKitBridge::TAB_CONTEXT_PANEL_NODE_ID
            } else {
                AccessKitBridge::ROOT_NODE_ID
            }
        }
        ChromeFocusTarget::SafetyPromptMessageInput => {
            if let Some(prompt) = &snapshot.safety_prompt {
                if prompt.pre_auth_details.is_some()
                    || prompt.agent_message.is_some()
                    || !prompt.human_message_draft.is_empty()
                {
                    AccessKitBridge::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID
                } else {
                    AccessKitBridge::SAFETY_PROMPT_NODE_ID
                }
            } else {
                AccessKitBridge::ROOT_NODE_ID
            }
        }
        ChromeFocusTarget::TranslationOverrideSection => {
            if snapshot.translation_override.is_some() {
                AccessKitBridge::TRANSLATION_OVERRIDE_SECTION_NODE_ID
            } else {
                AccessKitBridge::ROOT_NODE_ID
            }
        }
        ChromeFocusTarget::TranslationOverrideLanguageInput => {
            if snapshot.translation_override.is_some() {
                AccessKitBridge::TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID
            } else {
                AccessKitBridge::ROOT_NODE_ID
            }
        }
        ChromeFocusTarget::MediaEditorPanel => {
            if snapshot.media_editor.is_some() {
                AccessKitBridge::MEDIA_EDITOR_SECTION_NODE_ID
            } else {
                AccessKitBridge::ROOT_NODE_ID
            }
        }
        ChromeFocusTarget::MetadataInspectorPanel => {
            if snapshot.metadata_inspector.is_some() {
                AccessKitBridge::METADATA_INSPECTOR_SECTION_NODE_ID
            } else {
                AccessKitBridge::ROOT_NODE_ID
            }
        }
        ChromeFocusTarget::FindInPageInput => {
            if snapshot
                .find_in_page
                .as_ref()
                .is_some_and(|model| model.is_open)
            {
                AccessKitBridge::FIND_IN_PAGE_INPUT_NODE_ID
            } else {
                AccessKitBridge::ROOT_NODE_ID
            }
        }
    }
}
