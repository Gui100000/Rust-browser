#[cfg(feature = "accesskit")]
use std::collections::BTreeMap;

#[cfg(feature = "accesskit")]
use browser_core::TabId;
use browser_core::{ControlMode, HandoffState, InMemoryTabManager, TabManager};

use crate::browsing::TabNavigationState;
use crate::handoff_ui::HandoffSwitchState;
use crate::layout::ResponsiveLayout;
#[cfg(feature = "accesskit")]
use crate::safety_prompt::SafetyPromptModel;

use super::*;

#[test]
fn accessibility_models_default_lang_and_support_with_lang_helpers() {
    let ann = StatusAnnouncement::polite("Ready", 1);
    assert_eq!(ann.lang, "en-US");
    let ann_fr = ann.with_lang("fr-FR");
    assert_eq!(ann_fr.lang, "fr-FR");

    let url_bar = UrlBarModel::default();
    assert_eq!(url_bar.lang, "en-US");
    assert_eq!(url_bar.with_lang("de-DE").lang, "de-DE");

    let mut tabs = InMemoryTabManager::new("lang-test");
    let root = tabs.create_tab("https://example.org").expect("tab");
    let mut tree = TabTreeModel::from_tabs_with_lang(&tabs.list_tabs(), "ja-JP");
    assert_eq!(tree.lang, "ja-JP");
    assert_eq!(tree.node(root).expect("root node").lang, "ja-JP");

    tree.set_lang("es-ES");
    assert_eq!(tree.lang, "es-ES");
    assert_eq!(tree.node(root).expect("root node").lang, "es-ES");
}

#[test]
fn recording_accessibility_bridge_captures_published_snapshots() {
    let mut bridge = RecordingAccessibilityBridge::new();
    let observer = bridge.clone();
    assert!(observer.is_empty());

    let snapshot = AccessibilitySnapshot {
        lang: "en-US".to_owned(),
        prefers_reduced_motion: true,
        focus: FocusState::new(ChromeFocusTarget::UrlBar),
        tab_tree: TabTreeModel::default(),
        url_bar: UrlBarModel::default(),
        handoff_switch: HandoffSwitchState::from_handoff_state(HandoffState::Active {
            mode: ControlMode::HumanGui,
        }),
        safety_prompt: None,
        latest_announcement: StatusAnnouncement::default(),
        viewport_subtree: None,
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

    let mut noop = NoopAccessibilityBridge;
    noop.publish(snapshot.clone());

    bridge.publish(snapshot.clone());
    assert_eq!(observer.len(), 1);
    assert_eq!(observer.latest(), Some(snapshot));

    observer.clear();
    assert!(observer.is_empty());
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_bridge_builds_deterministic_tree_update_with_roles_lang_and_focus() {
    use browser_core::{HandoffReason, TaintDecision};

    let mut tabs = InMemoryTabManager::new("accesskit-test");
    let root_tab = tabs
        .create_tab("https://www.rust-lang.org")
        .expect("root tab");
    let child_tab = tabs
        .create_child_tab(root_tab, "https://doc.rust-lang.org")
        .expect("child tab");
    tabs.set_tab_expanded(root_tab, false)
        .expect("collapse root tab");

    let tab_tree = TabTreeModel::from_tabs_with_lang(&tabs.list_tabs(), "fr-FR");
    let mut url_bar = UrlBarModel::default().with_lang("fr-FR");
    url_bar.sync_from_active_tab(tabs.list_tabs().iter().find(|t| t.active));

    let handoff_switch = HandoffSwitchState::from_handoff_state_with_sequence_and_lang(
        HandoffState::WaitingForHuman {
            reason: HandoffReason::ManualEmergencyStop,
            previous_mode: ControlMode::AutonomousAgent,
            token_emissions_suspended: true,
        },
        5,
        "fr-FR",
    );
    let prompt = SafetyPromptModel::from_taint_decision(
        &TaintDecision::RequireHumanApproval {
            reason: "untrusted form".to_owned(),
        },
        "dom:form#pay",
    )
    .expect("prompt")
    .with_lang("fr-FR");

    let mut focus = FocusState::new(ChromeFocusTarget::UrlBar);
    focus.enter_overlay(ChromeFocusTarget::SafetyPromptAction(0));

    let snapshot = AccessibilitySnapshot {
        lang: "fr-FR".to_owned(),
        prefers_reduced_motion: true,
        focus,
        tab_tree,
        url_bar,
        handoff_switch: handoff_switch.clone(),
        safety_prompt: Some(prompt),
        latest_announcement: handoff_switch.announcement.clone(),
        viewport_subtree: None,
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

    let update_a = AccessKitBridge::build_tree_update(&snapshot);
    let update_b = AccessKitBridge::build_tree_update(&snapshot);
    assert_eq!(update_a, update_b);
    assert_eq!(update_a.tree_id, accesskit::TreeId::ROOT);
    assert_eq!(
        update_a.tree.as_ref().expect("tree info").root,
        AccessKitBridge::ROOT_NODE_ID
    );
    assert_eq!(
        update_a.focus,
        AccessKitBridge::safety_prompt_action_node_id(0)
    );

    let by_id: BTreeMap<accesskit::NodeId, &accesskit::Node> =
        update_a.nodes.iter().map(|(id, n)| (*id, n)).collect();

    let root_node = by_id[&AccessKitBridge::ROOT_NODE_ID];
    assert_eq!(root_node.role(), accesskit::Role::Window);
    assert_eq!(root_node.language(), Some("fr-FR"));

    let url_node = by_id[&AccessKitBridge::URL_BAR_NODE_ID];
    assert_eq!(url_node.role(), accesskit::Role::TextInput);
    assert_eq!(url_node.language(), Some("fr-FR"));

    let tab_tree_node = by_id[&AccessKitBridge::TAB_TREE_NODE_ID];
    assert_eq!(tab_tree_node.role(), accesskit::Role::Tree);
    assert_eq!(tab_tree_node.language(), Some("fr-FR"));
    assert_eq!(
        tab_tree_node.children(),
        &[AccessKitBridge::tab_node_id(root_tab)]
    );

    let root_tab_node = by_id[&AccessKitBridge::tab_node_id(root_tab)];
    assert_eq!(root_tab_node.role(), accesskit::Role::TreeItem);
    assert_eq!(root_tab_node.is_expanded(), Some(false));
    assert_eq!(root_tab_node.level(), Some(0));
    assert_eq!(root_tab_node.language(), Some("fr-FR"));
    assert_eq!(
        root_tab_node.children(),
        &[AccessKitBridge::tab_node_id(child_tab)]
    );

    let child_tab_node = by_id[&AccessKitBridge::tab_node_id(child_tab)];
    assert_eq!(child_tab_node.role(), accesskit::Role::TreeItem);
    assert_eq!(child_tab_node.level(), Some(1));
    assert!(child_tab_node.is_hidden());
    assert_eq!(child_tab_node.language(), Some("fr-FR"));

    let settings_node = by_id[&AccessKitBridge::SETTINGS_PANEL_NODE_ID];
    assert_eq!(settings_node.role(), accesskit::Role::Region);
    assert_eq!(settings_node.description(), Some("Reduced motion enabled"));

    let live_node = by_id[&AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID];
    assert_eq!(live_node.role(), accesskit::Role::Alert);
    assert_eq!(live_node.live(), Some(accesskit::Live::Assertive));
    assert!(live_node.is_live_atomic());
    assert_eq!(live_node.language(), Some("fr-FR"));

    let dialog_node = by_id[&AccessKitBridge::SAFETY_PROMPT_NODE_ID];
    assert_eq!(dialog_node.role(), accesskit::Role::AlertDialog);
    assert!(dialog_node.is_modal());
    assert_eq!(dialog_node.language(), Some("fr-FR"));
    assert_eq!(
        dialog_node.children(),
        &[
            AccessKitBridge::safety_prompt_action_node_id(0),
            AccessKitBridge::safety_prompt_action_node_id(1),
        ]
    );
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_bridge_records_published_updates_and_handles_focus_fallbacks() {
    let mut bridge = AccessKitBridge::new();
    let observer = bridge.clone();
    assert!(observer.is_empty());

    let snapshot = AccessibilitySnapshot {
        lang: "de-DE".to_owned(),
        prefers_reduced_motion: false,
        focus: FocusState::new(ChromeFocusTarget::TabItem(TabId(999))),
        tab_tree: TabTreeModel::default().with_lang("de-DE"),
        url_bar: UrlBarModel::default().with_lang("de-DE"),
        handoff_switch: HandoffSwitchState::from_handoff_state_with_sequence_and_lang(
            HandoffState::Active {
                mode: ControlMode::AutonomousAgent,
            },
            1,
            "de-DE",
        ),
        safety_prompt: None,
        latest_announcement: StatusAnnouncement::polite("Bereit", 1).with_lang("de-DE"),
        viewport_subtree: None,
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

    bridge.publish(snapshot);
    assert_eq!(observer.len(), 1);
    let latest = observer.latest().expect("latest update");
    // Missing TabId(999) falls back cleanly to the tab tree container node.
    assert_eq!(latest.focus, AccessKitBridge::TAB_TREE_NODE_ID);
    assert_eq!(observer.updates().len(), 1);

    let live_node = latest
        .nodes
        .iter()
        .find(|(id, _)| *id == AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID)
        .map(|(_, node)| node)
        .expect("live node");
    assert_eq!(live_node.role(), accesskit::Role::Status);
    assert_eq!(live_node.live(), Some(accesskit::Live::Polite));
    assert_eq!(live_node.label(), Some("Bereit"));
    assert_eq!(live_node.language(), Some("de-DE"));

    observer.clear();
    assert!(observer.is_empty());
}

#[test]
fn viewport_bounds_translate_accurately_across_desktop_tablet_phone_and_hidpi() {
    use crate::layout::SafeAreaInsets;
    use browser_core::ViewportSize;

    let local = ViewportBounds::new(16.0, 24.0, 120.0, 44.0);

    let desktop = ResponsiveLayout::from_viewport(
        ViewportSize::new(1440, 900, 1.0),
        SafeAreaInsets::default(),
    );
    let desktop_win = local.translate_to_window(&desktop);
    assert_eq!(desktop_win.x, desktop.web_viewport_rect.x as f32 + 16.0);
    assert_eq!(desktop_win.y, desktop.web_viewport_rect.y as f32 + 24.0);
    assert_eq!(desktop_win.width, 120.0);
    assert_eq!(desktop_win.height, 44.0);

    let tablet = ResponsiveLayout::from_viewport(
        ViewportSize::new(820, 1180, 2.0),
        SafeAreaInsets {
            top: 24,
            bottom: 20,
            left: 8,
            right: 8,
        },
    );
    let tablet_phys = local.to_physical_window_bounds(&tablet);
    assert_eq!(
        tablet_phys.x,
        (tablet.web_viewport_rect.x as f32 + 16.0) * 2.0
    );
    assert_eq!(
        tablet_phys.y,
        (tablet.web_viewport_rect.y as f32 + 24.0) * 2.0
    );
    assert_eq!(tablet_phys.width, 240.0);
    assert_eq!(tablet_phys.height, 88.0);

    let phone = ResponsiveLayout::from_viewport(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    let phone_win = local.translate_to_window(&phone);
    assert_eq!(phone_win.x, 16.0);
    assert_eq!(phone_win.y, 47.0 + 24.0);
    let phone_phys = local.to_physical_window_bounds(&phone);
    assert_eq!(phone_phys.x, 16.0 * 3.0);
    assert_eq!(phone_phys.y, (47.0 + 24.0) * 3.0);

    // Non-finite inputs sanitize safely without NaN/Inf propagation.
    let sanitized = ViewportBounds::new(f32::NAN, f32::INFINITY, -10.0, f32::NEG_INFINITY);
    assert_eq!(sanitized, ViewportBounds::new(0.0, 0.0, 0.0, 0.0));
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_bridge_partitions_node_ids_and_mounts_viewport_subtree() {
    use crate::layout::SafeAreaInsets;
    use browser_core::ViewportSize;

    let layout = ResponsiveLayout::from_viewport(
        ViewportSize::new(1440, 900, 2.0),
        SafeAreaInsets::default(),
    );

    let mut doc = ViewportAccessibilityNode::new(1, ViewportNodeRole::Document, "Login Page");
    doc.children = vec![2, 3];
    doc.lang = "en-US".to_owned();

    let mut btn = ViewportAccessibilityNode::new(2, ViewportNodeRole::Button, "Sign In");
    btn.viewport_bounds = Some(ViewportBounds::new(20.0, 40.0, 100.0, 36.0));
    btn.lang = "en-US".to_owned();

    let mut disabled_input =
        ViewportAccessibilityNode::new(3, ViewportNodeRole::TextBox, "Locked Token");
    disabled_input.disabled = true;
    disabled_input.value = Some("read-only".to_owned());
    disabled_input.viewport_bounds = Some(ViewportBounds::new(20.0, 90.0, 200.0, 32.0));
    disabled_input.lang = "en-US".to_owned();

    let mut nodes = BTreeMap::new();
    nodes.insert(1, doc);
    nodes.insert(2, btn);
    nodes.insert(3, disabled_input);

    let mut subtree = ViewportAccessibilitySubtree {
        url: "https://auth.example".to_owned(),
        title: "Login Page".to_owned(),
        root_ids: vec![1],
        nodes,
        focus_order: vec![2],
        focused_node_id: Some(2),
        viewport_rect: None,
        scale_factor: 1.0,
        lang: "en-US".to_owned(),
        ..Default::default()
    };
    subtree.translate_bounds(&layout);

    // Disjoint NodeId namespace partitioning: engine NodeId(1..3) never collides with chrome (1..9) or tabs.
    for local_id in [0_u64, 1, 2, 3, 1_000, 1_000_000] {
        let ak_id = AccessKitBridge::viewport_node_id(local_id);
        assert!(AccessKitBridge::is_viewport_node_id(ak_id));
        assert_eq!(
            AccessKitBridge::extract_viewport_node_id(ak_id),
            Some(local_id)
        );
        assert_ne!(ak_id, AccessKitBridge::ROOT_NODE_ID);
        assert_ne!(ak_id, AccessKitBridge::WEB_VIEWPORT_NODE_ID);
        assert_ne!(ak_id, AccessKitBridge::tab_node_id(TabId(local_id)));
    }
    assert!(!AccessKitBridge::is_viewport_node_id(
        AccessKitBridge::ROOT_NODE_ID
    ));
    assert_eq!(
        AccessKitBridge::extract_viewport_node_id(AccessKitBridge::URL_BAR_NODE_ID),
        None
    );

    let snapshot = AccessibilitySnapshot {
        lang: "en-US".to_owned(),
        prefers_reduced_motion: false,
        focus: FocusState::new(ChromeFocusTarget::ViewportNode(2)),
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
    assert_eq!(update.focus, AccessKitBridge::viewport_node_id(2));

    let by_id: BTreeMap<accesskit::NodeId, &accesskit::Node> =
        update.nodes.iter().map(|(id, n)| (*id, n)).collect();
    let viewport_host = by_id[&AccessKitBridge::WEB_VIEWPORT_NODE_ID];
    assert_eq!(viewport_host.label(), Some("Login Page"));
    assert_eq!(
        viewport_host.children(),
        &[AccessKitBridge::viewport_node_id(1)]
    );

    let btn_node = by_id[&AccessKitBridge::viewport_node_id(2)];
    assert_eq!(btn_node.role(), accesskit::Role::Button);
    assert_eq!(btn_node.label(), Some("Sign In"));
    assert_eq!(btn_node.language(), Some("en-US"));
    assert!(btn_node.supports_action(accesskit::Action::Focus));
    assert!(btn_node.supports_action(accesskit::Action::Click));
    let expected_x0 = f64::from(layout.web_viewport_rect.x) + 20.0;
    let expected_y0 = f64::from(layout.web_viewport_rect.y) + 40.0;
    assert_eq!(
        btn_node.bounds(),
        Some(accesskit::Rect {
            x0: expected_x0,
            y0: expected_y0,
            x1: expected_x0 + 100.0,
            y1: expected_y0 + 36.0,
        })
    );

    let disabled_node = by_id[&AccessKitBridge::viewport_node_id(3)];
    assert_eq!(disabled_node.role(), accesskit::Role::TextInput);
    assert!(disabled_node.is_disabled());
    assert_eq!(disabled_node.value(), Some("read-only"));
    assert!(!disabled_node.supports_action(accesskit::Action::Focus));
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_bridge_emits_collision_free_translation_override_and_multi_agent_chat_nodes() {
    use browser_core::ViewportSize;

    use crate::ai_inspector::BannedParticipantRecord;
    use crate::browsing::BrowserDrawerKind;
    use crate::shell::HeadlessUiShell;

    // Verify all new NodeIds sit strictly above existing reserved ID 23 and below 1_000.
    let new_ids = [
        AccessKitBridge::TRANSLATION_OVERRIDE_SECTION_NODE_ID,
        AccessKitBridge::TRANSLATION_OVERRIDE_MODE_NODE_ID,
        AccessKitBridge::TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID,
        AccessKitBridge::MULTI_AGENT_CHAT_POLICY_NODE_ID,
        AccessKitBridge::MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID,
    ];
    for id in new_ids {
        assert!(id.0 > AccessKitBridge::TAB_CONTEXT_SANDBOX_BADGE_NODE_ID.0);
        assert!(id.0 < 1_000);
        assert!(!AccessKitBridge::is_viewport_node_id(id));
    }

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell
        .set_agent_translation_override_language("pt-br")
        .expect("pt-BR");
    shell.sync_multi_agent_banned_participants(vec![BannedParticipantRecord {
        participant_id: "spam-bot-9".to_owned(),
        reason: "Exceeded 1 msg/sec limit".to_owned(),
    }]);
    let _ = shell
        .ai_inspector_mut()
        .silence_chat_participant("noisy-llm", "Too verbose");
    shell.open_drawer(BrowserDrawerKind::AiInspector);

    let snapshot = shell.accessibility_snapshot();
    let update = AccessKitBridge::build_tree_update(&snapshot);
    let by_id: BTreeMap<accesskit::NodeId, &accesskit::Node> =
        update.nodes.iter().map(|(id, n)| (*id, n)).collect();

    // Ensure no duplicate NodeIds in the emitted update.
    assert_eq!(by_id.len(), update.nodes.len());

    let root = by_id[&AccessKitBridge::ROOT_NODE_ID];
    assert!(
        root.children()
            .contains(&AccessKitBridge::TRANSLATION_OVERRIDE_SECTION_NODE_ID)
    );
    assert!(
        root.children()
            .contains(&AccessKitBridge::AI_INSPECTOR_PANEL_NODE_ID)
    );

    let tr_mode = by_id[&AccessKitBridge::TRANSLATION_OVERRIDE_MODE_NODE_ID];
    assert_eq!(tr_mode.role(), accesskit::Role::Status);
    assert_eq!(tr_mode.value(), Some("Custom Language (pt-BR)"));

    let tr_input = by_id[&AccessKitBridge::TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID];
    assert_eq!(tr_input.role(), accesskit::Role::TextInput);
    assert_eq!(tr_input.value(), Some("pt-BR"));

    let chat_policy = by_id[&AccessKitBridge::MULTI_AGENT_CHAT_POLICY_NODE_ID];
    assert_eq!(chat_policy.role(), accesskit::Role::Status);
    assert!(
        chat_policy
            .value()
            .expect("policy value")
            .contains("10000-char cap")
    );

    let banned_node = by_id[&AccessKitBridge::MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID];
    assert_eq!(banned_node.role(), accesskit::Role::Status);
    assert_eq!(banned_node.value(), Some("spam-bot-9"));
    assert!(
        banned_node
            .description()
            .expect("silenced description")
            .contains("noisy-llm")
    );
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_bridge_emits_collision_free_media_editor_and_metadata_inspector_nodes() {
    use browser_core::{TrustLevel, ViewportSize};

    use crate::media_editor_ui::{LoadedMediaCaptureSummary, MediaCaptureKind};
    use crate::metadata_inspector_ui::{
        InspectedFileSummary, MetadataPropertyEntry, SanitizedEmbeddedMetadataEntry,
    };
    use crate::shell::HeadlessUiShell;

    // Verify all new NodeIds sit strictly in 29..=32 (above 28 and below 1_000).
    let new_ids = [
        AccessKitBridge::MEDIA_EDITOR_SECTION_NODE_ID,
        AccessKitBridge::MEDIA_EDITOR_STATUS_NODE_ID,
        AccessKitBridge::METADATA_INSPECTOR_SECTION_NODE_ID,
        AccessKitBridge::METADATA_INSPECTOR_STATUS_NODE_ID,
    ];
    for id in new_ids {
        assert!(id.0 > AccessKitBridge::MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID.0);
        assert!(id.0 <= 32);
        assert!(id.0 < 1_000);
        assert!(!AccessKitBridge::is_viewport_node_id(id));
    }

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    shell.load_media_capture(LoadedMediaCaptureSummary {
        capture_id: "cap-42".to_owned(),
        kind: MediaCaptureKind::Screenshot,
        source_format: "png".to_owned(),
        source_width: 1280,
        source_height: 720,
        source_fps: None,
        frame_count: None,
    });
    shell.sync_inspected_file_metadata(InspectedFileSummary {
        file_name: "invoice.jpg".to_owned(),
        detected_format: "pdf".to_owned(),
        canonical_extension: "pdf".to_owned(),
        mime_type: "application/pdf".to_owned(),
        extension_mismatch: true,
        byte_size: 8192,
        sha256_hex: "f".repeat(64),
        trust_level: TrustLevel::UntrustedWebContent,
        provenance_label: "download:https://example.org/invoice.jpg".to_owned(),
        properties: vec![MetadataPropertyEntry::new("Pages", "3")],
        embedded_metadata: vec![SanitizedEmbeddedMetadataEntry::new(
            "Author", "Unknown", "pdf:Info", false,
        )],
    });

    let snapshot = shell.accessibility_snapshot();
    let update = AccessKitBridge::build_tree_update(&snapshot);
    let by_id: BTreeMap<accesskit::NodeId, &accesskit::Node> =
        update.nodes.iter().map(|(id, n)| (*id, n)).collect();
    assert_eq!(by_id.len(), update.nodes.len());

    let root = by_id[&AccessKitBridge::ROOT_NODE_ID];
    assert!(
        root.children()
            .contains(&AccessKitBridge::MEDIA_EDITOR_SECTION_NODE_ID)
    );
    assert!(
        root.children()
            .contains(&AccessKitBridge::METADATA_INSPECTOR_SECTION_NODE_ID)
    );

    let editor_status = by_id[&AccessKitBridge::MEDIA_EDITOR_STATUS_NODE_ID];
    assert_eq!(editor_status.role(), accesskit::Role::Status);
    assert!(
        editor_status
            .value()
            .expect("editor status value")
            .contains("cap-42")
    );

    // Extension mismatch triggers assertive Alert role for screen readers.
    let meta_status = by_id[&AccessKitBridge::METADATA_INSPECTOR_STATUS_NODE_ID];
    assert_eq!(meta_status.role(), accesskit::Role::Alert);
    assert_eq!(meta_status.live(), Some(accesskit::Live::Assertive));
    assert!(
        meta_status
            .value()
            .expect("meta status value")
            .contains("invoice.jpg")
    );
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_bridge_emits_chrome_actions_fallback_bounds_and_live_overlay() {
    use crate::shell::HeadlessUiShell;
    use browser_core::ViewportSize;

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent,
        },
    );
    let mut tabs = InMemoryTabManager::new("bounds-test");
    let tab_id = tabs.create_tab("https://example.org").expect("tab");
    shell.sync_tabs(&tabs.list_tabs());

    let bridge = AccessKitBridge::new();
    let snapshot = shell.accessibility_snapshot();
    assert!(snapshot.layout.is_some());

    // Without live egui bounds, fallback ResponsiveLayout bounds and interactive actions are emitted.
    let fallback_update = bridge.build_tree_update_for_bridge(&snapshot);
    let fallback_by_id: BTreeMap<accesskit::NodeId, &accesskit::Node> = fallback_update
        .nodes
        .iter()
        .map(|(id, node)| (*id, node))
        .collect();
    let url_node = fallback_by_id[&AccessKitBridge::URL_BAR_NODE_ID];
    assert!(url_node.supports_action(accesskit::Action::Focus));
    assert!(url_node.supports_action(accesskit::Action::Click));
    assert!(url_node.supports_action(accesskit::Action::SetValue));
    assert!(url_node.bounds().is_some());

    let stop_node = fallback_by_id[&AccessKitBridge::EMERGENCY_STOP_NODE_ID];
    assert!(stop_node.supports_action(accesskit::Action::Focus));
    assert!(stop_node.supports_action(accesskit::Action::Click));
    assert!(stop_node.bounds().is_some());

    let tab_node = fallback_by_id[&AccessKitBridge::tab_node_id(tab_id)];
    assert!(tab_node.supports_action(accesskit::Action::Focus));
    assert!(tab_node.supports_action(accesskit::Action::Click));
    assert!(tab_node.bounds().is_some());

    // Live egui bounds overlay takes precedence over fallback bounds.
    let mut live_bounds = BTreeMap::new();
    let custom_url_rect = ViewportBounds::new(100.0, 12.0, 540.0, 32.0);
    live_bounds.insert(AccessKitBridge::URL_BAR_NODE_ID, custom_url_rect);
    assert!(bridge.set_chrome_bounds(&live_bounds));
    assert!(!bridge.set_chrome_bounds(&live_bounds));

    let live_update = bridge.build_tree_update_for_bridge(&snapshot);
    let live_url = live_update
        .nodes
        .iter()
        .find(|(id, _)| *id == AccessKitBridge::URL_BAR_NODE_ID)
        .map(|(_, node)| node)
        .expect("url node");
    assert_eq!(live_url.bounds(), Some(custom_url_rect.to_accesskit_rect()));
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_bridge_resolves_auxiliary_panel_focus_targets_with_root_fallback() {
    use crate::shell::HeadlessUiShell;
    use browser_core::ViewportSize;

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );

    let cases = [
        (
            ChromeFocusTarget::TranslationOverrideSection,
            AccessKitBridge::TRANSLATION_OVERRIDE_SECTION_NODE_ID,
        ),
        (
            ChromeFocusTarget::TranslationOverrideLanguageInput,
            AccessKitBridge::TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID,
        ),
        (
            ChromeFocusTarget::MediaEditorPanel,
            AccessKitBridge::MEDIA_EDITOR_SECTION_NODE_ID,
        ),
        (
            ChromeFocusTarget::MetadataInspectorPanel,
            AccessKitBridge::METADATA_INSPECTOR_SECTION_NODE_ID,
        ),
    ];

    for (target, expected_id) in cases {
        shell.set_focus(target);
        let present_snapshot = shell.accessibility_snapshot();
        let present_update = AccessKitBridge::build_tree_update(&present_snapshot);
        assert_eq!(present_update.focus, expected_id);

        // When the auxiliary section is absent from the snapshot, focus falls back to ROOT_NODE_ID.
        let mut absent_snapshot = present_snapshot;
        absent_snapshot.translation_override = None;
        absent_snapshot.media_editor = None;
        absent_snapshot.metadata_inspector = None;
        let absent_update = AccessKitBridge::build_tree_update(&absent_snapshot);
        assert_eq!(absent_update.focus, AccessKitBridge::ROOT_NODE_ID);
    }
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_bridge_emits_viewport_group_role_and_non_empty_description() {
    use crate::shell::HeadlessUiShell;
    use browser_core::ViewportSize;

    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );

    let mut group = ViewportAccessibilityNode::new(10, ViewportNodeRole::Group, "Shipping");
    group.children = vec![11, 12];
    group.lang = "fr-FR".to_owned();

    let mut described =
        ViewportAccessibilityNode::new(11, ViewportNodeRole::TextBox, "Postal Code");
    described.description = Some("  Five-digit numeric code  ".to_owned());
    described.lang = "fr-FR".to_owned();

    let mut blank_desc = ViewportAccessibilityNode::new(12, ViewportNodeRole::Button, "Continue");
    blank_desc.description = Some("   ".to_owned());
    blank_desc.lang = "en-US".to_owned();

    let mut nodes = BTreeMap::new();
    nodes.insert(10, group);
    nodes.insert(11, described);
    nodes.insert(12, blank_desc);

    let subtree = ViewportAccessibilitySubtree {
        url: "https://checkout.example".to_owned(),
        title: "Checkout".to_owned(),
        root_ids: vec![10],
        nodes,
        focus_order: vec![11, 12],
        focused_node_id: None,
        viewport_rect: None,
        scale_factor: 1.0,
        lang: "fr-FR".to_owned(),
        ..Default::default()
    };
    shell.mount_viewport_accessibility(subtree);

    let snapshot = shell.accessibility_snapshot();
    let update = AccessKitBridge::build_tree_update(&snapshot);
    let by_id: BTreeMap<accesskit::NodeId, &accesskit::Node> =
        update.nodes.iter().map(|(id, node)| (*id, node)).collect();

    let viewport_host = by_id[&AccessKitBridge::WEB_VIEWPORT_NODE_ID];
    assert_eq!(viewport_host.language(), Some("fr-FR"));

    let ak_group = by_id[&AccessKitBridge::viewport_node_id(10)];
    assert_eq!(ak_group.role(), accesskit::Role::Group);
    assert_eq!(ak_group.label(), Some("Shipping"));
    assert_eq!(ak_group.language(), Some("fr-FR"));

    let ak_described = by_id[&AccessKitBridge::viewport_node_id(11)];
    assert_eq!(ak_described.description(), Some("Five-digit numeric code"));
    assert_eq!(ak_described.language(), Some("fr-FR"));

    let ak_blank = by_id[&AccessKitBridge::viewport_node_id(12)];
    assert_eq!(ak_blank.description(), None);
    assert_eq!(ak_blank.language(), Some("en-US"));
}

#[test]
fn viewport_subtree_reclamps_scroll_offsets_on_viewport_resize() {
    use std::collections::BTreeMap;

    use browser_core::ViewportSize;

    use crate::SafeAreaInsets;

    let small_layout = ResponsiveLayout::from_viewport(
        ViewportSize::new(1280, 900, 1.0),
        SafeAreaInsets::default(),
    );
    let mut btn = ViewportAccessibilityNode::new(42, ViewportNodeRole::Button, "Submit");
    // Document y=600 scrolled down by 300 => viewport y=300.
    btn.viewport_bounds = Some(ViewportBounds::new(20.0, 300.0, 100.0, 40.0));
    let mut nodes = BTreeMap::new();
    nodes.insert(42, btn);

    let mut subtree = ViewportAccessibilitySubtree {
        url: "https://scroll.example".to_owned(),
        title: "Scroll Test".to_owned(),
        root_ids: vec![42],
        nodes,
        focus_order: vec![42],
        viewport_rect: Some(small_layout.web_viewport_rect),
        scale_factor: 1.0,
        scroll_x: 0.0,
        scroll_y: 300.0,
        max_scroll_x: 0.0,
        max_scroll_y: 400.0,
        ..Default::default()
    };
    assert!(subtree.is_scrollable());
    subtree.translate_bounds(&small_layout);
    assert_eq!(subtree.scroll_y, 300.0);

    // Grow viewport height by 300px: max_scroll_y shrinks from 400 to 100, so scroll_y clamps from
    // 300 to 100 and viewport_bounds.y shifts by +(300 - 100) = +200 (to 500).
    let tall_layout = ResponsiveLayout::from_viewport(
        ViewportSize::new(1280, 1200, 1.0),
        SafeAreaInsets::default(),
    );
    subtree.translate_bounds(&tall_layout);
    assert!((subtree.max_scroll_y - 100.0).abs() < 0.5);
    assert!((subtree.scroll_y - 100.0).abs() < 0.5);
    let updated_btn = &subtree.nodes[&42];
    let vb = updated_btn.viewport_bounds.expect("viewport bounds");
    let wb = updated_btn.window_bounds.expect("window bounds");
    assert!((vb.y - 500.0).abs() < 0.5);
    assert!((wb.y - (tall_layout.web_viewport_rect.y as f32 + vb.y)).abs() < 0.5);
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_bridge_scales_viewport_child_bounds_to_physical_pixels_at_hidpi() {
    use std::collections::BTreeMap;

    use browser_core::{ControlMode, HandoffState, ViewportSize};

    use crate::{HeadlessUiShell, UiShell};

    for scale in [1.0_f32, 1.5_f32, 2.0_f32] {
        let mut shell = HeadlessUiShell::new(
            ViewportSize::new(1280, 800, scale),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        let layout = shell.layout();
        let mut btn = ViewportAccessibilityNode::new(7, ViewportNodeRole::Button, "Pay");
        btn.viewport_bounds = Some(ViewportBounds::new(40.0, 120.0, 160.0, 44.0));
        let mut nodes = BTreeMap::new();
        nodes.insert(7, btn);

        let subtree = ViewportAccessibilitySubtree {
            url: "https://hidpi.example".to_owned(),
            title: "HiDPI".to_owned(),
            root_ids: vec![7],
            nodes,
            focus_order: vec![7],
            viewport_rect: Some(layout.web_viewport_rect),
            scale_factor: scale,
            ..Default::default()
        };
        shell.mount_viewport_accessibility(subtree);
        let snapshot = shell.accessibility_snapshot();

        // Simulate live desktop egui physical chrome_bounds scaled by `scale`.
        let vp_origin_x = layout.web_viewport_rect.x as f32 * scale;
        let vp_origin_y = layout.web_viewport_rect.y as f32 * scale;
        let vp_w = layout.web_viewport_rect.width as f32 * scale;
        let vp_h = layout.web_viewport_rect.height as f32 * scale;
        let mut chrome_bounds = BTreeMap::new();
        chrome_bounds.insert(
            AccessKitBridge::WEB_VIEWPORT_NODE_ID,
            ViewportBounds::new(vp_origin_x, vp_origin_y, vp_w, vp_h),
        );

        let update =
            AccessKitBridge::build_tree_update_with_bounds(&snapshot, Some(&chrome_bounds));
        let by_id: BTreeMap<_, _> = update.nodes.iter().map(|(id, n)| (*id, n)).collect();
        let ak_btn = by_id[&AccessKitBridge::viewport_node_id(7)];
        let rect = ak_btn.bounds().expect("viewport child must have bounds");

        let expected_x0 = f64::from(vp_origin_x + 40.0 * scale);
        let expected_y0 = f64::from(vp_origin_y + 120.0 * scale);
        let expected_x1 = expected_x0 + f64::from(160.0 * scale);
        let expected_y1 = expected_y0 + f64::from(44.0 * scale);
        assert!(
            (rect.x0 - expected_x0).abs() < 0.01
                && (rect.y0 - expected_y0).abs() < 0.01
                && (rect.x1 - expected_x1).abs() < 0.01
                && (rect.y1 - expected_y1).abs() < 0.01,
            "scale={scale}: got {rect:?}, expected ({expected_x0}..{expected_x1}, {expected_y0}..{expected_y1})"
        );
    }
}

#[test]
fn programmatic_focus_node_supports_focus_action_and_tab_continuation() {
    let mut doc = ViewportAccessibilityNode::new(1, ViewportNodeRole::Document, "Docs");
    doc.children = vec![10, 2, 3, 20];

    let mut start_target = ViewportAccessibilityNode::new(10, ViewportNodeRole::Region, "Start");
    start_target.focusable = false;
    start_target.programmatically_focusable = true;

    let nav_link = ViewportAccessibilityNode::new(2, ViewportNodeRole::Link, "Navigation");

    let mut main_target = ViewportAccessibilityNode::new(3, ViewportNodeRole::Main, "Main Content");
    main_target.focusable = false;
    main_target.programmatically_focusable = true;
    main_target.children = vec![4, 5];

    let first_btn = ViewportAccessibilityNode::new(4, ViewportNodeRole::Button, "First Action");

    let mut disabled_target =
        ViewportAccessibilityNode::new(5, ViewportNodeRole::Region, "Disabled Region");
    disabled_target.focusable = false;
    disabled_target.programmatically_focusable = true;
    disabled_target.disabled = true;

    let mut end_target = ViewportAccessibilityNode::new(20, ViewportNodeRole::Region, "End");
    end_target.focusable = false;
    end_target.programmatically_focusable = true;

    assert!(main_target.can_receive_focus());
    assert!(!main_target.can_receive_sequential_focus());
    assert!(!disabled_target.can_receive_focus());
    assert!(!disabled_target.can_receive_sequential_focus());
    assert!(first_btn.can_receive_focus());
    assert!(first_btn.can_receive_sequential_focus());

    let mut nodes = std::collections::BTreeMap::new();
    for node in [
        doc,
        start_target,
        nav_link,
        main_target,
        first_btn,
        disabled_target,
        end_target,
    ] {
        nodes.insert(node.id, node);
    }

    let subtree = ViewportAccessibilitySubtree {
        url: "https://a11y.example/skip".to_owned(),
        title: "Docs".to_owned(),
        root_ids: vec![1],
        nodes,
        focus_order: vec![2, 4],
        ..Default::default()
    };

    // Sequential boundaries skip tabindex="-1" nodes.
    assert_eq!(subtree.first_focusable(), Some(2));
    assert_eq!(subtree.last_focusable(), Some(4));
    assert!(subtree.is_focusable(3));
    assert!(!subtree.is_focusable(5));

    // Tab / Shift+Tab from a focused tabindex="-1" node continues to adjacent sequential focusables.
    assert_eq!(subtree.next_focusable(3), Some(4));
    assert_eq!(subtree.previous_focusable(3), Some(2));
    assert_eq!(subtree.previous_focusable(10), None);
    assert_eq!(subtree.next_focusable(10), Some(2));
    assert_eq!(subtree.next_focusable(20), None);
    assert_eq!(subtree.previous_focusable(20), Some(4));

    // Shell Focus action succeeds on tabindex="-1" and Tab/Shift+Tab continues cleanly.
    let mut shell = crate::HeadlessUiShell::new(
        browser_core::ViewportSize::new(1280, 800, 1.0),
        browser_core::HandoffState::Active {
            mode: browser_core::ControlMode::HumanGui,
        },
    );
    shell.mount_viewport_accessibility(subtree);

    let focus_outcome = shell.handle_input_command(crate::InputEvent::AccessibilityAction {
        target_node_id: VIEWPORT_NODE_ID_BASE + 3,
        action: crate::AccessibilityActionKind::Focus,
    });
    assert_eq!(
        focus_outcome,
        crate::InputOutcome::FocusChanged {
            target: ChromeFocusTarget::ViewportNode(3),
        }
    );

    let disabled_outcome = shell.handle_input_command(crate::InputEvent::AccessibilityAction {
        target_node_id: VIEWPORT_NODE_ID_BASE + 5,
        action: crate::AccessibilityActionKind::Focus,
    });
    assert_eq!(disabled_outcome, crate::InputOutcome::Unhandled);

    let tab_forward = shell.handle_input_command(crate::InputEvent::FocusNext);
    assert_eq!(
        tab_forward,
        crate::InputOutcome::FocusChanged {
            target: ChromeFocusTarget::ViewportNode(4),
        }
    );

    // Re-focus tabindex="-1" and verify Shift+Tab goes backward to node 2.
    let _ = shell.handle_input_command(crate::InputEvent::AccessibilityAction {
        target_node_id: VIEWPORT_NODE_ID_BASE + 3,
        action: crate::AccessibilityActionKind::Focus,
    });
    let tab_backward = shell.handle_input_command(crate::InputEvent::FocusPrevious);
    assert_eq!(
        tab_backward,
        crate::InputOutcome::FocusChanged {
            target: ChromeFocusTarget::ViewportNode(2),
        }
    );

    #[cfg(feature = "accesskit")]
    {
        let snapshot = shell.accessibility_snapshot();
        let update = AccessKitBridge::build_tree_update(&snapshot);
        let by_id: BTreeMap<_, _> = update.nodes.iter().map(|(id, n)| (*id, n)).collect();
        let ak_main = by_id[&AccessKitBridge::viewport_node_id(3)];
        assert!(
            ak_main.supports_action(accesskit::Action::Focus),
            "enabled visible tabindex=-1 node must expose AccessKit Action::Focus"
        );
        let ak_disabled = by_id[&AccessKitBridge::viewport_node_id(5)];
        assert!(
            !ak_disabled.supports_action(accesskit::Action::Focus),
            "disabled tabindex=-1 node must not expose AccessKit Action::Focus"
        );
    }
}

#[test]
fn tabindex_minus_one_traversal_skips_non_hidden_descendants_of_hidden_containers() {
    let mut doc = ViewportAccessibilityNode::new(1, ViewportNodeRole::Document, "Docs");
    doc.children = vec![2, 3, 4, 6, 7];

    let before_link = ViewportAccessibilityNode::new(2, ViewportNodeRole::Link, "Before");

    let mut before_target =
        ViewportAccessibilityNode::new(3, ViewportNodeRole::Main, "Before Hidden");
    before_target.focusable = false;
    before_target.programmatically_focusable = true;

    let mut hidden_container =
        ViewportAccessibilityNode::new(4, ViewportNodeRole::Region, "Hidden Container");
    hidden_container.hidden = true;
    hidden_container.children = vec![5];

    let mut hidden_child_btn =
        ViewportAccessibilityNode::new(5, ViewportNodeRole::Button, "Hidden Child Button");
    hidden_child_btn.children = vec![51];

    let hidden_grandchild_link =
        ViewportAccessibilityNode::new(51, ViewportNodeRole::Link, "Hidden Grandchild Link");

    let mut after_target =
        ViewportAccessibilityNode::new(6, ViewportNodeRole::Region, "After Hidden");
    after_target.focusable = false;
    after_target.programmatically_focusable = true;

    let after_btn = ViewportAccessibilityNode::new(7, ViewportNodeRole::Button, "After");

    // Unreferenced orphan hidden container whose non-hidden child has a smaller ID (50 < 200).
    let mut orphan_hidden_parent =
        ViewportAccessibilityNode::new(200, ViewportNodeRole::Region, "Orphan Hidden Parent");
    orphan_hidden_parent.hidden = true;
    orphan_hidden_parent.children = vec![50];

    let orphan_hidden_child =
        ViewportAccessibilityNode::new(50, ViewportNodeRole::Button, "Orphan Hidden Child");

    let mut nodes = std::collections::BTreeMap::new();
    for node in [
        doc,
        before_link,
        before_target,
        hidden_container,
        hidden_child_btn,
        hidden_grandchild_link,
        after_target,
        after_btn,
        orphan_hidden_parent,
        orphan_hidden_child,
    ] {
        nodes.insert(node.id, node);
    }

    let mut subtree = ViewportAccessibilitySubtree {
        url: "https://a11y.example/hidden-subtree".to_owned(),
        title: "Hidden Subtree".to_owned(),
        root_ids: vec![1],
        nodes,
        focus_order: vec![2, 7],
        ..Default::default()
    };

    // Tab forward from node 3 must skip non-hidden descendants (5, 51) inside hidden container 4.
    assert_eq!(subtree.next_focusable(3), Some(7));
    assert_eq!(subtree.previous_focusable(3), Some(2));

    // Shift+Tab backward from node 6 must skip non-hidden descendants (5, 51) inside hidden container 4.
    assert_eq!(subtree.previous_focusable(6), Some(2));
    // Tab forward from node 6 must land on node 7 and never leak orphan hidden child 50.
    assert_eq!(subtree.next_focusable(6), Some(7));

    // Even when no visible sequential focusable follows node 6, hidden descendants (5, 51, 50)
    // must never be leaked at the end of document order.
    if let Some(after) = subtree.nodes.get_mut(&7) {
        after.disabled = true;
    }
    assert_eq!(subtree.next_focusable(3), None);
    assert_eq!(subtree.next_focusable(6), None);
}
