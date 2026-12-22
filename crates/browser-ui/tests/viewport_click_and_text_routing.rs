//! Headless `egui` tests verifying desktop viewport primary click sensing and
//! keyboard `Event::Text` / `Backspace` routing to focused editable viewport nodes.

#![cfg(feature = "gui-wgpu")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use browser_core::{ControlMode, HandoffReason, HandoffState, ViewportSize};
use browser_ui::{
    BrowserDrawerKind, ChromeDrawerInputState, ChromeFocusTarget, ChromeRenderAction,
    HeadlessUiShell, SafetyPromptModel, SurfaceAttachmentState, ViewportAccessibilityNode,
    ViewportAccessibilitySubtree, ViewportNodeRole, render_desktop_chrome,
};

fn seed_editable_viewport_node(shell: &mut HeadlessUiShell, node_id: u64, multiline: bool) {
    let mut node =
        ViewportAccessibilityNode::new(node_id, ViewportNodeRole::TextBox, "Search input");
    node.multiline = multiline;
    node.focusable = true;
    let mut nodes = BTreeMap::new();
    nodes.insert(node_id, node);
    shell.mount_viewport_accessibility(ViewportAccessibilitySubtree {
        url: "https://example.test/".to_owned(),
        title: "Test".to_owned(),
        root_ids: vec![node_id],
        nodes,
        focus_order: vec![node_id],
        focused_node_id: Some(node_id),
        ..Default::default()
    });
    shell.set_focus(ChromeFocusTarget::ViewportNode(node_id));
}

#[test]
fn headless_egui_routes_text_and_backspace_to_focused_input_without_stealing_shortcuts() {
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    seed_editable_viewport_node(&mut shell, 42, false);

    let ctx = egui::Context::default();
    let mut drawer_inputs = ChromeDrawerInputState::default();
    let mut actions = Vec::new();
    let mut out = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1280.0, 800.0),
            )),
            events: vec![
                egui::Event::Text("rust!".to_owned()),
                egui::Event::Key {
                    key: egui::Key::Backspace,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            ..Default::default()
        },
        |ui| {
            let res = render_desktop_chrome(
                ui,
                &mut shell,
                SurfaceAttachmentState::Detached,
                None,
                &mut drawer_inputs,
            );
            actions = res.actions;
        },
    );
    out.textures_delta.clear();

    assert!(
        actions.iter().any(|a| matches!(
            a,
            ChromeRenderAction::ViewportTextInput { text, backspace_count }
            if text == "rust!" && *backspace_count == 0
        )),
        "expected ViewportTextInput with text='rust!', got: {actions:?}"
    );
    assert!(
        actions.iter().any(|a| matches!(
            a,
            ChromeRenderAction::ViewportTextInput { text, backspace_count }
            if text.is_empty() && *backspace_count == 1
        )),
        "expected ViewportTextInput with backspace_count=1, got: {actions:?}"
    );

    // Ctrl+L must still focus the address bar and not be stolen by viewport text input.
    let mut out2 = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1280.0, 800.0),
            )),
            events: vec![egui::Event::Key {
                key: egui::Key::L,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::CTRL,
            }],
            ..Default::default()
        },
        |ui| {
            let _ = render_desktop_chrome(
                ui,
                &mut shell,
                SurfaceAttachmentState::Detached,
                None,
                &mut drawer_inputs,
            );
        },
    );
    out2.textures_delta.clear();
    assert_eq!(shell.focus_state().active_target, ChromeFocusTarget::UrlBar);
}

#[test]
fn headless_egui_blocks_viewport_text_input_when_drawer_or_safety_prompt_is_active() {
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    seed_editable_viewport_node(&mut shell, 99, true);

    // Z-layer 2 drawer owning focus blocks viewport text routing.
    shell.open_drawer(BrowserDrawerKind::Bookmarks);
    shell.set_focus(ChromeFocusTarget::BookmarksDrawer);
    let ctx = egui::Context::default();
    let mut drawer_inputs = ChromeDrawerInputState::default();
    let mut actions = Vec::new();
    let mut out = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1280.0, 800.0),
            )),
            events: vec![egui::Event::Text("blocked".to_owned())],
            ..Default::default()
        },
        |ui| {
            let res = render_desktop_chrome(
                ui,
                &mut shell,
                SurfaceAttachmentState::Detached,
                None,
                &mut drawer_inputs,
            );
            actions = res.actions;
        },
    );
    out.textures_delta.clear();
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, ChromeRenderAction::ViewportTextInput { .. })),
        "drawer must block ViewportTextInput"
    );

    // Z-layer 1 safety prompt blocks text routing even if viewport node was focused.
    shell.close_drawer();
    shell.set_focus(ChromeFocusTarget::ViewportNode(99));
    shell.open_safety_prompt(SafetyPromptModel::from_handoff_reason(
        HandoffReason::PaymentConfirmation,
    ));
    let mut prompt_actions = Vec::new();
    let mut out2 = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1280.0, 800.0),
            )),
            events: vec![egui::Event::Text("blocked".to_owned())],
            ..Default::default()
        },
        |ui| {
            let res = render_desktop_chrome(
                ui,
                &mut shell,
                SurfaceAttachmentState::Detached,
                None,
                &mut drawer_inputs,
            );
            prompt_actions = res.actions;
        },
    );
    out2.textures_delta.clear();
    assert!(
        !prompt_actions
            .iter()
            .any(|a| matches!(a, ChromeRenderAction::ViewportTextInput { .. })),
        "safety prompt must block ViewportTextInput"
    );
}

#[test]
fn headless_egui_render_desktop_chrome_emits_click_viewport_on_primary_click() {
    let mut shell = HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    let ctx = egui::Context::default();
    let mut drawer_inputs = ChromeDrawerInputState::default();

    // Warm-up frame so CentralPanel lays out its rect.
    let mut out1 = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1280.0, 800.0),
            )),
            ..Default::default()
        },
        |ui| {
            let _ = render_desktop_chrome(
                ui,
                &mut shell,
                SurfaceAttachmentState::Detached,
                None,
                &mut drawer_inputs,
            );
        },
    );
    out1.textures_delta.clear();

    // Primary click in the center of the central viewport (640, 420).
    let click_pos = egui::pos2(640.0, 420.0);
    let mut click_actions = Vec::new();
    let mut out2 = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1280.0, 800.0),
            )),
            events: vec![
                egui::Event::PointerMoved(click_pos),
                egui::Event::PointerButton {
                    pos: click_pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
                egui::Event::PointerButton {
                    pos: click_pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            ..Default::default()
        },
        |ui| {
            let out = render_desktop_chrome(
                ui,
                &mut shell,
                SurfaceAttachmentState::Detached,
                None,
                &mut drawer_inputs,
            );
            click_actions = out.actions;
        },
    );
    out2.textures_delta.clear();

    assert!(
        click_actions.iter().any(|a| matches!(
            a,
            ChromeRenderAction::ClickViewport { local_x, local_y }
            if *local_x > 0.0 && *local_y > 0.0
        )),
        "expected ClickViewport action from primary click in central panel, got: {click_actions:?}"
    );
}
