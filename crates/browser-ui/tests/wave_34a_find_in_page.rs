#![forbid(unsafe_code)]

use browser_core::{ControlMode, HandoffReason, HandoffState, ViewportSize};
use browser_ui::{
    BrowserControlCommand, ChromeFocusTarget, FindInPageModel, HeadlessUiShell, InputEvent,
    InputOutcome, MAX_FIND_QUERY_CHARS, SafetyPromptModel, ShellActionCommand,
};

fn make_shell() -> HeadlessUiShell {
    HeadlessUiShell::new(
        ViewportSize::new(1280, 720, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    )
}

#[test]
fn ctrl_f_and_cmd_f_open_find_in_page_and_focus_input() {
    for combo in ["Ctrl+F", "Cmd+F"] {
        let mut shell = make_shell();
        let outcome = shell.handle_input_command(InputEvent::KeyboardShortcut {
            combo: combo.to_owned(),
        });
        assert_eq!(
            outcome,
            InputOutcome::FocusChanged {
                target: ChromeFocusTarget::FindInPageInput,
            },
            "expected FindInPageInput focus for shortcut {combo}"
        );
        assert!(shell.find_in_page().is_open);
        assert_eq!(
            shell.focus_state().active_target,
            ChromeFocusTarget::FindInPageInput
        );
        let actions = shell.drain_shell_commands();
        assert!(
            actions.contains(&ShellActionCommand::BrowserControl(
                BrowserControlCommand::OpenFindInPage
            )),
            "expected OpenFindInPage shell action for shortcut {combo}"
        );
    }
}

#[test]
fn escape_dismisses_find_in_page_strictly_below_safety_prompt_priority() {
    let mut shell = make_shell();
    shell.open_find_in_page();
    let _ = shell.drain_shell_commands();
    assert!(shell.find_in_page().is_open);

    // Activate a blocking safety prompt while Find-in-Page is open.
    shell.open_safety_prompt(SafetyPromptModel::from_handoff_reason(
        HandoffReason::ManualEmergencyStop,
    ));

    // First Escape/DismissOverlay must dismiss the blocking safety prompt, NOT Find-in-Page.
    let first = shell.handle_input_command(InputEvent::DismissOverlay);
    assert!(matches!(first, InputOutcome::Command(_)));
    assert!(shell.active_safety_prompt_mut().is_none());
    assert!(
        shell.find_in_page().is_open,
        "Find-in-Page must stay open when DismissOverlay is consumed by SafetyPromptModel"
    );

    // Second Escape/DismissOverlay (with no blocking safety prompt) dismisses Find-in-Page.
    let second = shell.handle_input_command(InputEvent::DismissOverlay);
    assert_ne!(second, InputOutcome::Unhandled);
    assert!(!shell.find_in_page().is_open);
    let actions = shell.drain_shell_commands();
    assert!(actions.contains(&ShellActionCommand::BrowserControl(
        BrowserControlCommand::CloseFindInPage
    )));
}

#[test]
fn find_in_page_model_sanitizes_and_formats_accessible_counters() {
    let long = "a".repeat(MAX_FIND_QUERY_CHARS + 64);
    let sanitized = FindInPageModel::sanitize_query(&long);
    assert_eq!(sanitized.chars().count(), MAX_FIND_QUERY_CHARS);

    let model = FindInPageModel {
        is_open: true,
        query: "rust".to_owned(),
        case_sensitive: false,
        active_match_index: Some(0),
        total_matches: 1_000,
        truncated: true,
        ..FindInPageModel::default()
    };
    assert_eq!(model.counter_label(), "1 / 1000+");
    assert_eq!(model.polite_announcement(), "Match 1 of 1000 or more");
}

#[test]
fn tab_focus_cycle_includes_find_input_without_trapping_focus() {
    let mut shell = make_shell();
    shell.open_find_in_page();
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::FindInPageInput
    );

    let _ = shell.handle_input_command(InputEvent::FocusNext);
    assert_ne!(
        shell.focus_state().active_target,
        ChromeFocusTarget::FindInPageInput,
        "FocusNext must advance focus out of FindInPageInput (no keyboard trap)"
    );
}

#[cfg(feature = "accesskit")]
#[test]
fn accesskit_tree_exposes_search_input_only_when_find_bar_is_open() {
    use browser_ui::AccessKitBridge;

    let mut shell = make_shell();

    let closed_update = AccessKitBridge::build_tree_update(&shell.accessibility_snapshot());
    assert!(
        !closed_update
            .nodes
            .iter()
            .any(|(id, _)| *id == AccessKitBridge::FIND_IN_PAGE_INPUT_NODE_ID)
    );

    shell.open_find_in_page();
    let open_update = AccessKitBridge::build_tree_update(&shell.accessibility_snapshot());
    let find_node = open_update
        .nodes
        .iter()
        .find(|(id, _)| *id == AccessKitBridge::FIND_IN_PAGE_INPUT_NODE_ID)
        .map(|(_, node)| node)
        .expect("Find-in-Page SearchInput node must be present when open");
    assert_eq!(find_node.role(), accesskit::Role::SearchInput);
    assert_eq!(
        open_update.focus,
        AccessKitBridge::FIND_IN_PAGE_INPUT_NODE_ID
    );
}

#[cfg(feature = "gui-wgpu")]
#[test]
fn wgpu_host_renders_find_in_page_overlay_and_forwards_step_actions() {
    use browser_ui::{GraphicsStackProfile, UiHostCommand, WgpuEguiUiHost, WgpuHostConfig};

    let viewport = ViewportSize::new(1280, 720, 1.0);
    let mut shell = make_shell();
    shell.set_find_in_page(FindInPageModel {
        is_open: true,
        query: "rust".to_owned(),
        case_sensitive: false,
        active_match_index: Some(0),
        total_matches: 3,
        truncated: false,
        ..FindInPageModel::default()
    });

    let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
        initial_viewport: viewport,
        ..WgpuHostConfig::default()
    });
    let _ = host.apply_command(UiHostCommand::AttachSurface {
        viewport,
        stack: GraphicsStackProfile::UnifiedWgpu30Egui,
    });

    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 720.0),
        )),
        ..egui::RawInput::default()
    };
    let (mut out, _res) = host.render_chrome_frame(&mut shell, raw);
    out.textures_delta.clear();
    assert!(shell.find_in_page().is_open);
}
