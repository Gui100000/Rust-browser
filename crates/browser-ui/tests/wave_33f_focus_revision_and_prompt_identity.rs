#![forbid(unsafe_code)]

//! Unit tests for Wave 33F monotonic `HeadlessUiShell::focus_revision` tracking and
//! in-place Safety Prompt language synchronization.

use browser_core::{ControlMode, HandoffReason, HandoffState, ViewportSize};
use browser_ui::{
    BrowserDrawerKind, ChromeFocusTarget, HeadlessUiShell, InputEvent, SafetyPromptModel,
};

fn new_shell() -> HeadlessUiShell {
    HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    )
}

#[test]
fn focus_revision_increments_monotonically_on_set_focus_and_overlay_transitions() {
    let mut shell = new_shell();
    assert_eq!(shell.focus_revision(), 0);
    assert_eq!(shell.last_synced_app_focus_revision(), None);

    shell.set_focus(ChromeFocusTarget::BackButton);
    assert_eq!(shell.focus_revision(), 1);

    // Explicit set_focus to the same target still advances the revision so app focus commands
    // propagate once even when app.ui() already held that target.
    shell.set_focus(ChromeFocusTarget::BackButton);
    assert_eq!(shell.focus_revision(), 2);

    shell.open_safety_prompt(SafetyPromptModel::from_handoff_reason(
        HandoffReason::PaymentConfirmation,
    ));
    assert_eq!(shell.focus_revision(), 3);

    shell.dismiss_safety_prompt();
    assert_eq!(shell.focus_revision(), 4);

    shell.open_drawer(BrowserDrawerKind::Bookmarks);
    assert_eq!(shell.focus_revision(), 5);

    shell.close_drawer();
    assert_eq!(shell.focus_revision(), 6);

    // Cloning captures the current revision as the baseline synced app focus revision.
    let cloned = shell.clone();
    assert_eq!(cloned.focus_revision(), 6);
    assert_eq!(cloned.last_synced_app_focus_revision(), Some(6));
}

#[test]
fn sync_active_safety_prompt_lang_preserves_draft_focus_and_announcement_sequence() {
    let mut shell = new_shell();
    shell.open_safety_prompt(SafetyPromptModel::from_handoff_reason(
        HandoffReason::CaptchaDetected,
    ));
    let seq_before = shell.announcement_sequence();

    let _ = shell.handle_input_command(InputEvent::SetSafetyPromptHumanMessage {
        message: "Solving CAPTCHA now".to_owned(),
    });
    let _ = shell.handle_input_command(InputEvent::FocusNext);
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::SafetyPromptAction(1)
    );
    assert_eq!(
        shell
            .active_safety_prompt()
            .expect("active prompt")
            .focused_action_index,
        1
    );

    shell.sync_active_safety_prompt_lang("es-ES");

    let prompt = shell.active_safety_prompt().expect("active prompt");
    assert_eq!(prompt.lang, "es-ES");
    assert_eq!(prompt.announcement.lang, "es-ES");
    assert_eq!(prompt.human_message_draft, "Solving CAPTCHA now");
    assert_eq!(prompt.focused_action_index, 1);
    assert_eq!(
        shell.focus_state().active_target,
        ChromeFocusTarget::SafetyPromptAction(1)
    );
    assert_eq!(shell.announcement_sequence(), seq_before);
}
