//! Desktop `egui` keyboard router, deterministic widget `egui::Id` registry, live chrome
//! bounding-box capture, and bidirectional `egui` <-> [`HeadlessUiShell`] focus synchronization.

use crate::accessibility::{ChromeFocusTarget, ViewportBounds, ViewportNodeRole};
use crate::browsing::BrowserDrawerKind;
use crate::input::{
    ArrowDirection, InputEvent, InputOutcome, ShellActionCommand, ShortcutAction, UiCommand,
    VIEWPORT_ZOOM_STEP_FACTOR,
};
use crate::safety_prompt::PreAuthDecisionCommand;
use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult};
use crate::wgpu_host::drawers::ChromeDrawerInputState;

/// Deterministic `egui::Id` for the desktop top-bar URL / omnibox [`egui::TextEdit`].
#[must_use]
pub(crate) fn url_bar_egui_id() -> egui::Id {
    egui::Id::unique("rust_browser_url_bar_input")
}

/// Deterministic `egui::Id` for the safety-prompt Human -> Agent message [`egui::TextEdit`].
#[must_use]
pub(crate) fn safety_prompt_message_egui_id() -> egui::Id {
    egui::Id::unique("rust_browser_safety_prompt_human_message")
}

/// Deterministic `egui::Id` for the Settings drawer BCP-47 custom translation language input.
#[must_use]
pub(crate) fn translation_language_egui_id() -> egui::Id {
    egui::Id::unique("rust_browser_translation_override_lang_input")
}

/// Deterministic `egui::Id` for the floating Find-in-Page search [`egui::TextEdit`].
#[must_use]
pub(crate) fn find_in_page_egui_id() -> egui::Id {
    egui::Id::unique("rust_browser_find_in_page_input")
}

/// Records the live physical-pixel bounding rectangle of a rendered `egui` chrome widget into
/// `result.chrome_bounds` **only** when `shell.is_accessibility_attached()` is `true`.
///
/// When accessibility is detached (e.g., Headless Grounding mode), this performs zero allocations.
pub(crate) fn record_chrome_bounds(
    ui: &egui::Ui,
    shell: &HeadlessUiShell,
    result: &mut ChromeRenderResult,
    node_id: accesskit::NodeId,
    rect: egui::Rect,
) {
    if !shell.is_accessibility_attached() {
        return;
    }
    let ppp = ui.ctx().pixels_per_point();
    if !ppp.is_finite() || ppp <= 0.0 || !rect.is_finite() {
        return;
    }
    let w = (rect.width() * ppp).max(0.0);
    let h = (rect.height() * ppp).max(0.0);
    if w <= 0.0 || h <= 0.0 {
        return;
    }
    result.chrome_bounds.insert(
        node_id,
        ViewportBounds::new(rect.min.x * ppp, rect.min.y * ppp, w, h),
    );
}

/// Returns the [`ChromeFocusTarget`] of the currently open right-hand drawer, if any,
/// matching the exact panel priority order in `render_desktop_chrome`.
#[must_use]
pub(crate) fn active_open_drawer_target(
    shell: &HeadlessUiShell,
    drawer_state: &ChromeDrawerInputState,
) -> Option<ChromeFocusTarget> {
    if drawer_state.settings_open {
        Some(ChromeFocusTarget::SettingsPanel)
    } else if drawer_state.media_editor_open {
        Some(ChromeFocusTarget::MediaEditorPanel)
    } else if drawer_state.metadata_inspector_open {
        Some(ChromeFocusTarget::MetadataInspectorPanel)
    } else if shell.is_tab_context_panel_open() {
        Some(ChromeFocusTarget::TabContextPanel)
    } else {
        shell.active_drawer().map(|d| match d {
            BrowserDrawerKind::Bookmarks => ChromeFocusTarget::BookmarksDrawer,
            BrowserDrawerKind::History => ChromeFocusTarget::HistoryDrawer,
            BrowserDrawerKind::Downloads => ChromeFocusTarget::DownloadsDrawer,
            BrowserDrawerKind::AiInspector => ChromeFocusTarget::AiInspectorPanel,
            BrowserDrawerKind::ActionLog => ChromeFocusTarget::ActionLogPanel,
        })
    }
}

/// Returns `true` when keyboard focus is currently on an open right-hand drawer landmark
/// (and no blocking safety prompt modal is active).
#[must_use]
pub(crate) fn is_focus_in_open_drawer(
    shell: &HeadlessUiShell,
    drawer_state: &ChromeDrawerInputState,
) -> bool {
    if shell.active_safety_prompt().is_some() {
        return false;
    }
    let Some(open_target) = active_open_drawer_target(shell, drawer_state) else {
        return false;
    };
    let active = shell.focus_state().active_target;
    if active == open_target {
        return true;
    }
    matches!(
        (open_target, active),
        (
            ChromeFocusTarget::SettingsPanel | ChromeFocusTarget::AiInspectorPanel,
            ChromeFocusTarget::TranslationOverrideSection
                | ChromeFocusTarget::TranslationOverrideLanguageInput
        )
    )
}

/// Synchronizes `egui` keyboard focus on text-input and active-drawer widgets with
/// `shell.focus_state()`.
///
/// When focus is inside an open right-hand drawer, existing `egui` widget focus within that
/// drawer is preserved instead of being surrendered on non-text chrome targets.
pub(crate) fn sync_egui_focus_from_shell(
    ctx: &egui::Context,
    shell: &HeadlessUiShell,
    drawer_state: &ChromeDrawerInputState,
) {
    let url_id = url_bar_egui_id();
    let msg_id = safety_prompt_message_egui_id();
    let lang_id = translation_language_egui_id();
    let find_id = find_in_page_egui_id();

    let in_open_drawer = is_focus_in_open_drawer(shell, drawer_state);
    let desired_text_id = match shell.focus_state().active_target {
        ChromeFocusTarget::UrlBar => Some(url_id),
        ChromeFocusTarget::SafetyPromptMessageInput => Some(msg_id),
        ChromeFocusTarget::TranslationOverrideLanguageInput => Some(lang_id),
        ChromeFocusTarget::FindInPageInput if shell.find_in_page().is_open => Some(find_id),
        _ => None,
    };

    ctx.memory_mut(|mem| {
        mem.move_focus(egui::FocusDirection::None);
        if let Some(target_id) = desired_text_id {
            if !mem.has_focus(target_id) {
                mem.request_focus(target_id);
            }
        } else if in_open_drawer {
            for id in [url_id, msg_id, find_id] {
                if mem.has_focus(id) {
                    mem.surrender_focus(id);
                }
            }
            let focused_in_drawer = mem
                .focused()
                .is_some_and(|id| id != url_id && id != msg_id && id != find_id);
            if !focused_in_drawer && let Some(first_id) = drawer_state.first_focusable_id {
                mem.request_focus(first_id);
            }
        } else {
            for id in [url_id, msg_id, lang_id, find_id] {
                if mem.has_focus(id) {
                    mem.surrender_focus(id);
                }
            }
            if let Some(focused_id) = mem.focused()
                && drawer_state.contains_focusable(focused_id)
            {
                mem.surrender_focus(focused_id);
            }
        }
    });
}

/// Returns `(is_editable, is_multiline)` when `shell.focus_state().active_target` is a
/// [`ChromeFocusTarget::ViewportNode`] backed by an enabled, visible, non-read-only editable
/// text control in the mounted viewport accessibility subtree.
fn focused_viewport_editable_state(shell: &HeadlessUiShell) -> (bool, bool) {
    let ChromeFocusTarget::ViewportNode(node_id) = shell.focus_state().active_target else {
        return (false, false);
    };
    let Some(node) = shell
        .viewport_accessibility()
        .and_then(|sub| sub.nodes.get(&node_id))
    else {
        return (false, false);
    };
    let editable = !node.disabled
        && !node.hidden
        && !node.read_only
        && matches!(
            node.role,
            ViewportNodeRole::TextBox
                | ViewportNodeRole::Search
                | ViewportNodeRole::ComboBox
                | ViewportNodeRole::SpinButton
        );
    (editable, editable && node.multiline)
}

/// Frame-level desktop keyboard router invoked at the start of `render_desktop_chrome`.
///
/// Inspects pressed `egui::Event::Key` and `egui::Event::Text` events, translates them into
/// [`InputEvent`]s for [`HeadlessUiShell::handle_input_command`] or
/// [`ChromeRenderAction::ViewportTextInput`] when an editable webpage node owns focus, consumes
/// intercepted shortcuts, `Tab`, `Shift+Tab`, `Escape`, and viewport text events from
/// `egui::InputState` before widget rendering, and routes any resulting [`UiCommand`]s into
/// `result.actions` or `shell.push_shell_command(...)`.
pub(crate) fn route_desktop_keyboard_events(
    ui: &egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) -> bool {
    let wants_kb = ui.ctx().egui_wants_keyboard_input();
    let events: Vec<egui::Event> = ui.ctx().input(|i| i.events.clone());
    let mut consumed_indices: Vec<usize> = Vec::new();
    let mut focus_changed = false;

    for (idx, event) in events.iter().enumerate() {
        let (viewport_node_editable, viewport_node_multiline) =
            focused_viewport_editable_state(shell);
        let can_route_viewport_text = viewport_node_editable
            && !wants_kb
            && shell.active_safety_prompt().is_none()
            && !is_focus_in_open_drawer(shell, drawer_state)
            && !(!shell.layout().show_tab_sidebar
                && (shell.is_tab_drawer_open() || shell.active_drawer().is_some()));

        if let egui::Event::Text(text) = event {
            if can_route_viewport_text && !text.is_empty() {
                result.actions.push(ChromeRenderAction::ViewportTextInput {
                    text: text.clone(),
                    backspace_count: 0,
                });
                consumed_indices.push(idx);
            }
            continue;
        }

        let egui::Event::Key {
            key,
            pressed: true,
            modifiers,
            ..
        } = event
        else {
            continue;
        };

        let has_cmd_or_ctrl = modifiers.ctrl || modifiers.mac_cmd || modifiers.command;
        let has_non_shift_modifier = has_cmd_or_ctrl || modifiers.alt;

        // 1. Unmodified Escape always dismisses safety prompts, host-owned panels, or shell drawers.
        if *key == egui::Key::Escape && !has_non_shift_modifier && !modifiers.shift {
            if handle_escape_dismissal(shell, drawer_state, result) {
                consumed_indices.push(idx);
                focus_changed = true;
            }
            continue;
        }

        // 1b. Enter / Shift+Enter inside the open Find-in-Page input steps matches with wrap-around
        //     (strictly below blocking SafetyPromptModel priority).
        if *key == egui::Key::Enter
            && !has_non_shift_modifier
            && shell.active_safety_prompt().is_none()
            && shell.find_in_page().is_open
            && (shell.focus_state().active_target == ChromeFocusTarget::FindInPageInput
                || ui.ctx().memory(|m| m.has_focus(find_in_page_egui_id())))
        {
            if modifiers.shift {
                shell.find_previous_match();
            } else {
                shell.find_next_match();
            }
            consumed_indices.push(idx);
            continue;
        }

        // 2. Tab / Shift+Tab (without Ctrl/Alt/Cmd) drives WCAG 2.2 focus order without focus traps.
        //    When focus is inside an open right-hand drawer (and no safety prompt modal is active),
        //    delegate inner widget traversal to `egui` and intercept only at the first/last widget
        //    boundary to exit cleanly to the adjacent chrome landmark.
        if *key == egui::Key::Tab && !has_non_shift_modifier {
            if is_focus_in_open_drawer(shell, drawer_state)
                && !drawer_state.focusable_ids.is_empty()
            {
                let focused_id = ui.ctx().memory(|m| m.focused());
                let at_exit_boundary = if modifiers.shift {
                    focused_id.is_some() && focused_id == drawer_state.first_focusable_id
                } else {
                    focused_id.is_some() && focused_id == drawer_state.last_focusable_id
                };
                let inside_drawer_widgets = focused_id.is_some_and(|id| {
                    id != url_bar_egui_id() && id != safety_prompt_message_egui_id()
                });

                if !inside_drawer_widgets {
                    // Focus is on the drawer landmark itself (not yet on an inner widget):
                    // enter cleanly at the first (Tab) or last (Shift+Tab) focusable widget.
                    let entry_id = if modifiers.shift {
                        drawer_state.last_focusable_id
                    } else {
                        drawer_state.first_focusable_id
                    };
                    if let Some(target_id) = entry_id {
                        let active_target = shell.focus_state().active_target;
                        shell.set_focus(active_target);
                        ui.ctx().memory_mut(|mem| {
                            mem.move_focus(egui::FocusDirection::None);
                            mem.request_focus(target_id);
                        });
                        consumed_indices.push(idx);
                        continue;
                    }
                } else if !at_exit_boundary {
                    // Delegate inner drawer Tab / Shift+Tab directly to `egui`.
                    let active_target = shell.focus_state().active_target;
                    shell.set_focus(active_target);
                    continue;
                }
                // Boundary reached: surrender inner drawer focus and advance `HeadlessUiShell`.
                if let Some(id) = focused_id {
                    ui.ctx().memory_mut(|mem| {
                        mem.move_focus(egui::FocusDirection::None);
                        mem.surrender_focus(id);
                    });
                }
            }

            let input_ev = if modifiers.shift {
                InputEvent::FocusPrevious
            } else {
                InputEvent::FocusNext
            };
            let outcome = shell.handle_input_command(input_ev);
            if outcome != InputOutcome::Unhandled {
                // If top-level landmark traversal landed on the right-drawer slot (`SettingsPanel`)
                // while another right-hand drawer is open, align focus to that open drawer and
                // seed `egui` focus on its first (Tab) or last (Shift+Tab) inner widget.
                if shell.active_safety_prompt().is_none()
                    && shell.focus_state().active_target == ChromeFocusTarget::SettingsPanel
                    && let Some(open_target) = active_open_drawer_target(shell, drawer_state)
                {
                    if open_target != ChromeFocusTarget::SettingsPanel {
                        shell.set_focus(open_target);
                    }
                    let entry_id = if modifiers.shift {
                        drawer_state.last_focusable_id
                    } else {
                        drawer_state.first_focusable_id
                    };
                    if let Some(target_id) = entry_id {
                        ui.ctx().memory_mut(|mem| {
                            mem.move_focus(egui::FocusDirection::None);
                            mem.request_focus(target_id);
                        });
                    }
                }
                route_input_outcome(ui.ctx(), shell, outcome, None, result);
                consumed_indices.push(idx);
                focus_changed = true;
            }
            continue;
        }

        // 3. Shortcut lookup: modifier shortcuts always route (even when TextEdit or a webpage
        //    input has focus); unmodified named shortcuts route only when neither a chrome
        //    TextEdit nor an editable webpage ViewportNode owns keyboard input.
        if (has_non_shift_modifier || (!wants_kb && !can_route_viewport_text))
            && let Some(combo) = format_egui_shortcut_combo(*key, *modifiers)
            && let Some(action) = shell.settings().shortcuts.resolve_combo(&combo)
        {
            if shell.active_safety_prompt().is_none() && is_shell_drawer_shortcut(action) {
                drawer_state.settings_open = false;
                drawer_state.media_editor_open = false;
                drawer_state.metadata_inspector_open = false;
                drawer_state.previous_focus = None;
            }
            let outcome = shell.handle_input_command(InputEvent::KeyboardShortcut { combo });
            if outcome != InputOutcome::Unhandled {
                route_input_outcome(ui.ctx(), shell, outcome, None, result);
                consumed_indices.push(idx);
                focus_changed = true;
            }
            continue;
        }

        // 3b. Editable webpage ViewportNode key handling: Backspace deletes the trailing scalar
        //     value, multiline Enter inserts a newline, and Space is left for `egui::Event::Text`
        //     instead of triggering `ActivateFocused`.
        if can_route_viewport_text && !has_non_shift_modifier {
            if *key == egui::Key::Backspace && !modifiers.shift {
                result.actions.push(ChromeRenderAction::ViewportTextInput {
                    text: String::new(),
                    backspace_count: 1,
                });
                consumed_indices.push(idx);
                continue;
            }
            if *key == egui::Key::Enter && !modifiers.shift && viewport_node_multiline {
                result.actions.push(ChromeRenderAction::ViewportTextInput {
                    text: "\n".to_owned(),
                    backspace_count: 0,
                });
                consumed_indices.push(idx);
                continue;
            }
            if *key == egui::Key::Space && !modifiers.shift {
                continue;
            }
        }

        // 4. Unmodified arrow keys and Enter/Space when no TextEdit wants keyboard input
        //    and focus is not delegated to an open right-hand drawer.
        if !wants_kb
            && !has_non_shift_modifier
            && !modifiers.shift
            && !is_focus_in_open_drawer(shell, drawer_state)
        {
            let nav_event = match key {
                egui::Key::ArrowUp => Some(InputEvent::ArrowMove {
                    direction: ArrowDirection::Up,
                }),
                egui::Key::ArrowDown => Some(InputEvent::ArrowMove {
                    direction: ArrowDirection::Down,
                }),
                egui::Key::ArrowLeft => Some(InputEvent::ArrowMove {
                    direction: ArrowDirection::Left,
                }),
                egui::Key::ArrowRight => Some(InputEvent::ArrowMove {
                    direction: ArrowDirection::Right,
                }),
                egui::Key::Enter | egui::Key::Space => Some(InputEvent::ActivateFocused),
                _ => None,
            };
            if let Some(ev) = nav_event {
                let focused_pre_auth = if matches!(ev, InputEvent::ActivateFocused) {
                    match shell.focus_state().active_target {
                        ChromeFocusTarget::SafetyPromptAction(action_idx) => shell
                            .active_safety_prompt()
                            .and_then(|prompt| prompt.actions.get(action_idx))
                            .and_then(|action| action.pre_auth_decision),
                        _ => None,
                    }
                } else {
                    None
                };
                let outcome = shell.handle_input_command(ev);
                if outcome != InputOutcome::Unhandled {
                    route_input_outcome(ui.ctx(), shell, outcome, focused_pre_auth, result);
                    consumed_indices.push(idx);
                    focus_changed = true;
                }
            }
        }
    }

    if !consumed_indices.is_empty() {
        ui.ctx().input_mut(|i| {
            let mut idx = 0usize;
            i.events.retain(|_| {
                let keep = !consumed_indices.contains(&idx);
                idx += 1;
                keep
            });
        });
    }

    if focus_changed {
        sync_egui_focus_from_shell(ui.ctx(), shell, drawer_state);
    }
    focus_changed
}

fn handle_escape_dismissal(
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
) -> bool {
    // Priority 1: Blocking modal safety prompt always takes precedence.
    if shell.active_safety_prompt().is_some() {
        let outcome = shell.handle_input_command(InputEvent::DismissOverlay);
        if outcome == InputOutcome::Command(UiCommand::DismissSafetyPrompt) {
            result.actions.push(ChromeRenderAction::DismissSafetyPrompt);
            return true;
        }
        return outcome != InputOutcome::Unhandled;
    }

    // Priority 1b: Floating Find-in-Page bar closes on Escape below blocking safety prompts.
    if shell.find_in_page().is_open {
        shell.close_find_in_page();
        return true;
    }

    // Priority 2: Host-owned right-hand panels (Settings, Media Editor, Metadata Inspector).
    if drawer_state.settings_open
        || drawer_state.media_editor_open
        || drawer_state.metadata_inspector_open
    {
        drawer_state.settings_open = false;
        drawer_state.media_editor_open = false;
        drawer_state.metadata_inspector_open = false;
        if let Some(prev) = drawer_state.previous_focus.take() {
            shell.set_focus(prev);
        }
        return true;
    }

    // Priority 3: Shell-owned drawers / Tab Context / overlays.
    let outcome = shell.handle_input_command(InputEvent::DismissOverlay);
    outcome != InputOutcome::Unhandled
}

fn route_input_outcome(
    ctx: &egui::Context,
    shell: &mut HeadlessUiShell,
    outcome: InputOutcome,
    pre_auth: Option<PreAuthDecisionCommand>,
    result: &mut ChromeRenderResult,
) {
    if let InputOutcome::Command(cmd) = outcome {
        match cmd {
            UiCommand::EmergencyStop => {
                result.actions.push(ChromeRenderAction::EmergencyStop);
            }
            UiCommand::RequestControlMode { mode } => {
                result
                    .actions
                    .push(ChromeRenderAction::RequestControlMode(mode));
            }
            UiCommand::FocusUrlBar => {
                ctx.memory_mut(|m| m.request_focus(url_bar_egui_id()));
            }
            UiCommand::DismissSafetyPrompt => {
                result.actions.push(ChromeRenderAction::DismissSafetyPrompt);
            }
            UiCommand::SelectTab { tab_id } => {
                result.actions.push(ChromeRenderAction::SelectTab(tab_id));
            }
            UiCommand::ResolveSafetyPrompt { action } => {
                result
                    .actions
                    .push(ChromeRenderAction::ResolveSafetyPrompt { action, pre_auth });
            }
            UiCommand::ZoomIn => {
                result.actions.push(ChromeRenderAction::ZoomViewport {
                    delta: VIEWPORT_ZOOM_STEP_FACTOR,
                });
            }
            UiCommand::ZoomOut => {
                result.actions.push(ChromeRenderAction::ZoomViewport {
                    delta: 1.0 / VIEWPORT_ZOOM_STEP_FACTOR,
                });
            }
            UiCommand::ResetZoom => {
                result.actions.push(ChromeRenderAction::ResetViewportZoom);
            }
            other => {
                shell.push_shell_command(ShellActionCommand::Core(other));
            }
        }
    }
}

const fn is_shell_drawer_shortcut(action: ShortcutAction) -> bool {
    matches!(
        action,
        ShortcutAction::ToggleBookmarksDrawer
            | ShortcutAction::ToggleHistoryDrawer
            | ShortcutAction::ToggleDownloadsDrawer
            | ShortcutAction::ToggleAiInspector
            | ShortcutAction::ToggleActionLog
            | ShortcutAction::ToggleTabContextPanel
    )
}

/// Formats an `egui::Key` + `egui::Modifiers` pair into the canonical combo string accepted by
/// [`crate::ShortcutMap::resolve_combo`] (for example `"Ctrl+L"`, `"Cmd+L"`, `"Ctrl+Shift+Escape"`,
/// `"Alt+Left"`).
#[must_use]
pub(crate) fn format_egui_shortcut_combo(
    key: egui::Key,
    modifiers: egui::Modifiers,
) -> Option<String> {
    let key_name = egui_key_to_shortcut_name(key)?;
    let mut parts: Vec<&'static str> = Vec::with_capacity(5);
    if modifiers.ctrl {
        parts.push("Ctrl");
    } else if modifiers.mac_cmd || modifiers.command {
        parts.push("Cmd");
    }
    if modifiers.alt {
        parts.push("Alt");
    }
    if modifiers.shift {
        parts.push("Shift");
    }
    parts.push(key_name);
    Some(parts.join("+"))
}

const fn egui_key_to_shortcut_name(key: egui::Key) -> Option<&'static str> {
    match key {
        egui::Key::A => Some("A"),
        egui::Key::B => Some("B"),
        egui::Key::C => Some("C"),
        egui::Key::D => Some("D"),
        egui::Key::E => Some("E"),
        egui::Key::F => Some("F"),
        egui::Key::G => Some("G"),
        egui::Key::H => Some("H"),
        egui::Key::I => Some("I"),
        egui::Key::J => Some("J"),
        egui::Key::K => Some("K"),
        egui::Key::L => Some("L"),
        egui::Key::M => Some("M"),
        egui::Key::N => Some("N"),
        egui::Key::O => Some("O"),
        egui::Key::P => Some("P"),
        egui::Key::Q => Some("Q"),
        egui::Key::R => Some("R"),
        egui::Key::S => Some("S"),
        egui::Key::T => Some("T"),
        egui::Key::U => Some("U"),
        egui::Key::V => Some("V"),
        egui::Key::W => Some("W"),
        egui::Key::X => Some("X"),
        egui::Key::Y => Some("Y"),
        egui::Key::Z => Some("Z"),
        egui::Key::Num0 => Some("0"),
        egui::Key::Num1 => Some("1"),
        egui::Key::Num2 => Some("2"),
        egui::Key::Num3 => Some("3"),
        egui::Key::Num4 => Some("4"),
        egui::Key::Num5 => Some("5"),
        egui::Key::Num6 => Some("6"),
        egui::Key::Num7 => Some("7"),
        egui::Key::Num8 => Some("8"),
        egui::Key::Num9 => Some("9"),
        egui::Key::Escape => Some("Escape"),
        egui::Key::Tab => Some("Tab"),
        egui::Key::Enter => Some("Enter"),
        egui::Key::Space => Some("Space"),
        egui::Key::Backspace => Some("Backspace"),
        egui::Key::Delete => Some("Delete"),
        egui::Key::ArrowLeft => Some("Left"),
        egui::Key::ArrowRight => Some("Right"),
        egui::Key::ArrowUp => Some("Up"),
        egui::Key::ArrowDown => Some("Down"),
        egui::Key::Home => Some("Home"),
        egui::Key::End => Some("End"),
        egui::Key::PageUp => Some("PageUp"),
        egui::Key::PageDown => Some("PageDown"),
        egui::Key::F1 => Some("F1"),
        egui::Key::F2 => Some("F2"),
        egui::Key::F3 => Some("F3"),
        egui::Key::F4 => Some("F4"),
        egui::Key::F5 => Some("F5"),
        egui::Key::F6 => Some("F6"),
        egui::Key::F7 => Some("F7"),
        egui::Key::F8 => Some("F8"),
        egui::Key::F9 => Some("F9"),
        egui::Key::F10 => Some("F10"),
        egui::Key::F11 => Some("F11"),
        egui::Key::F12 => Some("F12"),
        egui::Key::OpenBracket => Some("["),
        egui::Key::CloseBracket => Some("]"),
        egui::Key::Plus => Some("+"),
        egui::Key::Equals => Some("="),
        egui::Key::Minus => Some("-"),
        _ => None,
    }
}
