//! Frame-level desktop `egui` keyboard event router for shortcuts, WCAG 2.2 focus traversal,
//! Escape dismissal, Find-in-Page navigation, and editable viewport text routing.

use crate::accessibility::ChromeFocusTarget;
use crate::input::{ArrowDirection, InputEvent, InputOutcome};
use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::chrome::{ChromeRenderAction, ChromeRenderResult};
use crate::wgpu_host::drawers::ChromeDrawerInputState;

use super::dispatch::{handle_escape_dismissal, is_shell_drawer_shortcut, route_input_outcome};
use super::focus::focused_viewport_editable_state;
use super::{
    active_open_drawer_target, find_in_page_egui_id, format_egui_shortcut_combo,
    is_focus_in_open_drawer, safety_prompt_message_egui_id, sync_egui_focus_from_shell,
    url_bar_egui_id,
};

/// Frame-level desktop keyboard router invoked at the start of `render_desktop_chrome`.
///
/// Inspects pressed `egui::Event::Key` and `egui::Event::Text` events, translates them into
/// [`InputEvent`]s for [`HeadlessUiShell::handle_input_command`] or
/// [`ChromeRenderAction::ViewportTextInput`] when an editable webpage node owns focus, consumes
/// intercepted shortcuts, `Tab`, `Shift+Tab`, `Escape`, and viewport text events from
/// `egui::InputState` before widget rendering, and routes any resulting
/// [`crate::input::UiCommand`]s into `result.actions` or `shell.push_shell_command(...)`.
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
