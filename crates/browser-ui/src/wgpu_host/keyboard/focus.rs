//! Deterministic widget `egui::Id` registry, live chrome bounding-box capture, and
//! bidirectional `egui` <-> [`HeadlessUiShell`] focus synchronization.

use crate::accessibility::{ChromeFocusTarget, ViewportBounds, ViewportNodeRole};
use crate::browsing::BrowserDrawerKind;
use crate::shell::HeadlessUiShell;
use crate::wgpu_host::chrome::ChromeRenderResult;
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
pub(super) fn focused_viewport_editable_state(shell: &HeadlessUiShell) -> (bool, bool) {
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
