//! Desktop `egui` keyboard router, deterministic widget `egui::Id` registry, live chrome
//! bounding-box capture, and bidirectional `egui` <-> [`crate::shell::HeadlessUiShell`] focus
//! synchronization.

mod dispatch;
mod focus;
mod router;
mod shortcuts;

pub(crate) use self::focus::{
    active_open_drawer_target, find_in_page_egui_id, is_focus_in_open_drawer, record_chrome_bounds,
    safety_prompt_message_egui_id, sync_egui_focus_from_shell, translation_language_egui_id,
    url_bar_egui_id,
};
pub(crate) use self::router::route_desktop_keyboard_events;
pub(crate) use self::shortcuts::format_egui_shortcut_combo;
