//! Shell action command draining, core UI dispatch, settings/privacy, migration, and action-log
//! export handlers for the desktop host.

mod action_log_export;
mod migration;
mod shell_drain;
mod ui_and_privacy;

pub(crate) use action_log_export::{
    apply_desktop_clear_action_log_export, apply_desktop_save_action_log_export,
};
#[allow(unused_imports)]
pub(crate) use action_log_export::{default_action_log_export_dir, save_action_log_export_to_dir};
pub(crate) use migration::{
    apply_desktop_export_bookmarks_csv, apply_desktop_export_bookmarks_html,
    apply_desktop_export_encrypted_bundle, apply_desktop_export_history_csv,
    apply_desktop_import_bookmarks_csv, apply_desktop_import_bookmarks_html,
    apply_desktop_import_encrypted_bundle, apply_desktop_import_history_csv,
};
pub(crate) use shell_drain::drain_live_shell_commands;
pub(crate) use ui_and_privacy::{
    apply_desktop_clear_browsing_data, apply_desktop_clear_history,
    apply_desktop_request_control_mode, apply_desktop_revoke_all_pre_authorizations,
    apply_desktop_revoke_pre_authorization, apply_desktop_toggle_tab_expanded,
    apply_desktop_viewport_capture_to_media_editor,
};
