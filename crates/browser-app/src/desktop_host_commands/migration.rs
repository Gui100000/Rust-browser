//! Desktop bookmarks, browsing history, and encrypted profile bundle import/export handlers.

use browser_migrator::ExportSelection;

use crate::BrowserApp;
use crate::desktop_host::record_redacted_desktop_error;

/// Exports bookmarks as Netscape HTML and updates desktop migration feedback state.
pub(crate) fn apply_desktop_export_bookmarks_html(
    app: &mut BrowserApp,
    errors: &mut Vec<String>,
) -> bool {
    match app.export_bookmarks_html() {
        Ok(html) => {
            let bytes = html.len();
            let count = app.bookmark_store().list().len();
            let status = format!("Exported {count} bookmarks as Netscape HTML ({bytes} bytes).");
            let fb = app.ui_mut().migration_feedback_mut();
            fb.bookmarks_export = Some(html);
            fb.bookmarks_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.bookmarks_export",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().bookmarks_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

/// Imports bookmarks from Netscape HTML and updates desktop migration feedback state.
pub(crate) fn apply_desktop_import_bookmarks_html(
    app: &mut BrowserApp,
    html: &str,
    errors: &mut Vec<String>,
) -> bool {
    match app.import_bookmarks_html(html) {
        Ok(count) => {
            let status = format!("Imported {count} bookmarks from Netscape HTML.");
            app.ui_mut().migration_feedback_mut().bookmarks_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.bookmarks_import",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().bookmarks_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

/// Exports bookmarks as CSV and updates desktop migration feedback state.
pub(crate) fn apply_desktop_export_bookmarks_csv(
    app: &mut BrowserApp,
    errors: &mut Vec<String>,
) -> bool {
    match app.export_bookmarks_csv() {
        Ok(csv_data) => {
            let bytes = csv_data.len();
            let count = app.bookmark_store().list().len();
            let status = format!("Exported {count} bookmarks as CSV ({bytes} bytes).");
            let fb = app.ui_mut().migration_feedback_mut();
            fb.bookmarks_export = Some(csv_data);
            fb.bookmarks_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.bookmarks_export",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().bookmarks_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

/// Imports bookmarks from CSV and updates desktop migration feedback state.
pub(crate) fn apply_desktop_import_bookmarks_csv(
    app: &mut BrowserApp,
    csv_data: &str,
    errors: &mut Vec<String>,
) -> bool {
    match app.import_bookmarks_csv(csv_data) {
        Ok(count) => {
            let status = format!("Imported {count} bookmarks from CSV.");
            app.ui_mut().migration_feedback_mut().bookmarks_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.bookmarks_import",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().bookmarks_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

/// Exports browsing history entries as CSV and updates desktop migration feedback state.
pub(crate) fn apply_desktop_export_history_csv(
    app: &mut BrowserApp,
    errors: &mut Vec<String>,
) -> bool {
    match app.export_history_csv() {
        Ok(csv_data) => {
            let bytes = csv_data.len();
            let count = app.browsing_history_store().list().len();
            let status = format!("Exported {count} history entries as CSV ({bytes} bytes).");
            let fb = app.ui_mut().migration_feedback_mut();
            fb.history_export = Some(csv_data);
            fb.history_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.history_export",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().history_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

/// Imports browsing history entries from CSV and updates desktop migration feedback state.
pub(crate) fn apply_desktop_import_history_csv(
    app: &mut BrowserApp,
    csv_data: &str,
    errors: &mut Vec<String>,
) -> bool {
    match app.import_history_csv(csv_data) {
        Ok(count) => {
            let status = format!("Imported {count} history entries from CSV.");
            app.ui_mut().migration_feedback_mut().history_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.history_import",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().history_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

/// Exports an encrypted profile bundle and updates desktop migration feedback state.
pub(crate) fn apply_desktop_export_encrypted_bundle(
    app: &mut BrowserApp,
    passphrase: &str,
    include_bookmarks: bool,
    include_history: bool,
    include_settings: bool,
    errors: &mut Vec<String>,
) -> bool {
    let selection = ExportSelection {
        include_bookmarks,
        include_history,
        include_settings,
    };
    match app.export_encrypted_profile_bundle(passphrase, selection) {
        Ok(encoded) => {
            let bytes = encoded.len();
            let status = format!("Created encrypted profile bundle ({bytes} bytes).");
            let fb = app.ui_mut().migration_feedback_mut();
            fb.bundle_export = Some(encoded);
            fb.bundle_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.bundle_export",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().bundle_status = Some(user_msg.clone());
            errors.push(user_msg);
        }
    }
    false
}

/// Imports an encrypted profile bundle and updates desktop migration feedback state.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_desktop_import_encrypted_bundle(
    app: &mut BrowserApp,
    payload: &str,
    passphrase: &str,
    include_bookmarks: bool,
    include_history: bool,
    include_settings: bool,
    errors: &mut Vec<String>,
) -> bool {
    let selection = ExportSelection {
        include_bookmarks,
        include_history,
        include_settings,
    };
    match app.import_encrypted_profile_bundle(payload, passphrase, selection) {
        Ok((bookmarks, history, settings_applied)) => {
            let settings_label = if settings_applied {
                "settings updated"
            } else {
                "settings unchanged"
            };
            let status = format!(
                "Restored encrypted profile bundle ({bookmarks} bookmarks, {history} history entries, {settings_label})."
            );
            app.ui_mut().migration_feedback_mut().bundle_status = Some(status.clone());
            app.ui_mut().announce_polite_status(status);
            settings_applied
        }
        Err(err) => {
            let user_msg = record_redacted_desktop_error(
                app,
                "desktop.migration.bundle_import",
                &err.to_string(),
            );
            app.ui_mut().migration_feedback_mut().bundle_status = Some(user_msg.clone());
            errors.push(user_msg);
            false
        }
    }
}
