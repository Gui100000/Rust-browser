//! Safe local disk export and preview clearing for the desktop Action Log viewer.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use browser_core::action_log::ActionLogFileFormat;
use browser_core::path_guard::{ensure_safe_output_dir, open_private_output_file};
use browser_core::redact_sensitive_text;

use crate::BrowserApp;
use crate::desktop_host::record_redacted_desktop_error;

static ACTION_LOG_EXPORT_SAVE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Clears the retained Action Log export preview and status on authoritative [`BrowserApp`] state
/// so [`crate::desktop_host::sync_shell_from_app`] does not restore it on the next frame.
pub(crate) fn apply_desktop_clear_action_log_export(app: &mut BrowserApp) -> bool {
    app.ui_mut().action_log_viewer_mut().clear_last_export();
    false
}

/// Resolves the safe local export directory for desktop Action Log disk exports.
pub(crate) fn default_action_log_export_dir(app: &BrowserApp) -> PathBuf {
    if let Some(parent) = app
        .config_path()
        .and_then(Path::parent)
        .filter(|dir| !dir.as_os_str().is_empty())
    {
        parent.join("exports")
    } else {
        std::env::temp_dir().join("rust-browser-action-log-exports")
    }
}

/// Saves the retained redacted Action Log export payload to a local file inside the safe export
/// directory, rejecting symlinked directories/files via `std::fs::symlink_metadata` and recording
/// the saved path or a concise redacted error in `last_export_status`.
pub(crate) fn apply_desktop_save_action_log_export(
    app: &mut BrowserApp,
    errors: &mut Vec<String>,
) -> bool {
    let export_dir = default_action_log_export_dir(app);
    save_action_log_export_to_dir(app, &export_dir, errors)
}

/// Saves the retained redacted Action Log export payload into `export_dir` using symlink-safe
/// directory validation and private file creation.
pub(crate) fn save_action_log_export_to_dir(
    app: &mut BrowserApp,
    export_dir: &Path,
    errors: &mut Vec<String>,
) -> bool {
    let (format, payload) = {
        let viewer = app.ui().action_log_viewer();
        let (Some(format), Some(payload)) = (
            viewer.last_export_format,
            viewer.last_export_payload.as_deref(),
        ) else {
            let status = "No exported action log to save. Export JSON or NDJSON first.".to_owned();
            app.ui_mut()
                .action_log_viewer_mut()
                .set_last_export_status(Some(status));
            return false;
        };
        (format, payload.to_owned())
    };

    let (ext, format_label) = match format {
        ActionLogFileFormat::Json => ("json", "JSON"),
        ActionLogFileFormat::Ndjson => ("ndjson", "NDJSON"),
    };

    if let Err(err) = ensure_safe_output_dir(export_dir, "action log export directory") {
        record_action_log_save_error(app, &err.to_string(), errors);
        return false;
    }

    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = ACTION_LOG_EXPORT_SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
    let target_path = export_dir.join(format!("action-log-export-{ts_ms}-{seq}.{ext}"));

    let write_result = open_private_output_file(&target_path, "action log export file")
        .and_then(|mut file| file.write_all(payload.as_bytes()));

    match write_result {
        Ok(()) => {
            let status = format!(
                "Saved redacted {format_label} export to {}",
                target_path.display()
            );
            app.ui_mut()
                .action_log_viewer_mut()
                .set_last_export_status(Some(status.clone()));
            app.ui_mut().announce_polite_status(status);
        }
        Err(err) => {
            record_action_log_save_error(app, &err.to_string(), errors);
        }
    }
    false
}

fn record_action_log_save_error(app: &mut BrowserApp, raw_error: &str, errors: &mut Vec<String>) {
    let user_msg = record_redacted_desktop_error(app, "desktop.action_log_save", raw_error);
    let redacted = redact_sensitive_text(raw_error.trim());
    let concise = format!("Save failed: {redacted}");
    app.ui_mut()
        .action_log_viewer_mut()
        .set_last_export_status(Some(concise));
    errors.push(user_msg);
}
