//! Plain-language desktop error formatter mapping [`CoreError`] variants and desktop action
//! contexts to concise, actionable status-bar copy without exposing internal `desktop.*` keys
//! or raw Rust error display strings.

use browser_core::CoreError;

/// Formats [`CoreError`] variants and desktop GUI action contexts into concise plain-language
/// user-facing error messages paired with short recovery hints.
pub(crate) struct DesktopErrorFormatter;

impl DesktopErrorFormatter {
    /// Maps every [`CoreError`] variant to plain-language user copy with a recovery hint.
    #[must_use]
    pub(crate) const fn format_core_error(err: &CoreError) -> &'static str {
        match err {
            CoreError::TabNotFound(_) => {
                "That tab is no longer open. Select another tab or open a new one."
            }
            CoreError::ConfigError(_) => {
                "Could not save settings. Check your values and try again."
            }
            CoreError::WaitingForHuman => {
                "Waiting for your approval before continuing. Review the safety prompt or take manual control."
            }
            CoreError::TaintBlocked(_) => {
                "Action blocked to protect your session from untrusted page content. Review the page or retry manually."
            }
            CoreError::InvalidTransition(_) => {
                "That action is not available right now. Try again after the current step finishes."
            }
            CoreError::NavigationBlocked(_) => {
                "Navigation blocked by security policy. Check the address and try a public HTTPS URL."
            }
            CoreError::NavigationFailed(_) => {
                "Unable to load page. Check your connection or select Reload."
            }
            CoreError::SkillParseError(_) => {
                "Could not read that skill file. Check the file format and try again."
            }
            CoreError::HookBlocked(_) => {
                "Action blocked by a browser safety rule. Review your settings or retry manually."
            }
        }
    }

    /// Maps non-[`CoreError`] desktop GUI action contexts to plain-language user copy with a
    /// short recovery hint, without exposing raw `desktop.*` keys or technical error strings.
    #[must_use]
    pub(crate) fn format_action_error(action_kind: &str, raw_error: &str) -> &'static str {
        match action_kind {
            "desktop.browser_control" => {
                "Unable to complete browser navigation. Check the address or select Reload."
            }
            "desktop.select_tab" => {
                "Could not switch to that tab. Select another tab or open a new one."
            }
            "desktop.toggle_tab_expanded" => {
                "Could not update the tab group view. Try selecting the tab again."
            }
            "desktop.viewport_link" if raw_error.contains("URL scheme is not allowed") => {
                "Link navigation was blocked because this URL scheme is not allowed. Try a public HTTPS link."
            }
            "desktop.viewport_link" if raw_error.contains("blocked by browser security policy") => {
                "Link navigation was blocked by browser security policy. Check the address and try a public HTTPS link."
            }
            "desktop.viewport_link" => "Could not open that link. Check the address or try again.",
            "desktop.viewport_frame" => {
                "Could not update the page display. Try reloading the page."
            }
            "desktop.host_bridge" => {
                "Could not reach the desktop window host. Try the action again."
            }
            "desktop.resolve_safety_prompt" => {
                "Could not apply your safety decision. Review the prompt and try again."
            }
            "desktop.take_manual_control" => {
                "Could not switch to manual control right now. Try again."
            }
            "desktop.resume_agent" => {
                "Could not resume the AI agent right now. Check the safety status and try again."
            }
            "desktop.resolve_async_handoff" => {
                "Could not complete the handoff update. Check the mode indicator and try again."
            }
            "desktop.pre_auth_decision" | "desktop.pre_auth_decision_with_message" => {
                "Could not save your approval decision. Review the prompt and try again."
            }
            "desktop.update_settings" if raw_error.contains("rejected by security policy") => {
                "Settings update rejected by security policy. Required safety protections cannot be disabled."
            }
            "desktop.update_settings" => {
                "Could not save settings. Changes apply to this session only; check permissions and try again."
            }
            "desktop.toggle_bookmark" => "Could not update the bookmark. Try again.",
            "desktop.remove_bookmark" => {
                "Could not remove the bookmark. Refresh the Bookmarks panel and try again."
            }
            "desktop.remove_history_entry" => {
                "Could not remove the history entry. Refresh the History panel and try again."
            }
            "desktop.cancel_download" => {
                "Could not cancel the download. Check the Downloads panel and try again."
            }
            "desktop.remove_download" => {
                "Could not remove the download from the list. Refresh the Downloads panel and try again."
            }
            "desktop.revoke_pre_authorization" => {
                "Could not revoke that permission. Refresh Settings and try again."
            }
            "desktop.tab_context" => "Could not update the tab context. Try again.",
            "desktop.ai_inspector" => "Could not complete the AI Inspector action. Try again.",
            "desktop.translation_override" => {
                "Could not update the translation language. Enter a valid language code like en or fr."
            }
            "desktop.multi_agent_chat_moderation" => {
                "Could not apply the chat moderation action. Try again."
            }
            "desktop.action_log" => "Could not update or export the action log. Try again.",
            "desktop.action_log_save" => {
                "Could not save the exported action log to disk. Check directory permissions and try again."
            }
            "desktop.media_editor" => {
                "Could not apply the media editor change. Check your settings and try again."
            }
            "desktop.capture_viewport_to_media_editor" => {
                "Could not capture the current viewport into the Media Editor. Try again."
            }
            "desktop.migration.bookmarks_export" => {
                "Could not export bookmarks. Check that all bookmark URLs are valid and try again."
            }
            "desktop.migration.bookmarks_import" => {
                "Could not import bookmarks. Check the file format and ensure all URLs use allowed schemes."
            }
            "desktop.migration.history_export" => {
                "Could not export browsing history. Check that all history URLs are valid and try again."
            }
            "desktop.migration.history_import" => {
                "Could not import browsing history. Check the CSV format and ensure all URLs use allowed schemes."
            }
            "desktop.migration.bundle_export" => {
                "Could not create the encrypted profile bundle. Enter a non-empty passphrase and try again."
            }
            "desktop.migration.bundle_import"
                if raw_error.contains("decryption error")
                    || raw_error.contains("authentication")
                    || raw_error.contains("passphrase") =>
            {
                "Could not decrypt the profile bundle. Check your passphrase and try again."
            }
            "desktop.migration.bundle_import" => {
                "Could not import the encrypted profile bundle. Verify the bundle format and try again."
            }
            "desktop.metadata_inspector" | "desktop.select_recent_inspected_file" => {
                "Could not inspect that file. Choose an existing file and try again."
            }
            "desktop.detach_background_bridge" | "desktop.detach_to_background" => {
                "Could not switch to background mode. Try again."
            }
            _ => "Could not complete that action. Try again or check the Action Log for details.",
        }
    }
}
