//! Download lifecycle controls (`pause`, `resume`, `retry`, and policy-validated `open`)
//! extracted from [`crate::browsing`] and [`crate::desktop_host`] so every module stays well
//! under 1,000 production lines.

use std::path::{Component, Path, PathBuf};

use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    CoreError, DownloadId, DownloadItem as CoreDownloadItem, DownloadState, TabManager, TrustLevel,
    redact_sensitive_text, sanitize_download_filename,
};
#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
use browser_ui::ChromeRenderAction;

use crate::BrowserApp;
#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
use crate::desktop_host::record_redacted_desktop_error;

/// Validates `filename` fail-closed against path traversal, separators, bidi spoofing, dotfiles,
/// Windows reserved names, and symlink escapes, returning a safe path strictly inside `base_dir`.
///
/// # Errors
/// Returns [`CoreError::ConfigError`] if `filename` fails sanitization, contains multiple path
/// components, or resolves to a symlink or path outside `base_dir`.
pub(crate) fn resolve_safe_download_path(
    base_dir: &Path,
    filename: &str,
) -> Result<PathBuf, CoreError> {
    let sanitized = sanitize_download_filename(filename)?;
    if sanitized != filename {
        return Err(CoreError::ConfigError(
            "download filename failed strict path safety verification".to_owned(),
        ));
    }

    let mut components = Path::new(&sanitized).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => {
            return Err(CoreError::ConfigError(
                "download filename must be a single normal path component".to_owned(),
            ));
        }
    }

    let target_path = base_dir.join(&sanitized);
    if let Ok(meta) = std::fs::symlink_metadata(&target_path) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::ConfigError(
                "refusing to open symlinked download target".to_owned(),
            ));
        }
        if let (Ok(canonical_base), Ok(canonical_target)) = (
            std::fs::canonicalize(base_dir),
            std::fs::canonicalize(&target_path),
        ) && !canonical_target.starts_with(&canonical_base)
        {
            return Err(CoreError::ConfigError(
                "download target escapes downloads directory".to_owned(),
            ));
        }
    }

    Ok(target_path)
}

impl BrowserApp {
    /// Returns the base directory where downloaded files are resolved for safe opening.
    #[must_use]
    pub fn downloads_dir(&self) -> PathBuf {
        self.config_path
            .as_deref()
            .and_then(Path::parent)
            .map_or_else(|| PathBuf::from("downloads"), |dir| dir.join("downloads"))
    }

    /// Pauses an active (`Pending` or `InProgress`) download and synchronizes the Downloads drawer.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `id` is not found, or [`CoreError::InvalidTransition`]
    /// if the download is already paused or in a terminal state.
    pub fn pause_download(&mut self, id: DownloadId) -> Result<CoreDownloadItem, CoreError> {
        let item = self.downloads.pause(id)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_download_item(&item);
        }
        self.sync_downloads_drawer();
        Ok(item)
    }

    /// Resumes a paused download and synchronizes the Downloads drawer.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `id` is not found, or [`CoreError::InvalidTransition`]
    /// if the download is not currently paused.
    pub fn resume_download(&mut self, id: DownloadId) -> Result<CoreDownloadItem, CoreError> {
        let item = self.downloads.resume(id)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_download_item(&item);
        }
        self.sync_downloads_drawer();
        Ok(item)
    }

    /// Retries a failed or canceled download, resetting it to `Pending`, and synchronizes the
    /// Downloads drawer.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `id` is not found, or [`CoreError::InvalidTransition`]
    /// if the download is not in a failed or canceled state.
    pub fn retry_download(&mut self, id: DownloadId) -> Result<CoreDownloadItem, CoreError> {
        let item = self.downloads.retry(id)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_download_item(&item);
        }
        self.sync_downloads_drawer();
        Ok(item)
    }

    /// Validates that a tracked download is [`DownloadState::Completed`], its source URL still
    /// satisfies [`browser_core::NavigationPolicy`], and its destination filename resolves strictly
    /// inside [`Self::downloads_dir`] without traversal or symlink escape, recording a redacted
    /// action-log entry and returning the validated target [`PathBuf`].
    ///
    /// # Errors
    /// - Returns [`CoreError::ConfigError`] if `id` is not found or the target path is unsafe.
    /// - Returns [`CoreError::InvalidTransition`] if the download is not completed.
    /// - Returns [`CoreError::NavigationBlocked`] if the download URL violates navigation policy.
    pub fn open_download(&mut self, id: DownloadId) -> Result<PathBuf, CoreError> {
        let item = self
            .downloads
            .get(id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

        if !matches!(item.state, DownloadState::Completed { .. }) {
            return Err(CoreError::InvalidTransition(
                "only completed downloads can be opened".to_owned(),
            ));
        }

        let _ = self.config.navigation.validate_url(&item.url)?;
        let base_dir = self.downloads_dir();
        let safe_path = resolve_safe_download_path(&base_dir, &item.filename)?;

        let session_id = self.tabs.session_id().0.clone();
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id.0);
        let mut entry = BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "downloads.open",
            format!(
                "validated open for completed download {} ({})",
                id,
                redact_sensitive_text(&item.filename)
            ),
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_session_id(session_id)
        .with_trust_level(TrustLevel::UserDirect)
        .with_tag("downloads");
        if let Some(tab_id) = active_tab_id {
            entry = entry.with_tab_id(tab_id);
        }
        self.record_action_log(entry);

        Ok(safe_path)
    }
}

/// Dispatches desktop Downloads drawer lifecycle actions (`PauseDownload`, `ResumeDownload`,
/// `RetryDownload`, `OpenDownload`) on behalf of [`crate::desktop_host`].
#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
pub(crate) fn apply_desktop_download_action(
    app: &mut BrowserApp,
    action: &ChromeRenderAction,
    errors: &mut Vec<String>,
) -> bool {
    match action {
        ChromeRenderAction::PauseDownload(id) => {
            if let Err(err) = app.pause_download(DownloadId(*id)) {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.pause_download",
                    &err.to_string(),
                ));
            }
        }
        ChromeRenderAction::ResumeDownload(id) => {
            if let Err(err) = app.resume_download(DownloadId(*id)) {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.resume_download",
                    &err.to_string(),
                ));
            }
        }
        ChromeRenderAction::RetryDownload(id) => {
            if let Err(err) = app.retry_download(DownloadId(*id)) {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.retry_download",
                    &err.to_string(),
                ));
            }
        }
        ChromeRenderAction::OpenDownload(id) => {
            if let Err(err) = app.open_download(DownloadId(*id)) {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.open_download",
                    &err.to_string(),
                ));
            }
        }
        _ => {}
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::{BrowserConfig, ExecutionMode, TrustLevel, ViewportSize};
    use browser_ui::{ChatModerationAction, ChatModerationCommand, DownloadStatus};

    use crate::{AppHostTarget, ChatModerationOutcome};

    fn test_app() -> BrowserApp {
        BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig {
                execution_mode: ExecutionMode::Headless,
                ..BrowserConfig::default()
            },
            ViewportSize::new(1280, 800, 1.0),
        )
    }

    #[test]
    fn download_lifecycle_wrappers_and_safe_open_guards() {
        let mut app = test_app();
        let item = app
            .register_download("https://example.org/report.pdf", "report.pdf", None)
            .expect("register download");
        let id = item.id;

        // Open must fail on non-completed downloads.
        assert!(matches!(
            app.open_download(id),
            Err(CoreError::InvalidTransition(_))
        ));

        // Update progress, pause, verify UI shows Paused.
        let _ = app
            .update_download_progress(id, 256, Some(1024))
            .expect("update progress");
        let paused = app.pause_download(id).expect("pause");
        assert_eq!(
            paused.state,
            DownloadState::Paused {
                bytes_received: 256,
                total_bytes: Some(1024),
            }
        );
        assert_eq!(app.ui().downloads().items[0].status, DownloadStatus::Paused);
        assert!(matches!(
            app.open_download(id),
            Err(CoreError::InvalidTransition(_))
        ));

        // Resume restores InProgress with preserved byte counts.
        let resumed = app.resume_download(id).expect("resume");
        assert_eq!(
            resumed.state,
            DownloadState::InProgress {
                bytes_received: 256,
                total_bytes: Some(1024),
            }
        );
        assert_eq!(
            app.ui().downloads().items[0].status,
            DownloadStatus::InProgress {
                received_bytes: 256,
                total_bytes: Some(1024),
            }
        );

        // Fail then retry transitions back to Pending.
        let _ = app.fail_download(id, "connection reset").expect("fail");
        assert!(matches!(
            app.open_download(id),
            Err(CoreError::InvalidTransition(_))
        ));
        let retried = app.retry_download(id).expect("retry");
        assert_eq!(retried.state, DownloadState::Pending);

        // Complete then open succeeds and returns a path inside downloads_dir.
        let _ = app.complete_download(id, 1024).expect("complete");
        let opened = app.open_download(id).expect("open completed download");
        assert!(opened.ends_with("report.pdf"));
        assert!(opened.starts_with(app.downloads_dir()));
    }

    #[test]
    fn resolve_safe_download_path_rejects_traversal_and_unsafe_filenames() {
        let base = Path::new("/tmp/rust-browser-test-downloads");
        assert!(resolve_safe_download_path(base, "../etc/passwd").is_err());
        assert!(resolve_safe_download_path(base, "sub/file.txt").is_err());
        assert!(resolve_safe_download_path(base, "CON.txt").is_err());
        assert!(resolve_safe_download_path(base, ".hidden").is_err());
        assert!(resolve_safe_download_path(base, "invoice_\u{202E}fdp.exe").is_err());
        let ok = resolve_safe_download_path(base, "safe-report.pdf").expect("safe filename");
        assert_eq!(ok, base.join("safe-report.pdf"));
    }

    #[test]
    fn unsilence_participant_enforces_user_direct_and_unsilences_on_bridge() {
        let mut app = test_app();
        let silence_cmd = ChatModerationCommand {
            participant_id: "worker-alpha".to_owned(),
            action: ChatModerationAction::SilenceParticipant,
            reason: Some("noisy".to_owned()),
            intended_trust: TrustLevel::UserDirect,
        };
        let _ = app
            .handle_chat_moderation_command(silence_cmd, TrustLevel::UserDirect)
            .expect("silence");
        assert!(app.is_multi_agent_participant_silenced("worker-alpha"));

        // Non-UserDirect operator trust must be rejected fail-closed.
        let unsilence_cmd = ChatModerationCommand {
            participant_id: "worker-alpha".to_owned(),
            action: ChatModerationAction::UnsilenceParticipant,
            reason: Some("resume".to_owned()),
            intended_trust: TrustLevel::UserDirect,
        };
        assert!(
            app.handle_chat_moderation_command(
                unsilence_cmd.clone(),
                TrustLevel::UntrustedWebContent
            )
            .is_err()
        );
        assert!(app.is_multi_agent_participant_silenced("worker-alpha"));

        // Spoofed intended_trust must also be rejected fail-closed.
        let spoofed_cmd = ChatModerationCommand {
            participant_id: "worker-alpha".to_owned(),
            action: ChatModerationAction::UnsilenceParticipant,
            reason: None,
            intended_trust: TrustLevel::ExternalToolOutput,
        };
        assert!(
            app.handle_chat_moderation_command(spoofed_cmd, TrustLevel::UserDirect)
                .is_err()
        );
        assert!(app.is_multi_agent_participant_silenced("worker-alpha"));

        // Direct UserDirect operator succeeds.
        let outcome = app
            .handle_chat_moderation_command(unsilence_cmd, TrustLevel::UserDirect)
            .expect("unsilence");
        assert_eq!(
            outcome,
            ChatModerationOutcome::Unsilenced {
                participant_id: "worker-alpha".to_owned(),
                was_silenced: true,
            }
        );
        assert!(!app.is_multi_agent_participant_silenced("worker-alpha"));
    }

    #[cfg(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    #[test]
    fn desktop_commands_persist_inspected_participant_and_sync_circuit_breaker_telemetry() {
        use browser_core::{ControlMode, HandoffState};
        use browser_ui::HeadlessUiShell;

        let mut app = test_app();
        let mut live_shell = HeadlessUiShell::new(
            ViewportSize::new(1280, 800, 1.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );

        let inspect_cmd = live_shell
            .ai_inspector_mut()
            .inspect_chat_participant("worker-beta")
            .expect("build inspect cmd");
        live_shell.push_chat_moderation_command(inspect_cmd);

        let mut pre_auth_resolved = false;
        let mut media_edits_reset = false;
        let mut needs_refresh = false;
        let mut announcements = Vec::new();
        let mut errors = Vec::new();
        crate::desktop_host_commands::drain_live_shell_commands(
            &mut app,
            &mut live_shell,
            None,
            None,
            &mut pre_auth_resolved,
            &mut media_edits_reset,
            &mut needs_refresh,
            &mut announcements,
            &mut errors,
        );
        assert!(errors.is_empty(), "errors={errors:?}");

        let inspected = app
            .ui()
            .ai_inspector()
            .last_inspected_participant
            .as_ref()
            .expect("inspected participant should be persisted");
        assert_eq!(inspected.participant_id, "worker-beta");

        crate::desktop_host_sync::sync_shell_from_app(&app, &mut live_shell);
        assert_eq!(
            live_shell.ai_inspector().last_inspected_participant,
            app.ui().ai_inspector().last_inspected_participant
        );
        assert!(!live_shell.ai_inspector().circuit_breaker.tripped);
        assert_eq!(
            live_shell.ai_inspector().circuit_breaker.max_repeats,
            app.orchestrator().config().circuit_breaker_max_repeats
        );

        // Verify desktop download action dispatch delegates cleanly.
        let item = app
            .register_download("https://example.org/file.bin", "file.bin", None)
            .expect("register");
        let id = item.id.0;
        let _ = crate::desktop_host::apply_chrome_action_collecting_errors(
            &mut app,
            &ChromeRenderAction::PauseDownload(id),
            None,
            None,
            None,
            &mut errors,
        );
        assert!(errors.is_empty(), "pause errors={errors:?}");
        assert_eq!(app.ui().downloads().items[0].status, DownloadStatus::Paused);

        let _ = crate::desktop_host::apply_chrome_action_collecting_errors(
            &mut app,
            &ChromeRenderAction::ResumeDownload(id),
            None,
            None,
            None,
            &mut errors,
        );
        assert!(errors.is_empty(), "resume errors={errors:?}");
        assert!(matches!(
            app.ui().downloads().items[0].status,
            DownloadStatus::InProgress { .. }
        ));
    }
}
