use browser_core::action_log::BrowserActionLogEntry;
use browser_core::{CoreError, DeviceFormFactor, SecondaryTabContext, TabId};

use crate::accessibility::{ChromeFocusTarget, FocusVisibleMode, StatusAnnouncement};
use crate::action_log_ui::{ActionLogCommand, ActionLogViewerModel};
use crate::ai_inspector::{
    AiInspectorCommand, AiInspectorModel, BannedParticipantRecord, ChatModerationCommand,
};
use crate::browsing::{
    BookmarksDrawerModel, BrowserControlCommand, BrowserDrawerKind, DownloadsDrawerModel,
    HistoryDrawerModel, PreAuthGrantSummary, TabNavigationState,
};
use crate::handoff_ui::HandoffWorkspaceSummaryModel;
use crate::input::ShellActionCommand;
use crate::layout::Rect;
use crate::media_editor_ui::{
    LoadedMediaCaptureSummary, PostCaptureMediaEditCommand, PostCaptureMediaEditorModel,
};
use crate::metadata_inspector_ui::{
    FileMetadataInspectorCommand, FileMetadataInspectorModel, InspectedFileSummary,
};
use crate::safety_prompt::{PreAuthDecisionCommand, PreAuthDecisionWithMessage};
use crate::tab_context_ui::{TabContextCommand, TabContextPanelModel};
use crate::translation_ui::{
    AgentTranslationOverrideMode, TranslationOverrideCommand, TranslationOverrideModel,
};

use super::HeadlessUiShell;

impl HeadlessUiShell {
    /// Returns whether the persistent tab sidebar (desktop/tablet) is user-collapsed.
    #[must_use]
    pub const fn is_tab_sidebar_collapsed(&self) -> bool {
        self.tab_sidebar_collapsed
    }

    /// Collapses or expands the persistent tab sidebar on desktop/tablet layouts.
    pub fn set_tab_sidebar_collapsed(&mut self, collapsed: bool) {
        self.tab_sidebar_collapsed = collapsed;
        let _ = self.recompute_layout();
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(
                BrowserControlCommand::ToggleTabSidebar {
                    visible: !collapsed,
                },
            ));
        self.publish_accessibility_snapshot();
    }

    /// Toggles the collapsed state of the persistent tab sidebar on desktop/tablet layouts.
    pub fn toggle_tab_sidebar_collapsed(&mut self) {
        self.set_tab_sidebar_collapsed(!self.tab_sidebar_collapsed);
    }

    /// Returns the active tab's navigation availability flags (Back/Forward/Loading).
    #[must_use]
    pub const fn navigation_state(&self) -> TabNavigationState {
        self.navigation_state
    }

    /// Updates the active tab's navigation availability flags and syncs [`crate::accessibility::UrlBarModel`].
    pub fn set_navigation_state(&mut self, state: TabNavigationState) {
        self.navigation_state = state;
        self.url_bar.sync_navigation_state(state);
        self.publish_accessibility_snapshot();
    }

    /// Updates the omnibox draft text before submission without modifying the committed
    /// `url_bar.is_secure` indicator, marking [`crate::accessibility::UrlBarModel::has_unsaved_draft`]
    /// so same-tab background state syncs never clobber in-progress typing.
    pub fn set_url_bar_draft(&mut self, value: impl Into<String>) {
        self.url_bar.value = value.into();
        self.url_bar.has_unsaved_draft = true;
        self.publish_accessibility_snapshot();
    }

    /// Reverts any unsaved omnibox draft (for example on `Escape`), clearing
    /// [`crate::accessibility::UrlBarModel::has_unsaved_draft`], restoring `url_bar.value` to
    /// the active tab's committed URL, and moving keyboard focus off `UrlBar` to `WebViewport`
    /// if the omnibox was focused.
    ///
    /// Returns `true` if an unsaved draft was cleared or `url_bar.value` changed.
    pub fn revert_url_bar_draft(&mut self) -> bool {
        let committed_url = self
            .tab_tree
            .active_tab_id
            .and_then(|id| self.tab_tree.node(id))
            .map(|node| node.url.clone())
            .unwrap_or_default();
        let had_draft = self.url_bar.has_unsaved_draft;
        let value_changed = self.url_bar.value != committed_url;
        let was_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
        self.url_bar.has_unsaved_draft = false;
        self.url_bar.value = committed_url;
        self.url_bar.is_secure = self.url_bar.value.starts_with("https://");
        if was_focused {
            self.focus_state.move_to(
                ChromeFocusTarget::WebViewport,
                self.focus_state.focus_visible,
            );
            self.sync_focus_derived_state();
        }
        if had_draft || value_changed || was_focused {
            self.publish_accessibility_snapshot();
        }
        had_draft || value_changed
    }

    /// Submits the current omnibox draft URL if non-empty, clearing
    /// [`crate::accessibility::UrlBarModel::has_unsaved_draft`] and queuing a
    /// [`BrowserControlCommand::NavigateToUrl`].
    pub fn submit_url_bar(&mut self) -> Option<BrowserControlCommand> {
        let url = self.url_bar.value.trim().to_owned();
        if url.is_empty() {
            return None;
        }
        self.url_bar.has_unsaved_draft = false;
        if self.focus_state.active_target == ChromeFocusTarget::UrlBar {
            self.focus_state.move_to(
                ChromeFocusTarget::WebViewport,
                self.focus_state.focus_visible,
            );
            self.sync_focus_derived_state();
        }
        let cmd = BrowserControlCommand::NavigateToUrl { url };
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        self.publish_accessibility_snapshot();
        Some(cmd)
    }

    /// Sets the omnibox text to `url`, clears [`crate::accessibility::UrlBarModel::has_unsaved_draft`],
    /// and queues [`BrowserControlCommand::NavigateToUrl`] without prematurely flipping the
    /// committed `url_bar.is_secure` indicator.
    pub fn navigate_to_url(&mut self, url: impl Into<String>) -> BrowserControlCommand {
        let url = url.into();
        self.url_bar.value.clone_from(&url);
        self.url_bar.has_unsaved_draft = false;
        if self.focus_state.active_target == ChromeFocusTarget::UrlBar {
            self.focus_state.move_to(
                ChromeFocusTarget::WebViewport,
                self.focus_state.focus_visible,
            );
            self.sync_focus_derived_state();
        }
        let cmd = BrowserControlCommand::NavigateToUrl { url };
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        self.publish_accessibility_snapshot();
        cmd
    }

    /// Queues [`BrowserControlCommand::NavigateBack`] when `navigation_state.can_go_back` is `true`,
    /// clearing any unsaved omnibox draft so the navigated history URL can synchronize cleanly.
    pub fn navigate_back(&mut self) -> Option<BrowserControlCommand> {
        if !self.navigation_state.can_go_back {
            return None;
        }
        self.url_bar.has_unsaved_draft = false;
        if self.focus_state.active_target == ChromeFocusTarget::UrlBar {
            self.focus_state.move_to(
                ChromeFocusTarget::WebViewport,
                self.focus_state.focus_visible,
            );
            self.sync_focus_derived_state();
        }
        let cmd = BrowserControlCommand::NavigateBack;
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        self.publish_accessibility_snapshot();
        Some(cmd)
    }

    /// Queues [`BrowserControlCommand::NavigateForward`] when `navigation_state.can_go_forward` is `true`,
    /// clearing any unsaved omnibox draft so the navigated history URL can synchronize cleanly.
    pub fn navigate_forward(&mut self) -> Option<BrowserControlCommand> {
        if !self.navigation_state.can_go_forward {
            return None;
        }
        self.url_bar.has_unsaved_draft = false;
        if self.focus_state.active_target == ChromeFocusTarget::UrlBar {
            self.focus_state.move_to(
                ChromeFocusTarget::WebViewport,
                self.focus_state.focus_visible,
            );
            self.sync_focus_derived_state();
        }
        let cmd = BrowserControlCommand::NavigateForward;
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        self.publish_accessibility_snapshot();
        Some(cmd)
    }

    /// Queues [`BrowserControlCommand::ReloadPage`].
    pub fn reload_page(&mut self) -> BrowserControlCommand {
        let cmd = BrowserControlCommand::ReloadPage;
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        cmd
    }

    /// Queues [`BrowserControlCommand::StopLoading`].
    pub fn stop_loading(&mut self) -> BrowserControlCommand {
        let cmd = BrowserControlCommand::StopLoading;
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        cmd
    }

    /// Queues [`BrowserControlCommand::StopLoading`] when loading, otherwise [`BrowserControlCommand::ReloadPage`].
    pub fn reload_or_stop(&mut self) -> BrowserControlCommand {
        if self.navigation_state.is_loading {
            self.stop_loading()
        } else {
            self.reload_page()
        }
    }

    /// Queues [`BrowserControlCommand::NewTab`].
    pub fn new_tab(&mut self) -> BrowserControlCommand {
        let cmd = BrowserControlCommand::NewTab;
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        cmd
    }

    /// Queues [`BrowserControlCommand::CloseTab`] for `tab_id`.
    pub fn close_tab(&mut self, tab_id: TabId) -> BrowserControlCommand {
        let cmd = BrowserControlCommand::CloseTab(tab_id.0);
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(cmd.clone()));
        cmd
    }

    /// Returns the currently open browsing drawer or inspector panel, if any.
    #[must_use]
    pub const fn active_drawer(&self) -> Option<BrowserDrawerKind> {
        self.active_drawer
    }

    /// Returns display-safe summaries of currently active human pre-authorization grants.
    #[must_use]
    pub fn pre_auth_grants(&self) -> &[PreAuthGrantSummary] {
        &self.pre_auth_grants
    }

    /// Synchronizes active human pre-authorization grant summaries for display in Settings.
    pub fn sync_pre_auth_grants(&mut self, grants: Vec<PreAuthGrantSummary>) {
        self.pre_auth_grants = grants;
    }

    /// Maps a [`BrowserDrawerKind`] to its corresponding [`ChromeFocusTarget`].
    #[must_use]
    pub const fn drawer_focus_target(drawer: BrowserDrawerKind) -> ChromeFocusTarget {
        match drawer {
            BrowserDrawerKind::Bookmarks => ChromeFocusTarget::BookmarksDrawer,
            BrowserDrawerKind::History => ChromeFocusTarget::HistoryDrawer,
            BrowserDrawerKind::Downloads => ChromeFocusTarget::DownloadsDrawer,
            BrowserDrawerKind::AiInspector => ChromeFocusTarget::AiInspectorPanel,
            BrowserDrawerKind::ActionLog => ChromeFocusTarget::ActionLogPanel,
        }
    }

    /// Opens a browsing drawer or inspector panel, moving keyboard focus to its landmark and
    /// emitting a polite live-region announcement.
    pub fn open_drawer(&mut self, drawer: BrowserDrawerKind) {
        self.tab_context_panel_open = false;
        self.active_drawer = Some(drawer);
        if !self.layout.show_tab_sidebar {
            self.tab_drawer_open = false;
        }
        let target = Self::drawer_focus_target(drawer);
        self.focus_state.enter_overlay(target);
        self.bump_focus_revision();
        self.url_bar.is_focused = false;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            format!("Opened {} panel", drawer.accessible_name()),
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(
                BrowserControlCommand::ToggleDrawer { drawer, open: true },
            ));
        self.publish_accessibility_snapshot();
    }

    /// Closes any open browsing drawer or inspector panel and restores keyboard focus.
    pub fn close_drawer(&mut self) {
        let Some(closed) = self.active_drawer.take() else {
            return;
        };
        if self.focus_state.overlay_active && self.active_safety_prompt.is_none() {
            self.focus_state.dismiss_overlay();
            self.bump_focus_revision();
        } else if matches!(
            self.focus_state.active_target,
            ChromeFocusTarget::BookmarksDrawer
                | ChromeFocusTarget::HistoryDrawer
                | ChromeFocusTarget::DownloadsDrawer
                | ChromeFocusTarget::AiInspectorPanel
                | ChromeFocusTarget::ActionLogPanel
        ) {
            self.focus_state
                .move_to(self.layout.focus_landmarks()[0], FocusVisibleMode::Keyboard);
            self.bump_focus_revision();
        }
        self.url_bar.is_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            format!("Closed {} panel", closed.accessible_name()),
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.pending_shell_commands
            .push(ShellActionCommand::BrowserControl(
                BrowserControlCommand::ToggleDrawer {
                    drawer: closed,
                    open: false,
                },
            ));
        self.publish_accessibility_snapshot();
    }

    /// Toggles `drawer` open or closed.
    pub fn toggle_drawer(&mut self, drawer: BrowserDrawerKind) {
        if self.active_drawer == Some(drawer) {
            self.close_drawer();
        } else {
            self.open_drawer(drawer);
        }
    }

    /// Returns the ordered focus landmarks including any currently open drawer/panel landmark.
    #[must_use]
    pub fn active_focus_landmarks(&self) -> Vec<ChromeFocusTarget> {
        let mut landmarks = self.layout.focus_landmarks().to_vec();
        if let Some(drawer) = self.active_drawer {
            landmarks.push(Self::drawer_focus_target(drawer));
        }
        landmarks
    }

    /// Returns the Bookmarks drawer model.
    #[must_use]
    pub const fn bookmarks(&self) -> &BookmarksDrawerModel {
        &self.bookmarks
    }

    /// Returns mutable access to the Bookmarks drawer model.
    pub fn bookmarks_mut(&mut self) -> &mut BookmarksDrawerModel {
        &mut self.bookmarks
    }

    /// Returns the History drawer model.
    #[must_use]
    pub const fn history(&self) -> &HistoryDrawerModel {
        &self.history
    }

    /// Returns mutable access to the History drawer model.
    pub fn history_mut(&mut self) -> &mut HistoryDrawerModel {
        &mut self.history
    }

    /// Returns the Downloads drawer model.
    #[must_use]
    pub const fn downloads(&self) -> &DownloadsDrawerModel {
        &self.downloads
    }

    /// Returns mutable access to the Downloads drawer model.
    pub fn downloads_mut(&mut self) -> &mut DownloadsDrawerModel {
        &mut self.downloads
    }

    /// Returns the Live AI Inspector model.
    #[must_use]
    pub const fn ai_inspector(&self) -> &AiInspectorModel {
        &self.ai_inspector
    }

    /// Returns mutable access to the Live AI Inspector model.
    pub fn ai_inspector_mut(&mut self) -> &mut AiInspectorModel {
        &mut self.ai_inspector
    }

    /// Returns the Segmented Action Log viewer model.
    #[must_use]
    pub const fn action_log_viewer(&self) -> &ActionLogViewerModel {
        &self.action_log_viewer
    }

    /// Returns mutable access to the Segmented Action Log viewer model.
    pub fn action_log_viewer_mut(&mut self) -> &mut ActionLogViewerModel {
        &mut self.action_log_viewer
    }

    /// Synchronizes `browser-core` action-log entries into the Segmented Action Log viewer.
    pub fn sync_action_log(&mut self, entries: Vec<BrowserActionLogEntry>) {
        self.action_log_viewer.sync_entries(entries);
    }

    /// Queues an additive [`ShellActionCommand`] for consumption by the application layer.
    pub fn push_shell_command(&mut self, command: ShellActionCommand) {
        self.pending_shell_commands.push(command);
    }

    /// Queues an [`AiInspectorCommand`] onto the additive command queue.
    pub fn push_ai_inspector_command(&mut self, command: AiInspectorCommand) {
        self.pending_shell_commands
            .push(ShellActionCommand::AiInspector(command));
    }

    /// Queues an [`ActionLogCommand`] onto the additive command queue.
    pub fn push_action_log_command(&mut self, command: ActionLogCommand) {
        self.pending_shell_commands
            .push(ShellActionCommand::ActionLog(Box::new(command)));
    }

    /// Returns the Post-Capture Screenshot & Video Editor model.
    #[must_use]
    pub const fn media_editor(&self) -> &PostCaptureMediaEditorModel {
        &self.media_editor
    }

    /// Returns mutable access to the Post-Capture Screenshot & Video Editor model.
    pub fn media_editor_mut(&mut self) -> &mut PostCaptureMediaEditorModel {
        &mut self.media_editor
    }

    /// Loads a screenshot or video capture summary into [`Self::media_editor`], emits a polite
    /// live-region announcement, and publishes an updated accessibility snapshot.
    pub fn load_media_capture(&mut self, summary: LoadedMediaCaptureSummary) {
        let label = format!(
            "Loaded {} '{}' ({}x{}) into Post-Capture Media Editor",
            summary.kind.label(),
            summary.capture_id,
            summary.source_width,
            summary.source_height
        );
        self.media_editor.load_capture(summary);
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement =
            StatusAnnouncement::polite(label, self.announcement_sequence).with_lang(lang);
        self.publish_accessibility_snapshot();
    }

    /// Queues a [`PostCaptureMediaEditCommand`] onto the additive shell command queue and
    /// publishes an updated accessibility snapshot.
    pub fn push_media_edit_command(&mut self, command: PostCaptureMediaEditCommand) {
        self.pending_shell_commands
            .push(ShellActionCommand::PostCaptureMediaEdit(command));
        self.publish_accessibility_snapshot();
    }

    /// Validates current post-capture media edits, queues [`PostCaptureMediaEditCommand::ApplyAndExport`],
    /// emits a polite status announcement, and publishes an updated accessibility snapshot.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if no capture is loaded or any edit parameter is invalid.
    pub fn apply_and_export_media_edit(
        &mut self,
    ) -> Result<PostCaptureMediaEditCommand, CoreError> {
        let cmd = self.media_editor.apply_and_export()?;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        let message = self
            .media_editor
            .last_export_status
            .clone()
            .unwrap_or_else(|| "Queued post-capture media export".to_owned());
        self.latest_announcement =
            StatusAnnouncement::polite(message, self.announcement_sequence).with_lang(lang);
        self.push_media_edit_command(cmd.clone());
        Ok(cmd)
    }

    /// Resets post-capture media edits to source defaults and queues
    /// [`PostCaptureMediaEditCommand::ResetEdits`] if a capture is loaded.
    pub fn reset_media_edits(&mut self) -> Option<PostCaptureMediaEditCommand> {
        let cmd = self.media_editor.reset_edits()?;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            "Reset post-capture media edits to source defaults",
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.push_media_edit_command(cmd.clone());
        Some(cmd)
    }

    /// Returns the Universal File Metadata & Properties Inspector model.
    #[must_use]
    pub const fn metadata_inspector(&self) -> &FileMetadataInspectorModel {
        &self.metadata_inspector
    }

    /// Returns mutable access to the Universal File Metadata & Properties Inspector model.
    pub fn metadata_inspector_mut(&mut self) -> &mut FileMetadataInspectorModel {
        &mut self.metadata_inspector
    }

    /// Queues a [`FileMetadataInspectorCommand`] onto the additive shell command queue and
    /// publishes an updated accessibility snapshot.
    pub fn push_metadata_inspector_command(&mut self, command: FileMetadataInspectorCommand) {
        self.pending_shell_commands
            .push(ShellActionCommand::FileMetadataInspect(command));
        self.publish_accessibility_snapshot();
    }

    /// Validates `file_ref`, queues a `UserDirect` [`FileMetadataInspectorCommand::InspectFile`],
    /// emits a polite announcement, and publishes an updated accessibility snapshot.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `file_ref` is empty, too long, or contains control/bidi chars.
    pub fn request_file_metadata_inspection(
        &mut self,
        file_ref: &str,
    ) -> Result<FileMetadataInspectorCommand, CoreError> {
        let cmd = self.metadata_inspector.request_inspect_file(file_ref)?;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            format!("Requested metadata inspection for {}", file_ref.trim()),
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.push_metadata_inspector_command(cmd.clone());
        Ok(cmd)
    }

    /// Synchronizes an [`InspectedFileSummary`] into [`Self::metadata_inspector`], emitting an
    /// assertive alert announcement if `extension_mismatch == true` (possible format spoofing)
    /// or a polite status announcement otherwise.
    pub fn sync_inspected_file_metadata(&mut self, summary: InspectedFileSummary) {
        let mismatch = summary.extension_mismatch;
        self.metadata_inspector.set_active_inspection(summary);
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        let status = self
            .metadata_inspector
            .accessibility_summary()
            .status_summary;
        self.latest_announcement = if mismatch {
            StatusAnnouncement::assertive(status, self.announcement_sequence).with_lang(lang)
        } else {
            StatusAnnouncement::polite(status, self.announcement_sequence).with_lang(lang)
        };
        self.publish_accessibility_snapshot();
    }

    /// Clears the active inspected file summary and queues
    /// [`FileMetadataInspectorCommand::ClearInspection`].
    pub fn clear_file_metadata_inspection(&mut self) -> FileMetadataInspectorCommand {
        let cmd = self.metadata_inspector.clear_inspection();
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            "Cleared file metadata inspection",
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.push_metadata_inspector_command(cmd.clone());
        cmd
    }

    /// Returns the Agent Translation Override control model.
    #[must_use]
    pub const fn translation_override(&self) -> &TranslationOverrideModel {
        &self.translation_override
    }

    /// Returns mutable access to the Agent Translation Override control model.
    pub fn translation_override_mut(&mut self) -> &mut TranslationOverrideModel {
        &mut self.translation_override
    }

    /// Synchronizes the backend-authoritative [`AgentTranslationOverrideMode`] into the shell
    /// and publishes an updated accessibility snapshot.
    pub fn sync_agent_translation_override(&mut self, mode: AgentTranslationOverrideMode) {
        self.translation_override.sync_active_mode(mode);
        self.publish_accessibility_snapshot();
    }

    /// Queues a [`TranslationOverrideCommand`] onto the additive shell command queue and
    /// publishes an updated accessibility snapshot.
    pub fn push_translation_override_command(&mut self, command: TranslationOverrideCommand) {
        self.pending_shell_commands
            .push(ShellActionCommand::TranslationOverride(command));
        self.publish_accessibility_snapshot();
    }

    /// Switches the AI agent translation override to [`AgentTranslationOverrideMode::DefaultEnglish`],
    /// queues a `UserDirect` [`TranslationOverrideCommand`], emits a polite announcement, and
    /// publishes an updated accessibility snapshot.
    pub fn set_agent_translation_override_default_english(&mut self) -> TranslationOverrideCommand {
        let cmd = self.translation_override.select_default_english();
        self.announce_translation_override();
        self.push_translation_override_command(cmd.clone());
        cmd
    }

    /// Switches the AI agent translation override to [`AgentTranslationOverrideMode::OriginalLanguage`],
    /// queues a `UserDirect` [`TranslationOverrideCommand`], emits a polite announcement, and
    /// publishes an updated accessibility snapshot.
    pub fn set_agent_translation_override_original_language(
        &mut self,
    ) -> TranslationOverrideCommand {
        let cmd = self.translation_override.select_original_language();
        self.announce_translation_override();
        self.push_translation_override_command(cmd.clone());
        cmd
    }

    /// Validates `raw_bcp47`, activates [`AgentTranslationOverrideMode::UserRequestedLanguage`],
    /// queues a `UserDirect` [`TranslationOverrideCommand`], emits a polite announcement, and
    /// publishes an updated accessibility snapshot.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `raw_bcp47` fails RFC 5646 BCP-47 validation.
    pub fn set_agent_translation_override_language(
        &mut self,
        raw_bcp47: &str,
    ) -> Result<TranslationOverrideCommand, CoreError> {
        let cmd = self
            .translation_override
            .apply_user_requested_language(raw_bcp47)?;
        self.announce_translation_override();
        self.push_translation_override_command(cmd.clone());
        Ok(cmd)
    }

    fn announce_translation_override(&mut self) {
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            format!(
                "Agent translation override set to {}",
                self.translation_override.active_mode_badge()
            ),
            self.announcement_sequence,
        )
        .with_lang(lang);
    }

    /// Synchronizes permanently banned multi-agent chat participants into [`Self::ai_inspector`]
    /// and publishes an updated accessibility snapshot.
    pub fn sync_multi_agent_banned_participants(&mut self, banned: Vec<BannedParticipantRecord>) {
        self.ai_inspector.sync_banned_participants(banned);
        self.publish_accessibility_snapshot();
    }

    /// Queues a `UserDirect`-intended [`ChatModerationCommand`] onto the additive shell command
    /// queue, emits a polite status announcement, and publishes an updated accessibility snapshot.
    pub fn push_chat_moderation_command(&mut self, command: ChatModerationCommand) {
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            format!(
                "Multi-agent chat moderation ({}) for participant {}",
                command.action, command.participant_id
            ),
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.pending_shell_commands
            .push(ShellActionCommand::MultiAgentChatModeration(command));
        self.publish_accessibility_snapshot();
    }

    /// Resolves an active pre-authorization safety prompt with a granular [`PreAuthDecisionCommand`],
    /// dismissing the prompt and queuing [`ShellActionCommand::PreAuthDecision`].
    pub fn resolve_pre_auth_prompt(
        &mut self,
        decision: PreAuthDecisionCommand,
    ) -> Option<PreAuthDecisionCommand> {
        self.active_safety_prompt.as_ref()?;
        self.dismiss_safety_prompt();
        self.pending_shell_commands
            .push(ShellActionCommand::PreAuthDecision(decision));
        Some(decision)
    }

    /// Validates and sets the editable **Human -> Agent** message draft on the active
    /// [`crate::SafetyPromptModel`], returning the remaining character budget out of
    /// [`browser_core::MAX_AUTH_MESSAGE_CHARS`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if no safety prompt is open or if `message` exceeds
    /// [`browser_core::MAX_AUTH_MESSAGE_CHARS`] characters after sanitization.
    pub fn set_safety_prompt_human_message(
        &mut self,
        message: impl AsRef<str>,
    ) -> Result<usize, CoreError> {
        let Some(prompt) = self.active_safety_prompt.as_mut() else {
            return Err(CoreError::ConfigError(
                "no active safety prompt is open".to_owned(),
            ));
        };
        let remaining = prompt.set_human_message_draft(message)?;
        self.publish_accessibility_snapshot();
        Ok(remaining)
    }

    /// Resolves an active pre-authorization safety prompt with `decision` and an optional
    /// **Human -> Agent** message (validated/sanitized via
    /// [`browser_core::sanitize_optional_auth_message`] up to 1,000 chars).
    ///
    /// When `human_message` is `None`, falls back to the active prompt's `human_message_draft`
    /// if non-empty. Fails closed without dismissing the prompt if the message exceeds 1,000 chars.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if the message exceeds
    /// [`browser_core::MAX_AUTH_MESSAGE_CHARS`] characters after sanitization.
    pub fn resolve_pre_auth_prompt_with_message(
        &mut self,
        decision: PreAuthDecisionCommand,
        human_message: Option<&str>,
    ) -> Result<Option<PreAuthDecisionWithMessage>, CoreError> {
        let Some(prompt) = self.active_safety_prompt.as_ref() else {
            return Ok(None);
        };
        let payload = match human_message {
            Some(msg) => PreAuthDecisionWithMessage::new(decision, Some(msg))?,
            None => prompt.build_pre_auth_decision_with_message(decision)?,
        };
        self.dismiss_safety_prompt();
        self.pending_shell_commands
            .push(ShellActionCommand::PreAuthDecisionWithMessage(
                payload.clone(),
            ));
        Ok(Some(payload))
    }

    /// Returns the per-tab Dual/Secondary Context control panel model.
    #[must_use]
    pub const fn tab_context_panel(&self) -> &TabContextPanelModel {
        &self.tab_context_panel
    }

    /// Returns mutable access to the per-tab Dual/Secondary Context control panel model.
    pub fn tab_context_panel_mut(&mut self) -> &mut TabContextPanelModel {
        &mut self.tab_context_panel
    }

    /// Synchronizes a [`SecondaryTabContext`] snapshot into [`Self::tab_context_panel`] and
    /// publishes an updated accessibility snapshot.
    pub fn sync_tab_context(&mut self, context: SecondaryTabContext) {
        self.tab_context_panel.sync_context(context);
        self.publish_accessibility_snapshot();
    }

    /// Queues a [`TabContextCommand`] onto the additive shell command queue.
    pub fn push_tab_context_command(&mut self, command: TabContextCommand) {
        self.pending_shell_commands
            .push(ShellActionCommand::TabContext(command));
        self.publish_accessibility_snapshot();
    }

    /// Returns whether the Dual/Secondary Tab Context control panel is currently open.
    #[must_use]
    pub const fn is_tab_context_panel_open(&self) -> bool {
        self.tab_context_panel_open
    }

    /// Opens the Dual/Secondary Tab Context control panel, closing any conflicting utility drawer,
    /// moving focus to [`ChromeFocusTarget::TabContextPanel`], and announcing the active isolation
    /// mode and un-bypassable terminal sandbox invariant.
    pub fn open_tab_context_panel(&mut self) {
        if self.active_drawer.is_some() {
            self.active_drawer = None;
        }
        if !self.layout.show_tab_sidebar {
            self.tab_drawer_open = false;
        }
        self.tab_context_panel_open = true;
        self.focus_state
            .enter_overlay(ChromeFocusTarget::TabContextPanel);
        self.bump_focus_revision();
        self.url_bar.is_focused = false;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            format!(
                "Opened Dual Tab Context Controls: {} | {}",
                self.tab_context_panel.active_mode_badge(),
                self.tab_context_panel.sandbox_invariant_badge()
            ),
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.publish_accessibility_snapshot();
    }

    /// Closes the Dual/Secondary Tab Context control panel and restores keyboard focus.
    pub fn close_tab_context_panel(&mut self) {
        if !self.tab_context_panel_open {
            return;
        }
        self.tab_context_panel_open = false;
        if self.focus_state.overlay_active && self.active_safety_prompt.is_none() {
            self.focus_state.dismiss_overlay();
            self.bump_focus_revision();
        } else if self.focus_state.active_target == ChromeFocusTarget::TabContextPanel {
            self.focus_state
                .move_to(self.layout.focus_landmarks()[0], FocusVisibleMode::Keyboard);
            self.bump_focus_revision();
        }
        self.url_bar.is_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
        self.announcement_sequence = self.announcement_sequence.saturating_add(1);
        let lang = self.settings.sanitized_ui_language();
        self.latest_announcement = StatusAnnouncement::polite(
            "Closed Dual Tab Context Controls",
            self.announcement_sequence,
        )
        .with_lang(lang);
        self.publish_accessibility_snapshot();
    }

    /// Toggles the Dual/Secondary Tab Context control panel open or closed.
    pub fn toggle_tab_context_panel(&mut self) {
        if self.tab_context_panel_open {
            self.close_tab_context_panel();
        } else {
            self.open_tab_context_panel();
        }
    }

    /// Returns all pending additive [`ShellActionCommand`] entries without draining them.
    #[must_use]
    pub fn pending_shell_commands(&self) -> &[ShellActionCommand] {
        &self.pending_shell_commands
    }

    /// Drains and returns all pending additive [`ShellActionCommand`] entries in FIFO order.
    pub fn drain_shell_commands(&mut self) -> Vec<ShellActionCommand> {
        std::mem::take(&mut self.pending_shell_commands)
    }

    /// Returns the explicit [`DeviceFormFactor`] override configured for this shell, if any.
    #[must_use]
    pub const fn form_factor_override(&self) -> Option<DeviceFormFactor> {
        self.form_factor_override
    }

    /// Returns whether the phone slide-over tab drawer is currently open.
    #[must_use]
    pub const fn is_tab_drawer_open(&self) -> bool {
        self.tab_drawer_open
    }

    /// Opens or closes the phone slide-over tab drawer.
    ///
    /// Ignored when the persistent tab sidebar is already shown (`layout.show_tab_sidebar == true`).
    /// Closing the drawer reconciles focus off hidden tab targets onto the first visible landmark.
    pub fn set_tab_drawer_open(&mut self, open: bool) {
        if self.layout.show_tab_sidebar {
            self.tab_drawer_open = false;
            return;
        }
        self.tab_drawer_open = open;
        if !open && self.reconcile_hidden_tab_focus() {
            self.publish_accessibility_snapshot();
        }
    }

    /// Computes the deterministic hit-test [`Rect`] for the `visible_index`-th visible tab row
    /// inside [`crate::layout::ResponsiveLayout::tab_sidebar_rect`].
    ///
    /// Returns `None` when the tab surface is empty, the index is out of bounds, or the row
    /// starts past the bottom of `tab_sidebar_rect`.
    #[must_use]
    pub fn tab_row_rect(&self, visible_index: usize) -> Option<Rect> {
        let sidebar = self.layout.tab_sidebar_rect;
        if sidebar.is_empty() || visible_index >= self.tab_tree.visible_nodes().len() {
            return None;
        }
        let row_h = self.layout.min_touch_target_px.max(1);
        let offset_y = u32::try_from(visible_index).ok()?.checked_mul(row_h)?;
        let y = sidebar.y.checked_add(offset_y)?;
        if y >= sidebar.bottom() {
            return None;
        }
        let height = row_h.min(sidebar.bottom().saturating_sub(y));
        Some(Rect::new(sidebar.x, y, sidebar.width, height))
    }

    /// Computes the deterministic expand/collapse chevron [`Rect`] for the `visible_index`-th
    /// visible tab row when that tab has children.
    #[must_use]
    pub fn tab_expand_toggle_rect(&self, visible_index: usize) -> Option<Rect> {
        let visible = self.tab_tree.visible_nodes();
        let node = visible.get(visible_index)?;
        if !node.has_children {
            return None;
        }
        let row = self.tab_row_rect(visible_index)?;
        let min_target = self.layout.min_touch_target_px.max(1);
        let toggle_w = min_target.min(row.width);
        let max_indent = row.width.saturating_sub(toggle_w);
        let indent = u32::try_from(node.depth)
            .unwrap_or(u32::MAX)
            .saturating_mul(16)
            .min(max_indent);
        Some(Rect::new(
            row.x.saturating_add(indent),
            row.y,
            toggle_w,
            row.height,
        ))
    }

    /// Returns a shared reference to the projected [`HandoffWorkspaceSummaryModel`].
    #[must_use]
    pub const fn handoff_workspace(&self) -> &HandoffWorkspaceSummaryModel {
        &self.handoff_workspace
    }

    /// Returns a mutable reference to the projected [`HandoffWorkspaceSummaryModel`].
    pub fn handoff_workspace_mut(&mut self) -> &mut HandoffWorkspaceSummaryModel {
        &mut self.handoff_workspace
    }

    pub(super) fn reconcile_hidden_tab_focus(&mut self) -> bool {
        let before = self.focus_state.clone();
        if !self.layout.show_tab_sidebar && !self.tab_drawer_open {
            let fallback = self.layout.focus_landmarks()[0];
            if matches!(
                self.focus_state.active_target,
                ChromeFocusTarget::TabTree | ChromeFocusTarget::TabItem(_)
            ) {
                self.focus_state
                    .move_to(fallback, self.focus_state.focus_visible);
            }
            if matches!(
                self.focus_state.previous_target,
                Some(ChromeFocusTarget::TabTree | ChromeFocusTarget::TabItem(_))
            ) {
                self.focus_state.previous_target = Some(fallback);
            }
        }
        self.url_bar.is_focused = self.focus_state.active_target == ChromeFocusTarget::UrlBar;
        self.focus_state != before
    }
}
